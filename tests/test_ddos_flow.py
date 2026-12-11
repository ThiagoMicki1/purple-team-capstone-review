"""Exercise DDoS parsing, model identity, and the disposable proxy gate."""

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "lab" / "protection"), str(ROOT / "lab" / "ddos_flow")]

import ddos_flow
import flow_collector
import live_flow
import proxy


SUMMARY = {
    "packets_per_second": 100.0, "bytes_per_second": 50000.0,
    "flows_per_window": 20, "distinct_source_count_bucket": 3,
    "syn_fraction": 0.2, "udp_fraction": 0.1, "icmp_fraction": 0.0,
    "mean_flow_duration_ms": 400.0, "bytes_per_packet": 100.0,
}


class DdosFlowTests(unittest.TestCase):
    def test_feature_projection_rejects_extra_and_out_of_range_fields(self):
        self.assertEqual(ddos_flow.project(SUMMARY).shape, (len(ddos_flow.FEATURES),))
        with self.assertRaises(ValueError):
            ddos_flow.project({**SUMMARY, "source_ip": "192.0.2.1"})
        with self.assertRaises(ValueError):
            ddos_flow.project({**SUMMARY, "flows_per_window": 20.5})

    def test_catalog_model_scores_only_the_hand_authored_benign_control(self):
        model = ddos_flow.FrozenDdosModel(ROOT / "catalog" / "models" / "flow" / "synthetic-ddos")
        result = model.score(SUMMARY)
        self.assertFalse(result["alert"])
        self.assertEqual(result["model_version"], "pt-ddos-flow-logreg-synthetic-v1")
        self.assertEqual(len(result["model_sha256"]), 64)

    def test_collector_aggregates_only_headers_for_the_selected_ipv4_address(self):
        from ipaddress import IPv4Address

        destination = IPv4Address("192.0.2.8").packed
        source = IPv4Address("192.0.2.21").packed
        udp_source = IPv4Address("192.0.2.22").packed
        tcp_prefix = bytes.fromhex("450000280000400040060000") + source + destination
        tcp_header = bytes.fromhex("a00101bb00000000000000005002000000000000")
        udp_prefix = bytes.fromhex("4500001c0000400040110000") + udp_source + destination
        udp_header = bytes.fromhex("a00201bb00080000")
        tcp = flow_collector.packet_metadata(tcp_prefix + tcp_header, destination)
        udp = flow_collector.packet_metadata(udp_prefix + udp_header, destination)
        self.assertIsNotNone(tcp)
        self.assertIsNotNone(udp)
        self.assertIsNone(flow_collector.packet_metadata(tcp_prefix + tcp_header, source))
        self.assertIsNone(flow_collector.packet_metadata(tcp_prefix + tcp_header[:3], destination))
        fragmented = tcp_prefix[:6] + b"\x20\x00" + tcp_prefix[8:]
        self.assertIsNone(flow_collector.packet_metadata(fragmented + tcp_header, destination))
        window = flow_collector.Window()
        window.add(tcp, 1.0)
        window.add(tcp, 2.0)
        window.add(udp, 3.0)
        self.assertEqual(window.summarize(), {
            "packets_per_second": .3, "bytes_per_second": 10.8, "flows_per_window": 2,
            "distinct_source_count_bucket": 2, "syn_fraction": 2/3, "udp_fraction": 1/3,
            "icmp_fraction": 0.0, "mean_flow_duration_ms": 500.0, "bytes_per_packet": 36.0,
        })
        with patch.object(flow_collector, "MAX_FLOWS", 2):
            window.add(((b"new-source", 6, b"endpoint"), 40, False), 4.0)
        self.assertIsNone(window.summarize())

    def test_live_window_must_be_fresh_signed_and_bound_to_the_deployment(self):
        from hashlib import sha256

        now = datetime.now(timezone.utc)
        secret = bytes(range(32))
        model = Mock(version="flow-model")
        model.score.return_value = {"alert": False}
        scope = {"policy_sha256": "approved-config", "image_id": "live-image"}
        state = {
            "config": {"app_id": "store", "ddos": {"service_id": "edge-flow", "path": "/search",
                       "telemetry_key_sha256": sha256(secret).hexdigest()}},
            "config_sha256": scope["policy_sha256"], "observed": {"image_id": scope["image_id"]},
            "model_versions": {"ddos": model.version},
        }
        event = scope | {
            "schema_version": 1, "app_id": "store", "environment": "live",
            "service_id": "edge-flow", "route": "/search", "window_id": "a" * 32,
            "issued_at": now.isoformat(), "window_seconds": 10, "summary": SUMMARY,
        }
        body, signature = ddos_flow.sign_summary(event, secret)
        with self.assertRaises(PermissionError):
            live_flow.score_window(state, body, "0" * 64, secret, model, None, now)
        reading = live_flow.score_window(state, body, signature, secret, model, None, now)
        self.assertEqual(reading["decision"], "benign")
        self.assertNotIn("summary", reading)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            live_flow.score_window(state, body, signature, secret, model, reading, now)
        for update in ({"image_id": "another-image"}, {"route": "/other"}, {"policy_sha256": "other-policy"},
                       {"issued_at": (now - timedelta(seconds=20)).isoformat()},
                       {"issued_at": (now + timedelta(seconds=1)).isoformat()}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                body, signature = ddos_flow.sign_summary(event | update, secret)
                live_flow.score_window(state, body, signature, secret, model, None, now)

    def test_gate_fails_open_for_monitor_mode_outage_and_expiry(self):
        now = datetime.now(timezone.utc)
        self.assertEqual(proxy.gate_decision("GET", proxy.TARGET, None, None, True, now)[0], False)
        self.assertEqual(proxy.gate_decision("GET", proxy.TARGET, {}, None, False, now)[0], False)
        with tempfile.TemporaryDirectory() as directory:
            config = {"model_cutoff": 0.8}
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            import hashlib
            config_sha = hashlib.sha256(config_path.read_bytes()).hexdigest()
            model_sha = "a" * 64
            entry = {"model_version": "synthetic-test-model", "model_sha256": model_sha,
                     "config_sha256": config_sha}
            gate = {"mode": "active", "approval_id": "fixture-approval",
                    "service_id": proxy.SERVICE_ID, "route": proxy.TARGET, "method": "GET",
                    "model_sha256": model_sha, "config_sha256": config_sha,
                    "threshold": 0.8, "expiry_seconds": 600,
                    "expires_at": (now + timedelta(minutes=1)).isoformat()}
            latest = {"service_id": proxy.SERVICE_ID, "route": proxy.TARGET,
                      "model_version": "synthetic-test-model", "model_sha256": model_sha,
                      "config_sha256": config_sha, "threshold": 0.8,
                      "decision": "alert", "timestamp": now.isoformat()}
            with (patch.object(proxy, "FROZEN", Path(directory)),
                  patch.object(proxy, "APPROVAL_ID", "fixture-approval"),
                  patch.object(proxy, "APPROVED_CONFIG_SHA256", config_sha),
                  patch.object(proxy, "runtime_entry", return_value=entry)):
                self.assertEqual(proxy.gate_decision("GET", proxy.TARGET, gate, latest, True, now)[0], True)
                expired = {**gate, "expires_at": (now - timedelta(seconds=1)).isoformat()}
                self.assertEqual(proxy.gate_decision("GET", proxy.TARGET, expired, latest, True, now)[0], False)
                mismatched = {**latest, "config_sha256": "f" * 64}
                self.assertEqual(proxy.gate_decision("GET", proxy.TARGET, gate, mismatched, True, now)[0], False)


if __name__ == "__main__":
    unittest.main()
