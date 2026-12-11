import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import live_rollout as live


class LiveRolloutTests(unittest.TestCase):
    def setUp(self):
        self.old = {"revision": "a" * 40, "image_id": "sha256:" + "1" * 64}
        self.fixed = {"revision": "b" * 40, "image_id": "sha256:" + "2" * 64}
        self.now = 100_000
        self.state = {
            "config": {"app_id": "store", "routes": [{"id": "search"}, {"id": "notes"}]},
            "config_sha256": "3" * 64, "model_version": "shared-1",
            "observed": self.old, "gates": {}, "used_approvals": {},
        }

    def evidence(self, deployment, **fields):
        return deployment | {"app_id": "store", "model_version": "shared-1",
                             "policy_sha256": "3" * 64, "issued_at": self.now} | fields

    def approve(self, profile, finding, **fields):
        pilot = self.evidence(self.old, kind="pilot", finding_state="open",
                              ordinary_traffic_pilot_passed=True, route_labels_reviewed=True,
                              eligibility_passed=True, measurements_sha256="4" * 64,
                              profile_id=profile, finding_id=finding, test_id="control") | fields
        approval = {"finding_id": finding, "profile_id": profile, "test_id": "control",
                    "pilot_sha256": "5" * 64, "approved_by": "owner",
                    "outage": "deny", "expires_at": self.now + 300}
        live.activate(self.state, approval, profile + "-approval", pilot, "5" * 64, self.old, self.now)
        return self.state["gates"][profile]

    def test_activation_requires_approved_current_evidence_and_prevents_replay(self):
        for fields in ({"issued_at": 1}, {"revision": self.fixed["revision"]},
                       {"eligibility_passed": False}, {"route_labels_reviewed": False},
                       {"finding_state": "resolved"}, {"model_version": "different"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.approve("search", "PT-SQLI", **fields)
        self.assertEqual(self.state["gates"], {})
        self.approve("search", "PT-SQLI")
        with self.assertRaisesRegex(ValueError, "already been used"):
            self.approve("search", "PT-SQLI")

    def test_retirement_proves_running_fix_and_only_changes_one_finding(self):
        gate = self.approve("search", "PT-SQLI")
        other = self.approve("notes", "PT-XSS")
        proof = self.evidence(self.fixed, kind="retest", finding_id="PT-SQLI", profile_id="search",
                              test_id="control", approval_sha256=gate["approval_sha256"],
                              tested_at=self.now, passed=True, independent_of_gate=True,
                              ordinary_control_passed=True, health_passed=True,
                              release_evidence_sha256="6" * 64)
        with self.assertRaisesRegex(ValueError, "Retirement needs"):
            live.retire(self.state, gate, proof, "7" * 64, self.fixed, self.now)
        gate.update(mode="monitor", suspended_at=self.now)
        for invalid in ({"passed": False}, {"finding_id": "PT-XSS"},
                        {"tested_at": self.now - 1}, {"image_id": self.old["image_id"]}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                live.retire(self.state, gate, proof | invalid, "7" * 64, self.fixed, self.now)
        live.retire(self.state, gate, proof, "7" * 64, self.fixed, self.now)
        self.assertEqual(gate["mode"], "retired")
        self.assertEqual(other["mode"], "active")
        live.reconcile(self.state, self.old, self.now + 10)
        self.assertEqual(gate["mode"], "active")
        self.assertNotIn("fixed", gate)
        live.reconcile(self.state, self.old, self.now + 301)
        self.assertEqual(gate["mode"], "monitor")
        self.assertEqual(other["mode"], "monitor")

    def test_gate_and_retest_require_the_correct_model_for_each_profile(self):
        self.state["model_versions"] = {"search": "shared-1", "notes": "extension-1"}
        self.approve("search", "PT-SQLI")
        with self.assertRaisesRegex(ValueError, "different approved"):
            self.approve("notes", "PT-PATH")
        gate = self.approve("notes", "PT-PATH", model_version="extension-1")
        gate.update(mode="monitor", suspended_at=self.now)
        proof = self.evidence(self.fixed, kind="retest", finding_id="PT-PATH", profile_id="notes",
                              test_id="control", approval_sha256=gate["approval_sha256"],
                              tested_at=self.now, passed=True, independent_of_gate=True,
                              ordinary_control_passed=True, health_passed=True,
                              release_evidence_sha256="6" * 64)
        with self.assertRaisesRegex(ValueError, "different approved"):
            live.retire(self.state, gate, proof, "7" * 64, self.fixed, self.now)
        live.retire(self.state, gate, proof | {"model_version": "extension-1"},
                    "7" * 64, self.fixed, self.now)
        self.assertEqual(gate["mode"], "retired")
        self.assertEqual(self.state["gates"]["search"]["mode"], "active")

    def test_ddos_approval_requires_a_separate_verified_feed_and_forward_on_outage(self):
        config = {
            "app_id": "store", "origin_container": "store-web", "origin_network": "store-origin",
            "origin_port": 8000, "evidence_key_sha256": "2" * 64, "routes": [],
            "ddos": {"path": "/search", "service_id": "edge-flow", "requests_per_second": 20,
                     "telemetry_key_sha256": "4" * 64,
                     "collector": {"interface": "eth0", "destination_ipv4": "192.0.2.8"}},
        }
        self.state["config"] = live.validate_config(config)
        self.assertEqual(self.state["config"]["ddos"]["collector"], config["ddos"]["collector"])
        with self.assertRaisesRegex(ValueError, "unicast"):
            live.validate_config(config | {"ddos": config["ddos"] | {
                "collector": {"interface": "eth0", "destination_ipv4": "224.0.0.1"},
            }})
        self.state["model_versions"] = {"ddos": "flow-1"}
        with self.assertRaisesRegex(ValueError, "separate telemetry key"):
            live.validate_config(config | {"ddos": config["ddos"] | {"telemetry_key_sha256": "2" * 64}})
        pilot = self.evidence(self.old, model_version="flow-1", kind="pilot", finding_state="open",
                              ordinary_traffic_pilot_passed=True, route_labels_reviewed=True,
                              eligibility_passed=True, measurements_sha256="4" * 64,
                              profile_id="ddos", finding_id="PT-OVERLOAD", test_id="bounded-work",
                              telemetry_verified=True, rate_limit_verified=True)
        approval = {key: pilot[key] for key in ("finding_id", "profile_id", "test_id")} | {
            "approved_by": "owner", "outage": "forward", "expires_at": self.now + 300,
            "pilot_sha256": "5" * 64,
        }
        for field in ("telemetry_verified", "rate_limit_verified"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "DDoS needs"):
                live.activate(self.state, approval, "approval", pilot | {field: False}, "5"*64,
                              self.old, self.now)
        with self.assertRaisesRegex(ValueError, "DDoS needs"):
            live.activate(self.state, approval | {"outage": "deny"}, "approval", pilot, "5"*64,
                          self.old, self.now)
        live.activate(self.state, approval, "approval", pilot, "5"*64, self.old, self.now)
        self.assertEqual(self.state["gates"]["ddos"]["mode"], "active")

    def test_evidence_signature_uses_the_preapproved_key_and_exact_bytes(self):
        with tempfile.TemporaryDirectory() as path:
            record, signature, key = (Path(path) / filename for filename in ("record", "signature", "key"))
            secret = bytes(range(32))
            key.write_bytes(secret)
            raw = json.dumps({"kind": "test"}).encode()
            record.write_bytes(raw)
            signature.write_text(hmac.new(secret, raw, hashlib.sha256).hexdigest(), encoding="ascii")
            expected = hashlib.sha256(secret).hexdigest()
            self.assertEqual(live.signed_record(record, signature, key, expected)[0], {"kind": "test"})
            with self.assertRaisesRegex(ValueError, "approved routing configuration"):
                live.signed_record(record, signature, key, "0" * 64)
            record.write_bytes(raw + b" ")
            with self.assertRaisesRegex(ValueError, "signature"):
                live.signed_record(record, signature, key, expected)

    def test_running_origin_disallows_published_ports_and_ambiguous_aliases(self):
        config = {"origin_network": "origin", "origin_container": "app"}
        app = {"Id": "app-id", "Image": self.old["image_id"], "State": {"Running": True},
               "HostConfig": {"NetworkMode": "bridge"},
               "NetworkSettings": {"Networks": {"origin": {"Aliases": ["purple-origin"]}},
                                   "Ports": {}}}
        image = {"Id": self.old["image_id"],
                 "Config": {"Labels": {"org.opencontainers.image.revision": self.old["revision"]}}}
        network = {"Internal": True, "Driver": "bridge", "Containers": {"app-id": {}}}
        with patch.object(live, "docker", side_effect=[app, network, image]):
            self.assertEqual(live.running(config), self.old)
        app["NetworkSettings"]["Ports"] = {"8000/tcp": [{"HostPort": "8000"}]}
        with patch.object(live, "docker", side_effect=[app, network]):
            with self.assertRaisesRegex(ValueError, "published ports"):
                live.running(config)
        network["Containers"]["peer"] = {}
        with patch.object(live, "docker", side_effect=[app, network, app]):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                live.running(config)
