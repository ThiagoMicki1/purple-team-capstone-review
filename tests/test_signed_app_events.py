"""Verify signed, scoped app-policy events use the existing incident store."""

import hashlib
import hmac
import http.client
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "lab" / "checks"))
sys.path.insert(0, str(ROOT / "lab" / "protection"))
try:
    import fcntl
except ModuleNotFoundError:
    import types
    sys.modules["fcntl"] = types.SimpleNamespace(LOCK_EX=0, flock=lambda *_args: None)

import ids


SECRET = "phase-two-isolated-event-secret-at-least-32-bytes"


def signed_event(**changes):
    event = {
        "app_id": "test-app", "environment": "isolated-test", "category": "path_traversal",
        "route": "/ftp/:file", "operation": "file.read", "finding_id": "PT-PATH-TRAVERSAL-001",
        "source_revision": "a" * 40, "decision": "deny", "rule_version": "juice-shop-policy-v1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    event.update(changes)
    body = json.dumps(event, separators=(",", ":")).encode()
    signature = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    return body, signature


class SignedAppEventTests(unittest.TestCase):
    def test_fixed_route_serves_frozen_detector_in_monitor_mode(self):
        with (patch.dict(os.environ, {"PURPLE_TEAM_IDS_ROUTES": '["/health"]',
                                     "PURPLE_TEAM_HTTP_MODEL": "shared"}),
              patch.object(ids, "ScoringServer") as server_factory):
            ids.main("serve", [])

        server = server_factory.return_value.__enter__.return_value
        self.assertEqual(server.routes, {"/health"})
        self.assertFalse(server.inert)
        self.assertTrue(server.detector.contract["model_version"])
        server.serve_forever.assert_called_once_with()

    def test_valid_event_creates_one_redacted_incident_and_deduplicates_repeats(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "ids" / "incidents.json"
            state.parent.mkdir()
            emitted = []
            with (patch.object(ids, "STATE", state), patch.object(ids, "APP_ID", "test-app"),
                  patch.object(ids, "ENVIRONMENT", "isolated-test"), patch.object(ids, "emit", side_effect=emitted.append)):
                server = ids.ScoringServer(("127.0.0.1", 0), ids.ScoringHandler)
                server.app_event_secret = SECRET
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    body, signature = signed_event()
                    for _ in range(2):
                        connection = http.client.HTTPConnection(*server.server_address, timeout=3)
                        try:
                            connection.request("POST", "/app-event", body,
                                               {"Content-Type": "application/json", "X-Purple-Signature": signature})
                            response = connection.getresponse()
                            self.assertEqual(response.status, 204)
                            response.read()
                        finally:
                            connection.close()
                    incidents = json.loads(state.read_text())
                    self.assertEqual(len(incidents), 1)
                    incident = next(iter(incidents.values()))
                    self.assertEqual(incident["occurrences"], 2)
                    self.assertEqual(incident["evidence"]["source"], "trusted_app_event")
                    self.assertEqual(incident["evidence"]["enforcement_outcome"], "app_denied")
                    self.assertNotIn("filename", incident["evidence"])
                    self.assertNotIn("basket_id", incident["evidence"])
                    self.assertEqual(len(emitted), 2)
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=3)

    def test_forged_stale_and_wrong_scope_events_do_not_create_incidents(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "ids" / "incidents.json"
            state.parent.mkdir()
            with (patch.object(ids, "STATE", state), patch.object(ids, "APP_ID", "test-app"),
                  patch.object(ids, "ENVIRONMENT", "isolated-test")):
                server = ids.ScoringServer(("127.0.0.1", 0), ids.ScoringHandler)
                server.app_event_secret = SECRET
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    body, signature = signed_event()
                    requests = [
                        (body, "0" * 64, 403),
                        signed_event(timestamp=(datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()) + (400,),
                        signed_event(app_id="other-app") + (400,),
                    ]
                    for payload, signed, expected in requests:
                        connection = http.client.HTTPConnection(*server.server_address, timeout=3)
                        try:
                            connection.request("POST", "/app-event", payload,
                                               {"Content-Type": "application/json", "X-Purple-Signature": signed})
                            response = connection.getresponse()
                            self.assertEqual(response.status, expected)
                            response.read()
                        finally:
                            connection.close()
                    self.assertFalse(state.exists())
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=3)

    def test_events_keep_the_approved_scope_and_revision_without_raw_data(self):
        specs = [
            {
                "category": "csrf", "route": "/profile", "operation": "profile.update",
                "finding_id": "PT-CSRF-001", "rule_version": "juice-shop-policy-v2",
            },
            {
                "category": "csrf", "route": "/profile/image/file", "operation": "profile.image_file_upload",
                "finding_id": "PT-CSRF-002", "rule_version": "juice-shop-policy-v3",
            },
            {
                "category": "csrf", "route": "/profile/image/url", "operation": "profile.image_url_upload",
                "finding_id": "PT-CSRF-003", "rule_version": "juice-shop-policy-v3",
            },
            {
                "category": "csrf", "route": "/dataerasure", "operation": "privacy.erase_request",
                "finding_id": "PT-CSRF-004", "rule_version": "juice-shop-policy-v3",
            },
            {
                "category": "os_command_injection", "route": "/process-adapter/catalog",
                "operation": "catalog.lookup", "finding_id": "PT-OS-COMMAND-INJECTION-001",
                "rule_version": "process-adapter-policy-v1",
            },
            {
                "category": "ssrf", "route": "/profile/image/url",
                "operation": "profile.image_url_fetch", "finding_id": "PT-SSRF-001",
                "rule_version": "juice-shop-policy-v1",
            },
            {
                "category": "unsafe_file_upload", "route": "/rest/memories",
                "operation": "memory.image_upload", "finding_id": "PT-UPLOAD-001",
                "rule_version": "juice-shop-policy-v1",
            },
            {
                "category": "unsafe_file_upload", "route": "/profile/image/file",
                "operation": "profile.image_file_upload", "finding_id": "PT-UPLOAD-002",
                "rule_version": "juice-shop-policy-v1",
            },
            {
                "category": "unsafe_file_upload", "route": "/file-upload",
                "operation": "legacy.upload_reject", "finding_id": "PT-UPLOAD-003",
                "rule_version": "juice-shop-policy-v1",
            },
            {
                "category": "login_abuse", "route": "/rest/user/login",
                "operation": "auth.login_rate_limit", "finding_id": "PT-LOGIN-RATE-001",
                "rule_version": "juice-shop-policy-v1",
            },
            {
                "category": "unsafe_deserialization", "route": "/file-upload",
                "operation": "deserialize.reject", "finding_id": "PT-UNSAFE-DESERIALIZATION-001",
                "rule_version": "juice-shop-policy-v2",
            },
        ]
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "ids" / "incidents.json"
            state.parent.mkdir()
            emitted = []
            with (patch.object(ids, "STATE", state), patch.object(ids, "APP_ID", "test-app"),
                  patch.object(ids, "ENVIRONMENT", "isolated-test"),
                  patch.object(ids, "emit", side_effect=emitted.append),
                  patch.dict(os.environ, {"PURPLE_TEAM_SOURCE_REVISION": "b" * 40})):
                server = ids.ScoringServer(("127.0.0.1", 0), ids.ScoringHandler)
                server.app_event_secret = SECRET
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    for spec in specs:
                        invalid_body, invalid_signature = signed_event(
                            **spec, source_revision="a" * 40)
                        connection = http.client.HTTPConnection(*server.server_address, timeout=3)
                        try:
                            connection.request("POST", "/app-event", invalid_body,
                                               {"Content-Type": "application/json",
                                                "X-Purple-Signature": invalid_signature})
                            response = connection.getresponse()
                            self.assertEqual(response.status, 400)
                            response.read()
                        finally:
                            connection.close()

                        body, signature = signed_event(
                            **spec, source_revision="b" * 40)
                        connection = http.client.HTTPConnection(*server.server_address, timeout=3)
                        try:
                            connection.request("POST", "/app-event", body,
                                               {"Content-Type": "application/json", "X-Purple-Signature": signature})
                            response = connection.getresponse()
                            self.assertEqual(response.status, 204)
                            response.read()
                        finally:
                            connection.close()

                    incidents = json.loads(state.read_text())
                    self.assertEqual(len(incidents), len(specs))
                    records = [incident["evidence"] for incident in incidents.values()]
                    self.assertEqual({record["categories"][0] for record in records},
                                     {spec["category"] for spec in specs})
                    self.assertTrue(all(record["source_revision"] == "b" * 40 for record in records))
                    self.assertTrue(all(not {"origin", "referer", "username", "filename", "image_url", "payload",
                                             "command", "target"} & record.keys()
                                        for record in records))
                    self.assertEqual(len(emitted), len(specs))
                finally:
                    server.shutdown()
                    server.server_close()
                    thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
