"""Read-only HTTP input discovery checks for the Compose installer."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "lab" / "protection"))

from input_discovery import DiscoveryError, build_approved_config, discover_inputs
from input_profiles import ProfileError, parse_config


class InputDiscoveryTest(unittest.TestCase):
    def test_reviewed_manifests_are_deterministic_and_read_only(self):
        expected = {
            "method": "POST", "route": "/lookup", "field": "q", "input_type": "form",
            "discovery_source": "route_manifest:routes/0/fields/0",
            "approval_required": True, "approval_status": "pending",
            "detector_compatibility": "unverified",
            "coverage_gaps": [
                "app-to-scorer value parity is not tested by static discovery",
                "runtime decoding, repeated or missing fields, content type, and length limits are unverified",
            ],
        }
        reports = []
        for manifest in (ROOT / "tests" / "fixtures" / "input-discovery" / "routes.json",
                         ROOT / "tests" / "compose-onboarding" / "django" / "discovery-routes.json"):
            app_root = manifest.parent
            before = hashlib.sha256(manifest.read_bytes()).hexdigest()
            report = discover_inputs(app_root, routes_manifest=manifest.name)
            repeated = discover_inputs(app_root, routes_manifest=manifest.name)
            self.assertEqual(report, repeated)
            self.assertEqual(report["profiles"], [expected])
            self.assertTrue(report["proposal_only"])
            self.assertFalse(report["installable_as_monitoring_config"])
            self.assertFalse(report["active_configuration_changed"])
            self.assertFalse(report["traffic_sent"])
            self.assertFalse(report["sample_values_stored"])
            self.assertEqual(before, hashlib.sha256(manifest.read_bytes()).hexdigest())
            with self.assertRaises(ProfileError):
                parse_config(json.dumps(report))
            reports.append(report["profiles"])
        self.assertEqual(reports[0], reports[1])

    def test_installer_cli_returns_same_proposals_without_installing(self):
        app_root = ROOT / "tests" / "fixtures" / "input-discovery"
        command = [sys.executable, "-B", str(ROOT / "scripts" / "onboard_compose.py"),
                   "discover-inputs", "--project-root", str(app_root),
                   "--routes-manifest", "routes.json"]
        first = subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True)
        second = subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True)
        self.assertEqual(first.stdout, second.stdout)
        report = json.loads(first.stdout)
        self.assertEqual(report["profiles"][0]["field"], "q")
        self.assertFalse((app_root / ".purple-team").exists())

    def test_approved_proposal_generates_only_matching_runtime_profile(self):
        app_root = ROOT / "tests" / "fixtures" / "input-discovery"
        report = discover_inputs(app_root, routes_manifest="routes.json")
        proposal_hash = hashlib.sha256(json.dumps(report).encode()).hexdigest()
        approval = {
            "schema_version": 1,
            "proposal_sha256": proposal_hash,
            "approved_profiles": [{
                "id": "form_search_sqli", "method": "POST", "route": "/lookup",
                "field": "q", "input_type": "form", "detector": "sqli", "max_bytes": 2048,
            }],
        }
        config = build_approved_config(report, approval, proposal_hash)
        self.assertEqual(config, {"schema_version": 1,
                                  "profiles": approval["approved_profiles"]})
        self.assertEqual(set(config["profiles"][0]), {
            "id", "method", "route", "field", "input_type", "detector", "max_bytes"})
        with self.assertRaisesRegex(DiscoveryError, "does not match"):
            build_approved_config(report, approval, "0" * 64)
        invalid = dict(approval, approved_profiles=[dict(approval["approved_profiles"][0], field="unlisted")])
        with self.assertRaisesRegex(DiscoveryError, "match exactly one"):
            build_approved_config(report, invalid, proposal_hash)
        sensitive_report = json.loads(json.dumps(report))
        sensitive_report["profiles"][0]["field"] = "credentials"
        sensitive = dict(approval, approved_profiles=[dict(approval["approved_profiles"][0],
                                                              field="credentials")])
        with self.assertRaisesRegex(DiscoveryError, "Sensitive"):
            build_approved_config(sensitive_report, sensitive, proposal_hash)

    def test_openapi_scoped_local_refs_sensitive_fields_and_unsupported_shapes(self):
        root = ROOT / "tests" / "fixtures" / "input-discovery"
        report = discover_inputs(root, openapi="sample-openapi.yaml", route_scope=[
            "/items/{item_id}", "/search", "/submit", "/private"])
        self.assertEqual(sorted((row["field"], row["input_type"]) for row in report["profiles"]),
                         sorted([("item_id", "path"), ("title", "json"),
                                 ("q", "query"), ("sku", "form")]))
        self.assertNotIn("/unscoped", json.dumps(report))
        self.assertNotIn("DO_NOT_COPY_THIS_VALUE", json.dumps(report))
        self.assertNotIn("ALSO_DO_NOT_COPY", json.dumps(report))
        self.assertTrue(any(row["field"] == "credentials" for row in report["excluded_fields"]))
        self.assertTrue(any(row["field"] == "email" for row in report["excluded_fields"]))
        self.assertTrue(any(row["field"] == "note" for row in report["excluded_fields"]))
        self.assertTrue(any(row["field"] == "Authorization" for row in report["excluded_fields"]))
        self.assertTrue(any(row["field"] == "session" for row in report["excluded_fields"]))
        reasons = [row["reason"] for row in report["unsupported_shapes"]]
        self.assertTrue(any("repeated" in reason for reason in reasons))
        self.assertTrue(any(row.get("input_type") == "multipart/form-data"
                            for row in report["unsupported_shapes"]))
        self.assertTrue(any("unresolved" in reason for reason in reasons))
        self.assertEqual(report["ambiguities"][0]["route"], "/search")

    def test_route_manifest_rejects_duplicate_routes_and_project_escape(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as outside:
            root = Path(temp)
            (root / "bad.json").write_text(json.dumps({"schema_version": 1, "routes": [
                {"method": "POST", "route": "/lookup", "fields": []},
                {"method": "POST", "route": "/lookup", "fields": []},
            ]}), encoding="utf-8")
            (root / "duplicate.json").write_text('{"schema_version":1,"schema_version":1,"routes":[]}',
                                                  encoding="utf-8")
            (root / "duplicate.yaml").write_text("schema_version: 1\nschema_version: 1\nroutes: []\n",
                                                  encoding="utf-8")
            (Path(outside) / "manifest.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(DiscoveryError, "only once"):
                discover_inputs(root, routes_manifest="bad.json")
            for name in ("duplicate.json", "duplicate.yaml"):
                with self.subTest(name=name), self.assertRaisesRegex(DiscoveryError, "duplicate"):
                    discover_inputs(root, routes_manifest=name)
            with self.assertRaisesRegex(DiscoveryError, "inside the provided project"):
                discover_inputs(root, routes_manifest=Path(outside) / "manifest.json")


if __name__ == "__main__":
    unittest.main()
