import copy
import json
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from scripts import sbom_monitor


def deployment(*, deployment_id="deployment-a", image="sha256:" + "a" * 64,
               sbom="b" * 64, registered="2026-12-04T08:00:00+00:00", defensive="passed"):
    return {"schema_version": "capstone-sbom-deployment/v1", "deployment_id": deployment_id,
            "repository_id": "local:fixture", "source_revision": "revision-a",
            "release_digest": "release-a", "image_manifest_digest": image,
            "sbom_sha256": sbom, "registered_at_utc": registered,
            "project": "secure-staging",
            "state_at_verification": "running", "health_check": "passed",
            "defensive_test": defensive, "grype_version": "0.121.3",
            "max_grype_db_age_hours": 168}


def scan(deployment_record, matches=(), *, source="grype", result="passed", scan_id="scan-a"):
    return {"schema_version": "capstone-sbom-scan/v1", "scan_id": scan_id,
            "source": source, "result": result, "scan_time_utc": "2026-12-04T08:01:00+00:00",
            "deployment_id": deployment_record["deployment_id"],
            "image_manifest_digest": deployment_record["image_manifest_digest"],
            "sbom_sha256": deployment_record["sbom_sha256"],
            "release_digest": deployment_record["release_digest"],
            "scanner": {"version": "0.121.3"},
            "advisory_database": {"valid": True, "age_hours": 2},
            "matches": list(matches)}


def pt_bac_retest(deployment_record, results=None):
    results = results or {"alice_own": 200, "alice_other": 403,
                          "bob_own": 200, "bob_other": 403}
    return {"schema_version": "express-approved-replacement-post-stage-retest/v1",
            "project": deployment_record["project"], "health_exit_code": 0,
            "health_output": json.dumps({"status": 200, "body": json.dumps({"ready": True})}),
            "pt_bac_script_sha256": "c" * 64, "pt_bac_exit_code": 0,
            "pt_bac_output": json.dumps({"finding_id": "PT-BAC-001", "passed": True,
                                          "results": results}),
            "pt_bac_runner_image_id": deployment_record["image_manifest_digest"],
            "pt_bac_runner_network_mode": "none"}


class SBOMMonitorTests(unittest.TestCase):
    def test_scan_holds_when_release_does_not_pin_grype(self):
        with tempfile.TemporaryDirectory() as temporary:
            sbom_path = Path(temporary) / "bom.json"
            sbom_path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": []}), encoding="utf-8")
            app = {**deployment(), "sbom_sha256": sbom_monitor.sha256_file(sbom_path),
                   "sbom_path": str(sbom_path), "grype_version": None}
            database = {"valid": True, "built": datetime.now(timezone.utc).isoformat(),
                        "schemaVersion": "v6.1.10"}
            results = [
                subprocess.CompletedProcess([], 0, "Version: 0.121.3\n", ""),
                subprocess.CompletedProcess([], 0, json.dumps(database), ""),
            ]
            with patch.object(sbom_monitor, "run_tool", side_effect=results) as run_tool:
                report = sbom_monitor.collect_scan(app, sbom_path)
        self.assertEqual(report["result"], "held")
        self.assertIn("release record does not pin a Grype version", report["reasons"])
        self.assertEqual(run_tool.call_count, 2)

    def test_deployment_registration_binds_release_approval_stage_and_sbom(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sbom_path = root / "candidate.cdx.json"
            sbom = {"bomFormat": "CycloneDX", "components": [{
                "name": "django", "version": "5.2.0", "purl": "pkg:pypi/django@5.2.0"}]}
            sbom_path.write_text(json.dumps(sbom), encoding="utf-8")
            digest = sbom_monitor.sha256_file(sbom_path)
            manifest = "sha256:" + "a" * 64
            release = {"schema_version": "secure-ci-release/v1", "decision": "eligible",
                       "repository_id": "local:fixture", "source_revision": "revision-a",
                       "image": {"manifest_digest": manifest},
                       "evidence": {"sbom": {"format": "CycloneDX JSON", "sha256": digest}},
                       "tools": {"grype": "0.121.3"},
                       "advisory_database": {"max_age_hours": 168}}
            release["release_digest"] = sbom_monitor.canonical_release_digest(release)
            approval = {"schema_version": "secure-ci-promotion-approval/v1", "decision": "approve",
                        "approved_by": "Fixture owner", "approved_at_utc": "2026-12-04T08:00:00Z",
                        "repository_id": "local:fixture", "source_revision": "revision-a",
                        "release_digest": release["release_digest"],
                        "image_manifest_digest": manifest, "simulation": False}
            stage = {"schema_version": "secure-ci-staging/v1", "state": "running",
                     "repository_id": "local:fixture", "source_revision": "revision-a",
                     "project": "secure-staging",
                     "release_digest": release["release_digest"],
                     "image_manifest_digest": manifest, "expected_image_manifest_digest": manifest,
                     "running_image_manifest_digest": manifest, "health_check": "passed",
                     "defensive_test": "passed"}
            paths = [root / name for name in ("release.json", "approval.json", "stage.json")]
            for path, value in zip(paths, (release, approval, stage)):
                path.write_text(json.dumps(value), encoding="utf-8")
            record = sbom_monitor.make_deployment(*paths, sbom_path)
            self.assertEqual(record["image_manifest_digest"], manifest)
            self.assertEqual(record["sbom_sha256"], digest)
            stage["running_image_manifest_digest"] = "sha256:" + "b" * 64
            paths[2].write_text(json.dumps(stage), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "staging record"):
                sbom_monitor.make_deployment(*paths, sbom_path)

    def test_scanner_matches_group_by_advisory_and_repeat_scans_update_one_finding(self):
        payload = {"matches": [
            {"vulnerability": {"id": "CVE-2026-0001", "severity": "High", "fix": {"versions": ["2.0"]}},
             "artifact": {"name": "demo", "version": "1.0", "type": "python",
                          "purl": "pkg:pypi/demo@1.0"}},
            {"vulnerability": {"id": "CVE-2026-0001", "severity": "High", "fix": {"versions": ["2.0"]}},
             "artifact": {"name": "demo-bin", "version": "1.0", "type": "python",
                          "purl": "pkg:pypi/demo-bin@1.0"}},
        ]}
        normalized = sbom_monitor.normalize_matches(payload)
        self.assertEqual(len(normalized), 1)
        self.assertEqual(len(normalized[0]["components"]), 2)
        app = deployment()
        state = sbom_monitor.empty_state()
        opened, updated = sbom_monitor.apply_observation(state, app, scan(app, normalized))
        key = sbom_monitor.finding_id(app["deployment_id"], "CVE-2026-0001")
        first_seen = state["findings"][key]["first_seen_utc"]
        self.assertEqual(opened, [key])
        self.assertEqual(updated, [])
        repeated = scan(app, normalized, scan_id="scan-b")
        repeated["scan_time_utc"] = "2026-12-04T08:05:00+00:00"
        opened, updated = sbom_monitor.apply_observation(state, app, repeated)
        self.assertEqual(opened, [])
        self.assertEqual(updated, [key])
        self.assertEqual(state["findings"][key]["first_seen_utc"], first_seen)
        self.assertEqual(state["findings"][key]["observations"], 2)

    def test_held_or_unlabeled_observations_leave_state_unchanged(self):
        app = deployment()
        state = sbom_monitor.empty_state()
        before = copy.deepcopy(state)
        with self.assertRaisesRegex(ValueError, "observation"):
            sbom_monitor.apply_observation(state, app, scan(app, result="held"))
        self.assertEqual(state, before)
        with self.assertRaisesRegex(ValueError, "observation"):
            sbom_monitor.apply_observation(state, app, scan(app, source="unknown"))
        self.assertEqual(state, before)

    def test_closure_needs_a_new_tested_image_and_fresh_real_scan_then_retries_safely(self):
        app = deployment()
        match = {"advisory_id": "CVE-2026-0001", "severity": "High", "components": []}
        state = sbom_monitor.empty_state()
        sbom_monitor.apply_observation(state, app, scan(app, [match]))
        key = sbom_monitor.finding_id(app["deployment_id"], match["advisory_id"])
        replacement = deployment(deployment_id="deployment-b", image="sha256:" + "b" * 64,
                                 sbom="c" * 64, registered="2026-12-04T08:02:00+00:00")
        valid_retest = pt_bac_retest(replacement)
        before = copy.deepcopy(state)
        with self.assertRaisesRegex(ValueError, "new image"):
            sbom_monitor.close_finding(state, key, app, scan(app), "2026-12-04T08:03:00+00:00", valid_retest)
        self.assertEqual(state, before)
        with self.assertRaisesRegex(ValueError, "independent PT-BAC-001 retest is required"):
            sbom_monitor.close_finding(state, key, replacement, scan(replacement),
                                       "2026-12-04T08:03:00+00:00")
        self.assertEqual(state, before)
        wrong_image_retest = {**valid_retest, "pt_bac_runner_image_id": app["image_manifest_digest"]}
        with self.assertRaisesRegex(ValueError, "does not pass for the verified replacement image"):
            sbom_monitor.close_finding(state, key, replacement, scan(replacement),
                                       "2026-12-04T08:03:00+00:00", wrong_image_retest)
        self.assertEqual(state, before)
        failed_test = {**replacement, "defensive_test": "failed"}
        with self.assertRaisesRegex(ValueError, "replacement"):
            sbom_monitor.close_finding(state, key, failed_test, scan(failed_test),
                                       "2026-12-04T08:03:00+00:00", valid_retest)
        self.assertEqual(state, before)
        replay = scan(replacement, source="redacted_replay", result="replayed")
        with self.assertRaisesRegex(ValueError, "fresh Grype"):
            sbom_monitor.close_finding(state, key, replacement, replay,
                                       "2026-12-04T08:03:00+00:00", valid_retest)
        self.assertEqual(state, before)
        report = scan(replacement)
        report["scan_time_utc"] = "2026-12-04T08:03:00+00:00"
        closure = sbom_monitor.close_finding(state, key, replacement, report,
                                             "2026-12-04T08:03:00+00:00", valid_retest)
        self.assertEqual(closure["result"], "closed")
        self.assertEqual(state["findings"][key]["status"], "closed")
        self.assertEqual(state["findings"][key]["closure_retest_sha256"], closure["retest_sha256"])
        repeated = sbom_monitor.close_finding(state, key, replacement, report,
                                              "2026-12-04T08:04:00+00:00", valid_retest)
        self.assertEqual(repeated["result"], "already_closed")

    def test_pt_bac_retest_binds_django_manual_evidence_to_the_same_project_and_image(self):
        replacement = deployment(deployment_id="django-replacement", image="sha256:" + "d" * 64)
        evidence = {"schema_version": "capstone-manual-independent-finding-retest/v1",
                    "finding_id": "PT-BAC-001", "project": replacement["project"],
                    "running_image_id": replacement["image_manifest_digest"],
                    "expected_manifest": replacement["image_manifest_digest"], "exit_code": 0,
                    "script_sha256": "d" * 64,
                    "passed": True,
                    "results": {"alice_own": 200, "alice_other": 403,
                                "bob_own": 200, "bob_other": 403}}
        self.assertTrue(sbom_monitor.verify_pt_bac_retest(evidence, replacement)["passed"])
        evidence["project"] = "other-project"
        with self.assertRaisesRegex(ValueError, "does not pass for the verified replacement image"):
            sbom_monitor.verify_pt_bac_retest(evidence, replacement)

    def test_redacted_replay_is_labeled_and_bound_to_a_real_sbom_component(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "bom.json"
            purl = "pkg:pypi/demo@1.0"
            path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"purl": purl}]}), encoding="utf-8")
            app = {**deployment(sbom=sbom_monitor.sha256_file(path)), "sbom_path": str(path)}
            replay_path = Path(temporary) / "replay.json"
            replay_path.write_text(json.dumps({
                "schema_version": "capstone-sbom-redacted-advisory-replay/v1",
                "advisory_id": "CVE-2026-0001", "severity": "High", "reason": "synthetic replay",
                "component": {"name": "demo", "version": "1.0", "purl": purl, "type": "python"},
            }), encoding="utf-8")
            report = sbom_monitor.replay_report(app, path, replay_path)
            self.assertEqual(report["source"], "redacted_replay")
            self.assertEqual(report["result"], "replayed")
            self.assertEqual(report["matches"][0]["advisory_id"], "CVE-2026-0001")
            replay = json.loads(replay_path.read_text(encoding="utf-8"))
            replay["component"]["purl"] = "pkg:pypi/unrelated@1.0"
            replay_path.write_text(json.dumps(replay), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "component in the registered SBOM"):
                sbom_monitor.replay_report(app, path, replay_path)

    def test_database_freshness_rejects_invalid_stale_and_future_snapshots(self):
        now = datetime.now(timezone.utc)
        fresh = (now - timedelta(hours=1)).isoformat()
        metadata, reasons = sbom_monitor.database_metadata(
            {"valid": True, "built": fresh, "schemaVersion": "v6.1.10"}, now, 168)
        self.assertEqual(reasons, [])
        self.assertEqual(metadata["schema"], 6)
        stale, reasons = sbom_monitor.database_metadata(
            {"valid": True, "built": (now - timedelta(hours=169)).isoformat(), "schemaVersion": "v6.1.10"}, now, 168)
        self.assertIn("advisory database is outside the freshness window", reasons)
        self.assertEqual(stale["age_hours"], 169.0)
        _, reasons = sbom_monitor.database_metadata(
            {"valid": False, "built": (now + timedelta(hours=1)).isoformat(), "schemaVersion": "v6.1.10"}, now, 168)
        self.assertIn("advisory database is not valid", reasons)
        self.assertIn("advisory database is outside the freshness window", reasons)


if __name__ == "__main__":
    unittest.main()
