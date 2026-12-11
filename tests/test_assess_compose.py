import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.assess_compose import (APPS, EXPRESS_CHECK, ROOT, digest, git_revision, normalize_secrets,
                                    normalize_semgrep, proposal_inventory, snapshot,
                                    valid_image_id, validate_report)


class AssessmentRedactionTests(unittest.TestCase):
    def test_dynamic_ci_image_ids_require_full_sha256_digests(self):
        self.assertTrue(valid_image_id("sha256:" + "a" * 64))
        self.assertFalse(valid_image_id("latest"))
        self.assertFalse(valid_image_id("sha256:" + "A" * 64))
        self.assertFalse(valid_image_id(None))

    def test_semgrep_source_snippet_is_not_reported(self):
        marker = "do-not-print-this-source-value"
        rows = normalize_semgrep({"version": "1", "results": [{
            "check_id": "purple.python.dynamic-evaluation", "path": "app.py",
            "start": {"line": 7}, "extra": {"severity": "ERROR", "lines": marker,
                                                "metadata": {"remediation": "Use a parser."}},
        }]}, app_name="django", revision="rev", source_hash="hash", image_id="img")
        self.assertNotIn(marker, repr(rows))
        self.assertEqual(rows[0]["result"], "scanner_candidate")
        self.assertEqual(rows[0]["severity"], "high")

    def test_secret_value_is_not_reported(self):
        marker = "never-log-the-secret"
        rows = normalize_secrets({"version": "1", "results": {
            "compose.yaml": [{"type": "Generic Secret", "line_number": 4, "secret": marker}]}},
            app_name="express", revision="rev", source_hash="hash", image_id="img")
        self.assertNotIn(marker, repr(rows))
        self.assertEqual(rows[0]["result"], "scanner_candidate")
        self.assertEqual(rows[0]["severity"], "unrated")

    def test_secret_candidates_have_stable_location_ids(self):
        rows = normalize_secrets({"version": "1", "results": {
            "a.py": [{"type": "Generic Secret", "line_number": 2},
                     {"type": "Generic Secret", "line_number": 9}]}},
            app_name="django", revision="rev", source_hash="hash", image_id=None)
        self.assertEqual(len({row["id"] for row in rows}), 2)

    def test_report_status_and_revision_binding_are_validated(self):
        check = {"id": "one", "app": "express", "source_revision": "rev",
                 "source_snapshot_sha256": "hash", "category": "static", "result": "successful_check",
                 "severity": "info", "affected_location": "app.mjs", "evidence_source": "local",
                 "suggested_remediation": "review"}
        report = {"schema_version": "purple-team-assessment/v2", "app": "express",
                  "repository_revision": "rev", "source_snapshot_sha256": "hash",
                  "checks": [check], "result_counts": {}, "redaction": {}}
        validate_report(report)
        check["source_revision"] = "other"
        with self.assertRaises(ValueError):
            validate_report(report)


class DefensiveTestProposalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(cls.enterClassContext(tempfile.TemporaryDirectory(dir=ROOT)))
        files = {
            "app.mjs": "if (!principal) return response.status(401)\n",
            "health.test.mjs": "// Used to identify existing test coverage.\n",
            "compose.yaml": "services:\n  defensive:\n    image: fixture:local\n",
            "discovery-routes.json": '{"schema_version": 1, "routes": []}\n',
        }
        for name, content in files.items():
            (directory / name).write_text(content, encoding="utf-8")
        cls.enterClassContext(patch.dict(APPS, {
            "express": {"source": directory.relative_to(ROOT).as_posix(), "files": list(files)},
        }))

    def make_assessment(self, app_name):
        source_hash = snapshot(APPS[app_name])["snapshot_sha256"]
        revision = git_revision()
        def check(check_id, route, observed):
            return {"id": check_id, "app": app_name, "source_revision": revision,
                    "source_snapshot_sha256": source_hash,
                    "category": "reviewed_app_defensive_check", "result": "successful_check",
                    "severity": "info", "affected_location": route, "evidence_source": "isolated fixture check",
                    "suggested_remediation": "retain the regression", "observed": observed}
        checks = [check("PT-BAC-001-check", "/rest/basket/:id",
                        {"owner": 200, "other_owner": 403, "policy": "PT-BAC-001"})]
        if app_name == "express":
            checks.append(check("health-check", "/health", {"status": "passed"}))
        return {"schema_version": "purple-team-assessment/v2", "app": app_name,
                "repository_revision": revision, "source_snapshot_sha256": source_hash,
                "assessment_tool_sha256": digest(ROOT / "scripts" / "assess_compose.py"),
                "checks": checks, "result_counts": {}, "redaction": {},
                "source_and_traffic_configuration_unchanged": True,
                "installed_image": {"actual_id": "sha256:" + "a" * 64}}

    def test_express_reports_partial_coverage_without_counting_health_as_security(self):
        proposal = proposal_inventory("express", self.make_assessment("express"),
                                      ROOT / "scripts" / "assess_compose.py")
        self.assertEqual(proposal["configured_test_suite"]["status"], "partial")
        self.assertEqual(proposal["coverage"]["verified"][0]["observed"],
                         {"owner": 200, "other_owner": 403})
        self.assertFalse(proposal["coverage"]["health_check"]["is_security_coverage"])
        self.assertEqual(proposal["proposals"][0]["expected_behavior_status"], "clear_from_current_source")
        self.assertTrue(proposal["read_only_verification"]["ci_configuration_unchanged"])
        self.assertTrue(proposal["read_only_verification"]["monitoring_configuration_unchanged"])

    def test_express_check_covers_absent_and_invalid_credentials(self):
        self.assertIn('fetch(base + "/rest/basket/own")', EXPRESS_CHECK)
        self.assertIn('authorization: "Bearer invalid"', EXPRESS_CHECK)
        self.assertIn("missingCredentials.status !== 401", EXPRESS_CHECK)
        self.assertIn("invalidCredentials.status !== 401", EXPRESS_CHECK)

    def test_authentication_control_is_verified_only_with_both_401_results(self):
        report = self.make_assessment("express")
        report["checks"][0]["observed"].update({
            "missing_credentials": 401,
            "invalid_credentials": 401,
        })
        proposal = proposal_inventory("express", report, ROOT / "scripts" / "assess_compose.py")
        self.assertEqual(proposal["proposal_status"], "coverage_verified")
        self.assertEqual(proposal["coverage"]["missing"], [])
        self.assertEqual(proposal["proposals"], [])
        auth = next(row for row in proposal["coverage"]["verified"]
                    if row["control"].startswith("Reject requests"))
        self.assertEqual(auth["observed"], {"missing_credentials": 401, "invalid_credentials": 401})

    def test_missing_auth_result_leaves_control_unverified(self):
        report = self.make_assessment("express")
        report["checks"][0]["observed"]["missing_credentials"] = 401
        proposal = proposal_inventory("express", report, ROOT / "scripts" / "assess_compose.py")
        self.assertEqual(proposal["coverage"]["missing"], ["PT-BAC-001-authentication-negative"])
        self.assertTrue(proposal["proposals"])
        self.assertFalse(any(row["control"].startswith("Reject requests")
                             for row in proposal["coverage"]["verified"]))

    def test_failed_auth_assertion_leaves_control_unverified(self):
        report = self.make_assessment("express")
        report["checks"][0]["result"] = "scanner_candidate"
        report["checks"][0]["observed"].update({
            "missing_credentials": 401,
            "invalid_credentials": 403,
        })
        proposal = proposal_inventory("express", report, ROOT / "scripts" / "assess_compose.py")
        self.assertEqual(proposal["coverage"]["missing"], ["PT-BAC-001-authentication-negative"])
        self.assertTrue(proposal["proposals"])
        self.assertFalse(any(row["control"].startswith("Reject requests")
                             for row in proposal["coverage"]["verified"]))

    def test_django_reports_no_configured_suite_but_preserves_assessment_coverage(self):
        proposal = proposal_inventory("django", self.make_assessment("django"),
                                      ROOT / "scripts" / "assess_compose.py")
        self.assertEqual(proposal["configured_test_suite"]["status"], "none")
        self.assertEqual(proposal["configured_test_suite"]["test_files"], [])
        self.assertEqual(proposal["configured_test_suite"]["assessment_security_checks"][0]["id"],
                         "PT-BAC-001-check")
        self.assertIn("/healthz", {row["route"] for row in proposal["coverage"]["unknown"]})
        self.assertEqual(proposal["assessment_findings"]["confirmed"], [])

    def test_stale_assessment_revision_is_rejected(self):
        report = self.make_assessment("express")
        report["repository_revision"] = "stale-revision"
        for check in report["checks"]:
            check["source_revision"] = "stale-revision"
        with self.assertRaisesRegex(ValueError, "checkout revision"):
            proposal_inventory("express", report, ROOT / "scripts" / "assess_compose.py")

    def test_prior_assessment_tool_can_be_reused_for_same_source_revision(self):
        report = self.make_assessment("express")
        report["assessment_tool_sha256"] = "previous-assessment-version"
        proposal = proposal_inventory("express", report, ROOT / "scripts" / "assess_compose.py")
        self.assertEqual(proposal["assessment_findings"]["confirmed"], [])
        self.assertEqual(proposal["source_snapshot_sha256"], report["source_snapshot_sha256"])

    def test_lookup_expectation_requires_owner_review_and_has_no_raw_values(self):
        proposal = proposal_inventory("django", self.make_assessment("django"),
                                      ROOT / "scripts" / "assess_compose.py")
        lookup = next(row for row in proposal["coverage"]["unknown"] if row["route"] == "/lookup")
        self.assertTrue(lookup["owner_review_required_before_assertion"])
        self.assertNotIn("accepted", repr(lookup))
        self.assertNotIn("authorization", repr(proposal))


if __name__ == "__main__":
    unittest.main()
