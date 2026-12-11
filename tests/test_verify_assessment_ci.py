import unittest

from scripts.verify_assessment_ci import validate_ci_report


def report_for(app="express"):
    ids = {
        "express": ["PT-BAC-001-check", "health-check", "image-source-binding",
                    "installed-image-identity", "installed-image-source-binding",
                    "read-only-snapshot", "assessment-image-cleanup", "compose-config"],
        "django": ["PT-BAC-001-check", "image-source-binding", "installed-image-identity",
                   "installed-image-source-binding", "read-only-snapshot",
                   "assessment-image-cleanup", "compose-config"],
    }[app]
    checks = [
        {"id": check_id, "app": app, "source_revision": "revision-1",
         "source_snapshot_sha256": "source-hash", "category": "reviewed_app_defensive_check",
         "result": "successful_check", "severity": "info", "affected_location": "fixture",
         "evidence_source": "local", "suggested_remediation": "review"}
        for check_id in ids
    ]
    checks.extend([
        {"id": "static-1", "app": app, "source_revision": "revision-1",
         "source_snapshot_sha256": "source-hash", "category": "static_source_analysis",
         "result": "scanner_candidate", "severity": "low", "affected_location": "fixture:1",
         "evidence_source": "local", "suggested_remediation": "review"},
        {"id": "secret-scan", "app": app, "source_revision": "revision-1",
         "source_snapshot_sha256": "source-hash", "category": "configuration_and_secrets",
         "result": "successful_check", "severity": "info", "affected_location": "fixture",
         "evidence_source": "local", "suggested_remediation": "review"},
        {"id": "image-advisory-scan", "app": app, "source_revision": "revision-1",
         "source_snapshot_sha256": "source-hash", "category": "dependency_and_image_advisory",
         "result": "not_run", "severity": "unrated", "affected_location": "fixture",
         "evidence_source": "database unavailable", "suggested_remediation": "retry"},
    ])
    counts = {status: sum(row["result"] == status for row in checks)
              for status in ("scanner_candidate", "confirmed_finding", "successful_check", "not_run")}
    return {
        "schema_version": "purple-team-assessment/v2", "app": app,
        "repository_revision": "revision-1", "source_snapshot_sha256": "source-hash",
        "checks": checks, "result_counts": counts,
        "redaction": {"raw_source_lines": False, "raw_secrets": False, "credentials": False,
                      "request_values": False},
        "source_and_traffic_configuration_unchanged": True,
        "installed_image": {"expected_id": "sha256:" + "b" * 64, "actual_id": "sha256:" + "b" * 64,
                             "identity_matches": True, "embedded_source_matches_workspace": True},
        "assessment_image": {"id": "sha256:" + "a" * 64, "base_id": "sha256:" + "c" * 64,
                             "expected_base_id": "sha256:" + "c" * 64, "base_identity_matches": True,
                             "source_files_match_workspace": True, "removed": True,
                             "build_context_removed": True, "build_exit_code": 0},
        "tool_availability": {"semgrep": True, "detect-secrets": True},
    }


class AssessmentCIGateTests(unittest.TestCase):
    def test_candidates_and_explicit_optional_not_run_do_not_hide_or_fail(self):
        summary = validate_ci_report(report_for(), "revision-1")
        self.assertEqual(summary["scanner_candidate_count"], 1)
        self.assertEqual(summary["not_run_ids"], ["image-advisory-scan"])

    def test_wrong_revision_fails(self):
        with self.assertRaisesRegex(ValueError, "checkout revision"):
            validate_ci_report(report_for(), "revision-2")

    def test_failed_required_check_fails(self):
        report = report_for("django")
        report["checks"][0]["result"] = "scanner_candidate"
        report["result_counts"]["successful_check"] -= 1
        report["result_counts"]["scanner_candidate"] += 1
        with self.assertRaisesRegex(ValueError, "required assessment or app regression"):
            validate_ci_report(report, "revision-1")

    def test_confirmed_finding_fails_ci(self):
        report = report_for()
        report["checks"][-2]["result"] = "confirmed_finding"
        report["result_counts"]["successful_check"] -= 1
        report["result_counts"]["confirmed_finding"] += 1
        with self.assertRaisesRegex(ValueError, "confirmed finding"):
            validate_ci_report(report, "revision-1")

    def test_unexpected_not_run_check_fails_ci(self):
        report = report_for()
        report["checks"].append({
            "id": "new-required-check", "app": "express", "source_revision": "revision-1",
            "source_snapshot_sha256": "source-hash", "category": "configuration",
            "result": "not_run", "severity": "unrated", "affected_location": "fixture",
            "evidence_source": "unavailable", "suggested_remediation": "retry",
        })
        report["result_counts"]["not_run"] += 1
        with self.assertRaisesRegex(ValueError, "required assessment check did not run"):
            validate_ci_report(report, "revision-1")


if __name__ == "__main__":
    unittest.main()
