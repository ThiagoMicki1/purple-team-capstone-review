"""Keep lifecycle transitions scoped and reject failed retests without mutation."""

import unittest

from lab.protection.finding_lifecycle import advance, new_finding


def complete_lifecycle():
    finding = new_finding("PT-BAC-001", "a" * 40, "express-owner-access-regression")
    findings = [finding]
    for action, evidence in (
        ("assess", {"evidence_sha256": "a" * 64, "source_review": True,
                     "defensive_assertion": True, "ordinary_use_control": True}),
        ("confirm", {"independent": True, "test_identity": "express-owner-access-regression",
                      "evidence_sha256": "b" * 64}),
        ("route", {"profile_id": "basket-read-owner", "signed_source_metadata": True,
                    "detector_mode": "monitor_only"}),
        ("gate", {"approval_id": "fixture-approval-001", "approval_scope": "PT-BAC-001",
                   "expires_in_seconds": 600}),
        ("fix", {"app_revision": "c" * 40, "test_identity": "express-owner-access-regression",
                 "test_passed": True}),
        ("build", {"hosted_run_id": 123456, "source_revision": "c" * 40,
                    "release_eligible": True, "release_digest": "d" * 64,
                    "image_manifest_digest": "e" * 64, "sbom_digest": "f" * 64,
                    "sbom_registered": True}),
        ("stage", {"approval_id": "fixture-approval-001", "source_revision": "c" * 40,
                    "release_digest": "d" * 64, "image_manifest_digest": "e" * 64,
                    "environment": "approved-fixture", "internal_network": True,
                    "published_ports": False, "health_passed": True,
                    "test_identity": "express-owner-access-regression"}),
        ("retest", {"approval_id": "fixture-approval-001", "source_revision": "c" * 40,
                    "image_manifest_digest": "e" * 64,
                    "test_identity": "express-owner-access-regression",
                    "independent_of_gate": True, "gate_mode": "manual", "passed": True}),
        ("retire", {"approval_id": "fixture-approval-001", "finding_scope": "PT-BAC-001",
                    "manual_disable": True}),
        ("monitor", {"image_manifest_digest": "e" * 64, "redacted": True,
                      "raw_values_saved": False, "sbom_rescan_registered": True,
                      "duplicate_finding_count": 0}),
    ):
        finding = advance(finding, action, evidence)
        findings.append(finding)
    return findings


class FindingLifecycleTests(unittest.TestCase):
    def test_full_chain_keeps_scope_revision_approval_image_and_test_identity(self):
        history = complete_lifecycle()
        finding = history[-1]
        self.assertEqual(finding["phase"], "monitoring")
        self.assertEqual(finding["finding_state"], "resolved")
        self.assertEqual(finding["gate_mode"], "retired")
        self.assertEqual(finding["history"][-1]["image_manifest_digest"], "e" * 64)

    def test_failed_or_stale_retest_preserves_the_open_finding(self):
        staged = complete_lifecycle()[7]
        with self.assertRaises(ValueError):
            advance(staged, "retest", {"approval_id": "fixture-approval-001",
                                        "source_revision": "0" * 40,
                                        "image_manifest_digest": "e" * 64,
                                        "test_identity": "express-owner-access-regression",
                                        "independent_of_gate": True,
                                        "gate_mode": "manual", "passed": True})
        self.assertEqual(staged["phase"], "staged")
        self.assertEqual(staged["finding_state"], "open")
        self.assertEqual(staged["gate_mode"], "active")
        self.assertEqual(len(staged["history"]), 7)


if __name__ == "__main__":
    unittest.main()
