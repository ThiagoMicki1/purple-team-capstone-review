import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab" / "cmdi_lfi_acceptance"))
from trust import (CONTRACT_SHA256, FINDINGS, MANIFEST_SHA256, MODEL_VERSION, PROFILE_ID,
                   THRESHOLDS, evaluate, sign)


SECRET = b"test-only-secret-32-bytes-long!!!"
REVISION = "1" * 40
BENIGN_HASH = "0001c299f5715f97c3cf9e6d435d3c78d0840c1bbec14f41c14855da77615056"
POSITIVE_HASHES = {
    "cmdi": "0735c7eb2447efa0025679c100002e259e2dd2c26b54e644303a02a3a9766f16",
    "path": "007f3b439a97722c23a5b18edf98816d4365a77910507b048c6405b6e829f765",
}
POSITIVE_SCORES = {"os_command_injection": 0.4315982374905969,
                   "path_traversal": 0.9999786462396152,
                   "os_command_injection_benign": 0.0027181538276121386,
                   "path_traversal_benign": 0.0027236186162771154}


def envelope(alias, stimulus):
    finding = FINDINGS[alias]
    scores = {"os_command_injection": 0.0027181538276121386,
              "path_traversal": 0.0027236186162771154}
    if stimulus == "eligible":
        scores[finding["family"]] = POSITIVE_SCORES[finding["family"]]
    flags = {family: scores[family] >= threshold for family, threshold in THRESHOLDS.items()}
    event = {
        "schema_version": 1, "stimulus": stimulus, "finding_id": finding["finding_id"],
        "family": finding["family"], "app_route": finding["app_route"],
        "operation": finding["operation"], "rule_version": finding["rule_version"],
        "profile_id": PROFILE_ID, "app_id": "capstone-cmdi-lfi-extension",
        "environment": "isolated-recorder-lab", "source_revision": REVISION,
        "model_version": MODEL_VERSION, "model_manifest_sha256": MANIFEST_SHA256,
        "model_contract_sha256": CONTRACT_SHA256,
        "input_sha256": POSITIVE_HASHES[alias] if stimulus == "eligible" else BENIGN_HASH,
        "threshold": THRESHOLDS[finding["family"]],
        "score": scores[finding["family"]], "scores": scores, "flags": flags,
        "timestamp": datetime.now(timezone.utc).isoformat(), "correlation_id": uuid4().hex,
    }
    return {"event": event, "signature": sign(event, SECRET)}


class GateTrustTests(unittest.TestCase):
    def test_frozen_decision_blocks_only_in_active_policy_and_monitors_otherwise(self):
        for alias in FINDINGS:
            with self.subTest(alias=alias):
                control = envelope(alias, "eligible")
                self.assertFalse(evaluate(control, SECRET, alias, "monitor")["block"])
                active = evaluate(control, SECRET, alias, "active")
                self.assertTrue(active["block"])
                self.assertEqual(active["record"]["model_version"], MODEL_VERSION)
                self.assertNotIn("target", active["record"])

    def test_benign_and_invalid_decisions_forward(self):
        for alias in FINDINGS:
            with self.subTest(alias=alias):
                benign = evaluate(envelope(alias, "benign"), SECRET, alias, "active")
                self.assertFalse(benign["block"])
                missing = evaluate({}, b"", alias, "active")
                self.assertFalse(missing["block"])
                self.assertFalse(missing["valid"])
                self.assertEqual(missing["reason"], "invalid_decision_forwarded")
                bad = envelope(alias, "eligible")
                bad["event"]["profile_id"] = "caller-choice"
                bad["signature"] = sign(bad["event"], SECRET)
                rejected = evaluate(bad, SECRET, alias, "active")
                self.assertFalse(rejected["block"])
                self.assertFalse(rejected["valid"])
                self.assertEqual(rejected["reason"], "invalid_decision_forwarded")

    def test_bad_signature_and_cross_family_decision_do_not_block(self):
        bad_signature = envelope("cmdi", "eligible")
        bad_signature["signature"] = "0" * 64
        self.assertFalse(evaluate(bad_signature, SECRET, "cmdi", "active")["block"])
        wrong_family = envelope("path", "eligible")
        wrong_family["event"]["family"] = "os_command_injection"
        wrong_family["signature"] = sign(wrong_family["event"], SECRET)
        self.assertFalse(evaluate(wrong_family, SECRET, "path", "active")["block"])


if __name__ == "__main__":
    unittest.main()
