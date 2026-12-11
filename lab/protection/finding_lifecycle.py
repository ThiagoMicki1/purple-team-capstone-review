"""Small approval-bound lifecycle model for disposable finding-gate rehearsals."""

import copy
import re


SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA64 = re.compile(r"[0-9a-f]{64}\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def new_finding(finding_id, app_revision, test_identity, environment="isolated-lab"):
    require(re.fullmatch(r"PT-[A-Z0-9-]{1,64}", finding_id) is not None, "Invalid finding ID")
    require(SHA40.fullmatch(app_revision) is not None, "Invalid app revision")
    require(isinstance(test_identity, str) and bool(test_identity.strip()), "A defensive test identity is required")
    return {"schema_version": "purpleteam-finding-lifecycle/v1", "finding_id": finding_id,
            "environment": environment, "phase": "open", "finding_state": "open",
            "app_revision": app_revision, "test_identity": test_identity,
            "approval_id": None, "gate_mode": "monitor", "image_manifest_digest": None,
            "history": []}


def advance(record, action, evidence):
    record = copy.deepcopy(record)
    finding = record["finding_id"]
    phase = record["phase"]
    expected = {"assess": "open", "confirm": "assessed", "route": "confirmed",
                "gate": "routed", "fix": "gated", "build": "fixed", "stage": "released",
                "retest": "staged", "retire": "retested", "monitor": "retired"}
    require(action in expected and phase == expected[action], "Lifecycle action is stale or out of order")
    require(isinstance(evidence, dict) and evidence.get("finding_id", finding) == finding,
            "Evidence names a different finding")

    if action == "assess":
        require(SHA64.fullmatch(evidence.get("evidence_sha256", "")) is not None
                and evidence.get("source_review") is True
                and evidence.get("defensive_assertion") is True
                and evidence.get("ordinary_use_control") is True,
                "Assessment needs reviewed source, defensive assertion, ordinary-use control, and a digest")
    elif action == "confirm":
        require(evidence.get("independent") is True
                and evidence.get("test_identity") == record["test_identity"]
                and SHA64.fullmatch(evidence.get("evidence_sha256", "")) is not None,
                "Independent confirmation does not match the defensive test")
    elif action == "route":
        require(isinstance(evidence.get("profile_id"), str) and evidence["profile_id"]
                and evidence.get("signed_source_metadata") is True
                and evidence.get("detector_mode") == "monitor_only",
                "Detector routing requires an approved profile, trusted source metadata, and monitor mode")
    elif action == "gate":
        require(record["environment"] == "isolated-lab"
                and isinstance(evidence.get("approval_id"), str) and evidence["approval_id"].strip()
                and evidence.get("approval_scope") == finding
                and isinstance(evidence.get("expires_in_seconds"), int)
                and 1 <= evidence["expires_in_seconds"] <= 600,
                "A finding-scoped owner approval for a short disposable gate is required")
        record["approval_id"] = evidence["approval_id"]
        record["gate_mode"] = "active"
    elif action == "fix":
        require(SHA40.fullmatch(evidence.get("app_revision", "")) is not None
                and evidence["app_revision"] != record["app_revision"]
                and evidence.get("test_identity") == record["test_identity"]
                and evidence.get("test_passed") is True,
                "The reviewed fix must pass the same defensive regression on a new app revision")
        record["app_revision"] = evidence["app_revision"]
    elif action == "build":
        require(isinstance(evidence.get("hosted_run_id"), (str, int))
                and str(evidence["hosted_run_id"])
                and evidence.get("source_revision") == record["app_revision"]
                and evidence.get("release_eligible") is True
                and all(SHA64.fullmatch(evidence.get(key, "")) is not None
                        for key in ("release_digest", "image_manifest_digest", "sbom_digest"))
                and evidence.get("sbom_registered") is True,
                "Hosted build, release, image, and SBOM evidence must match the fixed revision")
        record["release_digest"] = evidence["release_digest"]
        record["image_manifest_digest"] = evidence["image_manifest_digest"]
        record["sbom_digest"] = evidence["sbom_digest"]
    elif action == "stage":
        require(evidence.get("approval_id") == record["approval_id"]
                and evidence.get("source_revision") == record["app_revision"]
                and evidence.get("release_digest") == record.get("release_digest")
                and evidence.get("image_manifest_digest") == record.get("image_manifest_digest")
                and evidence.get("environment") == "approved-fixture"
                and evidence.get("internal_network") is True
                and evidence.get("published_ports") is False
                and evidence.get("health_passed") is True
                and evidence.get("test_identity") == record["test_identity"],
                "Staging must run the exact approved image in the isolated fixture")
    elif action == "retest":
        require(evidence.get("approval_id") == record["approval_id"]
                and evidence.get("source_revision") == record["app_revision"]
                and evidence.get("image_manifest_digest") == record.get("image_manifest_digest")
                and evidence.get("test_identity") == record["test_identity"]
                and evidence.get("independent_of_gate") is True
                and evidence.get("gate_mode") == "manual"
                and evidence.get("passed") is True,
                "Retest is missing, failed, stale, mismatched, or ran while the gate was active")
    elif action == "retire":
        require(evidence.get("approval_id") == record["approval_id"]
                and evidence.get("finding_scope") == finding
                and evidence.get("manual_disable") is True,
                "Retirement must disable only this approved finding gate")
        record["gate_mode"] = "retired"
        record["finding_state"] = "resolved"
    elif action == "monitor":
        require(evidence.get("image_manifest_digest") == record.get("image_manifest_digest")
                and evidence.get("redacted") is True and evidence.get("raw_values_saved") is False
                and evidence.get("sbom_rescan_registered") is True
                and evidence.get("duplicate_finding_count") == 0,
                "Post-retirement monitoring must be redacted and deduplicated")

    record["phase"] = "monitoring" if action == "monitor" else {
        "assess": "assessed", "confirm": "confirmed", "route": "routed", "gate": "gated",
        "fix": "fixed", "build": "released", "stage": "staged", "retest": "retested",
        "retire": "retired"}[action]
    record["history"].append({"action": action, "finding_id": finding,
                              "app_revision": record["app_revision"],
                              "approval_id": record["approval_id"],
                              "image_manifest_digest": record["image_manifest_digest"],
                              "test_identity": record["test_identity"]})
    return record
