"""Trusted, redacted model-decision contract for the disposable CMDi/LFI recorder."""

import hashlib
import hmac
import json
import math
import re
from datetime import datetime, timezone


MODEL_VERSION = "cmdi-lfi-v2-b85d4c2e277d6ec3"
MANIFEST_SHA256 = "6091cd1a76a1f409ddfa728b889180b6dafd7f567f5927de9f9a43d31f6a8ef8"
CONTRACT_SHA256 = "557dcd0417ab606f62ed2bc1584f97e62b5ca69ea97a9b072e5f91eea07f8749"
PROFILE_ID = "cmdi_lfi_validation_projection_v1"
THRESHOLDS = {
    "os_command_injection": 0.09768416422695433,
    "path_traversal": 0.2867923014352786,
}
FINDINGS = {
    "cmdi": {
        "finding_id": "PT-OS-COMMAND-INJECTION-001",
        "family": "os_command_injection",
        "app_route": "/process-adapter/catalog",
        "operation": "catalog.lookup",
        "rule_version": "process-adapter-policy-v1",
        "positive_input_sha256": "0735c7eb2447efa0025679c100002e259e2dd2c26b54e644303a02a3a9766f16",
    },
    "path": {
        "finding_id": "PT-PATH-TRAVERSAL-001",
        "family": "path_traversal",
        "app_route": "/ftp/:file",
        "operation": "file.read",
        "rule_version": "juice-shop-policy-v1",
        "positive_input_sha256": "007f3b439a97722c23a5b18edf98816d4365a77910507b048c6405b6e829f765",
    },
}
BENIGN_INPUT_SHA256 = "0001c299f5715f97c3cf9e6d435d3c78d0840c1bbec14f41c14855da77615056"
EVENT_FIELDS = {
    "schema_version", "stimulus", "finding_id", "family", "app_route", "operation",
    "rule_version", "profile_id", "app_id", "environment", "source_revision",
    "model_version", "model_manifest_sha256", "model_contract_sha256", "input_sha256",
    "threshold", "score", "scores", "flags", "timestamp", "correlation_id",
}


def canonical(event):
    return json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sign(event, secret):
    return hmac.new(secret, canonical(event), hashlib.sha256).hexdigest()


def verify_envelope(envelope, secret, alias, now=None):
    if (alias not in FINDINGS or not isinstance(envelope, dict)
            or set(envelope) != {"event", "signature"}):
        raise ValueError("Invalid decision envelope")
    event, signature = envelope["event"], envelope["signature"]
    if not isinstance(event, dict) or set(event) != EVENT_FIELDS or not isinstance(signature, str):
        raise ValueError("Invalid decision event schema")
    if not hmac.compare_digest(sign(event, secret), signature):
        raise PermissionError("Invalid decision signature")

    finding = FINDINGS[alias]
    if (event["schema_version"] != 1
            or event["stimulus"] not in ("eligible", "benign")
            or event["finding_id"] != finding["finding_id"]
            or event["family"] != finding["family"]
            or event["app_route"] != finding["app_route"]
            or event["operation"] != finding["operation"]
            or event["rule_version"] != finding["rule_version"]
            or event["profile_id"] != PROFILE_ID
            or event["app_id"] != "capstone-cmdi-lfi-extension"
            or event["environment"] != "isolated-recorder-lab"
            or not isinstance(event["source_revision"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", event["source_revision"])
            or event["model_version"] != MODEL_VERSION
            or event["model_manifest_sha256"] != MANIFEST_SHA256
            or event["model_contract_sha256"] != CONTRACT_SHA256
            or not isinstance(event["input_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", event["input_sha256"])
            or not isinstance(event["correlation_id"], str)
            or not re.fullmatch(r"[0-9a-f]{32}", event["correlation_id"])):
        raise ValueError("Decision scope does not match trusted configuration")

    expected_input = (finding["positive_input_sha256"] if event["stimulus"] == "eligible"
                      else BENIGN_INPUT_SHA256)
    if event["input_sha256"] != expected_input:
        raise ValueError("Decision input is not the predeclared fixture")
    if (event["threshold"] != THRESHOLDS[finding["family"]]
            or not isinstance(event["scores"], dict) or set(event["scores"]) != set(THRESHOLDS)
            or not isinstance(event["flags"], dict) or set(event["flags"]) != set(THRESHOLDS)):
        raise ValueError("Decision threshold or family scores do not match the frozen contract")
    for family, threshold in THRESHOLDS.items():
        score = event["scores"][family]
        flag = event["flags"][family]
        if (isinstance(score, bool) or not isinstance(score, (int, float))
                or not math.isfinite(score) or not 0 <= score <= 1
                or type(flag) is not bool or flag != (score >= threshold)):
            raise ValueError("Invalid score or threshold decision")
    score = event["score"]
    if (isinstance(score, bool) or not isinstance(score, (int, float))
            or not math.isfinite(score) or not 0 <= score <= 1
            or score != event["scores"][finding["family"]]
            or event["stimulus"] == "eligible" and event["flags"][finding["family"]] is not True
            or event["stimulus"] == "benign" and any(event["flags"].values())):
        raise ValueError("Decision does not match its predeclared fixture")

    try:
        timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    except (ValueError, AttributeError) as error:
        raise ValueError("Invalid decision timestamp") from error
    current = now or datetime.now(timezone.utc)
    if timestamp.tzinfo is None or abs((current - timestamp).total_seconds()) > 300:
        raise ValueError("Decision is stale")
    return event


def evaluate(envelope, secret, alias, mode, now=None):
    if mode not in ("monitor", "active"):
        raise ValueError("Gate mode must be monitor or active")
    try:
        event = verify_envelope(envelope, secret, alias, now)
    except (ValueError, TypeError, KeyError, PermissionError):
        return {"valid": False, "finding_id": FINDINGS[alias]["finding_id"],
                "mode": mode, "alert": False, "block": False,
                "reason": "invalid_decision_forwarded", "record": {
                    "finding_id": FINDINGS[alias]["finding_id"], "family": FINDINGS[alias]["family"],
                    "mode": mode, "disposition": "forwarded", "reason": "invalid_decision_forwarded",
                }}
    flag = event["flags"][FINDINGS[alias]["family"]]
    blocked = mode == "active" and flag
    disposition = "blocked" if blocked else "monitor_only" if flag else "benign"
    record = {key: event[key] for key in (
        "finding_id", "family", "app_route", "operation", "rule_version", "profile_id",
        "source_revision", "model_version", "model_manifest_sha256", "model_contract_sha256",
        "input_sha256", "threshold", "score", "scores", "flags", "stimulus", "timestamp",
        "correlation_id",
    )}
    record.update({"mode": mode, "valid": True, "disposition": disposition,
                   "reason": "eligible_model_decision" if flag else "benign_control"})
    return {"valid": True, "finding_id": event["finding_id"], "mode": mode,
            "alert": flag, "block": blocked,
            "reason": "eligible_model_decision" if flag else "benign_control",
            "record": record}
