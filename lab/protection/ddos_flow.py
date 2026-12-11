"""Frozen flow-summary input contract and DDoS model runtime."""

import hashlib
import hmac
import json
import math
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np


FEATURES = (
    "packets_per_second", "bytes_per_second", "flows_per_window",
    "distinct_source_count_bucket", "syn_fraction", "udp_fraction",
    "icmp_fraction", "mean_flow_duration_ms", "bytes_per_packet",
)
EVENT_FIELDS = {"schema_version", "app_id", "environment", "service_id", "route",
                "window_id", "issued_at", "window_seconds", "summary"}
WINDOW_ID = re.compile(r"[0-9a-f]{32}")
SERVICE_ID = "capstone-ddos-recorder"
ROUTE = "/ddos-recorder/targeted"


def project(summary):
    if not isinstance(summary, dict) or set(summary) != set(FEATURES):
        raise ValueError("Flow summary does not match the fixed feature contract")
    values = []
    for name in FEATURES:
        value = summary[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError(f"Invalid flow summary value: {name}")
        values.append(float(value))
    if any(not values[index].is_integer() for index in (2, 3)):
        raise ValueError("Flow and source buckets must be integer counts")
    bounds = ((0, 10_000_000), (0, 10_000_000_000_000), (0, 1_000_000),
              (0, 65_535), (0, 1), (0, 1), (0, 1), (0, 60_000), (0, 10_000_000))
    if any(value < low or value > high for value, (low, high) in zip(values, bounds)):
        raise ValueError("Flow summary value is outside its supported range")
    if sum(values[4:7]) > 1.01:
        raise ValueError("Protocol fractions exceed the supported total")
    return np.asarray(values, dtype=np.float64)


def sign_summary(event, secret):
    body = json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return body, hmac.new(secret, body, hashlib.sha256).hexdigest()


def validate_signed_summary(body, signature, secret, app_id, environment, now=None, *,
                            service_id=SERVICE_ID, route=ROUTE, binding=None):
    if not secret or len(secret) < 32:
        raise ValueError("Flow-summary signing is not configured")
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    if not isinstance(signature, str) or not hmac.compare_digest(expected, signature):
        raise PermissionError("Invalid flow-summary signature")
    try:
        event = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ValueError("Invalid flow-summary JSON") from error
    binding = {} if binding is None else binding
    if not isinstance(event, dict) or set(event) != EVENT_FIELDS | binding.keys():
        raise ValueError("Invalid flow-summary schema")
    if (event.get("schema_version") != 1 or event.get("app_id") != app_id
            or event.get("environment") != environment or event.get("service_id") != service_id
            or event.get("route") != route or event.get("window_seconds") != 10
            or any(event.get(field) != value for field, value in binding.items())
            or not isinstance(event.get("window_id"), str)
            or not WINDOW_ID.fullmatch(event["window_id"])):
        raise ValueError("Flow-summary scope mismatch")
    try:
        issued = datetime.fromisoformat(event["issued_at"].replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError("Invalid flow-summary issue time") from error
    if issued.tzinfo is None:
        raise ValueError("Flow-summary issue time must include a timezone")
    current = now or datetime.now(timezone.utc)
    age = (current - issued.astimezone(timezone.utc)).total_seconds()
    if (binding and not 0 <= age < 20) or (not binding and abs(age) > 120):
        raise ValueError("Stale or future-dated flow summary")
    project(event["summary"])
    return event


class FrozenDdosModel:
    def __init__(self, bundle):
        bundle = Path(bundle)
        root = Path(__file__).resolve().parents[2]
        catalog_path = Path(os.environ.get("PURPLE_TEAM_CATALOG", "/catalog/catalog.json"))
        if not catalog_path.is_file():
            catalog_path = root / "catalog" / "catalog.json"
        frozen = json.loads(catalog_path.read_text(encoding="utf-8"))["bundles"]["flow.ddos-attempt-02"]
        config_path, model_path = bundle / "config.json", bundle / "model.joblib"
        if (sha256(config_path) != frozen.get("config_sha256")
                or sha256(model_path) != frozen.get("model_sha256")):
            raise ValueError("Catalog DDoS artifacts do not match their manifest")
        for name, expected in frozen["runtime_files"].items():
            if sha256(root / name) != expected:
                raise ValueError("Catalog DDoS runtime digest mismatch")
        config = json.loads(config_path.read_text(encoding="utf-8"))
        if config.get("feature_names") != list(FEATURES):
            raise ValueError("Frozen DDoS feature contract mismatch")
        self.model = joblib.load(model_path)
        if getattr(self.model, "n_features_in_", None) != len(FEATURES):
            raise ValueError("Frozen DDoS model feature count mismatch")
        self.cutoff = float(config["model_cutoff"])
        self.version = config["model_version"]
        self.model_sha256 = frozen["model_sha256"]
        self.config_sha256 = frozen["config_sha256"]

    def score(self, summary):
        vector = project(summary)
        score = float(self.model.predict_proba(vector.reshape(1, -1))[0, 1])
        return {"score": score, "threshold": self.cutoff, "alert": score >= self.cutoff,
                "feature_digest": hashlib.sha256(vector.tobytes()).hexdigest(),
                "model_version": self.version, "model_sha256": self.model_sha256,
                "config_sha256": self.config_sha256}


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()
