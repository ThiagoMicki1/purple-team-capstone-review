"""Versioned, offline scoring for a trusted local detector bundle."""

import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np


FAMILIES = ("sqli", "xss")
BOUNDS = {"method": 32, "target": 2048, "body": 8192}
CONTRACT_VERSION = 1


def request_text(request):
    fields = []
    for field, limit in BOUNDS.items():
        value = request[field]
        if not isinstance(value, str):
            raise ValueError(f"{field} must be a string")
        fields.append(value.encode("utf-8")[:limit].decode("utf-8", errors="ignore"))
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":"))


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


class Detector:
    def __init__(self, bundle):
        self.contract = json.loads((bundle / "contract.json").read_text(encoding="utf-8"))
        self.kind = self.contract["organization"]
        expected = {
            "baseline": (),
            "separate": ("tfidf.joblib", "sqli.joblib", "xss.joblib"),
            "shared": ("tfidf.joblib", "shared.joblib"),
        }.get(self.kind)
        if self.contract["contract_version"] != CONTRACT_VERSION or expected is None:
            raise ValueError("Unsupported detector contract")
        files = self.contract["files"]
        if set(files) != set(expected):
            raise ValueError("Unexpected detector bundle files")
        for name in expected:
            if sha256(bundle / name) != files[name]:
                raise ValueError(f"Detector artifact digest mismatch: {name}")
        # The manifest is trusted configuration. Joblib can execute code during deserialization.
        self.objects = {name: joblib.load(bundle / name) for name in expected}

    def probabilities(self, texts):
        if self.kind == "baseline":
            return np.tile([self.contract["priors"][family] for family in FAMILIES], (len(texts), 1))
        features = self.objects["tfidf.joblib"].transform(texts)
        if self.kind == "separate":
            return np.column_stack([
                self.objects[f"{family}.joblib"].predict_proba(features)[:, 1]
                for family in FAMILIES
            ])
        model = self.objects["shared.joblib"]
        return model.predict_proba(features)[:, [list(model.classes_).index(family) for family in FAMILIES]]

    def score(self, request):
        probabilities = self.probabilities([request_text(request)])[0]
        scores = dict(zip(FAMILIES, map(float, probabilities), strict=True))
        thresholds = self.contract["thresholds"]
        return {"contract_version": CONTRACT_VERSION, "model_version": self.contract["model_version"],
                "scores": scores, "flags": {family: scores[family] >= thresholds[family]
                                            for family in FAMILIES}}


def self_check(bundle):
    detector = Detector(bundle)
    for request in (
        {"method": "GET", "target": "/products?q=orange", "body": ""},
        {"method": "POST", "target": "/basket", "body": '{"item":"pear"}'},
        {"method": "POST", "target": "/notes", "body": "x" * 8191 + "é"},
    ):
        result = detector.score(request)
        assert result["contract_version"] == CONTRACT_VERSION
        assert set(result["scores"]) == set(FAMILIES)
        for family, value in result["scores"].items():
            assert 0 <= value <= 1
            assert result["flags"][family] == (value >= detector.contract["thresholds"][family])
    assert json.loads(request_text(request))[-1] == "x" * 8191
    return {"model_version": detector.contract["model_version"], "inert_checks_passed": 3}


if __name__ == "__main__":
    print(json.dumps(self_check(Path(sys.argv[1])), indent=2))
