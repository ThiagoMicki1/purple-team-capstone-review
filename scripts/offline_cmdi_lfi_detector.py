"""Score command injection and path traversal inputs with a trusted local model."""

import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np


FAMILIES = ("os_command_injection", "path_traversal")
BOUNDS = {"method": 32, "target": 2048, "body": 8192}
CONTRACT_VERSION = 2
EXPECTED_FILES = {
    "baseline": (),
    "separate": ("tfidf.joblib", "os_command_injection.joblib", "path_traversal.joblib"),
    "shared": ("tfidf.joblib", "shared.joblib"),
}
PREPROCESSING = {
    "analyzer": "char", "ngram_range": [3, 5], "max_features": 50000,
    "lowercase": True, "norm": "l2", "use_idf": True,
    "smooth_idf": True, "sublinear_tf": False, "binary": False,
    "min_df": 1, "max_df": 1.0, "dtype": "float64",
    "input_bounds_utf8_bytes": BOUNDS,
}
CONFIGURATION = {
    "seed": 1729, "solver": "lbfgs", "max_iter": 1000, "C": 1.0,
    "class_weight": None, "shared_architecture": "classifier_chain",
    "shared_chain_order": list(FAMILIES), "shared_chain_method": "predict_proba",
    "threshold_selection": "maximize F1 among thresholds meeting all pilot targets; ties prefer lower benign FPR then higher cutoff; otherwise maximize F1 with the same ties",
}


def request_text(request):
    fields = []
    for field, limit in BOUNDS.items():
        value = request[field]
        if not isinstance(value, str):
            raise ValueError(f"{field} must be a string")
        fields.append(value.encode("utf-8")[:limit].decode("utf-8", errors="ignore"))
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":"))


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class Detector:
    def __init__(self, bundle):
        self.contract = json.loads((bundle / "contract.json").read_text(encoding="utf-8"))
        self.kind = self.contract.get("organization")
        expected = EXPECTED_FILES.get(self.kind)
        if (self.contract.get("contract_version") != CONTRACT_VERSION or expected is None
                or self.contract.get("families") != list(FAMILIES)
                or self.contract.get("feature_fields") != list(BOUNDS)
                or self.contract.get("bounds_utf8_bytes") != BOUNDS
                or self.contract.get("preprocessing") != PREPROCESSING
                or self.contract.get("configuration") != CONFIGURATION):
            raise ValueError("Unsupported CMDi/path-traversal detector contract")
        shared_model = {"architecture": "classifier_chain", "chain_order": list(FAMILIES),
                        "chain_method": "predict_proba"}
        if ((self.kind == "shared" and self.contract.get("shared_model") != shared_model)
                or (self.kind != "shared" and "shared_model" in self.contract)):
            raise ValueError("Invalid shared-model contract")
        if set(self.contract.get("files", {})) != set(expected):
            raise ValueError("Unexpected extension detector bundle files")
        for name in expected:
            if sha256(bundle / name) != self.contract["files"][name]:
                raise ValueError(f"Detector artifact digest mismatch: {name}")
        thresholds = self.contract.get("thresholds", {})
        if set(thresholds) != set(FAMILIES) or any(
                not np.isfinite(value) or not 0 <= value <= 1 for value in thresholds.values()):
            raise ValueError("Invalid extension detector thresholds")
        if self.kind == "baseline":
            priors = self.contract.get("priors", {})
            if set(priors) != set(FAMILIES) or any(
                    not np.isfinite(value) or not 0 <= value <= 1 for value in priors.values()):
                raise ValueError("Invalid extension baseline priors")
        # Loading a joblib file can run code. Use model files from a trusted source.
        self.objects = {name: joblib.load(bundle / name) for name in expected}

    def probabilities(self, texts):
        if self.kind == "baseline":
            values = [self.contract["priors"][family] for family in FAMILIES]
            return np.tile(values, (len(texts), 1))
        features = self.objects["tfidf.joblib"].transform(texts)
        if self.kind == "separate":
            columns = []
            for family in FAMILIES:
                model = self.objects[f"{family}.joblib"]
                positive = list(model.classes_).index(True)
                columns.append(model.predict_proba(features)[:, positive])
            return np.column_stack(columns)
        model = self.objects["shared.joblib"]
        probabilities = model.predict_proba(features)
        if probabilities.shape != (len(texts), len(FAMILIES)):
            raise ValueError("Shared classifier returned an invalid output shape")
        return probabilities

    def score(self, request):
        probabilities = self.probabilities([request_text(request)])[0]
        scores = dict(zip(FAMILIES, map(float, probabilities), strict=True))
        thresholds = self.contract["thresholds"]
        return {
            "contract_version": CONTRACT_VERSION,
            "model_version": self.contract["model_version"],
            "scores": scores,
            "flags": {family: scores[family] >= thresholds[family] for family in FAMILIES},
        }


def self_check(bundle):
    detector = Detector(bundle)
    requests = (
        {"method": "GET", "target": "/products?q=orange", "body": ""},
        {"method": "POST", "target": "/basket", "body": '{"item":"pear"}'},
        {"method": "POST", "target": "/notes", "body": "x" * 8191 + "é"},
    )
    for request in requests:
        result = detector.score(request)
        assert result["contract_version"] == CONTRACT_VERSION
        assert set(result["scores"]) == set(FAMILIES)
        assert all(0 <= value <= 1 for value in result["scores"].values())
        assert result["flags"] == {
            family: result["scores"][family] >= detector.contract["thresholds"][family]
            for family in FAMILIES
        }
    assert json.loads(request_text(requests[-1]))[-1] == "x" * 8191
    return {"model_version": detector.contract["model_version"], "inert_checks_passed": len(requests)}


if __name__ == "__main__":
    print(json.dumps(self_check(Path(sys.argv[1])), indent=2))
