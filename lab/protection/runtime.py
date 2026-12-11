"""Trusted model loading and incident operations shared by both lab entry points."""

import json
import os
from importlib.metadata import version
from pathlib import Path

from offline_detector import Detector, sha256


APP_ID = os.environ.get("PURPLE_TEAM_APP_ID", "capstone-juice-shop")
ENVIRONMENT = os.environ.get("PURPLE_TEAM_ENVIRONMENT", "isolated-lab")
ROOT = Path(__file__).resolve().parents[2]
RESPONSE = {
    "acknowledge": ("open", "acknowledged", "Operator accepted the alert."),
    "investigate": ("acknowledged", "investigated", "Reviewed the redacted incident evidence."),
    "document": ("investigated", "documented", "Recorded the investigation in the lab."),
    "close": ("documented", "closed", "Closed the lab incident."),
}


def load_detector():
    catalog_path = Path(os.environ.get("PURPLE_TEAM_CATALOG", "/catalog/catalog.json"))
    if not catalog_path.is_file():
        catalog_path = ROOT / "catalog" / "catalog.json"
    manifest = json.loads(catalog_path.read_text(encoding="utf-8"))
    variant = os.environ.get("PURPLE_TEAM_HTTP_MODEL", "shared")
    if variant not in ("shared", "separate"):
        raise ValueError("Unsupported HTTP model variant")
    frozen = manifest["bundles"][f"http.{variant}"]
    bundle = catalog_path.parent / "models" / "http" / variant
    if sha256(bundle / "contract.json") != frozen["contract_sha256"]:
        raise ValueError("Catalog contract digest mismatch")
    for name, expected in frozen["runtime_files"].items():
        if sha256(ROOT / name) != expected:
            raise ValueError("Catalog HTTP runtime digest mismatch")
    detector = Detector(bundle)
    contract = detector.contract
    runtime = {name: version(name) for name in contract["runtime_versions"]}
    if contract["model_version"] != frozen["model_version"] or contract["runtime_versions"] != runtime:
        raise ValueError("Catalog detector version mismatch")
    return detector, frozen


def load_cmdi_detector():
    catalog_path = Path(os.environ.get("PURPLE_TEAM_CATALOG", "/catalog/catalog.json"))
    if not catalog_path.is_file():
        catalog_path = ROOT / "catalog" / "catalog.json"
    entry = json.loads(catalog_path.read_text(encoding="utf-8"))["bundles"]["cmdi-path.separate"]
    bundle = catalog_path.parent / "models" / "cmdi-path" / "separate"
    if sha256(bundle / "contract.json") != entry["contract_sha256"]:
        raise ValueError("Catalog extension contract digest mismatch")
    for name, expected in entry["runtime_files"].items():
        if sha256(ROOT / name) != expected:
            raise ValueError("Catalog extension runtime digest mismatch")
    from offline_cmdi_lfi_detector import Detector as ExtensionDetector
    detector = ExtensionDetector(bundle)
    if detector.contract["model_version"] != entry["model_version"]:
        raise ValueError("Catalog extension model version mismatch")
    return detector


def save_json(path, data):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def advance_incident(incident, command, transitions=RESPONSE):
    expected, next_status, note = transitions[command]
    if incident["status"] != expected:
        raise ValueError(f"Cannot {command} incident from {incident['status']}")
    incident["status"] = next_status
    incident["history"].append({"action": command, "note": note})
