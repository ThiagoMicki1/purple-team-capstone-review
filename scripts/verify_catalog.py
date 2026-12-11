"""Verify the published model catalog and run bounded inert model checks."""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "lab" / "protection")]

from offline_detector import Detector, self_check as http_self_check, sha256
from offline_cmdi_lfi_detector import self_check as cmdi_self_check


def verify_catalog(self_check=False):
    catalog_path = ROOT / "catalog" / "catalog.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    bundles = catalog["bundles"]
    if (catalog["artifact_count"] != sum(len(bundle["files"]) for bundle in bundles.values())
            or catalog["category_count"] != len(catalog["categories"])
            or catalog["bundle_variant_count"] != len(bundles)
            or {category for bundle in bundles.values() for category in bundle["categories"]}
            != set(catalog["categories"])
            or set(catalog["categories"]) & {"login_abuse", "credential_stuffing", "port_scan"}):
        raise ValueError("Catalog counts or selectable categories are invalid")
    for bundle_id, entry in bundles.items():
        base = catalog_path.parent
        contract_path = base / entry["contract_path"] if entry.get("contract_path") else None
        if contract_path and sha256(contract_path) != entry["contract_sha256"]:
            raise ValueError(f"Catalog contract digest mismatch: {bundle_id}")
        for name, path in entry["artifact_paths"].items():
            if name not in entry["files"] or sha256(base / path) != entry["files"][name]:
                raise ValueError(f"Catalog artifact digest mismatch: {bundle_id}/{name}")
        for name, expected in entry["runtime_files"].items():
            if sha256(ROOT / name) != expected:
                raise ValueError(f"Catalog runtime digest mismatch: {bundle_id}/{name}")
        if contract_path:
            contract = json.loads(contract_path.read_text(encoding="utf-8"))
            if (contract.get("model_version") != entry["model_version"]
                    or contract.get("thresholds") != entry["thresholds"]
                    or contract.get("files") != entry["files"]):
                raise ValueError(f"Catalog contract identity mismatch: {bundle_id}")
            if bundle_id == "cmdi-path.separate" and any(
                    name in contract for name in ("training_input_sha256", "validation_input_sha256")):
                raise ValueError("Private input partition hashes must not be published")
        else:
            config = json.loads((base / entry["config_path"]).read_text(encoding="utf-8"))
            if (config.get("model_version") != entry["model_version"]
                    or config.get("model_cutoff") != entry["thresholds"]["ddos"]
                    or config.get("feature_names") != entry["feature_fields"]):
                raise ValueError("Catalog DDoS configuration identity mismatch")
    if not self_check:
        return {"status": "PASS", "artifact_count": catalog["artifact_count"],
                "category_count": catalog["category_count"], "bundle_variant_count": len(bundles)}

    checks = {}
    for variant in ("shared", "separate"):
        checks[f"http.{variant}"] = http_self_check(ROOT / "catalog" / "models" / "http" / variant)
    checks["cmdi-path.separate"] = cmdi_self_check(ROOT / "catalog" / "models" / "cmdi-path" / "separate")
    from ddos_flow import FrozenDdosModel
    ddos = FrozenDdosModel(ROOT / "catalog" / "models" / "flow" / "synthetic-ddos")
    score = ddos.score({"packets_per_second": 100.0, "bytes_per_second": 50000.0,
                        "flows_per_window": 20.0, "distinct_source_count_bucket": 3.0,
                        "syn_fraction": 0.2, "udp_fraction": 0.1, "icmp_fraction": 0.0,
                        "mean_flow_duration_ms": 400.0, "bytes_per_packet": 100.0})
    if score["alert"]:
        raise ValueError("The inert DDoS control unexpectedly crossed the alert threshold")
    checks["flow.ddos-attempt-02"] = {"model_version": ddos.version, "inert_control": "monitor_only"}
    return {"status": "PASS", "artifact_count": catalog["artifact_count"],
            "category_count": catalog["category_count"], "bundle_variant_count": len(bundles),
            "self_checks": checks}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args()
    try:
        print(json.dumps(verify_catalog(args.self_check), indent=2, sort_keys=True))
    except (KeyError, OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Catalog verification failed: {error}", file=sys.stderr)
        sys.exit(1)
