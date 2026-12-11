"""Rescan a verified release SBOM and keep image-bound dependency findings."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path


def canonical_bytes(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("evidence JSON is missing or invalid") from error
    if not isinstance(value, dict):
        raise ValueError("evidence JSON must be an object")
    return value


def write_json(path: Path, value: dict, *, overwrite: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not overwrite:
        raise ValueError("output path already exists")
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_bytes(json.dumps(value, indent=2, sort_keys=True).encode("utf-8") + b"\n")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def canonical_release_digest(release: dict) -> str:
    payload = {key: value for key, value in release.items() if key != "release_digest"}
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def make_deployment(release_path: Path, approval_path: Path, staging_path: Path,
                    sbom_path: Path) -> dict:
    release = read_json(release_path)
    approval = read_json(approval_path)
    staging = read_json(staging_path)
    if (release.get("schema_version") != "secure-ci-release/v1" or release.get("decision") != "eligible"
            or release.get("release_digest") != canonical_release_digest(release)):
        raise ValueError("release is not an eligible, digest-valid record")
    image = release.get("image") or {}
    evidence = (release.get("evidence") or {}).get("sbom") or {}
    if evidence.get("format") != "CycloneDX JSON" or evidence.get("sha256") != sha256_file(sbom_path):
        raise ValueError("SBOM does not match the eligible release")
    try:
        if json.loads(sbom_path.read_text(encoding="utf-8")).get("bomFormat") != "CycloneDX":
            raise ValueError("SBOM format is not CycloneDX")
    except (OSError, json.JSONDecodeError, AttributeError) as error:
        raise ValueError("SBOM is missing or invalid") from error
    if (approval.get("schema_version") != "secure-ci-promotion-approval/v1"
            or approval.get("decision") != "approve" or approval.get("simulation") is not False
            or not approval.get("approved_by") or not approval.get("approved_at_utc")
            or approval.get("repository_id") != release.get("repository_id")
            or approval.get("source_revision") != release.get("source_revision")
            or approval.get("release_digest") != release.get("release_digest")
            or approval.get("image_manifest_digest") != image.get("manifest_digest")):
        raise ValueError("promotion approval does not bind this release and image")
    manifest = image.get("manifest_digest")
    if (staging.get("schema_version") != "secure-ci-staging/v1" or staging.get("state") != "running"
            or staging.get("repository_id") != release.get("repository_id")
            or staging.get("source_revision") != release.get("source_revision")
            or not staging.get("project")
            or staging.get("release_digest") != release.get("release_digest")
            or staging.get("image_manifest_digest") != manifest
            or staging.get("expected_image_manifest_digest") != manifest
            or staging.get("running_image_manifest_digest") != manifest
            or staging.get("health_check") != "passed" or staging.get("defensive_test") != "passed"):
        raise ValueError("staging record does not verify the approved running image")
    identity = {
        "repository_id": release["repository_id"],
        "source_revision": release["source_revision"],
        "release_digest": release["release_digest"],
        "image_manifest_digest": manifest,
        "sbom_sha256": evidence["sha256"],
        "release_record_sha256": sha256_file(release_path),
        "approval_sha256": sha256_file(approval_path),
        "staging_record_sha256": sha256_file(staging_path),
    }
    deployment_id = hashlib.sha256(canonical_bytes(identity)).hexdigest()
    return {
        "schema_version": "capstone-sbom-deployment/v1",
        "deployment_id": deployment_id,
        **identity,
        "sbom_path": str(sbom_path.resolve()),
        "registered_at_utc": utc_now(),
        "project": staging["project"],
        "state_at_verification": "running",
        "health_check": "passed",
        "defensive_test": "passed",
        "grype_version": (release.get("tools") or {}).get("grype"),
        "max_grype_db_age_hours": ((release.get("advisory_database") or {}).get("max_age_hours") or 168),
    }


def verify_deployment_sbom(deployment: dict, sbom_path: Path | None = None) -> Path:
    if deployment.get("schema_version") != "capstone-sbom-deployment/v1":
        raise ValueError("deployment record schema is invalid")
    path = (sbom_path or Path(deployment.get("sbom_path", ""))).resolve(strict=True)
    if sha256_file(path) != deployment.get("sbom_sha256"):
        raise ValueError("stored SBOM changed after deployment registration")
    return path


def run_tool(argv: list[str], *, timeout: int = 1800) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env.update({"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"})
    try:
        return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError("Grype is unavailable or timed out") from error


def grype_version(text: str) -> str | None:
    match = re.search(r"(?m)^Version:\s*v?([0-9]+\.[0-9]+\.[0-9]+)", text)
    return match.group(1) if match else None


def database_metadata(payload: dict, now: datetime, max_age_hours: int) -> tuple[dict, list[str]]:
    payload = payload if isinstance(payload, dict) else {}
    try:
        built = parse_time(str(payload.get("built") or payload.get("builtAt")))
    except (TypeError, ValueError):
        built = None
    schema_value = payload.get("schemaVersion")
    schema_match = re.search(r"\d+", str(schema_value)) if schema_value is not None else None
    schema = int(schema_match.group()) if schema_match else None
    metadata = {
        "valid": payload.get("valid") is True,
        "built_at_utc": built.isoformat() if built else None,
        "version": str(schema_value) if schema_value is not None else None,
        "schema": schema,
        "age_hours": round((now - built).total_seconds() / 3600, 3) if built else None,
    }
    reasons = []
    if not metadata["valid"]:
        reasons.append("advisory database is not valid")
    if built is None:
        reasons.append("advisory database build time is unavailable")
    elif metadata["age_hours"] < 0 or metadata["age_hours"] > max_age_hours:
        reasons.append("advisory database is outside the freshness window")
    if schema is None:
        reasons.append("advisory database schema is unavailable")
    return metadata, reasons


def normalize_matches(payload: dict) -> list[dict]:
    raw_matches = payload.get("matches")
    if not isinstance(raw_matches, list):
        raise ValueError("Grype scan schema is invalid")
    groups: dict[str, dict] = {}
    for row in raw_matches:
        vulnerability = row.get("vulnerability") or {}
        artifact = row.get("artifact") or {}
        advisory_id = vulnerability.get("id")
        name, version = artifact.get("name"), artifact.get("version")
        if not advisory_id or not name or not version:
            raise ValueError("Grype match is missing an advisory or component identity")
        group = groups.setdefault(advisory_id, {"advisory_id": advisory_id, "severities": set(),
                                                "components": {}})
        severity = str(vulnerability.get("severity") or "Unknown").title()
        group["severities"].add(severity)
        component = {"name": name, "version": version, "purl": artifact.get("purl"),
                     "type": artifact.get("type"),
                     "fix_versions": sorted(set((vulnerability.get("fix") or {}).get("versions") or []))}
        key = component["purl"] or f"{component['type']}:{name}@{version}"
        group["components"][key] = component
    priority = {"Unknown": 0, "Negligible": 1, "Low": 2, "Medium": 3, "High": 4, "Critical": 5}
    return [{"advisory_id": advisory_id,
             "severity": max(row["severities"], key=lambda item: priority.get(item, 0)),
             "components": sorted(row["components"].values(), key=lambda item: (item["name"], item["version"]))}
            for advisory_id, row in sorted(groups.items())]


def collect_scan(deployment: dict, sbom_path: Path, grype: str = "grype") -> dict:
    sbom_path = verify_deployment_sbom(deployment, sbom_path)
    now = datetime.now(timezone.utc)
    max_age = int(deployment.get("max_grype_db_age_hours", 168))
    version_result = run_tool([grype, "version"], timeout=30)
    version = grype_version(version_result.stdout + "\n" + version_result.stderr) if version_result.returncode == 0 else None
    db_result = run_tool([grype, "db", "status", "--output", "json"], timeout=60)
    try:
        db_payload = json.loads(db_result.stdout) if db_result.returncode == 0 else {}
    except json.JSONDecodeError:
        db_payload = {}
    database, reasons = database_metadata(db_payload, now, max_age)
    expected = deployment.get("grype_version")
    if not expected:
        reasons.append("release record does not pin a Grype version")
    elif not version or version != expected:
        reasons.append("Grype version does not match the release record")
    matches = []
    if not reasons:
        scan_result = run_tool([grype, f"sbom:{sbom_path.as_posix()}", "--output", "json"])
        if scan_result.returncode:
            reasons.append("Grype did not complete the SBOM scan")
        else:
            try:
                matches = normalize_matches(json.loads(scan_result.stdout))
            except (json.JSONDecodeError, ValueError, TypeError, AttributeError):
                reasons.append("Grype returned malformed scan data")
    return {
        "schema_version": "capstone-sbom-scan/v1",
        "scan_id": uuid.uuid4().hex,
        "source": "grype",
        "result": "held" if reasons else "passed",
        "reasons": reasons,
        "scan_time_utc": now.isoformat(),
        "deployment_id": deployment["deployment_id"],
        "repository_id": deployment["repository_id"],
        "source_revision": deployment["source_revision"],
        "release_digest": deployment["release_digest"],
        "image_manifest_digest": deployment["image_manifest_digest"],
        "sbom_sha256": deployment["sbom_sha256"],
        "scanner": {"name": "Grype", "version": version, "expected_version": expected},
        "advisory_database": database,
        "match_count": len(matches),
        "matches": matches,
    }


def empty_state() -> dict:
    return {"schema_version": "capstone-sbom-finding-state/v1", "deployments": {}, "findings": {}}


def read_state(path: Path) -> dict:
    if not path.exists():
        return empty_state()
    state = read_json(path)
    if (state.get("schema_version") != "capstone-sbom-finding-state/v1"
            or not isinstance(state.get("findings"), dict) or not isinstance(state.get("deployments"), dict)):
        raise ValueError("finding state schema is invalid")
    return state


def finding_id(deployment_id: str, advisory_id: str) -> str:
    digest = hashlib.sha256(f"{deployment_id}|{advisory_id}".encode()).hexdigest()[:20]
    return f"DEP-{digest}"


def apply_observation(state: dict, deployment: dict, report: dict) -> tuple[list[str], list[str]]:
    valid_source = ((report.get("source") == "grype" and report.get("result") == "passed")
                    or (report.get("source") == "redacted_replay" and report.get("result") == "replayed"))
    if (report.get("deployment_id") != deployment.get("deployment_id")
            or report.get("image_manifest_digest") != deployment.get("image_manifest_digest")
            or report.get("sbom_sha256") != deployment.get("sbom_sha256")
            or not valid_source or not isinstance(report.get("matches"), list)):
        raise ValueError("observation is not valid for this deployment")
    state["deployments"][deployment["deployment_id"]] = {
        "release_digest": deployment["release_digest"],
        "image_manifest_digest": deployment["image_manifest_digest"],
        "sbom_sha256": deployment["sbom_sha256"],
    }
    opened, updated = [], []
    for match in report.get("matches", []):
        advisory = match["advisory_id"]
        key = finding_id(deployment["deployment_id"], advisory)
        current = state["findings"].get(key)
        if current and current.get("status") == "closed":
            continue
        if current is None:
            state["findings"][key] = {
                "finding_id": key, "status": "open", "deployment_id": deployment["deployment_id"],
                "repository_id": deployment["repository_id"], "source_revision": deployment["source_revision"],
                "release_digest": deployment["release_digest"],
                "image_manifest_digest": deployment["image_manifest_digest"],
                "advisory_id": advisory, "severity": match["severity"], "components": match["components"],
                "first_seen_utc": report["scan_time_utc"], "last_seen_utc": report["scan_time_utc"],
                "first_source": report["source"], "last_source": report["source"], "observations": 1,
            }
            opened.append(key)
        else:
            current.update({"severity": match["severity"], "components": match["components"],
                            "last_seen_utc": report["scan_time_utc"], "last_source": report["source"],
                            "observations": current["observations"] + 1})
            updated.append(key)
    return opened, updated


def pt_bac_result(retest: dict) -> dict:
    value = retest.get("pt_bac_output")
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        for line in reversed(value.splitlines()):
            if line.lstrip().startswith("{"):
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    return parsed
    return {}


def verify_pt_bac_retest(retest: dict | None, replacement: dict) -> dict:
    if not isinstance(retest, dict):
        raise ValueError("an independent PT-BAC-001 retest is required for closure")
    schema = retest.get("schema_version")
    expected_image = replacement.get("image_manifest_digest")
    expected_project = replacement.get("project")
    result_record = {}
    passed = False
    if schema == "express-approved-replacement-post-stage-retest/v1":
        health = {}
        try:
            health = json.loads(retest.get("health_output") or "")
            health_body = json.loads(health.get("body") or "")
        except (json.JSONDecodeError, AttributeError, TypeError):
            health_body = {}
        passed = (retest.get("health_exit_code") == 0 and health.get("status") == 200
                  and health_body.get("ready") is True
                  and retest.get("pt_bac_exit_code") == 0
                  and retest.get("pt_bac_runner_network_mode") == "none"
                  and retest.get("pt_bac_runner_image_id") == expected_image)
        result_record = pt_bac_result(retest)
    elif schema == "capstone-manual-independent-finding-retest/v1":
        passed = (retest.get("passed") is True and retest.get("exit_code") == 0
                  and retest.get("running_image_id") == expected_image
                  and retest.get("expected_manifest") == expected_image)
        result_record = {"finding_id": retest.get("finding_id"), "passed": retest.get("passed"),
                         "results": retest.get("results") if isinstance(retest.get("results"), dict) else {}}
    elif schema == "capstone-django-approved-stage-runtime-verification/v1":
        health = {}
        try:
            health = json.loads(retest.get("health_output") or "")
        except (json.JSONDecodeError, TypeError):
            pass
        passed = (retest.get("result") == "passed" and retest.get("image_identity_matches") is True
                  and retest.get("health_exit_code") == 0 and health.get("status") == 200
                  and retest.get("pt_bac_exit_code") == 0
                  and retest.get("running_image_id") == expected_image
                  and retest.get("expected_manifest") == expected_image)
        result_record = pt_bac_result(retest)
    else:
        raise ValueError("independent PT-BAC-001 retest evidence schema is unsupported")
    results = result_record.get("results") if isinstance(result_record.get("results"), dict) else {}
    expected_results = {"alice_own": 200, "alice_other": 403, "bob_own": 200, "bob_other": 403}
    script_sha256 = retest.get("pt_bac_script_sha256") or retest.get("script_sha256")
    if (result_record.get("finding_id") != "PT-BAC-001"
            or result_record.get("passed") is not True
            or not isinstance(script_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", script_sha256)
            or retest.get("project") != expected_project
            or not expected_image
            or not passed
            or results != expected_results):
        raise ValueError("independent PT-BAC-001 retest does not pass for the verified replacement image")
    return {"finding_id": "PT-BAC-001", "project": expected_project,
            "image_manifest_digest": expected_image, "results": results, "passed": True}


def close_finding(state: dict, key: str, replacement: dict, report: dict, now: str,
                  retest: dict | None = None, retest_sha256: str | None = None) -> dict:
    finding = state.get("findings", {}).get(key)
    if not finding:
        raise ValueError("finding is not open")
    if finding.get("status") not in ("open", "closed"):
        raise ValueError("finding is not open")
    if (replacement.get("schema_version") != "capstone-sbom-deployment/v1"
            or replacement.get("repository_id") != finding.get("repository_id")
            or replacement.get("image_manifest_digest") == finding.get("image_manifest_digest")
            or replacement.get("state_at_verification") != "running"
            or replacement.get("health_check") != "passed"
            or replacement.get("defensive_test") != "passed"):
        raise ValueError("replacement does not identify a new image in the same repository")
    verified_retest = verify_pt_bac_retest(retest, replacement)
    retest_sha256 = retest_sha256 or hashlib.sha256(canonical_bytes(retest)).hexdigest()
    if (report.get("source") != "grype" or report.get("result") != "passed"
            or report.get("deployment_id") != replacement.get("deployment_id")
            or report.get("release_digest") != replacement.get("release_digest")
            or report.get("image_manifest_digest") != replacement.get("image_manifest_digest")
            or report.get("sbom_sha256") != replacement.get("sbom_sha256")):
        raise ValueError("a fresh Grype scan of the verified replacement is required")
    if parse_time(report["scan_time_utc"]) < parse_time(replacement["registered_at_utc"]):
        raise ValueError("replacement scan predates image verification")
    database = report.get("advisory_database") or {}
    if (database.get("valid") is not True or not isinstance(database.get("age_hours"), (int, float))
            or database["age_hours"] < 0
            or database["age_hours"] > int(replacement.get("max_grype_db_age_hours", 168))
            or (report.get("scanner") or {}).get("version") != replacement.get("grype_version")):
        raise ValueError("replacement scan did not use a valid, fresh, release-pinned Grype database")
    if any(match.get("advisory_id") == finding.get("advisory_id") for match in report.get("matches", [])):
        raise ValueError("the replacement SBOM still matches the advisory")
    if finding.get("status") == "closed":
        if finding.get("replacement_deployment_id") == replacement.get("deployment_id"):
            saved_retest_sha = finding.get("closure_retest_sha256")
            if saved_retest_sha and saved_retest_sha != retest_sha256:
                raise ValueError("finding was already closed with different PT-BAC-001 evidence")
            return {"schema_version": "capstone-sbom-closure/v1", "result": "already_closed",
                    "finding_id": key, "advisory_id": finding["advisory_id"],
                    "replacement_deployment_id": finding["replacement_deployment_id"],
                    "replacement_release_digest": finding["replacement_release_digest"],
                    "replacement_image_manifest_digest": finding["replacement_image_manifest_digest"],
                    "replacement_scan_id": finding["closure_scan_id"],
                    "pt_bac_001_retest": verified_retest,
                    "retest_sha256": retest_sha256,
                    "closed_at_utc": finding["closed_at_utc"]}
        raise ValueError("finding was already closed against another replacement")
    finding.update({"status": "closed", "closed_at_utc": now,
                    "replacement_deployment_id": replacement["deployment_id"],
                    "replacement_release_digest": replacement["release_digest"],
                    "replacement_image_manifest_digest": replacement["image_manifest_digest"],
                    "replacement_sbom_sha256": replacement["sbom_sha256"],
                    "closed_advisory_id": finding["advisory_id"],
                    "closure_scan_id": report["scan_id"],
                    "closure_retest_sha256": retest_sha256})
    state["deployments"][replacement["deployment_id"]] = {
        "release_digest": replacement["release_digest"],
        "image_manifest_digest": replacement["image_manifest_digest"],
        "sbom_sha256": replacement["sbom_sha256"],
    }
    return {"schema_version": "capstone-sbom-closure/v1", "result": "closed",
            "finding_id": key, "advisory_id": finding["advisory_id"],
            "replacement_deployment_id": replacement["deployment_id"],
            "replacement_release_digest": replacement["release_digest"],
            "replacement_image_manifest_digest": replacement["image_manifest_digest"],
            "replacement_scan_id": report["scan_id"], "pt_bac_001_retest": verified_retest,
            "retest_sha256": retest_sha256, "closed_at_utc": now}


def sbom_purls(path: Path) -> set[str]:
    bom = read_json(path)
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("SBOM format is not CycloneDX")
    found: set[str] = set()

    def visit(value):
        if isinstance(value, dict):
            if isinstance(value.get("purl"), str):
                found.add(value["purl"])
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(bom.get("components", []))
    return found


def replay_report(deployment: dict, sbom_path: Path, replay_path: Path) -> dict:
    sbom_path = verify_deployment_sbom(deployment, sbom_path)
    replay = read_json(replay_path)
    component = replay.get("component") or {}
    purl = component.get("purl")
    if (replay.get("schema_version") != "capstone-sbom-redacted-advisory-replay/v1"
            or not replay.get("advisory_id") or not replay.get("reason") or not purl
            or not component.get("name") or not component.get("version")
            or purl not in sbom_purls(sbom_path)):
        raise ValueError("redacted replay does not identify a component in the registered SBOM")
    match = {"advisory_id": replay["advisory_id"],
             "severity": str(replay.get("severity") or "Unknown").title(),
             "components": [{"name": component.get("name"), "version": component.get("version"),
                             "purl": purl, "type": component.get("type"),
                             "fix_versions": sorted(set(replay.get("fix_versions") or []))}]}
    return {"schema_version": "capstone-sbom-scan/v1", "scan_id": uuid.uuid4().hex,
            "source": "redacted_replay", "result": "replayed", "reasons": [],
            "scan_time_utc": utc_now(), "deployment_id": deployment["deployment_id"],
            "repository_id": deployment["repository_id"], "source_revision": deployment["source_revision"],
            "release_digest": deployment["release_digest"],
            "image_manifest_digest": deployment["image_manifest_digest"],
            "sbom_sha256": deployment["sbom_sha256"], "scanner": None,
            "advisory_database": None, "match_count": 1, "matches": [match],
            "replay_reason": replay["reason"], "replay_source_reference": replay.get("source_reference")}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    register = actions.add_parser("register")
    register.add_argument("--release", type=Path, required=True)
    register.add_argument("--approval", type=Path, required=True)
    register.add_argument("--staging", type=Path, required=True)
    register.add_argument("--sbom", type=Path, required=True)
    register.add_argument("--output", type=Path, required=True)
    scan = actions.add_parser("scan")
    scan.add_argument("--deployment", type=Path, required=True)
    scan.add_argument("--state", type=Path, required=True)
    scan.add_argument("--output", type=Path, required=True)
    scan.add_argument("--grype", default=os.environ.get("GRYPE_BIN", "grype"))
    replay = actions.add_parser("replay")
    replay.add_argument("--deployment", type=Path, required=True)
    replay.add_argument("--sbom", type=Path)
    replay.add_argument("--replay", type=Path, required=True)
    replay.add_argument("--state", type=Path, required=True)
    replay.add_argument("--output", type=Path, required=True)
    replay.add_argument("--allow-redacted-replay", action="store_true")
    close = actions.add_parser("close")
    close.add_argument("--state", type=Path, required=True)
    close.add_argument("--finding-id", required=True)
    close.add_argument("--release", type=Path, required=True)
    close.add_argument("--approval", type=Path, required=True)
    close.add_argument("--staging", type=Path, required=True)
    close.add_argument("--retest", type=Path)
    close.add_argument("--sbom", type=Path, required=True)
    close.add_argument("--scan-output", type=Path, required=True)
    close.add_argument("--output", type=Path, required=True)
    close.add_argument("--grype", default=os.environ.get("GRYPE_BIN", "grype"))
    args = parser.parse_args()
    try:
        if args.action == "register":
            deployment = make_deployment(args.release, args.approval, args.staging, args.sbom)
            write_json(args.output, deployment)
            result = {"result": "registered", "deployment_id": deployment["deployment_id"],
                      "image_manifest_digest": deployment["image_manifest_digest"],
                      "sbom_sha256": deployment["sbom_sha256"], "output": str(args.output)}
        elif args.action == "scan":
            deployment = read_json(args.deployment)
            report = collect_scan(deployment, Path(deployment["sbom_path"]), args.grype)
            write_json(args.output, report)
            if report["result"] == "passed":
                state = read_state(args.state)
                opened, updated = apply_observation(state, deployment, report)
                write_json(args.state, state, overwrite=args.state.exists())
            else:
                opened, updated = [], []
            result = {"result": report["result"], "scan_id": report["scan_id"],
                      "match_count": report["match_count"], "opened": opened, "updated": updated,
                      "reasons": report["reasons"], "output": str(args.output)}
        elif args.action == "replay":
            if not args.allow_redacted_replay:
                raise ValueError("redacted replay requires --allow-redacted-replay")
            deployment = read_json(args.deployment)
            report = replay_report(deployment, args.sbom, args.replay)
            state = read_state(args.state)
            opened, updated = apply_observation(state, deployment, report)
            write_json(args.output, report)
            write_json(args.state, state, overwrite=args.state.exists())
            result = {"result": "replayed", "source": "redacted_replay", "opened": opened,
                      "updated": updated, "output": str(args.output)}
        else:
            replacement = make_deployment(args.release, args.approval, args.staging, args.sbom)
            retest = read_json(args.retest) if args.retest else None
            verified_retest = verify_pt_bac_retest(retest, replacement)
            report = collect_scan(replacement, args.sbom, args.grype)
            write_json(args.scan_output, report)
            if report["result"] != "passed":
                raise ValueError("replacement scan is held; finding state was preserved")
            state = read_state(args.state)
            retest_hash = sha256_file(args.retest)
            closure = close_finding(state, args.finding_id, replacement, report, utc_now(),
                                    retest, retest_hash)
            if closure["result"] == "closed":
                write_json(args.state, state, overwrite=True)
            write_json(args.output, closure)
            result = {**closure, "output": str(args.output), "scan_output": str(args.scan_output)}
        print(json.dumps(result, sort_keys=True))
        return 0 if result.get("result") not in ("held", "failed") else 1
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
        print(json.dumps({"result": "failed", "reason": str(error)}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
