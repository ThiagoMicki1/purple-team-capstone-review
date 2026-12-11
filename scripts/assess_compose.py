"""Run a read-only, revision-bound assessment of a supported Compose fixture."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "scripts" / "security_assessment_rules.yml"
APPS = {
    "django": {
        "source": "tests/compose-onboarding/django",
        "files": ["app.py", "Dockerfile", "compose.yaml", "discovery-routes.json"],
        "image": "purple-onboarding-django:assessment-reviewed-20261125",
        "expected_image_id": "sha256:a5626236433f698bf01604a3e0bf2dc69e3b9e2b0a9e54785c777ccbb32624e4",
        "assessment_base": "purple-onboarding-django:local",
        "assessment_base_id": "sha256:c8b0b62a2a3af799e70b16e856c6837ee8995f5e5f6b13b9a14fa3c6f8ba2b22",
    },
}

EXPRESS_CHECK = r'''import crypto from "node:crypto";
import { once } from "node:events";
import { app } from "./app.mjs";
const server = app.listen(0, "127.0.0.1");
await once(server, "listening");
try {
  const base = `http://127.0.0.1:${server.address().port}`;
  const secret = process.env.PURPLE_FIXTURE_AUTH_MATERIAL;
  const token = principal => `${principal}.` + crypto.createHmac("sha256", secret).update(principal).digest("hex");
  const request = (path, principal = "alice") => fetch(base + path, {headers: {authorization: `Bearer ${token(principal)}`}});
  const root = await request("/");
  const owner = await request("/rest/basket/own");
  const otherOwner = await request("/rest/basket/other");
  const missingCredentials = await fetch(base + "/rest/basket/own");
  const invalidCredentials = await fetch(base + "/rest/basket/own", {headers: {authorization: "Bearer invalid"}});
  const body = await otherOwner.json();
  if (root.status !== 200 || owner.status !== 200 || otherOwner.status !== 403 || body.error !== "forbidden" || missingCredentials.status !== 401 || invalidCredentials.status !== 401) process.exitCode = 1;
  console.log(JSON.stringify({root: root.status, owner: owner.status, other_owner: otherOwner.status, missing_credentials: missingCredentials.status, invalid_credentials: invalidCredentials.status, policy: "PT-BAC-001"}));
} finally { server.close(); }
'''

DJANGO_CHECK = r'''import hashlib, hmac, json, os, sys
sys.path.insert(0, "/app")
import app
from django.test import Client
secret = os.environ["PURPLE_FIXTURE_AUTH_MATERIAL"].encode()
token = "alice." + hmac.new(secret, b"alice", hashlib.sha256).hexdigest()
client = Client()
headers = {"HTTP_HOST": "web", "HTTP_AUTHORIZATION": "Bearer " + token}
root = client.get("/", HTTP_HOST="web")
owner = client.get("/rest/basket/own", **headers)
other = client.get("/rest/basket/other", **headers)
result = {"root": root.status_code, "owner": owner.status_code,
          "other_owner": other.status_code, "policy": "PT-BAC-001"}
print(json.dumps(result, sort_keys=True))
sys.exit(0 if (root.status_code == 200 and owner.status_code == 200 and other.status_code == 403) else 1)
'''


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def valid_image_id(value: str | None) -> bool:
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def snapshot(app: dict) -> dict[str, str]:
    rows = {f"{app['source']}/{name}": digest(ROOT / app["source"] / name)
            for name in app["files"]}
    joined = b"".join(name.encode() + b"\0" + value.encode() + b"\n"
                      for name, value in sorted(rows.items()))
    rows["snapshot_sha256"] = hashlib.sha256(joined).hexdigest()
    return rows


def command(argv: list[str], *, env: dict | None = None, timeout: int = 120,
            input_text: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", input=input_text,
                              timeout=timeout, check=False)
    except (FileNotFoundError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(argv, 127, "", type(error).__name__)


def parse_json(result: subprocess.CompletedProcess) -> dict | None:
    try:
        return json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError):
        return None


def base_record(name: str, app_name: str, revision: str, source_hash: str, image_id: str | None) -> dict:
    return {"id": name, "app": app_name, "source_revision": revision,
            "source_snapshot_sha256": source_hash, "image_id": image_id}


def normalize_semgrep(payload: dict, *, app_name: str, revision: str,
                      source_hash: str, image_id: str | None) -> list[dict]:
    rows = []
    for result in payload.get("results", []):
        rule = result.get("check_id", "unknown").split(".")[-1]
        metadata = result.get("extra", {}).get("metadata", {})
        severity = str(result.get("extra", {}).get("severity", "unrated")).lower()
        severity = {"error": "high", "warning": "medium", "info": "low"}.get(severity, severity)
        rel = Path(result.get("path", "unknown"))
        try:
            location = rel.resolve().relative_to(ROOT).as_posix()
        except (OSError, ValueError):
            location = rel.name
        line = result.get("start", {}).get("line", 0)
        candidate_id = f"static-{rule}-{line}-{hashlib.sha256(location.encode()).hexdigest()[:8]}"
        rows.append({**base_record(candidate_id, app_name, revision, source_hash, image_id),
                     "category": "static_source_analysis", "result": "scanner_candidate",
                     "severity": severity, "affected_location": f"{location}:{line}",
                     "evidence_source": f"Semgrep {payload.get('version', 'unknown')} / {result.get('check_id', 'unknown')}",
                     "suggested_remediation": metadata.get("remediation", "Review the reported source pattern.")})
    if not rows:
        rows.append({**base_record("static-analysis", app_name, revision, source_hash, image_id),
                     "category": "static_source_analysis", "result": "successful_check",
                     "severity": "info", "affected_location": app_name,
                     "evidence_source": f"Semgrep {payload.get('version', 'unknown')} with local rules; no configured pattern matched.",
                     "suggested_remediation": "Keep the local rule set scoped and review it as coverage changes."})
    return sorted(rows, key=lambda row: (row["affected_location"], row["id"]))


def normalize_secrets(payload: dict, *, app_name: str, revision: str,
                      source_hash: str, image_id: str | None) -> list[dict]:
    rows = []
    for path, matches in payload.get("results", {}).items():
        for match in matches:
            rel = Path(path)
            try:
                location = rel.resolve().relative_to(ROOT).as_posix()
            except (OSError, ValueError):
                location = rel.name
            kind = re.sub(r"[^a-zA-Z0-9_-]", "_", match.get("type", "unknown"))
            line = match.get("line_number", 0)
            candidate_id = f"secret-review-{kind}-{hashlib.sha256(f'{location}:{line}'.encode()).hexdigest()[:8]}"
            rows.append({**base_record(candidate_id, app_name, revision, source_hash, image_id),
                         "category": "configuration_and_secrets", "result": "scanner_candidate",
                         "severity": "unrated", "affected_location": f"{location}:{line}",
                         "evidence_source": f"detect-secrets {payload.get('version', 'unknown')} / {kind}; value redacted",
                         "suggested_remediation": "Confirm whether this is a test placeholder; keep real credentials in a secret store."})
    if not rows:
        rows.append({**base_record("secret-scan", app_name, revision, source_hash, image_id),
                     "category": "configuration_and_secrets", "result": "successful_check",
                     "severity": "info", "affected_location": app_name,
                     "evidence_source": "Local detect-secrets scan with network verification disabled; no candidate found.",
                     "suggested_remediation": "Continue scanning scoped source and configuration files."})
    return sorted(rows, key=lambda row: (row["affected_location"], row["id"]))


def run_image_check(app_name: str, image: str, image_id: str | None, revision: str,
                    source_hash: str, auth_secret: str) -> list[dict]:
    if image_id is None:
        return [{**base_record("app-check", app_name, revision, source_hash, image_id),
                 "category": "reviewed_app_defensive_check", "result": "not_run", "severity": "unrated",
                 "affected_location": app_name, "evidence_source": "Pinned image identity check",
                 "suggested_remediation": "Restore or review the expected image before running its check."}]
    env = os.environ.copy()
    env["PURPLE_FIXTURE_AUTH_MATERIAL"] = auth_secret
    common = ["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/tmp"]
    if app_name == "express":
        health = command([*common, "--entrypoint", "node", image, "--test", "health.test.mjs"], env=env)
        owner = command([*common, "--env", "PURPLE_FIXTURE_AUTH_MATERIAL", "--entrypoint", "node",
                         image, "--input-type=module", "-e", EXPRESS_CHECK], env=env)
        passed = health.returncode == 0 and owner.returncode == 0
    else:
        owner = command([*common, "--env", "PURPLE_FIXTURE_AUTH_MATERIAL", "--env", "DB_HOST=assessment-unavailable",
                         "--env", "DB_PASSWORD=assessment-fixture", "--entrypoint", "python", image,
                         "-B", "-c", DJANGO_CHECK], env=env)
        health = None
        passed = owner.returncode == 0
    details = parse_json(owner)
    if passed and app_name == "express":
        result, evidence, remediation = "successful_check", "Image-pinned Express health, owner/denial, and missing/invalid-auth checks; synthetic identities only.", "Keep the reviewed authentication and ownership checks in the defensive regression suite."
    elif passed:
        result, evidence, remediation = "successful_check", "Image-pinned Django PT-BAC-001 owner/denial check; synthetic identity only; no database-backed route invoked.", "Keep the reviewed ownership check in the defensive regression suite."
    else:
        result, evidence, remediation = "scanner_candidate", "Image-pinned defensive check did not meet its expected result; only status fields are retained when available.", "Review the failed defensive check against the app revision before proposing a fix."
    rows = [{**base_record("PT-BAC-001-check", app_name, revision, source_hash, image_id),
             "category": "reviewed_app_defensive_check", "result": result,
             "severity": "info" if passed else "high", "affected_location": "/rest/basket/:id",
             "evidence_source": evidence, "suggested_remediation": remediation,
             "observed": details if details else {"status": "passed" if passed else "failed"},
             "app_check_image": image,
             "app_check_exit_codes": {"policy": owner.returncode,
                                      **({"health": health.returncode} if health else {})}}]
    if health is not None:
        rows.append({**base_record("health-check", app_name, revision, source_hash, image_id),
                     "category": "reviewed_app_defensive_check",
                     "result": "successful_check" if health.returncode == 0 else "scanner_candidate",
                     "severity": "info" if health.returncode == 0 else "high",
                     "affected_location": "/health", "evidence_source": "Existing Express health.test.mjs in the pinned image; output contains status only.",
                     "suggested_remediation": "Keep the health response and framework-header regression check.",
                     "observed": {"status": "passed" if health.returncode == 0 else "failed"}})
    return rows


def image_source_hashes(app_name: str, app: dict, image_id: str | None, image: str) -> dict:
    if image_id is None:
        return {"status": "not_run", "reason": "assessment image unavailable", "files": {}}
    if app_name == "express":
        code = ("import crypto from 'node:crypto'; import fs from 'node:fs'; "
                "console.log(JSON.stringify(Object.fromEntries(['app.mjs','health.test.mjs'].map(f=>[f,"
                "crypto.createHash('sha256').update(fs.readFileSync('/app/'+f)).digest('hex')]))))")
        argv = ["docker", "run", "--rm", "--network", "none", "--read-only", "--entrypoint", "node",
                image, "--input-type=module", "-e", code]
    else:
        code = ("import hashlib,json; from pathlib import Path; "
                "print(json.dumps({f:hashlib.sha256(Path('/app/'+f).read_bytes()).hexdigest() "
                "for f in ['app.py']}))")
        argv = ["docker", "run", "--rm", "--network", "none", "--read-only", "--entrypoint", "python",
                image, "-B", "-c", code]
    result = command(argv)
    parsed = parse_json(result)
    return {"status": "passed" if parsed is not None and result.returncode == 0 else "not_run",
            "files": parsed or {}, "reason": None if parsed is not None and result.returncode == 0 else "image content hash check failed; output withheld"}


def git_revision() -> str:
    result = command(["git", "rev-parse", "HEAD"])
    return result.stdout.strip() if result.returncode == 0 else "unavailable"


def validate_report(report: dict) -> None:
    required = {"schema_version", "app", "repository_revision", "source_snapshot_sha256",
                "checks", "result_counts", "redaction"}
    if not required.issubset(report) or report["schema_version"] != "purple-team-assessment/v2":
        raise ValueError("assessment report schema is incomplete")
    check_fields = {"id", "app", "source_revision", "source_snapshot_sha256", "category", "result",
                    "severity", "affected_location", "evidence_source", "suggested_remediation"}
    allowed = {"scanner_candidate", "confirmed_finding", "successful_check", "not_run"}
    for check in report["checks"]:
        if not check_fields.issubset(check) or check["result"] not in allowed:
            raise ValueError("assessment check record is incomplete")
        if check["app"] != report["app"] or check["source_revision"] != report["repository_revision"]:
            raise ValueError("assessment check is not bound to its report revision")


def proposal_inventory(app_name: str, assessment: dict, assessment_path: Path) -> dict:
    """Report existing coverage and propose one missing authorization regression."""
    app = APPS[app_name]
    validate_report(assessment)
    if assessment["app"] != app_name or assessment["repository_revision"] != git_revision():
        raise ValueError("assessment report does not match the current app and checkout revision")
    current = snapshot(app)
    if assessment["source_snapshot_sha256"] != current["snapshot_sha256"]:
        raise ValueError("assessment report does not match the current app source snapshot")
    if assessment.get("source_and_traffic_configuration_unchanged") is not True:
        raise ValueError("assessment report records changed app or traffic configuration")

    source_dir = ROOT / app["source"]
    routes = json.loads((source_dir / "discovery-routes.json").read_text(encoding="utf-8"))
    source_file = "app.mjs" if app_name == "express" else "app.py"
    source = (source_dir / source_file).read_text(encoding="utf-8")
    auth_guard_present = bool(
        re.search(r"if\s*\(!principal\)\s*return response\.status\(401\)", source)
        if app_name == "express" else
        re.search(r"if\s+principal\s+is\s+None\s*:\s*return\s+JsonResponse\(\{[^}]*\},\s*status=401", source)
    )
    compose_text = (source_dir / "compose.yaml").read_text(encoding="utf-8")
    has_defensive_service = re.search(r"(?m)^  defensive:\s*$", compose_text) is not None
    test_files = [{"path": path.name, "sha256": digest(path)}
                  for path in sorted(source_dir.iterdir(), key=lambda item: item.name)
                  if path.is_file() and re.search(r"(?:test|spec)", path.name, re.IGNORECASE)]

    check_map = {row["id"]: row for row in assessment["checks"]}
    access_check = check_map.get("PT-BAC-001-check", {})
    owner_outcomes = access_check.get("observed", {})
    access_verified = (access_check.get("result") == "successful_check"
                       and owner_outcomes.get("owner") == 200
                       and owner_outcomes.get("other_owner") == 403)
    auth_negative_verified = (access_check.get("result") == "successful_check"
                              and owner_outcomes.get("missing_credentials") == 401
                              and owner_outcomes.get("invalid_credentials") == 401)
    security_checks = [{"id": row["id"], "route": row["affected_location"],
                        "result": row["result"]}
                       for row in assessment["checks"]
                       if row.get("category") == "reviewed_app_defensive_check"
                       and row.get("id") != "health-check"]
    health_check = check_map.get("health-check")

    protected_paths = [ROOT / app["source"] / name for name in app["files"]]
    protected_paths.extend(path for path in (
        ROOT / ".github" / "workflows" / "defensive-checks.yml",
        ROOT / "tests" / "compose-onboarding" / "shared" / "form-search-profiles.json",
        ROOT / "lab" / "protection" / "input_profiles.py",
        ROOT / "lab" / "onboarding.env",
    ) if path.is_file())
    before = {path.relative_to(ROOT).as_posix(): digest(path) for path in protected_paths}

    proposal = {
        "id": "PT-BAC-001-authentication-negative",
        "priority": "high",
        "route": access_check.get("affected_location", "/rest/basket/:id"),
        "control": "Reject basket reads without a valid authenticated owner.",
        "why": "The existing isolated check verifies owner success and cross-owner denial, but does not cover missing or invalid credentials.",
        "existing_coverage": {
            "status": "partial" if access_verified else "unverified",
            "assessment_check": access_check.get("id"),
            "observed_owner_status": owner_outcomes.get("owner"),
            "observed_cross_owner_status": owner_outcomes.get("other_owner"),
            "health_check_counts_as_security_coverage": False,
        },
        "expected_behavior": ("Requests with absent or invalid bearer credentials return HTTP 401 before owner lookup."
                              if auth_guard_present else None),
        "expected_behavior_status": "clear_from_current_source" if auth_guard_present else "unknown",
        "owner_review_required_before_assertion": not auth_guard_present,
        "suggested_test_location": (
            "scripts/assess_compose.py::EXPRESS_CHECK (existing isolated Node app check)"
            if app_name == "express" else
            "scripts/assess_compose.py::DJANGO_CHECK (existing isolated Django Client check)"
        ),
    }

    declared_routes = [
        {"method": route["method"], "route": route["route"],
         "fields": route.get("fields", [])}
        for route in routes.get("routes", [])
    ]
    assessed_routes = sorted({row["affected_location"] for row in assessment["checks"]
                              if str(row.get("affected_location", "")).startswith("/")})
    confirmed = [{"id": row["id"], "category": row["category"],
                  "route": row["affected_location"], "result": row["result"]}
                 for row in assessment["checks"] if row["result"] == "confirmed_finding"]
    candidates = [{"id": row["id"], "category": row["category"],
                  "route": row["affected_location"]}
                 for row in assessment["checks"] if row["result"] == "scanner_candidate"]

    unknown = [{
        "route": route["route"], "method": route["method"],
        "field_names": [field["field"] for field in route.get("fields", [])],
        "status": "unknown",
        "reason": "The input profile declares detector handoff, but no app-owned business or data-access policy is declared for this route.",
        "owner_review_required_before_assertion": True,
    } for route in declared_routes]
    if app_name == "django" and "health-check" not in check_map:
        unknown.append({"route": "/healthz", "method": "GET", "status": "unknown",
                        "reason": "The endpoint depends on PostgreSQL and was not exercised by the isolated assessment.",
                        "owner_review_required_before_assertion": True})

    after = {path.relative_to(ROOT).as_posix(): digest(path) for path in protected_paths}
    return {
        "schema_version": "purple-team-defensive-test-proposals/v1",
        "proposal_status": "coverage_verified" if auth_negative_verified else "ready_for_owner_review",
        "app": app_name,
        "repository_revision": assessment["repository_revision"],
        "source_snapshot_sha256": current["snapshot_sha256"],
        "assessment_report_sha256": digest(assessment_path),
        "image_id": assessment.get("installed_image", {}).get("actual_id"),
        "configured_test_suite": {
            "status": "partial" if has_defensive_service and test_files else "none",
            "defensive_compose_service_configured": has_defensive_service,
            "test_files": test_files,
            "assessment_security_checks": security_checks,
        },
        "routes": {
            "declared_input_routes": declared_routes,
            "input_manifest_sha256": digest(source_dir / "discovery-routes.json"),
            "routes_with_assessment_checks": assessed_routes,
            "scope_note": "The input-profile manifest covers detector-relevant routes, not necessarily every application route.",
        },
        "coverage": {
            "verified": ([{
                "control": "PT-BAC-001 owner read and cross-owner denial",
                "route": access_check.get("affected_location", "/rest/basket/:id"),
                "check_id": access_check.get("id"),
                "observed": {"owner": owner_outcomes.get("owner"),
                             "other_owner": owner_outcomes.get("other_owner")},
            }] if access_verified else []) + ([{
                "control": "Reject requests with absent or invalid bearer credentials before owner lookup.",
                "route": access_check.get("affected_location", "/rest/basket/:id"),
                "check_id": access_check.get("id"),
                "observed": {"missing_credentials": owner_outcomes.get("missing_credentials"),
                             "invalid_credentials": owner_outcomes.get("invalid_credentials")},
            }] if auth_negative_verified else []),
            "missing": [] if auth_negative_verified else [proposal["id"]],
            "unknown": unknown,
            "health_check": ({"result": health_check.get("result"),
                              "is_security_coverage": False}
                             if health_check else None),
        },
        "assessment_findings": {"confirmed": confirmed,
                                "scanner_candidates_not_confirmed": candidates},
        "proposals": [] if auth_negative_verified else [proposal],
        "read_only_verification": {
            "app_source_unchanged": all(before[key] == after[key] for key in before
                                         if key.startswith(app["source"] + "/")),
            "ci_configuration_unchanged": before[".github/workflows/defensive-checks.yml"] == after[".github/workflows/defensive-checks.yml"],
            "monitoring_configuration_unchanged": all(before[key] == after[key] for key in (
                "tests/compose-onboarding/shared/form-search-profiles.json",
                "lab/protection/input_profiles.py", "lab/onboarding.env")),
            "protected_input_sha256": after,
        },
    }


def assess(app_name: str, output: Path, *, expected_image_id: str | None = None,
           expected_assessment_base_id: str | None = None) -> dict:
    app = APPS[app_name]
    expected_image_id = expected_image_id or app["expected_image_id"]
    expected_assessment_base_id = expected_assessment_base_id or app["assessment_base_id"]
    source_dir = ROOT / app["source"]
    initial = snapshot(app)
    source_hash = initial["snapshot_sha256"]
    revision = git_revision()
    records = []
    target_paths = [str(source_dir / name) for name in app["files"]]

    installed_result = command(["docker", "image", "inspect", "--format", "{{.Id}}", app["image"]])
    installed_image_id = installed_result.stdout.strip() if installed_result.returncode == 0 else None
    base_result = command(["docker", "image", "inspect", "--format", "{{.Id}}", app["assessment_base"]])
    assessment_base_id = base_result.stdout.strip() if base_result.returncode == 0 else None
    assessment_image = f"purple-assessment/{app_name}:{secrets.token_hex(6)}"
    copy_files = [name for name in app["files"] if name in ("app.mjs", "health.test.mjs", "app.py")]
    dockerfile = f"FROM {app['assessment_base']}\nWORKDIR /app\nCOPY {' '.join(copy_files)} ./\n"
    build = None
    assessment_image_id = None
    build_context_removed = True
    if assessment_base_id == expected_assessment_base_id:
        with tempfile.TemporaryDirectory(prefix="purple-assessment-context-") as temp_context:
            for name in copy_files:
                shutil.copyfile(source_dir / name, Path(temp_context) / name)
            build = command(["docker", "build", "--network=none", "--pull=false", "--tag", assessment_image,
                             "--file", "-", temp_context], input_text=dockerfile, timeout=180)
        build_context_removed = not Path(temp_context).exists()
        built = command(["docker", "image", "inspect", "--format", "{{.Id}}", assessment_image])
        if build.returncode == 0 and built.returncode == 0:
            assessment_image_id = built.stdout.strip()

    semgrep_env = os.environ.copy()
    semgrep_env["SEMGREP_SEND_METRICS"] = "off"
    semgrep = command(["semgrep", "scan", "--config", str(RULES), "--json", "--metrics", "off",
                       "--disable-version-check", *target_paths], env=semgrep_env, timeout=120)
    semgrep_data = parse_json(semgrep)
    if semgrep_data is not None and semgrep.returncode in (0, 1):
        semgrep_data.setdefault("version", "unknown")
        records.extend(normalize_semgrep(semgrep_data, app_name=app_name, revision=revision,
                                         source_hash=source_hash, image_id=None))
    else:
        records.append({**base_record("static-analysis", app_name, revision, source_hash, installed_image_id),
                        "category": "static_source_analysis", "result": "not_run", "severity": "unrated",
                        "affected_location": app_name, "evidence_source": "Semgrep unavailable or local scan failed; diagnostic output withheld.",
                        "suggested_remediation": "Install the approved local scanner or review the failure and rerun."})

    secret_version = command(["detect-secrets", "--version"])
    secret_scan = command(["detect-secrets", "scan", "--all-files", "--no-verify", *target_paths], timeout=120)
    secret_data = parse_json(secret_scan)
    if secret_data is not None and secret_scan.returncode == 0:
        secret_data["version"] = secret_version.stdout.strip() or "unknown"
        records.extend(normalize_secrets(secret_data, app_name=app_name, revision=revision,
                                         source_hash=source_hash, image_id=None))
    else:
        records.append({**base_record("secret-scan", app_name, revision, source_hash, installed_image_id),
                        "category": "configuration_and_secrets", "result": "not_run", "severity": "unrated",
                        "affected_location": app_name, "evidence_source": "detect-secrets unavailable or scan failed; output withheld.",
                        "suggested_remediation": "Install the approved local scanner or review the failure and rerun."})

    compose = command(["docker", "compose", "--project-directory", str(source_dir),
                       "-f", str(source_dir / "compose.yaml"), "config", "--quiet"])
    records.append({**base_record("compose-config", app_name, revision, source_hash, None),
                    "category": "configuration", "result": "successful_check" if compose.returncode == 0 else "scanner_candidate",
                    "severity": "info" if compose.returncode == 0 else "high", "affected_location": f"{app['source']}/compose.yaml",
                    "evidence_source": "Docker Compose config validation; resolved output withheld.",
                    "suggested_remediation": "Correct the Compose configuration before onboarding."})

    grype_version = "unknown"
    grype_environment = os.environ.copy()
    grype_environment["GRYPE_CHECK_FOR_APP_UPDATE"] = "false"
    grype_version_result = command(["grype", "version"], env=grype_environment)
    version_match = re.search(r"^Version:\s*(\S+)", grype_version_result.stdout, re.MULTILINE)
    if version_match:
        grype_version = version_match.group(1)
    grype_status = command(["grype", "db", "status", "-o", "json"], timeout=20)
    grype_data = parse_json(grype_status)
    advisory_details = {key: grype_data.get(key) for key in ("schemaVersion", "built", "valid") if grype_data and key in grype_data}
    db_valid = bool(grype_status.returncode == 0 and grype_data and grype_data.get("valid") is True)
    if db_valid and assessment_image_id:
        grype_env = os.environ.copy()
        grype_env.update({"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"})
        scan = command(["grype", assessment_image, "-o", "json"], env=grype_env, timeout=180)
        scan_data = parse_json(scan)
        if scan_data and scan.returncode == 0:
            matches = scan_data.get("matches", [])
            records.extend({**base_record(f"advisory-{m.get('vulnerability', {}).get('id', 'unknown')}", app_name, revision, source_hash, assessment_image_id),
                            "category": "dependency_and_image_advisory", "result": "scanner_candidate",
                            "severity": str(m.get("vulnerability", {}).get("severity", "unrated")).lower(),
                            "affected_location": str(m.get("artifact", {}).get("name", "image package")),
                            "evidence_source": f"Grype {grype_version}; local advisory database {advisory_details.get('built', 'date unavailable')}",
                            "suggested_remediation": "Review the advisory and update to a supported fixed package when applicable."}
                           for m in matches)
            if not matches:
                records.append({**base_record("image-advisory-scan", app_name, revision, source_hash, assessment_image_id),
                                "category": "dependency_and_image_advisory", "result": "successful_check",
                                "severity": "info", "affected_location": assessment_image,
                                "evidence_source": f"Grype {grype_version}; local advisory database {advisory_details.get('built', 'date unavailable')}",
                                "suggested_remediation": "Repeat after the advisory database is refreshed through the approved process."})
        else:
            records.append({**base_record("image-advisory-scan", app_name, revision, source_hash, assessment_image_id),
                            "category": "dependency_and_image_advisory", "result": "not_run", "severity": "unrated",
                            "affected_location": assessment_image, "evidence_source": "Grype local scan failed; diagnostics withheld.",
                            "suggested_remediation": "Review the local scanner error and rerun without enabling automatic updates."})
    else:
        reason = (f"Local Grype advisory database is invalid or stale; database metadata: {advisory_details or 'unavailable'}."
                  if not db_valid else "The source-derived assessment image was unavailable.")
        records.append({**base_record("image-advisory-scan", app_name, revision, source_hash, assessment_image_id),
                        "category": "dependency_and_image_advisory", "result": "not_run", "severity": "unrated",
                        "affected_location": assessment_image, "evidence_source": f"Grype {grype_version}; {reason}",
                        "suggested_remediation": "Refresh advisory data only through the approved local process, then rerun."})

    records.append({**base_record("dependency-manifest-scan", app_name, revision, source_hash, None),
                    "category": "dependency_and_image_advisory", "result": "not_run", "severity": "unrated",
                    "affected_location": app["source"],
                    "evidence_source": "No package lock or standalone dependency manifest is present in the reference fixture.",
                    "suggested_remediation": "Add a reviewed lockfile if manifest-level advisory resolution is required."})
    unavailable_tools = [name for name in ("trivy", "pip-audit") if shutil.which(name) is None]
    for tool in unavailable_tools:
        records.append({**base_record(f"{tool}-availability", app_name, revision, source_hash, None),
                        "category": "dependency_and_image_advisory", "result": "not_run", "severity": "unrated",
                        "affected_location": app["source"],
                        "evidence_source": f"Optional local scanner {tool} is not installed; no remote service was contacted.",
                        "suggested_remediation": "Use an approved local scanner when its advisory data and dependency inputs are available."})

    image_sources = {"files": {}}
    if assessment_image_id:
        image_sources = image_source_hashes(app_name, app, assessment_image_id, assessment_image)
        workspace_code = {name: initial[f"{app['source']}/{name}"]
                          for name in copy_files}
        image_sources_match = image_sources.get("status") == "passed" and image_sources.get("files") == workspace_code
        records.append({**base_record("image-source-binding", app_name, revision, source_hash, assessment_image_id),
                        "category": "assessment_integrity",
                        "result": "successful_check" if image_sources_match else "scanner_candidate",
                        "severity": "info" if image_sources_match else "high",
                        "affected_location": assessment_image,
                        "evidence_source": "SHA-256 comparison of copied app/test source in the disposable image against the assessed workspace files.",
                        "suggested_remediation": "Review the image build input and source hashes when they differ.",
                        "observed": {"source_matches": image_sources_match}})
        records.extend(run_image_check(app_name, assessment_image, assessment_image_id, revision,
                                       source_hash, secrets.token_hex(24)))
    else:
        image_sources_match = False
        records.extend([
            {**base_record("image-source-binding", app_name, revision, source_hash, None),
             "category": "assessment_integrity", "result": "not_run", "severity": "unrated",
             "affected_location": assessment_image, "evidence_source": "Disposable image build did not complete; diagnostics withheld.",
             "suggested_remediation": "Verify the approved local base image and rerun."},
            {**base_record("PT-BAC-001-check", app_name, revision, source_hash, None),
             "category": "reviewed_app_defensive_check", "result": "not_run", "severity": "unrated",
             "affected_location": "/rest/basket/:id", "evidence_source": "Disposable image build did not complete; app check skipped.",
             "suggested_remediation": "Verify the approved local base image and rerun."},
        ])

    final = snapshot(app)
    unchanged = initial == final
    records.append({**base_record("read-only-snapshot", app_name, revision, source_hash, assessment_image_id),
                    "category": "assessment_integrity", "result": "successful_check" if unchanged else "scanner_candidate",
                    "severity": "info" if unchanged else "critical", "affected_location": app["source"],
                    "evidence_source": "SHA-256 before/after comparison of the declared source, test, Dockerfile, and Compose files.",
                    "suggested_remediation": "Investigate any changed app or traffic configuration files."})
    exists = command(["docker", "image", "inspect", "--format", "{{.Id}}", assessment_image])
    removal = command(["docker", "image", "rm", assessment_image], timeout=60) if exists.returncode == 0 else None
    removed = exists.returncode != 0 or bool(removal and removal.returncode == 0)
    records.append({**base_record("assessment-image-cleanup", app_name, revision, source_hash, assessment_image_id),
                    "category": "assessment_integrity", "result": "successful_check" if removed else "scanner_candidate",
                    "severity": "info" if removed else "high", "affected_location": assessment_image,
                    "evidence_source": "Temporary source-derived assessment image removal.",
                    "suggested_remediation": "Remove the temporary assessment image before completing the run."})

    installed_matches = installed_image_id == expected_image_id
    installed_sources = image_source_hashes(app_name, app, installed_image_id, app["image"])
    installed_code = {name: initial[f"{app['source']}/{name}"] for name in copy_files}
    installed_source_matches = installed_sources.get("status") == "passed" and installed_sources.get("files") == installed_code
    records.append({**base_record("installed-image-identity", app_name, revision, source_hash, installed_image_id),
                    "category": "assessment_integrity", "result": "successful_check" if installed_matches else "scanner_candidate",
                    "severity": "info" if installed_matches else "high", "affected_location": app["image"],
                    "evidence_source": "Local onboarding image ID compared with the pinned identity.",
                    "suggested_remediation": "Restore the pinned onboarding image before using this profile.",
                    "observed": {"identity_matches": installed_matches,
                                 "installed_image_source_matches_workspace": installed_source_matches}})
    records.append({**base_record("installed-image-source-binding", app_name, revision, source_hash, installed_image_id),
                    "category": "assessment_integrity",
                    "result": "successful_check" if installed_source_matches else "scanner_candidate",
                    "severity": "info" if installed_source_matches else "medium",
                    "affected_location": app["image"],
                    "evidence_source": "SHA-256 comparison of app/test source in the installed image against the assessed workspace files.",
                    "suggested_remediation": "Review and refresh the installed image when its source differs from the assessed checkout.",
                    "observed": {"source_matches": installed_source_matches}})
    output_rel = output.resolve().relative_to(ROOT).as_posix()
    records.sort(key=lambda row: (row["category"], row["affected_location"], row["id"]))
    report = {
        "schema_version": "purple-team-assessment/v2",
        "app": app_name,
        "repository_revision": revision,
        "source_snapshot_sha256": source_hash,
        "assessment_tool_sha256": digest(Path(__file__).resolve()),
        "rules_sha256": digest(RULES),
        "source_file_sha256": {name: value for name, value in final.items() if name != "snapshot_sha256"},
        "installed_image": {"reference": app["image"], "expected_id": expected_image_id,
                            "actual_id": installed_image_id, "identity_matches": installed_matches,
                            "embedded_source_matches_workspace": installed_source_matches,
                            "embedded_source_sha256": installed_sources.get("files", {})},
        "assessment_image": {"reference": assessment_image, "id": assessment_image_id,
                              "base_reference": app["assessment_base"], "base_id": assessment_base_id,
                              "expected_base_id": expected_assessment_base_id,
                              "base_identity_matches": assessment_base_id == expected_assessment_base_id,
                              "source_files_sha256": image_sources.get("files", {}) if assessment_image_id else {},
                              "source_files_match_workspace": image_sources_match, "removed": removed,
                              "build_context_removed": build_context_removed,
                              "build_exit_code": build.returncode if build else None},
        "tool_versions": {"semgrep": (semgrep_data or {}).get("version", "unavailable"),
                          "detect_secrets": (secret_data or {}).get("version", "unavailable"),
                          "grype": grype_version},
        "tool_availability": {"semgrep": shutil.which("semgrep") is not None,
                              "detect-secrets": shutil.which("detect-secrets") is not None,
                              "grype": shutil.which("grype") is not None,
                              "trivy": shutil.which("trivy") is not None,
                              "pip-audit": shutil.which("pip-audit") is not None},
        "advisory_data": {"grype": advisory_details},
        "report_path": output_rel,
        "source_and_traffic_configuration_unchanged": unchanged,
        "checks": records,
        "result_counts": {result: sum(row["result"] == result for row in records)
                          for result in ("scanner_candidate", "confirmed_finding", "successful_check", "not_run")},
        "redaction": {"raw_source_lines": False, "raw_secrets": False, "credentials": False,
                      "request_values": False, "scanner_output": "normalized before reporting"},
    }
    validate_report(report)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", choices=sorted(APPS))
    parser.add_argument("--output", type=Path, required=True,
                        help="JSON report path inside this checkout and outside the app source directory")
    parser.add_argument("--expected-image-id", type=str,
                        help="explicit sha256 image ID for a freshly built isolated CI app image")
    parser.add_argument("--expected-assessment-base-id", type=str,
                        help="explicit sha256 image ID for a freshly built isolated CI assessment base")
    args = parser.parse_args()
    for name in ("expected_image_id", "expected_assessment_base_id"):
        value = getattr(args, name)
        if value is not None and not valid_image_id(value):
            parser.error(f"--{name.replace('_', '-')} must be a full sha256 image ID")
    output = args.output if args.output.is_absolute() else ROOT / args.output
    source_dir = (ROOT / APPS[args.app]["source"]).resolve()
    try:
        output.resolve().relative_to(ROOT)
    except ValueError:
        parser.error("report output must be inside this checkout")
    try:
        output.resolve().relative_to(source_dir)
    except ValueError:
        pass
    else:
        parser.error("report output must be outside the app source directory")
    if not (ROOT / APPS[args.app]["source"] / APPS[args.app]["files"][0]).is_file():
        parser.error("the selected app source files are unavailable")
    report = assess(args.app, output, expected_image_id=args.expected_image_id,
                    expected_assessment_base_id=args.expected_assessment_base_id)
    print(json.dumps({"app": args.app, "report": report["report_path"],
                      "result_counts": report["result_counts"],
                      "source_and_traffic_configuration_unchanged": report["source_and_traffic_configuration_unchanged"]},
                     sort_keys=True))
    return 0 if report["source_and_traffic_configuration_unchanged"] else 1


if __name__ == "__main__":
    sys.exit(main())
