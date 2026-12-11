"""Run the self-contained, unprivileged checks installed by secure CI onboarding."""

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


ROOT = Path(os.environ.get("PURPLE_TEAM_CI_ROOT", Path(__file__).resolve().parents[1])).resolve()
POLICY_PATH = ROOT / "ci" / "security-policy.json"
REQUIRED_JOBS = ("unit", "semgrep", "secrets", "compose")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def read_policy() -> dict:
    try:
        value = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("security policy is missing or invalid") from error
    if value.get("schema_version") != "secure-ci-policy/v1":
        raise ValueError("unsupported security policy")
    return value


def context(policy: dict) -> dict:
    revision = os.environ.get("GITHUB_SHA", "")
    if not revision:
        result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                capture_output=True, text=True, check=False)
        revision = result.stdout.strip() if result.returncode == 0 else "unavailable"
    head = os.environ.get("PULL_REQUEST_HEAD_SHA", "") or revision
    return {
        "revision": revision,
        "pull_request_head": head,
        "policy_sha256": sha256_bytes(POLICY_PATH.read_bytes()),
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
    }


def write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run(argv: list[str], *, timeout: int = 900,
        env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    try:
        environment = os.environ.copy()
        if env:
            environment.update(env)
        return subprocess.run(argv, cwd=ROOT, env=environment, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout,
                              check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"required tool unavailable or timed out: {argv[0]}") from error


def version(tool: str) -> str:
    try:
        result = run([tool, "--version"], timeout=30)
    except RuntimeError:
        return "unavailable"
    return result.stdout.strip().splitlines()[0] if result.returncode == 0 and result.stdout.strip() else "unavailable"


def compose_issues(config: dict, policy: dict) -> list[dict]:
    issues: list[dict] = []
    services = config.get("services")
    if not isinstance(services, dict) or not services:
        return [{"check": "services", "reason": "no services"}]
    if policy.get("compose_test_service", policy["test_service"]) not in services:
        issues.append({"check": "test_service", "reason": "configured service missing"})
    for name, service in services.items():
        if service.get("privileged") is True:
            issues.append({"check": "privileged", "service": name})
        if service.get("network_mode") == "host":
            issues.append({"check": "host_network", "service": name})
        if service.get("ports"):
            issues.append({"check": "published_port", "service": name})
        for volume in service.get("volumes", []):
            if isinstance(volume, dict) and volume.get("type") == "bind":
                issues.append({"check": "host_bind_mount", "service": name})
    for name, network in (config.get("networks") or {}).items():
        if network.get("external") is True:
            issues.append({"check": "external_network", "network": name})
    return issues


def redact_semgrep_payload(payload: dict) -> tuple[list[dict], int]:
    findings = []
    for item in payload.get("results", []):
        extra = item.get("extra", {})
        severity = str(extra.get("severity", "WARNING")).upper()
        findings.append({
            "rule_id": item.get("check_id", "unknown"),
            "path": item.get("path", "unknown"),
            "line": (item.get("start") or {}).get("line"),
            "severity": severity,
            "disposition": "blocking" if severity == "ERROR" else "candidate",
        })
    return findings, len(payload.get("errors", []))


def redact_secret_payload(payload: dict) -> list[dict]:
    results = payload.get("results")
    if not isinstance(results, dict):
        raise ValueError("secret scanner schema is invalid")
    return [{"path": path, "type": row.get("type", "unknown"), "line": row.get("line_number")}
            for path, rows in results.items() for row in rows]


def separate_reviewed_secret_candidates(candidates: list[dict], policy: dict,
                                        root: Path = ROOT) -> tuple[list[dict], list[dict]]:
    release_tools = policy.get("release_tools", {})
    checksums = {spec.get("sha256") for platforms in release_tools.values() if isinstance(platforms, dict)
                 for spec in platforms.values() if isinstance(spec, dict)} if isinstance(release_tools, dict) else set()
    reviewed_files = {}
    for item in policy.get("reviewed_fixture_files", []):
        path = str(item.get("path", "")).replace("\\", "/")
        parts = Path(path).parts
        if not path or Path(path).is_absolute() or ".." in parts:
            continue
        try:
            actual = sha256_bytes((root / Path(path)).read_bytes())
        except OSError:
            continue
        if actual == item.get("sha256"):
            reviewed_files[path] = actual
            checksums.add(actual)
    blocked, reviewed = [], []
    dockerfile = str(policy.get("dockerfile", "Dockerfile")).replace("\\", "/")
    for candidate in candidates:
        path = str(candidate.get("path", "")).replace("\\", "/")
        line_number = candidate.get("line")
        candidate_type = candidate.get("type")
        # shortcut: the full file digest is the review boundary; use candidate baselines if fixture files become editable inputs.
        reviewed_fixture_file = path in reviewed_files
        if reviewed_fixture_file:
            reviewed.append(candidate)
            continue
        if path not in ("ci/security-policy.json", dockerfile):
            blocked.append(candidate)
            continue
        if not isinstance(line_number, int) or isinstance(line_number, bool) or line_number < 1:
            blocked.append(candidate)
            continue
        try:
            lines = (root / path).read_text(encoding="utf-8").splitlines()
            line = lines[line_number - 1].strip()
        except (OSError, IndexError):
            blocked.append(candidate)
            continue
        checksum_prefix = '"sha256": "'
        checksum_value = (line[len(checksum_prefix):-2] if line.endswith('\",') else
                          line[len(checksum_prefix):-1] if line.startswith(checksum_prefix) and line.endswith('"') else "")
        known_release_checksum = (
            path == "ci/security-policy.json"
            and candidate_type == "Hex High Entropy String"
            and line.startswith(checksum_prefix)
            and checksum_value in checksums
        )
        pinned_base_image_digest = (
            path == dockerfile
            and candidate_type == "Hex High Entropy String"
            and re.fullmatch(r"(?i:FROM)\s+(?:--platform=\S+\s+)?[^@\s]+@sha256:[0-9a-f]{64}", line)
            is not None
        )
        (reviewed if known_release_checksum or pinned_base_image_digest else blocked).append(candidate)
    return blocked, reviewed


def django_fixture_environment(policy: dict) -> dict[str, str]:
    args = ["docker", "compose"]
    for compose_file in policy["compose_files"]:
        args.extend(["-f", compose_file])
    result = run([*args, "config", "--format", "json"], timeout=60)
    try:
        config = json.loads(result.stdout) if result.returncode == 0 else {}
        environment = config["services"][policy["app_service"]]["environment"]
        values = {name: environment[name] for name in
                  ("DB_PASSWORD", "PURPLE_FIXTURE_AUTH_MATERIAL")}
    except (KeyError, TypeError, json.JSONDecodeError):
        raise RuntimeError("reviewed Django fixture environment is invalid")
    if any(not isinstance(value, str) or not value for value in values.values()):
        raise RuntimeError("reviewed Django fixture environment is incomplete")
    return values


def django_image_test(policy: dict, app_image: str, test_image: str) -> tuple[bool, bool]:
    environment = django_fixture_environment(policy)
    build = run(["docker", "build", "--platform", "linux/amd64", "--network", "none",
                 "--build-arg", f"APP_IMAGE={app_image}", "--tag", test_image,
                 "--file", "ci/Dockerfile.test", "ci"], timeout=900)
    try:
        if build.returncode:
            passed = False
        else:
            test = run(["docker", "run", "--rm", "--network", "none", "--env", "DB_HOST=db",
                        "--env", "DB_PASSWORD", "--env", "PURPLE_FIXTURE_AUTH_MATERIAL", test_image],
                       timeout=300, env={**environment, "DB_HOST": "db"})
            passed = test.returncode == 0
    finally:
        inspect = run(["docker", "image", "inspect", "--format", "{{.Id}}", test_image], timeout=60)
        removed = ("no such image" in inspect.stderr.lower() if inspect.returncode else
                   run(["docker", "image", "rm", test_image], timeout=120).returncode == 0)
    return passed, removed


def compose_report(policy: dict) -> dict:
    compose_version = run(["docker", "compose", "version", "--short"], timeout=30)
    args = ["docker", "compose"]
    for compose_file in policy["compose_files"]:
        args.extend(["-f", compose_file])
    args.extend(["config", "--format", "json"])
    result = run(args, timeout=120)
    base = {"check": "compose", "tool": "docker compose",
            "tool_version": compose_version.stdout.strip() if compose_version.returncode == 0 else "unavailable",
            **context(policy)}
    if result.returncode != 0:
        return {**base, "result": "failed", "reason": "Compose configuration could not be rendered"}
    try:
        config = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {**base, "result": "failed", "reason": "Compose returned malformed configuration"}
    issues = compose_issues(config, policy)
    return {**base, "result": "passed" if not issues else "failed", "issues": issues}


def semgrep_report(policy: dict) -> dict:
    raw = run(["semgrep", "scan", "--config", policy["semgrep_config"], "--json", "--quiet", "."], timeout=900)
    base = {"check": "semgrep", "tool": "semgrep", "tool_version": version("semgrep"), **context(policy)}
    if raw.returncode != 0:
        return {**base, "result": "failed", "reason": "Semgrep did not complete"}
    try:
        payload = json.loads(raw.stdout)
    except json.JSONDecodeError:
        return {**base, "result": "failed", "reason": "Semgrep returned malformed output"}
    findings, parse_errors = redact_semgrep_payload(payload)
    blocked = any(row["disposition"] == "blocking" for row in findings) or parse_errors > 0
    return {**base, "result": "failed" if blocked else "passed", "findings": findings,
            "parse_error_count": parse_errors,
            "redaction": {"source_lines": False, "source_snippets": False}}


def secrets_report(policy: dict) -> dict:
    raw = run(["detect-secrets", "scan"], timeout=900)
    base = {"check": "secrets", "tool": "detect-secrets", "tool_version": version("detect-secrets"), **context(policy)}
    if raw.returncode != 0:
        return {**base, "result": "failed", "reason": "secret scanner did not complete"}
    try:
        payload = json.loads(raw.stdout)
    except json.JSONDecodeError:
        return {**base, "result": "failed", "reason": "secret scanner returned malformed output"}
    try:
        candidates = redact_secret_payload(payload)
    except ValueError:
        return {**base, "result": "failed", "reason": "secret scanner schema is invalid"}
    candidates, reviewed = separate_reviewed_secret_candidates(candidates, policy)
    return {**base, "result": "failed" if candidates else "passed", "candidates": candidates,
            "reviewed_nonsecret_candidates": reviewed,
            "redaction": {"secret_values": False, "secret_hashes": False}}


def unit_report(policy: dict) -> dict:
    image = f"purple-secure-ci/check:{uuid.uuid4().hex[:12]}"
    docker_version = run(["docker", "version", "--format", "{{.Client.Version}}/{{.Server.Version}}"], timeout=30)
    if policy.get("test_mode") == "django-client":
        test_image = f"{image}-django-test"
        build = run(["docker", "build", "--pull", "--platform", "linux/amd64", "--file", policy["dockerfile"],
                     "--tag", image, policy["build_context"]], timeout=1800)
        if build.returncode:
            removed = run(["docker", "image", "rm", image], timeout=120)
            return {"check": "unit", "result": "failed", "reason": "fixture image build failed",
                    "docker_version": docker_version.stdout.strip() if docker_version.returncode == 0 else "unavailable",
                    "image_removed": removed.returncode == 0, "test_result": "not_run", **context(policy)}
        try:
            test_passed, test_image_removed = django_image_test(policy, image, test_image)
        finally:
            image_removed = run(["docker", "image", "rm", image], timeout=120)
        return {"check": "unit", "result": "passed" if test_passed and test_image_removed and image_removed.returncode == 0 else "failed",
                "docker_version": docker_version.stdout.strip() if docker_version.returncode == 0 else "unavailable",
                "image_removed": test_image_removed and image_removed.returncode == 0,
                "test_result": "passed" if test_passed else "failed", **context(policy)}
    dockerfile = policy["dockerfile"]
    build = run(["docker", "build", "--pull", "--platform", "linux/amd64", "--file", dockerfile,
                 "--tag", image, policy["build_context"]], timeout=1800)
    if build.returncode != 0:
        return {"check": "unit", "result": "failed", "reason": "fixture image build failed",
                "docker_version": docker_version.stdout.strip() if docker_version.returncode == 0 else "unavailable",
                "image_removed": True, **context(policy)}
    test = run(["docker", "run", "--rm", "--network", "none", "--entrypoint", "node", image,
                "--test", f"/app/{policy['test_file']}"], timeout=300)
    removal = run(["docker", "image", "rm", image], timeout=120)
    return {"check": "unit", "result": "passed" if test.returncode == 0 and removal.returncode == 0 else "failed",
            "docker_version": docker_version.stdout.strip() if docker_version.returncode == 0 else "unavailable",
            "image_removed": removal.returncode == 0,
            "test_result": "passed" if test.returncode == 0 else "failed", **context(policy)}


def aggregate(results: dict[str, str]) -> dict:
    missing = sorted(set(REQUIRED_JOBS) - results.keys())
    extra = sorted(results.keys() - set(REQUIRED_JOBS))
    failed = {name: results.get(name) for name in REQUIRED_JOBS if results.get(name) != "success"}
    if missing or extra or failed:
        raise ValueError(json.dumps({"missing": missing, "extra": extra, "not_success": failed}, sort_keys=True))
    return {"result": "passed", "required_jobs": {name: "success" for name in REQUIRED_JOBS}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("unit", "semgrep", "secrets", "compose"):
        sub = actions.add_parser(action)
        sub.add_argument("--output", type=Path, required=True)
    gate = actions.add_parser("aggregate")
    for name in REQUIRED_JOBS:
        gate.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    try:
        policy = read_policy()
        if args.action == "aggregate":
            report = aggregate({name: getattr(args, name) for name in REQUIRED_JOBS})
            print(json.dumps(report, sort_keys=True))
            return 0
        report = {"unit": unit_report, "semgrep": semgrep_report,
                  "secrets": secrets_report, "compose": compose_report}[args.action](policy)
        write_report(args.output, report)
        print(json.dumps({"check": args.action, "result": report["result"],
                          "report": str(args.output)}, sort_keys=True))
        return 0 if report["result"] == "passed" else 1
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
        print(json.dumps({"result": "failed", "reason": str(error)}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
