"""Build, scan, approve, and run one immutable local release artifact."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import security_ci


ROOT = Path(os.environ.get("PURPLE_TEAM_CI_ROOT", Path(__file__).resolve().parents[1])).resolve()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_digest(value: dict) -> str:
    payload = {key: item for key, item in value.items() if key != "release_digest"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def image_matches_scanned_image_id(image_id: str, scanned_image: dict) -> bool:
    return image_id in {scanned_image.get("manifest_digest"), scanned_image.get("config_digest")}


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def remove_image(reference: str) -> bool:
    inspect = command(["docker", "image", "inspect", "--format", "{{.Id}}", reference], timeout=60)
    if inspect.returncode:
        return True
    return command(["docker", "image", "rm", reference], timeout=120).returncode == 0


def read_policy() -> dict:
    value = json.loads((ROOT / "ci" / "security-policy.json").read_text(encoding="utf-8"))
    if value.get("schema_version") != "secure-ci-policy/v1":
        raise ValueError("unsupported security policy")
    return value


def command(argv: list[str], *, timeout: int = 900, cwd: Path = ROOT,
            env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    try:
        environment = os.environ.copy()
        if env:
            environment.update(env)
        return subprocess.run(argv, cwd=cwd, env=environment, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"required tool unavailable or timed out: {argv[0]}") from error


def failure_diagnostic(result: subprocess.CompletedProcess, *, fallback: str) -> dict:
    output = f"{result.stdout or ''}\n{result.stderr or ''}"
    lowered = output.lower()
    if "toomanyrequests" in lowered or "too many requests" in lowered or "rate limit" in lowered:
        failure_class = "registry_rate_limited"
    elif "no space left on device" in lowered:
        failure_class = "runner_disk_full"
    elif any(value in lowered for value in ("network is unreachable", "connection reset", "i/o timeout",
                                             "tls handshake timeout", "context deadline exceeded")):
        failure_class = "network_error"
    else:
        failure_class = fallback

    steps = {match.group(1): match.group(2) for match in
             re.finditer(r"(?m)^#(\d+)\s+\[((?:\d+/\d+)|internal)\]", output)}
    failed = re.search(r"(?m)^#(\d+)\s+ERROR(?:\s|:)", output)
    return {"exit_code": result.returncode, "failure_class": failure_class,
            "build_step": steps.get(failed.group(1)) if failed else None}


def require_tool_version(executable: str, expected: str) -> str:
    result = command([executable, "version"], timeout=30)
    if result.returncode:
        result = command([executable, "--version"], timeout=30)
    text = (result.stdout + "\n" + result.stderr).strip()
    match = re.search(r"(?<![0-9])v?([0-9]+\.[0-9]+\.[0-9]+)(?![0-9])", text)
    actual = match.group(1) if match else "unavailable"
    if result.returncode or actual != expected:
        raise RuntimeError(f"{executable} version mismatch: expected {expected}, observed {actual}")
    return actual


def tool_platform() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    if machine in ("amd64", "x86_64"):
        arch = "amd64"
    elif machine in ("arm64", "aarch64"):
        arch = "arm64"
    else:
        raise ValueError("only amd64 and arm64 release tools are supported")
    if system not in ("linux", "windows"):
        raise ValueError("only Linux and Windows release tool downloads are supported")
    return f"{system}-{arch}"


def install_tools(bin_dir: Path) -> dict:
    policy = read_policy()
    asset_platform = tool_platform()
    assets = policy["release_tools"][asset_platform]
    bin_dir.mkdir(parents=True, exist_ok=True)
    installed = {}
    for name in ("syft", "grype"):
        spec = assets[name]
        suffix = ".exe" if asset_platform.startswith("windows-") else ""
        destination = bin_dir / f"{name}{suffix}"
        if not destination.is_file():
            with tempfile.TemporaryDirectory(prefix="secure-ci-tool-") as temporary:
                archive = Path(temporary) / spec["filename"]
                urllib.request.urlretrieve(spec["url"], archive)
                if sha256_file(archive) != spec["sha256"]:
                    raise RuntimeError(f"official {name} archive checksum mismatch")
                if archive.suffix == ".zip":
                    with zipfile.ZipFile(archive) as package:
                        matches = [item for item in package.namelist()
                                   if Path(item).name == f"{name}{suffix}"]
                        if len(matches) != 1:
                            raise RuntimeError(f"official {name} archive layout is invalid")
                        with package.open(matches[0]) as source, destination.open("wb") as target:
                            shutil.copyfileobj(source, target)
                else:
                    with tarfile.open(archive, "r:gz") as package:
                        matches = [item for item in package.getmembers()
                                   if Path(item.name).name == name and item.isfile()]
                        if len(matches) != 1:
                            raise RuntimeError(f"official {name} archive layout is invalid")
                        source = package.extractfile(matches[0])
                        if source is None:
                            raise RuntimeError(f"official {name} binary is missing")
                        with source, destination.open("wb") as target:
                            shutil.copyfileobj(source, target)
                    destination.chmod(0o755)
        installed[name] = str(destination)
        require_tool_version(str(destination), policy["tool_versions"][name])
    return {"platform": asset_platform, "tools": installed,
            "versions": policy["tool_versions"]}


def archive_identity(path: Path) -> dict:
    try:
        with tarfile.open(path, "r:*") as package:
            index_member = package.getmember("index.json")
            index_stream = package.extractfile(index_member)
            if index_stream is None:
                raise ValueError("OCI index is unreadable")
            index = json.load(index_stream)
            manifests = index.get("manifests", [])
            if len(manifests) != 1:
                raise ValueError("OCI archive must contain exactly one platform manifest")
            manifest_digest = manifests[0]["digest"]
            algorithm, value = manifest_digest.split(":", 1)
            if algorithm != "sha256":
                raise ValueError("OCI manifest must use SHA-256")
            manifest_member = package.getmember(f"blobs/sha256/{value}")
            manifest_stream = package.extractfile(manifest_member)
            if manifest_stream is None:
                raise ValueError("OCI manifest is unreadable")
            manifest_bytes = manifest_stream.read()
            if hashlib.sha256(manifest_bytes).hexdigest() != value:
                raise ValueError("OCI manifest digest mismatch")
            manifest = json.loads(manifest_bytes)
            config_digest = manifest["config"]["digest"]
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", config_digest):
                raise ValueError("OCI image config digest is invalid")
            config_member = package.getmember(f"blobs/sha256/{config_digest.split(':', 1)[1]}")
            config_stream = package.extractfile(config_member)
            if config_stream is None:
                raise ValueError("OCI image config is unreadable")
            with config_stream:
                if hashlib.sha256(config_stream.read()).hexdigest() != config_digest.split(":", 1)[1]:
                    raise ValueError("OCI image config digest mismatch")
            return {"manifest_digest": manifest_digest, "config_digest": config_digest,
                    "archive_sha256": sha256_file(path), "media_type": manifest.get("mediaType")}
    except (OSError, KeyError, json.JSONDecodeError, tarfile.TarError) as error:
        raise ValueError("release artifact is not a valid OCI image archive") from error


def db_built_at(scan: dict, status: dict) -> tuple[str | None, str | None, int | None]:
    scan = scan if isinstance(scan, dict) else {}
    status = status if isinstance(status, dict) else {}
    db = (scan.get("descriptor") or {}).get("db") or {}
    db = db if isinstance(db, dict) else {}
    scan_status = db.get("status") if isinstance(db.get("status"), dict) else {}
    status_db = status.get("status") if isinstance(status.get("status"), dict) else status
    sources = (db, scan_status, status_db)
    field = lambda name: next((source.get(name) for source in sources if source.get(name) is not None), None)
    built = field("built") or field("builtAt")
    version = field("version")
    schema_value = field("schemaVersion")
    schema = None
    if isinstance(schema_value, str):
        match = re.fullmatch(r"v?(\d+)(?:\.\d+\.\d+)?", schema_value)
        if match:
            schema = int(match.group(1))
            if "." in schema_value:
                version = version or (schema_value if schema_value.startswith("v") else f"v{schema_value}")
    elif isinstance(schema_value, int) and not isinstance(schema_value, bool):
        schema = schema_value
    if not built:
        return None, version, schema
    try:
        parsed = datetime.fromisoformat(str(built).replace("Z", "+00:00"))
    except ValueError:
        return None, version, schema
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(), version, schema


def db_status_valid(status: dict) -> bool:
    return isinstance(status, dict) and status.get("valid") is True


def evaluate_release(*, scan: dict, db_built: str | None, now: datetime,
                     max_db_age_hours: int, evidence_ok: bool, artifact_ok: bool,
                     test_ok: bool, source_checks_ok: bool) -> tuple[str, list[str], dict[str, int]]:
    severities = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Negligible": 0, "Unknown": 0}
    for match in scan.get("matches", []):
        severity = ((match.get("vulnerability") or {}).get("severity") or "Unknown").title()
        severities[severity if severity in severities else "Unknown"] += 1
    reasons = []
    if not evidence_ok:
        reasons.append("required SBOM or scan evidence is missing or invalid")
    if not artifact_ok:
        reasons.append("scanned artifact identity does not match the release artifact")
    if not source_checks_ok:
        reasons.append("a required source or Compose check failed")
    if not test_ok:
        reasons.append("the image test failed")
    if db_built is None:
        reasons.append("advisory database build time is unavailable")
    else:
        built = datetime.fromisoformat(db_built.replace("Z", "+00:00"))
        age_hours = (now.astimezone(timezone.utc) - built.astimezone(timezone.utc)).total_seconds() / 3600
        if age_hours < 0 or age_hours > max_db_age_hours:
            reasons.append("advisory database is outside the freshness window")
    if severities["Critical"] or severities["High"]:
        reasons.append("blocking Critical or High advisory found")
    if severities["Unknown"]:
        reasons.append("advisory severity is unknown")
    return ("eligible" if not reasons else "held"), reasons, severities


def verify_image_scan(archive: Path, sbom_path: Path, scan_path: Path, db_status_path: Path,
                      loaded_image_id: str, *, max_db_age_hours: int = 168) -> dict:
    identity = archive_identity(archive)
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    scan = json.loads(scan_path.read_text(encoding="utf-8"))
    db_status = json.loads(db_status_path.read_text(encoding="utf-8"))
    db_built, db_version, db_schema = db_built_at(scan, db_status)
    evidence_ok = bool(isinstance(sbom, dict) and sbom.get("bomFormat") == "CycloneDX"
                       and isinstance(scan, dict) and isinstance(scan.get("matches"), list)
                       and db_status_valid(db_status) and db_built and db_version and db_schema is not None)
    artifact_ok = image_matches_scanned_image_id(loaded_image_id, identity)
    decision, reasons, severities = evaluate_release(
        scan=scan if isinstance(scan, dict) else {}, db_built=db_built,
        now=datetime.now(timezone.utc), max_db_age_hours=max_db_age_hours,
        evidence_ok=evidence_ok, artifact_ok=artifact_ok, test_ok=True, source_checks_ok=True)
    return {"schema_version": "secure-ci-image-scan/v1", "decision": decision,
            "reasons": reasons, "severity_counts": severities,
            "image": {"manifest_digest": identity["manifest_digest"],
                      "scanned_config_digest": identity["config_digest"],
                      "loaded_image_id": loaded_image_id,
                      "identity_matches": artifact_ok},
            "sbom": {"format": sbom.get("bomFormat") if isinstance(sbom, dict) else None,
                     "valid": isinstance(sbom, dict) and sbom.get("bomFormat") == "CycloneDX"},
            "advisory_database": {"valid": db_status_valid(db_status), "built_at_utc": db_built,
                                  "version": db_version, "schema": db_schema,
                                  "max_age_hours": max_db_age_hours}}


def git_revision() -> str:
    result = command(["git", "rev-parse", "HEAD"], timeout=30)
    if result.returncode:
        raise RuntimeError("release must run inside a Git checkout")
    return result.stdout.strip()


def clean_checkout() -> bool:
    result = command(["git", "status", "--porcelain=v1", "--untracked-files=all"], timeout=30)
    return result.returncode == 0 and not result.stdout.strip()


def release_run(output: Path, expected_revision: str | None = None) -> dict:
    policy = read_policy()
    if output.exists() and any(output.iterdir()):
        raise ValueError("release output directory must be new or empty")
    output.mkdir(parents=True, exist_ok=True)
    revision = git_revision()
    if expected_revision and revision != expected_revision:
        raise RuntimeError("checked out revision does not match the requested release revision")
    if not clean_checkout():
        raise RuntimeError("trusted release requires a clean checkout")

    source_reports = {}
    for name, function in (("semgrep", security_ci.semgrep_report),
                           ("secrets", security_ci.secrets_report),
                           ("compose", security_ci.compose_report)):
        report = function(policy)
        source_reports[name] = report
        write_json(output / f"{name}.json", report)
    source_checks_ok = all(item["result"] == "passed" for item in source_reports.values())

    revision_tag = f"release-{revision[:12]}"
    app_name = "django" if policy.get("app_profile") == "django-compose" else "express"
    image_tag = f"purple-onboarding-{app_name}:{revision_tag}"
    test_harness = None
    if policy.get("test_mode") == "django-client":
        test_harness = {
            "mode": "django-client",
            "script": {"path": policy["test_file"], "sha256": sha256_file(ROOT / policy["test_file"])},
            "dockerfile": {"path": "ci/Dockerfile.test", "sha256": sha256_file(ROOT / "ci" / "Dockerfile.test")},
        }
    archive = output / "candidate.oci.tar"
    build = command(["docker", "buildx", "build", "--platform", "linux/amd64", "--provenance=false",
                     "--sbom=false", "--file", policy["dockerfile"], "--tag", image_tag,
                     "--output", f"type=oci,dest={archive.as_posix()}", policy["build_context"]], timeout=1800)
    build_ok = build.returncode == 0 and archive.is_file()
    build_diagnostic = None if build_ok else failure_diagnostic(
        build, fallback="build_failed" if build.returncode else "oci_output_missing")
    identity = archive_identity(archive) if build_ok else None

    syft_path = os.environ.get("SYFT_BIN", "syft")
    grype_path = os.environ.get("GRYPE_BIN", "grype")
    syft_version = require_tool_version(syft_path, policy["tool_versions"]["syft"])
    grype_version = require_tool_version(grype_path, policy["tool_versions"]["grype"])
    sbom = output / "candidate.cdx.json"
    scan_path = output / "grype.json"
    db_status_path = output / "grype-db-status.json"
    if build_ok:
        sbom_result = command([syft_path, f"oci-archive:{archive.as_posix()}",
                               "--output", f"cyclonedx-json={sbom.as_posix()}"], timeout=900)
        sbom_ok = sbom_result.returncode == 0 and sbom.is_file()
        if sbom_ok:
            try:
                sbom_payload = json.loads(sbom.read_text(encoding="utf-8"))
                sbom_ok = isinstance(sbom_payload, dict) and sbom_payload.get("bomFormat") == "CycloneDX"
            except (OSError, json.JSONDecodeError):
                sbom_ok = False
    else:
        sbom_ok = False
    if sbom_ok:
        scan_result = command([grype_path, f"sbom:{sbom.as_posix()}", "--output", "json"], timeout=1800)
        scan_ok = scan_result.returncode == 0
        if scan_ok:
            try:
                scan = json.loads(scan_result.stdout)
                scan_ok = isinstance(scan, dict) and isinstance(scan.get("matches"), list)
            except json.JSONDecodeError:
                scan_ok = False
                scan = {}
            if scan_ok:
                scan_path.write_text(scan_result.stdout, encoding="utf-8")
            else:
                scan = {}
        else:
            scan = {}
    else:
        scan_ok = False
        scan = {}
    db_status_result = command([grype_path, "db", "status", "--output", "json"], timeout=60)
    db_status_ok = db_status_result.returncode == 0
    if db_status_ok:
        try:
            db_status = json.loads(db_status_result.stdout)
        except json.JSONDecodeError:
            db_status = {}
            db_status_ok = False
        db_status_ok = db_status_ok and isinstance(db_status, dict)
        if db_status_ok:
            db_status_path.write_text(db_status_result.stdout, encoding="utf-8")
    else:
        db_status = {}
    db_built, db_version, db_schema = db_built_at(scan, db_status)
    db_metadata_ok = bool(db_status_ok and db_status_valid(db_status) and db_built and db_version and db_schema is not None)
    db_diagnostic = None if db_metadata_ok else failure_diagnostic(
        db_status_result, fallback="database_metadata_unavailable")

    loaded = command(["docker", "load", "--input", str(archive)], timeout=600) if build_ok else None
    inspected = command(["docker", "image", "inspect", "--format", "{{.Id}}", image_tag], timeout=60) if loaded and loaded.returncode == 0 else None
    loaded_identity_ok = bool(inspected and inspected.returncode == 0
                              and image_matches_scanned_image_id(inspected.stdout.strip(), identity))
    image_id = inspected.stdout.strip() if loaded_identity_ok else None
    if loaded_identity_ok and test_harness:
        test_image = f"purple-secure-ci/django-test:{revision[:12]}"
        test_ok, test_image_removed = security_ci.django_image_test(policy, image_tag, test_image)
        test_ok = test_ok and test_image_removed
    else:
        image_test = command(["docker", "run", "--rm", "--network", "none", "--entrypoint", "node",
                              image_id, "--test", f"/app/{policy['test_file']}"], timeout=300) if loaded_identity_ok else None
        test_ok = bool(image_test and image_test.returncode == 0)

    evidence_ok = bool(sbom_ok and scan_ok and db_metadata_ok and identity)
    artifact_ok = bool(identity and loaded_identity_ok and sbom_ok)
    scan_time = datetime.now(timezone.utc)
    decision, reasons, severities = evaluate_release(
        scan=scan, db_built=db_built, now=scan_time,
        max_db_age_hours=policy["max_grype_db_age_hours"], evidence_ok=evidence_ok,
        artifact_ok=artifact_ok, test_ok=test_ok, source_checks_ok=source_checks_ok and build_ok)
    release = {
        "schema_version": "secure-ci-release/v1",
        "repository_id": policy["repository_id"],
        "source_revision": revision,
        "created_at_utc": scan_time.isoformat(),
        "policy_version": policy["policy_version"],
        "policy_sha256": hashlib.sha256((ROOT / "ci" / "security-policy.json").read_bytes()).hexdigest(),
        "checks": {**{name: item["result"] for name, item in source_reports.items()},
                   "build": "passed" if build_ok else "failed",
                   "image_test": "passed" if test_ok else "failed"},
        "tools": {"syft": syft_version, "grype": grype_version},
        "advisory_database": {"valid": db_status_valid(db_status), "built_at_utc": db_built, "version": db_version,
                               "schema": db_schema, "max_age_hours": policy["max_grype_db_age_hours"]},
        "diagnostics": {name: item for name, item in (("docker_build", build_diagnostic),
                                                       ("grype_db_status", db_diagnostic)) if item is not None},
        "image": ({"reference": image_tag, "platform": "linux/amd64", **identity} if identity else None),
        **({"test_harness": test_harness} if test_harness else {}),
        "evidence": {
            "sbom": {"path": sbom.name if sbom_ok else None,
                     "sha256": sha256_file(sbom) if sbom_ok else None,
                     "format": "CycloneDX JSON"},
            "grype_scan": {"path": scan_path.name if scan_ok else None,
                           "sha256": sha256_file(scan_path) if scan_ok else None},
            "database_status": {"path": db_status_path.name if db_status_ok else None,
                                 "sha256": sha256_file(db_status_path) if db_status_ok else None},
        },
        "severity_counts": severities,
        "decision": decision,
        "hold_reasons": reasons,
    }
    release["release_digest"] = canonical_digest(release)
    write_json(output / "release-record.json", release)
    return {"release_record": release, "decision": decision, "output": str(output)}


def validate_approval(release: dict, approval: dict, *, allow_simulation: bool = False) -> None:
    if release.get("schema_version") != "secure-ci-release/v1" or release.get("decision") != "eligible":
        raise ValueError("only an eligible release can be approved")
    if release.get("release_digest") != canonical_digest(release):
        raise ValueError("release record digest is invalid")
    if approval.get("schema_version") != "secure-ci-promotion-approval/v1":
        raise ValueError("promotion approval schema is invalid")
    if approval.get("decision") != "approve":
        raise ValueError("promotion requires an affirmative owner approval")
    if approval.get("release_digest") != release["release_digest"]:
        raise ValueError("approval does not match the release record")
    if approval.get("image_manifest_digest") != release["image"]["manifest_digest"]:
        raise ValueError("approval does not match the scanned image digest")
    if approval.get("repository_id") != release["repository_id"] or approval.get("source_revision") != release["source_revision"]:
        raise ValueError("approval target or source revision does not match the release")
    if not approval.get("approved_by") or not approval.get("approved_at_utc"):
        raise ValueError("approval identity and time are required")
    if approval.get("simulation") is True and not allow_simulation:
        raise ValueError("simulated approval is accepted only by an explicitly disposable check")


def stage_compose(release: dict, archive: Path, output: Path, test_image: str | None = None) -> Path:
    image = release["image"]
    if sha256_file(archive) != image["archive_sha256"]:
        raise ValueError("OCI archive digest changed after scanning")
    archive_image = archive_identity(archive)
    if (archive_image["manifest_digest"] != image["manifest_digest"]
            or archive_image["config_digest"] != image["config_digest"]):
        raise ValueError("OCI manifest digest changed after scanning")
    policy = read_policy()
    compose_path = output / "staging.compose.yaml"
    if policy.get("test_mode") == "django-client":
        reference = image["reference"]
        if not re.fullmatch(r"[A-Za-z0-9._/-]+:[A-Za-z0-9._-]+", reference):
            raise ValueError("Django release image reference is invalid")
        harness = release.get("test_harness", {})
        for record in (harness.get("script", {}), harness.get("dockerfile", {})):
            path = Path(record.get("path", ""))
            target = (ROOT / path).resolve()
            if (not record.get("path") or path.is_absolute() or ".." in path.parts
                    or not target.is_relative_to(ROOT) or not target.is_file()
                    or sha256_file(target) != record.get("sha256")):
                raise ValueError("approved Django test harness changed")
        test_image = test_image or f"purple-secure-ci/django-test:{uuid.uuid4().hex[:12]}"
        context = json.dumps((ROOT / "ci").resolve().as_posix())
        compose = f'''services:
  app:
    image: {json.dumps(reference)}
    platform: linux/amd64
    networks: [staging]
    environment:
      DB_HOST: db
      DB_PASSWORD: ${{DB_PASSWORD:?}}
      PURPLE_FIXTURE_AUTH_MATERIAL: ${{PURPLE_FIXTURE_AUTH_MATERIAL:?}}
    depends_on:
      db:
        condition: service_healthy
    healthcheck:
      test: ["CMD", "python", "-B", "-c", "import json,urllib.request; request=urllib.request.Request('http://127.0.0.1:8000/healthz',headers={{'Host':'web'}}); response=urllib.request.urlopen(request,timeout=3); assert json.load(response).get('postgres_ready') is True"]
      interval: 2s
      timeout: 2s
      retries: 20
  db:
    image: postgres:16-alpine
    networks: [staging]
    environment:
      POSTGRES_DB: purple_lab
      POSTGRES_USER: purple_lab
      POSTGRES_PASSWORD: ${{DB_PASSWORD:?}}
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U purple_lab -d purple_lab"]
      interval: 2s
      timeout: 2s
      retries: 20
    volumes: [pgdata:/var/lib/postgresql/data]
  defensive:
    build:
      context: {context}
      dockerfile: Dockerfile.test
      args:
        APP_IMAGE: {json.dumps(reference)}
    image: {json.dumps(test_image)}
    environment:
      DB_HOST: db
      DB_PASSWORD: ${{DB_PASSWORD:?}}
      PURPLE_FIXTURE_AUTH_MATERIAL: ${{PURPLE_FIXTURE_AUTH_MATERIAL:?}}
    network_mode: none
networks:
  staging:
    internal: true
volumes:
  pgdata:
'''
        compose_path.write_text(compose, encoding="utf-8", newline="\n")
        return compose_path
    compose = f'''services:
  app:
    image: {image["reference"]}
    platform: linux/amd64
    networks: [staging]
    healthcheck:
      test: ["CMD", "node", "-e", "fetch('http://127.0.0.1:3000/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]
      interval: 2s
      timeout: 2s
      retries: 20
  defensive:
    image: {image["reference"]}
    platform: linux/amd64
    command: ["node", "--test", "/app/{policy["test_file"]}"]
    network_mode: none
networks:
  staging:
    internal: true
'''
    compose_path.write_text(compose, encoding="utf-8", newline="\n")
    return compose_path


def stage(record_path: Path, approval_path: Path, output: Path, *, allow_simulation: bool = False) -> dict:
    release = json.loads(record_path.read_text(encoding="utf-8"))
    approval = json.loads(approval_path.read_text(encoding="utf-8"))
    validate_approval(release, approval, allow_simulation=allow_simulation)
    policy = read_policy()
    if release.get("policy_sha256") != sha256_file(ROOT / "ci" / "security-policy.json"):
        raise ValueError("security policy changed after the release was scanned")
    django = policy.get("test_mode") == "django-client"
    compose_env = security_ci.django_fixture_environment(policy) if django else None
    archive = record_path.parent / "candidate.oci.tar"
    if sha256_file(archive) != release["image"]["archive_sha256"]:
        raise ValueError("scanned OCI archive is missing or changed")
    loaded = command(["docker", "load", "--input", str(archive)], timeout=600)
    if loaded.returncode:
        raise RuntimeError("Docker could not load the approved OCI archive")
    inspect = command(["docker", "image", "inspect", "--format", "{{.Id}}", release["image"]["reference"]], timeout=60)
    if inspect.returncode or not image_matches_scanned_image_id(inspect.stdout.strip(), release["image"]):
        raise RuntimeError("loaded image ID does not match the scanned OCI identity")
    output.mkdir(parents=True, exist_ok=True)
    test_image = f"purple-secure-ci/django-test:{uuid.uuid4().hex[:12]}" if django else None
    compose_file = stage_compose(release, archive, output, test_image)
    project = "secure-staging"
    config_check = command(["docker", "compose", "-p", project, "-f", str(compose_file), "config", "--quiet"], timeout=60, env=compose_env)
    if config_check.returncode:
        raise RuntimeError("isolated staging Compose configuration is invalid")
    ps = command(["docker", "compose", "-p", project, "-f", str(compose_file), "ps", "-q"], timeout=60, env=compose_env)
    if ps.returncode or ps.stdout.strip():
        raise RuntimeError("isolated staging project is already in use")
    staged = False
    test_image_removed = test_image is None
    try:
        up = command(["docker", "compose", "-p", project, "-f", str(compose_file), "up", "-d", "--wait", "app"], timeout=300, env=compose_env)
        if up.returncode:
            raise RuntimeError("isolated staging service did not become healthy")
        container = command(["docker", "compose", "-p", project, "-f", str(compose_file), "ps", "-q", "app"], timeout=60, env=compose_env)
        container_id = container.stdout.strip()
        running_id = command(["docker", "container", "inspect", "--format", "{{.Image}}", container_id], timeout=60)
        if django:
            health = command(["docker", "compose", "-p", project, "-f", str(compose_file), "exec", "-T", "app", "python", "-B", "-c",
                              "import json,urllib.request; request=urllib.request.Request('http://127.0.0.1:8000/healthz',headers={'Host':'web'}); response=urllib.request.urlopen(request,timeout=3); assert json.load(response).get('postgres_ready') is True"], timeout=60, env=compose_env)
        else:
            health = command(["docker", "compose", "-p", project, "-f", str(compose_file), "exec", "-T", "app", "node", "-e",
                              "fetch('http://127.0.0.1:3000/health').then(async r => { if (!r.ok || !(await r.json()).ready) process.exit(1); }).catch(() => process.exit(1))"], timeout=60)
        defensive = command(["docker", "compose", "-p", project, "-f", str(compose_file), "run", "--rm", "-T", "--no-deps", "defensive"], timeout=300, env=compose_env)
        test_image_removed = remove_image(test_image) if test_image else True
        if (running_id.returncode or not image_matches_scanned_image_id(running_id.stdout.strip(), release["image"])
                or health.returncode or defensive.returncode or not test_image_removed):
            raise RuntimeError("staging verification failed")
        result = {"schema_version": "secure-ci-staging/v1", "repository_id": release["repository_id"],
                  "source_revision": release["source_revision"], "release_digest": release["release_digest"],
                  "image_manifest_digest": release["image"]["manifest_digest"],
                  "expected_image_manifest_digest": release["image"]["manifest_digest"],
                  "running_image_id": running_id.stdout.strip(),
                  "health_check": "passed", "defensive_test": "passed", "project": project,
                  "compose_sha256": sha256_file(compose_file), "state": "running",
                  **({"test_mode": "django-client", "test_harness": release["test_harness"],
                      "test_runner_image_removed": test_image_removed,
                      "fixture_compose_sha256": sha256_file(ROOT / "compose.yaml")} if django else {})}
        write_json(output / "staging-record.json", result)
        staged = True
        return result
    finally:
        try:
            if not staged:
                down = command(["docker", "compose", "-p", project, "-f", str(compose_file),
                                "down", "--volumes", "--remove-orphans"], timeout=120, env=compose_env)
                remaining = command(["docker", "compose", "-p", project, "-f", str(compose_file),
                                     "ps", "-q"], timeout=60, env=compose_env)
                if down.returncode or remaining.returncode or remaining.stdout.strip():
                    raise RuntimeError("staging failure left the isolated Compose project running")
        finally:
            if test_image and not test_image_removed:
                remove_image(test_image)


def rollback(staging_record_path: Path, output: Path) -> dict:
    record = json.loads(staging_record_path.read_text(encoding="utf-8"))
    if record.get("schema_version") != "secure-ci-staging/v1" or record.get("state") != "running":
        raise ValueError("no active recorded staging release")
    compose_file = output / "staging.compose.yaml"
    if not compose_file.is_file() or sha256_file(compose_file) != record.get("compose_sha256"):
        raise ValueError("staging Compose file changed; no rollback was performed")
    django = record.get("test_mode") == "django-client"
    if django and sha256_file(ROOT / "compose.yaml") != record.get("fixture_compose_sha256"):
        raise ValueError("Django fixture Compose changed; no rollback was performed")
    compose_env = security_ci.django_fixture_environment(read_policy()) if django else None
    container = command(["docker", "compose", "-p", record["project"], "-f", str(compose_file), "ps", "-q", "app"], timeout=60, env=compose_env)
    running_id = command(["docker", "container", "inspect", "--format", "{{.Image}}", container.stdout.strip()], timeout=60) if container.stdout.strip() else None
    if not running_id or running_id.returncode or running_id.stdout.strip() != record.get("running_image_id"):
        raise ValueError("staging image changed; no rollback was performed")
    result = command(["docker", "compose", "-p", record["project"], "-f", str(compose_file),
                      "down", "--volumes", "--remove-orphans"], timeout=120, env=compose_env)
    if result.returncode:
        raise RuntimeError("staging rollback failed")
    remaining = command(["docker", "compose", "-p", record["project"], "-f", str(compose_file), "ps", "-q"], timeout=60, env=compose_env)
    if remaining.returncode or remaining.stdout.strip():
        raise RuntimeError("staging rollback left containers running")
    result_record = {"schema_version": "secure-ci-rollback/v1", "release_digest": record["release_digest"],
                     "image_manifest_digest": record["image_manifest_digest"],
                     "result": "clean_teardown", "remaining_containers": 0}
    write_json(output / "rollback-record.json", result_record)
    return result_record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    install = actions.add_parser("install-tools")
    install.add_argument("--bin-dir", type=Path, required=True)
    release = actions.add_parser("run")
    release.add_argument("--output", type=Path, required=True)
    release.add_argument("--revision")
    promote = actions.add_parser("stage")
    promote.add_argument("--record", type=Path, required=True)
    promote.add_argument("--approval", type=Path, required=True)
    promote.add_argument("--output", type=Path, required=True)
    rollback_cmd = actions.add_parser("rollback")
    rollback_cmd.add_argument("--record", type=Path, required=True)
    rollback_cmd.add_argument("--output", type=Path, required=True)
    scan_check = actions.add_parser("verify-image-scan")
    scan_check.add_argument("--archive", type=Path, required=True)
    scan_check.add_argument("--sbom", type=Path, required=True)
    scan_check.add_argument("--scan", type=Path, required=True)
    scan_check.add_argument("--db-status", type=Path, required=True)
    scan_check.add_argument("--loaded-image-id", required=True)
    scan_check.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "install-tools":
            result = install_tools(args.bin_dir)
        elif args.action == "run":
            result = release_run(args.output, args.revision)
        elif args.action == "stage":
            result = stage(args.record, args.approval, args.output)
        elif args.action == "verify-image-scan":
            result = verify_image_scan(args.archive, args.sbom, args.scan, args.db_status,
                                       args.loaded_image_id)
            write_json(args.output, result)
        else:
            result = rollback(args.record, args.output)
        print(json.dumps(result, sort_keys=True))
        return 0 if result.get("decision", result.get("state", "ok")) != "held" else 1
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(json.dumps({"result": "failed", "reason": str(error)}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
