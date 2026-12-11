"""Discover and install the reviewed GitHub Actions security CI fixture."""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "templates" / "secure-ci"
MANAGED_PATHS = {
    ".github/workflows/security-ci.yml",
    ".github/workflows/security-release.yml",
    "ci/compose.ci.yaml",
    "ci/security-policy.json",
    "ci/security_ci.py",
    "ci/secure_release.py",
    "ci/semgrep.yml",
    "ci/Dockerfile.test",
    "ci/django_defensive_test.py",
}
SKIP_DIRS = {".git", ".venv", "node_modules", "vendor", "dist", "build", "__pycache__"}
MAX_INPUT_BYTES = 2 * 1024 * 1024
SOURCE_EXTENSIONS = {".c", ".cc", ".cpp", ".cs", ".go", ".java", ".js", ".jsx", ".mjs",
                    ".php", ".py", ".rb", ".rs", ".sh", ".ts", ".tsx"}
MANIFESTS = {"Cargo.toml", "Gemfile", "go.mod", "package.json", "package-lock.json", "pnpm-lock.yaml",
             "poetry.lock", "pyproject.toml", "requirements.txt", "requirements-dev.txt", "uv.lock",
             "yarn.lock", "npm-shrinkwrap.json"}


class OnboardingError(ValueError):
    pass


def canonical_bytes(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def digest_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=path.parent,
                                         prefix=path.name + ".", suffix=".tmp", delete=False) as output:
            temporary = Path(output.name)
            output.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
        os.replace(temporary, path)
    finally:
        if temporary and temporary.exists():
            temporary.unlink()


def git(root: Path, *args: str) -> str | None:
    try:
        result = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def sanitized_remote(value: str | None) -> str | None:
    if not value:
        return None
    if value.startswith("https://") or value.startswith("http://"):
        from urllib.parse import urlsplit, urlunsplit
        parsed = urlsplit(value)
        host = parsed.hostname or "unknown"
        if parsed.port:
            host += f":{parsed.port}"
        return urlunsplit((parsed.scheme, host, parsed.path, "", ""))
    return value


def relevant_file(path: Path, rel: str) -> bool:
    name = path.name
    lower = name.lower()
    if rel.startswith(".github/workflows/") and path.suffix.lower() in (".yml", ".yaml"):
        return True
    if name == "Dockerfile" or name.startswith("Dockerfile."):
        return True
    if lower in ("compose.yaml", "compose.yml") or lower.startswith("docker-compose"):
        return path.suffix.lower() in (".yml", ".yaml")
    if name in MANIFESTS:
        return True
    if path.suffix.lower() in SOURCE_EXTENSIONS:
        return True
    return False


def walk_relevant(root: Path, *, excluded: set[str] | None = None) -> tuple[list[dict], list[str]]:
    excluded = excluded or set()
    files: list[dict] = []
    too_large = []
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(base, name)
            rel = path.relative_to(root).as_posix()
            if rel in excluded or path.is_symlink() or not relevant_file(path, rel):
                continue
            try:
                size = path.stat().st_size
                if size > MAX_INPUT_BYTES:
                    too_large.append(rel)
                    continue
                raw = path.read_bytes()
            except OSError:
                too_large.append(rel)
                continue
            files.append({"path": rel, "size": size, "sha256": digest_bytes(raw)})
    return files, too_large


def existing_workflows(root: Path, verified_template_sha256: str) -> list[dict]:
    directory = root / ".github" / "workflows"
    if not directory.is_dir():
        return []
    found = []
    for path in sorted([*directory.glob("*.yml"), *directory.glob("*.yaml")]):
        if path.is_symlink():
            found.append({"path": path.relative_to(root).as_posix(), "sha256": None,
                          "compatible_security_ci": False})
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        file_sha256 = digest_bytes(raw)
        found.append({"path": path.relative_to(root).as_posix(), "sha256": file_sha256,
                      "compatible_security_ci": file_sha256 == verified_template_sha256})
    return found


def policy_for(root: Path, repository_id: str, profile: dict) -> dict:
    policy = {
        "schema_version": "secure-ci-policy/v1",
        "policy_version": "secure-ci/v1",
        "repository_id": repository_id,
        "app_profile": profile.get("app_profile", "express-compose"),
        "compose_files": ["compose.yaml", "ci/compose.ci.yaml"],
        "test_service": profile["test_service"],
        "test_file": profile["test_file"],
        "dockerfile": "Dockerfile",
        "build_context": ".",
        "semgrep_config": "ci/semgrep.yml",
        "blocking_grype_severities": ["Critical", "High", "Unknown"],
        "max_grype_db_age_hours": 168,
        "release_branch": profile["release_branch"],
        "tool_versions": {"semgrep": "1.173.0", "detect-secrets": "1.5.0",
                           "syft": "1.57.2", "grype": "0.121.3"},
        "release_tools": {
            "linux-amd64": {
                "syft": {"filename": "syft_1.57.2_linux_amd64.tar.gz",
                         "url": "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_amd64.tar.gz",
                         "sha256": "ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b"},
                "grype": {"filename": "grype_0.121.3_linux_amd64.tar.gz",
                          "url": "https://github.com/anchore/grype/releases/download/v0.121.3/grype_0.121.3_linux_amd64.tar.gz",
                          "sha256": "e9da18cc1429e786722e32161288103600efffd8e483c90761f90485bd1bec85"},
            },
            "linux-arm64": {
                "syft": {"filename": "syft_1.57.2_linux_arm64.tar.gz",
                         "url": "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_arm64.tar.gz",
                         "sha256": "8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6"},
                "grype": {"filename": "grype_0.121.3_linux_arm64.tar.gz",
                          "url": "https://github.com/anchore/grype/releases/download/v0.121.3/grype_0.121.3_linux_arm64.tar.gz",
                          "sha256": "b7815598d48da78bfd16f5b98ef28e1bb09c03d34fc8c3e350f99b6ccb3c7cba"},
            },
            "windows-amd64": {
                "syft": {"filename": "syft_1.57.2_windows_amd64.zip",
                         "url": "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_windows_amd64.zip",
                         "sha256": "0a10e03ffd124c304fd7e7491262dba2e5f68eb12378b106d7525146675b2e3a"},
                "grype": {"filename": "grype_0.121.3_windows_amd64.zip",
                          "url": "https://github.com/anchore/grype/releases/download/v0.121.3/grype_0.121.3_windows_amd64.zip",
                          "sha256": "3007a5afea25c60030a49d6c24d4e5abb6c94c0dbeed7ea303eb26df8e900c18"},
            },
        },
        "promotion": {"approval_required": True, "approval_binds": ["repository_id", "source_revision",
                                                                       "release_digest", "image.manifest_digest"],
                       "staging_network_internal": True, "published_ports": False,
                       "rollback": "clean Compose teardown when no prior approved image exists"},
    }
    if profile.get("app_profile") == "django-compose":
        policy.update({
            "compose_files": ["compose.yaml"],
            "app_service": "web",
            "app_port": 8000,
            "health_path": "/healthz",
            "test_mode": "django-client",
            "compose_test_service": "web",
            "reviewed_fixture_files": profile["reviewed_fixture_files"],
        })
    return policy


def render_files(repository_id: str, profile: dict, release_branch: str) -> dict[str, bytes]:
    result = {}
    django = profile.get("app_profile") == "django-compose"
    for path in TEMPLATES.rglob("*"):
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        rel = path.relative_to(TEMPLATES).as_posix()
        if rel in ("ci/Dockerfile.test", "ci/django_defensive_test.py") and not django:
            continue
        data = path.read_bytes()
        if rel == ".github/workflows/security-release.yml":
            data = data.replace(b"branches: [main]", f"branches: [{release_branch}]".encode())
        result[rel] = data
    policy = policy_for(ROOT, repository_id, {**profile,
                                               "release_branch": profile.get("release_branch", release_branch)})
    if django:
        policy["reviewed_fixture_files"] = [
            *policy["reviewed_fixture_files"],
            {"path": "ci/django_defensive_test.py",
             "sha256": digest_bytes(result["ci/django_defensive_test.py"])},
        ]
    result["ci/security-policy.json"] = (json.dumps(policy, indent=2, sort_keys=True) + "\n").encode()
    return result


def identify_profile(root: Path, paths: list[dict], current_branch: str | None) -> tuple[dict | None, list[dict]]:
    files = {item["path"] for item in paths}
    gaps = []
    if "Dockerfile" not in files or "compose.yaml" not in files:
        return None, [{"item": "Compose profile", "status": "unsupported",
                       "detail": "requires root Dockerfile and compose.yaml"}]
    try:
        compose = yaml.safe_load((root / "compose.yaml").read_text(encoding="utf-8-sig"))
        if "app.mjs" in files:
            source = (root / "app.mjs").read_text(encoding="utf-8")
            app_profile = "express-compose"
        elif "app.py" in files:
            source = (root / "app.py").read_text(encoding="utf-8")
            app_profile = "django-compose"
        else:
            return None, [{"item": "Compose profile", "status": "unsupported",
                           "detail": "no supported Express or reviewed Django app source was found"}]
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return None, [{"item": "Compose profile", "status": "unsupported",
                       "detail": "app source or Compose configuration could not be parsed as data"}]
    services = (compose or {}).get("services") or {}
    if app_profile == "express-compose":
        if 'from "express"' not in source and "from 'express'" not in source:
            return None, [{"item": "Express Compose profile", "status": "unsupported",
                           "detail": "app.mjs does not identify the supported Express profile"}]
        test_service = None
        test_file = None
        for name, service in services.items():
            command = service.get("command", [])
            command_text = " ".join(command) if isinstance(command, list) else str(command)
            match = re.search(r"(?:--test\s+)([A-Za-z0-9_./-]+)", command_text)
            if match:
                test_service, test_file = name, Path(match.group(1)).name
                break
        if not test_service or not test_file or not (root / test_file).is_file():
            return None, [{"item": "test command", "status": "missing",
                           "detail": "no Compose service runs a checked-in Node test file"}]
        profile = {"app_profile": app_profile, "test_service": test_service,
                   "test_file": test_file, "release_branch": current_branch or "main"}
    else:
        web = services.get("web") or {}
        labels = web.get("labels") or {}
        if ("from django.http import JsonResponse" not in source or "def fixture_principal(" not in source
                or "def basket(" not in source or web.get("image") != "purple-onboarding-django:local"
                or labels.get("com.purple-team.http.health") != "/healthz" or "db" not in services):
            return None, [{"item": "Django Compose profile", "status": "unsupported",
                           "detail": "only the reviewed Django fixture with its health and ownership routes is supported"}]
        by_path = {item["path"]: item["sha256"] for item in paths}
        profile = {
            "app_profile": app_profile, "app_service": "web", "app_port": 8000,
            "health_path": "/healthz", "test_mode": "django-client",
            "test_service": "defensive", "test_file": "ci/django_defensive_test.py",
            "compose_test_service": "web",
            "reviewed_fixture_files": [{"path": name, "sha256": by_path[name]}
                                        for name in ("app.py", "compose.yaml")],
            "release_branch": current_branch or "main",
        }
        if not any(name in files for name in ("requirements.txt", "requirements-dev.txt", "pyproject.toml", "uv.lock", "poetry.lock")):
            gaps.append({"item": "Python dependency lock", "status": "gap",
                         "detail": "direct packages are pinned in the Dockerfile, but no lockfile fixes transitive dependencies"})
    if not (root / ".github" / "workflows").is_dir():
        gaps.append({"item": "GitHub Actions", "status": "managed addition",
                     "detail": "no workflow directory exists"})
    if app_profile == "express-compose" and not (root / "package-lock.json").is_file() and not (root / "npm-shrinkwrap.json").is_file():
        gaps.append({"item": "Node dependency lock", "status": "gap",
                     "detail": "no npm lockfile; the candidate image is scanned after build, but builds are not dependency-reproducible"})
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8", errors="replace")
    from_lines = [line.strip() for line in dockerfile.splitlines() if line.strip().upper().startswith("FROM ")]
    if from_lines and "@sha256:" not in from_lines[0]:
        gaps.append({"item": "base image identity", "status": "gap",
                     "detail": "Dockerfile uses a mutable base-image tag; exact built OCI bytes are still recorded and scanned"})
    if not current_branch:
        gaps.append({"item": "release branch", "status": "owner confirmation needed",
                     "detail": "no checked-out branch was available; release workflow will default to main"})
    if app_profile == "express-compose":
        profile.update({"health_path": "/health", "app_service": "web", "app_port": 3000})
    return profile, gaps


def build_proposal(repo: Path) -> tuple[dict, str]:
    root = repo.resolve(strict=True)
    git_root = git(root, "rev-parse", "--show-toplevel")
    revision = git(root, "rev-parse", "HEAD")
    branch = git(root, "branch", "--show-current")
    default_ref = git(root, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
    remote = sanitized_remote(git(root, "config", "--get", "remote.origin.url"))
    status = git(root, "status", "--porcelain=v1", "--untracked-files=all")
    repository_id = remote or f"local:{root.name}"
    all_paths, too_large = walk_relevant(root, excluded=MANAGED_PATHS)
    profile, gaps = identify_profile(root, all_paths, branch)
    template_files = render_files(repository_id, profile or {"test_service": "defensive", "test_file": "health.test.mjs"},
                                  (default_ref.split("/", 1)[1] if default_ref and "/" in default_ref else
                                   (branch or "main")))
    workflow_sha256 = digest_bytes(template_files[".github/workflows/security-ci.yml"])
    workflows = existing_workflows(root, workflow_sha256)
    reusable = next((item for item in workflows if item["compatible_security_ci"]), None)
    if reusable:
        template_files.pop(".github/workflows/security-ci.yml", None)
    changes = []
    for name, content in sorted(template_files.items()):
        path = root / Path(name)
        planned = digest_bytes(content)
        if path.is_symlink():
            action = "conflict"
        elif not path.exists():
            action = "add"
        else:
            try:
                action = "reuse" if digest_bytes(path.read_bytes()) == planned else "conflict"
            except OSError:
                action = "conflict"
        changes.append({"path": name, "action": action, "sha256": planned, "size": len(content)})
    settings = {key: "unknown" for key in ("required_status_checks", "branch_protection", "push_protection",
                                             "staging_environment_approval")}
    missing = list(gaps)
    if too_large:
        missing.append({"item": "inventory limit", "status": "incomplete",
                        "detail": f"{len(too_large)} relevant file(s) exceed the 2 MiB read limit"})
    if reusable:
        existing_decisions = {"security_ci": {"status": "reused", "path": reusable["path"],
                                               "sha256": reusable["sha256"]}}
    else:
        existing_decisions = {"security_ci": {"status": "managed addition",
                                               "path": ".github/workflows/security-ci.yml"}}
    existing = {
        "revision": revision,
        "branch": branch,
        "default_branch": default_ref.split("/", 1)[1] if default_ref and "/" in default_ref else None,
        "working_tree_dirty": bool(status),
        "workflows": workflows,
        "source_files": all_paths,
        "app_profile": profile["app_profile"] if profile else None,
        "compose_test_service": profile["test_service"] if profile else None,
        "compose_test_file": profile["test_file"] if profile else None,
        "compose_test_service_for_check": profile.get("compose_test_service", profile["test_service"]) if profile else None,
        "test_mode": profile.get("test_mode", "compose") if profile else None,
        "reviewed_fixture_files": profile.get("reviewed_fixture_files", []) if profile else [],
        "existing_test": ("docker compose run --rm -T defensive" if profile and profile["test_service"] == "defensive"
                          and profile.get("test_mode") != "django-client" else
                          "isolated Django Client PT-BAC-001 test" if profile and profile.get("test_mode") == "django-client" else None),
        "health_path": profile["health_path"] if profile else None,
        "existing_decisions": existing_decisions,
    }
    installable = bool(git_root and revision and profile and not too_large
                       and all(item["action"] != "conflict" for item in changes))
    proposal = {
        "schema_version": "secure-ci-proposal/v1",
        "target": {"repository_id": repository_id, "root": str(root), "git_root": git_root,
                   "base_revision": revision, "branch": branch},
        "inventory": existing,
        "checks": [
            {"id": "unit", "status": "managed addition", "policy": "run the fixture test inside its network-disabled container"},
            {"id": "semgrep", "status": "managed addition", "policy": "local reviewed rules; ERROR blocks, lower severities are reported candidates"},
            {"id": "secrets", "status": "managed addition", "policy": "pinned detect-secrets; every new candidate blocks; reports omit values and hashes"},
            {"id": "compose", "status": "managed addition", "policy": "render Compose and reject host ports, host network, privileged mode, external networks, and bind mounts"},
            {"id": "required", "status": "managed addition", "policy": "all four jobs must be success; missing, skipped, canceled, or failed holds the change"},
        ] if profile else [],
        "release_policy": {
            "trigger": "push to the reviewed default branch",
            "build": "one linux/amd64 OCI build from the checked-out revision",
            "sbom": "CycloneDX JSON generated from the OCI archive with pinned Syft",
            "scan": "Grype scans that SBOM with a database no older than 168 hours",
            "blocking": ["Critical", "High", "Unknown"],
            "approval": "required, binds target repository, source revision, release record digest, and OCI manifest digest",
            "staging": "isolated internal Compose network, no published ports; compare loaded image and running container config digests",
            "rollback": "clean Compose teardown when no previous approved digest exists",
        },
        "github_settings": settings,
        "gaps": missing,
        "supported_choices": ["approve exact proposal digest", "reject", "defer for a missing prerequisite"],
        "approval_inputs": ["decision", "approved_by", "approved_at_utc", "repository_id", "target_root",
                            "base_revision", "proposal_digest", "scope", "simulation"],
        "approval_scope": sorted(item["path"] for item in changes if item["action"] == "add"),
        "installable": installable,
        "file_changes": changes,
        "templates_sha256": digest_bytes(canonical_bytes({name: digest_bytes(value) for name, value in sorted(template_files.items())})),
        "input_snapshot_sha256": digest_bytes(canonical_bytes(all_paths)),
    }
    proposal["proposal_digest"] = digest_bytes(canonical_bytes(proposal))
    diff = render_diff(root, template_files, reusable)
    return proposal, diff


def render_diff(root: Path, files: dict[str, bytes], reusable: dict | None) -> str:
    rows = []
    for name, content in sorted(files.items()):
        if reusable and name == ".github/workflows/security-ci.yml":
            continue
        path = root / Path(name)
        old = (path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
               .splitlines(keepends=True) if path.is_file() else [])
        new = content.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n").splitlines(keepends=True)
        rows.extend(difflib.unified_diff(old, new, fromfile=f"a/{name}" if old else "/dev/null",
                                         tofile=f"b/{name}", lineterm="\n"))
    if reusable:
        rows.insert(0, f"# Reuse compatible existing workflow: {reusable['path']}\n")
    return "".join(rows)


def read_proposal(path: Path) -> dict:
    try:
        proposal = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise OnboardingError("proposal is unreadable") from error
    expected = proposal.get("proposal_digest")
    if not expected or expected != digest_bytes(canonical_bytes({key: value for key, value in proposal.items()
                                                                  if key != "proposal_digest"})):
        raise OnboardingError("proposal digest is invalid")
    return proposal


def validate_approval(proposal: dict, approval: dict, *, allow_simulation: bool) -> None:
    if approval.get("schema_version") != "secure-ci-owner-approval/v1" or approval.get("decision") != "approve":
        raise OnboardingError("an affirmative owner approval record is required")
    if approval.get("repository_id") != proposal["target"]["repository_id"]:
        raise OnboardingError("approval names a different repository")
    if Path(approval.get("target_root", "")).resolve() != Path(proposal["target"]["root"]).resolve():
        raise OnboardingError("approval names a different target root")
    if approval.get("base_revision") != proposal["target"]["base_revision"]:
        raise OnboardingError("approval names a different reviewed base")
    if approval.get("proposal_digest") != proposal["proposal_digest"]:
        raise OnboardingError("approval digest does not match the reviewed proposal")
    if sorted(approval.get("scope", [])) != sorted(proposal["approval_scope"]):
        raise OnboardingError("approval scope does not match the proposed files")
    if not approval.get("approved_by") or not approval.get("approved_at_utc"):
        raise OnboardingError("approval identity and time are required")
    if approval.get("simulation") is True and not allow_simulation:
        raise OnboardingError("simulated approval is accepted only for an explicitly disposable fixture")


def current_snapshot(root: Path) -> tuple[str | None, str | None, str | None, str | None, str]:
    git_root = git(root, "rev-parse", "--show-toplevel")
    revision = git(root, "rev-parse", "HEAD")
    branch = git(root, "branch", "--show-current")
    remote = sanitized_remote(git(root, "config", "--get", "remote.origin.url"))
    paths, _ = walk_relevant(root, excluded=MANAGED_PATHS)
    return git_root, revision, branch, remote or f"local:{root.name}", digest_bytes(canonical_bytes(paths))


def install(repo: Path, proposal: dict, approval: dict, record_path: Path, *, apply: bool,
            allow_simulation: bool) -> dict:
    root = repo.resolve(strict=True)
    validate_approval(proposal, approval, allow_simulation=allow_simulation)
    if not proposal.get("installable"):
        raise OnboardingError("proposal has an unsupported or conflicting prerequisite")
    git_root, revision, branch, repository_id, snapshot_hash = current_snapshot(root)
    target = proposal["target"]
    if (str(root) != target["root"] or git_root != target["git_root"]
            or revision != target["base_revision"] or branch != target["branch"]
            or repository_id != target["repository_id"] or snapshot_hash != proposal["input_snapshot_sha256"]):
        raise OnboardingError("proposal is stale: target, base, branch, or reviewed inputs changed")
    release_branch = (proposal["inventory"].get("default_branch") or target.get("branch") or "main")
    profile = {"app_profile": proposal["inventory"].get("app_profile", "express-compose"),
               "test_service": proposal["inventory"]["compose_test_service"],
               "test_file": proposal["inventory"]["compose_test_file"],
               "release_branch": release_branch}
    if profile["app_profile"] == "django-compose":
        profile.update({"test_mode": proposal["inventory"]["test_mode"],
                        "compose_test_service": proposal["inventory"]["compose_test_service_for_check"],
                        "reviewed_fixture_files": proposal["inventory"]["reviewed_fixture_files"]})
    files = render_files(repository_id, profile, release_branch)
    ci_decision = proposal["inventory"]["existing_decisions"]["security_ci"]
    if ci_decision["status"] == "reused":
        workflow_path = root / Path(ci_decision["path"])
        if (not workflow_path.resolve(strict=False).is_relative_to(root) or workflow_path.is_symlink()
                or not workflow_path.is_file()
                or digest_bytes(workflow_path.read_bytes()) != ci_decision["sha256"]):
            raise OnboardingError("proposal is stale: reused workflow changed")
        files.pop(".github/workflows/security-ci.yml", None)
    changes = {item["path"]: item for item in proposal["file_changes"]}
    planned_hashes = {item["path"]: item["sha256"] for item in proposal["file_changes"]}
    if set(files) != set(changes):
        raise OnboardingError("proposal file set no longer matches the implementation templates")
    if proposal["approval_scope"] != sorted(item["path"] for item in proposal["file_changes"]
                                             if item["action"] == "add"):
        raise OnboardingError("proposal approval scope does not match its write set")
    if digest_bytes(canonical_bytes({name: digest_bytes(value) for name, value in sorted(files.items())})) != proposal["templates_sha256"]:
        raise OnboardingError("implementation templates changed after review")
    created, reused = [], []
    if ci_decision["status"] == "reused":
        reused.append({"path": ci_decision["path"], "sha256": ci_decision["sha256"]})
    for name, content in sorted(files.items()):
        path = root / Path(name)
        resolved = path.resolve(strict=False)
        if not resolved.is_relative_to(root) or path.is_symlink():
            raise OnboardingError(f"unsafe managed path: {name}")
        expected = planned_hashes.get(name)
        if expected and digest_bytes(content) != expected:
            raise OnboardingError(f"planned file differs from reviewed proposal: {name}")
        if path.exists():
            if digest_bytes(path.read_bytes()) != digest_bytes(content):
                raise OnboardingError(f"conflicting managed file: {name}")
            reused.append({"path": name, "sha256": digest_bytes(content)})
        else:
            created.append({"path": name, "sha256": digest_bytes(content)})
    if not record_path.exists() and sorted(item["path"] for item in created) != proposal["approval_scope"]:
        raise OnboardingError("proposal is stale: target write set changed")
    if not apply:
        return {"result": "preview", "files_to_add": [item["path"] for item in created],
                "files_reused": [item["path"] for item in reused], "proposal_digest": proposal["proposal_digest"]}
    if record_path.resolve().is_relative_to(root):
        raise OnboardingError("install evidence must be written outside the target repository")
    record = {"schema_version": "secure-ci-install/v1", "target_root": str(root),
              "repository_id": repository_id, "base_revision": revision,
              "proposal_digest": proposal["proposal_digest"], "simulation": approval.get("simulation") is True,
              "created": created, "reused": reused}
    write_record = not record_path.exists()
    if not write_record:
        try:
            old = json.loads(record_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise OnboardingError("installation evidence path already contains another record") from error
        identity = ("schema_version", "target_root", "repository_id", "base_revision", "proposal_digest", "simulation")
        if any(old.get(key) != record.get(key) for key in identity):
            raise OnboardingError("installation evidence path already contains another record")
        for item in old.get("created", []):
            path = root / Path(item["path"])
            if path.is_symlink() or not path.is_file() or digest_bytes(path.read_bytes()) != item["sha256"]:
                raise OnboardingError("a previously managed file changed since installation")
        record = old
    added = []
    try:
        for item in created:
            path = root / Path(item["path"])
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as destination:
                destination.write(files[item["path"]])
            added.append(item)
        if write_record:
            write_json(record_path, record)
    except OSError as error:
        for item in reversed(added):
            path = root / Path(item["path"])
            if path.is_file() and digest_bytes(path.read_bytes()) == item["sha256"]:
                path.unlink()
        raise OnboardingError("installation stopped; newly created managed files were rolled back") from error
    return {"result": "installed", "files_added": len(added), "files_reused": len(reused),
            "simulation": approval.get("simulation") is True, "record": str(record_path),
            "proposal_digest": proposal["proposal_digest"]}


def rollback(repo: Path, record_path: Path, *, apply: bool) -> dict:
    root = repo.resolve(strict=True)
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise OnboardingError("install record is unreadable") from error
    if record.get("schema_version") != "secure-ci-install/v1" or record.get("target_root") != str(root):
        raise OnboardingError("install record does not match this target")
    if git(root, "rev-parse", "HEAD") != record.get("base_revision"):
        raise OnboardingError("target has advanced; use a revert PR after committing the installation")
    created = record.get("created")
    if not isinstance(created, list):
        raise OnboardingError("install record is invalid")
    for item in created:
        path = root / Path(item["path"])
        if path.is_symlink() or not path.is_file() or digest_bytes(path.read_bytes()) != item["sha256"]:
            raise OnboardingError("a managed file changed; no rollback files were removed")
    if apply:
        for item in sorted(created, key=lambda row: row["path"], reverse=True):
            (root / Path(item["path"])).unlink()
    return {"result": "rolled_back" if apply else "rollback_preview",
            "removed": [item["path"] for item in created] if apply else [],
            "would_remove": [item["path"] for item in created],
            "preserved_unrelated_files": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    discover = actions.add_parser("discover")
    discover.add_argument("--repo", type=Path, required=True)
    discover.add_argument("--output", type=Path, required=True)
    installer = actions.add_parser("install")
    installer.add_argument("--repo", type=Path, required=True)
    installer.add_argument("--proposal", type=Path, required=True)
    installer.add_argument("--approval", type=Path, required=True)
    installer.add_argument("--record", type=Path, required=True)
    installer.add_argument("--apply", action="store_true", help="write only after reviewing the generated preview")
    installer.add_argument("--allow-simulated-approval", action="store_true")
    rollback_parser = actions.add_parser("rollback")
    rollback_parser.add_argument("--repo", type=Path, required=True)
    rollback_parser.add_argument("--record", type=Path, required=True)
    rollback_parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "discover":
            output = args.output.resolve()
            root = args.repo.resolve(strict=True)
            if output.is_relative_to(root):
                raise OnboardingError("proposal output must be outside the target repository")
            if output.exists() and any(output.iterdir()):
                raise OnboardingError("proposal output directory must be new or empty")
            proposal, diff = build_proposal(root)
            output.mkdir(parents=True, exist_ok=True)
            write_json(output / "proposal.json", proposal)
            (output / "proposal.diff").write_text(diff, encoding="utf-8", newline="\n")
            summary = {"proposal_digest": proposal["proposal_digest"], "installable": proposal["installable"],
                       "target": proposal["target"]["repository_id"], "gaps": proposal["gaps"],
                       "added_files": [item["path"] for item in proposal["file_changes"] if item["action"] == "add"],
                       "conflicts": [item["path"] for item in proposal["file_changes"] if item["action"] == "conflict"]}
            print(json.dumps(summary, sort_keys=True))
            return 0 if proposal["installable"] else 2
        if args.action == "install":
            proposal = read_proposal(args.proposal)
            approval = json.loads(args.approval.read_text(encoding="utf-8"))
            result = install(args.repo, proposal, approval, args.record, apply=args.apply,
                             allow_simulation=args.allow_simulated_approval)
        else:
            result = rollback(args.repo, args.record, apply=args.apply)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, json.JSONDecodeError, OnboardingError, yaml.YAMLError) as error:
        print(json.dumps({"result": "failed", "reason": str(error)}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
