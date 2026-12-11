"""Onboard a reviewed image-based Compose application into a disposable lab."""

import argparse
import atexit
import difflib
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit
from uuid import uuid4

import yaml

_PROFILE_LIB = Path(__file__).resolve().parents[1] / "lab" / "protection"
if not _PROFILE_LIB.is_dir():
    _PROFILE_LIB = Path(__file__).resolve().parent
sys.path.insert(0, str(_PROFILE_LIB))
from input_profiles import ProfileError, extract_value, parse_config, public_config
sys.path.insert(1, str(Path(__file__).resolve().parent))
try:
    import secure_ci_onboard
except ImportError:
    secure_ci_onboard = None


LAB = Path(".purple-team")
PRODUCT_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = Path(".github/workflows/purple-team-compose.yml")
PROXY = "purple-proxy"
PROBE = "purple-probe"
PROFILE_PROBE = "juice-profile-probe"
CROSS_APP_PROBE = "cross-app-profile-probe"
INPUT_PROFILE_PROBE = "configured-input-profile-probe"
WORDPRESS_PROFILE_INIT = "wordpress-profile-volume-init"
NGINX = "docker.io/library/nginx@sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3"
PYTHON = "docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177"
JUICE_SHOP_APP_IMAGE = "purple-team/juice-shop-phase5-sqli-parameterized-search:ab63d9bf0122"
JUICE_SHOP_APP_IMAGE_ID = "sha256:bc25927bf367e5163c87efc8c2f90b8c952f0f1d9b1dfe42c58f7809539bb70c"
JUICE_SHOP_SOURCE_REVISION = "57ffbd0982e2f8d7583bccbbe690446b1d2c911c"
VAMPI_APP_IMAGE = "purple-team/vampi-sqli-safe:f16052dce83f"
VAMPI_APP_IMAGE_ID = "sha256:02969bf9de186e73b80c882e716440c14039b8f8558b1c4834ab32c9605e6873"
VAMPI_SOURCE_REVISION = "f16052dce83f05847133ec98f01c5193a41de7d8"
WORDPRESS_APP_IMAGE = "purple-team/local/wordpress-catalog:phase5-sqli-json-profile-20261122"
WORDPRESS_APP_IMAGE_ID = "sha256:86c6c5f08956d3cfef88c638e1f52d3fb8c8e3062c352f8cc4876437d6595246"
WORDPRESS_SOURCE_REVISION = "952c5387e9099cab904034f4c64fffe1a9382c37"
APPROVED_SQLI_FIXTURE_SHA256 = "824a362b55d17e550c2f0b2c7e503861b45c9296fa805d97d1ab9a0ae546988d"
OFFLINE_PROFILE_FIXTURE_SOURCE = Path(__file__).resolve().parents[1] / "lab" / "protection" / "offline_profile_fixture.py"
OFFLINE_PROFILE_FIXTURE_FILE = LAB / "offline_profile_fixture.py"
INPUT_PROFILE_RUNTIME_SOURCE = Path(__file__).resolve().parents[1] / "lab" / "protection" / "input_profiles.py"
INPUT_PROFILE_RUNTIME_FILE = LAB / "input_profiles.py"
INPUT_PROBE_SOURCE = Path(__file__).resolve().parents[1] / "lab" / "checks" / "configured_input_profile_probe.py"
INPUT_PROBE_FILE = LAB / "configured_input_profile_probe.py"
if not INPUT_PROFILE_RUNTIME_SOURCE.is_file():
    INPUT_PROFILE_RUNTIME_SOURCE = Path(__file__).resolve().parent / "input_profiles.py"
if not INPUT_PROBE_SOURCE.is_file():
    INPUT_PROBE_SOURCE = Path(__file__).resolve().parent / "configured_input_profile_probe.py"
GATEWAY_MODE = "com.docker.network.bridge.gateway_mode_ipv4"
SERVICE_FIELDS = {"image", "platform", "command", "entrypoint", "environment", "depends_on",
                  "expose", "ports", "healthcheck", "volumes", "labels", "networks", "pull_policy"}
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]*")
HEALTH_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")
CATALOG_TARGET = re.compile(r"/[A-Za-z0-9._~/%-]*(?:\?[A-Za-z0-9._~%=&_-]*)?")
URL = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"]+")
CREDENTIAL = re.compile(r"PASSWORD|PASSWD|SECRET|TOKEN|CREDENTIAL|API_KEY|PRIVATE_KEY|ACCESS_KEY", re.I)
NEXT = {"live": "Review the isolated result before seeking separate routing approval.",
        "prelaunch": "Review the isolated result. Confirm launch before any live action.",
        "unknown": "Review the isolated result. Confirm status before any live action."}
CATEGORIES = ("sqli", "xss", "path_traversal", "os_command_injection", "broken_access_control",
              "csrf", "unsafe_file_uploads", "ssrf", "unsafe_deserialization")
REQUEST_CATEGORIES = {"sqli", "xss"}


class LabError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise LabError(message)


def call(*args, timeout=60, data=None, check=True):
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("COMPOSE_")}
    try:
        result = subprocess.run(args, input=data, capture_output=True, encoding="utf-8",
                                errors="replace", timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LabError(f"{args[0]} unavailable or timed out; check the local tooling and runner") from error
    if check and result.returncode:
        compose_actions = {"config", "create", "down", "exec", "logs", "ps", "run", "start", "stop"}
        if "compose" in args:
            compose_index = args.index("compose")
            action = next((item for item in args[compose_index + 1:] if item in compose_actions), "compose")
        else:
            action = args[1]
        raise LabError(f"{args[0]} {action} failed (exit {result.returncode}); review the isolated configuration")
    return result


def plain(values, area):
    require(isinstance(values, dict) and all(isinstance(key, str) for key in values),
            f"{area} must be a mapping")
    return values


def within(path):
    resolved = path.resolve()
    require(resolved.is_relative_to(Path.cwd().resolve()) and not path.is_symlink(),
            "Use regular files inside the application checkout")
    return resolved


def digest(content):
    return hashlib.sha256(content.replace("\r\n", "\n").encode()).hexdigest()


def release_images():
    lock_path = Path(os.environ.get("PURPLE_TEAM_RELEASE_LOCK_PATH", PRODUCT_ROOT / "catalog" / "release-lock.json"))
    if lock_path.is_file():
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    else:
        repo = "ThiagoMicki1/PurpleTeamWeb"
        asset = "purpleteam-release-lock.json"
        latest = json.loads(call("gh", "api", f"repos/{repo}/releases/latest").stdout)
        with tempfile.TemporaryDirectory(prefix="purpleteam-release-") as directory:
            call("gh", "release", "download", latest["tag_name"], "--repo", repo,
                 "--pattern", asset, "--dir", directory)
            lock = json.loads((Path(directory) / asset).read_text(encoding="utf-8"))
    require(lock.get("schema_version") == 1 and lock.get("repository") == "ThiagoMicki1/PurpleTeamWeb",
            "The private PurpleTeamWeb release lock is invalid")
    images = {name: lock.get("images", {}).get(name, {}).get("reference") for name in ("http", "flow")}
    for name, reference in images.items():
        require(isinstance(reference, str) and re.fullmatch(
            rf"ghcr\.io/thiagomicki1/purpleteamweb/{name}@sha256:[0-9a-f]{{64}}", reference),
            f"The released {name} image is not pinned to its approved digest")
    return images


def repo_digest_matches(repo_digests, reference):
    if not isinstance(repo_digests, list):
        return False
    repository, digest = reference.rsplit("@", 1)
    aliases = {repository, repository.removeprefix("docker.io/library/")}
    for item in repo_digests:
        name, separator, actual_digest = item.partition("@")
        if separator and name in aliases and actual_digest == digest:
            return True
    return False


def http_detector_image():
    image_id = os.environ.get("PURPLE_TEAM_LOCAL_HTTP_IMAGE_ID")
    if image_id is None:
        return release_images()["http"]
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id),
            "Set PURPLE_TEAM_LOCAL_HTTP_IMAGE_ID to the full locally built image ID")
    return image_id


def local_values(value, hosts, service):
    if isinstance(value, dict):
        for child in value.values():
            local_values(child, hosts, service)
    elif isinstance(value, list):
        for child in value:
            local_values(child, hosts, service)
    elif isinstance(value, str):
        require("${" not in value and "$$" not in value and
                not re.search(r"\$[A-Za-z_]", value),
                f"{service}: replace interpolation with reviewed lab literals")
        for match in URL.findall(value):
            parsed = urlsplit(match)
            require(parsed.hostname in hosts,
                    f"{service}: replace external URLs with declared local dependencies")
            require(parsed.password is None or re.fullmatch(r"purple-lab-[A-Za-z0-9_-]+", parsed.password),
                    f"{service}: use disposable purple-lab-* URL passwords")


def read_compose(path):
    raw = within(path).read_text(encoding="utf-8-sig")
    # The original is parsed as data and is never passed to Compose on the host.
    model = plain(yaml.safe_load(raw), "Compose file")
    require(set(model) <= {"name", "version", "services", "volumes", "networks"},
            "Use a standalone lab Compose input with services and disposable volumes; remove includes, external networks, secrets and configs")
    services = plain(model.get("services"), "Services")
    volumes = plain(model.get("volumes") or {}, "Volumes")
    networks = plain(model.get("networks") or {}, "Networks")
    require(all(value in (None, {}, {"internal": True}) for value in networks.values()),
            "Use simple project-scoped networks; remove external networks, driver overrides and custom names")
    require(services and not {PROXY, PROBE} & services.keys(), "Supply app services without reserved Purple Team service names")
    require(all(NAME.fullmatch(name) and value in ({}, None) for name, value in volumes.items()),
            "Use empty project-scoped volume declarations; remove named overrides, external volumes and drivers")
    dependencies = {}
    ports = {}
    for name, spec in services.items():
        require(NAME.fullmatch(name), "Use simple Compose service names")
        plain(spec, name)
        require(set(spec) <= SERVICE_FIELDS,
                f"{name}: use reviewed images and remove unsupported runtime settings such as host networking, build, bind mounts or env_file")
        require(isinstance(spec.get("image"), str) and bool(spec["image"]), f"{name}: supply a reviewed lab image")
        local_values(spec["image"], set(), name)
        attachments = spec.get("networks", [])
        require(isinstance(attachments, list) and all(isinstance(item, str) and item in networks for item in attachments),
                f"{name}: use simple named networks without aliases or static addresses")
        depends = spec.get("depends_on", [])
        require(isinstance(depends, (dict, list)) and all(isinstance(key, str) and key in services for key in depends),
                f"{name}: declare only dependencies in this Compose input")
        if isinstance(depends, dict):
            require(all(isinstance(config, dict) and set(config) == {"condition"} and
                        config["condition"] in ("service_started", "service_healthy", "service_completed_successfully")
                        for config in depends.values()), f"{name}: use standard dependency conditions")
        dependencies[name] = set(depends)
        hosts = {"localhost", "127.0.0.1", "::1", name.lower(), *[item.lower() for item in depends]}
        env = spec.get("environment", {})
        if isinstance(env, list):
            require(all(isinstance(entry, str) and "=" in entry for entry in env),
                    f"{name}: replace inherited environment variables with lab literals")
            env = dict(entry.split("=", 1) for entry in env)
        for key, value in plain(env, f"{name} environment").items():
            require(NAME.fullmatch(key) and isinstance(value, (str, int, float, bool)),
                    f"{name}: replace inherited environment variables with lab literals")
            if CREDENTIAL.search(key):
                require(re.fullmatch(r"purple-lab-[A-Za-z0-9_-]+", str(value)),
                        f"{name}: replace production credentials with disposable purple-lab-* values")
            if re.search(r"(?:^|_)(?:HOST|HOSTNAME|ENDPOINT|SERVER)$", key, re.I):
                host = urlsplit(str(value)).hostname if "://" in str(value) else str(value).split(":")[0].lower()
                require(host in hosts, f"{name}: replace external environment endpoints with declared local dependencies")
            if re.search(r"(?:^|_)(?:URL|DSN)$", key, re.I):
                require(urlsplit(str(value)).hostname in hosts,
                        f"{name}: use an explicit local dependency URL or DSN")
        for section in ("command", "entrypoint", "environment", "healthcheck"):
            local_values(spec.get(section), hosts, name)
        for mount in spec.get("volumes", []):
            require(isinstance(mount, str) and re.fullmatch(r"[A-Za-z0-9_-]+:/[^:\\]+(?::ro)?", mount)
                    and mount.split(":")[0] in volumes and "docker.sock" not in mount,
                    f"{name}: replace bind mounts and Docker socket mounts with disposable named volumes")
        exposed = {str(item).removesuffix("/tcp") for item in spec.get("expose", [])}
        for port in spec.get("ports", []):
            if isinstance(port, dict):
                host, target = port.get("host_ip"), str(port.get("target"))
                require(port.get("protocol", "tcp") == "tcp", f"{name}: use a TCP lab port")
            else:
                host, separator, rest = str(port).removesuffix("/tcp").rpartition(":")
                target = rest
                require(separator and ":" in host, f"{name}: remove public port publishing and use expose")
                host = host.rsplit(":", 1)[0].strip("[]")
            require(host in ("127.0.0.1", "::1"), f"{name}: remove public port publishing and use expose")
            exposed.add(target)
        require(all(re.fullmatch(r"[0-9]{1,5}", p) and 1 <= int(p) <= 65535 for p in exposed),
                f"{name}: use individual internal TCP ports")
        ports[name] = sorted(map(int, exposed))
        labels = spec.get("labels", {})
        if isinstance(labels, list):
            require(all(isinstance(label, str) and "=" in label for label in labels), f"{name}: use literal labels")
            labels = dict(label.split("=", 1) for label in labels)
        health = plain(labels, f"{name} labels").get("com.purple-team.http.health")
        if health is not None:
            require(isinstance(health, str) and HEALTH_PATH.fullmatch(health), f"{name}: use an ordinary relative health path")
        spec["labels"] = {} if health is None else {"com.purple-team.http.health": health}
    return services, volumes, dependencies, ports, digest(raw)


def catalog_config(route, contains):
    contains = contains or []
    if route is None:
        require(not contains, "Provide --catalog-route when checking catalog response content")
        return {"catalog_route": None, "catalog_contains": []}
    parsed = urlsplit(route)
    decoded_path = unquote(parsed.path)
    require(CATALOG_TARGET.fullmatch(route) and parsed.path.startswith("/")
            and not parsed.netloc and not parsed.fragment and "//" not in decoded_path
            and not {".", ".."} & set(decoded_path.split("/")),
            "Use a relative catalog GET path with no host, fragment or traversal")
    require(1 <= len(contains) <= 20 and all(isinstance(item, str) and 1 <= len(item) <= 200
                                              and not any(ord(char) < 32 for char in item)
                                              for item in contains),
            "Provide one or more short, inert catalog response strings")
    return {"catalog_route": route, "catalog_contains": contains}


def owner_url_config(app_url, ownership_path, ownership_file, service, port):
    provided = (app_url is not None, ownership_path is not None, ownership_file is not None)
    if not any(provided):
        return None
    require(all(provided), "Provide --app-url, --ownership-path and --ownership-file together")
    parsed = urlsplit(app_url)
    try:
        target_port = parsed.port
    except ValueError as error:
        raise LabError("Use an app URL with a valid port") from error
    target_port = target_port if target_port is not None else (80 if parsed.scheme == "http" else 443)
    require(parsed.scheme == "http" and parsed.hostname == service and target_port == port
            and parsed.username is None and parsed.password is None
            and parsed.path in ("", "/") and not parsed.query and not parsed.fragment,
            "Use the HTTP app URL for the discovered Compose service and internal port")
    require(ownership_path.startswith("/.well-known/purple-team/")
            and HEALTH_PATH.fullmatch(ownership_path) and "//" not in ownership_path
            and not {".", ".."} & set(ownership_path.split("/")),
            "Use a fixed ownership challenge path under /.well-known/purple-team/")
    try:
        challenge = within(ownership_file).read_bytes()
        token = challenge.decode("ascii")
    except (OSError, UnicodeDecodeError) as error:
        raise LabError("Use a readable ASCII ownership token file inside the app checkout") from error
    require(re.fullmatch(r"[A-Za-z0-9_-]{32,128}", token) is not None,
            "Use a 32–128 character random ownership token without a newline")
    return {"app_url": f"{parsed.scheme}://{parsed.hostname}:{target_port}",
            "ownership_verification": {"path": ownership_path,
                                       "token_sha256": hashlib.sha256(challenge).hexdigest(),
                                       "token_bytes": len(challenge)}}


def discover(services, dependencies, ports, service, port, health, defensive,
             catalog_route=None, catalog_contains=None):
    require(defensive is None or defensive in services, "Choose an existing one-shot defensive service")
    roots = [name for name in services if name != defensive and not any(name in deps for deps in dependencies.values())]
    candidates = [name for name in services if name != defensive and
                  (services[name]["labels"] or (ports[name] and name in roots))]
    candidates = candidates or roots
    if service is None and len(candidates) == 1:
        service = candidates[0]
    require(service is None or (service in services and service != defensive), "Choose the HTTP service with --service")
    if service:
        if port is None and len(ports[service]) == 1:
            port = ports[service][0]
        health = health or services[service]["labels"].get("com.purple-team.http.health")
        if health is None:
            test = (services[service].get("healthcheck") or {}).get("test", [])
            text = " ".join(test) if isinstance(test, list) else test
            paths = {path for url in URL.findall(text) if (uri := urlsplit(url)).scheme == "http"
                     and uri.hostname in ("localhost", "127.0.0.1", service)
                     and uri.port == port and (path := uri.path) and not uri.query and not uri.fragment}
            if len(paths) == 1:
                health = paths.pop()
    require(port is None or 1 <= port <= 65535, "Use an internal TCP port from 1 to 65535")
    require(health is None or (HEALTH_PATH.fullmatch(health) and "//" not in health
                               and not {".", ".."} & set(health.split("/"))),
            "Use a relative ordinary HTTP health path with no query, fragment or traversal")
    return {"service": service, "port": port, "health": health, "defensive_service": defensive,
            **catalog_config(catalog_route, catalog_contains), "candidates": candidates}


def dump(data):
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def secure_ci_review(project_root, output_dir=None):
    if secure_ci_onboard is None:
        return {"status": "unsupported", "support_status": "unsupported",
                "reason": "secure CI onboarding files are not bundled with this operator"}
    proposal, diff = secure_ci_onboard.build_proposal(project_root)
    decision = proposal["inventory"]["existing_decisions"]["security_ci"]
    if not proposal["installable"]:
        status = "unsupported"
    elif proposal["approval_scope"]:
        status = "awaiting approval"
    elif decision["status"] == "reused" and Path(decision["path"]).name != "security-ci.yml":
        status = "already covered"
    elif decision["status"] == "reused":
        status = "installed"
    else:
        status = "supported"

    proposal_path = diff_path = None
    if output_dir is not None:
        root = Path(project_root).resolve()
        requested = Path(output_dir)
        output = requested.resolve(strict=False)
        if requested.is_symlink() or output.is_relative_to(root):
            raise LabError("Write secure CI review output outside the target checkout")
        if output.exists() and not output.is_dir():
            raise LabError("Secure CI review output must be a directory")
        output.mkdir(parents=True, exist_ok=True)
        proposal_path = output / "proposal.json"
        diff_path = output / "proposal.diff"
        proposal_bytes = (json.dumps(proposal, indent=2, sort_keys=True) + "\n").encode("utf-8")
        diff_bytes = diff.encode("utf-8")
        for path, expected in ((proposal_path, proposal_bytes), (diff_path, diff_bytes)):
            if path.is_symlink() or (path.exists() and (not path.is_file() or path.read_bytes() != expected)):
                raise LabError("Secure CI review output already contains different or unsafe content")
        if not proposal_path.exists():
            secure_ci_onboard.write_json(proposal_path, proposal)
        if not diff_path.exists():
            diff_path.write_bytes(diff_bytes)

    workflow = next((item for item in proposal["file_changes"]
                     if item["path"] == ".github/workflows/security-ci.yml"), None)
    policy = next((item for item in proposal["file_changes"]
                   if item["path"] == "ci/security-policy.json"), None)
    return {
        "status": status,
        "support_status": "supported" if proposal["installable"] else "unsupported",
        "approval_status": "required" if status == "awaiting approval" else "not required",
        "target_unchanged": True,
        "proposal_digest": proposal["proposal_digest"],
        "proposal_path": str(proposal_path) if proposal_path else None,
        "diff_path": str(diff_path) if diff_path else None,
        "proposal_scope": proposal["approval_scope"],
        "proposed_files": proposal["file_changes"],
        "templates_sha256": proposal["templates_sha256"],
        "workflow_sha256": decision.get("sha256") or (workflow or {}).get("sha256"),
        "policy_sha256": (policy or {}).get("sha256"),
        "reused_workflow": decision if decision["status"] == "reused" else None,
        "github_settings": proposal["github_settings"],
        "gaps": proposal["gaps"],
        "diff_preview": diff if output_dir is None else None,
        "next_step": ("Review proposal.json and proposal.diff, then approve this exact scope before install."
                      if status == "awaiting approval" else
                      "Continue ordinary onboarding; CI remains an independent review result."),
    }


def ids_config(routes, test_route, profile=None, input_profiles=None, http_model="shared"):
    require(http_model in ("shared", "separate"), "Choose a released shared or separate HTTP bundle")
    profile_routes = {"juice-shop": ["/rest/products/search"],
                      "vampi": ["/users/v1/"],
                      "wordpress": ["/wp-json/wp/v2/posts"]}
    if input_profiles is not None:
        require(profile is None and not routes and test_route is None,
                "Use configured input profiles separately from fixed app profiles and inert routes")
        try:
            profiles = parse_config(json.dumps(input_profiles, ensure_ascii=False))
        except ProfileError as error:
            raise LabError(str(error)) from error
        return {"routes": [], "test_route": None, "profile": None, "http_model": http_model,
                "input_profiles": public_config(profiles)}
    require(profile is None, "Per-app model routing is blocked; use the reviewed shared or separate catalog bundle")
    require(profile is None or profile in profile_routes, "Choose a verified Purple Team profile")
    if profile and not routes:
        routes = profile_routes[profile]
    if not routes:
        require(test_route is None, "Set --ids-route before --ids-test-route")
        return None
    require(all(isinstance(route, str) and HEALTH_PATH.fullmatch(route) and "//" not in route
                and not {".", ".."} & set(route.split("/")) for route in routes),
            "Use ordinary fixed paths for --ids-route")
    require(len(routes) == len(set(routes)), "Each --ids-route must be unique")
    require(test_route is None or test_route in routes,
            "--ids-test-route must name one configured --ids-route")
    if profile:
        require(profile_routes[profile][0] in routes,
                f"The {profile} profile requires its verified SQLi route")
        require(test_route is None,
                "Verified model profiles use their real input path; omit --ids-test-route")
    return {"routes": routes, "test_route": test_route, "profile": profile, "http_model": http_model}


def coverage_manifest(ids):
    categories = {}
    for category in CATEGORIES:
        profile = ids.get("profile") if ids else None
        configured_profiles = ids.get("input_profiles", {}).get("profiles", []) if ids else []
        custom = [item for item in configured_profiles if item["detector"] == category]
        if profile in ("juice-shop", "vampi", "wordpress"):
            configured = category == "sqli" or (category == "xss" and profile == "juice-shop")
        else:
            configured = bool(custom) or (ids is not None and category in REQUEST_CATEGORIES
                                           and bool(ids.get("routes")))
        signal = ({"juice-shop": "GET /rest/products/search?q; frozen router decodes once, applies the existing 200 UTF-16-unit and 2,048-byte caps",
                   "vampi": "GET /users/v1/{username}; frozen router decodes one path segment, caps at 2,048 UTF-8 bytes",
                   "wordpress": "Signed WordPress REST after-insert hook forwards POST JSON body; frozen router extracts title and caps at 2,048 UTF-8 bytes"}.get(profile)
                  if category == "sqli" else
                  "Signed Juice Shop Socket.IO search input; app hook sends decoded q to /score-input (2,048-byte target cap)"
                  if category == "xss" and profile == "juice-shop" else
                  "; ".join(f"{item['method']} {item['route']} {item['input_type']} field {item['field']}"
                             for item in custom)
                  if custom else "GET fixed path only; query and body omitted" if configured else None)
        categories[category] = {
            "status": "configured" if configured else "unsupported",
            "routes": ([item["route"] for item in custom] if custom else ids["routes"] if configured else []),
            "signal": signal,
            "check": "check --ids verifies decoded app input, selected model, and redaction"
            if profile in ("juice-shop", "vampi", "wordpress") and category == "sqli" else None,
            "enforcement": "monitor_only" if configured else "unsupported",
            "missing_prerequisites": ([] if profile in ("juice-shop", "vampi", "wordpress") and category == "sqli"
                                      or profile == "juice-shop" and category == "xss" else
                                      ["payload-bearing signal", "independent category-specific app check"]
                                       if configured else ["trusted category signal", "defensive app check"]),
        }
    result = {"categories": categories,
              "per_route": route_coverage_manifest(ids),
              "telemetry_redaction": "No raw values, query strings, bodies, credentials, cookies, or client addresses are logged or retained."}
    if ids is not None and ids.get("input_profiles"):
        result["input_profiles"] = {
            "schema_version": 1,
            "profiles": [{key: item[key] for key in
                          ("id", "method", "route", "field", "input_type", "detector", "max_bytes")}
                         for item in ids["input_profiles"]["profiles"]],
            "integration": "Signed app-side handoff over the private app-events bridge; client routing headers are ignored.",
        }
    if ids is not None and ids.get("profile") in ("juice-shop", "wordpress"):
        result["app_hook"] = {
            "required": True,
            "event": ("Socket.IO verifyLocalXssChallenge" if ids["profile"] == "juice-shop"
                      else "WordPress REST post creation hook; test-only MU plugin mounted by IDS overlay"),
            "image": JUICE_SHOP_APP_IMAGE if ids["profile"] == "juice-shop" else WORDPRESS_APP_IMAGE,
            "source_revision": (JUICE_SHOP_SOURCE_REVISION if ids["profile"] == "juice-shop"
                                else WORDPRESS_SOURCE_REVISION),
            "enabled_only_with_ids_overlay": True,
        }
    if ids is not None and ids.get("profile") in ("juice-shop", "vampi", "wordpress"):
        result["detectors"] = {
            "sqli_router": "profile-router-sqli-v2; Juice Shop query selects B, VAmPI username path selects A, WordPress JSON title selects B; no-value requests fall back to A when request context exists",
            **({"xss": "p5-xss-decoded-q-char-v1-20261124; signed app-side decoded-q hook"}
               if ids["profile"] == "juice-shop" else {}),
        }
    return result


def route_coverage_manifest(ids):
    if not ids:
        return []
    profiles = ids.get("input_profiles", {}).get("profiles", [])
    if profiles:
        return [{"method": item["method"], "route": item["route"],
                 "input": f"{item['input_type']} field {item['field']}",
                 "inspectable": ["method", "route", f"{item['input_type']}:{item['field']}"],
                 "can_alert": [item["detector"]], "alert_basis": "configured field via signed app handoff",
                 "mode": "monitor_only",
                 "needs_app_integration": ["signed app-side handoff over private app-events bridge"]}
                for item in profiles]
    profile = ids.get("profile")
    rows = {
        "juice-shop": [
            {"method": "GET", "route": "/rest/products/search", "input": "query field q",
             "inspectable": ["method", "route", "query:q"], "can_alert": ["sqli"],
             "alert_basis": "decoded query value",
             "mode": "monitor_only", "needs_app_integration": []},
            {"method": "Socket.IO", "route": "/search", "input": "decoded search value q",
             "inspectable": ["socket event", "decoded q"], "can_alert": ["xss"],
             "alert_basis": "decoded socket value",
             "mode": "monitor_only", "needs_app_integration": ["signed Juice Shop search hook"]},
        ],
        "vampi": [{"method": "GET", "route": "/users/v1/{username}",
                   "input": "path segment username", "inspectable": ["method", "route", "path:username"],
                   "can_alert": ["sqli"], "alert_basis": "decoded username path segment",
                   "mode": "monitor_only", "needs_app_integration": []}],
        "wordpress": [{"method": "POST", "route": "/wp-json/wp/v2/posts",
                       "input": "JSON field title", "inspectable": ["method", "route", "json:title"],
                       "can_alert": ["sqli"], "alert_basis": "signed JSON title value",
                       "mode": "monitor_only",
                       "needs_app_integration": ["signed WordPress REST hook"]}],
    }.get(profile)
    if rows is not None:
        return rows
    return [{"method": "GET", "route": route, "input": "fixed route only",
             "inspectable": ["method", "path"], "can_alert": ["sqli", "xss"],
             "alert_basis": "route string only; not a user-input detection claim",
             "mode": "monitor_only",
             "needs_app_integration": ["approved decoded query, path, form, JSON, or socket value"]}
            for route in ids.get("routes", [])]


def juice_shop_profile_inputs():
    search = {"plain": "ordinary product search", "apostrophe": "O'Brien notebook",
              "unicode": "café crème", "technical": "C++ API UTF-8", "empty": "",
              "missing": None, "exact_200_utf16_units": "a" * 200,
              "over_200_utf16_units": "a" * 201}
    xss = {"plain": search["plain"], "apostrophe": search["apostrophe"],
           "unicode": search["unicode"], "technical": search["technical"], "empty": "",
           "missing": None, "at_target_limit": "a" * 2038,
           "over_target_limit": "a" * 2039}
    return {"sqli_live": search, "xss_live": xss,
            "offline_sqli_candidates": {
                "technical_sql_reference": "A product guide describes SQL SELECT statements and database rows.",
                "parameterized_query_documentation": "Documentation explains parameterized queries for a product search.",
                "select_keyword_documentation": "The SELECT keyword appears in a database programming guide.",
                "sqlite_reference": "SQLite documentation describes selecting a product by its name.",
            },
            "offline_xss_candidates": {
                "escaped_script_code_example":
                    "The guide displays this escaped example only as text: &lt;script&gt;alert(1)&lt;/script&gt;."
            }}


JUICE_SHOP_SOCKET_PROBE = r'''const fs = require('node:fs')
const assert = require('node:assert/strict')
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))
const appHost = process.env.PURPLE_TEAM_APP_HOST || 'shop'
async function searchCases (inputs) {
  const rows = []
  for (const [name, value] of Object.entries(inputs.sqli_live)) {
    const path = value === null ? '/rest/products/search' :
      `/rest/products/search?q=${encodeURIComponent(value)}`
    const response = await fetch(`http://purple-proxy${path}`, { signal: AbortSignal.timeout(10000) })
    rows.push({ case: name, http_status: response.status,
      request_id: response.headers.get('x-purple-request-id'),
      target_utf8_bytes: Buffer.byteLength(path, 'utf8') })
    await response.arrayBuffer()
    await sleep(200)
  }
  return rows
}
async function main () {
  const profiles = JSON.parse(fs.readFileSync('/tmp/purple-team-profile-inputs.json', 'utf8'))
  const searches = await searchCases(profiles)
  const inputs = profiles.xss_live
  assert.equal(Buffer.byteLength('/search?q=' + encodeURIComponent(inputs.at_target_limit), 'utf8'), 2048)
  assert.equal(Buffer.byteLength('/search?q=' + encodeURIComponent(inputs.over_target_limit), 'utf8'), 2049)
  const ws = new WebSocket(`ws://${appHost}:3000/socket.io/?EIO=4&transport=websocket`)
  await new Promise((resolve, reject) => {
    let connected = false
    const timer = setTimeout(() => { ws.close(); reject(new Error('socket connect timeout')) }, 6000)
    ws.addEventListener('error', () => { clearTimeout(timer); reject(new Error('socket connection failed')) })
    ws.addEventListener('message', async message => {
      const packet = String(message.data)
      if (packet.startsWith('0')) { ws.send('40'); return }
      if (packet.startsWith('2')) { ws.send('3'); return }
      if (connected || !packet.startsWith('40')) return
      connected = true
      for (const [name, value] of Object.entries(inputs)) {
        ws.send(`42${JSON.stringify(['verifyLocalXssChallenge', value])}`)
        console.log(JSON.stringify({ case_sent: name,
          target_utf8_bytes: value === null ? null : Buffer.byteLength('/search?q=' + encodeURIComponent(value), 'utf8') }))
        await sleep(700)
      }
      clearTimeout(timer)
      ws.close()
      resolve()
    })
  })
  await sleep(700)
  console.log(JSON.stringify({ status: 'PASS', searches, xss_cases_sent: Object.keys(inputs) }))
}
main().catch(error => { console.error(error.message); process.exitCode = 1 })
'''

VAMPI_PROFILE_PROBE = r'''import http.client, json, urllib.parse

BASE = "purple-proxy"
def request(path):
    connection = http.client.HTTPConnection(BASE, 80, timeout=10)
    connection.request("GET", path, headers={"Accept": "application/json"})
    response = connection.getresponse()
    body = response.read(32768)
    result = (response.status, response.getheader("X-Purple-Request-ID"), body)
    connection.close()
    return result

setup_status = request("/createdb")[0]
assert setup_status == 200, f"VAmPI safe database setup failed ({setup_status})"
cases = [
    ("ordinary", "/users/v1/name1", 200),
    ("percent_encoded", "/users/v1/name%31", 200),
    ("apostrophe", "/users/v1/O%27User01", 404),
    ("unicode", "/users/v1/Zo%C3%AB01", 404),
    ("technical", "/users/v1/sql-guide-01", 404),
    ("long", "/users/v1/" + urllib.parse.quote("reader99" + "-reference" * 240, safe=""), 404),
    ("empty", "/users/v1/", None),
    ("missing", "/users/v1", None),
]
results = []
for name, path, expected in cases:
    status, request_id, body = request(path)
    if expected is not None:
        assert status == expected, f"VAmPI benign profile response changed ({name}:{status})"
    if name in ("ordinary", "percent_encoded"):
        value = json.loads(body.decode("utf-8"))
        assert value.get("username") == "name1"
    assert status != 500, f"Benign VAmPI input returned HTTP 500 ({name})"
    results.append({"case": name, "http_status": status, "request_id": request_id,
                    "target_utf8_bytes": len(path.encode("utf-8"))})
print(json.dumps({"status": "PASS", "profile": "vampi_username_path", "cases": results,
                  "raw_values_written": False}, sort_keys=True))
'''

WORDPRESS_PROFILE_PLUGIN = r'''<?php
$purple_sqli_receipt = null;

add_action('rest_after_insert_post', function ($post, $request, $creating) {
    global $purple_sqli_receipt;
    if (!$creating || $request->get_route() !== '/wp/v2/posts') {
        return;
    }
    $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
    if (parse_url($uri, PHP_URL_PATH) !== '/wp-json/wp/v2/posts'
        || parse_url($uri, PHP_URL_QUERY) !== null) {
        return;
    }
    $request_body = $request->get_body();
    if (strlen($request_body) > 8192 || strlen($uri) > 2048) {
        return;
    }
    $event = [
        'app_id' => getenv('PURPLE_TEAM_APP_ID') ?: '',
        'environment' => getenv('PURPLE_TEAM_ENVIRONMENT') ?: '',
        'input_profile' => 'wordpress_json_title',
        'correlation_id' => bin2hex(random_bytes(16)),
        'method' => 'POST',
        'target' => $uri,
        'body' => $request_body,
        'source_revision' => getenv('PURPLE_TEAM_SOURCE_REVISION') ?: '',
        'timestamp' => gmdate('c'),
    ];
    $body = wp_json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $secret = getenv('PURPLE_TEAM_EVENT_SECRET') ?: '';
    if (!is_string($body) || strlen($secret) < 32) {
        return;
    }
    $result = wp_remote_post('http://detector:9000/score-json', [
        'headers' => [
            'Content-Type' => 'application/json',
            'X-Purple-Signature' => hash_hmac('sha256', $body, $secret),
        ],
        'body' => $body,
        'timeout' => 2,
    ]);
    if (!is_wp_error($result) && wp_remote_retrieve_response_code($result) === 204) {
        $purple_sqli_receipt = $event['correlation_id'];
    }
}, 10, 3);

add_filter('rest_post_dispatch', function ($response) {
    global $purple_sqli_receipt;
    if (is_string($purple_sqli_receipt)) {
        $response->header('X-Purple-IDS-Receipt', $purple_sqli_receipt);
    }
    return $response;
}, 10, 1);
'''

WORDPRESS_PROFILE_PROBE = r'''import base64, http.client, json, os

BASE = "purple-proxy"
password = os.environ["WP_PROFILE_PASSWORD"]
auth = "Basic " + base64.b64encode(("catalog-admin:" + password).encode()).decode()
def request(path, method="GET", payload=None):
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    connection = http.client.HTTPConnection(BASE, 80, timeout=15)
    connection.request(method, path, body=body,
                       headers={"Authorization": auth, "Content-Type": "application/json"})
    response = connection.getresponse()
    raw = response.read(65536)
    result = (response.status, dict(response.getheaders()), raw)
    connection.close()
    return result

assert request("/wp-json/catalog/v1/health")[0] == 200, "WordPress health failed through proxy"
created = []
results = []
cases = [
    ("title_present", {"status": "draft", "title": "Catalog notes: C++ and café review",
                       "content": "Ordinary product notes with Unicode and technical terms."}),
    ("title_long", {"status": "draft", "title": "Catalog reference " * 120,
                     "content": "Ordinary long-title boundary control."}),
    ("title_empty", {"status": "draft", "title": "",
                     "content": "Ordinary empty-title control for the profile check."}),
    ("title_missing", {"status": "draft",
                       "content": "Ordinary missing-title control for the profile check."}),
    ("body_over_limit", {"status": "draft", "title": "Catalog body boundary",
                          "content": "Ordinary catalog description. " * 300}),
]
try:
    for name, payload in cases:
        status, headers, raw = request("/wp-json/wp/v2/posts", "POST", payload)
        assert status == 201, f"WordPress benign draft did not succeed ({status})"
        row = json.loads(raw.decode("utf-8"))
        assert row.get("status") == "draft" and isinstance(row.get("id"), int)
        created.append(row["id"])
        receipt = headers.get("X-Purple-IDS-Receipt", "")
        if name == "body_over_limit":
            assert receipt == "", "Oversized WordPress body unexpectedly reached the scorer"
            results.append({"case": name, "http_status": status, "no_scoring_receipt": True})
        else:
            assert len(receipt) == 32, "The signed app-to-detector handoff was not acknowledged"
            results.append({"case": name, "http_status": status, "correlation_id": receipt})
finally:
    cleaned = []
    for ident in created:
        status, _headers, _raw = request("/wp-json/wp/v2/posts/" + str(ident) + "?force=true", "DELETE")
        assert status == 200, "A temporary WordPress draft could not be removed"
        verify_status, _headers, _raw = request("/wp-json/wp/v2/posts/" + str(ident))
        assert verify_status == 404, "A temporary WordPress draft remained after cleanup"
        cleaned.append(ident)
assert len(cleaned) == len(created) == 5
print(json.dumps({"status": "PASS", "profile": "wordpress_json_title", "cases": results,
                  "drafts_created": len(created), "drafts_removed": len(cleaned),
                  "raw_values_written": False, "credentials_written": False}, sort_keys=True))
'''


def ids_files(service, port, config, app_id, environment, app_image, app_spec=None, health=None):
    profile = config.get("profile")
    configured_profiles = config.get("input_profiles")
    configured_input_profile = bool(configured_profiles)
    routes = config["routes"]
    juice_shop_profile = profile == "juice-shop"
    if profile == "juice-shop":
        mapping = "\n".join(f"    ~^GET:{re.escape(route)}(?:\\?.*)?$ {route};" for route in routes)
        input_rule = "    ~^GET:/rest/products/search(?:\\?.*)?$ juice_shop_query;\n"
    elif profile == "vampi":
        mapping = "    ~^GET:/users/v1/[^/?#]*(?:\\?.*)?$ /users/v1/;"
        input_rule = "    ~^GET:/users/v1/[^/?#]*(?:\\?.*)?$ vampi_username_path;\n"
    elif profile == "wordpress":
        mapping = "    ~^POST:/wp-json/wp/v2/posts(?:\\?.*)?$ /wp-json/wp/v2/posts;"
        input_rule = ""
    elif configured_input_profile:
        mapping = ""
        input_rule = ""
    else:
        mapping = "\n".join(f"    ~^GET:{re.escape(route)}$ {route};" for route in routes)
        input_rule = ""
    route_map_key = "$request_method:$request_uri" if profile in ("juice-shop", "vampi", "wordpress") else "$request_method:$uri"
    input_profile_map = (f'map "{route_map_key}" $ids_input_profile {{\n'
                         '    default "";\n' + input_rule + '}\n' if input_rule else "")
    request_id_header = '    add_header X-Purple-Request-ID $purple_request_id always;\n' if profile in ("juice-shop", "vampi") else ""
    target_headers = ('        proxy_set_header X-Purple-Input-Profile $ids_input_profile;\n'
                      '        proxy_set_header X-Purple-Request-Method $request_method;\n'
                      '        proxy_set_header X-Purple-Request-Target $request_uri;\n'
                      '        proxy_set_header X-Purple-Request-Body "";\n'
                      '        proxy_set_header X-Purple-Request-ID $purple_request_id;\n'
                      if profile in ("juice-shop", "vampi") else "")
    nginx = f'''map "{route_map_key}" $ids_route {{
    default "";
{mapping}
}}

{input_profile_map}map "$score_route:$status" $ids_failure {{
    default "";
    ~^/.*:502$ unavailable;
    ~^/.*:504$ timeout;
    ~^/.*:[45] unexpected_status;
}}

log_format ids_health escape=json
    '{{"event":"monitoring_health_alert","app_id":"{app_id}","environment":"{environment}",'
    '"route":"$score_route","model_version":null,"classification":[],"categories":[],'
    '"finding_id":null,"rule_version":null,"disposition":"forwarded",'
    '"enforcement_outcome":"forwarded",'
    '"reason":"$ids_failure"}}';

server {{
    listen 80;
{request_id_header.rstrip()}
    access_log off;
    error_log /dev/null;
    log_subrequest on;
    location / {{
        set $score_route $ids_route;
        set $purple_request_id $request_id;
        mirror /__purple_ids_score;
        mirror_request_body off;
        proxy_pass http://{service}:{port};
    }}
    location = /__purple_ids_score {{
        internal;
        if ($score_route = "") {{ return 204; }}
        resolver 127.0.0.11 ipv6=off valid=1s;
        resolver_timeout 100ms;
        set $detector http://detector:9000;
        proxy_pass $detector/score;
        proxy_method GET;
        proxy_pass_request_headers off;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Purple-Route $score_route;
{target_headers.rstrip()}
        proxy_connect_timeout 100ms;
        proxy_send_timeout 100ms;
        proxy_read_timeout 200ms;
        proxy_next_upstream off;
        access_log /dev/stdout ids_health if=$ids_failure;
    }}
}}
'''
    detector_image = http_detector_image()
    compose = {
        "services": {
            PROXY: {"depends_on": [service, "detector"],
                    "volumes": ["./nginx.ids.conf:/etc/nginx/conf.d/default.conf:ro"]},
            "detector": {
                "image": detector_image,
                **({"pull_policy": "never"} if detector_image.startswith("sha256:") else {}),
                "platform": "linux/amd64",
                "entrypoint": ["python", "-B", "/app/lab/protection/ids.py"],
                "command": (["serve-configured-profiles"] if configured_input_profile else
                            ["serve-juice-shop-profile"] if profile == "juice-shop" else
                            ["serve-sqli-profiles"] if profile in ("vampi", "wordpress") else ["serve"]),
                "environment": {
                    "PURPLE_TEAM_APP_ID": app_id,
                    "PURPLE_TEAM_ENVIRONMENT": environment,
                    "PURPLE_TEAM_HTTP_MODEL": config.get("http_model", "shared"),
                    **({} if configured_input_profile else {
                        "PURPLE_TEAM_IDS_ROUTES": json.dumps(routes, separators=(",", ":"))}),
                    "PURPLE_TEAM_IDS_INERT_ROUTE": config["test_route"] or "",
                },
                "healthcheck": {
                    "test": ["CMD", "python", "-c",
                             "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/ready', timeout=1).close()"],
                    "interval": "2s", "timeout": "2s", "retries": 10,
                },
                "dns": ["127.0.0.1"],
                "networks": ["edge", "app-events"] if configured_input_profile or profile in ("juice-shop", "wordpress") else ["edge"],
                "volumes": (["ids-state:/state", "./input-profiles.json:/input-profiles.json:ro"]
                            if configured_input_profile else
                            ["ids-state:/state", "./juice-shop-profile-inputs.json:/profile-inputs.json:ro"]
                            if profile == "juice-shop" else ["ids-state:/state"]),
            },
        },
        "volumes": {"ids-state": {}},
    }
    if configured_input_profile:
        profiles_json = dump(configured_profiles)
        compose["services"]["detector"]["environment"].update({
            "PURPLE_TEAM_APP_EVENT_SECRET": "${PURPLE_TEAM_EVENT_SECRET:?temporary event signing key is required}",
            "PURPLE_TEAM_SOURCE_REVISION": "${PURPLE_TEAM_SOURCE_REVISION:?checked app revision is required}",
            "PURPLE_TEAM_INPUT_PROFILES": "/input-profiles.json",
        })
        compose["services"][service] = {
            **(app_spec or {}),
            "environment": {
                **((app_spec or {}).get("environment") or {}),
                "PURPLE_TEAM_APP_ID": app_id,
                "PURPLE_TEAM_ENVIRONMENT": environment,
                "PURPLE_TEAM_SOURCE_REVISION": "${PURPLE_TEAM_SOURCE_REVISION:?checked app revision is required}",
                "PURPLE_TEAM_EVENT_SECRET": "${PURPLE_TEAM_EVENT_SECRET:?temporary event signing key is required}",
                "PURPLE_TEAM_INPUT_PROFILES": "/etc/purple-team/input-profiles.json",
            },
            "networks": sorted(set((app_spec or {}).get("networks", ["origin"])) | {"app-events"}),
            "logging": {"driver": "none"},
            "volumes": [*((app_spec or {}).get("volumes") or []), {
                "type": "bind", "source": "./input-profiles.json",
                "target": "/etc/purple-team/input-profiles.json", "read_only": True}],
        }
        compose["networks"] = {"app-events": {"driver": "bridge", "internal": True,
                                                "enable_ipv6": False,
                                                "driver_opts": {GATEWAY_MODE: "isolated"}}}
        compose["services"][INPUT_PROFILE_PROBE] = {
            "image": PYTHON,
            "entrypoint": ["python", "-B", "/profile/configured_input_profile_probe.py"],
            "environment": {"PURPLE_TEAM_HEALTH_PATH": health or "/"},
            "dns": ["127.0.0.1"], "networks": ["edge"],
            "volumes": [
                {"type": "bind", "source": "./configured_input_profile_probe.py",
                 "target": "/profile/configured_input_profile_probe.py", "read_only": True},
                {"type": "bind", "source": "./input-profiles.json",
                 "target": "/profile/input-profiles.json", "read_only": True},
            ],
        }
    if profile == "juice-shop":
        compose["services"]["detector"]["environment"].update({
            "PURPLE_TEAM_APP_EVENT_SECRET": "${PURPLE_TEAM_EVENT_SECRET:?temporary event signing key is required}",
            "PURPLE_TEAM_SOURCE_REVISION": JUICE_SHOP_SOURCE_REVISION,
        })
        compose["services"][service] = {
            "environment": {
                "PURPLE_TEAM_EVENT_SECRET": "${PURPLE_TEAM_EVENT_SECRET:?temporary event signing key is required}",
                "PURPLE_TEAM_SOURCE_REVISION": JUICE_SHOP_SOURCE_REVISION,
            },
            "networks": ["app-events"],
            "logging": {"driver": "none"},
        }
        compose["services"][PROFILE_PROBE] = {
            "image": f"${{PURPLE_TEAM_APP_IMAGE:-{app_image}}}",
            "entrypoint": ["node", "/tmp/purple-team-socket-probe.cjs"],
            "environment": {"PURPLE_TEAM_APP_HOST": service},
            "dns": ["127.0.0.1"],
            "networks": ["origin", "edge"],
            "volumes": ["./juice-shop-profile-inputs.json:/tmp/purple-team-profile-inputs.json:ro",
                        "./juice-shop-socket-probe.cjs:/tmp/purple-team-socket-probe.cjs:ro"],
        }
        compose["networks"] = {"app-events": {"driver": "bridge", "internal": True,
                                                "enable_ipv6": False,
                                                "driver_opts": {GATEWAY_MODE: "isolated"}}}
    elif profile == "wordpress":
        compose["services"][service] = {
            "environment": {
                "PURPLE_TEAM_APP_ID": app_id,
                "PURPLE_TEAM_ENVIRONMENT": environment,
                "PURPLE_TEAM_SOURCE_REVISION": WORDPRESS_SOURCE_REVISION,
                "PURPLE_TEAM_EVENT_SECRET": "${PURPLE_TEAM_EVENT_SECRET:?temporary event signing key is required}",
                "WP_ENVIRONMENT_TYPE": "local",
            },
            "networks": ["app-events"],
            "logging": {"driver": "none"},
            "volumes": [{"type": "bind", "source": "./wordpress-profile-input.php",
                         "target": "/var/www/html/wp-content/mu-plugins/purple-team-profile-input.php",
                         "read_only": True}],
        }
        compose["services"][WORDPRESS_PROFILE_INIT] = {
            "image": app_image,
            "pull_policy": "never",
            "entrypoint": ["sh", "-c"],
            "command": ["mkdir -p /var/www/html/wp-content/mu-plugins && "
                        "touch /var/www/html/wp-content/mu-plugins/purple-team-profile-input.php"],
            "networks": ["origin"],
            "dns": ["127.0.0.1"],
            "volumes": ["wordpress-files:/var/www/html"],
        }
        compose["services"]["detector"]["environment"].update({
            "PURPLE_TEAM_APP_EVENT_SECRET": "${PURPLE_TEAM_EVENT_SECRET:?temporary event signing key is required}",
            "PURPLE_TEAM_SOURCE_REVISION": WORDPRESS_SOURCE_REVISION,
        })
        compose["networks"] = {"app-events": {"driver": "bridge", "internal": True,
                                                "enable_ipv6": False,
                                                "driver_opts": {GATEWAY_MODE: "isolated"}}}
    if profile in ("vampi", "wordpress"):
        probe_name = "vampi-profile-probe.py" if profile == "vampi" else "wordpress-profile-probe.py"
        probe_script = VAMPI_PROFILE_PROBE if profile == "vampi" else WORDPRESS_PROFILE_PROBE
        compose["services"][CROSS_APP_PROBE] = {
            "image": PYTHON,
            "pull_policy": "never",
            "entrypoint": ["python", "-B", f"/profile/{probe_name}"],
            "dns": ["127.0.0.1"],
            "networks": ["edge"],
            "volumes": [{"type": "bind", "source": f"./{probe_name}",
                         "target": f"/profile/{probe_name}", "read_only": True}],
        }
    files = {
        LAB / "compose.ids.json": dump(compose),
        LAB / "nginx.ids.conf": nginx,
    }
    if configured_input_profile:
        files[LAB / "input-profiles.json"] = profiles_json
    if profile == "juice-shop":
        files[LAB / "juice-shop-profile-inputs.json"] = dump(juice_shop_profile_inputs())
        files[LAB / "juice-shop-socket-probe.cjs"] = JUICE_SHOP_SOCKET_PROBE
    if profile in ("vampi", "wordpress"):
        probe_name = "vampi-profile-probe.py" if profile == "vampi" else "wordpress-profile-probe.py"
        probe_script = VAMPI_PROFILE_PROBE if profile == "vampi" else WORDPRESS_PROFILE_PROBE
        files[LAB / probe_name] = probe_script
        helper_source = OFFLINE_PROFILE_FIXTURE_SOURCE
        if not helper_source.is_file():
            helper_source = OFFLINE_PROFILE_FIXTURE_FILE
        require(helper_source.is_file(), "The packaged offline profile-check helper is missing")
        files[OFFLINE_PROFILE_FIXTURE_FILE] = helper_source.read_text(encoding="utf-8")
        if profile == "wordpress":
            files[LAB / "wordpress-profile-input.php"] = WORDPRESS_PROFILE_PLUGIN
    if config["test_route"]:
        files[LAB / "compose.ids-test.json"] = dump({"services": {"detector": {"command": ["serve-inert"]}}})
    return files


def lab_files(source, status, discovered, services, volumes, source_hash, ids=None, owner_url=None):
    service, port, health = (discovered[key] for key in ("service", "port", "health"))
    require(service and port and health, "Confirm missing or ambiguous details with the owner; pass --service, --port and --health")
    lab_services = {name: {**{k: v for k, v in spec.items() if k not in ("ports", "labels", "expose")},
                           "networks": ["origin"], "dns": ["127.0.0.1"]}
                    for name, spec in services.items()}
    lab_services[service]["image"] = f"${{PURPLE_TEAM_APP_IMAGE:-{lab_services[service]['image']}}}"
    lab_services[PROXY] = {"image": NGINX, "depends_on": [service], "networks": ["origin", "edge"],
                           "dns": ["127.0.0.1"], "volumes": ["./nginx.conf:/etc/nginx/conf.d/default.conf:ro"]}
    probe = """import hashlib, http.client, json, sys, time
from pathlib import Path

assert all(line.split()[1] != '00000000' for line in Path('/proc/net/route').read_text().splitlines()[1:]), 'Edge gained a default route'
if len(sys.argv) >= 4 and sys.argv[-3] == '--ownership':
    route, expected_sha256 = sys.argv[-2:]
    connection = http.client.HTTPConnection("purple-proxy", 80, timeout=2)
    try:
        connection.request("GET", route)
        response = connection.getresponse()
        body = response.read(1025)
        matched = response.status == 200 and len(body) <= 1024 and hashlib.sha256(body).hexdigest() == expected_sha256
        print(json.dumps({"route": route, "http_status": response.status,
                          "response_sha256": hashlib.sha256(body).hexdigest(),
                          "response_bytes": len(body), "matched": matched}, sort_keys=True))
        sys.exit(0 if matched else 1)
    finally:
        connection.close()
catalog = len(sys.argv) > 2 and sys.argv[-1].startswith('[')
path = sys.argv[-2] if catalog else sys.argv[-1]
expected = json.loads(sys.argv[-1]) if catalog else []
status = None
body = b''
for _ in range(25):
    connection = http.client.HTTPConnection("purple-proxy", 80, timeout=1)
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        status = response.status
        body = response.read()
        if 200 <= status < 300:
            break
        if status < 500:
            break
    except (OSError, http.client.HTTPException):
        status = None
    finally:
        connection.close()
    time.sleep(1)
if catalog:
    text = body.decode("utf-8", "replace")
    matched = [value for value in expected if value in text]
    passed = status is not None and 200 <= status < 300 and matched == expected
    print(json.dumps({"http_status": status, "expected_contains": expected, "matched_contains": matched,
                      "response_sha256": hashlib.sha256(body).hexdigest(), "passed": passed}, sort_keys=True))
    sys.exit(0 if passed else 1)
print(status if status is not None else 0)
sys.exit(0 if status is not None and 200 <= status < 300 else 1)
"""
    lab_services[PROBE] = {"image": PYTHON, "networks": ["edge"], "dns": ["127.0.0.1"],
                           "entrypoint": ["python", "-B", "-c", probe, health]}
    network = {"driver": "bridge", "internal": True, "enable_ipv6": False,
               "driver_opts": {GATEWAY_MODE: "isolated"}}
    app_id, environment = f"{service}-{source_hash[:16]}", "isolated-lab"
    app_profile = ("configured-inputs" if ids and ids.get("input_profiles") else
                   ids.get("profile") if ids else None)
    app_image = services[service]["image"]
    networks = {"origin": network, "edge": network}
    if app_profile in ("juice-shop", "vampi", "wordpress"):
        app_env = lab_services[service].get("environment") or {}
        if isinstance(app_env, list):
            app_env = dict(entry.split("=", 1) for entry in app_env)
        lab_services[service]["environment"] = app_env
        revision_by_profile = {"juice-shop": JUICE_SHOP_SOURCE_REVISION,
                               "vampi": VAMPI_SOURCE_REVISION,
                               "wordpress": WORDPRESS_SOURCE_REVISION}
        app_env.update({"PURPLE_TEAM_APP_ID": app_id, "PURPLE_TEAM_ENVIRONMENT": environment,
                        "PURPLE_TEAM_SOURCE_REVISION": revision_by_profile[app_profile]})
        # User-input profiles disable app logs so ordinary values do not enter container output.
        lab_services[service]["logging"] = {"driver": "none"}
    coverage = coverage_manifest(ids)
    manifest = {"compose": source, "compose_sha256": source_hash, "app_id": app_id,
                "environment": environment, "coverage": coverage, "live_status": status,
                "next_action": NEXT[status], "ids": ids,
                **(owner_url or {}),
                "app_profile": app_profile,
                **({"app_image": app_image, "app_source_revision": {
                    "juice-shop": JUICE_SHOP_SOURCE_REVISION,
                    "vampi": VAMPI_SOURCE_REVISION,
                    "wordpress": WORDPRESS_SOURCE_REVISION,
                }[app_profile]} if app_profile in ("juice-shop", "vampi", "wordpress") else {}),
                **{key: value for key, value in discovered.items() if key != "candidates"}}
    files = {
        LAB / "onboarding.json": dump(manifest),
        LAB / "compose.json": dump({"services": lab_services, "volumes": volumes,
                                    "networks": networks}).replace("$", "$$").replace(
                                        "$${PURPLE_TEAM_APP_IMAGE:-", "${PURPLE_TEAM_APP_IMAGE:-", 1),
        LAB / "nginx.conf": f"server {{\n    listen 80;\n    access_log off;\n    error_log /dev/null;\n"
                            f"    location / {{\n        proxy_pass http://{service}:{port};\n    }}\n}}\n",
        LAB / "lab.env": "# Compose must use reviewed lab literals.\n",
        LAB / "onboard.py": Path(__file__).read_text(encoding="utf-8"),
        WORKFLOW: """name: Purple Team Compose
on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  lab:
    runs-on: ubuntu-24.04
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - name: Prepare pinned Purple Team runtime images
        run: |
          set -eu
          docker pull "docker.io/library/nginx@sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3"
          docker tag "docker.io/library/nginx@sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3" "purple-team/local/nginx-pinned:0dcc88822d45"
          test "$(docker image inspect --format '{{.Id}}' "purple-team/local/nginx-pinned:0dcc88822d45")" = "sha256:0dcc88822d45581e65ae329f8be769762bf628d3b2bb7d2a077d4aa5c98b30e3"
          docker pull "docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177"
          docker tag "docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177" "purple-team/local/python-pinned:05a994d2344e"
          test "$(docker image inspect --format '{{.Id}}' "purple-team/local/python-pinned:05a994d2344e")" = "sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177"
      - run: |
          python3 -m venv "${RUNNER_TEMP}/purple-team-venv"
          "${RUNNER_TEMP}/purple-team-venv/bin/python" -m pip install PyYAML==6.0.3
      - name: Build the checked-out app image
        run: |
          if test -f Dockerfile; then
            image="purple-team/onboarded-app:${GITHUB_SHA}"
            docker build --tag "$image" .
            image_id="$(docker image inspect --format '{{.Id}}' "$image")"
            printf 'PURPLE_TEAM_APP_IMAGE=%s\\nPURPLE_TEAM_EXPECTED_IMAGE_ID=%s\\n' "$image" "$image_id" >> "$GITHUB_ENV"
          fi
      - name: Build the app-provided seed image
        run: |
          if test -f lab/Dockerfile.seed; then
            test -n "${PURPLE_TEAM_APP_IMAGE:-}"
            seed_image="purple-team/local/wordpress-seed:lab"
            docker build --build-arg "APP_IMAGE=$PURPLE_TEAM_APP_IMAGE" --file lab/Dockerfile.seed --tag "$seed_image" .
            seed_image_id="$(docker image inspect --format '{{.Id}}' "$seed_image")"
            printf 'PURPLE_TEAM_DEFENSIVE_IMAGE_ID=%s\\n' "$seed_image_id" >> "$GITHUB_ENV"
          fi
      - id: lab
        run: |
          report="$RUNNER_TEMP/purple-team.json"
          status=0
          "$RUNNER_TEMP/purple-team-venv/bin/python" -B .purple-team/onboard.py check > "$report" || status=$?
          if test -s "$report"; then echo "report=$report" >> "$GITHUB_OUTPUT"; fi
          exit "$status"
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        if: ${{ !cancelled() && steps.lab.outputs.report != '' }}
        with:
          name: purple-team-${{ github.sha }}
          path: ${{ steps.lab.outputs.report }}
          if-no-files-found: error
""",
    }
    if ids:
        files.update(ids_files(service, port, ids, app_id, environment, app_image,
                               app_spec=lab_services[service], health=health))
    require(INPUT_PROFILE_RUNTIME_SOURCE.is_file(),
            "The packaged HTTP input-profile helper is missing from the trusted checkout")
    files[INPUT_PROFILE_RUNTIME_FILE] = INPUT_PROFILE_RUNTIME_SOURCE.read_text(encoding="utf-8")
    if ids and ids.get("input_profiles"):
        require(INPUT_PROBE_SOURCE.is_file(),
                "Configured input-profile helper is missing from the trusted checkout")
        files[INPUT_PROBE_FILE] = INPUT_PROBE_SOURCE.read_text(encoding="utf-8")
        files[LAB / "input-profiles.json"] = dump(ids["input_profiles"])
    return files


def managed_install_files(files):
    def local_name(path):
        return within(path).relative_to(Path.cwd().resolve()).as_posix()

    record_path = LAB / "install-record.json"
    files = {path: content for path, content in files.items() if path != record_path}
    if record_path.exists():
        try:
            prior = json.loads(within(record_path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise LabError("Review the conflicting installer record before reinstalling") from error
        require(isinstance(prior, dict) and prior.get("version") == 1
                and isinstance(prior.get("created"), list),
                "Review the conflicting installer record before reinstalling")
        created = set(prior["created"])
    else:
        created = {local_name(path) for path in files if not path.exists()}
    record = {"version": 1,
              "managed": {local_name(path): digest(content)
                          for path, content in files.items()},
              "created": sorted(created)}
    return {**files, record_path: dump(record)}


def install(files, write):
    if write:
        files = managed_install_files(files)
    else:
        status = installation_status()
        require(status["status"] == "healthy",
                "A managed file changed or is missing; review before verification")
        recorded = {item["path"] for item in status["files"]}
        expected = {within(path).relative_to(Path.cwd().resolve()).as_posix() for path in files}
        require(expected <= recorded, "Installer record does not cover the expected files")
    for path, content in files.items():
        within(path)
        if path.exists():
            require(path.read_text(encoding="utf-8") == content, f"Review the conflicting managed file {path} before reinstalling")
        else:
            require(write, f"Missing managed file {path}; rerun installation")
    added = 0
    if write:
        written = []
        try:
            for path, content in files.items():
                if not path.exists():
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with path.open("x", encoding="utf-8", newline="\n") as file:
                        written.append(path)
                        file.write(content)
                    added += 1
        except OSError as error:
            for path in reversed(written):
                try:
                    if path.is_file() and not path.is_symlink():
                        path.unlink()
                except OSError:
                    pass
            raise LabError("Install failed; files created by this attempt were rolled back") from error
    return added


def rollback():
    record_path = LAB / "install-record.json"
    require(record_path.is_file(), "No Purple Team installation record exists")
    record = json.loads(within(record_path).read_text(encoding="utf-8"))
    allowed = {".purple-team/onboarding.json", ".purple-team/compose.json", ".purple-team/nginx.conf",
               ".purple-team/lab.env", ".purple-team/onboard.py", ".purple-team/compose.ids.json",
               ".purple-team/nginx.ids.conf", ".purple-team/compose.ids-test.json",
               ".purple-team/juice-shop-profile-inputs.json", ".purple-team/juice-shop-socket-probe.cjs",
               ".purple-team/vampi-profile-probe.py", ".purple-team/wordpress-profile-probe.py",
               ".purple-team/offline_profile_fixture.py",
               ".purple-team/input-profiles.json", ".purple-team/input_profiles.py",
               ".purple-team/configured_input_profile_probe.py",
               ".purple-team/wordpress-profile-input.php",
               ".github/workflows/purple-team-compose.yml",
               ".github/workflows/security-ci.yml", ".github/workflows/security-release.yml",
               "ci/compose.ci.yaml", "ci/security-policy.json", "ci/security_ci.py",
               "ci/secure_release.py", "ci/semgrep.yml", "ci/Dockerfile.test",
               "ci/django_defensive_test.py"}
    require(isinstance(record, dict) and record.get("version") == 1
            and isinstance(record.get("managed"), dict) and isinstance(record.get("created"), list)
            and set(record["managed"]) <= allowed and set(record["created"]) <= set(record["managed"]),
            "Installer record is invalid; no files were removed")
    for name, expected in record["managed"].items():
        path = Path(name)
        require(path.is_file() and not path.is_symlink()
                and digest(within(path).read_text(encoding="utf-8")) == expected,
                "A managed file changed since installation; no files were removed")
    removed = []
    for name in record["created"]:
        Path(name).unlink()
        removed.append(name)
    record_path.unlink()
    removed.append(within(record_path).relative_to(Path.cwd().resolve()).as_posix())
    for directory in (LAB, WORKFLOW.parent, WORKFLOW.parent.parent):
        try:
            directory.rmdir()
        except OSError:
            pass
    return {"removed": sorted(removed), "retained_preexisting": sorted(set(record["managed"]) - set(record["created"]))}


def json_lines(raw):
    events = []
    for line in raw.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def verify_juice_shop_startup(events):
    router = next((event for event in events if event.get("event") == "frozen_sqli_router_ready"), None)
    xss = next((event for event in events if event.get("event") == "xss_candidate_ready"), None)
    require(router is not None and router.get("router_version") == "profile-router-sqli-v2"
            and router.get("router_sha256") == "96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5"
            and router.get("router_code_sha256") == "e6230660fbd881cac4030f559356556e811630c71ce387de10ef3e0150973d6a"
            and router.get("selected_model_by_profile") == {
                "juice_shop_query": "B", "vampi_username_path": "A", "wordpress_json_title": "B"}
            and router.get("models", {}).get("A", {}).get("threshold") == 0.20708153611682614
            and router.get("models", {}).get("B", {}).get("threshold") == 0.35786529154200997,
            "Frozen SQLi router startup identity or thresholds did not match the approved proof")
    require(xss is not None and xss.get("model_version") == "p5-xss-decoded-q-char-v1-20261124"
            and xss.get("model_sha256") == "700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5"
            and xss.get("vectorizer_sha256") == "ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed"
            and xss.get("fingerprint") == "86664e7f60734b0d4e4bb1084ad9b7c8242bacc68c995f684febb399c3bedff5"
            and xss.get("threshold") == 0.7574261506846934,
            "Frozen XSS detector startup identity or threshold did not match the approved report")
    return {"sqli_router": router, "xss_detector": xss}


def verify_sqli_router_startup(events):
    matches = [event for event in events if event.get("event") == "frozen_sqli_router_ready"]
    require(len(matches) == 1, "Frozen SQLi router did not emit one startup identity")
    router = matches[0]
    require(router.get("router_version") == "profile-router-sqli-v2"
            and router.get("router_sha256") == SQLI_ROUTER_IDENTITY["router_sha256"]
            and router.get("router_code_sha256") == SQLI_ROUTER_IDENTITY["router_code_sha256"]
            and router.get("selected_model_by_profile") == SQLI_ROUTER_IDENTITY["selected_model_by_profile"],
            "Frozen SQLi router identity or B/A/B map changed")
    for name, expected in SQLI_ROUTER_IDENTITY["models"].items():
        actual = router.get("models", {}).get(name, {})
        require(all(actual.get(key) == value for key, value in expected.items()),
                f"Frozen SQLi model {name} identity or threshold changed")
    return router


def verify_cross_app_handoff(profile, probe, events):
    require(probe.get("status") == "PASS" and probe.get("profile") == f"{profile}_" +
            ("username_path" if profile == "vampi" else "json_title"),
            f"{profile} benign profile probe did not pass")
    cases = probe.get("cases", [])
    expected_names = ({"ordinary", "percent_encoded", "apostrophe", "unicode", "technical", "long", "empty", "missing"}
                      if profile == "vampi" else
                      {"title_present", "title_long", "title_empty", "title_missing", "body_over_limit"})
    require({row.get("case") for row in cases} == expected_names and len(cases) == len(expected_names),
            f"{profile} probe omitted a verified input state")
    if profile == "wordpress":
        require(sum(event.get("input_profile") == "wordpress_json_title" for event in events) == 4,
                "WordPress hook scored an unexpected number of bounded benign requests")
    values = ("name1", "O'User01", "Zoë01", "sql-guide-01", "reader99" + "-reference" * 240)
    serialized = json.dumps(events, ensure_ascii=False)
    require(not any(value in serialized for value in values), "Raw VAmPI input appeared in detector telemetry")
    results = []
    for row in cases:
        case = row["case"]
        if profile == "vampi":
            request_id = row.get("request_id")
            matching = [event for event in events if event.get("request_id") == request_id
                        and event.get("input_profile") == "vampi_username_path"] if request_id else []
            if case == "missing":
                require(not matching, "Missing VAmPI username unexpectedly reached the scorer")
                results.append({"case": case, "http_status": row["http_status"], "selected_model": None,
                                "models_scored": 0, "no_score": True})
                continue
            require(len(matching) == 1, f"VAmPI {case} did not produce one correlated router decision")
            expected_bytes = {"ordinary": 5, "percent_encoded": 5, "apostrophe": 8,
                              "unicode": 6, "technical": 12, "long": 2048, "empty": 0}[case]
            event = matching[0]
            require(event.get("route") == "/users/v1/" and event.get("selected_model") == "A"
                    and event.get("model_version") == SQLI_ROUTER_IDENTITY["models"]["A"]["version"]
                    and event.get("models_scored") == 1 and event.get("input_bytes") == expected_bytes
                    and event.get("threshold") == SQLI_ROUTER_IDENTITY["models"]["A"]["threshold"]
                    and event.get("source") == "offline_model"
                    and event.get("disposition") == "monitor_only",
                    f"VAmPI {case} did not follow frozen model-A routing and caps")
            results.append({"case": case, "http_status": row["http_status"], "selected_model": "A",
                            "model_version": event["model_version"], "input_bytes": expected_bytes,
                            "request_id": request_id, "models_scored": 1,
                            "no_score": expected_bytes == 0, "flagged": "sqli" in event["classification"]})
        else:
            correlation_id = row.get("correlation_id")
            matching = [event for event in events if event.get("correlation_id") == correlation_id
                        and correlation_id and event.get("input_profile") == "wordpress_json_title"]
            if case == "body_over_limit":
                require(not row.get("correlation_id") and row.get("no_scoring_receipt") is True
                        and not matching,
                        "WordPress request body above the approved limit unexpectedly reached the scorer")
                results.append({"case": case, "http_status": row["http_status"],
                                "selected_model": None, "models_scored": 0,
                                "no_score": True, "input_bytes": 0})
                continue
            require(len(matching) == 1, f"WordPress {case} did not produce one signed profile decision")
            event = matching[0]
            selected = "B" if case in ("title_present", "title_long") else "A"
            expected = SQLI_ROUTER_IDENTITY["models"][selected]
            expected_bytes = 35 if case == "title_present" else 2048 if case == "title_long" else 0
            require(event.get("route") == "/wp-json/wp/v2/posts" and event.get("selected_model") == selected
                    and event.get("model_version") == expected["version"] and event.get("models_scored") == 1
                    and event.get("input_bytes") == expected_bytes and event.get("threshold") == expected["threshold"]
                    and event.get("source") == "offline_model" and event.get("disposition") == "monitor_only",
                    f"WordPress {case} did not follow frozen model routing and caps")
            results.append({"case": case, "http_status": row["http_status"], "selected_model": selected,
                            "model_version": event["model_version"], "input_bytes": expected_bytes,
                            "correlation_id": correlation_id, "models_scored": 1,
                            "no_score": False, "flagged": "sqli" in event["classification"]})
    benign_values = ("Catalog notes: C++ and café review", "Ordinary product notes with Unicode and technical terms.",
                     "Ordinary empty-title control for the profile check.",
                     "Ordinary missing-title control for the profile check.",
                     "Catalog reference ", "Ordinary catalog description. ")
    require(not any(value in serialized for value in benign_values),
            "Raw WordPress title or content appeared in detector telemetry")
    return {"status": "PASS", "profile": profile, "decisions": results,
            "raw_values_in_scoring_logs": False,
            "cleanup": {"drafts_created": probe.get("drafts_created", 0),
                        "drafts_removed": probe.get("drafts_removed", 0)} if profile == "wordpress" else None}


def verify_configured_input_handoff(probe, events, config):
    profiles = {row["id"]: row for row in config["profiles"]}
    require(len(profiles) == 1 and profiles[next(iter(profiles))]["input_type"] == "form",
            "The cross-framework installer check requires one form profile")
    profile = next(iter(profiles.values()))
    cases = probe.get("cases", [])
    names = {"ordinary", "apostrophe", "unicode", "technical", "long", "unicode_long", "empty", "missing",
             "repeated", "unsupported_content_type", "client_metadata_ignored", "out_of_scope_health"}
    require(probe.get("status") == "PASS" and probe.get("profile_id") == profile["id"]
            and {row.get("case") for row in cases} == names and len(cases) == len(names),
            "Configured input probe did not exercise the full benign form matrix")
    require(all(row.get("http_status") == 200 for row in cases),
            "A benign form profile request did not reach the app successfully")
    require(all(row.get("scorer_status") == "204" for row in cases
                if row.get("case") != "out_of_scope_health"),
            "A configured app input did not receive the trusted IDS scorer acknowledgement")
    values = ("ordinary catalog search", "O'Brien catalog", "café crème",
              "C++ and UTF-8 reference", "ordinary " * 300, "ordinary metadata control", "é" * 1100)
    serialized = json.dumps(events, ensure_ascii=False)
    require(not any(value in serialized for value in values),
            "A configured raw field appeared in IDS telemetry")
    expected = {
        "ordinary": (len(values[0].encode()), 1, "model_score"),
        "apostrophe": (len(values[1].encode()), 1, "model_score"),
        "unicode": (len(values[2].encode()), 1, "model_score"),
        "technical": (len(values[3].encode()), 1, "model_score"),
        "long": (profile["max_bytes"], 1, "model_score"),
        "unicode_long": (profile["max_bytes"], 1, "model_score"),
        "empty": (0, 0, "empty"), "missing": (0, 0, "missing"),
        "repeated": (0, 0, "repeated"),
        "unsupported_content_type": (0, 0, "unsupported"),
        "client_metadata_ignored": (len(values[5].encode()), 1, "model_score"),
    }
    checked = []
    for row in cases:
        name = row["case"]
        if name == "out_of_scope_health":
            require(row.get("correlation_id") is None,
                    "Out-of-scope health request unexpectedly reached the scorer")
            continue
        correlation_id = row.get("correlation_id")
        matches = [event for event in events if event.get("correlation_id") == correlation_id
                   and event.get("input_profile") == profile["id"]] if correlation_id else []
        require(len(matches) == 1, f"Configured {name} case did not produce one trusted IDS decision")
        event = matches[0]
        input_bytes, models_scored, reason = expected[name]
        require(event.get("route") == profile["route"] and event.get("signal_category") == "sqli"
                and event.get("input_type") == "form" and event.get("input_bytes") == input_bytes
                and event.get("models_scored") == models_scored and event.get("reason") == reason
                and event.get("source") == "signed_app_input"
                and event.get("disposition") == "monitor_only"
                and event.get("enforcement_outcome") == "monitor_only"
                and event.get("raw_values_serialized") is False
                and not {"target", "body", "raw_value", "query", "input_value"} & event.keys(),
                f"Configured {name} case did not follow the approved field and monitor-only contract")
        if name in ("long", "unicode_long"):
            require(event.get("input_truncated") is True,
                    "Over-limit form value was not bounded at the configured limit")
        elif models_scored:
            require(event.get("input_truncated") is False
                    and event.get("model_version") == "v1-17914f353edfc958"
                    and event.get("threshold") is not None,
                    f"Configured {name} model decision did not use the frozen request-context detector")
        checked.append({"case": name, "input_bytes": input_bytes, "models_scored": models_scored,
                        "reason": reason, "classification": event["classification"],
                        "correlation_id": correlation_id})
    return {"status": "PASS", "profile_id": profile["id"], "input_type": profile["input_type"],
            "decision_count": len(checked), "no_score_cases": [row["case"] for row in checked
                                                                  if not row["models_scored"]],
            "benign_alert_cases": [row["case"] for row in checked if row["classification"]],
            "decisions": checked, "raw_values_in_telemetry": False}


def verify_cross_profile_fixture_alert(compose, profile, fixture_source, fixture_metadata, app_id):
    result = call(*compose, "exec", "-T", "detector", "python", "-B",
                  "/offline-profile-fixture.py", "--profile", profile,
                  "--fixture", "/approved-sqli-fixture.json")
    reports = [line for line in result.stdout.splitlines() if line.strip()]
    require(bool(reports), "The offline profile fixture scorer returned no metadata")
    report = json.loads(reports[-1])
    require(report.get("status") == "PASS_SUBMITTED_TO_ISOLATED_SCORER"
            and report.get("profile") == profile
            and report.get("value_sha256") == fixture_metadata["value_sha256"]
            and report.get("value_bytes") == fixture_metadata["value_bytes"],
            "The approved fixture did not reach the configured profile scorer")
    events = json_lines(call(*compose, "logs", "--no-log-prefix", "--no-color", "detector").stdout)
    incidents = json.loads(call(*compose, "exec", "-T", "detector", "python", "-B",
                                "/protection/ids.py", "list").stdout)
    correlation = report.get("request_id") if profile == "vampi" else report.get("correlation_id")
    id_field = "request_id" if profile == "vampi" else "correlation_id"
    expected_profile = "vampi_username_path" if profile == "vampi" else "wordpress_json_title"
    expected_model = "A" if profile == "vampi" else "B"
    expected_route = "/users/v1/" if profile == "vampi" else "/wp-json/wp/v2/posts"
    expected_model_identity = SQLI_ROUTER_IDENTITY["models"][expected_model]
    matching_events = [event for event in events if event.get(id_field) == correlation
                       and event.get("input_profile", event.get("signal_profile")) == expected_profile
                       and event.get("event") == "detector_alert"]
    require(isinstance(correlation, str) and len(matching_events) == 1,
            "The profile scorer did not emit one correlated real model alert")
    event = matching_events[0]
    require(event.get("app_id") == app_id and event.get("route") == expected_route
            and event.get("source") == "offline_model"
            and event.get("selected_model") == expected_model
            and event.get("model_version") == expected_model_identity["version"]
            and event.get("model_sha256") == expected_model_identity["model_sha256"]
            and event.get("threshold") == expected_model_identity["threshold"]
            and isinstance(event.get("score"), (int, float))
            and event["score"] >= event["threshold"]
            and event.get("models_scored") == 1 and "sqli" in event.get("classification", [])
            and event.get("disposition") == "monitor_only"
            and event.get("enforcement_outcome") == "monitor_only",
            "The frozen router did not make the expected monitor-only positive decision")
    matching_incidents = [row for row in incidents if row.get("status") == "open"
                          and row.get("evidence", {}).get(id_field) == correlation
                          and row.get("evidence", {}).get("app_id") == app_id]
    require(len(matching_incidents) == 1 and matching_incidents[0]["evidence"] == event,
            "The real model decision did not create one matching redacted IDS incident")
    evidence = matching_incidents[0]["evidence"]
    raw_value = json.loads(fixture_source.read_text(encoding="utf-8"))["value"]
    require(not {"target", "body", "raw_value", "query", "input_value"} & evidence.keys()
            and raw_value not in json.dumps([events, incidents], ensure_ascii=False),
            "The approved fixture value appeared in incident or detector logs")
    redacted_keys = ("event", "app_id", "environment", "route", "input_profile", "signal_profile",
                     "model_version", "model_sha256", "model_fingerprint", "router_version",
                     "selected_model", "models_scored", "input_bytes", "target_utf8_bytes",
                     "body_utf8_bytes", "score", "threshold", "classification", "source",
                     "disposition", "enforcement_outcome", id_field)
    return {"status": "PASS", "profile": profile,
            "fixture": {**fixture_metadata, "source": "previously_approved_offline_fixture",
                        "destination": "read-only detector mount; isolated scorer only",
                        "mounted_to_app_or_proxy": False},
            "model_decision": {key: event.get(key) for key in redacted_keys if key in event},
            "incident_id": matching_incidents[0]["id"],
            "incident_status": matching_incidents[0]["status"],
            "raw_value_logged": False}


def verify_juice_shop_handoff(expected, probe, events, profile_inputs):
    searches = probe.get("searches", [])
    sqli_expected = expected.get("sqli", [])
    require({row.get("case") for row in searches} == {row.get("case") for row in sqli_expected}
            and len(searches) == len(sqli_expected),
            "Juice Shop product-search probe omitted an approved benign case")
    proxy_decisions = {}
    signed_sqli_events = [event for event in events if event.get("signal_profile") == "sqli_search"
                          and event.get("source") == "signed_app_input"]
    signed_index = 0
    proxy_rows = []
    signed_rows = []
    for actual in searches:
        case = actual["case"]
        expected_row = next(row for row in sqli_expected if row["case"] == case)
        request_id = actual.get("request_id")
        require(actual.get("http_status") is not None and 200 <= actual["http_status"] < 300
                and isinstance(request_id, str) and re.fullmatch(r"[0-9a-f]{32}", request_id),
                f"Benign Juice Shop case {case} did not complete through the proxy "
                f"(HTTP {actual.get('http_status')})")
        matching_proxy = [event for event in events if event.get("request_id") == request_id
                          and event.get("input_profile") == "juice_shop_query"]
        require(len(matching_proxy) == 1,
                f"Juice Shop case {case} did not produce exactly one correlated router decision")
        proxy_event = matching_proxy[0]
        selected = "B" if expected_row["input_bytes"] else "A"
        expected_version = ("sqli-superviz26-char-superviz26-v1-dev" if selected == "B"
                            else "v1-17914f353edfc958")
        require(proxy_event.get("router_version") == "profile-router-sqli-v2"
                and proxy_event.get("selected_model") == selected
                and proxy_event.get("model_version") == expected_version
                and proxy_event.get("models_scored") == 1
                and proxy_event.get("input_bytes") == expected_row["input_bytes"]
                and proxy_event.get("threshold") == expected_row["threshold"]
                and proxy_event.get("score") == expected_row["score"],
                f"Correlated SQLi router decision for case {case} differed from the frozen contract")
        proxy_decisions[request_id] = proxy_event
        proxy_rows.append({"case": case, "http_status": actual["http_status"],
                           "selected_model": selected, "model_version": expected_version,
                           "input_bytes": expected_row["input_bytes"],
                           "flag": "sqli" in proxy_event.get("classification", []),
                           "request_id": request_id})
        if expected_row["input_bytes"]:
            event = signed_sqli_events[signed_index] if signed_index < len(signed_sqli_events) else None
            require(event is not None and event.get("router_version") == "profile-router-sqli-v2"
                    and event.get("selected_model") == "B"
                    and event.get("model_version") == "sqli-superviz26-char-superviz26-v1-dev"
                    and event.get("input_bytes") == expected_row["input_bytes"]
                    and event.get("threshold") == expected_row["threshold"]
                    and event.get("scores", {}).get("sqli") == expected_row["score"],
                    f"Signed decoded SQLi value for Juice Shop case {case} differed from the frozen scorer")
            signed_index += 1
            signed_rows.append({"case": case, "selected_model": "B",
                                "model_version": event["model_version"],
                                "input_bytes": event["input_bytes"], "flag": "sqli" in event.get("classification", [])})
    require(signed_index == len(signed_sqli_events), "Unexpected extra signed SQLi input decisions were emitted")

    xss_expected = expected.get("xss", [])
    expected_scored = sorted((row["target_utf8_bytes"], row["score"], row["flag"])
                             for row in xss_expected if not row["no_score"])
    xss_events = [event for event in events if event.get("signal_profile") == "xss_search"
                  and event.get("source") == "signed_app_input"]
    actual_scored = sorted((event.get("target_utf8_bytes"), event.get("scores", {}).get("xss"),
                            "xss" in event.get("classification", [])) for event in xss_events)
    require(actual_scored == expected_scored,
            "Signed Juice Shop XSS hook events did not match the frozen detector input contract")
    require(len(xss_events) == 6 and not any(event.get("target_utf8_bytes") == 2049 for event in xss_events),
            "Juice Shop XSS empty/missing/length-limit behavior differed from the verified contract")
    values = [value for group in profile_inputs.values() if isinstance(group, dict)
              for value in group.values() if isinstance(value, str) and len(value) >= 16]
    raw_values_logged = any(value in json.dumps(events, ensure_ascii=False) for value in values)
    require(not raw_values_logged, "Raw benign values appeared in scoring telemetry")
    return {"status": "PASS", "sqli_proxy_router_decisions": proxy_rows,
            "sqli_signed_decoded_value_handoffs": signed_rows,
            "sqli_signed_value_no_score_cases": [row["case"] for row in proxy_rows
                                                 if row["input_bytes"] == 0],
            "xss_scored_cases": [row["case"] for row in xss_expected if not row["no_score"]],
            "xss_no_score_cases": [row["case"] for row in xss_expected if row["no_score"]],
            "xss_false_alerts_on_benign_cases": sum(bool(row["flag"]) for row in xss_expected),
            "sqli_benign_flags": sum(row["flag"] for row in proxy_rows),
            "raw_values_in_scoring_logs": raw_values_logged}


def check(files, meta, revision, ids_enabled=False, ids_alert_test=False,
          approved_sqli_fixture=None):
    ids = meta.get("ids")
    profile = meta.get("app_profile")
    juice_profile = profile == "juice-shop"
    sqli_profile = profile in ("vampi", "wordpress")
    configured_profile = profile == "configured-inputs"
    if configured_profile:
        require(approved_sqli_fixture is None and ids and ids.get("input_profiles"),
                "Configured input profiles do not accept offline labeled fixture mounts")
        keys = ("PURPLE_TEAM_EVENT_SECRET", "PURPLE_TEAM_SOURCE_REVISION")
        saved = {key: os.environ.get(key) for key in keys}
        if ids_enabled:
            os.environ["PURPLE_TEAM_EVENT_SECRET"] = secrets.token_hex(32)
            os.environ["PURPLE_TEAM_SOURCE_REVISION"] = revision
        else:
            for key in keys:
                os.environ.pop(key, None)
        try:
            return _check(files, meta, revision, ids_enabled, ids_alert_test, approved_sqli_fixture)
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
    require(approved_sqli_fixture is None or
            (ids_enabled and ids and profile in ("juice-shop", "vampi", "wordpress")
             and ids.get("profile") == profile),
            "The approved SQLi fixture requires IDS on a verified SQLi profile")
    if not juice_profile and not sqli_profile:
        return _check(files, meta, revision, ids_enabled, ids_alert_test)
    profile = meta.get("app_profile")
    contracts = {
        "juice-shop": (JUICE_SHOP_APP_IMAGE, JUICE_SHOP_APP_IMAGE_ID, JUICE_SHOP_SOURCE_REVISION),
        "vampi": (VAMPI_APP_IMAGE, VAMPI_APP_IMAGE_ID, VAMPI_SOURCE_REVISION),
        "wordpress": (WORDPRESS_APP_IMAGE, WORDPRESS_APP_IMAGE_ID, WORDPRESS_SOURCE_REVISION),
    }
    image, expected_id, source_revision = contracts[profile]
    require(meta.get("app_image") == image and ids and ids.get("profile") == profile,
            f"The installed {profile} profile does not name its pinned app image")
    app_image_id = call("docker", "image", "inspect", "--format", "{{.Id}}", image, check=False)
    require(app_image_id.returncode == 0 and app_image_id.stdout.strip() == expected_id,
            f"Pinned {profile} app image is unavailable or has the wrong image ID")
    if profile == "juice-shop":
        app_revision = call("docker", "image", "inspect", "--format",
                            '{{index .Config.Labels "org.purple-team.source-revision"}}',
                            image, check=False)
        require(app_revision.returncode == 0 and app_revision.stdout.strip() == source_revision,
                "Pinned Juice Shop app-hook source revision label did not match the verified profile")
    meta["app_source_revision"] = source_revision
    keys = ("PURPLE_TEAM_APP_IMAGE", "PURPLE_TEAM_EXPECTED_IMAGE_ID", "PURPLE_TEAM_EVENT_SECRET")
    saved = {key: os.environ.get(key) for key in keys}
    if saved["PURPLE_TEAM_EXPECTED_IMAGE_ID"] is not None:
        require(saved["PURPLE_TEAM_EXPECTED_IMAGE_ID"] == expected_id,
                f"Expected app image ID conflicts with the verified {profile} profile")
    os.environ["PURPLE_TEAM_APP_IMAGE"] = image
    os.environ["PURPLE_TEAM_EXPECTED_IMAGE_ID"] = expected_id
    if ids_enabled:
        os.environ["PURPLE_TEAM_EVENT_SECRET"] = secrets.token_hex(32)
    else:
        os.environ.pop("PURPLE_TEAM_EVENT_SECRET", None)
    try:
        return _check(files, meta, revision, ids_enabled, ids_alert_test, approved_sqli_fixture)
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def validate_approved_sqli_fixture(path):
    require(path is not None, "Pass --approved-sqli-fixture with the previously approved offline fixture")
    source = Path(path).expanduser()
    require(not source.is_symlink() and source.is_file(),
            "Approved SQLi fixture must be a regular local file, not a symlink")
    source = source.resolve(strict=True)
    try:
        fixture = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise LabError("Approved SQLi fixture is unreadable or invalid") from error
    require(isinstance(fixture, dict) and set(fixture) == {"value"}
            and isinstance(fixture.get("value"), str),
            "Approved SQLi fixture must contain only the expected value field")
    value = fixture["value"]
    value_hash = hashlib.sha256(value.encode("utf-8")).hexdigest()
    require(value_hash == APPROVED_SQLI_FIXTURE_SHA256 and len(value.encode("utf-8")) == 26,
            "SQLi fixture does not match the previously approved offline fixture")
    return source, {"value_sha256": value_hash, "value_bytes": len(value.encode("utf-8"))}


def _check(files, meta, revision, ids_enabled=False, ids_alert_test=False,
           approved_sqli_fixture=None):
    require(not os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT"),
            "Select a local Docker context without DOCKER_HOST or DOCKER_CONTEXT overrides")
    ids = meta.get("ids")
    require(not ids_enabled or ids, "Install with --ids-route before opting into IDS monitoring")
    profile = ids.get("profile") if ids else None
    juice_profile = ids_enabled and profile == "juice-shop"
    cross_profile = ids_enabled and profile in ("vampi", "wordpress")
    configured_input_profile = ids_enabled and bool(ids and ids.get("input_profiles"))
    profile_app_events = juice_profile or (cross_profile and profile == "wordpress") or configured_input_profile
    profile_alert_test = profile == "juice-shop"
    require(not ids_alert_test or (ids_enabled and ids and (ids.get("test_route") or profile_alert_test)),
            "Install --ids-test-route and opt in with --ids before running the inert alert check")
    expected_image_id = os.environ.get("PURPLE_TEAM_EXPECTED_IMAGE_ID")
    require(expected_image_id is None or re.fullmatch(r"sha256:[0-9a-f]{64}", expected_image_id),
            "Expected app image ID is invalid")
    expected_defensive_image_id = os.environ.get("PURPLE_TEAM_DEFENSIVE_IMAGE_ID")
    require(expected_defensive_image_id is None or re.fullmatch(r"sha256:[0-9a-f]{64}", expected_defensive_image_id),
            "Expected defensive image ID is invalid")
    endpoint = json.loads(call("docker", "context", "inspect").stdout)[0]["Endpoints"]["docker"]["Host"]
    require(endpoint.startswith(("npipe://", "unix://")), "Use a local Docker Engine for the lab")
    version = call("docker", "info", "--format", "{{.OSType}} {{.ServerVersion}}").stdout.strip()
    require(re.match(r"linux (?:2[89]|[3-9][0-9])\.", version), "Use Linux Docker Engine 28 or newer")
    project = f"purple-{uuid4().hex[:12]}"
    compose = ("docker", "compose", "--env-file", str(LAB / "lab.env"), "-p", project,
               "-f", str(LAB / "compose.json"))
    approved_fixture_source = None
    approved_fixture_metadata = None
    fixture_overlay_path = None
    if ids_enabled:
        compose += ("-f", str(LAB / "compose.ids.json"))
        if ids_alert_test and ids.get("test_route"):
            compose += ("-f", str(LAB / "compose.ids-test.json"))
        if approved_sqli_fixture is not None:
            approved_fixture_source, approved_fixture_metadata = validate_approved_sqli_fixture(
                approved_sqli_fixture)
            fixture_mounts = [{
                "type": "bind", "source": str(approved_fixture_source),
                "target": "/approved-sqli-fixture.json", "read_only": True,
            }]
            if cross_profile:
                fixture_mounts.append({
                    "type": "bind", "source": str(OFFLINE_PROFILE_FIXTURE_FILE.resolve()),
                    "target": "/offline-profile-fixture.py", "read_only": True,
                })
            overlay = {"services": {"detector": {"volumes": fixture_mounts}}}
            fixture_overlay_path = LAB / f".approved-fixture-{uuid4().hex}.compose.json"
            with fixture_overlay_path.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(dump(overlay))
            atexit.register(lambda path=fixture_overlay_path: path.unlink(missing_ok=True))
            compose += ("-f", str(fixture_overlay_path))
    resolved = json.loads(call(*compose, "config", "--format", "json").stdout)
    expected = json.loads(files[LAB / "compose.json"])
    expected_services = set(expected["services"]) | ({"detector"} if ids_enabled else set())
    if juice_profile:
        expected_services.add(PROFILE_PROBE)
    if configured_input_profile:
        expected_services.add(INPUT_PROFILE_PROBE)
    if cross_profile:
        expected_services.add(CROSS_APP_PROBE)
    if cross_profile and profile == "wordpress":
        expected_services.add(WORDPRESS_PROFILE_INIT)
    expected_networks = {"edge", "origin"} | ({"app-events"} if profile_app_events else set())
    require(set(resolved["services"]) == expected_services and set(resolved["networks"]) == expected_networks
            and all(net["internal"] and not net.get("enable_ipv6") and not net.get("external")
                    and net["driver"] == "bridge" and net["driver_opts"].get(GATEWAY_MODE) == "isolated"
                    for net in resolved["networks"].values()), "Resolved Compose topology failed isolation checks")
    for name, spec in resolved["services"].items():
        if name == "detector":
            mounts = spec.get("volumes", [])
            expected_detector_networks = {"edge", "app-events"} if profile_app_events else {"edge"}
            expected_detector_image = http_detector_image()
            state_mounts = [mount for mount in mounts if mount.get("type") == "volume"
                            and mount.get("source") == "ids-state" and mount.get("target") == "/state"]
            profile_mounts = [mount for mount in mounts if mount.get("target") == "/profile-inputs.json"]
            profile_mount_ok = (len(profile_mounts) == 1 and profile_mounts[0].get("type") == "bind"
                                and profile_mounts[0].get("read_only")
                                and Path(profile_mounts[0].get("source", "")).samefile(
                                    LAB / "juice-shop-profile-inputs.json")) if juice_profile else not profile_mounts
            configured_mounts = [mount for mount in mounts if mount.get("target") == "/input-profiles.json"]
            configured_mount_ok = (len(configured_mounts) == 1 and configured_mounts[0].get("type") == "bind"
                                   and configured_mounts[0].get("read_only")
                                   and Path(configured_mounts[0].get("source", "")).samefile(
                                       LAB / "input-profiles.json")) if configured_input_profile else not configured_mounts
            fixture_mounts = [mount for mount in mounts if mount.get("target") == "/approved-sqli-fixture.json"]
            fixture_mount_ok = (len(fixture_mounts) == 1 and fixture_mounts[0].get("type") == "bind"
                                and fixture_mounts[0].get("read_only")
                                and approved_fixture_source is not None
                                and Path(fixture_mounts[0].get("source", "")).samefile(
                                    approved_fixture_source)) if approved_fixture_source else not fixture_mounts
            fixture_script_mounts = [mount for mount in mounts
                                      if mount.get("target") == "/offline-profile-fixture.py"]
            fixture_script_mount_ok = (len(fixture_script_mounts) == 1
                                       and fixture_script_mounts[0].get("type") == "bind"
                                       and fixture_script_mounts[0].get("read_only")
                                       and Path(fixture_script_mounts[0].get("source", "")).samefile(
                                           OFFLINE_PROFILE_FIXTURE_FILE.resolve())) if cross_profile and approved_fixture_source else not fixture_script_mounts
            expected_mount_count = (2 if juice_profile or configured_input_profile else 1) + int(approved_fixture_source is not None) + int(
                cross_profile and approved_fixture_source is not None)
            require(ids_enabled and spec["image"] == expected_detector_image
                    and (not expected_detector_image.startswith("sha256:") or spec.get("pull_policy") == "never")
                    and set(spec["networks"]) == expected_detector_networks
                    and spec.get("dns") == ["127.0.0.1"] and not spec.get("ports")
                    and not spec.get("build") and len(state_mounts) == 1
                    and profile_mount_ok and configured_mount_ok and fixture_mount_ok and fixture_script_mount_ok
                    and len(mounts) == expected_mount_count,
                    "Resolved detector service is not the pinned isolated opt-in runtime")
            continue
        if name == INPUT_PROFILE_PROBE:
            actual_mounts = spec.get("volumes", [])
            expected_mounts = {
                "/profile/configured_input_profile_probe.py": LAB / "configured_input_profile_probe.py",
                "/profile/input-profiles.json": LAB / "input-profiles.json",
            }
            require(configured_input_profile and spec.get("image") == PYTHON
                    and set(spec.get("networks", [])) == {"edge"}
                    and spec.get("dns") == ["127.0.0.1"] and not spec.get("ports") and not spec.get("build")
                    and len(actual_mounts) == 2
                    and all(mount.get("type") == "bind" and mount.get("read_only")
                            and mount.get("target") in expected_mounts
                            and Path(mount.get("source", "")).samefile(expected_mounts[mount["target"]])
                            for mount in actual_mounts),
                    "Configured profile probe is not the pinned, edge-only benign probe")
            continue
        if name == CROSS_APP_PROBE:
            probe_name = "vampi-profile-probe.py" if profile == "vampi" else "wordpress-profile-probe.py"
            expected_probe_source = LAB / probe_name
            actual_mounts = spec.get("volumes", [])
            require(cross_profile and spec.get("image") == PYTHON
                    and set(spec["networks"]) == {"edge"}
                    and spec.get("dns") == ["127.0.0.1"] and not spec.get("ports")
                    and not spec.get("build") and spec.get("entrypoint") ==
                    ["python", "-B", f"/profile/{probe_name}"] and len(actual_mounts) == 1
                    and actual_mounts[0].get("type") == "bind" and actual_mounts[0].get("read_only")
                    and actual_mounts[0].get("target") == f"/profile/{probe_name}"
                    and Path(actual_mounts[0].get("source", "")).samefile(expected_probe_source),
                    "Cross-app input probe is not the pinned, edge-only benign probe")
            continue
        if name == PROXY:
            require(spec.get("image") == NGINX,
                    "Proxy image must use the packaged, locally pinned NGINX artifact")
        if name == PROBE:
            require(spec.get("image") == PYTHON,
                    "Probe image must use the packaged, locally pinned Python artifact")
        if name == WORDPRESS_PROFILE_INIT:
            mounts = spec.get("volumes", [])
            require(cross_profile and profile == "wordpress"
                    and spec.get("image") == WORDPRESS_APP_IMAGE
                    and spec.get("pull_policy") == "never"
                    and spec.get("entrypoint") == ["sh", "-c"]
                    and spec.get("command") == [
                        "mkdir -p /var/www/html/wp-content/mu-plugins && "
                        "touch /var/www/html/wp-content/mu-plugins/purple-team-profile-input.php"]
                    and set(spec.get("networks", [])) == {"origin"}
                    and spec.get("dns") == ["127.0.0.1"] and len(mounts) == 1
                    and mounts[0].get("type") == "volume"
                    and mounts[0].get("source") == "wordpress-files"
                    and mounts[0].get("target") == "/var/www/html"
                    and not spec.get("ports") and not spec.get("build"),
                    "WordPress profile volume initializer is not pinned and isolated")
            continue
        if name == PROFILE_PROBE:
            expected_profile_mounts = {
                "/tmp/purple-team-profile-inputs.json": LAB / "juice-shop-profile-inputs.json",
                "/tmp/purple-team-socket-probe.cjs": LAB / "juice-shop-socket-probe.cjs",
            }
            actual_mounts = spec.get("volumes", [])
            require(juice_profile and spec.get("image") == JUICE_SHOP_APP_IMAGE
                    and set(spec["networks"]) == {"edge", "origin"}
                    and spec.get("dns") == ["127.0.0.1"] and not spec.get("ports")
                    and not spec.get("build") and spec.get("entrypoint") == ["node", "/tmp/purple-team-socket-probe.cjs"]
                    and len(actual_mounts) == 2
                    and all(mount.get("type") == "bind" and mount.get("read_only")
                            and mount.get("target") in expected_profile_mounts
                            and Path(mount.get("source", "")).samefile(expected_profile_mounts[mount["target"]])
                            for mount in actual_mounts),
                    "Resolved Juice Shop input probe is not isolated or pinned")
            continue
        proxy_config = LAB / ("nginx.ids.conf" if ids_enabled and name == PROXY else "nginx.conf")
        expected_service_networks = set(expected["services"][name].get("networks", [])) or {"origin"}
        if profile_app_events and name == meta["service"]:
            expected_service_networks.add("app-events")
            require(spec.get("logging", {}).get("driver") == "none",
                    "App request logging must be disabled while user values are inspected")
            app_environment = spec.get("environment", {})
            require(app_environment.get("PURPLE_TEAM_EVENT_SECRET") == os.environ.get("PURPLE_TEAM_EVENT_SECRET"),
                    "Signed app scoring is not enabled for this opt-in check")
            if profile == "wordpress":
                require(app_environment.get("WP_ENVIRONMENT_TYPE") == "local",
                        "WordPress profile probe requires the isolated local app-password environment")
        elif meta.get("app_profile") in ("juice-shop", "wordpress") and name == meta["service"]:
            require("PURPLE_TEAM_EVENT_SECRET" not in spec.get("environment", {}),
                    "App scoring hook must be disabled when IDS monitoring is off")
        permitted_profile_mount = juice_profile and name == PROBE
        mounts_ok = all((mount["type"] == "volume" and mount["source"] in expected["volumes"])
                        or (name == PROXY and mount["type"] == "bind" and mount["read_only"]
                            and Path(mount["source"]).samefile(proxy_config))
                        or (permitted_profile_mount and mount["type"] == "bind" and mount["read_only"]
                            and mount.get("target") == "/tmp/purple-team-profile-inputs.json"
                            and Path(mount["source"]).samefile(LAB / "juice-shop-profile-inputs.json"))
                        or (cross_profile and profile == "wordpress" and name == meta["service"]
                            and mount["type"] == "bind" and mount["read_only"]
                            and mount.get("target") ==
                            "/var/www/html/wp-content/mu-plugins/purple-team-profile-input.php"
                            and Path(mount["source"]).samefile(LAB / "wordpress-profile-input.php"))
                        or (configured_input_profile and name == meta["service"] and mount["type"] == "bind"
                            and mount["read_only"]
                            and mount.get("target") == "/etc/purple-team/input-profiles.json"
                            and Path(mount["source"]).samefile(LAB / "input-profiles.json"))
                        for mount in spec.get("volumes", []))
        require(set(spec["networks"]) == expected_service_networks
                and spec.get("dns") == ["127.0.0.1"]
                and not any(spec.get(field) for field in ("ports", "build", "network_mode", "privileged", "devices", "secrets"))
                and mounts_ok, "Resolved services contain unsupported access")
    expected_volumes = set(expected["volumes"]) | ({"ids-state"} if ids_enabled else set())
    require(set(resolved.get("volumes") or {}) == expected_volumes and
            all(not cfg.get("external") and cfg["name"] == f"{project}_{name}"
                for name, cfg in (resolved.get("volumes") or {}).items()),
            "Resolved volume is not disposable")
    published = {"revision": revision, "compose_sha256": meta["compose_sha256"],
                 "app_id": meta.get("app_id"), "environment": meta.get("environment"),
                 "app_url": meta.get("app_url"),
                 "coverage": meta.get("coverage"),
                 "app_profile": meta.get("app_profile"), "app_image": meta.get("app_image"),
                 "app_source_revision": meta.get("app_source_revision"),
                 "app_image_expected_id": {"juice-shop": JUICE_SHOP_APP_IMAGE_ID,
                                           "vampi": VAMPI_APP_IMAGE_ID,
                                           "wordpress": WORDPRESS_APP_IMAGE_ID}.get(meta.get("app_profile")),
                 "live_status": meta["live_status"], "service": meta["service"], "port": meta["port"],
                 "health": meta["health"], "isolated_startup": False, "proxy_access": False,
                 "ci": "workflow_installed", "defensive_checks": "not_run" if meta["defensive_service"] else "not_provided",
                 "ci_checkout_verified": os.environ.get("GITHUB_ACTIONS") == "true",
                 "expected_image_id": expected_image_id, "image_id_verified": None,
                 "catalog_response": None, "defensive_image": None,
                 "monitoring_readiness": "starting" if ids_enabled else "not_assessed",
                 "monitoring_mode": ("offline_model_fixtures" if approved_sqli_fixture is not None else
                                     "controlled_inert_test" if ids_alert_test else "offline_model")
                 if ids_enabled else "not_enabled",
                 "blocking_enabled": False, "blocking_readiness": "not_assessed",
                 "teardown": False}
    try:
        detector_image = http_detector_image() if ids_enabled else None
        local_detector = detector_image is not None and detector_image.startswith("sha256:")
        call(*compose, "pull", PROXY, PROBE, *( ("detector",) if ids_enabled and not local_detector else ()), timeout=300)
        runtime_images = {}
        for name, reference in (("proxy", NGINX), ("probe", PYTHON)):
            inspected = call("docker", "image", "inspect", "--format", "{{json .RepoDigests}}", reference,
                             check=False)
            repo_digests = json.loads(inspected.stdout) if inspected.returncode == 0 else []
            require(repo_digest_matches(repo_digests, reference),
                    f"Pinned {name} image is unavailable or its repository digest differs")
            image_id = call("docker", "image", "inspect", "--format", "{{.Id}}", reference).stdout.strip()
            runtime_images[name] = {"reference": reference, "image_id": image_id,
                                    "digest_verified": True}
        published["runtime_images"] = runtime_images
        if meta["defensive_service"]:
            service = meta["defensive_service"]
            image = resolved["services"][service]["image"]
            image_id = call("docker", "image", "inspect", "--format", "{{.Id}}", image, check=False).stdout.strip()
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id),
                    "Build the app-provided defensive service image before the lab check")
            verified = expected_defensive_image_id is None or image_id == expected_defensive_image_id
            published["defensive_image"] = {"service": service, "image": image, "image_id": image_id,
                                             "expected_image_id": expected_defensive_image_id,
                                             "image_id_verified": verified}
            require(verified, "Defensive service image differs from the checked-out build")
        if local_detector:
            image_id = call("docker", "image", "inspect", "--format", "{{.Id}}", detector_image,
                            check=False).stdout.strip()
            require(image_id == detector_image, "Build the local detector image before verifying IDS")
            published["detector_image"] = detector_image
        elif detector_image:
            repo_digests = json.loads(call("docker", "image", "inspect", "--format", "{{json .RepoDigests}}",
                                           detector_image).stdout)
            require(detector_image in repo_digests, "Released detector package digest is unavailable or differs")
            published["detector_image"] = detector_image
        if ids_enabled and profile == "wordpress":
            call(*compose, "run", "--rm", "--no-deps", "-T", WORDPRESS_PROFILE_INIT, timeout=120)
            published["profile_volume_initialized"] = True
        call(*compose, "create", "--no-build", PROXY, timeout=150)
        for name in sorted(expected_networks):
            net = json.loads(call("docker", "network", "inspect", f"{project}_{name}").stdout)[0]
            require(net["Internal"] and not net["EnableIPv6"] and net["Driver"] == "bridge"
                    and net["Options"].get(GATEWAY_MODE) == "isolated", "Engine did not create an isolated bridge")
        published["isolated_bridges"] = sorted(expected_networks)
        call(*compose, "start", *( (PROXY, "detector") if ids_enabled else (PROXY,) ))
        published["isolated_startup"] = True
        if ids_enabled:
            require(wait_ids_ready(compose), "IDS detector did not become ready")
            published["monitoring_readiness"] = "ready"
        if meta.get("app_profile") == "wordpress":
            call(*compose, "run", "--rm", "-T", "seed", timeout=180)
            published["profile_seed"] = "passed; disposable WordPress data initialized"
        result, status = proxy_probe(compose)
        published["http_status"] = status
        require(result.returncode == 0 and 200 <= (published["http_status"] or 0) < 300,
                "Proxy health failed; check the internal bind address, port and health path")
        published["proxy_access"] = True
        ownership = meta.get("ownership_verification")
        if ownership:
            result, verification = owner_probe(compose, ownership)
            verification["expected_sha256"] = ownership["token_sha256"]
            verification["passed"] = result.returncode == 0 and verification.get("matched") is True
            published["owner_verification"] = verification
            require(verification["passed"],
                    "Ownership challenge did not match through the isolated NGINX proxy")
        if meta.get("app_profile") == "juice-shop" and not ids_enabled:
            published["app_path_controls"] = verify_juice_shop_forwarding(compose)
        origin = call(*compose, "ps", "-q", meta["service"]).stdout.strip()
        require(origin, "App container stopped after the health check")
        published["running_image_id"] = call("docker", "inspect", "--format", "{{.Image}}", origin).stdout.strip()
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", published["running_image_id"]),
                "Could not identify the running app image")
        if expected_image_id is not None:
            published["image_id_verified"] = published["running_image_id"] == expected_image_id
            require(published["image_id_verified"], "Running app image differs from the checked-out build")
        if cross_profile:
            startup_events = json_lines(call(*compose, "logs", "--no-log-prefix", "--no-color", "detector").stdout)
            published["detector_startup_identity"] = verify_sqli_router_startup(startup_events)
            if profile == "vampi":
                probe_result = call(*compose, "run", "--rm", "--no-deps", "-T", CROSS_APP_PROBE,
                                    timeout=90, check=False)
            else:
                password_result = call(*compose, "run", "--rm", "--no-deps", "-T", "--entrypoint", "wp",
                                       "seed", "--allow-root", "user", "application-password", "create",
                                       "catalog-admin", "purple-team-compose-check", "--porcelain",
                                       timeout=90, check=False)
                require(password_result.returncode == 0, "Could not create a temporary WordPress app password")
                password_match = re.search(r"([A-Za-z0-9]{4}(?:\s+[A-Za-z0-9]{4}){5}|[A-Za-z0-9]{24})",
                                           password_result.stdout)
                require(password_match is not None, "WordPress CLI did not return a temporary app password")
                temporary_password = re.sub(r"\s+", "", password_match.group(1))
                try:
                    probe_result = call(*compose, "run", "--rm", "--no-deps", "-T", "-e",
                                        f"WP_PROFILE_PASSWORD={temporary_password}", CROSS_APP_PROBE,
                                        timeout=120, check=False)
                finally:
                    temporary_password = None
            if profile == "wordpress":
                probe_events = json_lines(call(
                    *compose, "logs", "--no-log-prefix", "--no-color", "detector").stdout)
                profile_events = [event for event in probe_events
                                  if event.get("input_profile") == "wordpress_json_title"]
                published["profile_event_count"] = len(profile_events)
                published["profile_incident_count"] = sum(
                    event.get("event") == "detector_alert" for event in profile_events)
                probe_output = probe_result.stdout + "\n" + probe_result.stderr
                draft_status = re.search(r"WordPress benign draft did not succeed \((\d{3})\)", probe_output)
                if draft_status:
                    probe_failure = f"benign draft returned HTTP {draft_status.group(1)}"
                elif "The signed app-to-detector handoff was not acknowledged" in probe_output:
                    probe_failure = "signed app-to-detector handoff was not acknowledged"
                elif "WordPress health failed through proxy" in probe_output:
                    probe_failure = "WordPress health failed through the installed proxy"
                else:
                    probe_failure = f"probe exited {probe_result.returncode} before completing the profile cases"
                require(probe_result.returncode == 0,
                        f"WordPress benign app-input probe failed: {probe_failure}")
            else:
                probe_output = probe_result.stdout + "\n" + probe_result.stderr
                if profile == "vampi":
                    if re.search(r"VAmPI safe database setup failed \((\d{3})\)", probe_output):
                        probe_failure = "safe database setup response differed from HTTP 200"
                    elif re.search(r"VAmPI benign profile response changed \(([a-z_]+):(\d{3})\)",
                                   probe_output):
                        probe_failure = "a benign path case returned a status outside its fixed expectation"
                    elif re.search(r"Benign VAmPI input returned HTTP 500 \(([a-z_]+)\)", probe_output):
                        probe_failure = "a benign path case returned HTTP 500"
                    else:
                        probe_failure = f"probe exited {probe_result.returncode} before completing the profile cases"
                    require(probe_result.returncode == 0, f"VAmPI benign input probe failed: {probe_failure}")
                else:
                    require(probe_result.returncode == 0,
                            f"{profile} benign app-input probe failed through the installed proxy")
            probe_lines = [line for line in probe_result.stdout.splitlines() if line.strip()]
            require(bool(probe_lines), f"{profile} benign app-input probe returned no report")
            probe_report = json.loads(probe_lines[-1])
            after_probe_events = json_lines(call(
                *compose, "logs", "--no-log-prefix", "--no-color", "detector").stdout)
            published["input_handoff"] = verify_cross_app_handoff(profile, probe_report, after_probe_events)
            published["detector_decision_summary"] = [
                {key: event.get(key) for key in
                 ("event", "app_id", "route", "input_profile", "signal_profile", "selected_model",
                  "model_version", "router_version", "models_scored", "input_bytes", "target_utf8_bytes",
                  "body_utf8_bytes", "threshold", "score", "reason", "source", "disposition",
                  "request_id", "correlation_id")}
                for event in after_probe_events if event.get("input_profile") in
                ("vampi_username_path", "wordpress_json_title")]
            if approved_fixture_source is not None:
                published["ids_fixture_alert"] = verify_cross_profile_fixture_alert(
                    compose, profile, approved_fixture_source, approved_fixture_metadata, meta.get("app_id"))
        if configured_input_profile:
            startup_events = json_lines(call(*compose, "logs", "--no-log-prefix", "--no-color", "detector").stdout)
            startup = [event for event in startup_events
                       if event.get("event") == "configured_input_profiles_ready"]
            require(len(startup) == 1 and startup[0].get("profiles") == ids["input_profiles"]["profiles"]
                    and startup[0].get("config_sha256") == hashlib.sha256(
                        (LAB / "input-profiles.json").read_bytes()).hexdigest()
                    and startup[0].get("raw_values_logged") is False,
                    "Configured profile detector startup identity or mapping differed")
            published["detector_startup_identity"] = startup[0]
            probe_result = call(*compose, "run", "--rm", "--no-deps", "-T", INPUT_PROFILE_PROBE,
                                timeout=90, check=False)
            probe_lines = [line for line in probe_result.stdout.splitlines() if line.strip()]
            if probe_lines:
                raw_probe = json.loads(probe_lines[-1])
                published["configured_input_probe"] = {
                    "status": raw_probe.get("status"), "profile_id": raw_probe.get("profile_id"),
                    "cases": [{key: row.get(key) for key in
                               ("case", "http_status", "correlation_id", "scorer_status")}
                              for row in raw_probe.get("cases", [])],
                    "raw_values_written": raw_probe.get("raw_values_written"),
                }
            else:
                diagnostic = (probe_result.stdout + "\n" + probe_result.stderr)
                for raw_value in ("ordinary catalog search", "O'Brien catalog", "café crème",
                                  "C++ and UTF-8 reference", "ordinary metadata control"):
                    diagnostic = diagnostic.replace(raw_value, "[redacted]")
                published["configured_input_probe_diagnostic"] = {
                    "exit_code": probe_result.returncode,
                    "output_tail": diagnostic.splitlines()[-12:],
                    "raw_values_redacted": True,
                }
            require(bool(probe_lines), "Configured form profile probe returned no redacted report")
            probe_report = raw_probe
            profile_events = json_lines(call(
                *compose, "logs", "--no-log-prefix", "--no-color", "detector").stdout)
            published["configured_input_events"] = [
                {key: event.get(key) for key in
                 ("event", "input_profile", "profile_id", "route", "correlation_id", "input_type", "input_bytes",
                  "input_truncated", "models_scored", "model_version", "reason", "source", "disposition",
                  "stage", "error_type")}
                for event in profile_events if event.get("input_profile") in {
                    row["id"] for row in ids["input_profiles"]["profiles"]}
                or event.get("event") in ("detector_error", "configured_input_rejected")]
            require(probe_result.returncode == 0,
                    "Configured form profile benign probe failed through the installed workflow")
            published["input_handoff"] = verify_configured_input_handoff(
                probe_report, profile_events, ids["input_profiles"])
            published["detector_decision_summary"] = [
                {key: event.get(key) for key in
                 ("event", "app_id", "route", "input_profile", "signal_category", "input_type",
                  "input_bytes", "input_truncated", "models_scored", "model_version", "threshold",
                  "reason", "source", "disposition", "enforcement_outcome", "correlation_id")}
                for event in profile_events if event.get("input_profile") in {
                    row["id"] for row in ids["input_profiles"]["profiles"]}]
        if meta["defensive_service"]:
            result = call(*compose, "run", "--rm", "-T", meta["defensive_service"], timeout=90, check=False)
            published["defensive_checks"] = "passed" if result.returncode == 0 else "failed"
            require(result.returncode == 0, "App-provided defensive check failed")
        if meta["catalog_route"]:
            result, catalog = catalog_probe(compose, meta["catalog_route"], meta["catalog_contains"])
            published["catalog_response"] = catalog
            require(result.returncode == 0 and catalog.get("passed"),
                    "Catalog response through the proxy did not match the expected content")
        if juice_profile:
            logs = call(*compose, "logs", "--no-log-prefix", "--no-color", "detector").stdout
            published["detector_startup_identity"] = verify_juice_shop_startup(json_lines(logs))
            expected_report = json.loads(call(
                *compose, "exec", "-T", "detector", "python", "-B",
                "/protection/juice_shop_onboarding_check.py", "expected").stdout)
            require(expected_report.get("status") == "PASS", "Frozen profile scorer self-check failed")
            probe_result = call(*compose, "run", "--rm", "--no-deps", "-T", PROFILE_PROBE,
                                timeout=90, check=False)
            require(probe_result.returncode == 0, "Juice Shop benign input probe failed")
            probe_lines = [line for line in probe_result.stdout.splitlines() if line.strip()]
            require(bool(probe_lines), "Juice Shop benign input probe returned no report")
            probe_report = json.loads(probe_lines[-1])
            events = json_lines(call(*compose, "logs", "--no-log-prefix", "--no-color", "detector").stdout)
            proxy_events = json_lines(call(*compose, "logs", "--no-log-prefix", "--no-color", PROXY).stdout)
            published["input_probe_summary"] = [
                {key: row.get(key) for key in ("case", "http_status", "request_id", "target_utf8_bytes")}
                for row in probe_report.get("searches", [])]
            published["scorer_event_summary"] = [
                {key: event.get(key) for key in
                 ("event", "request_id", "route", "input_profile", "selected_model", "model_version",
                  "signal_profile", "target_utf8_bytes", "input_bytes", "threshold", "score", "scores",
                  "models_scored", "router_version")}
                for event in events if event.get("event") in ("decision", "detector_alert", "detector_error")]
            published["proxy_health_events"] = [
                {key: event.get(key) for key in
                 ("event", "route", "reason", "disposition", "enforcement_outcome")}
                for event in proxy_events if event.get("event") == "monitoring_health_alert"]
            published["input_scoring_expectations"] = expected_report
            profile_inputs = json.loads((LAB / "juice-shop-profile-inputs.json").read_text(encoding="utf-8"))
            published["input_handoff"] = verify_juice_shop_handoff(
                expected_report, probe_report, events, profile_inputs)
            published["input_scoring_expectations"] = expected_report
        if ids_alert_test:
            incident_id = None
            if not juice_profile:
                result, status = proxy_probe(compose, ids["test_route"])
                published["ids_test_http_status"] = status
                require(result.returncode == 0 and status == 200,
                        "Controlled IDS alert request changed ordinary app behavior")
                incidents = json.loads(call(*compose, "exec", "-T", "detector", "python", "-B",
                                            "/protection/ids.py", "list").stdout)
                matching = [row for row in incidents if row["status"] == "open"
                            and row["evidence"].get("source") == "inert_test"
                            and row["evidence"].get("app_id") == meta.get("app_id")
                            and row["evidence"].get("environment") == meta.get("environment")
                            and row["evidence"].get("route") == ids["test_route"]
                            and "sqli" in row["evidence"].get("classification", [])
                            and row["evidence"].get("model_version")
                            and row["evidence"].get("finding_id") is None
                            and row["evidence"].get("disposition") == "monitor_only"
                            and row["evidence"].get("enforcement_outcome") == "monitor_only"]
                require(len(matching) == 1, "Controlled IDS alert did not create exactly one redacted incident")
                published["ids_incident"] = matching[0]["evidence"]
                incident_id = matching[0]["id"]
            if juice_profile:
                outage_path = "/rest/products/search?q=ordinary"
            else:
                outage_path = ids["test_route"]
            call(*compose, "stop", "detector")
            result, status = proxy_probe(compose, outage_path)
            require(result.returncode == 0 and status == 200,
                    "Detector outage changed ordinary app behavior")
            proxy_logs = call(*compose, "logs", "--no-log-prefix", PROXY).stdout
            health_alerts = [event for event in json_lines(proxy_logs)
                             if event.get("event") == "monitoring_health_alert"]
            expected_health_route = "/rest/products/search" if juice_profile else ids["test_route"]
            outage_alert = next((event for event in health_alerts
                                 if event.get("route") == expected_health_route
                                 and event.get("app_id") == meta.get("app_id")
                                 and event.get("environment") == meta.get("environment")
                                 and event.get("enforcement_outcome") == "forwarded"
                                 and event.get("reason") in ("unavailable", "timeout")), None)
            require(outage_alert is not None, "Detector outage did not emit a forwarded health alert")
            published["ids_outage"] = {"http_status": status, "health_alert": outage_alert}

            call(*compose, "start", "detector")
            require(wait_ids_ready(compose), "IDS detector did not recover readiness")
            alerts_before_recovery_probe = len(health_alerts)
            result, status = proxy_probe(compose, outage_path)
            require(result.returncode == 0 and status == 200,
                    "Ordinary app behavior did not recover after the IDS restart")
            proxy_logs_after = call(*compose, "logs", "--no-log-prefix", PROXY).stdout
            health_after = [event for event in json_lines(proxy_logs_after)
                            if event.get("event") == "monitoring_health_alert"]
            require(len(health_after) == alerts_before_recovery_probe,
                    "Monitoring outage alert continued after detector recovery")
            after = json.loads(call(*compose, "exec", "-T", "detector", "python", "-B",
                                    "/protection/ids.py", "list").stdout)
            if not juice_profile:
                require(incident_id and any(row["id"] == incident_id and row["status"] == "open" for row in after),
                        "IDS restart lost the open incident")
            published["ids_recovery"] = {"readiness": "ready", "http_status": status,
                                          "new_outage_alerts": len(health_after) - alerts_before_recovery_probe}
            if juice_profile:
                fixture_result = json.loads(call(
                    *compose, "exec", "-T", "detector", "python", "-B",
                    "/protection/juice_shop_onboarding_check.py", "incidents").stdout)
                require(fixture_result.get("status") == "PASS_POSTED_TO_ISOLATED_SCORER"
                        and fixture_result.get("raw_values_written") is False,
                        "A real approved offline fixture did not reach the isolated scorer")
                incidents = json.loads(call(*compose, "exec", "-T", "detector", "python", "-B",
                                            "/protection/ids.py", "list").stdout)
                fixture_incidents = [row for row in incidents if row.get("status") == "open"
                                     and row.get("evidence", {}).get("source") == "approved_offline_fixture"
                                     and row.get("evidence", {}).get("app_id") == meta.get("app_id")]
                by_category = {row.get("evidence", {}).get("signal_category"): row
                               for row in fixture_incidents}
                require(set(by_category) >= {"sqli", "xss"},
                        "Approved offline SQLi and XSS decisions did not each create a redacted IDS incident")
                for category in ("sqli", "xss"):
                    evidence = by_category[category]["evidence"]
                    require(evidence.get("disposition") == "monitor_only"
                            and evidence.get("enforcement_outcome") == "monitor_only"
                            and evidence.get("finding_id") in ("PT-SQLI-001", "PT-XSS-001")
                            and not {"target", "body", "raw_value", "query", "input_value"} & evidence.keys(),
                            "Offline fixture incident was not redacted monitor-only evidence")
                published["ids_fixture_alerts"] = fixture_result
                published["ids_fixture_source"] = {
                    "source": "previously_approved_offline_fixture",
                    "value_sha256": approved_fixture_metadata["value_sha256"],
                    "value_bytes": approved_fixture_metadata["value_bytes"],
                    "destination": "read-only detector mount; offline scorer only",
                    "mounted_to_app_or_proxy": False,
                }
                published["ids_incidents"] = incidents
                published["ids_alerts"] = {category: by_category[category]["evidence"]
                                            for category in ("sqli", "xss")}
                published["ids_recovery"]["incident_persistence"] = True
            else:
                published["ids_incidents_after_recovery"] = after
    except LabError as error:
        published["error"] = str(error)
    finally:
        before = {"containers": [], "networks": [], "volumes": []}
        before_error = None
        try:
            before = compose_resources(project)
        except LabError as error:
            before_error = str(error)
        try:
            call(*compose, "down", "--volumes", "--remove-orphans")
            after = compose_resources(project)
            expected_volume_names = sorted(cfg["name"] for cfg in (resolved.get("volumes") or {}).values())
            require(before_error is None, "Could not verify project resources before teardown")
            require(set(expected_volume_names) <= set(before["volumes"]),
                    "Expected disposable project volumes were not present before teardown")
            require(not any(after.values()),
                    "Temporary project resources remain")
            published["cleanup"] = {"project": project, "expected_volumes": expected_volume_names,
                                     "volumes_before_teardown": before["volumes"],
                                     "volumes_remaining": after["volumes"],
                                     "containers_remaining": after["containers"],
                                     "networks_remaining": after["networks"], "passed": True}
            published["teardown"] = True
        except LabError as error:
            published["cleanup_error"] = str(error)
        if fixture_overlay_path is not None:
            fixture_overlay_path.unlink(missing_ok=True)
    published["passed"] = "error" not in published and published["teardown"]
    print(dump(published), end="")
    return 0 if published["passed"] else 1


def proxy_probe(compose, route=None):
    args = (*compose, "run", "--rm", "--no-deps", "-T", PROBE)
    if route:
        args += (route,)
    result = call(*args, timeout=90, check=False)
    status = int(result.stdout.strip()) if result.stdout.strip().isdigit() else None
    return result, status


def verify_juice_shop_forwarding(compose):
    cases = (("plain", "ordinary product search"), ("apostrophe", "O'Brien notebook"),
             ("unicode", "café crème"), ("empty", ""), ("missing", None))
    results = []
    for name, value in cases:
        route = "/rest/products/search" if value is None else \
                "/rest/products/search?q=" + quote(value, safe="")
        result, status = proxy_probe(compose, route)
        require(result.returncode == 0 and status is not None and 200 <= status < 300,
                f"Juice Shop forwarding control {name} failed through the monitoring-disabled proxy "
                f"(HTTP {status})")
        results.append({"case": name, "http_status": status})
    return {"status": "PASS", "monitoring_enabled": False, "cases": results}


def catalog_probe(compose, route, contains):
    args = (*compose, "run", "--rm", "--no-deps", "-T", PROBE, route, dump(contains))
    result = call(*args, timeout=90, check=False)
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        report = {"route": route, "expected_contains": contains, "http_status": None,
                  "matched_contains": [], "passed": False}
    report["route"] = route
    return result, report


def owner_probe(compose, verification):
    result = call(*compose, "run", "--rm", "--no-deps", "-T", PROBE,
                  "--ownership", verification["path"], verification["token_sha256"],
                  timeout=30, check=False)
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        report = {"route": verification["path"], "http_status": None,
                  "response_sha256": None, "response_bytes": None, "matched": False}
    return result, report


def compose_resources(project):
    label = f"label=com.docker.compose.project={project}"
    commands = {"containers": ("ps", "-aq"), "networks": ("network", "ls", "-q"),
                "volumes": ("volume", "ls", "-q")}
    return {key: [item for item in call("docker", *command, "--filter", label).stdout.splitlines() if item]
            for key, command in commands.items()}


def wait_ids_ready(compose):
    for _ in range(30):
        result = call(*compose, "exec", "-T", "detector", "python", "-c",
                      "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9000/ready', timeout=1).close()",
                      timeout=5, check=False)
        if result.returncode == 0:
            return True
        time.sleep(1)
    return False


def _sha_bytes(content):
    return hashlib.sha256(content).hexdigest()


def _plan_files(root, files):
    prepared = managed_install_files(files)
    changes, diffs = [], []
    for path, content in sorted(prepared.items(), key=lambda item: item[0].as_posix()):
        target = within(path)
        relative = target.relative_to(root).as_posix()
        planned_hash = _sha_bytes(content.encode("utf-8"))
        if path.is_symlink():
            action = "conflict"
        elif not path.exists():
            action = "add"
        else:
            action = "reuse" if _sha_bytes(path.read_bytes()) == planned_hash else "conflict"
        changes.append({"path": relative, "action": action, "sha256": planned_hash,
                        "size": len(content.encode("utf-8"))})
        old = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").splitlines(True) if path.is_file() else []
        new = content.replace("\r\n", "\n").splitlines(True)
        diffs.extend(difflib.unified_diff(old, new, fromfile=f"a/{relative}" if old else "/dev/null",
                                         tofile=f"b/{relative}", lineterm="\n"))
    return prepared, changes, "".join(diffs)


def build_install_plan(args):
    root = Path.cwd().resolve()
    git_root = call("git", "rev-parse", "--show-toplevel", check=False)
    revision = call("git", "rev-parse", "HEAD", check=False)
    branch = call("git", "branch", "--show-current", check=False)
    if git_root.returncode == 0 and Path(git_root.stdout.strip()).resolve() != root:
        raise LabError("Run this command from the root of the target application checkout")
    revision = revision.stdout.strip() if revision.returncode == 0 else None
    branch = branch.stdout.strip() if branch.returncode == 0 else None
    repository_id = (secure_ci_onboard.sanitized_remote(
        call("git", "config", "--get", "remote.origin.url", check=False).stdout.strip())
        if secure_ci_onboard else None) or f"local:{root.name}"
    files, gaps = {}, []
    lab_status = "unsupported"
    lab_profile = {"compose": str(args.compose), "live_status": args.status,
                   "http_model": args.ids_model, "app_service": None, "port": None, "health": None}
    profile_hash = None
    try:
        require(args.status in ("live", "prelaunch", "unknown"), "Record the owner’s live, prelaunch, or unknown answer")
        input_profiles = None
        if args.ids_input_profiles:
            profile_path = within(args.ids_input_profiles)
            raw_profiles = profile_path.read_bytes()
            input_profiles = json.loads(raw_profiles.decode("utf-8"))
            parse_config(json.dumps(input_profiles, ensure_ascii=False))
            profile_hash = _sha_bytes(raw_profiles)
        ids = ids_config(args.ids_route, args.ids_test_route, None, input_profiles, args.ids_model)
        source = within(args.compose).relative_to(root).as_posix()
        services, volumes, deps, ports, source_hash = read_compose(args.compose)
        found = discover(services, deps, ports, args.service, args.port, args.health,
                         args.defensive_service, args.catalog_route, args.catalog_contains)
        owner_url = owner_url_config(args.app_url, args.ownership_path, args.ownership_file,
                                     found["service"], found["port"])
        if found["service"] and found["port"] and found["health"]:
            lab_files_map = lab_files(source, args.status, found, services, volumes, source_hash, ids, owner_url)
            files.update(lab_files_map)
            lab_manifest = json.loads(lab_files_map[LAB / "onboarding.json"])
            lab_profile = {"compose": source, "compose_sha256": source_hash,
                           "live_status": args.status, "http_model": args.ids_model,
                           "app_id": lab_manifest["app_id"], "app_service": found["service"],
                           "port": found["port"], "health": found["health"],
                           "input_profile_ids": [row["id"] for row in
                               (ids or {}).get("input_profiles", {}).get("profiles", [])]}
            lab_status = "ready"
        else:
            gaps.append({"step": "Compose lab", "status": "unsupported",
                         "detail": "service, port, or health route needs owner review"})
    except (LabError, OSError, UnicodeDecodeError, json.JSONDecodeError, ProfileError) as error:
        gaps.append({"step": "Compose lab", "status": "unsupported", "detail": str(error)})

    ci_report = {"status": "unsupported", "proposal_digest": None, "gaps": []}
    if secure_ci_onboard:
        try:
            ci_proposal, ci_diff = secure_ci_onboard.build_proposal(root)
            ci_report = {"status": "ready" if ci_proposal["installable"] else "unsupported",
                         "proposal_digest": ci_proposal.get("proposal_digest"),
                         "gaps": ci_proposal.get("gaps", []), "profile": ci_proposal["inventory"].get("app_profile")}
            if ci_proposal["installable"]:
                branch_name = ci_proposal["target"].get("branch") or "main"
                source_files = ci_proposal["inventory"]["source_files"]
                profile, profile_gaps = secure_ci_onboard.identify_profile(root, source_files, branch_name)
                if profile:
                    ci_files = secure_ci_onboard.render_files(repository_id, profile, branch_name)
                    if ci_proposal["inventory"]["existing_decisions"]["security_ci"]["status"] == "reused":
                        ci_files.pop(".github/workflows/security-ci.yml", None)
                    files.update({Path(name): content.decode("utf-8") for name, content in ci_files.items()})
                else:
                    ci_report["status"] = "unsupported"
                    ci_report["gaps"].extend(profile_gaps)
        except (OSError, ValueError, TypeError, KeyError) as error:
            ci_report = {"status": "unsupported", "proposal_digest": None,
                         "gaps": [{"item": "Secure CI", "status": "unsupported",
                                   "detail": f"secure CI proposal could not be built ({type(error).__name__})"}]}
    else:
        ci_report["gaps"] = [{"item": "Secure CI", "status": "unsupported",
                              "detail": "the reviewed CI helper is unavailable"}]

    prepared, changes, diff_text = _plan_files(root, files) if files else ({}, [], "")
    installable = bool(revision and changes and all(item["action"] != "conflict" for item in changes))
    if not revision:
        gaps.append({"step": "Approval binding", "status": "unsupported",
                     "detail": "target must be a Git checkout with a committed revision"})
    if any(item["action"] == "conflict" for item in changes):
        gaps.append({"step": "File scope", "status": "conflict",
                     "detail": "one or more proposed files differ from existing target files"})
    core = {
        "schema_version": "purpleteam-install-plan/v1",
        "target": {"repository_id": repository_id, "root": str(root),
                   "base_revision": revision, "branch": branch},
        "profile": lab_profile,
        "support": {"compose_lab": lab_status, "secure_ci": ci_report["status"],
                    "secure_ci_proposal_digest": ci_report.get("proposal_digest")},
        "input_profile_sha256": profile_hash,
        "file_changes": changes,
        "approval_scope": sorted(item["path"] for item in changes if item["action"] == "add"),
        "installable": installable,
        "gaps": gaps + [{"step": "Secure CI", **item} for item in ci_report.get("gaps", [])],
        "diff_sha256": _sha_bytes(diff_text.encode("utf-8")),
        "diff_preview": diff_text,
        "arguments": {"compose": str(args.compose), "status": args.status,
                      "service": args.service, "port": args.port, "health": args.health,
                      "defensive_service": args.defensive_service, "catalog_route": args.catalog_route,
                      "catalog_contains": args.catalog_contains, "ids_route": args.ids_route,
                      "ids_test_route": args.ids_test_route,
                      "ids_input_profiles": str(args.ids_input_profiles) if args.ids_input_profiles else None,
                      "ids_model": args.ids_model, "app_url": args.app_url,
                      "ownership_path": args.ownership_path,
                      "ownership_file": str(args.ownership_file) if args.ownership_file else None},
    }
    core["proposal_digest"] = _sha_bytes(json.dumps(core, sort_keys=True, separators=(",", ":")).encode())
    return core, prepared


def apply_install_plan(plan_path, approval_path):
    root = Path.cwd().resolve()
    try:
        saved = json.loads(Path(plan_path).read_text(encoding="utf-8"))
        approval = json.loads(Path(approval_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise LabError("Plan or owner approval file is unreadable") from error
    require(saved.get("schema_version") == "purpleteam-install-plan/v1", "Unsupported install plan")
    arguments = saved["arguments"]
    args = argparse.Namespace(**{key: Path(value) if key in ("compose", "ids_input_profiles", "ownership_file") and value
                               else value for key, value in arguments.items()})
    current, files = build_install_plan(args)
    require(saved == current, "The target or proposed files changed after review; create a fresh plan and approval")
    required = {"schema_version", "decision", "approved_by", "approved_at_utc", "repository_id",
                "target_root", "base_revision", "proposal_digest", "scope", "simulation"}
    require(set(approval) == required and approval["schema_version"] == "purpleteam-owner-approval/v1"
            and approval["decision"] == "approve" and isinstance(approval["approved_by"], str)
            and bool(approval["approved_by"].strip()) and approval["simulation"] is False,
            "A complete owner approval is required")
    try:
        approved_at = datetime.fromisoformat(approval["approved_at_utc"].replace("Z", "+00:00"))
    except (AttributeError, ValueError) as error:
        raise LabError("Owner approval time must be an ISO-8601 UTC timestamp") from error
    now = datetime.now(timezone.utc)
    age = (now - approved_at.astimezone(timezone.utc)).total_seconds() if approved_at.tzinfo else 10**9
    require(0 <= age <= 86400, "Owner approval is future-dated or older than 24 hours; approve a fresh plan")
    require(approval["repository_id"] == current["target"]["repository_id"]
            and approval["target_root"] == str(root)
            and approval["base_revision"] == current["target"]["base_revision"]
            and approval["proposal_digest"] == current["proposal_digest"]
            and approval["scope"] == current["approval_scope"]
            and current["installable"],
            "Owner approval does not match the exact target, revision, profile, and proposed diff")
    added = install(files, write=True)
    return {"status": "PASS", "files_added": added, "target": current["target"],
            "proposal_digest": current["proposal_digest"], "approved_by": approval["approved_by"],
            "profile": current["profile"], "support": current["support"]}


def installation_status():
    record_path = LAB / "install-record.json"
    if not record_path.is_file():
        return {"status": "not_installed", "managed_files": 0}
    record = json.loads(within(record_path).read_text(encoding="utf-8"))
    require(isinstance(record, dict) and record.get("version") == 1
            and isinstance(record.get("managed"), dict), "Installer record is invalid")
    results = []
    for name, expected in record["managed"].items():
        path = within(Path(name))
        actual = digest(path.read_text(encoding="utf-8")) if path.is_file() else None
        results.append({"path": name, "status": "ok" if actual == expected else "changed_or_missing"})
    manifest_path = LAB / "onboarding.json"
    manifest = json.loads(within(manifest_path).read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    return {"status": "healthy" if all(item["status"] == "ok" for item in results) else "drift",
            "managed_files": len(results), "files": results,
            "app_id": manifest.get("app_id"), "live_status": manifest.get("live_status"),
            "compose_sha256": manifest.get("compose_sha256"),
            "http_model": (manifest.get("ids") or {}).get("http_model")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("inspect", "plan"):
        sub = actions.add_parser(action)
        sub.add_argument("--compose", type=Path, required=True)
        sub.add_argument("--status", choices=("live", "prelaunch", "unknown"), required=True)
        sub.add_argument("--service")
        sub.add_argument("--port", type=int)
        sub.add_argument("--health")
        sub.add_argument("--defensive-service")
        sub.add_argument("--catalog-route")
        sub.add_argument("--catalog-contains", action="append")
        sub.add_argument("--app-url", help="HTTP URL for the discovered Compose app origin")
        sub.add_argument("--ownership-path", help="Owner challenge path under /.well-known/purple-team/")
        sub.add_argument("--ownership-file", type=Path,
                         help="Local random challenge token file; the app must serve these exact bytes")
        sub.add_argument("--ids-route", action="append")
        sub.add_argument("--ids-test-route")
        sub.add_argument("--ids-input-profiles", type=Path,
                         help="trusted local JSON mapping of method, route, field, input type, and detector")
        sub.add_argument("--ids-model", choices=("shared", "separate"), default="shared")
        if action == "inspect":
            sub.add_argument("--secure-ci-output", type=Path,
                             help="write the secure CI proposal and diff outside the target checkout")
        else:
            sub.add_argument("--output", type=Path, required=True,
                             help="write the read-only plan outside the target checkout")
    apply_parser = actions.add_parser("apply", help="apply a fresh plan bound to an owner approval file")
    apply_parser.add_argument("--plan", type=Path, required=True)
    apply_parser.add_argument("--approval", type=Path, required=True)
    discovery_parser = actions.add_parser("discover-inputs",
                                         help="propose scoped HTTP input fields without changing configuration")
    discovery_parser.add_argument("--project-root", type=Path, required=True,
                                  help="local app checkout containing the owner-reviewed discovery source")
    source_group = discovery_parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--openapi", type=Path, help="local OpenAPI 3.x document")
    source_group.add_argument("--routes-manifest", type=Path,
                              help="local reviewed route manifest for apps without an OpenAPI document")
    discovery_parser.add_argument("--route-scope", action="append",
                                  help="exact OpenAPI path template to inspect; repeat to add paths")
    approval_parser = actions.add_parser("approve-inputs",
                                         help="bind explicit field approvals to a discovery proposal")
    approval_parser.add_argument("--proposal", type=Path, required=True,
                                 help="local output from discover-inputs")
    approval_parser.add_argument("--approvals", type=Path, required=True,
                                 help="owner-reviewed per-field approval JSON")
    approval_parser.add_argument("--output", type=Path, required=True,
                                 help="new runtime input-profile JSON file inside this checkout")
    check_parser = actions.add_parser("check")
    check_parser.add_argument("--ids", action="store_true")
    check_parser.add_argument("--ids-alert-test", action="store_true")
    check_parser.add_argument("--approved-sqli-fixture", type=Path,
                              help="previously approved offline fixture; mounted read-only into detector only")
    verify_parser = actions.add_parser("verify", help="verify the installed isolated configuration")
    verify_parser.add_argument("--ids", action="store_true")
    verify_parser.add_argument("--ids-alert-test", action="store_true")
    verify_parser.add_argument("--approved-sqli-fixture", type=Path)
    actions.add_parser("status", help="show the installer record and managed-file integrity")
    actions.add_parser("rollback")
    args = parser.parse_args()
    ids_enabled = False
    ids_alert_test = False
    approved_sqli_fixture = None
    if args.action == "discover-inputs":
        from input_discovery import DiscoveryError, discover_inputs
        try:
            report = discover_inputs(args.project_root, args.openapi, args.routes_manifest,
                                     args.route_scope)
        except DiscoveryError as error:
            raise LabError(str(error)) from error
        print(dump(report), end="")
        return 0
    if args.action == "approve-inputs":
        from input_discovery import DiscoveryError, build_approved_config
        try:
            proposal_path, approvals_path, output_path = map(within,
                (args.proposal, args.approvals, args.output))
            proposal_raw = proposal_path.read_bytes()
            proposal = json.loads(proposal_raw.decode("utf-8"))
            approvals = json.loads(approvals_path.read_text(encoding="utf-8"))
            proposal_hash = hashlib.sha256(proposal_raw).hexdigest()
            config = build_approved_config(proposal, approvals, proposal_hash)
            output_text = dump(config)
            with output_path.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(output_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, DiscoveryError, LabError) as error:
            raise LabError("Could not create runtime profiles; review the proposal and per-field approvals") from error
        print(dump({"status": "PASS", "proposal_sha256": proposal_hash,
                    "approval_sha256": hashlib.sha256(approvals_path.read_bytes()).hexdigest(),
                    "config_sha256": hashlib.sha256(output_text.encode("utf-8")).hexdigest(),
                    "approved_profile_ids": [row["id"] for row in config["profiles"]],
                    "output": output_path.relative_to(Path.cwd().resolve()).as_posix(),
                    "active_configuration_changed": False, "monitoring_active": False,
                    "runtime_verification_required": True}), end="")
        return 0
    git_root = call("git", "rev-parse", "--show-toplevel", check=False)
    if args.action in ("apply", "check", "verify", "status", "rollback", "inspect"):
        require(git_root.returncode == 0 and Path(git_root.stdout.strip()).resolve() == Path.cwd().resolve(),
                "Run this command from the root of the application checkout")
    if args.action == "plan":
        plan, _ = build_install_plan(args)
        output = args.output.resolve()
        require(not output.is_relative_to(Path.cwd().resolve()),
                "Write the plan outside the target checkout so planning stays read-only")
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(dump({"status": "PASS" if plan["installable"] else "PARTIAL",
                    "proposal_digest": plan["proposal_digest"], "installable": plan["installable"],
                    "target": plan["target"], "profile": plan["profile"],
                    "support": plan["support"], "approval_scope": plan["approval_scope"],
                    "gaps": plan["gaps"], "plan_file": str(output)}), end="")
        return 0
    if args.action == "apply":
        print(dump(apply_install_plan(args.plan, args.approval)), end="")
        return 0
    if args.action == "status":
        print(dump(installation_status()), end="")
        return 0
    if args.action == "rollback":
        print(dump(rollback()), end="")
        return 0
    if args.action == "verify":
        args.action = "check"
    if args.action == "check":
        meta = json.loads(within(LAB / "onboarding.json").read_text(encoding="utf-8"))
        ids_enabled = args.ids
        ids_alert_test = args.ids_alert_test
        approved_sqli_fixture = args.approved_sqli_fixture
        require(approved_sqli_fixture is None or ids_enabled,
                "Use --approved-sqli-fixture only with --ids")
        args = argparse.Namespace(action="check", compose=Path(meta["compose"]), status=meta["live_status"],
                                  service=meta["service"], port=meta["port"], health=meta["health"],
                                  defensive_service=meta["defensive_service"],
                                  catalog_route=meta.get("catalog_route"),
                                  catalog_contains=meta.get("catalog_contains", []))
        ids = meta.get("ids")
        require(not ids_alert_test or ids_enabled,
                "Opt in with --ids before requesting the controlled alert check")
    else:
        input_profiles = None
        if args.ids_input_profiles is not None:
            try:
                config_path = within(args.ids_input_profiles)
                input_profiles = json.loads(config_path.read_text(encoding="utf-8"))
                parse_config(json.dumps(input_profiles, ensure_ascii=False))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError, ProfileError) as error:
                raise LabError("Review the trusted input-profile JSON; it is invalid or unavailable") from error
        ids = ids_config(args.ids_route, args.ids_test_route, None, input_profiles,
                         getattr(args, "ids_model", "shared"))
    source = within(args.compose).relative_to(Path.cwd().resolve()).as_posix()
    require(args.status in ("live", "prelaunch", "unknown"), "Record the owner’s live, prelaunch, or unknown answer")
    services, volumes, deps, ports, source_hash = read_compose(args.compose)
    found = discover(services, deps, ports, args.service, args.port, args.health, args.defensive_service,
                     args.catalog_route, args.catalog_contains)
    owner_url = ({key: meta[key] for key in ("app_url", "ownership_verification") if key in meta}
                 if args.action == "check" else
                 owner_url_config(args.app_url, args.ownership_path, args.ownership_file,
                                  found["service"], found["port"]))
    if ids and ids.get("profile") == "juice-shop":
        require(found["service"] and services[found["service"]]["image"] == JUICE_SHOP_APP_IMAGE,
                "The Juice Shop profile requires the pinned app image with its signed Socket.IO input hook")
    if ids and ids.get("profile") == "vampi":
        require(found["service"] and services[found["service"]]["image"] == VAMPI_APP_IMAGE,
                "The VAmPI profile requires the audited safe-mode app image")
    if ids and ids.get("profile") == "wordpress":
        require(found["service"] and services[found["service"]]["image"] == WORDPRESS_APP_IMAGE,
                "The WordPress profile requires the audited JSON-title app image")
    if args.action == "inspect":
        app_id = f"{found['service'] or 'unresolved'}-{source_hash[:16]}"
        secure_ci = secure_ci_review(Path.cwd(), args.secure_ci_output)
        print(dump({"live_status": args.status, "next_action": NEXT[args.status], "ids": ids,
                    "app_id": app_id, "environment": "isolated-lab",
                    "compose_sha256": source_hash, "coverage": coverage_manifest(ids),
                    "secure_ci": secure_ci,
                    **(owner_url or {}),
                    **found}), end="")
        return 0
    files = lab_files(source, args.status, found, services, volumes, source_hash, ids, owner_url)
    manifest = json.loads(files[LAB / "onboarding.json"])
    install(files, write=False)
    revision = call("git", "rev-parse", "HEAD").stdout.strip()
    tracked = call("git", "show", f"HEAD:{source}", check=False)
    require(tracked.returncode == 0 and digest(tracked.stdout.removeprefix("\ufeff")) == source_hash,
            "Commit the reviewed source Compose input before running the revision-bound check")
    require(os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_SHA") == revision,
            "CI checkout differs from the expected workflow revision")
    return check(files, meta, revision, ids_enabled, ids_alert_test, approved_sqli_fixture)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except LabError as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except (ValueError, OSError, TypeError, AttributeError, KeyError, RecursionError, yaml.YAMLError):
        # Parser errors can include credentials from unreviewed input.
        print("Invalid lab input; review the Compose and onboarding files", file=sys.stderr)
        sys.exit(1)
