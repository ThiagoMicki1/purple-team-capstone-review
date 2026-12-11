"""Set up live monitoring and manage temporary blocks on approved app routes."""

import argparse
from contextlib import contextmanager
import hashlib
import hmac
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "protection"))
from input_profiles import parse_config

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
DIGEST = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
MAX_GATE_SECONDS = 600
DDOS_PROFILE = "ddos"
DDOS_BUNDLE = "flow.ddos-attempt-02"
LINUX_INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
LIVE_MODEL_BUNDLES = {
    "sqli": "http.shared",
    "xss": "http.shared",
    "os_command_injection": "cmdi-path.separate",
    "path_traversal": "cmdi-path.separate",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest_matches(value, pattern=DIGEST):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def read_record(path):
    raw = path.read_bytes()
    require(len(raw) <= 65536, "Control record exceeds 64 KiB")
    record = json.loads(raw)
    require(isinstance(record, dict), "Expected a JSON object")
    return record, hashlib.sha256(raw).hexdigest()


def signed_record(path, signature, key, expected_key_hash):
    raw = path.read_bytes()
    secret = key.read_bytes()
    require(0 < len(raw) <= 65536, "Independent evidence exceeds 64 KiB")
    require(len(secret) >= 32 and hashlib.sha256(secret).hexdigest() == expected_key_hash,
            "Verifier key does not match the approved routing configuration")
    value = hmac.new(secret, raw, hashlib.sha256).hexdigest()
    require(hmac.compare_digest(signature.read_text(encoding="ascii").strip(), value),
            "Independent evidence signature is invalid")
    record = json.loads(raw)
    require(isinstance(record, dict), "Expected a signed JSON object")
    return record, hashlib.sha256(raw).hexdigest()


def docker(kind, name):
    result = subprocess.run(["docker", kind, "inspect", name], capture_output=True, text=True,
                            encoding="utf-8", timeout=15, check=True)
    records = json.loads(result.stdout)
    require(len(records) == 1, "Expected exactly one Docker identity")
    return records[0]


def running(config):
    container = docker("container", config["origin_container"])
    network = docker("network", config["origin_network"])
    origin = container["NetworkSettings"]["Networks"].get(config["origin_network"], {})
    require(network["Internal"] is True and network["Driver"] == "bridge"
            and "purple-origin" in (origin.get("Aliases") or []),
            "The running app must have the purple-origin alias on the approved internal bridge")
    for peer_id in (network.get("Containers") or {}):
        if peer_id == container["Id"]:
            continue
        peer = docker("container", peer_id)["NetworkSettings"]["Networks"].get(config["origin_network"], {})
        require("purple-origin" not in (peer.get("Aliases") or []), "The origin alias is ambiguous")
    require(container["State"]["Running"] is True
            and container["HostConfig"]["NetworkMode"] != "host"
            and not any((container["NetworkSettings"].get("Ports") or {}).values()),
            "The app must run without host networking or published ports")
    require((container["State"].get("Health") or {}).get("Status", "healthy") == "healthy",
            "The running app reports an unhealthy or starting state")
    image_id = container["Image"]
    image = docker("image", image_id)
    labels = image["Config"].get("Labels") or {}
    revision = labels.get("org.opencontainers.image.revision")
    require(image["Id"] == image_id and digest_matches(image_id.removeprefix("sha256:"))
            and image_id.startswith("sha256:") and digest_matches(revision, REVISION),
            "The running image must carry an immutable ID and a full source revision label")
    return {"revision": revision, "image_id": image_id}


def validate_config(config):
    for key in ("app_id", "origin_container", "origin_network"):
        require(digest_matches(config.get(key), NAME), f"Invalid {key}")
    require(digest_matches(config.get("evidence_key_sha256")), "Approve the verifier key digest")
    port = config["origin_port"]
    require(type(port) is int and 1 <= port <= 65535, "Invalid origin port")
    ddos = config.get("ddos")
    routes = config["routes"]
    require(isinstance(routes, list) and len(routes) <= 20 and (routes or ddos is not None),
            "Approve at least one HTTP or DDoS route and at most twenty HTTP profiles")
    profiles = parse_config(json.dumps({"schema_version": 1, "profiles": [{
        "id": entry["id"], "route": entry["path"], "field": entry["field"],
        "detector": entry["category"], "method": "GET", "input_type": "query",
        "max_bytes": entry["max_bytes"],
    } for entry in routes]})) if routes else []
    require(all(row["detector"] in LIVE_MODEL_BUNDLES for row in profiles),
            "Unsupported live detector category")
    require(not any(row["field"] in ("constructor", "__proto__", "prototype") for row in profiles),
            "Invalid query field")
    approved = {key: config[key] for key in
                ("app_id", "origin_container", "origin_network", "origin_port", "evidence_key_sha256")} | {
        "routes": [{"id": row["id"], "path": row["route"], "field": row["field"],
                    "category": row["detector"], "max_bytes": row["max_bytes"]} for row in profiles]
    }
    if ddos is not None:
        required = {"path", "service_id", "telemetry_key_sha256", "requests_per_second"}
        require(isinstance(ddos, dict) and required <= ddos.keys() <= required | {"collector"}, "Supply a DDoS path, service ID, telemetry key digest and request limit")
        path = ddos["path"]
        require(isinstance(path, str) and len(path) <= 256
                and re.fullmatch(r"/(?:[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*)?", path)
                and not {".", ".."}.intersection(path.split("/")), "Invalid DDoS route path")
        limit = ddos["requests_per_second"]
        require(type(limit) is int and 1 <= limit <= 100_000, "Invalid DDoS requests per second")
        require(digest_matches(ddos["service_id"], NAME)
                and digest_matches(ddos["telemetry_key_sha256"])
                and ddos["telemetry_key_sha256"] != config["evidence_key_sha256"],
                "Approve a service ID and a separate telemetry key digest")
        require(all(row["id"] != DDOS_PROFILE for row in profiles), "The ddos profile ID is reserved for DDoS")
        if "collector" in ddos:
            collector = ddos["collector"]
            require(isinstance(collector, dict) and set(collector) == {"interface", "destination_ipv4"},
                    "Supply the Linux collector interface and the dedicated IPv4 destination")
            require(digest_matches(collector["interface"], LINUX_INTERFACE)
                    and isinstance(collector["destination_ipv4"], str), "Invalid collector interface or IPv4 address")
            address = IPv4Address(collector["destination_ipv4"])
            require(not address.is_unspecified and not address.is_multicast and int(address) != 0xffffffff,
                    "Supply a dedicated unicast IPv4 destination")
        approved["ddos"] = ddos
    return approved


def fresh(value, now):
    return type(value) is int and 0 <= now - value <= 86400


def verify_scope(evidence, state, observed, now):
    # Older routing records used the same shared model for every profile.
    model_versions = state.get("model_versions")
    profile_id = evidence.get("profile_id")
    require(isinstance(profile_id, str), "Evidence must name a route profile")
    expected_version = (state["model_version"] if model_versions is None
                        else model_versions.get(profile_id))
    require(expected_version is not None
            and evidence.get("app_id") == state["config"]["app_id"]
            and evidence.get("policy_sha256") == state["config_sha256"]
            and evidence.get("model_version") == expected_version
            and all(evidence.get(key) == value for key, value in observed.items())
            and fresh(evidence.get("issued_at"), now),
            "Evidence is stale or names a different approved configuration, model, or running image")


def activate(state, approval, approval_hash, pilot, pilot_hash, observed, now):
    verify_scope(pilot, state, observed, now)
    profile = approval["profile_id"]
    expires = approval["expires_at"]
    ddos = profile == DDOS_PROFILE and "ddos" in state["config"]
    require((ddos or any(item["id"] == profile for item in state["config"]["routes"]))
            and all(approval.get(key) == pilot.get(key) for key in ("finding_id", "profile_id", "test_id"))
            and digest_matches(approval.get("finding_id"), NAME)
            and digest_matches(approval.get("approved_by"), NAME)
            and digest_matches(approval.get("test_id"), NAME)
            and approval.get("pilot_sha256") == pilot_hash
            and approval.get("outage") in ("deny", "forward")
            and type(expires) is int and now < expires <= now + MAX_GATE_SECONDS,
            "Owner approval must bind the finding, route profile, pilot digest, outage decision, and expiry")
    require(pilot.get("kind") == "pilot" and pilot.get("finding_state") == "open"
            and all(pilot.get(key) is True for key in
                    ("ordinary_traffic_pilot_passed", "route_labels_reviewed", "eligibility_passed"))
            and digest_matches(pilot.get("measurements_sha256")),
            "Gate requires an open finding and signed route-specific pilot and eligibility results")
    if ddos:
        require(approval.get("outage") == "forward" and pilot.get("telemetry_verified") is True
                and pilot.get("rate_limit_verified") is True,
                "DDoS needs a verified telemetry and rate-limit pilot and a forward outage policy")
    previous = state["gates"].get(profile, {})
    require(not previous or previous.get("finding_id") == approval["finding_id"]
            or previous.get("mode") == "retired", "Resolve the existing finding for this exact route first")
    require(not any(key != profile and row["finding_id"] == approval["finding_id"]
                    for key, row in state["gates"].items()), "Use one route profile per finding")
    require(approval_hash not in state["used_approvals"], "Owner approval has already been used")
    state["used_approvals"] = {key: expiry for key, expiry in state["used_approvals"].items() if expiry > now}
    state["used_approvals"][approval_hash] = expires
    state["gates"][profile] = {key: approval[key] for key in
                              ("finding_id", "profile_id", "test_id", "approved_by", "outage", "expires_at")} | {
        "mode": "active", "approval_sha256": approval_hash, "original": observed, "suspended_at": None,
    }


def retire(state, gate, evidence, evidence_hash, observed, now):
    verify_scope(evidence, state, observed, now)
    require(gate["mode"] == "monitor" and type(gate["suspended_at"]) is int
            and observed["revision"] != gate["original"]["revision"]
            and observed["image_id"] != gate["original"]["image_id"]
            and evidence.get("kind") == "retest"
            and all(evidence.get(key) == gate[key] for key in ("finding_id", "profile_id", "test_id"))
            and evidence.get("approval_sha256") == gate["approval_sha256"]
            and all(evidence.get(key) is True for key in
                    ("passed", "independent_of_gate", "ordinary_control_passed", "health_passed"))
            and type(evidence.get("tested_at")) is int
            and gate["suspended_at"] <= evidence["tested_at"] <= evidence["issued_at"]
            and digest_matches(evidence.get("release_evidence_sha256")),
            "Retirement needs a fresh independent passing retest of the actual deployed fix after switching this gate to monitor")
    gate.update(mode="retired", fixed=observed, retest_sha256=evidence_hash)


def reconcile(state, observed, now):
    for gate in state["gates"].values():
        if gate["mode"] == "retired" and observed != gate["fixed"]:
            gate.pop("fixed")
            gate.pop("retest_sha256")
            gate["mode"] = "active" if observed == gate["original"] and now < gate["expires_at"] else "monitor"
            gate["suspended_at"] = now if gate["mode"] == "monitor" else None
        elif gate["mode"] == "active" and (observed != gate["original"] or now >= gate["expires_at"]):
            gate.update(mode="monitor", suspended_at=now)
    state["observed"] = observed


@contextmanager
def locked(directory):
    with (directory / ".operator-lock").open("a+b") as handle:
        handle.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def replace(path, state):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False, encoding="utf-8") as file:
        temporary = Path(file.name)
        json.dump(state, file, sort_keys=True, separators=(",", ":"))
        file.flush()
        os.fsync(file.fileno())
    try:
        temporary.chmod(0o644)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def operate(args):
    directory = args.state_dir.resolve(strict=True)
    path = directory / "state.json"
    with locked(directory):
        now = int(time.time())
        profile_id = getattr(args, "profile", None)
        if args.action == "configure":
            require(not path.exists(), "The routing configuration is already approved")
            config, config_hash = read_record(args.config)
            require(config_hash == args.approved_sha256 and digest_matches(args.owner, NAME),
                    "Review the config and supply its exact SHA-256 and approving owner")
            config = validate_config(config)
            bundles = json.loads((ROOT / "catalog" / "catalog.json").read_text(encoding="utf-8"))["bundles"]
            model_versions = {route["id"]: bundles[LIVE_MODEL_BUNDLES[route["category"]]]["model_version"]
                              for route in config["routes"]}
            if "ddos" in config:
                model_versions[DDOS_PROFILE] = bundles[DDOS_BUNDLE]["model_version"]
            state = {"config": config, "config_sha256": config_hash, "routing_approved_by": args.owner,
                     "model_version": bundles["http.shared"]["model_version"], "model_versions": model_versions,
                     "observed": running(config), "gates": {}, "used_approvals": {}, "audit": []}
        else:
            state, _ = read_record(path)
            if args.action == "status":
                return state
            observed = state["observed"] if args.action == "monitor" else running(state["config"])
            if args.action == "reconcile":
                reconcile(state, observed, now)
            elif args.action == "enable":
                require(observed == state["observed"], "Reconcile the changed deployment before enabling a gate")
                approval, approval_hash = read_record(args.approval)
                pilot, pilot_hash = signed_record(args.evidence, args.signature, args.key,
                                                  state["config"]["evidence_key_sha256"])
                activate(state, approval, approval_hash, pilot, pilot_hash, observed, now)
                profile_id = approval["profile_id"]
            else:
                gate = state["gates"].get(args.profile)
                require(gate is not None, "Unknown gate profile")
                if args.action == "monitor":
                    gate.update(mode="monitor", suspended_at=now)
                    gate.pop("fixed", None)
                    gate.pop("retest_sha256", None)
                else:
                    require(observed == state["observed"], "Reconcile the deployed fix before retiring its gate")
                    evidence, evidence_hash = signed_record(args.evidence, args.signature, args.key,
                                                            state["config"]["evidence_key_sha256"])
                    retire(state, gate, evidence, evidence_hash, observed, now)
        state["audit"] = state["audit"][-63:] + [{
            "action": args.action, "at": now, "profile_id": profile_id,
            "observed": state["observed"],
        }]
        replace(path, state)
        return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, required=True, help="Folder that holds the live settings and gate records")
    actions = parser.add_subparsers(dest="action", required=True)
    configure = actions.add_parser("configure", help="Save the routing settings approved by the owner")
    configure.add_argument("--config", type=Path, required=True, help="Routing settings in JSON")
    configure.add_argument("--approved-sha256", required=True, help="Hash of the exact file the owner approved")
    configure.add_argument("--owner", required=True, help="ID of the owner who approved routing")
    actions.add_parser("status", help="Show the last checked app image and the state of each gate")
    actions.add_parser("reconcile", help="Check the running app after a deployment or rollback")
    monitor = actions.add_parser("monitor", help="Suspend blocking on one approved route")
    monitor.add_argument("profile", help="ID of the route to switch to monitoring")
    enable = actions.add_parser("enable", help="Turn on one approved temporary block")
    enable.add_argument("--approval", type=Path, required=True, help="Owner's gate approval file")
    retest = actions.add_parser("retire", help="Retire one gate after a verified fix is deployed")
    retest.add_argument("profile", help="ID of the route whose gate you want to retire")
    for command in (enable, retest):
        command.add_argument("--evidence", type=Path, required=True, help="Pilot or retest JSON from the verifier")
        command.add_argument("--signature", type=Path, required=True, help="Signature file for that exact JSON")
        command.add_argument("--key", type=Path, required=True, help="Local file with the approved verifier key")
    args = parser.parse_args()
    try:
        state = operate(args)
    except subprocess.SubprocessError:
        parser.exit(1, "Docker could not verify the running deployment\n")
    except (KeyError, OSError, TypeError, AttributeError, ValueError) as error:
        parser.exit(1, str(error) + "\n")
    print(json.dumps(state, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
