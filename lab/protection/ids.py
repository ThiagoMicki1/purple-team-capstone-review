"""Score allowlisted reads from the lab proxy and retain redacted incidents."""

import fcntl
import hashlib
import hmac
import json
import os
import re
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit
from uuid import uuid4

from threadpoolctl import threadpool_limits

from runtime import APP_ID, ENVIRONMENT, RESPONSE, advance_incident, load_cmdi_detector, load_detector, save_json
from input_profiles import ProfileError, extract_value, parse_config


STATE = Path("/state/ids-incidents.json")
ROUTES = {"/", "/api/Products", "/rest/products/search", "/api/Products/1",
          "/rest/products/1/reviews"}
ROUTE = re.compile(r"/[A-Za-z0-9._~/-]*")
APP_EVENT_POLICY = {
    "PT-PATH-TRAVERSAL-001": ("path_traversal", "/ftp/:file", "file.read", "juice-shop-policy-v1"),
    "PT-BAC-001": ("broken_access_control", "/rest/basket/:id", "basket.read", "juice-shop-policy-v1"),
    "PT-LOGIN-RATE-001": ("login_abuse", "/rest/user/login", "auth.login_rate_limit", "juice-shop-policy-v1"),
    "PT-CSRF-001": ("csrf", "/profile", "profile.update", "juice-shop-policy-v2"),
    "PT-CSRF-002": ("csrf", "/profile/image/file", "profile.image_file_upload", "juice-shop-policy-v3"),
    "PT-CSRF-003": ("csrf", "/profile/image/url", "profile.image_url_upload", "juice-shop-policy-v3"),
    "PT-CSRF-004": ("csrf", "/dataerasure", "privacy.erase_request", "juice-shop-policy-v3"),
    "PT-OS-COMMAND-INJECTION-001": (
        "os_command_injection", "/process-adapter/catalog", "catalog.lookup", "process-adapter-policy-v1"),
    "PT-SSRF-001": ("ssrf", "/profile/image/url", "profile.image_url_fetch", "juice-shop-policy-v1"),
    "PT-UPLOAD-001": ("unsafe_file_upload", "/rest/memories", "memory.image_upload", "juice-shop-policy-v1"),
    "PT-UPLOAD-002": ("unsafe_file_upload", "/profile/image/file", "profile.image_file_upload", "juice-shop-policy-v1"),
    "PT-UPLOAD-003": ("unsafe_file_upload", "/file-upload", "legacy.upload_reject", "juice-shop-policy-v1"),
    "PT-UNSAFE-DESERIALIZATION-001": (
        "unsafe_deserialization", "/file-upload", "deserialize.reject", "juice-shop-policy-v2"),
}
APP_EVENT_FIELDS = {"app_id", "environment", "category", "route", "operation", "finding_id",
                    "source_revision", "decision", "rule_version", "timestamp"}
SCORE_INPUT_FIELDS = {"app_id", "environment", "input_profile", "correlation_id", "target",
                      "source_revision", "timestamp"}
SCORE_INPUT_PROFILES = {
    "sqli_search": ("sqli", "/rest/products/search", "PT-SQLI-001", "/rest/products/search"),
    "xss_search": ("xss", "/#/search", "PT-XSS-001", "/search"),
}
WORDPRESS_INPUT_FIELDS = {"app_id", "environment", "input_profile", "correlation_id", "method",
                          "target", "body", "source_revision", "timestamp"}
CONFIGURED_INPUT_FIELDS = {"app_id", "environment", "input_profile", "correlation_id", "method",
                           "target", "content_type", "body", "source_revision", "timestamp"}


def configured_routes():
    raw = os.environ.get("PURPLE_TEAM_IDS_ROUTES")
    if raw is None:
        return ROUTES
    routes = json.loads(raw)
    if (not isinstance(routes, list) or not routes or any(
            not isinstance(route, str) or not ROUTE.fullmatch(route) or "//" in route
            or "." in route.split("/") or ".." in route.split("/") for route in routes)):
        raise ValueError("IDS routes must be a non-empty list of fixed local paths")
    return set(routes)


@contextmanager
def incident_store():
    with STATE.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        incidents = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
        yield incidents


def emit(event):
    print(json.dumps(event, separators=(",", ":")), flush=True)


def validate_app_event(body, signature, secret):
    if not secret or len(secret) < 32:
        raise ValueError("App-event signing is not configured")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(signature, expected):
        raise PermissionError("Invalid app-event signature")
    event = json.loads(body)
    if not isinstance(event, dict) or set(event) != APP_EVENT_FIELDS:
        raise ValueError("Invalid app-event schema")
    category, route, operation, rule_version = APP_EVENT_POLICY.get(
        event.get("finding_id"), (None, None, None, None))
    source_revision = event.get("source_revision")
    expected_revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION")
    if (event.get("app_id") != APP_ID or event.get("environment") != ENVIRONMENT
            or (event.get("category"), event.get("route"), event.get("operation")) !=
            (category, route, operation) or event.get("decision") != "deny"
            or event.get("rule_version") != rule_version
            or not isinstance(source_revision, str) or not re.fullmatch(r"[0-9a-f]{40}", source_revision)
            or (expected_revision and source_revision != expected_revision)
            or not isinstance(event.get("timestamp"), str)):
        raise ValueError("App-event scope or policy mismatch")
    timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None or abs((datetime.now(timezone.utc) - timestamp).total_seconds()) > 120:
        raise ValueError("Stale app event")
    return event


def validate_score_input(body, signature, secret):
    if not secret or len(secret) < 32:
        raise ValueError("Score-input signing is not configured")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(signature, expected):
        raise PermissionError("Invalid score-input signature")
    event = json.loads(body)
    if not isinstance(event, dict) or set(event) != SCORE_INPUT_FIELDS:
        raise ValueError("Invalid score-input schema")
    profile = SCORE_INPUT_PROFILES.get(event.get("input_profile"))
    target = event.get("target")
    if profile is None or not isinstance(target, str) or not target or len(target.encode("utf-8")) > 2048:
        raise ValueError("Invalid score-input profile or target")
    parsed = urlsplit(target)
    try:
        pairs = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=2)
    except ValueError as error:
        raise ValueError("Invalid score-input query") from error
    if (parsed.scheme or parsed.netloc or parsed.fragment or parsed.path != profile[3]
            or len(pairs) != 1 or pairs[0][0] != "q"):
        raise ValueError("Score-input target does not match its profile")
    source_revision = event.get("source_revision")
    correlation_id = event.get("correlation_id")
    expected_revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION")
    if (event.get("app_id") != APP_ID or event.get("environment") != ENVIRONMENT
            or not isinstance(source_revision, str) or not re.fullmatch(r"[0-9a-f]{40}", source_revision)
            or not isinstance(correlation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", correlation_id)
            or (expected_revision and source_revision != expected_revision)
            or not isinstance(event.get("timestamp"), str)):
        raise ValueError("Score-input scope mismatch")
    timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None or abs((datetime.now(timezone.utc) - timestamp).total_seconds()) > 120:
        raise ValueError("Stale score input")
    return event


def validate_wordpress_input(body, signature, secret):
    if not secret or len(secret) < 32:
        raise ValueError("App-event signing is not configured")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(signature, expected):
        raise PermissionError("Invalid app-event signature")
    event = json.loads(body)
    if not isinstance(event, dict) or set(event) != WORDPRESS_INPUT_FIELDS:
        raise ValueError("Invalid WordPress input schema")
    target, request_body = event.get("target"), event.get("body")
    parsed_target = urlsplit(target) if isinstance(target, str) else None
    if (event.get("input_profile") != "wordpress_json_title" or event.get("method") != "POST"
            or not isinstance(target, str) or len(target.encode("utf-8")) > 2048
            or parsed_target.scheme or parsed_target.netloc or parsed_target.fragment
            or parsed_target.path != "/wp-json/wp/v2/posts" or parsed_target.query
            or not isinstance(request_body, str) or len(request_body.encode("utf-8")) > 8192):
        raise ValueError("WordPress input does not match its approved profile")
    try:
        payload = json.loads(request_body)
    except json.JSONDecodeError as error:
        raise ValueError("WordPress request body is not JSON") from error
    if not isinstance(payload, dict) or ("title" in payload and not isinstance(payload["title"], str)):
        raise ValueError("WordPress title must be a string when present")
    source_revision = event.get("source_revision")
    correlation_id = event.get("correlation_id")
    expected_revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION")
    if (event.get("app_id") != APP_ID or event.get("environment") != ENVIRONMENT
            or not isinstance(source_revision, str) or not re.fullmatch(r"[0-9a-f]{40}", source_revision)
            or (expected_revision and source_revision != expected_revision)
            or not isinstance(correlation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", correlation_id)
            or not isinstance(event.get("timestamp"), str)):
        raise ValueError("WordPress input scope mismatch")
    timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None or abs((datetime.now(timezone.utc) - timestamp).total_seconds()) > 120:
        raise ValueError("Stale WordPress input")
    return event


def validate_configured_input(body, signature, secret, profiles):
    if not secret or len(secret) < 32:
        raise ValueError("Configured input signing is not enabled")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(signature, expected):
        raise PermissionError("Invalid configured input signature")
    event = json.loads(body)
    if not isinstance(event, dict) or set(event) != CONFIGURED_INPUT_FIELDS:
        raise ValueError("Invalid configured input schema")
    profile = next((row for row in profiles if row["id"] == event.get("input_profile")), None)
    if profile is None:
        raise ValueError("Input profile is not in the trusted configuration")
    if (event.get("app_id") != APP_ID or event.get("environment") != ENVIRONMENT
            or event.get("method") != profile["method"]
            or not isinstance(event.get("target"), str)
            or len(event["target"].encode("utf-8")) > 8192
            or not isinstance(event.get("content_type"), str)
            or len(event["content_type"]) > 128
            or not isinstance(event.get("body"), str)
            or len(event["body"].encode("utf-8")) > 8192):
        raise ValueError("Configured input does not match its trusted profile")
    source_revision = event.get("source_revision")
    correlation_id = event.get("correlation_id")
    expected_revision = os.environ.get("PURPLE_TEAM_SOURCE_REVISION")
    if (not isinstance(source_revision, str) or not re.fullmatch(r"[0-9a-f]{40}", source_revision)
            or (expected_revision and source_revision != expected_revision)
            or not isinstance(correlation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", correlation_id)
            or not isinstance(event.get("timestamp"), str)):
        raise ValueError("Configured input scope mismatch")
    timestamp = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None or abs((datetime.now(timezone.utc) - timestamp).total_seconds()) > 120:
        raise ValueError("Stale configured input")
    return event, profile


def record_app_incident(event):
    with incident_store() as incidents:
        active = next((row for row in incidents.values() if row["status"] != "closed"
                       and row["evidence"].get("source") == "trusted_app_event"
                       and row["evidence"].get("finding_id") == event["finding_id"]), None)
        if active:
            active["occurrences"] = active.get("occurrences", 1) + 1
            active["last_seen"] = event["timestamp"]
            active["evidence"] = event
        else:
            ident = uuid4().hex
            incidents[ident] = {"id": ident, "status": "open", "history": [],
                                "evidence": event, "occurrences": 1, "last_seen": event["timestamp"]}
        save_json(STATE, incidents)


def record_scored_incident(event):
    with incident_store() as incidents:
        active = next((row for row in incidents.values() if row["status"] != "closed"
                       and row["evidence"].get("source") in ("signed_app_input", "approved_offline_fixture", "live_proxy")
                       and row["evidence"].get("signal_profile") == event["signal_profile"]), None)
        if active:
            active["occurrences"] = active.get("occurrences", 1) + 1
            active["last_seen"] = event["timestamp"]
            active["evidence"] = event
        else:
            ident = uuid4().hex
            incidents[ident] = {"id": ident, "status": "open", "history": [],
                                "evidence": event, "occurrences": 1, "last_seen": event["timestamp"]}
        save_json(STATE, incidents)


def record_ddos_incident(event):
    with incident_store() as incidents:
        active = next((row for row in incidents.values() if row["status"] != "closed"
                       and row["evidence"].get("source") == "frozen_ddos_flow_model"
                       and row["evidence"].get("signal_profile") == "ddos_flow_summary"), None)
        seen = active.setdefault("window_ids", []) if active else []
        if event["window_id"] in seen:
            return "duplicate_suppressed"
        if active:
            active["occurrences"] = active.get("occurrences", 1) + 1
            active["last_seen"] = event["timestamp"]
            active["evidence"] = event
            seen.append(event["window_id"])
            del seen[:-512]
            result = "incident_updated"
        else:
            ident = uuid4().hex
            incidents[ident] = {"id": ident, "status": "open", "history": [],
                                "evidence": event, "occurrences": 1,
                                "last_seen": event["timestamp"], "window_ids": [event["window_id"]]}
            result = "incident_created"
        save_json(STATE, incidents)
        return result


def save_ddos_latest(path, decision):
    path = Path(path)
    with path.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        save_json(path, decision)


def event_record(route, result, model_version):
    return {"event": "detector_alert" if result["classification"] else "decision",
            "app_id": APP_ID, "environment": ENVIRONMENT, "route": route,
            "model_version": model_version, "categories": result["classification"],
            "finding_id": result.get("finding_id"), "rule_version": result.get("rule_version"),
            "enforcement_outcome": result["disposition"], **result}


class ScoringServer(HTTPServer):
    def handle_error(self, request, client_address):
        emit({"event": "detector_error", "app_id": APP_ID, "environment": ENVIRONMENT,
              "categories": [], "model_version": None, "finding_id": None,
              "rule_version": None, "enforcement_outcome": "forwarded"})


class ScoringHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def live_score(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 16384:
                raise ValueError("Invalid live score size")
            data = json.loads(self.rfile.read(length))
            profile = parse_config(json.dumps({"schema_version": 1, "profiles": [{
                "id": data["profile_id"], "route": data["path"], "field": data["field"],
                "detector": data["category"], "method": "GET", "input_type": "query", "max_bytes": 2048,
            }]}))[0]
            value = data["value"]
            if not isinstance(value, str) or len(value.encode("utf-8")) > 2048:
                raise ValueError("Invalid live query value")
            category = profile["detector"]
            target = profile["route"] + "?" + urlencode({profile["field"]: value})
            inputs = extract_value(profile, "GET", target, "", "")
        except (KeyError, TypeError, ValueError, ProfileError):
            self.send_response_only(400)
            self.end_headers()
            return
        detector = (self.server.cmdi_detector if category in ("os_command_injection", "path_traversal")
                    else self.server.detector)
        flag = False
        if not inputs["no_score"]:
            scored = detector.score({"method": "GET", "target": inputs["model_target"], "body": ""})
            flag = bool(scored["flags"][category])
        event = event_record(profile["route"], {
            "classification": [category] if flag else [], "disposition": "recommendation_only",
            "source": "live_proxy", "signal_profile": profile["id"], "signal_category": category,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }, detector.contract["model_version"])
        request_id = data.get("request_id")
        if isinstance(request_id, str) and re.fullmatch(r"[a-f0-9]{32}", request_id):
            event["request_id"] = request_id
        if flag:
            record_scored_incident(event)
        emit(event)
        self.send_response_only(403 if flag else 204)
        self.send_header("X-Purple-Model-Version", detector.contract["model_version"])
        self.end_headers()

    def do_POST(self):
        if self.path == "/live-score" and getattr(self.server, "live", False):
            self.live_score()
            return
        if self.path not in ("/app-event", "/score-input", "/offline-score-input", "/score-json",
                             "/score-profile", "/flow-summary"):
            self.send_response_only(404)
            self.end_headers()
            return
        stage = "request_validation"
        profile_id = None
        try:
            length = int(self.headers.get("Content-Length", "0"))
            max_length = (4096 if self.path == "/flow-summary" else
                          32768 if self.path == "/score-profile" else
                          16384 if self.path == "/score-json" else
                          4096 if self.path != "/app-event" else 2048)
            if not 0 < length <= max_length:
                raise ValueError("Invalid event size")
            body = self.rfile.read(length)
            signature = self.headers.get("X-Purple-Signature")
            if self.path == "/flow-summary":
                if self.server.ddos_flow_model is None:
                    self.send_response_only(404)
                    self.end_headers()
                    return
                from ddos_flow import validate_signed_summary

                latest_path = Path(os.environ.get("PURPLE_TEAM_DDOS_LATEST_PATH",
                                                 "/state/ddos-latest-decision.json"))
                model = self.server.ddos_flow_model
                save_ddos_latest(latest_path, {
                    "app_id": APP_ID, "environment": ENVIRONMENT,
                    "service_id": "capstone-ddos-recorder", "route": "/ddos-recorder/targeted",
                    "model_version": model.version, "model_sha256": model.model_sha256,
                    "config_sha256": model.config_sha256, "score": None,
                    "threshold": model.cutoff, "decision": "no_score",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
                event = validate_signed_summary(body, signature, self.server.ddos_hmac_secret,
                                                APP_ID, ENVIRONMENT)
                decision = model.score(event["summary"])
                record = {
                    "event": "detector_alert" if decision["alert"] else "decision",
                    "app_id": APP_ID, "environment": ENVIRONMENT, "service_id": event["service_id"],
                    "route": event["route"], "finding_id": "PT-DDOS-FLOW-001",
                    "categories": ["ddos_flow"] if decision["alert"] else [],
                    "source": "frozen_ddos_flow_model", "signal_profile": "ddos_flow_summary",
                    "model_version": decision["model_version"],
                    "model_sha256": decision["model_sha256"],
                    "config_sha256": decision["config_sha256"],
                    "score": round(decision["score"], 8), "threshold": decision["threshold"],
                    "disposition": "monitor_only", "enforcement_outcome": "forwarded",
                    "decision": "alert" if decision["alert"] else "benign",
                    "window_id": event["window_id"], "timestamp": event["issued_at"],
                    "feature_digest": decision["feature_digest"], "raw_summary_serialized": False,
                }
                incident_action = record_ddos_incident(record) if decision["alert"] else "not_required"
                latest = {key: record[key] for key in
                          ("app_id", "environment", "service_id", "route", "model_version",
                           "model_sha256", "config_sha256", "score", "threshold", "decision", "timestamp")}
                save_ddos_latest(latest_path, latest)
                record["incident_action"] = incident_action
                emit(record)
                payload = json.dumps({"decision": record["decision"], "score": record["score"],
                                      "threshold": record["threshold"],
                                      "model_version": record["model_version"],
                                      "incident_action": incident_action,
                                      "disposition": "monitor_only"}, separators=(",", ":")).encode()
                self.send_response_only(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path == "/score-profile":
                stage = "configured_input_validation"
                event, profile = validate_configured_input(
                    body, signature, self.server.app_event_secret, self.server.input_profiles)
                profile_id = profile["id"]
                stage = "configured_input_extraction"
                extracted = extract_value(profile, event["method"], event["target"],
                                          event["content_type"], event["body"])
                if extracted["no_score"]:
                    scores, flag, threshold, model_version = {}, False, None, None
                else:
                    stage = "configured_input_scoring"
                    category = profile["detector"]
                    adapter = (self.server.cmdi_detector if category in
                               ("os_command_injection", "path_traversal") else self.server.detector)
                    scored = adapter.score({
                        "method": event["method"], "target": extracted["model_target"],
                        "body": extracted["model_body"],
                    })
                    scores = {category: scored["scores"][category]}
                    flag = scored["flags"][category]
                    threshold = adapter.contract["thresholds"][category]
                    model_version = adapter.contract["model_version"]
                category = profile["detector"]
                finding_id = {"sqli": "PT-SQLI-001", "xss": "PT-XSS-001",
                              "os_command_injection": "PT-OS-COMMAND-INJECTION-001",
                              "path_traversal": "PT-PATH-TRAVERSAL-001"}[category]
                result = {"classification": [category] if flag else [],
                          "disposition": "monitor_only", "source": "signed_app_input",
                          "reason": extracted["reason"], "scores": scores,
                          "finding_id": finding_id, "threshold": threshold,
                          "input_type": profile["input_type"],
                          "input_bytes": extracted["input_bytes"],
                          "input_truncated": extracted["truncated"],
                          "models_scored": int(not extracted["no_score"]),
                          "raw_values_serialized": False}
                record = event_record(profile["route"], result, model_version)
                record.update({"input_profile": profile["id"], "signal_profile": profile["id"],
                               "signal_category": category,
                               "source_revision": event["source_revision"],
                               "timestamp": event["timestamp"],
                               "correlation_id": event["correlation_id"]})
                if record["classification"]:
                    record_scored_incident(record)
                emit(record)
                self.send_response_only(204)
                self.end_headers()
                return
            if self.path == "/score-json":
                event = validate_wordpress_input(body, signature, self.server.app_event_secret)
                router = getattr(self.server, "sqli_router", None)
                if router is None:
                    raise ValueError("Frozen SQLi router is not available")
                # The JSON scorer needs the original body. The alternate scorer reads it as a Latin-1 HTTP header value.
                model_b_input = event["body"].encode("utf-8").decode("latin-1")
                scored, metadata = router.score("wordpress_json_title", event["method"],
                                                event["target"], event["body"], model_b_input)
                result = {"classification": ["sqli"] if scored["flags"].get("sqli") else [],
                          "disposition": "monitor_only", "source": "offline_model",
                          "reason": "no_score" if metadata.get("selected_model") is None else "model_score",
                          "scores": scored["scores"], "finding_id": "PT-SQLI-001", **metadata}
                record = event_record("/wp-json/wp/v2/posts", result, metadata.get("model_version"))
                record.update({"signal_profile": "wordpress_json_title", "signal_category": "sqli",
                               "source_revision": event["source_revision"], "timestamp": event["timestamp"],
                               "correlation_id": event["correlation_id"],
                               "target_utf8_bytes": len(event["target"].encode("utf-8")),
                               "body_utf8_bytes": len(event["body"].encode("utf-8"))})
                if record["classification"]:
                    record_scored_incident(record)
                emit(record)
                self.send_response_only(204)
                self.end_headers()
                return
            if self.path in ("/score-input", "/offline-score-input"):
                event = validate_score_input(body, signature, self.server.app_event_secret)
                category, route, finding_id, _target_path = SCORE_INPUT_PROFILES[event["input_profile"]]
                candidate = getattr(self.server, "xss_candidate", None)
                router = getattr(self.server, "sqli_router", None)
                if event["input_profile"] == "xss_search" and candidate is not None:
                    decision = candidate.score("GET", event["target"])
                    scored = {"scores": {"sqli": 0.0, "xss": decision["score"]},
                              "flags": {"sqli": False, "xss": decision["flag"]}}
                    model_version = candidate.version
                    source = "approved_offline_fixture" if self.path == "/offline-score-input" else "signed_app_input"
                    reason = "no_score" if decision["no_score"] else "model_score"
                    result = {"classification": ["xss"] if decision["flag"] else [],
                              "disposition": "monitor_only", "source": source, "reason": reason,
                              "scores": scored["scores"], "threshold": decision["threshold"],
                              "model_fingerprint": candidate.fingerprint, "finding_id": finding_id}
                elif event["input_profile"] == "sqli_search" and router is not None:
                    try:
                        values = [value for name, value in parse_qsl(
                            urlsplit(event["target"]).query, keep_blank_values=True,
                            strict_parsing=True, max_num_fields=2) if name == "q"]
                    except ValueError as error:
                        raise ValueError("Invalid SQLi search value") from error
                    raw_input = values[0] if len(values) == 1 else ""
                    scored, router_meta = router.score(
                        "juice_shop_query", "GET", event["target"], "", raw_input)
                    model_version = router_meta.get("model_version")
                    source = "approved_offline_fixture" if self.path == "/offline-score-input" else "signed_app_input"
                    result = {"classification": ["sqli"] if scored["flags"].get("sqli") else [],
                              "disposition": "monitor_only", "source": source,
                              "reason": "no_score" if router_meta.get("selected_model") is None else "model_score",
                              "scores": scored["scores"], "finding_id": finding_id, **router_meta}
                else:
                    scored = self.server.detector.score({"method": "GET", "target": event["target"], "body": ""})
                    model_version = self.server.detector.contract["model_version"]
                    result = {"classification": [category] if scored["flags"].get(category) else [],
                              "disposition": "monitor_only", "source": "signed_app_input", "reason": "model_score",
                              "scores": scored["scores"]}
                record = event_record(route, result, model_version)
                record.update({"signal_profile": event["input_profile"], "signal_category": category,
                               "source_revision": event["source_revision"], "timestamp": event["timestamp"],
                               "correlation_id": event["correlation_id"],
                               "target_utf8_bytes": len(event["target"].encode("utf-8"))})
                if event["input_profile"] == "xss_search" and candidate is not None:
                    record.update({"threshold": decision["threshold"],
                                   "model_fingerprint": candidate.fingerprint,
                                   "model_sha256": "700aec00d810ccdc9b6e7790566d91076c161ced1715033c088af244dcb31ef5",
                                   "vectorizer_sha256": "ef172c210a8bd8b178c7c90342565edeaa9462a9682bf92ea2e12d32822ba7ed"})
                if record["classification"]:
                    record_scored_incident(record)
                emit(record)
                self.send_response_only(204)
                self.end_headers()
                return
            event = validate_app_event(body, signature, self.server.app_event_secret)
        except PermissionError as error:
            if self.path == "/score-profile":
                emit({"event": "configured_input_rejected", "profile_id": profile_id,
                      "stage": stage, "error_type": type(error).__name__})
            self.send_response_only(403)
            self.end_headers()
            return
        except (ValueError, TypeError, KeyError, json.JSONDecodeError, UnicodeDecodeError) as error:
            if self.path == "/score-profile":
                emit({"event": "configured_input_rejected", "profile_id": profile_id,
                      "stage": stage, "error_type": type(error).__name__})
            self.send_response_only(400)
            self.end_headers()
            return
        record = {"event": "detector_alert", "app_id": APP_ID, "environment": ENVIRONMENT,
                  "route": event["route"], "model_version": None, "categories": [event["category"]],
                  "finding_id": event["finding_id"], "rule_version": event["rule_version"],
                  "enforcement_outcome": "app_denied",
                  "source": "trusted_app_event", "reason": "application_policy_denied",
                  "operation": event["operation"], "source_revision": event["source_revision"],
                  "gate_mode": "ids", "timestamp": event["timestamp"]}
        record_app_incident(record)
        emit(record)
        self.send_response_only(204)
        self.end_headers()

    def do_GET(self):
        if self.path == "/ready":
            self.send_response_only(204)
            self.end_headers()
            return
        route = self.headers.get("X-Purple-Route")
        if self.path != "/score" or route not in self.server.routes:
            self.send_response_only(404)
            self.end_headers()
            return
        detector = self.server.detector
        scored = detector.score({"method": "GET", "target": route, "body": ""})
        inert = getattr(self.server, "inert", False) and route == self.server.inert_route
        result = {"classification": ["sqli"] if inert else
                  [family for family, flag in scored["flags"].items() if flag],
                  "disposition": "monitor_only", "source": "inert_test" if inert else "offline_model"}
        model_version = detector.contract["model_version"]
        event = event_record(route, result, model_version)
        request_id = self.headers.get("X-Purple-Request-ID", "")
        if re.fullmatch(r"[0-9a-f]{32}", request_id):
            event["request_id"] = request_id
        if result["classification"]:
            with incident_store() as incidents:
                if not any(row["evidence"] == event and row["status"] != "closed"
                           for row in incidents.values()):
                    ident = uuid4().hex
                    incidents[ident] = {"id": ident, "status": "open", "history": [], "evidence": event}
                    save_json(STATE, incidents)
        emit(event)
        self.send_response_only(403 if result["disposition"] == "blocked" else 204)
        self.end_headers()


def main(command, args):
    if command in ("serve", "serve-configured-profiles", "serve-ddos-lab", "serve-inert", "serve-live") and not args:
        with threadpool_limits(limits=1):
            profiles = []
            detector = None
            cmdi_detector = None
            if command != "serve-ddos-lab":
                detector, _ = load_detector()
            if command == "serve-live":
                cmdi_detector = load_cmdi_detector()
            if command == "serve-configured-profiles":
                profile_path = Path(os.environ.get("PURPLE_TEAM_INPUT_PROFILES", "/input-profiles.json"))
                profiles = parse_config(profile_path.read_text(encoding="utf-8"))
                if any(row["detector"] in ("os_command_injection", "path_traversal") for row in profiles):
                    cmdi_detector = load_cmdi_detector()
                emit({"event": "configured_input_profiles_ready",
                      "config_sha256": hashlib.sha256(profile_path.read_bytes()).hexdigest(),
                      "profiles": [{key: row[key] for key in
                                    ("id", "method", "route", "field", "input_type", "detector", "max_bytes")}
                                   for row in profiles],
                      "raw_values_logged": False,
                      "http_model_version": detector.contract["model_version"],
                      "cmdi_model_version": cmdi_detector.contract["model_version"] if cmdi_detector else None})
            with ScoringServer(("0.0.0.0", 9000), ScoringHandler) as server:
                server.detector = detector
                server.cmdi_detector = cmdi_detector
                server.app_event_secret = os.environ.get("PURPLE_TEAM_APP_EVENT_SECRET", "")
                server.input_profiles = profiles if command == "serve-configured-profiles" else []
                server.ddos_flow_model = None
                if command == "serve-ddos-lab":
                    from ddos_flow import FrozenDdosModel
                    server.ddos_flow_model = FrozenDdosModel(
                        os.environ.get("PURPLE_TEAM_DDOS_BUNDLE", "/ddos"))
                server.ddos_hmac_secret = os.environ.get("PURPLE_TEAM_DDOS_HMAC_SECRET", "").encode("utf-8")
                server.inert = command == "serve-inert"
                server.live = command == "serve-live"
                server.routes = configured_routes()
                server.inert_route = os.environ.get("PURPLE_TEAM_IDS_INERT_ROUTE") or "/rest/products/search"
                if server.inert and server.inert_route not in server.routes:
                    raise ValueError("The controlled IDS route must be allowlisted")
                server.serve_forever()
        return
    with incident_store() as incidents:
        if command == "list" and not args:
            print(json.dumps(list(incidents.values()), sort_keys=True))
        elif command in RESPONSE and len(args) == 1 and args[0] in incidents:
            incident = incidents[args[0]]
            advance_incident(incident, command)
            save_json(STATE, incidents)
            print(json.dumps(incident, sort_keys=True))
        else:
            raise ValueError("Use list, or acknowledge, investigate, document, close with an incident ID")


if __name__ == "__main__":
    try:
        main(sys.argv[1], sys.argv[2:])
    except ValueError as error:
        sys.exit(str(error))
