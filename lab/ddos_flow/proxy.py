"""Fixed-route loopback proxy; default and failure behavior is monitor-only forwarding."""

import hashlib
import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

from gate_operator import APPROVAL_ID, APPROVED_CONFIG_SHA256, runtime_entry


GATE_STATE = Path(os.environ.get("PURPLE_TEAM_DDOS_GATE_STATE", "/gate/active.json"))
LATEST = Path(os.environ.get("PURPLE_TEAM_DDOS_LATEST_PATH", "/state/ddos-latest-decision.json"))
FROZEN = Path(os.environ.get("PURPLE_TEAM_DDOS_BUNDLE", "/ddos"))
SERVICE_ID = "capstone-ddos-recorder"
TARGET = "/ddos-recorder/targeted"
ROUTES = {TARGET: "/record/targeted", "/ddos-recorder/control": "/record/control",
          "/ddos-recorder/below-threshold": "/record/below-threshold"}


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def gate_decision(method, path, gate, latest, monitor_ready, now=None):
    if method != "GET" or path != TARGET or not monitor_ready:
        return False, "control_or_monitor_unavailable"
    if not isinstance(gate, dict) or gate.get("mode") != "active":
        return False, "monitor_mode"
    try:
        expires = datetime.fromisoformat(gate["expires_at"].replace("Z", "+00:00"))
        current = now or datetime.now(timezone.utc)
        if expires.tzinfo is None or expires <= current:
            return False, "expired"
        config_bytes = (FROZEN / "config.json").read_bytes()
        config_sha256 = hashlib.sha256(config_bytes).hexdigest()
        config = json.loads(config_bytes)
        frozen = runtime_entry()
        if not isinstance(latest, dict):
            return False, "decision_or_scope_ineligible"
        issued = datetime.fromisoformat(latest["timestamp"].replace("Z", "+00:00"))
        if (not config or not frozen
                or gate.get("service_id") != SERVICE_ID or gate.get("route") != TARGET
                or gate.get("method") != "GET" or gate.get("approval_id") != APPROVAL_ID
                or APPROVED_CONFIG_SHA256 != config_sha256
                or frozen.get("config_sha256") != config_sha256
                or gate.get("config_sha256") != config_sha256
                or latest.get("config_sha256") != config_sha256
                or gate.get("model_sha256") != frozen.get("model_sha256")
                or gate.get("expiry_seconds") != 600
                or gate.get("threshold") != config.get("model_cutoff")
                or latest.get("service_id") != SERVICE_ID or latest.get("route") != TARGET
                or latest.get("decision") != "alert"
                or latest.get("model_version") != frozen.get("model_version")
                or latest.get("model_sha256") != frozen.get("model_sha256")
                or latest.get("threshold") != config.get("model_cutoff")
                or issued.tzinfo is None or (current - issued.astimezone(timezone.utc)).total_seconds() > 60
                or (current - issued.astimezone(timezone.utc)).total_seconds() < -5):
            return False, "decision_or_scope_ineligible"
    except (OSError, KeyError, AttributeError, TypeError, ValueError):
        return False, "decision_or_scope_ineligible"
    return True, "catalog_alert"


def monitor_ready():
    try:
        with urlopen("http://monitor:9000/ready", timeout=.2) as response:
            return response.status == 204
    except (OSError, URLError):
        return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body):
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/ready":
            self.reply(204, {})
            return
        if self.path == "/__snapshot":
            upstream = "http://recorder:8000/snapshot"
        else:
            path = ROUTES.get(self.path)
            if path is None:
                self.reply(404, {"forwarded": False})
                return
            blocked, reason = gate_decision("GET", self.path, read_json(GATE_STATE),
                                            read_json(LATEST), monitor_ready())
            if blocked:
                self.reply(403, {"forwarded": False, "reason": reason})
                return
            upstream = f"http://recorder:8000{path}"
        try:
            with urlopen(upstream, timeout=1) as response:
                body = json.loads(response.read(4096))
                self.reply(response.status, body)
        except (OSError, URLError, json.JSONDecodeError):
            self.reply(503, {"forwarded": False})


if __name__ == "__main__":
    with ThreadingHTTPServer(("0.0.0.0", 8000), Handler) as server:
        server.serve_forever()
