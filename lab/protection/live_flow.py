"""Score signed summaries from the app owner's trusted flow collector."""

from datetime import datetime
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path

from ddos_flow import FrozenDdosModel, validate_signed_summary
from runtime import save_json
from threadpoolctl import threadpool_limits


CONTROL = Path("/control/state.json")
KEY = Path("/run/purple/telemetry.key")
LATEST = Path("/state/latest.json")


def score_window(state, body, signature, secret, model, previous, now=None):
    profile = state["config"]["ddos"]
    if len(secret) < 32 or sha256(secret).hexdigest() != profile["telemetry_key_sha256"]:
        raise PermissionError("The telemetry key does not match the approved routing record")
    if model.version != state["model_versions"]["ddos"]:
        raise ValueError("The loaded flow model does not match the approved routing record")
    binding = {"policy_sha256": state["config_sha256"], "image_id": state["observed"]["image_id"]}
    event = validate_signed_summary(
        body, signature, secret, state["config"]["app_id"], "live", now,
        service_id=profile["service_id"], route=profile["path"], binding=binding,
    )
    issued_at = datetime.fromisoformat(event["issued_at"].replace("Z", "+00:00")).timestamp()
    if (previous and all(previous[field] == value for field, value in binding.items())
            and (issued_at <= previous["issued_at"] or event["window_id"] == previous["window_id"])):
        raise ValueError("Duplicate or out-of-order flow window")
    scored = model.score(event["summary"])
    return binding | {
        "window_id": event["window_id"], "issued_at": issued_at, "model_version": model.version,
        "decision": "alert" if scored["alert"] else "benign",
    }


class FlowReceiver(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(2)
        super().setup()

    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.send_response_only(204 if self.path == "/ready" else 404)
        self.end_headers()

    def do_POST(self):
        if self.path != "/flow-summary":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError("Invalid flow summary length")
            state = json.loads(CONTROL.read_bytes())
            previous = json.loads(LATEST.read_bytes()) if LATEST.exists() else None
            result = score_window(state, self.rfile.read(length), self.headers.get("X-Purple-Signature"),
                                  self.server.telemetry_key, self.server.model, previous)
            save_json(LATEST, result)
        except PermissionError:
            self.send_error(403, "Flow summary is unauthorized")
            return
        except (KeyError, TypeError, ValueError, OverflowError):
            self.send_error(400, "Flow summary or routing scope is invalid")
            return
        except OSError:
            self.send_error(503, "Flow receiver state is unavailable")
            return
        print(json.dumps(result))
        self.send_response_only(204)
        self.end_headers()


def main():
    key = KEY.read_bytes()
    state = json.loads(CONTROL.read_bytes())
    if len(key) < 32 or sha256(key).hexdigest() != state["config"]["ddos"]["telemetry_key_sha256"]:
        raise ValueError("Use the telemetry key approved in routing.json")
    with threadpool_limits(limits=1), HTTPServer(("0.0.0.0", 9000), FlowReceiver) as server:
        server.telemetry_key = key
        server.model = FrozenDdosModel("/catalog/models/flow/synthetic-ddos")
        if server.model.version != state["model_versions"]["ddos"]:
            raise ValueError("The loaded flow model does not match the approved routing record")
        server.serve_forever()


if __name__ == "__main__":
    main()
