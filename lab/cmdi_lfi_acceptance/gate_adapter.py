"""Serve signed decisions to the local recorder-only proxy; default mode is monitoring."""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

from trust import FINDINGS, evaluate


CONTROL = Path(os.environ.get("CMDI_LFI_CONTROL_DIR", "/control"))
MODES = {
    "cmdi": os.environ.get("CMDI_LFI_CMDI_MODE", "monitor"),
    "path": os.environ.get("CMDI_LFI_PATH_MODE", "monitor"),
}
if any(mode not in ("monitor", "active") for mode in MODES.values()):
    raise ValueError("Recorder gate mode must be monitor or active")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body):
        content = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        if self.path == "/ready":
            self.reply(204, {})
            return
        if self.path == "/modes":
            self.reply(200, MODES)
            return
        parts = self.path.split("/")
        if len(parts) != 4 or parts[1] != "decision" or parts[2] not in FINDINGS or parts[3] not in ("eligible", "benign"):
            self.reply(404, {})
            return
        alias, stimulus = parts[2], parts[3]
        mode = MODES[alias]
        try:
            envelope = json.loads((CONTROL / "decisions" / alias / f"{stimulus}.json").read_text(encoding="utf-8"))
            secret = bytes.fromhex((CONTROL / "secret").read_text(encoding="ascii").strip())
            result = evaluate(envelope, secret, alias, mode)
        except (OSError, ValueError, json.JSONDecodeError):
            result = evaluate({}, b"", alias, mode)
        record = result["record"]
        record.setdefault("stimulus", stimulus)
        if result["block"]:
            status = 403
        else:
            try:
                request = Request(
                    f"http://recorder:8000/record/{alias}/{stimulus}",
                    data=json.dumps(record, separators=(",", ":")).encode("utf-8"),
                    headers={"Content-Type": "application/json"}, method="POST",
                )
                with urlopen(request, timeout=1) as response:
                    status = response.status
            except (OSError, URLError):
                status = 503
        print(json.dumps({"finding_id": result["finding_id"], "mode": mode,
                          "decision": result["record"]["disposition"],
                          "model_version": record.get("model_version"),
                          "score": record.get("score"), "input_sha256": record.get("input_sha256")},
                         separators=(",", ":")), flush=True)
        self.reply(status, {"finding_id": result["finding_id"],
                            "disposition": result["record"]["disposition"]})


if __name__ == "__main__":
    with ThreadingHTTPServer(("0.0.0.0", 8000), Handler) as server:
        server.serve_forever()
