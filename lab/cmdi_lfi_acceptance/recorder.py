"""Disposable recorder that stores redacted gate provenance only."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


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
        if self.path == "/health":
            self.reply(200, {"ready": True})
        elif self.path == "/snapshot":
            self.reply(200, self.server.snapshot)
        else:
            self.reply(404, {})

    def do_POST(self):
        parts = self.path.split("/")
        if len(parts) != 4 or parts[1] != "record" or parts[2] not in ("cmdi", "path") or parts[3] not in ("eligible", "benign"):
            self.reply(404, {})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError("Invalid event size")
            record = json.loads(self.rfile.read(length))
            if (not isinstance(record, dict) or "target" in record or "body" in record
                    or record.get("stimulus") != parts[3]
                    or record.get("finding_id") != ("PT-OS-COMMAND-INJECTION-001" if parts[2] == "cmdi"
                                                       else "PT-PATH-TRAVERSAL-001")):
                raise ValueError("Invalid recorder event")
        except (ValueError, json.JSONDecodeError):
            self.reply(400, {})
            return
        self.server.snapshot[parts[2]]["recorder_calls"] += 1
        self.server.snapshot[parts[2]]["last_event"] = record
        if record.get("disposition") == "monitor_only":
            self.server.snapshot[parts[2]]["incidents"] += 1
        self.reply(200, {"recorded": True})


if __name__ == "__main__":
    snapshot = {alias: {"recorder_calls": 0, "incidents": 0, "last_event": None}
                for alias in ("cmdi", "path")}
    with ThreadingHTTPServer(("0.0.0.0", 8000), Handler) as server:
        server.snapshot = snapshot
        server.serve_forever()
