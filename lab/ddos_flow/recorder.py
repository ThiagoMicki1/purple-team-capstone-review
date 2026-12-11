"""Low-volume loopback recorder for the isolated DDoS gate demonstration."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


ROUTES = {"/record/targeted": "targeted", "/record/control": "control",
          "/record/below-threshold": "below_threshold"}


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
        if self.path == "/health":
            self.reply(200, {"ready": True})
            return
        if self.path == "/snapshot":
            self.reply(200, self.server.snapshot)
            return
        route = ROUTES.get(self.path)
        if route is None:
            self.reply(404, {"recorded": False})
            return
        self.server.snapshot[route] += 1
        self.reply(200, {"recorded": True, "route": route})


if __name__ == "__main__":
    with ThreadingHTTPServer(("0.0.0.0", 8000), Handler) as server:
        server.snapshot = {"targeted": 0, "control": 0, "below_threshold": 0}
        server.serve_forever()
