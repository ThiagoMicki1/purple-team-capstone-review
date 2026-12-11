"""Send benign configured-form controls through the isolated onboarding proxy."""

import http.client
import json
import os
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlencode


config = json.loads(Path("/profile/input-profiles.json").read_text(encoding="utf-8"))
profiles = [row for row in config["profiles"] if row["input_type"] == "form"]
assert len(profiles) == 1, "The shared reference check expects one form profile"
profile = profiles[0]
assert profile["method"] == "POST"


def send(name, value=None, content_type="application/x-www-form-urlencoded", headers=None):
    body = None if value is None else urlencode({"q": value}).encode()
    if name == "repeated":
        body = b"q=first+ordinary+value&q=second+ordinary+value"
    if name == "unsupported_content_type":
        body = b'{"q":"ordinary JSON control"}'
    with closing(http.client.HTTPConnection("purple-proxy", 80, timeout=5)) as connection:
        connection.request("POST", profile["route"], body, {
            "Content-Type": content_type, **(headers or {})})
        response = connection.getresponse()
        response.read()
        return {"case": name, "http_status": response.status,
                "correlation_id": response.getheader("X-Purple-Correlation-ID"),
                "scorer_status": response.getheader("X-Purple-IDS-Status")}


deadline = time.monotonic() + 60
while True:
    try:
        with closing(http.client.HTTPConnection("purple-proxy", 80, timeout=2)) as connection:
            connection.request("GET", os.environ["PURPLE_TEAM_HEALTH_PATH"])
            response = connection.getresponse()
            response.read()
        if response.status < 500:
            break
    except OSError:
        pass
    if time.monotonic() >= deadline:
        raise AssertionError("App did not become ready through the proxy")
    time.sleep(.5)

cases = [
    send("ordinary", "ordinary catalog search"),
    send("apostrophe", "O'Brien catalog"),
    send("unicode", "café crème"),
    send("technical", "C++ and UTF-8 reference"),
    send("long", "ordinary " * 300),
    send("unicode_long", "é" * 1100),
    send("empty", ""),
    send("missing"),
    send("repeated", "ignored"),
    send("unsupported_content_type", content_type="application/json"),
    send("client_metadata_ignored", "ordinary metadata control",
         headers={"X-Purple-Input-Profile": "unsupported", "X-Purple-Detector": "xss"}),
]
with closing(http.client.HTTPConnection("purple-proxy", 80, timeout=5)) as connection:
    connection.request("GET", os.environ["PURPLE_TEAM_HEALTH_PATH"])
    response = connection.getresponse()
    response.read()
    outside = {"case": "out_of_scope_health", "http_status": response.status,
               "correlation_id": response.getheader("X-Purple-Correlation-ID"),
               "scorer_status": response.getheader("X-Purple-IDS-Status")}
cases.append(outside)

expected_cases = {"ordinary", "apostrophe", "unicode", "technical", "long", "unicode_long", "empty", "missing",
                  "repeated", "unsupported_content_type", "client_metadata_ignored", "out_of_scope_health"}
passed = ({row["case"] for row in cases} == expected_cases
          and all(row["http_status"] == 200 for row in cases)
          and all(row["correlation_id"] for row in cases if row["case"] != "out_of_scope_health")
          and all(row["scorer_status"] == "204" for row in cases if row["case"] != "out_of_scope_health")
          and outside["correlation_id"] is None)
print(json.dumps({"status": "PASS" if passed else "FAIL", "profile_id": profile["id"], "cases": cases,
                  "raw_values_written": False}, sort_keys=True))
assert passed, "A benign input case did not return the app response or an app-generated correlation ID"
