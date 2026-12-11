"""Send one pinned offline SQLi fixture to the local scorer for a profile check."""

import argparse
import hashlib
import hmac
import json
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from uuid import uuid4


FIXTURE_SHA256 = "824a362b55d17e550c2f0b2c7e503861b45c9296fa805d97d1ab9a0ae546988d"
FIXTURE_BYTES = 26


def fixture_value(path):
    fixture = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(fixture, dict) or set(fixture) != {"value"} or not isinstance(fixture["value"], str):
        raise ValueError("Invalid approved fixture")
    value = fixture["value"]
    raw = value.encode("utf-8")
    value_sha256 = hashlib.sha256(raw).hexdigest()
    if value_sha256 != FIXTURE_SHA256 or len(raw) != FIXTURE_BYTES:
        raise ValueError("Fixture identity mismatch")
    return value, {"value_sha256": value_sha256, "value_bytes": len(raw)}


def profile_request(profile, value, app_id, environment, source_revision, secret):
    request_id = uuid4().hex
    if profile == "vampi":
        target = "/users/v1/" + quote(value, safe="")
        headers = {"X-Purple-Route": "/users/v1/",
                   "X-Purple-Input-Profile": "vampi_username_path",
                   "X-Purple-Request-Method": "GET",
                   "X-Purple-Request-Target": target,
                   "X-Purple-Request-ID": request_id}
        return "GET", "/score", None, headers, {"request_id": request_id}
    if profile == "wordpress":
        correlation_id = request_id
        body = json.dumps({"title": value}, ensure_ascii=False, separators=(",", ":"))
        event = {"app_id": app_id, "environment": environment,
                 "input_profile": "wordpress_json_title", "correlation_id": correlation_id,
                 "method": "POST", "target": "/wp-json/wp/v2/posts", "body": body,
                 "source_revision": source_revision,
                 "timestamp": datetime.now(timezone.utc).isoformat()}
        payload = json.dumps(event, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        headers = {"Content-Type": "application/json", "X-Purple-Signature": signature}
        return "POST", "/score-json", payload, headers, {"correlation_id": correlation_id}
    raise ValueError("Unsupported profile")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("vampi", "wordpress"), required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    args = parser.parse_args()
    value, metadata = fixture_value(args.fixture)
    request_method, request_path, body, headers, correlation = profile_request(
        args.profile, value, os.environ.get("PURPLE_TEAM_APP_ID", ""),
        os.environ.get("PURPLE_TEAM_ENVIRONMENT", ""),
        os.environ.get("PURPLE_TEAM_SOURCE_REVISION", ""),
        os.environ.get("PURPLE_TEAM_APP_EVENT_SECRET", ""))
    if args.profile == "wordpress" and (len(os.environ.get("PURPLE_TEAM_APP_EVENT_SECRET", "")) < 32
                                        or not os.environ.get("PURPLE_TEAM_SOURCE_REVISION")):
        raise ValueError("WordPress offline event signing is not configured")
    request = urllib.request.Request("http://127.0.0.1:9000" + request_path,
                                     data=body, headers=headers, method=request_method)
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.status != 204:
            raise ValueError("The isolated scorer did not accept the fixture")
    print(json.dumps({"status": "PASS_SUBMITTED_TO_ISOLATED_SCORER", "profile": args.profile,
                      **metadata, **correlation}, sort_keys=True))


if __name__ == "__main__":
    main()
