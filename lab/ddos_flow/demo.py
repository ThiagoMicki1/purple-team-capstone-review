"""Submit one hand-authored benign flow summary to the loopback IDS lab."""

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import sys
from urllib.request import Request, urlopen
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lab" / "protection"))
from ddos_flow import FrozenDdosModel, sign_summary


SUMMARY = {
    "packets_per_second": 100.0, "bytes_per_second": 50000.0,
    "flows_per_window": 20, "distinct_source_count_bucket": 3,
    "syn_fraction": 0.2, "udp_fraction": 0.1, "icmp_fraction": 0.0,
    "mean_flow_duration_ms": 400.0, "bytes_per_packet": 100.0,
}


def run(url="http://127.0.0.1:9001/flow-summary"):
    secret = os.environ.get("PURPLE_TEAM_DDOS_HMAC_SECRET", "").encode("utf-8")
    if len(secret) < 32:
        raise ValueError("Set a fresh per-run PURPLE_TEAM_DDOS_HMAC_SECRET")
    decision = FrozenDdosModel(os.environ.get("PURPLE_TEAM_DDOS_BUNDLE", "/ddos")).score(SUMMARY)
    if decision["alert"]:
        raise ValueError("The benign control unexpectedly crossed the alert threshold")
    event = {"schema_version": 1, "app_id": "capstone-ddos-recorder",
             "environment": "isolated-ddos-lab", "service_id": "capstone-ddos-recorder",
             "route": "/ddos-recorder/targeted", "window_id": uuid4().hex,
             "issued_at": datetime.now(timezone.utc).isoformat(),
             "window_seconds": 10, "summary": SUMMARY}
    body, signature = sign_summary(event, secret)
    request = Request(url, data=body,
                      headers={"Content-Type": "application/json", "X-Purple-Signature": signature},
                      method="POST")
    with urlopen(request, timeout=3) as response:
        result = json.loads(response.read(4096))
    output = {"http_status": response.status, "decision": result["decision"],
              "incident_action": result["incident_action"], "model_version": result["model_version"],
              "disposition": result["disposition"], "input_values_serialized": False}
    print(json.dumps(output, sort_keys=True))
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:9001/flow-summary",
                        help="Address of the isolated flow monitor")
    run(parser.parse_args().url)
