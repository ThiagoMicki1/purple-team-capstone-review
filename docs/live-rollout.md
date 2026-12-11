# Live IDS and temporary gates

Start after your app passes the [isolated checks](local-setup.md). Run the proxy on the same Docker host as your existing HTTPS entry point. It listens on the host's loopback interface. This setup supports one Compose app, and one dedicated internal network for the app. It supports SQL injection, XSS, command injection, and path traversal. For each exact GET path you enroll, choose one query field for the detector to score. The proxy passes other requests straight to the app with their method, URL, and body intact.

For DDoS, follow the [separate flow receiver and approval steps](live-ddos.md).

Use the [approval examples](approval-records.md) when preparing a block or retiring one.

## Prepare the origin and approve routing

1. Keep the app on its normal dependency networks. Connect its app service to a dedicated Docker bridge created with `docker network create --internal purpleteam-origin`. Add it as an external network in the app's Compose configuration and assign the app service the alias `purple-origin`. Remove app port publication from the approved deployment configuration. Keep TLS and the external hostname on the existing ingress.
2. Build the app from the reviewed commit. Set the OCI image label `org.opencontainers.image.revision` to the full Git commit and record the approved image ID. Note the stable container name and the health path you already use. The tool checks that the app runs on the approved internal network, that its alias is unique there, and that it publishes no ports. Review any other ways to reach the app in your deployment.
3. Ask the verifier to generate a random key of at least 32 bytes and share it privately with the authorized operator. Put its SHA-256 hash in the routing file. Keep the key and evidence in a folder outside the clone and the proxy's mounted state folder.

If the ingress currently uses the app's published port, agree on a fallback that still works after that port is removed, or schedule an owner-approved interruption. The app must be running without published ports before `rollout configure` will accept it.

Create a routing record such as `routing.json`. Replace the example app identity, paths, fields, and limits with the values reviewed by the owner. The example enrolls four HTTP profiles and uses the bundled DDoS collector. Choose one detector and query field per exact GET route. Remove entries that have no matching route on your app. Omit `collector` if you use a trusted external feed, or omit `ddos` if you're setting up only the HTTP profiles. Use the isolated lab to check other kinds of inputs. [DDoS requirements](live-ddos.md#what-you-need-to-provide)

```json
{
  "app_id": "my-app",
  "origin_container": "myapp-web-1",
  "origin_network": "purpleteam-origin",
  "origin_port": 3000,
  "evidence_key_sha256": "<SHA-256 of the trusted verifier key>",
  "routes": [
    {"id": "product-search", "path": "/search", "field": "q", "category": "sqli", "max_bytes": 256},
    {"id": "preview-title", "path": "/preview", "field": "title", "category": "xss", "max_bytes": 256},
    {"id": "job-lookup", "path": "/jobs/lookup", "field": "name", "category": "os_command_injection", "max_bytes": 128},
    {"id": "download-file", "path": "/downloads", "field": "file", "category": "path_traversal", "max_bytes": 128}
  ],
  "ddos": {
    "path": "/catalog",
    "service_id": "store-ingress-flow",
    "telemetry_key_sha256": "<SHA-256 of the separate telemetry key>",
    "requests_per_second": 50,
    "collector": {"interface": "eth0", "destination_ipv4": "192.0.2.80"}
  }
}
```

Give the owner the configuration and its SHA-256 hash to review. On the Docker host, choose a state directory outside both repositories. Let the operator write there and let the NGINX worker read it. Run these commands from the kit root with the approved settings. If your routing includes DDoS, run the steps through the environment exports, then use the `live` helper and startup commands from the DDoS guide. That helper includes the flow receiver and, when applicable, the collector. [DDoS Compose startup](live-ddos.md#approve-and-start-monitoring)

```bash
kit="$PWD"
state="/opt/purpleteam/my-app"
mkdir -p "$state"
rollout() { python -B "$kit/scripts/live_rollout.py" --state-dir "$state" "$@"; }
rollout configure --config /path/to/routing.json \
  --owner owner-id --approved-sha256 APPROVED_ROUTING_SHA256

docker build --no-cache --platform linux/amd64 -t purpleteam-live:local "$kit"
export PURPLE_TEAM_LIVE_IMAGE="$(docker image inspect --format '{{.Id}}' purpleteam-live:local)"
export PURPLE_LIVE_STATE_DIR="$state"
export PURPLE_APP_ID=my-app PURPLE_ORIGIN_NETWORK=purpleteam-origin PURPLE_ORIGIN_PORT=3000
export PURPLE_INGRESS_PORT=8090
live() { docker compose -p my-app-purple -f "$kit/lab/live/compose.yaml" "$@"; }
live config --quiet
live build --no-cache proxy
live up -d --wait
curl --fail --silent http://127.0.0.1:8090/health
```

To add routes to an existing installation, save the current records and prepare a new state directory. Review and approve its full routing file during your deployment window, then pilot the new profiles before enabling their gates. Existing SQLi/XSS installations can keep their current configuration until you change their routes.

The builds apply current Alpine updates to the pinned base images. Record and scan the images you built before the pilot. Check health, the monitored routes, and the approved fallback before pointing the HTTPS entry point at the loopback proxy. Set the approved app hostname at the entry point and overwrite forwarding headers sent by the client.

Measure the baseline, then observe ordinary authorized traffic during the approved pilot. Record what ran and how many requests it included. Compare latency, HTTP errors, and alerts on benign requests with your agreed limits. Record how long it takes to restore the previous route.

The proxy log shows the route profile, finding ID, action taken, response time, and HTTP status. The detector records which model ran and what it reported. Use `live logs proxy detector` to read these redacted records. To list incidents, run `live exec detector python -B /app/lab/protection/ids.py list`. To update one, replace `list` with `acknowledge`, `investigate`, `document`, or `close` and its incident ID. The detector and app run on separate networks.

## Approve one temporary gate

Collect independent labeled evidence for the exact deployed image, route, input semantics, and model. Record precision, recall, benign false positives and uncertainty against the owner's agreed budgets. The trusted verifier signs the pilot record after reviewing the measurement report and the open finding. Keep the gate in monitor mode while any of that evidence is missing.

Records use UTF-8 JSON. Sign the exact file bytes using HMAC-SHA256 with the key approved by digest in the routing record. The detached signature file contains the lowercase hex HMAC. Evidence timestamps are UTC Unix seconds. Both evidence types include `app_id`, `policy_sha256` (the approved routing file digest), `model_version`, the live Docker `image_id`, its `revision`, `issued_at`, `finding_id`, `profile_id`, and a stable `test_id`. Use `rollout status` to look up `model_versions` for the evidence record's `profile_id`. Older SQLi/XSS routing records show a single `model_version`, which still applies to all profiles in those records.

The independent verifier can use the command below after producing and reviewing either record. Keep the signing key on the verifier and authorized operator systems.

```bash
python - /path/to/evidence.json /path/to/trusted-verifier.key /path/to/evidence.sig <<'PY'
from pathlib import Path
import hmac
import sys

record, key, signature = map(Path, sys.argv[1:])
signature.write_text(hmac.digest(key.read_bytes(), record.read_bytes(), "sha256").hex(), encoding="ascii")
PY
```

For activation, the signed pilot record adds `kind` set to `pilot`, `finding_state` set to `open`, the verified booleans `ordinary_traffic_pilot_passed`, `route_labels_reviewed`, and `eligibility_passed`, and the SHA-256 of the reviewed measurements in `measurements_sha256`. Record the owner's separate approval in a JSON file with the same `finding_id`, `profile_id`, and `test_id`, the exact `pilot_sha256`, the owner's ID in `approved_by`, `outage` set to `deny` or `forward`, and `expires_at` no more than 600 seconds ahead.

```bash
rollout enable --approval /path/to/approval.json --evidence /path/to/pilot.json \
  --signature /path/to/pilot.sig --key /path/to/trusted-verifier.key
```

During the approval window, an active gate can return HTTP 403 when the detector flags a request on the approved route. The proxy forwards requests with missing, repeated, or oversized field values. In monitor mode it also forwards requests during a detector outage. During an outage, a gate set to `deny` returns HTTP 503 only for requests it would normally score. Look up the request ID in both logs to see the detector's result and the proxy's action.

## Retest, deploy, and retire one finding

1. Run `rollout monitor product-search` for the finding's profile before the independent retest. Run the same defensive assertion and ordinary-use control on the exact fixed image with the gate disabled. Bind the regression to the same finding, profile and test identity. Record the eligible release, artifact identity, and health result.
2. During the approved deployment window, switch ingress to its approved fallback while replacing the app container. Keep the stable name, origin alias, and reviewed configuration. Run `rollout reconcile` and check the observed image and revision before routing traffic back. Retirement checks the running Docker image and the image's OCI source revision. Reconcile every app replacement, including rollbacks.
3. The independent verifier signs a retest record with `kind` set to `retest`, the same finding, profile, test and `approval_sha256`, and the fixed image identity observed by Docker. Include `tested_at`, `release_evidence_sha256`, and the verified booleans `passed`, `independent_of_gate`, `ordinary_control_passed`, and `health_passed`. The test timestamp must be after the gate was switched to monitoring. An unchanged revision, missing result, or earlier retest keeps the finding open.

```bash
rollout retire product-search --evidence /path/to/retest.json \
  --signature /path/to/retest.sig --key /path/to/trusted-verifier.key
rollout status
```

Retirement ends the block for that finding. When you check a new deployment, gates approved for a different image return to monitoring until they qualify again. A rollback to the original affected image reopens the finding and restores the original gate if its approval is still valid. An expired approval leaves the gate in monitor mode.

To suspend a block now, run `rollout monitor PROFILE`. If the proxy fails, switch back to the approved earlier route and check the app's health. Once routing works again, stop the added services with `live down`. The incident and control records are still available.

We rehearsed this setup with a disposable app and ordinary traffic. The capstone's live rollout milestone also calls for an independent operator and a production observation window approved by the owner. [NGINX JavaScript module reference](https://nginx.org/en/docs/http/ngx_http_js_module.html)
