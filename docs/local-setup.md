# Set up the isolated lab

You'll need Git, Python 3.12, Docker Compose v2, and Docker Engine 28 or later running Linux containers. The detector builds for Linux x86-64. Run the examples in Bash. Cloning the kit and building the image require internet access.

## Get the installer and runtime

```bash
git clone https://github.com/ThiagoMicki1/purple-team-capstone-review.git
kit="$PWD/purple-team-capstone-review"
python -m pip install -r "$kit/requirements-ci.txt"
docker build --platform linux/amd64 -t purpleteamweb-http:local "$kit"
export PURPLE_TEAM_LOCAL_HTTP_IMAGE_ID="$(docker image inspect --format '{{.Id}}' purpleteamweb-http:local)"
```

Clone the kit in a separate folder from your app. Keep using the same shell so `PURPLE_TEAM_LOCAL_HTTP_IMAGE_ID` points to the image you will plan with, install, and verify. Cloning this review repository requires GitHub access. The build uses the checked-out source and public dependencies.

## Inspect and plan for your own app

Start from a committed app checkout. Its Compose file should point to an app image your Docker engine can use. Set aside disposable settings and test data. Set `--status` to `live`, `prelaunch`, or `unknown` to describe your app. If the installer needs more information, give it the confirmed `--service`, `--port`, and `--health` values.

```bash
cd "/path/to/your-app"
compose=compose.yaml
status=prelaunch
installer="$kit/scripts/onboard_compose.py"
review="$(mktemp -d)"
python -B "$installer" inspect --compose "$compose" --status "$status"
python -B "$installer" plan --compose "$compose" --status "$status" --output "$review/install-plan.json"
python -m json.tool "$review/install-plan.json"
```

## Include monitoring in the plan

To add route monitoring to the lab, replace `/health` with an ordinary route on your app and make a new plan before approving it. This option scores the path. For a reviewed query or body field, give `--ids-input-profiles` an approved [field profile](approval-records.md#optional-lab-field-approval). The environment setting keeps Git Bash on Windows from interpreting the route as a file path.

```bash
MSYS2_ARG_CONV_EXCL='--ids-route=' python -B "$installer" plan \
  --compose "$compose" --status "$status" --ids-route=/health --output "$review/install-plan.json"
python -m json.tool "$review/install-plan.json"
```

## Approve and apply

Check which files will change in `diff_preview` and `approval_scope`. Review the detected app profile and the `support` and `gaps` sections. When `installable` is true and the owner approves those changes, run these commands from the same checkout. Replace `Your Name` with the owner's name. Apply the approved plan within 24 hours.

```bash
python - "$review/install-plan.json" "$review/install-approval.json" "Your Name" <<'PY'
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

plan = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not plan["installable"]:
    raise SystemExit("Resolve the gaps in the install plan first.")
target = plan["target"]
approval = {
    "schema_version": "purpleteam-owner-approval/v1",
    "decision": "approve",
    "approved_by": sys.argv[3],
    "approved_at_utc": datetime.now(timezone.utc).isoformat(),
    "repository_id": target["repository_id"],
    "target_root": target["root"],
    "base_revision": target["base_revision"],
    "proposal_digest": plan["proposal_digest"],
    "scope": plan["approval_scope"],
    "simulation": False,
}
Path(sys.argv[2]).write_text(json.dumps(approval, indent=2), encoding="utf-8")
PY
python -B "$installer" apply --plan "$review/install-plan.json" \
  --approval "$review/install-approval.json"
python -B "$installer" verify
python -B "$installer" status
```

Verification runs your app image in the isolated lab with disposable settings. Look for `healthy` in the status report. If your plan includes IDS, run this check and look for `ready`.

```bash
python -B "$installer" verify --ids
```

To remove the files the installer added, run `rollback` and check for `not_installed`.

```bash
python -B "$installer" rollback
python -B "$installer" status
```
