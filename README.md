# PurpleTeamWeb · Capstone review

PurpleTeamWeb helps app owners review a security finding, verify a fix, and decide when to remove temporary protection. This review checkout includes the installable toolkit for an owner's Docker Compose app and a pinned Juice Shop reference lab for reviewing the original experiments.

## Start on your own app

From this checkout, use Git, Python 3.12, Docker Compose v2, and Docker Engine 28 or later with Linux containers. The supplied detector images build for Linux x86-64. Keep your app in a separate checkout.

```bash
git clone https://github.com/ThiagoMicki1/purple-team-capstone-review.git
cd purple-team-capstone-review
kit="$PWD"
python -m pip install -r requirements-detector.txt -r requirements-ci.txt
python -B scripts/verify_catalog.py --self-check
```

The last command verifies the catalog, frozen models and thresholds using benign controls. It does not require the training or test datasets.

| Step | What to do and verify |
| --- | --- |
| 1. Inspect and agree on scope | Supply the app checkout, Compose file, image, health route, and disposable settings. Review the install plan, its digest, and proposed file changes before applying. [Isolated setup](docs/local-setup.md) |
| 2. Set up secure CI | Approve the app's test and workflow changes. Configure GitHub to require the aggregate pull request check. The trusted release workflow builds and scans the exact candidate image and records its software inventory (SBOM). [Secure CI](docs/secure-ci.md) |
| 3. Verify monitoring inputs | Choose each route and field, or the trusted DDoS flow feed. The owner approves the routing and a pilot with normal traffic. [Live setup](docs/live-rollout.md) · [DDoS setup](docs/live-ddos.md) |
| 4. Confirm a finding | Review source, scanner findings, app policy events, or detector alerts. Use an app-owned defensive assertion and normal-use control to verify a finding. Keep a stable finding ID, test ID, and source revision. [Finding lifecycle](docs/finding-lifecycle.md) |
| 5. Approve a temporary gate | Use signed verifier results and a separate owner approval for each finding. The gate stays in monitor mode until its pilot and approval qualify. Approvals last up to ten minutes. [Approval records](docs/approval-records.md) |
| 6. Stage the fix | Approve the eligible release and image digest. Verify that the isolated staging app runs the approved image and passes its checks. [Release and staging](docs/release-and-monitoring.md) |
| 7. Retest, retire, and monitor | Suspend the gate, verify the fixed image independently, and retire only the matching gate after reconciling the deployed image. Register the approved deployment and its SBOM for later advisory scans. [Gate retirement](docs/live-rollout.md#retest-deploy-and-retire-one-finding) · [Advisory monitoring](docs/release-and-monitoring.md#monitor-dependencies-after-staging) |

## Which gates can run

| Gate | Live scope |
| --- | --- |
| SQL injection, cross-site scripting (XSS), command injection, and path traversal | One approved query field on an exact `GET` path. Choose one detector per path and use distinct paths to configure all four. |
| DDoS | A temporary aggregate HTTP request cap on one approved path. It requires an active approval and a fresh signed flow alert. The bundled collector needs a native Linux Docker host with a dedicated IPv4 ingress. Other setups can supply a trusted external feed. |

All gates need an app-specific pilot. The DDoS gate limits traffic that reaches the proxy. Network saturation upstream needs provider protection. [Full support matrix](docs/support-matrix.md)

## Run the paper's reference lab

The original lab is self-contained under `reference-lab/`. Run these commands from the repository root.

```sh
cd reference-lab
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml run --rm -T checks
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml down
```

On Windows, use the full PowerShell runner from `reference-lab/` to check policy outcomes, proxy recovery, and incident state after restart. Choose a new report folder for each run.

```powershell
$reports = Join-Path $env:TEMP ("PurpleTeamLab-" + [guid]::NewGuid().ToString("N"))
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify_lab.ps1 -EvidenceDirectory $reports
```

The reference lab uses ordinary Juice Shop traffic and controlled defensive fixtures. The paper's published-data and synthetic metrics describe their respective test sets. Each app still needs its own pilot. [Dataset sources and study roles](docs/datasets.md) · [Model files and licenses](docs/artifact-rights.md)

## How this checkout maps to the draft

The install, finding, approval, staging, retest, and monitoring steps above are the runnable workflow. This checkout builds its detector images from source, like the public release. The draft also describes a private registry distribution and digest-lock milestone. That registry publication is separate from this source-based installation. The draft predates the bundled Linux flow collector. Generated approvals, scan records, and retest results belong outside this repository.
