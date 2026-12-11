# Purple Team capstone

This project compares separate and shared detectors for SQL injection and cross-site scripting (XSS). The local lab demonstrates defensive checks, a temporary gate, incident monitoring, and verification after a fix. It uses a pinned OWASP Juice Shop image for ordinary traffic and project-owned fixtures for defensive checks.

## Run the lab

Install Docker with Compose and keep loopback port 8080 free. From the repository root, run the defensive checks.

```sh
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml run --rm -T checks
docker compose -f lab/compose.yaml -f lab/compose.checks.yaml down
```

On Windows, run the full lab with PowerShell to exercise the proxy and check that incident state survives a restart. Choose a new report folder for each run.

```powershell
$reports = Join-Path $env:TEMP ("PurpleTeamLab-" + [guid]::NewGuid().ToString("N"))
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify_lab.ps1 -EvidenceDirectory $reports
```

The proxy exercise uses controlled simulated decisions. The bundled model runs in an offline monitoring check.

## Check the models offline

Use Python 3.12.4 and install the pinned dependencies. Each smoke check uses benign inputs and verifies the bundle against its contract.

```sh
python -m pip install -r requirements-detector.txt
python -B scripts/offline_detector.py models/baseline
python -B scripts/offline_detector.py models/separate
python -B scripts/offline_detector.py models/shared
```

- [lab/](lab/) has the Compose services, fixtures, and proxy.
- [models/](models/) has the three frozen bundles and the manifest the proxy uses to verify the shared model.
- [scripts/](scripts/) has the offline scorer and PowerShell lab runner.

## Study results

On 2,407 held-out requests, macro F1 was **0.9949** for the shared model and **0.9916** for the separate models. The separate models were faster in the public test, with warm p95 scoring of 0.932 ms versus 1.353 ms. Both recorded zero false alerts per family on 120 ordinary Juice Shop requests. That sample supports a benign false-alert measurement. Accuracy on positive Juice Shop traffic remains unmeasured.

Training and public testing used the baseline from *Multi-Class Web Attack Dataset*, version 2, by Marija Popović and Pavle Vuletić (CC BY 4.0). [Dataset source](https://data.mendeley.com/datasets/zhzd5j9ffy/2)

For setup on your own Docker Compose app, use the maintained [PurpleTeamWeb toolkit](https://github.com/ThiagoMicki1/PurpleTeamWeb-Public).
