# Verify an approved release and monitor its dependencies

Follow [secure CI setup](secure-ci.md) first. The release workflow is separate from pull request checks. Work in the app repository where the CI files are installed. Keep the candidate archive, reports, approvals, and operational state in a private folder outside Git.

## Verify and stage the candidate

1. For a hosted release, confirm that the run came from the app repository and approved release branch, and compare the run's commit with the reviewed source revision. Download the candidate from that exact run. A local build can exercise the same policy using its own artifact identity.
2. Review the decision in `release-record.json`, the software inventory in `candidate.cdx.json`, and the scan result. Stage only a candidate marked `eligible`. Supply an owner approval with schema `secure-ci-promotion-approval/v1`, decision `approve`, `approved_by`, `approved_at_utc`, and `simulation` set to false. Copy `repository_id`, `source_revision`, `release_digest`, and `image_manifest_digest` from the reviewed release record, using its `image.manifest_digest` for the approval's image field.
3. Keep `candidate.oci.tar` beside `release-record.json`. Run the staging command with the installed `ci/secure_release.py`. It checks the policy and archive digests and compares the loaded and running image with the scanned identity. Staging runs on an isolated Compose network.

```bash
python -B ci/secure_release.py stage \
  --record /path/to/release-record.json --approval /path/to/promotion-approval.json \
  --output /path/to/staging
```

Run the independent security assertion and ordinary-use control on that image with the temporary gate suspended. Use the [signed live retest](approval-records.md#gate-retirement) when retiring a live gate. Run `python -B ci/secure_release.py rollback --help` for the isolated staging cleanup command. A production cutover and recovery are separate owner decisions.

## Monitor dependencies after staging

Use `scripts/sbom_monitor.py` from this kit. Register the same release, approval, staging record, and SBOM. Install the Grype version specified by the release policy and use its current advisory database. Keep the dependency finding state outside Git.

```bash
python -B "$kit/scripts/sbom_monitor.py" register \
  --release /path/to/release-record.json --approval /path/to/promotion-approval.json \
  --staging /path/to/staging/staging-record.json --sbom /path/to/candidate.cdx.json \
  --output /path/to/deployment.json
python -B "$kit/scripts/sbom_monitor.py" scan --deployment /path/to/deployment.json \
  --state /path/to/dependency-findings.json --output /path/to/new-scan.json
```

A new advisory match opens a finding tied to the registered deployment. A repeat updates that finding. The included dependency closure check is scoped to the reviewed `PT-BAC-001` retest contract and requires an eligible, different replacement image plus a fresh passing scan. Use `python -B "$kit/scripts/sbom_monitor.py" close --help` for the required records. Other app tests need their own reviewed retest contract.
