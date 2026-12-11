# Owner approvals and verifier records

Use these records with the [setup checklist](../README.md#start-on-your-own-app) and [live commands](live-rollout.md). The examples contain placeholders. Fill them from the app's actual results. Set a verification field to `true` only after the verifier checks that result.

## Isolated install approval

| Who | What to provide or approve |
| --- | --- |
| Operator | The app repository and checked-out revision, `install-plan.json`, its `proposal_digest`, and the proposed file changes and gaps |
| App owner | Their name and explicit approval of that digest and its exact file scope |

Use the [install approval command](local-setup.md#approve-and-apply) to fill `install-approval.json` from the reviewed plan. The installer checks the repository ID, app checkout path, Git commit, plan hash, approved files, and a UTC timestamp within 24 hours.

## Optional lab field approval

Use an OpenAPI 3.x file or route list the owner has reviewed. For OpenAPI, pass each exact path with `--route-scope`. Run the commands from the app checkout with the installer's absolute path from the [setup guide](local-setup.md#inspect-and-plan-for-your-own-app).

```bash
MSYS2_ARG_CONV_EXCL='--route-scope=' python -B "$installer" discover-inputs --project-root "$PWD" \
  --openapi openapi.yaml --route-scope=/search > input-proposal.json
```

The owner supplies the SHA-256 of the exact proposal and an `approved_profiles` list naming only the fields they authorize. Each entry takes `id`, `method`, `route`, `field`, `input_type`, `detector`, and `max_bytes`. The method, route, field and input type must match one proposed field.

```json
{
  "schema_version": 1,
  "proposal_sha256": "<SHA-256 of input-proposal.json>",
  "approved_profiles": [
    {
      "id": "product-search",
      "method": "GET",
      "route": "/search",
      "field": "q",
      "input_type": "query",
      "detector": "sqli",
      "max_bytes": 256
    }
  ]
}
```

Save this as `input-approval.json`. The proposal, approval and generated configuration for this command belong in the app checkout. Keep them out of commits unless the owner approves committing them.

```bash
python -B "$installer" approve-inputs --proposal input-proposal.json \
  --approvals input-approval.json --output input-profiles.json
```

Add `--ids-input-profiles input-profiles.json` to the lab plan before asking the owner to approve it. This field approval applies to the isolated install. The live configuration has its own routing record and approval.

## Live routing approval

The operator prepares the routing file and gives its SHA-256 hash to the owner. The file identifies the app, its stable container name and internal network, the app port, the verifier key's hash, and the approved routes. Give each HTTP profile a unique lowercase ID, a distinct exact GET path other than `/`, one query field, a byte limit from 1 to 2,048, and one category from `sqli`, `xss`, `os_command_injection`, and `path_traversal`. Include the DDoS object in the same file before approving its hash if you plan to use that gate. [Routing file example](live-rollout.md#prepare-the-origin-and-approve-routing)

The owner reviews the origin and proxy changes and supplies their operator ID and the approved file digest for `rollout configure`. An operator ID is a single identifier such as `alex-ops`. The owner separately approves the actual ingress cutover, pilot window, budgets and fallback. The signing key stays with the independent verifier and authorized operator. Give the operator its local path only when it needs to run a verification command.

## Gate activation

For `profile_id` set to `ddos`, include `telemetry_verified` and `rate_limit_verified` as `true` in the signed pilot. Set `outage` to `forward` in the owner approval. The [DDoS setup guide](live-ddos.md#approve-suspend-and-retire) explains what the verifier checks.

### Independent verifier provides `pilot.json` and `pilot.sig`

Get the running image and revision from `rollout status`. The verifier reviews the open finding, the pilot, and the labeled test results for that route. Put the report's SHA-256 hash in `measurements_sha256`. Give the record an `issued_at` timestamp in UTC Unix seconds, at most 24 hours old.

```json
{
  "kind": "pilot",
  "app_id": "<approved app ID>",
  "policy_sha256": "<SHA-256 of the approved routing.json>",
  "model_version": "<model_versions entry for this profile from rollout status>",
  "image_id": "<sha256: ID of the currently deployed app image>",
  "revision": "<40-character deployed Git commit>",
  "issued_at": 0,
  "finding_id": "<open finding ID>",
  "profile_id": "<enrolled route profile ID>",
  "test_id": "<stable defensive test ID>",
  "finding_state": "open",
  "ordinary_traffic_pilot_passed": false,
  "route_labels_reviewed": false,
  "eligibility_passed": false,
  "measurements_sha256": "<SHA-256 of the reviewed measurements report>"
}
```

The verifier [signs the exact bytes](live-rollout.md#approve-one-temporary-gate) and supplies `pilot.sig`. Keep the measurement report available for review. PowerShell's `Get-FileHash -Algorithm SHA256` or Bash's `sha256sum` can produce the digest of a local file. Store hashes as lowercase hexadecimal.

### Owner supplies `approval.json`

Use the finding, profile, and test IDs from the signed pilot. Put the SHA-256 hash of `pilot.json` in `pilot_sha256`. For an HTTP gate, `deny` returns HTTP 503 during a detector outage for requests the gate would score. `forward` lets those requests reach the app. For the DDoS gate, use `forward`. Set `expires_at` to a UTC Unix timestamp up to 600 seconds after activation. Get approval again if the terms change or the gate needs to run longer.

```json
{
  "finding_id": "<same open finding ID>",
  "profile_id": "<same route profile ID>",
  "test_id": "<same stable defensive test ID>",
  "pilot_sha256": "<SHA-256 of the exact signed pilot.json bytes>",
  "approved_by": "<owner ID>",
  "outage": "<deny or forward>",
  "expires_at": 0
}
```

Run `rollout enable` with both JSON files, the detached signature and the approved verifier key path. Save the resulting `approval_sha256` from `rollout status` for the retirement record.

## Gate retirement

The owner approves the fix and deployment. Switch the affected gate to `monitor`, then have the independent verifier run the same security test and ordinary-use check on the exact fixed image. The verifier supplies `retest.json` and `retest.sig`. Use the same finding, profile, test ID, and `approval_sha256`. Record the fixed image ID, its full Git commit, and the hash of the reviewed release and test evidence in `release_evidence_sha256`.

```json
{
  "kind": "retest",
  "app_id": "<same app ID>",
  "policy_sha256": "<same approved routing.json SHA-256>",
  "model_version": "<model_versions entry for this profile from rollout status>",
  "image_id": "<sha256: ID of the fixed app image>",
  "revision": "<40-character fixed Git commit>",
  "issued_at": 0,
  "tested_at": 0,
  "finding_id": "<same finding ID>",
  "profile_id": "<same route profile ID>",
  "test_id": "<same stable defensive test ID>",
  "approval_sha256": "<gate approval_sha256 from rollout status>",
  "passed": false,
  "independent_of_gate": false,
  "ordinary_control_passed": false,
  "health_passed": false,
  "release_evidence_sha256": "<SHA-256 of the reviewed release evidence>"
}
```

Use UTC Unix seconds. `tested_at` must be at or after the recorded `suspended_at` and at or before `issued_at`. Sign the exact `retest.json` bytes using the trusted key. Reconcile the deployed image and check that its image ID and revision match the retest before running `rollout retire`. The operator supplies the retest, signature, and local key path. Check `rollout status` for `retired` on the intended profile.
