# Set up secure CI for your app

Use the GitHub Actions checks with your app's own defensive tests and isolated Compose settings. Start from a fresh [kit checkout](../README.md#start-on-your-own-app), or use the checkout you already have. You can set up CI before live monitoring.

## What the owner provides and approves

| Step | Provide | Approve |
| --- | --- | --- |
| Review the app | GitHub repository and checkout, default branch, existing workflows, build instructions, dependency lockfiles, isolated Compose files and service, and the defensive test command | Which code and tests to run, which scanner rules to apply, and what should block a merge |
| Install the checks | A reviewer and a location outside the app checkout for the proposal and approval | The exact generated proposal and digest, or the reviewed diff if you adapt the workflow |
| Enforce in GitHub | A repository admin, allowed Actions and runners, target branches, and pull request review policy | Actions permissions and the check, branch rules, and bypasses to enforce |
| Verify | A trial pull request with disposable settings and data | Keeping the check required after verifying that a failed check blocks a merge and a passing run satisfies it |

## Preview the managed install

Set `kit` to your kit checkout and `app` to your app checkout. Discover the proposed changes from the app branch you intend to review. The output directory must be new or empty and outside the app checkout.

```bash
app="/path/to/your-app"
review="$(mktemp -d)"
python -m pip install -r "$kit/requirements-ci.txt"
python -B "$kit/scripts/secure_ci_onboard.py" discover --repo "$app" --output "$review"
```

Review `proposal.json` and `proposal.diff`. Check `installable`, `gaps`, `file_changes`, `approval_scope`, and `proposal_digest`. The installer recognizes specific layouts. For a different test setup or a conflict with existing files, use the [adaptation steps](#adapt-the-checks-to-your-app).

After the owner approves the exact installable proposal, save the decision. Replace `owner-id` with the recorded approval identity. Use the same checkout and revision you reviewed.

```bash
python - "$review/proposal.json" "$review/approval.json" owner-id <<'PY'
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

proposal_path, approval_path = map(Path, sys.argv[1:3])
proposal = json.loads(proposal_path.read_bytes())
if not proposal["installable"]:
    raise SystemExit("Resolve the proposal gaps or adapt the checks first.")
target = proposal["target"]
approval = {
    "schema_version": "secure-ci-owner-approval/v1",
    "decision": "approve",
    "approved_by": sys.argv[3],
    "approved_at_utc": datetime.now(timezone.utc).isoformat(),
    "repository_id": target["repository_id"],
    "target_root": target["root"],
    "base_revision": target["base_revision"],
    "proposal_digest": proposal["proposal_digest"],
    "scope": proposal["approval_scope"],
    "simulation": False,
}
approval_path.write_text(json.dumps(approval, indent=2) + "\n", encoding="utf-8")
PY

python -B "$kit/scripts/secure_ci_onboard.py" install --repo "$app" \
  --proposal "$review/proposal.json" --approval "$review/approval.json" \
  --record "$review/install-record.json" --apply
```

Review the installed diff, then commit it on the review branch and open a pull request. Keep the install record for the installer's `rollback` command.

## Adapt the checks to your app

Prepare the changes on a review branch. Apply them to your existing workflow where appropriate. [Workflow template](../templates/secure-ci/.github/workflows/security-ci.yml) · [Check runner](../templates/secure-ci/ci/security_ci.py)

1. Add the `Security CI` workflow and copy the check runner to `ci/security_ci.py`, or bring their jobs into your existing workflow. The template's `required` job depends on the app test, source scan, secret scan, and Compose check. It fails if a required job is missing, skipped, canceled, or failed.
2. Replace the `unit` job's fixture step with your app's checked-in test command and pinned dependency setup. Keep the job ID `unit` if you use the template's aggregate check. Remove the `unit.json` artifact upload unless your test step writes that report. Run with disposable settings and data, and return a nonzero exit code on failure. For Compose-based tests, use the same isolated configuration that the Compose job checks.
3. Set `ci/security-policy.json` to your app's actual files and service. Choose reviewed Semgrep rules for the languages in your app. The Compose check rejects published ports, host networking, privileged containers, host bind mounts, and external networks. Review any secret-scan exception before adding it to the policy.

```json
{
  "schema_version": "secure-ci-policy/v1",
  "compose_files": ["ci/compose.ci.yaml"],
  "test_service": "defensive",
  "semgrep_config": "ci/semgrep.yml"
}
```

4. Run the checks locally or on a trial pull request. Review the complete diff with the owner before merging. If you also want the release-evidence workflow, adapt its test command and policy to your app before enabling it on the trusted branch. [Release workflow template](../templates/secure-ci/.github/workflows/security-release.yml)

## Configure and verify GitHub

1. In the app repository, open **Settings → Actions → General**. Allow the Actions and runners the workflow needs. Use read-only workflow permissions for pull request checks. Use `pull_request` with disposable settings and data for fork checks, and keep production credentials out of those jobs. [GitHub Actions settings](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository)
2. Run the workflow on a pull request. Record the exact aggregate check name shown by GitHub. With the template, look for the `required` job under **Security CI**. Resolve duplicate job names before requiring the check.
3. In **Settings → Rules → Rulesets**, create or update an active ruleset targeting the default branch and any other approved branches. Enable **Require a pull request before merging** and **Require status checks to pass**. Add the observed check and select GitHub Actions as the expected source where available. If the repository uses branch protection, add the same check to its protection rule. Review target branches, reviewers, and bypasses with the owner before saving. [GitHub ruleset setup](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository)
4. Verify on a disposable pull request that GitHub blocks merging while the check is pending or failing, and that a passing run satisfies it. If the repository uses a merge queue, add the `merge_group` trigger and verify the check there too. [GitHub required-check troubleshooting](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks)

Keep publishing and deployment approvals with your release process. The optional release workflow produces build, test, software inventory, and image scan evidence for the reviewed revision.
