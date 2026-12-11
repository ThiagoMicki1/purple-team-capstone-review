"""Validate the revision-bound redacted assessment reports produced in CI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.assess_compose import valid_image_id, validate_report  # noqa: E402


REQUIRED_CHECKS = {
    "express": {
        "PT-BAC-001-check", "health-check", "image-source-binding",
        "installed-image-identity", "installed-image-source-binding",
        "read-only-snapshot", "assessment-image-cleanup", "compose-config",
    },
    "django": {
        "PT-BAC-001-check", "image-source-binding", "installed-image-identity",
        "installed-image-source-binding", "read-only-snapshot",
        "assessment-image-cleanup", "compose-config",
    },
}
OPTIONAL_NOT_RUN = {
    "image-advisory-scan", "dependency-manifest-scan",
    "grype-availability", "trivy-availability", "pip-audit-availability",
}


def validate_ci_report(report: dict, expected_revision: str) -> dict:
    validate_report(report)
    app = report["app"]
    if app not in REQUIRED_CHECKS:
        raise ValueError("assessment report names an unsupported CI app")
    if report["repository_revision"] != expected_revision:
        raise ValueError("assessment report does not match the CI checkout revision")
    if report.get("source_and_traffic_configuration_unchanged") is not True:
        raise ValueError("assessment changed the declared app or traffic configuration")

    redaction = report.get("redaction", {})
    if any(redaction.get(key) is not False for key in
           ("raw_source_lines", "raw_secrets", "credentials", "request_values")):
        raise ValueError("assessment redaction contract failed")

    installed = report.get("installed_image", {})
    if (not valid_image_id(installed.get("expected_id"))
            or not valid_image_id(installed.get("actual_id"))
            or installed.get("actual_id") != installed.get("expected_id")
            or installed.get("identity_matches") is not True
            or installed.get("embedded_source_matches_workspace") is not True):
        raise ValueError("installed CI image identity or source binding failed")
    assessment = report.get("assessment_image", {})
    if not (valid_image_id(assessment.get("id"))
            and valid_image_id(assessment.get("base_id"))
            and valid_image_id(assessment.get("expected_base_id"))
            and assessment.get("base_id") == assessment.get("expected_base_id")
            and assessment.get("base_identity_matches") is True
            and assessment.get("source_files_match_workspace")
            and assessment.get("removed") is True
            and assessment.get("build_context_removed") is True
            and assessment.get("build_exit_code") == 0):
        raise ValueError("source-derived assessment image check or cleanup failed")

    checks = report["checks"]
    check_map = {check["id"]: check for check in checks}
    if len(check_map) != len(checks):
        raise ValueError("assessment report contains duplicate check IDs")
    if any(check["source_snapshot_sha256"] != report["source_snapshot_sha256"] for check in checks):
        raise ValueError("assessment check is not bound to the report source snapshot")
    if REQUIRED_CHECKS[app] - check_map.keys():
        raise ValueError("assessment report is missing a required regression check")
    if any(check_map[check_id]["result"] != "successful_check"
           for check_id in REQUIRED_CHECKS[app]):
        raise ValueError("a required assessment or app regression check failed")
    for category in ("static_source_analysis", "configuration_and_secrets"):
        rows = [check for check in checks if check["category"] == category]
        if not rows or any(row["result"] == "not_run" for row in rows):
            raise ValueError(f"required assessment category did not run: {category}")

    counts = {status: sum(check["result"] == status for check in checks)
              for status in ("scanner_candidate", "confirmed_finding", "successful_check", "not_run")}
    if report.get("result_counts") != counts:
        raise ValueError("assessment result counts do not match the report rows")
    unexpected_not_run = {check["id"] for check in checks if check["result"] == "not_run"} - OPTIONAL_NOT_RUN
    if unexpected_not_run:
        raise ValueError("a required assessment check did not run")
    if counts["confirmed_finding"]:
        raise ValueError("CI cannot pass while the report contains a confirmed finding")

    tool_availability = report.get("tool_availability", {})
    if not tool_availability.get("semgrep") or not tool_availability.get("detect-secrets"):
        raise ValueError("required assessment tools are unavailable")

    return {
        "app": app,
        "revision": expected_revision,
        "result": "passed",
        "scanner_candidate_count": counts["scanner_candidate"],
        "not_run_count": counts["not_run"],
        "candidate_ids": sorted(check["id"] for check in checks
                                 if check["result"] == "scanner_candidate"),
        "not_run_ids": sorted(check["id"] for check in checks if check["result"] == "not_run"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--reports", nargs="+", type=Path, required=True)
    args = parser.parse_args()
    try:
        summaries = []
        for path in args.reports:
            report = json.loads(path.read_text(encoding="utf-8"))
            summaries.append(validate_ci_report(report, args.revision))
        if len(summaries) != 2 or {summary["app"] for summary in summaries} != set(REQUIRED_CHECKS):
            raise ValueError("CI requires exactly one Express and one Django report")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(json.dumps({"result": "failed", "reason": str(error)}, sort_keys=True))
        return 1
    print(json.dumps({"result": "passed", "revision": args.revision,
                      "apps": sorted(summaries, key=lambda summary: summary["app"])}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
