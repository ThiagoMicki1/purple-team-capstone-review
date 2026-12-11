"""Create a read-only, revision-bound defensive test proposal from an assessment report."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.assess_compose import APPS, proposal_inventory  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", choices=sorted(APPS))
    parser.add_argument("--assessment-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    assessment = args.assessment_report if args.assessment_report.is_absolute() else ROOT / args.assessment_report
    output = args.output if args.output.is_absolute() else ROOT / args.output
    try:
        assessment.resolve().relative_to(ROOT)
        output.resolve().relative_to(ROOT)
        source_dir = (ROOT / APPS[args.app]["source"]).resolve()
        if assessment.resolve().is_relative_to(source_dir) or output.resolve().is_relative_to(source_dir):
            raise ValueError("assessment and proposal reports must be outside the app source directory")
        if assessment.resolve() == output.resolve():
            raise ValueError("assessment and proposal outputs must be different files")
        report = json.loads(assessment.read_text(encoding="utf-8"))
        proposal = proposal_inventory(args.app, report, assessment)
        if not all(proposal["read_only_verification"].get(key) is True for key in (
                "app_source_unchanged", "ci_configuration_unchanged", "monitoring_configuration_unchanged")):
            raise ValueError("proposal generation detected an app, CI, or monitoring configuration change")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        parser.error(f"could not produce defensive test proposals: {error}")

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(proposal, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"app": args.app, "proposal_report": output.resolve().relative_to(ROOT).as_posix(),
                      "proposal_count": len(proposal["proposals"]),
                      "confirmed_findings": len(proposal["assessment_findings"]["confirmed"]),
                      "revision": proposal["repository_revision"],
                      "read_only": proposal["read_only_verification"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
