"""Run the supported onboarding, catalog, and lifecycle regression suite."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

for key in tuple(os.environ):
    if key.upper().startswith("GIT_CONFIG_"):
        os.environ.pop(key, None)

TEST_FILES = (
    "test_assess_compose.py",
    "test_compose_install_verification.py",
    "test_verify_assessment_ci.py",
    "test_input_discovery.py",
    "test_secure_ci_onboard.py",
    "test_secure_ci_policy.py",
    "test_signed_app_events.py",
    "test_ddos_flow.py",
    "test_finding_lifecycle.py",
    "test_sbom_monitor.py",
    "test_live_rollout.py",
    "test_catalog.py",
    "test_cmdi_lfi_gate_trust.py",
)


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for pattern in TEST_FILES:
        suite.addTests(loader.discover(str(ROOT / "tests"), pattern=pattern))
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
