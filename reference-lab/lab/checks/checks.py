"""Run recorder-only defensive checks and ordinary request smoke tests."""

import hashlib
import http.client
import json
import os
import sys
import time
from contextlib import closing
from pathlib import Path

import display_fixture
import inventory_fixture


CASES = Path(__file__).parent
IMAGE_REVISION = "36870cbbdfe7864698e1adf644c7bf772f67ebb7"


def source_revision(path):
    return hashlib.sha256(path.read_text(encoding="utf-8").encode("utf-8")).hexdigest()


def finding_state(finding_id, approved_revision, retest):
    if (approved_revision and retest and retest.get("finding_id") == finding_id
            and retest.get("revision") == approved_revision and retest.get("passed") is True):
        return "verified"
    return "open"


def fixture_checks():
    approval = CASES / "approved-revisions.json"
    reviewed = json.loads(approval.read_text()) if approval.is_file() else {}
    query, bindings = inventory_fixture.describe_lookup("Lime & Pear")
    context, output = display_fixture.describe_text("Lime < Pear & Plum")
    records = []
    for ident, family, affected, source, expected, passed in (
        ("PT-SQLI-001", "sqli", "inventory.name", "inventory_fixture.py",
         "One fixed placeholder with the inventory name in a separate binding",
         query == "SELECT sku FROM inventory WHERE name = ?" and bindings == ("Lime & Pear",)),
        ("PT-XSS-001", "xss", "display.message", "display_fixture.py",
         "Escape ordinary text for an HTML text node",
         context == "html-text" and output == "Lime &lt; Pear &amp; Plum"),
    ):
        revision = source_revision(CASES / source)
        retest = {"finding_id": ident, "revision": revision, "passed": passed}
        state = finding_state(ident, reviewed.get(ident), retest)
        records.append({**retest, "family": family, "affected_input": affected,
                        "source": source, "expected": expected, "state": state,
                        "evidence_origin": "project-owned recorder fixture"})
    return records


def invalid_retests():
    results = []
    for finding in ("PT-SQLI-001", "PT-XSS-001"):
        valid = {"finding_id": finding, "revision": "approved", "passed": True}
        for name, approved_revision, retest, expected in (
            ("valid", "approved", valid, "verified"),
            ("failed", "approved", {**valid, "passed": False}, "open"),
            ("missing", "approved", None, "open"),
            ("incomplete", "approved", {"finding_id": finding, "passed": True}, "open"),
            ("wrong_revision", "approved", {**valid, "revision": "other"}, "open"),
            ("wrong_finding", "approved", {**valid, "finding_id": "other"}, "open"),
            ("unapproved", None, valid, "open"),
        ):
            state = finding_state(finding, approved_revision, retest)
            results.append({"test": f"{finding}/{name}", "expected": expected,
                            "actual": state, "passed": state == expected})
    return results


def fetch(path):
    with closing(http.client.HTTPConnection("proxy", 80, timeout=5)) as connection:
        connection.request("GET", path)
        response = connection.getresponse()
        response.read()
        return response.status, response.headers.get_content_type()


def ordinary_requests():
    start = time.monotonic()
    while True:
        try:
            if fetch("/")[0] == 200:
                break
        except (OSError, http.client.HTTPException):
            pass
        if time.monotonic() - start > 60:
            break
        time.sleep(1)
    results = []
    for name, path, content_type in (
        ("storefront", "/", "text/html"),
        ("catalog", "/api/Products", "application/json"),
        ("search", "/rest/products/search?q=apple", "application/json"),
        ("product", "/api/Products/1", "application/json"),
        ("reviews", "/rest/products/1/reviews", "application/json"),
    ):
        try:
            observed = fetch(path)
        except (OSError, http.client.HTTPException) as error:
            observed = (None, type(error).__name__)
        expected = (200, content_type)
        results.append({"test": name, "expected": expected, "actual": observed,
                        "passed": observed == expected})
    return results


if __name__ == "__main__":
    fixtures = fixture_checks()
    invalid = invalid_retests()
    ordinary = ordinary_requests()
    passed = all(row["state"] == "verified" for row in fixtures) and all(
        row["passed"] for row in invalid + ordinary
    )
    print(json.dumps({"revision": os.environ.get("GITHUB_SHA") or "local fixture SHA-256",
                      "python_version": sys.version.split()[0],
                      "app_revision": IMAGE_REVISION, "proxy_blocking": False,
                      "fixtures": fixtures, "ordinary": ordinary, "retest_rules": invalid,
                      "passed": passed}, indent=2))
    sys.exit(0 if passed else 1)
