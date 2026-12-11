"""Exercise inert policy decisions alongside ordinary proxy integration."""

import copy
import fcntl
import json
import socket
import sys
from importlib.metadata import version
from pathlib import Path

from threadpoolctl import threadpool_limits

from checks import finding_state, fixture_checks, ordinary_requests
from offline_detector import FAMILIES, Detector, sha256


STATE = Path("/state/state.json")
FROZEN_SHA = "4dccb2db1743236d66ca7e191840c63bf04ad69fe87a1301a1f64443607bc137"
FINDINGS = {"inventory": ("PT-SQLI-001", "sqli"), "display": ("PT-XSS-001", "xss")}
RESPONSE = {
    "acknowledge": ("open", "acknowledged", "Operator accepted the simulated alert."),
    "investigate": ("acknowledged", "investigated", "Reviewed detector source, finding and retest revision."),
    "document": ("investigated", "documented", "Recorded the simulated event and verified fixture result."),
    "close": ("documented", "closed", "Closed the local demonstration incident."),
}


def simulated(family=None, score=0.0, eligible=True):
    return {"source": "simulated", "eligible": eligible,
            "scores": {family: score} if family else {},
            "flags": {family: score >= .9} if family else {}}


def decide(state, route, signal):
    finding_id, family = FINDINGS.get(route, (None, None))
    finding = state["findings"].get(finding_id)
    gate = bool(finding and finding["gate_enabled"] and finding["mode"] == "gate")
    outcome = {"forward": True, "alert": False, "finding_id": finding_id,
               "reason": "benign", "source": "simulated" if signal is None else signal["source"]}
    if signal is None:
        return {**outcome, "forward": not gate, "alert": True, "reason": "detector_unavailable"}
    scores = signal["scores"]
    flags = signal["flags"]
    if signal["source"] == "offline_model":
        return {**outcome, "alert": any(flags.values()), "reason": "offline_model_monitoring"}
    if not any(scores.values()):
        return outcome
    if any(name not in FAMILIES for name in scores):
        return {**outcome, "alert": True, "reason": "unsupported_family"}
    if family not in scores:
        return {**outcome, "alert": True, "reason": "outside_finding_scope"}
    if not flags.get(family):
        return {**outcome, "alert": True, "reason": "uncertain"}
    if not signal["eligible"]:
        return {**outcome, "alert": True, "reason": "ineligible"}
    if gate:
        return {**outcome, "forward": False, "alert": True, "reason": "simulated_gate_block"}
    if finding["mode"] == "ids" and finding["ids_response"]:
        return {**outcome, "forward": False, "alert": True, "reason": "simulated_ids_block"}
    return {**outcome, "alert": True, "reason": "monitoring"}


def apply_retest(state, finding_id, approved, retest):
    if finding_state(finding_id, approved.get(finding_id), retest) != "verified":
        return False
    finding = state["findings"][finding_id]
    if finding["mode"] != "gate":
        return False
    finding.update(mode="ids", gate_enabled=False, revision=retest["revision"])
    return True


def exercise():
    if STATE.exists():
        raise ValueError("Exercise needs a new Compose project state volume")
    state = {"findings": {ident: {"family": family, "mode": "gate", "gate_enabled": False,
                                 "ids_response": False}
                          for ident, family in FINDINGS.values()}, "incidents": {}}
    tests = []

    def expect(name, route, signal, forward, alert, reason):
        outcome = decide(state, route, signal)
        expected = {"forward": forward, "alert": alert, "reason": reason}
        tests.append({"test": name, "expected": expected, "actual": outcome})
        if any(outcome[key] != value for key, value in expected.items()):
            raise AssertionError(json.dumps(tests[-1]))
        return outcome

    sqli_find, xss_find = FINDINGS["inventory"][0], FINDINGS["display"][0]
    sqli, xss = simulated("sqli", .99), simulated("xss", .99)
    benign = simulated()
    expect("default_monitoring", "inventory", sqli, True, True, "monitoring")
    expect("default_outage", "inventory", None, True, True, "detector_unavailable")
    state["findings"][sqli_find]["gate_enabled"] = True
    state["findings"][xss_find]["gate_enabled"] = True
    expect("gate_block_once", "inventory", sqli, False, True, "simulated_gate_block")
    expect("gate_followup_benign", "inventory", benign, True, False, "benign")
    expect("uncertain", "inventory", simulated("sqli", .50), True, True, "uncertain")
    expect("unsupported", "inventory", simulated("unsupported", .99), True, True, "unsupported_family")
    expect("ineligible", "inventory", simulated("sqli", .99, eligible=False), True, True, "ineligible")
    expect("unrelated", "other", sqli, True, True, "outside_finding_scope")
    expect("family_mismatch", "inventory", xss, True, True, "outside_finding_scope")
    expect("gate_outage", "inventory", None, False, True, "detector_unavailable")
    expect("unrelated_outage", "other", None, True, True, "detector_unavailable")
    expect("gate_recovery", "inventory", benign, True, False, "benign")

    approved = json.loads(Path("/checks/approved-revisions.json").read_text(encoding="utf-8"))
    retests = {row["finding_id"]: row for row in fixture_checks()}
    original = copy.deepcopy(state["findings"])
    for invalid in (None, {**retests[sqli_find], "passed": False},
                    {**retests[sqli_find], "revision": "wrong"},
                    {**retests[sqli_find], "finding_id": xss_find}):
        if apply_retest(state, sqli_find, approved, invalid) or state["findings"] != original:
            raise AssertionError("Invalid retest changed findings")
    retest = retests[sqli_find]
    assert apply_retest(state, sqli_find, approved, retest)
    assert state["findings"][sqli_find]["mode"] == "ids"
    assert state["findings"][xss_find] == original[xss_find]
    assert not apply_retest(state, sqli_find, approved, retest)
    alert = expect("ids_default_after_retest", "inventory", sqli, True, True, "monitoring")
    expect("second_finding_still_gated", "display", xss, False, True, "simulated_gate_block")
    state["findings"][sqli_find]["ids_response"] = True
    expect("ids_opt_in_block_once", "inventory", sqli, False, True, "simulated_ids_block")
    expect("ids_followup_benign", "inventory", benign, True, False, "benign")
    expect("ids_outage", "inventory", None, True, True, "detector_unavailable")
    expect("ids_recovery", "inventory", benign, True, False, "benign")
    expect("second_finding_outage", "display", None, False, True, "detector_unavailable")

    ordinary = ordinary_requests()
    for row, route in zip(ordinary, ("other", "inventory", "inventory", "display", "display"), strict=True):
        expect(f"benign/{row['test']}", route, benign, True, False, "benign")
        assert row["passed"], row["test"]
    try:
        with socket.create_connection(("app", 3000), timeout=2):
            raise AssertionError("Direct origin reachable from edge")
    except OSError:
        pass
    state["incidents"]["PT-INC-001"] = {
        "id": "PT-INC-001", "finding_id": sqli_find, "family": "sqli", "status": "open",
        "evidence": {"test": "ids_default_after_retest", "detector_source": alert["source"],
                     "reason": alert["reason"], "fixture_revision": retest["revision"]},
        "history": [],
    }
    save(state)
    return {"decisions": tests, "invalid_retests_preserved": 4, "transitioned": sqli_find,
            "second_finding_preserved": xss_find, "ordinary": ordinary,
            "unintended_benign_blocks": 0, "direct_origin_from_edge": "unreachable",
            "initial_incident": state["incidents"]["PT-INC-001"]}


def run_model(state):
    frozen_path, bundle = Path("/frozen.json"), Path("/bundle")
    assert sha256(frozen_path) == FROZEN_SHA
    manifest = json.loads(frozen_path.read_text(encoding="utf-8"))
    frozen = manifest["candidates"][manifest["selected_organization"]]
    assert sha256(bundle / "contract.json") == frozen["contract_sha256"]
    assert sha256(Path("/runtime/offline_detector.py")) == manifest["code_sha256"]["offline_detector.py"]
    detector = Detector(bundle)
    assert detector.contract["model_version"] == frozen["model_version"]
    assert detector.contract["runtime_versions"] == {
        name: version(name) for name in detector.contract["runtime_versions"]
    }
    results = []
    for fixture, route, request in (
        ("ordinary_read", "inventory", {"method": "GET", "target": "/products?q=orange", "body": ""}),
        ("ordinary_note", "display", {"method": "POST", "target": "/notes", "body": "Pear & Plum"}),
    ):
        scored = detector.score(request)
        signal = {**scored, "source": "offline_model"}
        outcome = decide(state, route, signal)
        assert set(scored["scores"]) == set(FAMILIES)
        assert all(0 <= score <= 1 for score in scored["scores"].values())
        assert outcome["forward"] and outcome["reason"] == "offline_model_monitoring"
        results.append({"fixture": fixture, "model": scored, "decision": outcome})
    return {"contract_sha256": frozen["contract_sha256"], "frozen_sha256": FROZEN_SHA,
            "offline_model_checks": results}


def save(state):
    temporary = STATE.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(STATE)


def use_state(command):
    state = json.loads(STATE.read_text(encoding="utf-8"))
    incident = state["incidents"]["PT-INC-001"]
    if command == "verify":
        assert state["findings"]["PT-SQLI-001"]["mode"] == "ids"
        assert state["findings"]["PT-SQLI-001"]["ids_response"] is True
        assert state["findings"]["PT-XSS-001"]["mode"] == "gate"
        assert state["findings"]["PT-XSS-001"]["gate_enabled"] is True
        return {"state": state, **run_model(state)}
    expected, next_status, note = RESPONSE[command]
    if incident["status"] != expected:
        raise ValueError(f"Cannot {command} incident from {incident['status']}")
    incident["status"] = next_status
    incident["history"].append({"action": command, "note": note})
    save(state)
    return incident


if __name__ == "__main__":
    command = sys.argv[1]
    if command not in ("exercise", "verify", *RESPONSE):
        sys.exit("Use exercise, verify, acknowledge, investigate, document, or close")
    with STATE.with_suffix(".lock").open("a") as lock, threadpool_limits(limits=1):
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        result = exercise() if command == "exercise" else use_state(command)
        print(json.dumps(result, indent=2))
