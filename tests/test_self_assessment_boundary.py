"""No hardware or signing. Exercise local reporting against synthetic records."""

import json

import pytest

import cato_continuous_monitoring_engine as monitor
from scripts import verify_ato_deployment_package as verifier


@pytest.mark.parametrize("case", ["perfect", "partial", "duplicate", "inconsistent", "missing", "error"])
def test_assessment_cannot_grant_authority(monkeypatch, case):
    def evaluate(self, *, write_report):
        assert write_report is False
        if case == "error":
            raise ValueError("unavailable")
        passed = 8 if case == "partial" else 10
        rows = [{"gate_id": f"G{i}", "status": "PASS" if i <= passed else "FAIL"}
                for i in range(1, 11)]
        if case == "duplicate":
            rows[-1] = rows[0]
        elif case == "inconsistent":
            rows[0]["status"] = "FAIL"
        elif case == "missing":
            rows.pop()
        return {"gate_evaluations": rows, "evaluation_summary": {
            "all_gates_passed": passed == 10, "total_gates": 10, "passed_gates": passed,
        }}

    monkeypatch.setattr(verifier.AODecisionEngine, "evaluate_all_and_package_evidence", evaluate)
    engine = monitor.CatoContinuousMonitoringEngine()
    snapshot = engine.get_telemetry_snapshot()
    assert engine.is_authorized()[0] is False
    assert snapshot["authorized"] is False
    assert snapshot["continuous_score_percentage"] == {"perfect": 100, "partial": 80}.get(case, 0)
    assert snapshot["cato_state"] == (
        "SELF_ASSESSMENT_COMPLETE" if case == "perfect" else "AUTHORIZATION_SUSPENDED_FAIL_CLOSED"
    )
    pillar = snapshot["pillars"]["pillar_1_continuous_monitoring"]
    assert pillar["active_probes_passed"] is None
    assert pillar["audit_integrity"] == "UNKNOWN"
    case = "error"
    assert engine.evaluate_all_gates()["gates"] == {}


@pytest.mark.parametrize("case", ["missing", "duplicate", "failed", "valid", "string"])
def test_canary_verification_is_read_only(tmp_path, monkeypatch, case):
    monkeypatch.setattr(verifier, "REPORTS_DIR", tmp_path)
    path = tmp_path / "canary_pilot_telemetry.json"
    probes = [{"probe_id": f"ISCM-P{i}", "status": "PASS"} for i in range(1, 6)]
    if case == "duplicate":
        probes[-1] = probes[0]
    elif case == "failed":
        probes[0]["status"] = "FAIL"
    raw = json.dumps({"overall_status": "OPERATIONAL", "probes": probes, "summary": {
        "total_probes": 5, "probes_passed": 5, "all_probes_passed": "yes" if case == "string" else True,
    }}).encode()
    if case != "missing":
        path.write_bytes(raw)
    engine = verifier.AODecisionEngine(verbose=False)
    assert engine.evaluate_gate_7_canary_pilot_iscm() is (case == "valid")
    if case == "missing":
        assert not path.exists()
    else:
        assert path.read_bytes() == raw
