"""Offline fixtures only. No real keys or network access."""

import json
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest

from scripts import audit_pins as audit
from scripts import deploy_production as deploy


@pytest.mark.parametrize("change", [
    {"pin_count": True}, {"source": "other"}, {"max_age_days": 31},
    {"generated_utc": None}, {"packages": []}, {"schema_version": "1"},
    {"packages": [{"package": "example", "version": "1", "status": "clean"}]},
    {"packages": [{"package": "example", "version": "1", "status": "vulnerable", "osv_ids": []}]},
])
def test_reject_incomplete_snapshot(tmp_path, change):
    path = tmp_path / "mirror.json"
    record = {"package": "example", "version": "1", "status": "clean", "osv_ids": []}
    data = {"schema_version": "2.0", "source": audit.OSV_URL,
            "generated_utc": datetime.now(UTC).isoformat(),
            "max_age_days": 30, "pin_count": 1, "packages": [record]}
    path.write_text(json.dumps(data))
    pins = [("example", "1")]
    assert audit.load_and_validate_mirror(path, pins) == {pins[0]: []}
    path.write_text(json.dumps(data | change))
    with pytest.raises(RuntimeError):
        audit.load_and_validate_mirror(path, pins)


@pytest.mark.parametrize("value", ["", "example>=1", "example==1.*", "example==1\nEXAMPLE==2"])
def test_reject_unpinned_inventory(tmp_path, monkeypatch, value):
    pins = tmp_path / "pins.txt"
    pins.write_text(value)
    monkeypatch.setattr(audit, "PIN_FILES", [pins])
    with pytest.raises(RuntimeError):
        audit.parse_pins()


@pytest.mark.parametrize("response", [{"error": "offline"}, {"vulns": None}, {"vulns": [{}]}, []])
def test_invalid_response_is_not_clean(response):
    with pytest.raises(ValueError):
        audit._osv_ids(response)


def test_deployment_requires_signed_clean_snapshot(monkeypatch):
    reader = Mock(return_value={("example", "1"): ["test-advisory"]})
    monkeypatch.setattr(audit, "load_and_validate_mirror", reader)
    assert not deploy.ProductionDeployer(check_only=True).check_dependencies()
    reader.assert_called_once_with(audit.DEFAULT_MIRROR, audit.parse_pins(), require_signature=True)


def test_airgap_never_starts_refresh(monkeypatch):
    generate = Mock()
    monkeypatch.setattr(audit, "generate_mirror", generate)
    assert audit.main(["--offline", "--generate-mirror"]) == 1
    generate.assert_not_called()


def test_custom_mirror_cannot_skip_signature(monkeypatch, tmp_path):
    path = tmp_path / "snapshot.json"
    path.write_bytes(audit.DEFAULT_MIRROR.read_bytes())
    monkeypatch.setattr(audit, "_is_production_posture", lambda: False)
    assert audit.main(["--offline", "--mirror", str(path)]) == 1
