"""Receipt outcomes with disposable markers. Never load a real signing key."""

import json
from unittest.mock import Mock

import pytest

from scripts import verify_reproducible_build as verifier


@pytest.mark.parametrize(
    ("mode", "expected", "code"),
    [
        ("offline", "unsigned", 0),
        ("production", "external_signing_required", 1),
        ("bad_input", "not_attempted", 1),
        ("signing_error", "failed", 1),
        ("invalid", "failed", 1),
        ("verified", "verified", 0),
    ],
)
def test_receipt_status(tmp_path, monkeypatch, mode, expected, code):
    monkeypatch.setattr(verifier, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr("production_gate.is_production", lambda: mode == "production")
    certs = tmp_path / "certs"
    certs.mkdir()
    anchor = certs / "anchor"
    anchor.write_bytes(b"fixture")
    if mode != "offline":
        (certs / "sbom_mldsa87_signer.sk").write_bytes(b"fixture")
    provider = Mock()
    monkeypatch.setattr("liboqs_wrapper.LibOQS_MLDSA_87", provider)
    signer = provider.return_value
    signer.sign.return_value = b"test signature"
    if mode == "signing_error":
        signer.sign.side_effect = RuntimeError("unavailable")
    signer.verify.return_value = mode == "verified"
    receipt = tmp_path / "signed_reproducible_build_receipt.json"
    detached = receipt.with_suffix(".json.sig")
    detached.write_bytes(b"stale")
    assert verifier._write_receipt(tmp_path, {}, mode != "bad_input", anchor) == code
    report = json.loads(receipt.read_bytes())
    assert report["overall_status"] == ("FAIL" if code else "PASS")
    assert report["receipt_signature_status"] == expected
    if mode == "verified":
        signer.verify.assert_called_once_with(anchor.read_bytes(), receipt.read_bytes(), detached.read_bytes())
    else:
        assert not detached.exists()
    if mode in {"production", "offline", "bad_input"}:
        provider.assert_not_called()
