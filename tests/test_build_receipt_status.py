"""Receipt outcomes with disposable markers. Never load a real signing key."""

import hashlib
import json
import shutil
from unittest.mock import Mock

import pytest

from scripts import verify_reproducible_build as verifier
from scripts import deploy_production, native_inventory


def test_archived_inventory_requires_exact_bytes_and_one_key(tmp_path):
    signer = Mock()
    signer.verify.side_effect = lambda key, data, sig: sig == data + key
    for name in ("spdx_sbom.json", "cyclonedx_sbom.json", "cbom.json"):
        (tmp_path / name).write_bytes(b"{}")
        (tmp_path / (name + ".mldsa87.pub")).write_bytes(b"key")
        (tmp_path / (name + ".mldsa87.sig")).write_bytes(b"{}key")
    checked = verifier._verify_ci_inventory(tmp_path, signer)
    assert len(checked["sha256"]) == 9 and checked["release_authorized"] is False
    (tmp_path / "cbom.json").write_bytes(b"changed")
    with pytest.raises(ValueError):
        verifier._verify_ci_inventory(tmp_path, signer)
    (tmp_path / "cbom.json.mldsa87.pub").write_bytes(b"other")
    (tmp_path / "cbom.json.mldsa87.sig").write_bytes(b"changedother")
    with pytest.raises(ValueError):
        verifier._verify_ci_inventory(tmp_path, signer)
    (tmp_path / "extra").touch()
    with pytest.raises(ValueError):
        verifier._verify_ci_inventory(tmp_path, signer)


def test_interrupted_verification_invalidates_old_success(tmp_path, monkeypatch):
    receipt = tmp_path / "signed_reproducible_build_receipt.json"
    receipt.write_text('{"overall_status":"PASS"}')
    signature = receipt.with_suffix(".json.sig")
    signature.write_bytes(b"old")
    monkeypatch.setattr(native_inventory, "verify_dll", Mock(side_effect=KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        verifier.run_reproducible_build_verification(tmp_path)
    report = json.loads(receipt.read_bytes())
    assert report["overall_status"] == "PENDING"
    assert report["release_authorized"] is False
    assert not signature.exists()


def test_failed_replace_cleans_up_staged_receipt(tmp_path, monkeypatch):
    path = tmp_path / "receipt"
    path.write_bytes(b"pending")
    monkeypatch.setattr(verifier.os, "replace", Mock(side_effect=PermissionError))
    with pytest.raises(PermissionError):
        verifier._publish(path, b"complete")
    assert path.read_bytes() == b"pending"
    assert list(tmp_path.iterdir()) == [path]


def test_dll_verification_uses_project_files(tmp_path, monkeypatch):
    root = verifier.PROJECT_ROOT
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("P2P_DLL_SIGNER_SHA384", raising=False)
    check = deploy_production.ProductionDeployer(check_only=True).check_dll_signatures
    assert not check()
    for name in ("oqs.dll", "libsodium.dll"):
        entry = native_inventory.verify_dll(root, name, require_pin=False)
        assert entry["signer_pin_verified"] is False
        assert entry["hashes"]["size_bytes"] == (root / name).stat().st_size
    # Fixture fingerprint tests matching only. Never install it as a trust anchor.
    fingerprint = hashlib.sha3_384((root / "oqs.dll.pub").read_bytes()).hexdigest()
    monkeypatch.setenv("P2P_DLL_SIGNER_SHA384", fingerprint)
    assert check()
    monkeypatch.setenv("P2P_DLL_SIGNER_SHA384", "0" * 96)
    assert not check()
    with pytest.raises(ValueError, match="pin mismatch"):
        native_inventory.verify_dll(root, "oqs.dll", require_pin=False)


def test_dll_metadata_and_signature(tmp_path, monkeypatch):
    monkeypatch.delenv("P2P_DLL_SIGNER_SHA384", raising=False)
    name = "libsodium.dll"
    for suffix in ("", ".hashes", ".sig", ".pub"):
        shutil.copyfile(verifier.PROJECT_ROOT / (name + suffix), tmp_path / (name + suffix))
    path = tmp_path / (name + ".hashes")
    original = json.loads(path.read_bytes())
    for bad in (dict(original, size=True), dict(original, size=original["size"] + 1), []):
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            native_inventory.verify_dll(tmp_path, name, require_pin=False)
    path.write_text('{"size":0,' + json.dumps(original)[1:])
    with pytest.raises(ValueError, match="duplicate"):
        native_inventory.verify_dll(tmp_path, name, require_pin=False)
    path.write_text(json.dumps(original))
    (tmp_path / (name + ".sig")).write_bytes(b"invalid")
    with pytest.raises(ValueError, match="signature"):
        native_inventory.verify_dll(tmp_path, name, require_pin=False)


def test_rejected_dll_stops_provider_checks(tmp_path, monkeypatch):
    monkeypatch.setenv("P2P_DLL_SIGNER_SHA384", "0" * 96)
    mirror = Mock()
    provider = Mock()
    monkeypatch.setattr("scripts.audit_pins.require_clean_mirror", mirror)
    monkeypatch.setattr("liboqs_wrapper.LibOQS_MLDSA_87", provider)
    assert verifier.run_reproducible_build_verification(tmp_path) == 1
    report = json.loads((tmp_path / "signed_reproducible_build_receipt.json").read_bytes())
    assert report["release_authorized"] is False
    assert report["independent_rebuild_verified"] is False
    assert report["receipt_signature_status"] == "not_attempted"
    assert all(entry["status"] == "FAIL" for entry in report["binaries"].values())
    mirror.assert_not_called()
    provider.assert_not_called()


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
