#!/usr/bin/env python3
"""Production tests for ts_attest — REAL TPM signatures, REAL verification.

The RATS split is honored throughout: the ATTESTER signs with the live
TPM-bound key; the VERIFIER checks with the independent `cryptography`
library. No mocks of crypto anywhere.
"""

import os
import time

import pytest

import ts_attest as ta


def _cng_or_skip():
    try:
        import cng_platform
        h = cng_platform.open_platform_provider()
        cng_platform.close_handle(h)
        return cng_platform
    except Exception:
        pytest.skip("no CNG platform provider on this host")


def _unique_key():
    return f"TS-TEST-{os.getpid()}-AT"


def test_live_roundtrip_signed_unhealthy_verdict(monkeypatch, tmp_path):
    cng = _cng_or_skip()
    monkeypatch.delenv("P2P_LAB_MODE", raising=False)
    for v in ("P2P_TS_MODE", "P2P_PRODUCTION"):
        monkeypatch.delenv(v, raising=False)
    key_name = _unique_key()
    nonce = os.urandom(32)
    try:
        env = ta.produce_evidence(nonce, key_name)
        assert env["v"] == 1 and env["kid"] == key_name
        assert len(bytes.fromhex(env["sig"])) == 64
        assert len(bytes.fromhex(env["pub"])) == 72
        enrolled = {key_name: env["pub"]}
        res = ta.appraise_evidence(env, nonce, trusted_keys=enrolled)
        # This dev box is unenforced: the verdict must be VALIDLY SIGNED
        # but UNHEALTHY, with exact reasons — origin and posture separated.
        expected_healthy, expected_reasons = ta.evaluate_policy(env["posture"])
        assert res.healthy is False
        assert res.healthy == expected_healthy
        assert res.reasons == expected_reasons
        if env["posture"].get("secure_boot") is not True:
            assert any("secure-boot" in r for r in res.reasons)
        if env["posture"].get("hvci_running") is not True:
            assert any("hvci" in r for r in res.reasons)
    finally:
        try:
            h = cng.open_platform_provider()
            try:
                if cng.device_key_exists(h, key_name):
                    k = cng.open_device_key(h, key_name)
                    cng.delete_key(k)
            finally:
                cng.close_handle(h)
        except Exception:
            pass


def test_tampered_evidence_rejected(monkeypatch):
    cng = _cng_or_skip()
    monkeypatch.delenv("P2P_LAB_MODE", raising=False)
    for v in ("P2P_TS_MODE", "P2P_PRODUCTION"):
        monkeypatch.delenv(v, raising=False)
    key_name = _unique_key()
    nonce = os.urandom(32)
    try:
        env = ta.produce_evidence(nonce, key_name)
        enrolled = {key_name: env["pub"]}
        env["posture"] = dict(
            env["posture"],
            secure_boot=not bool(env["posture"].get("secure_boot")),
        )  # forgery attempt (guaranteed mutation regardless of host SecureBoot state)
        with pytest.raises(ta.AttestError):
            ta.appraise_evidence(env, nonce, trusted_keys=enrolled)
        with pytest.raises(ta.AttestError):  # wrong challenge nonce
            ta.appraise_evidence(ta.produce_evidence(nonce, key_name), os.urandom(32), trusted_keys=enrolled)
    finally:
        try:
            h = cng.open_platform_provider()
            try:
                if cng.device_key_exists(h, key_name):
                    k = cng.open_device_key(h, key_name)
                    cng.delete_key(k)
            finally:
                cng.close_handle(h)
        except Exception:
            pass


def test_stale_evidence_rejected(monkeypatch):
    cng = _cng_or_skip()
    monkeypatch.delenv("P2P_LAB_MODE", raising=False)
    for v in ("P2P_TS_MODE", "P2P_PRODUCTION"):
        monkeypatch.delenv(v, raising=False)
    key_name = _unique_key()
    nonce = os.urandom(32)
    try:
        env = ta.produce_evidence(nonce, key_name)
        enrolled = {key_name: env["pub"]}
        with pytest.raises(ta.AttestError):
            ta.appraise_evidence(env, nonce, now=env["ts"] + 3600.0, trusted_keys=enrolled)
        ok = ta.appraise_evidence(env, nonce, now=env["ts"] + 10.0, trusted_keys=enrolled)
        assert ok.healthy is False  # fresh but unenforced box
    finally:
        try:
            h = cng.open_platform_provider()
            try:
                if cng.device_key_exists(h, key_name):
                    k = cng.open_device_key(h, key_name)
                    cng.delete_key(k)
            finally:
                cng.close_handle(h)
        except Exception:
            pass


def test_evaluate_policy_pure_both_directions():
    good = {"secure_boot": True, "vbs_status": 2, "hvci_running": True,
            "measured_boot_log": True, "native": "ts_rt 1.0.0 [rustc x]"}
    healthy, reasons = ta.evaluate_policy(good)
    assert healthy is True and reasons == []
    for bad_key, bad_val in (("secure_boot", False), ("vbs_status", 0),
                             ("hvci_running", None), ("measured_boot_log", False),
                             ("native", None)):
        bad = dict(good)
        bad[bad_key] = bad_val
        healthy, reasons = ta.evaluate_policy(bad)
        assert healthy is False and reasons
    healthy, reasons = ta.evaluate_policy("not-a-dict")
    assert healthy is False


def test_pubkey_and_envelope_validation():
    with pytest.raises(ta.AttestError):
        ta._parse_pubkey_blob(b"\x00" * 71)
    with pytest.raises(ta.AttestError):
        ta._parse_pubkey_blob(b"\xFF" * 72)  # bad magic
    with pytest.raises(ta.AttestError):
        ta._verify_tpm_sig(b"\x00" * 72, b"\x00" * 32, b"\x00" * 64)
    with pytest.raises(ta.AttestError):
        ta._verify_tpm_sig(b"\x00" * 72, b"\x00" * 32, b"short")
    with pytest.raises(ta.AttestError):
        ta.appraise_evidence({"v": 999}, b"\x00" * 32)
    with pytest.raises(ta.AttestError):
        ta.produce_evidence(b"short-nonce")


def test_unanchored_evidence_rejected_by_default(monkeypatch):
    """Audit Finding 1 & 4: strict mode is default; unanchored TOFU rejected."""
    cng = _cng_or_skip()
    monkeypatch.delenv("P2P_LAB_MODE", raising=False)
    for v in ("P2P_TS_MODE", "P2P_PRODUCTION", "SECURE_P2P_PRODUCTION"):
        monkeypatch.delenv(v, raising=False)
    key_name = _unique_key()
    nonce = os.urandom(32)
    try:
        env = ta.produce_evidence(nonce, key_name)
        # Calling without trusted_keys MUST fail closed by default
        with pytest.raises(ta.AttestError) as excinfo:
            ta.appraise_evidence(env, nonce)
        assert "trusted_keys enrollment required" in str(excinfo.value)
    finally:
        try:
            h = cng.open_platform_provider()
            try:
                if cng.device_key_exists(h, key_name):
                    k = cng.open_device_key(h, key_name)
                    cng.delete_key(k)
            finally:
                cng.close_handle(h)
        except Exception:
            pass


def test_enrollment_binding_refuses_substituted_key(monkeypatch):
    """Audit Finding 4: self-supplied pub alone must not authorize.

    An attacker key (valid sig under attacker pub) passes the raw crypto
    check but MUST fail when the verifier pins the enrolled device key.
    Strict mode without enrollment MUST fail closed.
    """
    cng = _cng_or_skip()
    monkeypatch.delenv("P2P_LAB_MODE", raising=False)
    for v in ("P2P_TS_MODE", "P2P_PRODUCTION"):
        monkeypatch.delenv(v, raising=False)
    key_name = _unique_key()
    nonce = os.urandom(32)
    try:
        env = ta.produce_evidence(nonce, key_name)
        enrolled = {key_name: env["pub"]}
        # Correct enrollment passes.
        ok = ta.appraise_evidence(env, nonce, trusted_keys=enrolled)
        assert ok.kid == key_name
        # Attacker substitutes their own pub+sig with healthy posture:
        # build a forged envelope signed by a DIFFERENT key.
        other_name = key_name + "-ATTACKER"
        forged = ta.produce_evidence(nonce, other_name)
        forged_mix = dict(env)
        forged_mix["sig"] = forged["sig"]
        forged_mix["pub"] = forged["pub"]
        # Raw check without enrollment fails closed. With enrollment it refuses attacker pub.
        with pytest.raises(ta.AttestError):
            ta.appraise_evidence(forged_mix, nonce, trusted_keys=enrolled)
        # Unenrolled kid refuses.
        with pytest.raises(ta.AttestError):
            ta.appraise_evidence(forged, nonce, trusted_keys=enrolled)
    finally:
        try:
            h = cng.open_platform_provider()
            try:
                for kn in (key_name, key_name + "-ATTACKER"):
                    try:
                        if cng.device_key_exists(h, kn):
                            k = cng.open_device_key(h, kn)
                            cng.delete_key(k)
                    except Exception:
                        pass
            finally:
                cng.close_handle(h)
        except Exception:
            pass


def test_lab_mode_explicit_opt_in_still_refuses_tofu(monkeypatch):
    """TOFU is never permitted: lab mode downgrades posture, not identity trust."""
    cng = _cng_or_skip()
    monkeypatch.setenv("P2P_LAB_MODE", "1")
    key_name = _unique_key()
    nonce = os.urandom(32)
    try:
        env = ta.produce_evidence(nonce, key_name)
        # Even in explicit lab mode, unanchored appraisal must fail closed.
        with pytest.raises(ta.AttestError):
            ta.appraise_evidence(env, nonce)
    finally:
        try:
            h = cng.open_platform_provider()
            try:
                if cng.device_key_exists(h, key_name):
                    k = cng.open_device_key(h, key_name)
                    cng.delete_key(k)
            finally:
                cng.close_handle(h)
        except Exception:
            pass
