"""Tests for OpenSSL FIPS 140-3 provider verification and PKCS#11 / SoftHSM2 readiness.

These tests verify real cryptographic behavior against the host's libcrypto-3
and PKCS#11 modules without spoofing hardware custody or CMVP validation:
- On hosts with OpenSSL FIPS installed, ``?fips=yes`` fetches AES-256-GCM and
  SHA-256 from the ``fips`` provider while refusing non-FIPS MD5, and
  ``ts_hw_layer.require_fips_module()`` still refuses TOP SECRET use without a
  signed CMVP validation record.
- On CI hosts without host FIPS or SoftHSM2 installed, CI-safe fallback checks
  assert fail-closed refusal cleanly.
"""

import ctypes
import os
import ssl
from pathlib import Path

import pytest

import hw_readiness as hw
import platform_hsm_interface as phi
import ts_hw_layer as ts


def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "P2P_TS_MODE",
        "P2P_PRODUCTION",
        "SECURE_P2P_PRODUCTION",
        "P2P_FIPS_RECORD",
        "P2P_TEMPEST_REGISTRY",
        "P2P_DIODE_REGISTRY",
    ):
        monkeypatch.delenv(var, raising=False)


def test_fips_provider_live_aead_and_non_fips_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    prov = ts.check_fips_provider()
    cipher_probe = ts.check_fips_cipher()

    if not prov.provider_loaded:
        assert cipher_probe["ok"] is False
        with pytest.raises(ts.TSRequiredError):
            ts.require_fips_module()
        return

    assert prov.openssl_info >= (3, 1)
    assert prov.provider_name == "fips"
    assert cipher_probe == {"ok": True, "provider": "fips"}

    lib_path = ts._libcrypto_path()
    assert lib_path is not None
    lib = ctypes.CDLL(lib_path)

    lib.EVP_MD_fetch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_MD_fetch.restype = ctypes.c_void_p
    lib.EVP_MD_get0_provider.argtypes = [ctypes.c_void_p]
    lib.EVP_MD_get0_provider.restype = ctypes.c_void_p
    lib.EVP_MD_free.argtypes = [ctypes.c_void_p]
    lib.EVP_MD_free.restype = None
    lib.OSSL_PROVIDER_get0_name.argtypes = [ctypes.c_void_p]
    lib.OSSL_PROVIDER_get0_name.restype = ctypes.c_char_p

    sha256_md = lib.EVP_MD_fetch(None, b"SHA256", b"fips=yes")
    assert sha256_md is not None
    try:
        sha256_prov = lib.EVP_MD_get0_provider(sha256_md)
        assert sha256_prov is not None
        assert lib.OSSL_PROVIDER_get0_name(sha256_prov) == b"fips"
    finally:
        lib.EVP_MD_free(sha256_md)

    md5_md = lib.EVP_MD_fetch(None, b"MD5", b"fips=yes")
    if md5_md:
        lib.EVP_MD_free(md5_md)
    assert not md5_md, "MD5 must be refused under mandatory fips=yes property query"

    # Co-activation with default provider must keep TLS and cryptography AESGCM healthy.
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = AESGCM.generate_key(256)
    nonce = b"fips-nonce12"
    ct = AESGCM(key).encrypt(nonce, b"cnsa-fips-check", b"aad")
    assert AESGCM(key).decrypt(nonce, ct, b"aad") == b"cnsa-fips-check"
    ctx = ssl.create_default_context()
    assert ctx is not None


def test_fips_source_build_without_cmvp_still_refuses_ts(monkeypatch: pytest.MonkeyPatch) -> None:
    _clean_env(monkeypatch)
    with pytest.raises(ts.TSRequiredError):
        ts.require_fips_module()


def test_hw_readiness_verdicts_and_honesty() -> None:
    verdicts = hw.collect()
    ids = tuple(v.id for v in verdicts)
    assert ids == ("admin", "secure_boot", "vbs_hvci", "dma", "tpm", "hsm", "fips")
    for v in verdicts:
        assert v.status in (hw.HAVE, hw.MISSING, hw.UNKNOWN)

    fips_verdict = next(v for v in verdicts if v.id == "fips")
    fips_probe = ts.check_fips_provider()
    if fips_probe.provider_loaded:
        assert fips_verdict.status == hw.HAVE
    else:
        assert fips_verdict.status == hw.MISSING


def test_windows_yubikey_driver_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    target_lib = "C:\\Program Files\\Yubico\\Yubico PIV Tool\\bin\\libykcs11.dll"
    monkeypatch.setattr(phi, "IS_WINDOWS", True)
    monkeypatch.setattr(phi.os.path, "exists", lambda p: p == target_lib)
    monkeypatch.delenv("SOFTHSM2_LIB", raising=False)
    found = phi._find_windows_pkcs11_libraries()
    assert target_lib in found


def test_softhsm2_lab_session_and_production_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    candidates = [
        (Path(r"C:\SoftHSM2\lib\softhsm2-x64.dll"), Path(r"C:\SoftHSM2\etc\softhsm2.conf")),
        (Path("/usr/lib/softhsm/libsofthsm2.so"), None),
        (Path("/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"), None),
    ]
    lib_path = None
    conf_path = None
    for cand_lib, cand_conf in candidates:
        if cand_lib.exists() and (cand_conf is None or cand_conf.exists()):
            lib_path = cand_lib
            conf_path = cand_conf
            break

    if lib_path is None:
        pytest.skip("SoftHSM2 library not installed on this host")

    pkcs11 = pytest.importorskip("pkcs11")
    if conf_path is not None and not os.environ.get("SOFTHSM2_CONF"):
        monkeypatch.setenv("SOFTHSM2_CONF", str(conf_path))

    lib = pkcs11.lib(str(lib_path))
    slots = list(lib.get_slots(token_present=True))
    assert slots, f"Expected at least one initialized SoftHSM2 token in {lib_path}"

    # Verify software SoftHSM2 never passes as production hardware custody in ts_hw_layer.
    monkeypatch.setenv("P2P_PRODUCTION", "1")
    att = ts.probe_hardware_custody()
    if att.hardware:
        assert "softhsm" not in att.detail.lower()
        assert "softhsm" not in att.provider_type.lower()
