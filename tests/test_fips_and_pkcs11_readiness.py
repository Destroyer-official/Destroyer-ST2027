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
import ntpath
import os
import secrets
import shutil
import ssl
import subprocess  # nosec: B404
import sys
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
    prog_files = os.environ.get("ProgramFiles") or "C:\\Program Files"
    target_lib = ntpath.join(prog_files, "Yubico", "Yubico PIV Tool", "bin", "libykcs11.dll")
    monkeypatch.setattr(phi, "IS_WINDOWS", True)
    monkeypatch.setattr(phi.os.path, "exists", lambda p: p == target_lib)
    monkeypatch.delenv("SOFTHSM2_LIB", raising=False)
    found = phi._find_windows_pkcs11_libraries()
    assert target_lib in found


def _locate_softhsm2_installation() -> tuple[Path | None, Path | None, Path | None]:
    """Discover SoftHSM2 shared library, config, and CLI dynamically without hardcoded drive paths."""
    util_which = shutil.which("softhsm2-util")
    util_bin = Path(util_which) if util_which else None
    shsm_roots: list[Path] = []
    if os.environ.get("SOFTHSM2_ROOT"):
        shsm_roots.append(Path(os.environ["SOFTHSM2_ROOT"]))
    if util_bin is not None:
        shsm_roots.append(util_bin.parent.parent)
    if os.name == "nt":
        for var in ("ProgramFiles", "ProgramW6432"):
            if os.environ.get(var):
                shsm_roots.append(Path(os.environ[var]) / "SoftHSM2")
        if os.environ.get("SystemDrive"):
            shsm_roots.append(Path(os.environ["SystemDrive"] + os.sep) / "SoftHSM2")

    if util_bin is None:
        exe_name = "softhsm2-util.exe" if os.name == "nt" else "softhsm2-util"
        for root in shsm_roots:
            cand = root / "bin" / exe_name
            if cand.exists():
                util_bin = cand
                break

    lib_candidates: list[Path] = []
    if os.environ.get("SOFTHSM2_LIB"):
        lib_candidates.append(Path(os.environ["SOFTHSM2_LIB"]))
    if os.name == "nt":
        dll_name = "softhsm2-x64.dll" if sys.maxsize > 2**32 else "softhsm2.dll"
        for root in shsm_roots:
            lib_candidates.append(root / "lib" / dll_name)
    else:
        lib_candidates.extend([
            Path("/usr/lib/softhsm/libsofthsm2.so"),
            Path("/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so"),
            Path("/usr/local/lib/softhsm/libsofthsm2.so"),
        ])

    lib_path = next((p for p in lib_candidates if p.exists()), None)

    conf_candidates: list[Path] = []
    if os.environ.get("SOFTHSM2_CONF"):
        conf_candidates.append(Path(os.environ["SOFTHSM2_CONF"]))
    for root in shsm_roots:
        conf_candidates.append(root / "etc" / "softhsm2.conf")
    conf_path = next((p for p in conf_candidates if p.exists()), None)
    return lib_path, conf_path, util_bin


def test_softhsm2_lab_session_and_production_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    lib_path, conf_path, _ = _locate_softhsm2_installation()
    if lib_path is None or (os.name == "nt" and conf_path is None):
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


def test_softhsm2_nc3_dual_officer_roundtrip_and_prod_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exercise PKCS11HardwareTokenBackend + NC3 dual-officer EAM via SoftHSM2 in test mode,
    while proving P2P_PRODUCTION=1 strictly rejects SoftHSM2 software custody.
    """
    _, _, util_bin = _locate_softhsm2_installation()
    if util_bin is None:
        pytest.skip("softhsm2-util not installed on this host")

    pytest.importorskip("pkcs11")

    tokens_dir = tmp_path / "softhsm_tokens"
    tokens_dir.mkdir()
    conf = tmp_path / "softhsm2.conf"
    conf.write_text(
        f"directories.tokendir = {tokens_dir.as_posix()}\nobjectstore.backend = file\nlog.level = INFO\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SOFTHSM2_CONF", str(conf))

    so_pin = secrets.token_hex(4)
    user_pin = secrets.token_hex(4)
    init_cmd = [str(util_bin)]
    win_mod = util_bin.parent.parent / "lib" / "softhsm2.dll"
    if win_mod.exists():
        init_cmd.extend(["--module", str(win_mod)])
    init_cmd.extend([
        "--init-token", "--free", "--label", "ST2027-TEST-TOK",
        "--so-pin", so_pin, "--pin", user_pin,
    ])
    res = subprocess.run(init_cmd, capture_output=True, text=True, check=False)  # nosec: B603
    if res.returncode != 0:
        pytest.skip(f"softhsm2-util unavailable for token init: {res.stderr}")

    # SoftHSM2 reads SOFTHSM2_CONF once per process during C_Initialize; run the
    # ephemeral token roundtrip and production refusal in an isolated subprocess.
    script = """
import os, sys, json
import nc3_nuclear_command as nc3

user_pin = sys.argv[1]
os.environ.pop("P2P_PRODUCTION", None)
backend = nc3.PKCS11HardwareTokenBackend(pin=user_pin, token_label_filter="ST2027-TEST-TOK")
assert backend.is_available() is True, f"Expected SoftHSM2 available, lib={backend._library_path}"
backend.register_key("OFFICER-ALPHA")
backend.register_key("OFFICER-BRAVO")
pk1 = backend.get_public_key_der("OFFICER-ALPHA")
pk2 = backend.get_public_key_der("OFFICER-BRAVO")

ctrl = nc3.NC3CommandController()
off1 = nc3.OfficerIdentity(
    officer_id="COL_ALPHA", rank="O-6", duty_title="CDR",
    public_key=b"\\x00" * 2592, auth_scheme="PKCS11-ECDSA-P384",
    token_label="OFFICER-ALPHA", token_pubkey=pk1,
)
off2 = nc3.OfficerIdentity(
    officer_id="CAPT_BRAVO", rank="O-6", duty_title="XO",
    public_key=b"\\x00" * 2592, auth_scheme="PKCS11-ECDSA-P384",
    token_label="OFFICER-BRAVO", token_pubkey=pk2,
)
ch = ctrl.issue_hardware_challenge(expiry_seconds=30.0)
r1 = ctrl.create_token_backed_response(off1, ch, backend)
r2 = ctrl.create_token_backed_response(off2, ch, backend)
assert len(r1.auth_signature) == 96
assert len(r2.auth_signature) == 96
assert ctrl.verify_dual_hardware_responses(
    ch, r1, r2, b"\\x00" * 2592, b"\\x00" * 2592,
    officer_1_auth={"scheme": "PKCS11-ECDSA-P384", "token_pubkey": pk1},
    officer_2_auth={"scheme": "PKCS11-ECDSA-P384", "token_pubkey": pk2},
) is True

os.environ["P2P_PRODUCTION"] = "1"
prod_backend = nc3.PKCS11HardwareTokenBackend(pin=user_pin, token_label_filter="ST2027-TEST-TOK")
assert prod_backend.is_available() is False
print("SUBPROC_SOFTHSM2_OK")
"""
    env = os.environ.copy()
    env["SOFTHSM2_CONF"] = str(conf)
    for k in ("P2P_PRODUCTION", "SECURE_P2P_PRODUCTION"):
        env.pop(k, None)
    run_res = subprocess.run(  # nosec: B603
        [sys.executable, "-c", script, user_pin],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_res.returncode == 0, run_res.stdout + "\n" + run_res.stderr
    assert "SUBPROC_SOFTHSM2_OK" in run_res.stdout
