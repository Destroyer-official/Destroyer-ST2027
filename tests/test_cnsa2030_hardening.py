"""Regression tests for 2027-2030+ CNSA 2.0, SP 800-208 firmware signing, crypto agility, CDS AEAD, and web mTLS GET enforcement."""

import io
import json
from unittest.mock import MagicMock

import pytest


def test_cnsa2_phase_milestones_and_sp800_208_firmware_rules(monkeypatch):
    from cnsa2_policy_engine import CNSA2PolicyEngine, SecurityPolicyViolation

    monkeypatch.setenv("CNSA_2027_STRICT", "1")
    monkeypatch.setenv("P2P_CNSA_PHASE", "2031_FULL_MANDATE")
    eng = CNSA2PolicyEngine()
    assert eng.cnsa_phase == "2031_FULL_MANDATE"
    assert eng.validate_phase_policy("ML-KEM-1024", "kem") is True
    assert eng.validate_phase_policy("ML-DSA-87", "signature") is True
    assert eng.validate_firmware_signing_algorithm("LMS-SHA256") is True
    assert eng.validate_firmware_signing_algorithm("XMSS-SHA256") is True

    for forbidden_fw in ("SLH-DSA-256f", "HSS", "XMSS-MT"):
        with pytest.raises(SecurityPolicyViolation):
            eng.validate_firmware_signing_algorithm(forbidden_fw)

    for classical in ("P-384", "P-521", "RSA-3072", "X25519", "Ed25519"):
        with pytest.raises(SecurityPolicyViolation):
            eng.validate_phase_policy(classical, "kem")


def test_crypto_agility_default_aead_roundtrip_and_bounds():
    from crypto_agility_2027 import AEADProvider, get_default_aead

    aead = get_default_aead()
    assert isinstance(aead, AEADProvider)
    assert aead.name == "AES-256-GCM"

    key = b"\x11" * 32
    nonce = b"\x22" * 12
    aad = b"TOP-SECRET-HEADER"
    ct = aead.encrypt(key, nonce, b"CNSA-2027-PAYLOAD", aad)
    assert aead.decrypt(key, nonce, ct, aad) == b"CNSA-2027-PAYLOAD"

    with pytest.raises(Exception):
        aead.decrypt(key, nonce, ct, b"TAMPERED-AAD")
    with pytest.raises(ValueError):
        aead.encrypt(b"\x11" * 16, nonce, b"x")
    with pytest.raises(ValueError):
        aead.encrypt(key, b"\x22" * 8, b"x")


def test_nist_level5_engine_strict_cnsa2_parity(monkeypatch):
    from nist_level5_policy_engine import NISTLevel5PolicyEngine, SecurityViolation

    monkeypatch.setenv("CNSA_2027_STRICT", "1")
    eng = NISTLevel5PolicyEngine()
    sha384 = eng.validate_algorithm_security_level("SHA-384")
    assert sha384.security_bits == 192
    assert eng.validate_algorithm_security_level("ML-KEM-1024").compliant is True
    assert eng.validate_algorithm_security_level("AES-256-GCM").compliant is True

    for non_cnsa in ("ChaCha20-Poly1305", "FALCON-1024", "HQC-256", "SLH-DSA-256f"):
        with pytest.raises(SecurityViolation):
            eng.validate_algorithm_security_level(non_cnsa)


def test_cjadc2_cross_domain_guard_uses_aes256gcm_and_refuses_legacy_in_prod(tmp_path, monkeypatch):
    import cjadc2_cross_domain_guard as cdg

    guard = cdg.CrossDomainGuard(
        node_clearance=cdg.SecurityClassification.TOP_SECRET,
        authorized_caveats={cdg.SecurityCaveat.NOFORN},
        audit_dir=tmp_path,
    )
    master = b"\x33" * 32
    env = guard.encrypt_compartment_payload(
        master,
        cdg.SecurityClassification.SECRET,
        cdg.SecurityCaveat.NOFORN,
        b"COALITION-GUARD-DATA",
    )
    assert env["aead_alg"] == "AES-256-GCM"
    pt = guard.decrypt_compartment_payload(
        master, env, cdg.SecurityClassification.TOP_SECRET, {cdg.SecurityCaveat.NOFORN}
    )
    assert pt == b"COALITION-GUARD-DATA"

    monkeypatch.setenv("CNSA_2027_STRICT", "1")
    legacy_env = dict(env)
    legacy_env["aead_alg"] = "ChaCha20-Poly1305"
    with pytest.raises(cdg.CrossDomainPolicyViolation, match="AES-256-GCM"):
        guard.decrypt_compartment_payload(
            master, legacy_env, cdg.SecurityClassification.TOP_SECRET, {cdg.SecurityCaveat.NOFORN}
        )


def test_tactical_web_console_do_get_requires_mtls_in_production(monkeypatch):
    import tactical_web_console as twc

    monkeypatch.setenv("P2P_PRODUCTION", "1")
    for path in ("/api/status", "/api/sovereignty", "/api/auth/webauthn/challenge"):
        handler = twc.TacticalWebHandler.__new__(twc.TacticalWebHandler)
        handler.path = path
        handler.headers = {}
        handler.wfile = io.BytesIO()
        handler.send_response = MagicMock()
        handler.send_header = MagicMock()
        handler.end_headers = MagicMock()
        handler.connection = MagicMock()
        handler.connection.getpeercert = MagicMock(return_value=None)
        handler.do_GET()
        body = json.loads(handler.wfile.getvalue().decode("utf-8"))
        handler.send_response.assert_called_once_with(403)
        assert "CAC/PIV mTLS" in body.get("error", "")


def test_openssl_cnsa2_posture_has_no_classical_fallback():
    from pathlib import Path
    cnf = Path("openssl_cnsa2_posture.cnf").read_text(encoding="utf-8")
    groups_line = next(ln for ln in cnf.splitlines() if ln.strip().startswith("Groups"))
    tokens = [g.strip().lower() for g in groups_line.split("=", 1)[1].split(":")]
    assert "secp384r1mlkem1024" in tokens
    assert "secp384r1" not in tokens


def test_network_adversary_resistance_uses_aes256gcm():
    import network_adversary_resistance as nar

    assert not hasattr(nar, "ChaCha20Poly1305")
    oe = nar.OnionEncryption()
    key = b"\x44" * 32
    ct = oe.encrypt_layer(b"ONION-CNSA2-2027", key)
    assert oe.decrypt_layer(ct, key) == b"ONION-CNSA2-2027"
    with pytest.raises(nar.OnionEncryptionError):
        oe.decrypt_layer(ct[:-1] + bytes([ct[-1] ^ 0xFF]), key)


def test_multi_device_sync_uses_aes256gcm_and_refuses_chacha_in_strict(tmp_path, monkeypatch):
    from multi_device_manager import MultiDeviceManager

    mgr = MultiDeviceManager.__new__(MultiDeviceManager)
    key = b"\x55" * 32
    ct = mgr._encrypt_sync_message(key, b"DEVICE-SYNC-SECRET", 7, "sess-1")
    assert ct.startswith(MultiDeviceManager._SYNC_GCM_PREFIX)
    assert mgr._decrypt_sync_message(key, ct, 7, "sess-1") == b"DEVICE-SYNC-SECRET"

    monkeypatch.setenv("CNSA_2027_STRICT", "1")
    with pytest.raises(RuntimeError, match="Legacy non-CNSA ChaCha20-Poly1305"):
        mgr._decrypt_sync_message(key, b"LEGACY_NO_PREFIX" * 4, 7, "sess-1")


def test_production_pqc_algorithms_refuses_falcon_and_sphincs_in_strict(monkeypatch):
    import production_pqc_algorithms as ppa

    monkeypatch.setenv("CNSA_2027_STRICT", "1")
    with pytest.raises(ppa.ProductionPQCError, match="FALCON-1024"):
        ppa.ProductionFALCON1024()
    with pytest.raises(ppa.ProductionPQCError, match="SPHINCS"):
        ppa.ProductionSPHINCS256s()


def test_tls_channel_manager_strict_cnsa_ciphersuite_and_no_classical_groups():
    from pathlib import Path
    src = Path("tls_channel_manager.py").read_text(encoding="utf-8")
    assert 'context.set_ciphersuites("TLS_AES_256_GCM_SHA384")' in src
    assert "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256" not in src
    assert 'for group in ["P-521", "P-384", "x25519"]' not in src


def test_enhanced_audit_logger_uses_hmac_sha384_and_refuses_sha256_in_strict(tmp_path, monkeypatch):
    from enhanced_audit_logging import HashChainAuditLogger

    monkeypatch.setenv("P2P_AUDIT_CHAIN_KEY", "cnsa-2027-audit-chain-key-32bytes!!")
    db_file = tmp_path / "audit.db"
    logger_inst = HashChainAuditLogger(db_path=str(db_file))
    mac = logger_inst._anchor_hmac(1, "0" * 64)
    assert isinstance(mac, str) and len(mac) == 96  # SHA-384 hex digest

    anchor_path = tmp_path / "audit.db.head.anchor"
    anchor_data = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert anchor_data["alg"] == "hmac-sha384"

    monkeypatch.setenv("CNSA_2027_STRICT", "1")
    anchor_data["alg"] = "hmac-sha256"
    anchor_data["mac"] = logger_inst._anchor_hmac(anchor_data["seq"], anchor_data["head_hash"], legacy_sha256=True)
    anchor_path.write_text(json.dumps(anchor_data), encoding="utf-8")
    with pytest.raises(RuntimeError, match="Legacy SHA-256"):
        logger_inst._verify_head_anchor()


def test_secure_key_manager_cnsa2_algorithm_allowlist_and_pq_keygen(monkeypatch):
    from secure_key_manager import SecureKeyManager, SecureProcessIsolation, SecurityPolicyViolationError

    mgr = SecureKeyManager(in_memory_only=True)
    assert mgr.store_key(b"\x11" * 32, "k_mldsa", algorithm="ML-DSA-87") is True
    assert mgr.store_key(b"\x22" * 32, "k_hkdf", algorithm="HKDF-SHA384") is True

    monkeypatch.setenv("CNSA_2027_STRICT", "1")
    for non_cnsa in ("ChaCha20-Poly1305", "FALCON-1024"):
        with pytest.raises(SecurityPolicyViolationError):
            mgr.store_key(b"\x33" * 32, f"bad_{non_cnsa}", algorithm=non_cnsa)

    iso = SecureProcessIsolation.__new__(SecureProcessIsolation)
    iso._initialized = True
    iso.crypto_process = None
    sk, pk = iso.generate_keypair()  # defaults to ml-kem-1024
    assert len(pk) == 1568 and len(sk) == 3168

    with pytest.raises(SecurityPolicyViolationError, match="X25519"):
        iso.generate_keypair("x25519")


def test_threshold_share_storage_uses_enc_share_v3_sha384_salt(tmp_path, monkeypatch):
    from threshold_cryptography import DistributedKeyStorage

    dks = DistributedKeyStorage.__new__(DistributedKeyStorage)
    dks.storage_locations = [tmp_path]
    dks._master_kek = b"\x77" * 32
    blob = dks._encrypt_share_data("thresh-key-1", 2, b"SHARE-PAYLOAD-BYTES")
    assert blob.startswith(b"ENC_SHARE\x03")
    assert dks._decrypt_share_data("thresh-key-1", 2, blob) == b"SHARE-PAYLOAD-BYTES"


