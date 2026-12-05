#!/usr/bin/env python3
"""
Phase 3 Production Hardening & Cross-Plane Integration Regression Suite.

Covers Phase 3A (air-gap data diodes & FSO Xorshift parity), Phase 3B
(Chameleon, Blinded CDS, NC3 MPC, Group Ratchet TPI, PQ-ZKP, SDR DSSS),
and Phase 3C (Noise_XXhfs custom signer, CNSA2 hybrid KEX, CA/HPKP/TOFU,
military no-fallback check, and SessionManager DoubleRatchet binding).
"""

import asyncio
import hashlib
import os
import socket
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_fso_xorshift32_fountain_neighbors_parity():
    """Python FSO fallback degree/neighbor PRNG matches Rust CoreFsoTransceiver."""
    import struct
    from hardware.visual_airgap_diode import (
        TEMPEST_SCRAMBLER_POLY,
        VISUAL_PREAMBLE,
        VisualAirgapDiodeTransceiver,
    )
    import destroyer_core._native as native

    # Sanity check: _fountain_neighbors(seed, k) never duplicates indices and respects k bounds.
    for seed in (1, 0xA5A5_5A5A, 0xFFFF_FFFF):
        nbrs = VisualAirgapDiodeTransceiver._fountain_neighbors(seed, 16)
        assert 1 <= len(nbrs) <= 16  # nosec: B101
        assert len(set(nbrs)) == len(nbrs)  # nosec: B101
        assert all(0 <= idx < 16 for idx in nbrs)  # nosec: B101

    payload = b"AIRGAP-OPTICAL-XORSHIFT32-PARITY-PAYLOAD-" * 6
    sym_size = 32
    k = (len(payload) + sym_size - 1) // sym_size
    pkts = native.CoreFsoTransceiver.encode_fountain_packets(payload, sym_size, k * 6, 1)
    assert native.CoreFsoTransceiver.decode_fountain_packets(
        [bytes(p) for p in pkts], k, sym_size, len(payload)
    ) == payload  # nosec: B101

    # Wrap raw Rust fountain packets into TEMPEST optical frames and decode in Python fallback!
    wrapped = []
    for pkt in pkts:
        scrambler = TEMPEST_SCRAMBLER_POLY
        scrambled = bytearray()
        for b in bytes(pkt):
            scrambler = ((scrambler << 1) ^ (0x04C11DB7 if (scrambler & 0x80000000) else 0)) & 0xFFFFFFFF
            scrambled.append(b ^ (scrambler & 0xFF))
        wrapped.append(VISUAL_PREAMBLE + struct.pack(">H", len(pkt)) + bytes(scrambled))

    tx = VisualAirgapDiodeTransceiver()
    recovered = tx._py_decode_stream(wrapped, len(payload), sym_size, k)
    assert recovered == payload  # nosec: B101


def test_noise_pq_custom_signer_domain_separation_m2_and_m3():
    """Custom HSM-style signer(raw_bytes) succeeds across both M2 and M3."""
    import noise_pq
    from liboqs_wrapper import LibOQS_MLDSA_87

    mldsa = LibOQS_MLDSA_87()
    pk_i, sk_i = mldsa.keygen()
    pk_r, sk_r = mldsa.keygen()

    # Pass sig_sk=None so internal _sign cannot run; force raw signer callbacks.
    init = noise_pq.NoiseSession(is_initiator=True, sig_pk=pk_i, sig_sk=None)
    resp = noise_pq.NoiseSession(is_initiator=False, sig_pk=pk_r, sig_sk=None)

    m1 = noise_pq.initiator_hello(init)
    m2 = noise_pq.responder_reply(resp, m1, signer=lambda msg: mldsa.sign(sk_r, msg))
    noise_pq.initiator_finish(init, m2, expected_peer_pk=pk_r)
    assert init._peer_sig_pk == pk_r  # nosec: B101

    m3 = noise_pq.initiator_complete(init, signer=lambda msg: mldsa.sign(sk_i, msg))
    noise_pq.responder_complete(resp, m3, expected_peer_pk=pk_i)
    assert resp._peer_sig_pk == pk_i  # nosec: B101

    k_i_send, k_i_recv, h_i = noise_pq.split_session(init)
    k_r_send, k_r_recv, h_r = noise_pq.split_session(resp)
    assert k_i_send == k_r_recv and k_i_recv == k_r_send and h_i == h_r  # nosec: B101


def test_native_core_diode_and_ratchet_and_pqzkp_prod_gates(monkeypatch):
    """Rust PyO3 bindings enforce sender pinning, TPI, and PQ-ZKP fail-closed gates."""
    import destroyer_core._native as native

    monkeypatch.setenv("P2P_PRODUCTION", "1")

    # 1. CoreDiodeReceiver refuses unpinned None sender in production.
    with pytest.raises((PermissionError, ValueError)):
        native.CoreDiodeReceiver(None)

    # 2. CoreGroupRatchet refuses un-authorized advance_epoch in production.
    ratchet = native.CoreGroupRatchet("grp-p3", "member-a", b"\x11" * 48)
    with pytest.raises((PermissionError, ValueError)):
        ratchet.advance_epoch(b"\x22" * 48)

    # 3. CorePqZkp rejects malformed 31-byte nullifiers instead of skipping them.
    with pytest.raises(ValueError, match="nullifier"):
        native.CorePqZkp.verify_identity_wire(
            b"\x00" * 10, b"\x11" * 32, b"\x22" * 32, 1, [b"\x01" * 31], None
        )


def test_cjadc2_blinded_guard_redacts_secret_and_verifies_token():
    """Python BlindedCrossDomainGuard redacts dirty keywords and checks token commitment."""
    from cjadc2_blinded_guard import (
        BlindedClearanceToken,
        BlindedCrossDomainGuard,
        DirtyWordViolationError,
        SecurityLevel,
    )

    guard = BlindedCrossDomainGuard("GUARD-P3", filter_key=b"\x42" * 32)
    guard.add_prohibited_pattern("OP_OMEGA_SECRET")

    tok_src = BlindedClearanceToken(SecurityLevel.SECRET, 0x01, b"\x77" * 32)
    tok_dst = BlindedClearanceToken(SecurityLevel.SECRET, 0x01, b"\x88" * 32)
    tokens = guard.tokenize_and_blind("status normal OP_OMEGA_SECRET confirmed")

    with pytest.raises(DirtyWordViolationError) as exc:
        guard.evaluate_egress("HIGH", "LOW", tok_src, tok_dst, tokens, b"ciphertext")
    assert "OP_OMEGA_SECRET" not in str(exc.value)  # nosec: B101

    assert tok_src.verify_commitment() is True  # nosec: B101
    tok_src.level = SecurityLevel.TOP_SECRET
    assert tok_src.verify_commitment() is False  # nosec: B101


def test_tactical_data_diode_completed_tx_replay_blocked():
    """tactical_data_diode.DiodeReceiver blocks replay of completed tx_id packets."""
    from tactical_data_diode import (
        CauchyErasureCoder,
        DIODE_MAGIC,
        DiodePacket,
        DiodeReceiver,
        DiodeTransmitter,
    )

    port = _free_udp_port()
    wire_key = b"\x33" * 32
    rx = DiodeReceiver(bind_host="127.0.0.1", bind_port=port, wire_key=wire_key)
    tx = DiodeTransmitter(target_host="127.0.0.1", target_port=port, wire_key=wire_key)
    try:
        payload = b"TACTICAL-SIMPLEX-NO-REPLAY-PAYLOAD"
        tx_id = tx.send_payload(payload, k=4, m=2, burst_interpacket_delay_ms=0.0)
        recovered = rx.receive_payload(timeout_seconds=2.0)
        assert recovered == payload  # nosec: B101
        assert tx_id in rx._completed_tx_ids  # nosec: B101

        # Replaying K packets with the same completed tx_id must NOT decode again.
        coder = CauchyErasureCoder(4, 2)
        chunk_sz = (len(payload) + 3) // 4
        padded = payload + b"\x00" * (chunk_sz * 4 - len(payload))
        encoded = coder.encode([padded[i * chunk_sz:(i + 1) * chunk_sz] for i in range(4)])
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for idx, chunk in enumerate(encoded):
                wire = DiodePacket(
                    DIODE_MAGIC,
                    tx_id,
                    len(payload),
                    chunk_sz,
                    4,
                    2,
                    idx,
                    hashlib.sha3_256(chunk).digest(),
                    chunk,
                ).serialize(mac_key=wire_key)
                sock.sendto(wire, ("127.0.0.1", port))
        finally:
            sock.close()

        assert rx.receive_payload(timeout_seconds=0.15) is None  # nosec: B101
    finally:
        tx.close()
        rx.close()


def test_phase3c_policy_and_ca_and_enforcer_hardening(monkeypatch):
    """CNSA2 hybrid KEX, Military no-fallback validation, and CA HPKP/loopback production gates."""
    from ca_services import CAExchange
    from cnsa2_policy_engine import CNSA2PolicyEngine, SecurityPolicyViolation
    from military_security_enforcement import MilitarySecurityEnforcement, MilitarySecurityError

    engine = CNSA2PolicyEngine()
    with pytest.raises(SecurityPolicyViolation):
        engine.validate_hybrid_kex("X25519", "ML-KEM-1024", "HKDF-SHA384")
    assert engine.validate_hybrid_kex("P-384", "ML-KEM-1024", "HKDF-SHA384") is True  # nosec: B101
    assert engine.validate_hybrid_kex("P-521", "ML-KEM-1024", "HKDF-SHA384") is True  # nosec: B101

    enforcer = MilitarySecurityEnforcement()
    with pytest.raises(MilitarySecurityError):
        enforcer.validate_no_fallbacks("software_mock_kms")

    # Ensure clean env (collection of other test modules may set P2P_ALLOW_LOOPBACK=1)
    monkeypatch.delenv("P2P_ALLOW_LOOPBACK", raising=False)

    # Test production CA HPKP gate first before toggling forbidden P2P_ALLOW_LOOPBACK
    monkeypatch.setenv("P2P_PRODUCTION", "1")
    import production_gate
    production_gate.reset_for_tests()
    try:
        exch = CAExchange(enable_hpkp=True)
        assert exch.verify_hpkp_pin("unpinned.mil", b"not-used") is False  # nosec: B101

        monkeypatch.setenv("P2P_ALLOW_LOOPBACK", "1")
        with pytest.raises(MilitarySecurityError):
            enforcer.validate_no_fallbacks("production_kex")
    finally:
        monkeypatch.delenv("P2P_PRODUCTION", raising=False)
        monkeypatch.delenv("P2P_ALLOW_LOOPBACK", raising=False)
        production_gate.reset_for_tests()


def test_session_manager_double_ratchet_sync_hmac_binding(monkeypatch):
    """_synchronize_double_ratchet rejects tampered frames and unauthenticated sync in production."""
    from network.session_manager import SecurityError, SessionManager

    sm = SessionManager()
    dummy_dr = MagicMock()
    dummy_dr.get_public_key.return_value = b"\x01" * 32
    dummy_dr.enable_pq = False

    async def _run():
        monkeypatch.setenv("P2P_PRODUCTION", "1")
        import production_gate
        production_gate.reset_for_tests()
        try:
            with pytest.raises(SecurityError, match="session_auth_key binding"):
                await sm._synchronize_double_ratchet(
                    dummy_dr, "peer-a", AsyncMock(), MagicMock(), True, session_auth_key=None
                )
        finally:
            monkeypatch.delenv("P2P_PRODUCTION", raising=False)
            production_gate.reset_for_tests()

        tampered_offer = {
            "type": "RATCHET_KEY_OFFER",
            "dh_pk": "AAAA",
            "kem_pk": None,
            "dss_pk": None,
            "auth_hmac": "0" * 96,
        }
        with patch("network.session_manager._recv_frame", new=AsyncMock(return_value=tampered_offer)):
            with pytest.raises(SecurityError, match="Invalid auth_hmac"):
                await sm._synchronize_double_ratchet(
                    dummy_dr,
                    "peer-a",
                    AsyncMock(),
                    MagicMock(),
                    True,
                    session_auth_key=b"\x99" * 32,
                )
        dummy_dr.set_remote_public_key.assert_not_called()

    asyncio.run(_run())
