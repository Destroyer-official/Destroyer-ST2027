"""Offline compatibility path checks with disposable inputs and local test doubles."""

import asyncio
import hashlib
import json
import struct
from unittest.mock import AsyncMock, Mock

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from network import session_manager as session
import production_gate
from secure_p2p_core.utils import error_handler as core
from utils import error_handler as legacy


@pytest.fixture(params=[core, legacy])
def handler(request, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(production_gate, "is_production", lambda: False)
    monkeypatch.delenv("P2P_PERSIST_QUEUE", raising=False)
    monkeypatch.delenv("P2P_QUEUE_KEY", raising=False)
    monkeypatch.setattr(request.param, "AUDIT_AVAILABLE", True)
    return request.param.SecurityErrorHandler(Mock())


def context():
    return {"writer": Mock(wait_closed=AsyncMock()), "double_ratchet": Mock(),
            "hybrid_kex": Mock(), "unsent_messages": [{"text": "fixture-secret"}]}


def test_cleanup_survives_audit_and_transport_failures(handler, tmp_path, capsys):
    first, second = context(), context()
    first["writer"].close.side_effect = RuntimeError()
    first["double_ratchet"].secure_cleanup.side_effect = RuntimeError()
    handler.audit_logger.log_event.side_effect = RuntimeError()
    handler.audit_logger.flush_buffer.side_effect = RuntimeError()
    asyncio.run(handler.graceful_shutdown({"a": first, "b": second}))
    for item in (first, second):
        item["writer"].close.assert_called_once()
        item["double_ratchet"].secure_cleanup.assert_called_once()
        item["hybrid_kex"].secure_cleanup.assert_called_once()
    handler.audit_logger.close.assert_called_once()
    output = capsys.readouterr().out
    assert "Unsaved: 2" in output and "cleanup incomplete" in output
    assert "fixture-secret" not in output
    assert not list(tmp_path.iterdir())


def test_cancelled_wait_does_not_skip_other_keys(handler):
    first, second = context(), context()
    first["writer"].wait_closed.side_effect = asyncio.CancelledError()
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(handler.graceful_shutdown({"a": first, "b": second}))
    second["hybrid_kex"].secure_cleanup.assert_called_once()
    second["double_ratchet"].secure_cleanup.assert_called_once()
    handler.audit_logger.close.assert_called_once()


def test_production_or_missing_queue_key_never_writes(handler, monkeypatch, tmp_path):
    monkeypatch.setenv("P2P_PERSIST_QUEUE", "true")
    asyncio.run(handler.handle_connection_loss("test", context()))
    monkeypatch.setenv("P2P_QUEUE_KEY", "temporary-fixture")
    monkeypatch.setattr(production_gate, "is_production", lambda: True)
    asyncio.run(handler.handle_connection_loss("test", context()))
    assert not list(tmp_path.iterdir())


def test_opt_in_lab_queue_is_encrypted_and_exclusive(handler, monkeypatch, tmp_path):
    monkeypatch.setenv("P2P_PERSIST_QUEUE", "true")
    monkeypatch.setenv("P2P_QUEUE_KEY", "temporary-fixture")
    monkeypatch.setenv("P2P_QUEUE_PBKDF2_ITERATIONS", "220000")
    for _ in range(2):
        asyncio.run(handler.handle_connection_loss("peer-fixture", context()))
    files = list(tmp_path.glob("unsent_messages/*.enc"))
    assert len(files) == 2
    for path in files:
        raw = path.read_bytes()
        assert raw.startswith(b"ENC_QUEUE_V2")
        assert b"fixture-secret" not in raw and b"peer-fixture" not in raw
        body = raw[len(b"ENC_QUEUE_V2"):]
        key = hashlib.pbkdf2_hmac("sha512", b"temporary-fixture", body[:32], 220000, dklen=32)
        data = AESGCM(key).decrypt(body[32:44], body[44:], b"SecureP2P::UnsentQueue::v2.0")
        assert json.loads(data)["messages"] == context()["unsent_messages"]


def test_duplicate_frame_keys_are_rejected():
    async def run():
        reader = asyncio.StreamReader()
        data = b'{"success":false,"success":true}'
        reader.feed_data(struct.pack(">I", len(data)) + data)
        with pytest.raises(session.SecurityError, match="Duplicate"):
            await session._recv_frame(reader)
    asyncio.run(run())


def test_drain_error_is_fatal():
    writer = Mock(drain=AsyncMock(side_effect=RuntimeError()))
    with pytest.raises(session.SecurityError):
        asyncio.run(session._send_frame(writer, {"type": "test"}))


@pytest.mark.parametrize("frame", [
    {"type": "HANDSHAKE_CONFIRM", "success": "false"},
    {"type": "HANDSHAKE_CONFIRM", "success": 1},
    {"type": "BUNDLE_OFFER", "success": True},
])
def test_ambiguous_confirmation_refused(monkeypatch, frame):
    monkeypatch.setattr(production_gate, "is_production", lambda: False)
    monkeypatch.delenv("P2P_TPM_QUOTE", raising=False)
    monkeypatch.setattr(session, "_recv_frame", AsyncMock(side_effect=[
        {"type": "BUNDLE_RESPONSE", "bundle": {"peer": "fixture"}}, frame]))
    monkeypatch.setattr(session, "_send_frame", AsyncMock())
    import active_cyber_defense as defense
    monkeypatch.setattr(defense, "get_active_cyber_defense_engine",
                        lambda: Mock(is_peer_quarantined=lambda _: False))
    kex = Mock()
    kex.initiate_handshake.return_value = ("fixture", b"x" * 32)
    manager = object.__new__(session.SessionManager)
    manager.audit_logger = None
    with pytest.raises(session.SecurityError, match="confirmation"):
        asyncio.run(manager._perform_handshake(kex, "fixture", None, None, True))


def test_memory_lock_binding_uses_correct_module(monkeypatch):
    from scripts import hardware_tamper_monitor as monitor
    from types import SimpleNamespace
    kernel = Mock()
    monkeypatch.setattr(monitor, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(monitor.ctypes, "windll", SimpleNamespace(kernel32=kernel), raising=False)
    wiper = monitor.DoD7PassMemoryWiper()
    buf = bytearray(8)
    assert wiper._lock_memory(buf)
    wiper._unlock_memory(buf)
    wiper._memory_barrier()
    kernel.VirtualLock.assert_called_once()
    kernel.VirtualUnlock.assert_called_once()
    kernel.FlushProcessWriteBuffers.assert_called_once()


@pytest.mark.parametrize("proof_required", [False, True])
def test_identity_cleanup_reports_only_supported_proof(monkeypatch, proof_required):
    from operational_security import EphemeralIdentity, EphemeralIdentityManager, IdentityDisposalError
    from datetime import datetime, timezone
    import threading

    manager = object.__new__(EphemeralIdentityManager)
    manager._lock = threading.RLock()
    manager._disposed_key_hashes = set()
    first, second = bytearray(b"fixture-1"), bytearray(b"fixture-2")
    identity = EphemeralIdentity("test", datetime.now(timezone.utc), b"a", first, b"b", second)
    manager._identities = {"test": identity}
    monkeypatch.setenv("P2P_REQUIRE_MEMORY_SCAN", str(int(proof_required)))
    if proof_required:
        with pytest.raises(IdentityDisposalError):
            manager.dispose_identity("test")
    else:
        assert manager.dispose_identity("test")
    assert not any(first) and not any(second)
    assert identity.is_disposed and not manager._identities and manager._disposed_key_hashes


@pytest.mark.parametrize("fault", ["incomplete", "digest", "collision", "valid"])
def test_compat_file_commit(tmp_path, monkeypatch, fault):
    from types import SimpleNamespace
    from file_transfer import FileTransferManager
    from secure_file_sharing import FileChunk, SecureFileHandler

    monkeypatch.chdir(tmp_path)
    manager = object.__new__(FileTransferManager)
    manager.log = Mock()
    manager._send_file_error = AsyncMock()
    manager._send_file_message = AsyncMock()
    manager.file_handler = SecureFileHandler()
    payload = b"disposable"
    digest = hashlib.sha3_256(payload).hexdigest()
    file_id = "a" * 32
    meta = SimpleNamespace(filename="sample", file_id=file_id, file_size=len(payload),
                           total_chunks=2 if fault == "incomplete" else 1,
                           checksum="0" * 64 if fault == "digest" else digest)
    chunk = FileChunk(file_id, 0, payload, digest)
    manager.active_file_transfers = {file_id: {"metadata": meta, "chunks_received": {0: chunk}}}
    root = tmp_path / "downloads"
    root.mkdir()
    if fault == "collision":
        (root / "sample").write_bytes(b"original")
    asyncio.run(manager._complete_file_reception(file_id))
    assert not manager.active_file_transfers
    if fault in ("digest", "incomplete"):
        manager._send_file_error.assert_awaited_once()
        assert not list(root.iterdir())
    else:
        manager._send_file_message.assert_awaited_once()
        if fault == "collision":
            assert (root / "sample").read_bytes() == b"original"
        assert (root / ("1_sample" if fault == "collision" else "sample")).read_bytes() == payload


def test_hardware_source_is_not_counted_as_os_entropy():
    from entropy_manager import HardwareRNGSource, EntropyError
    source = HardwareRNGSource()
    assert not source.is_available()
    assert source.get_estimated_entropy_rate() == 0
    with pytest.raises(EntropyError):
        source.get_entropy(32)


def test_comparison_rejects_both_length_mismatch_orders():
    from pqc_algorithms import ConstantTime
    assert ConstantTime.compare(b"same", b"same")
    assert not ConstantTime.compare(b"a", b"ab")
    assert not ConstantTime.compare(b"ab", b"a")


def test_profile_and_version_are_bound_to_the_selected_provider(monkeypatch):
    from triple_hybrid_kem import TripleHybridKEM, KEMProfileMode, KEMVerificationError, TripleKEMError
    strict = TripleHybridKEM(mode=KEMProfileMode.CNSA_STRICT)
    public, private = strict.keygen()
    ciphertext, expected = strict.encaps(public)
    assert strict.decaps(private, ciphertext) == expected
    with pytest.raises(KEMVerificationError):
        strict.encaps(b"invalid!" + public[8:])
    with pytest.raises(KEMVerificationError):
        strict.decaps(b"invalid!" + private[8:], b"invalid!" + ciphertext[8:])
    with pytest.raises(KEMVerificationError):
        strict.decaps(private + b"x", ciphertext)
    with pytest.raises(KEMVerificationError):
        strict.decaps(private, ciphertext[:-1])
    monkeypatch.setenv("P2P_KEM_PROFILE", "misspelled")
    with pytest.raises(TripleKEMError):
        TripleHybridKEM()
    other = TripleHybridKEM(mode=KEMProfileMode.MAX_DIVERSITY)
    assert other._diversity_third in other.get_algorithm_info()["algorithms"]
    with pytest.raises(KEMVerificationError):
        other.encaps(public)
    with pytest.raises(KEMVerificationError):
        other.decaps(private, ciphertext)


def test_invalid_client_cert_is_denied_without_leaking_exception(caplog):
    from tactical_web_console import TacticalWebHandler
    handler = object.__new__(TacticalWebHandler)
    handler.server = Mock()
    handler.connection = Mock()
    handler.connection.getpeercert.side_effect = ValueError("private-fixture")
    result = handler._get_client_cert_info()
    assert result["valid"] is False and result["piv_auth"] is False
    assert "private-fixture" not in repr(result) + caplog.text
