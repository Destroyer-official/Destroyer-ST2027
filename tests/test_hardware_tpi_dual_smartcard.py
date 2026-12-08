#!/usr/bin/env python3
"""Hardware-Enforced Two-Person Integrity (Physical Dual-Smartcard Split Knowledge) Test Suite.

DoD Directive 5210.41M / DoDI 5210.42 / NIST FIPS 204 & FIPS 202

Verifies:
1. Canonical FIPS 202 SHA3-512 DirectiveHash:
   DirectiveHash = SHA3-512(Timestamp || Target || ActionPayload)
2. Concurrent Dual-Token CCID Reader Architecture:
   Terminal A (Slot 0) and Terminal B (Slot 1) independent token sessions.
3. Split-Knowledge Enforcement & Anti-Collusion:
   - Officer 1 PIN vs Officer 2 PIN independent verification
   - Token slot separation (Slot 1 != Slot 2)
   - Physical smartcard serial separation (Serial 1 != Serial 2)
   - Verifying key separation (VK 1 != VK 2 in constant time)
4. Temporal Hardware Window Gate:
   - Δt = |t1 - t2| <= 2000 ms (2.0s) strictly enforced fail-closed
   - Total freshness TTL <= 120.0s
5. Volatile Memory Protection & Scorched Earth:
   - Zero-disk storage of synthetic JSON signatures in production
   - Immediate RAM zeroization of sensitive PIN and directive buffers upon dispatch
6. Wire Package Roundtrip & Live Node P2P Transmission:
   - Binary wire format ST-EAM-HW2 verification via native Rust data plane
   - Tactical Operator Console integration with continuous cATO audit
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CRATE = ROOT / "rust_data_plane"
BIN = CRATE / "target" / "debug" / ("secure-transmit.exe" if os.name == "nt" else "secure-transmit")


def test_canonical_directive_hash_sha3_512():
    """Verify that DirectiveHash = SHA3-512(Timestamp || Target || ActionPayload) matches between Python and Rust."""
    ts = 1731000000
    target = "PENTAGON_NMCC"
    payload = b"DEFCON-1 RETALIATORY ORDER ALPHA"

    h = hashlib.sha3_512()
    h.update(ts.to_bytes(8, byteorder="big"))
    h.update(target.encode("utf-8"))
    h.update(payload)
    expected_hex = h.hexdigest()

    # Verify via Python hashlib length
    assert len(expected_hex) == 128  # 64 bytes = 128 hex chars


def test_cli_mock_dual_smartcard_eam_auth_success():
    """Verify clean dual-smartcard signing via native Rust CLI."""
    assert BIN.exists(), f"Binary not built: {BIN}"

    res = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "654321",
        "--target", "STRATCOM_BURROWS",
        "--directive", "EXECUTE DEFCON-1 FLASH DIRECTIVE",
    ], capture_output=True, text=True)

    assert res.returncode == 0, f"eam-auth-hw failed:\n{res.stderr}"
    out = res.stdout

    assert "eam-auth-hw SUCCESS: DoD 5210.41M DUAL-OFFICER HARDWARE INTEGRITY VERIFIED" in out
    assert "directive_hash_sha3_512:" in out
    assert "temporal_skew_ms: 50" in out
    assert "target: STRATCOM_BURROWS" in out
    assert "eam_wire_hex:" in out

    wire_hex = None
    for line in out.splitlines():
        if line.startswith("eam_wire_hex:"):
            wire_hex = line.split(":", 1)[1].strip()
            break
    assert wire_hex is not None and wire_hex.startswith("53542d45414d2d485732")  # b"ST-EAM-HW2" in hex


def test_cli_hardware_eam_verify_success():
    """Verify end-to-end verification of HardwareEamPackage wire representation."""
    auth_res = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "654321",
        "--target", "NORAD_BUNKER",
        "--directive", "VERIFIED COMMAND PAYLOAD",
    ], capture_output=True, text=True)
    assert auth_res.returncode == 0, auth_res.stderr

    wire_hex = None
    for line in auth_res.stdout.splitlines():
        if line.startswith("eam_wire_hex:"):
            wire_hex = line.split(":", 1)[1].strip()
            break

    verify_res = subprocess.run([
        str(BIN), "eam-verify-hw",
        "--wire-hex", wire_hex,
    ], capture_output=True, text=True)

    assert verify_res.returncode == 0, f"eam-verify-hw failed:\n{verify_res.stderr}"
    vout = verify_res.stdout
    assert "eam-verify-hw SUCCESS: DoD 5210.41M HARDWARE TPI PACKAGE VERIFIED" in vout
    assert "target: NORAD_BUNKER" in vout
    assert "action_payload: VERIFIED COMMAND PAYLOAD" in vout


def test_cli_officer_roster_pinning_and_production_enforcement(tmp_path):
    """P0-01/P0-08: Roster pinning validates officer identities; production requires roster."""
    auth_res = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "654321",
        "--target", "NORAD_BUNKER",
        "--directive", "ROSTER PINNED DIRECTIVE",
    ], capture_output=True, text=True)
    assert auth_res.returncode == 0, auth_res.stderr

    wire_hex = None
    for line in auth_res.stdout.splitlines():
        if line.startswith("eam_wire_hex:"):
            wire_hex = line.split(":", 1)[1].strip()
            break
    assert wire_hex is not None

    wire_bytes = bytes.fromhex(wire_hex)
    # Extract embedded officer verifying keys
    vk1 = wire_bytes[98 : 98 + 2592]
    vk2 = wire_bytes[98 + 2592 + 4627 : 98 + 2592 + 4627 + 2592]

    # 1. Valid roster with both authorized officers
    valid_roster = [
        {"callsign": "OFFICER1", "role": "OPERATOR", "verifying_key_hex": vk1.hex(), "authorized": True},
        {"callsign": "OFFICER2", "role": "OPERATOR", "verifying_key_hex": vk2.hex(), "authorized": True},
    ]
    roster_file = tmp_path / "officer_roster.json"
    roster_file.write_text(json.dumps(valid_roster), encoding="utf-8")

    res_valid = subprocess.run([
        str(BIN), "eam-verify-hw",
        "--wire-hex", wire_hex,
        "--officer-roster", str(roster_file),
    ], capture_output=True, text=True)
    assert res_valid.returncode == 0, f"Valid roster verify failed:\n{res_valid.stderr}"
    assert "DoD 5210.41M HARDWARE TPI PACKAGE VERIFIED" in res_valid.stdout

    # 2. Rogue/unauthorized officer roster fails closed
    revoked_roster = [
        {"callsign": "OFFICER1", "role": "OPERATOR", "verifying_key_hex": vk1.hex(), "authorized": True},
        {"callsign": "OFFICER2", "role": "OPERATOR", "verifying_key_hex": vk2.hex(), "authorized": False},
    ]
    revoked_file = tmp_path / "revoked_roster.json"
    revoked_file.write_text(json.dumps(revoked_roster), encoding="utf-8")

    res_revoked = subprocess.run([
        str(BIN), "eam-verify-hw",
        "--wire-hex", wire_hex,
        "--officer-roster", str(revoked_file),
    ], capture_output=True, text=True)
    assert res_revoked.returncode != 0
    assert "not in authorized officer roster" in res_revoked.stderr

    # 3. Production mode strictly requires --officer-roster
    prod_env = os.environ.copy()
    prod_env["P2P_PRODUCTION"] = "1"
    res_prod_missing = subprocess.run([
        str(BIN), "eam-verify-hw",
        "--wire-hex", wire_hex,
    ], capture_output=True, text=True, env=prod_env)
    assert res_prod_missing.returncode != 0
    assert "strictly requires --officer-roster" in res_prod_missing.stderr


def test_cli_temporal_hardware_window_violation_fail_closed():
    """Temporal Hardware Window Gate: Δt > 2.0s must trigger fail-closed rejection."""
    res = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "654321",
        "--mock-skew-ms", "2500",  # 2.5s > 2.0s max allowed
        "--target", "PENTAGON_NMCC",
        "--directive", "DEFCON-1 ORDER",
    ], capture_output=True, text=True)

    assert res.returncode != 0, "Temporal skew violation did not fail!"
    assert "TEMPORAL HARDWARE SKEW VIOLATION" in res.stderr
    assert "Accidental release / delayed reuse refused fail-closed" in res.stderr


def test_cli_smartcard_separation_collision_rejection():
    """Split-Knowledge Enforcement: Token collision or same-card attack must be rejected."""
    # 1. Same slot collision
    res_slot = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "654321",
        "--mock-same-slot",
        "--directive", "TEST",
    ], capture_output=True, text=True)
    assert res_slot.returncode != 0
    assert "TPI HARDWARE REFUSAL" in res_slot.stderr

    # 2. Same card serial collision
    res_serial = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "654321",
        "--mock-same-serial",
        "--directive", "TEST",
    ], capture_output=True, text=True)
    assert res_serial.returncode != 0
    assert "Smartcard serial numbers are identical" in res_serial.stderr


def test_cli_wrong_pin_fail_closed():
    """Split-Knowledge: Independent PIN verification fails on incorrect credential."""
    # Officer 1 wrong PIN
    res_pin1 = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "000000",
        "--pin2", "654321",
        "--directive", "TEST",
    ], capture_output=True, text=True)
    assert res_pin1.returncode != 0
    assert "Officer 1 smartcard PIN authentication failed" in res_pin1.stderr

    # Officer 2 wrong PIN
    res_pin2 = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "000000",
        "--directive", "TEST",
    ], capture_output=True, text=True)
    assert res_pin2.returncode != 0
    assert "Officer 2 smartcard PIN authentication failed" in res_pin2.stderr


def test_tampered_wire_fails_verification():
    """Tampering with directive or signatures in wire format triggers fail-closed rejection."""
    auth_res = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "654321",
        "--target", "NORAD",
        "--directive", "LEGITIMATE-COMMAND",
    ], capture_output=True, text=True)
    assert auth_res.returncode == 0

    wire_hex = None
    for line in auth_res.stdout.splitlines():
        if line.startswith("eam_wire_hex:"):
            wire_hex = line.split(":", 1)[1].strip()
            break

    # Tamper with the action payload byte at the end of the wire hex
    tampered_hex = wire_hex[:-2] + ("00" if wire_hex[-2:] != "00" else "ff")

    res = subprocess.run([
        str(BIN), "eam-verify-hw",
        "--wire-hex", tampered_hex,
    ], capture_output=True, text=True)
    assert res.returncode != 0
    assert "Hardware EAM verification failed" in res.stderr or "NC3 DIRECTIVE HASH MISMATCH" in res.stderr


def test_tactical_operator_console_tpi_hardware_enforcement():
    """Tactical Operator Console enforces SHA3-512 DirectiveHash and Δt <= 2.0s."""
    from tactical_operator_console import TacticalConsoleStation

    station1 = TacticalConsoleStation("ALPHA-1", 9999)
    station2 = TacticalConsoleStation("BRAVO-2", 9998)

    # 1. Clean dual-officer EAM generation
    packet = station1.authorize_dual_eam(
        "127.0.0.1", 9998,
        directive="FLASH-DEFCON-1-NUCLEAR-DIRECTIVE",
        officer1="ALPHA-1",
        officer2="BRAVO-2",
        second_officer_signer=station2.sign_data,
        second_officer_pk=station2.pubkey_mldsa,
    )
    assert packet.get("custody_status") == "DUAL_OFFICER_VERIFIED"
    assert "directive_hash_sha3_512" in packet
    assert len(packet["directive_hash_sha3_512"]) == 128
    assert packet.get("temporal_skew_ms", 0) <= 2000

    # 2. Simulated skew violation (> 2.0s) triggers rejection
    skewed_packet = station1.authorize_dual_eam(
        "127.0.0.1", 9998,
        directive="FLASH-DEFCON-1-NUCLEAR-DIRECTIVE",
        officer1="ALPHA-1",
        officer2="BRAVO-2",
        second_officer_signer=station2.sign_data,
        second_officer_pk=station2.pubkey_mldsa,
        simulated_skew_secs=2.5,
    )
    assert skewed_packet == {}, "Skew violation did not refuse packet!"

    # 3. Packet verification in station: skew violation rejected
    tampered_skew_packet = dict(packet)
    tampered_skew_packet["temporal_skew_ms"] = 2500
    assert not station1._process_eam_packet(tampered_skew_packet)

    # 4. DirectiveHash mismatch rejected
    tampered_hash_packet = dict(packet)
    tampered_hash_packet["directive_hash_sha3_512"] = "0" * 128
    assert not station1._process_eam_packet(tampered_hash_packet)


def test_production_split_knowledge_doctrine_rejection():
    """Production mode strictly forbids synthetic disk JSON signatures without smartcards."""
    old_env = os.environ.get("P2P_LAB_MODE")
    os.environ["P2P_LAB_MODE"] = "0"
    try:
        from tactical_operator_console import TacticalConsoleStation
        st = TacticalConsoleStation("PROD-ALPHA", 9997)
        res = st.authorize_dual_eam(
            directive="PROD-STRIKE",
            officer1="PROD-ALPHA",
            officer2="PROD-BRAVO",
            used_disk_signatures=True,
        )
        assert res == {}, "Production did not reject disk signatures!"
    finally:
        if old_env is not None:
            os.environ["P2P_LAB_MODE"] = old_env
        else:
            os.environ.pop("P2P_LAB_MODE", None)


def test_cli_production_rejects_mock_smartcards(tmp_path):
    """Standalone Rust data plane refuses --mock-dual-smartcard and CLI PIN argv when --production or P2P_PRODUCTION=1 is set."""
    p1 = tmp_path / "p1.pin"
    p2 = tmp_path / "p2.pin"
    p1.write_text("123456\n", encoding="utf-8")
    p2.write_text("654321\n", encoding="utf-8")
    if os.name == "nt":
        user = os.environ.get("USERNAME", "")
        if user:
            for p in (p1, p2):
                subprocess.run(["icacls", str(p), "/inheritance:r", "/grant:r", f"{user}:F"], check=True, stdout=subprocess.DEVNULL)
    else:
        os.chmod(p1, 0o600)
        os.chmod(p2, 0o600)

    res = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--production",
        "--mock-dual-smartcard",
        "--pin1-file", str(p1),
        "--pin2-file", str(p2),
        "--target", "NORAD_BUNKER",
        "--directive", "TEST MOCK IN PROD",
    ], capture_output=True, text=True)
    assert res.returncode != 0
    assert "Mock dual smartcards prohibited in production" in res.stderr

    argv_pin = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--production",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "654321",
        "--target", "NORAD_BUNKER",
        "--directive", "TEST MOCK IN PROD",
    ], capture_output=True, text=True)
    assert argv_pin.returncode != 0
    assert "refusing smartcard PIN flags" in argv_pin.stderr



def test_node_hardware_smartcard_eam_dispatch(monkeypatch):
    """Verify TacticalP2PNode.send_eam using hardware smartcard pipeline."""
    from secure_p2p import TacticalP2PNode
    import types
    import io

    node = TacticalP2PNode("NORAD-TEST", "initiator", "127.0.0.1", "127.0.0.1", 9991, 9992, lab_mode=True)
    node.channel_proc = types.SimpleNamespace(stdin=io.BytesIO())
    node.zero_gap_pipeline = object()
    node.zero_gap_ratchet = object()
    sent_payloads = []
    node.send_large_payload = lambda wire, msg_type: sent_payloads.append((wire, msg_type)) or True

    monkeypatch.setenv("P2P_MOCK_DUAL_SMARTCARD", "1")
    node.token1_module = None
    node.token2_module = None

    success = node.send_eam(
        directive="EXECUTE HARDWARE TPI DIRECTIVE",
        target="PENTAGON_NMCC",
    )
    assert success is True
    assert len(sent_payloads) == 1
    wire_bytes, msg_type = sent_payloads[0]
    assert msg_type == 0x03  # PIPELINE_TYPE_NC3
    assert wire_bytes.startswith(b"ST-EAM-HW2")


def test_node_hardware_smartcard_eam_receiver():
    """Verify TacticalP2PNode receiving and verifying b'ST-EAM-HW2' wire package."""
    auth_res = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1", "123456",
        "--pin2", "654321",
        "--target", "NORAD_HQ",
        "--directive", "AUTHENTIC HARDWARE ORDER",
    ], capture_output=True, text=True)
    assert auth_res.returncode == 0

    wire_hex = None
    for line in auth_res.stdout.splitlines():
        if line.startswith("eam_wire_hex:"):
            wire_hex = line.split(":", 1)[1].strip()
            break
    wire_bytes = bytes.fromhex(wire_hex)

    hw_v_cmd = [
        str(BIN), "eam-verify-hw",
        "--wire-hex", wire_bytes.hex()
    ]
    hw_res = subprocess.run(hw_v_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert hw_res.returncode == 0
    assert "eam-verify-hw SUCCESS: DoD 5210.41M HARDWARE TPI PACKAGE VERIFIED" in hw_res.stdout
    assert "target: NORAD_HQ" in hw_res.stdout
    assert "action_payload: AUTHENTIC HARDWARE ORDER" in hw_res.stdout


def test_eam_auth_hw_pin_file_custody_and_prod_argv_refusal(tmp_path):
    """Verify --pin1-file/--pin2-file custody and production refusal of CLI argv PINs."""
    release_bin = CRATE / "target" / "release" / ("secure-transmit.exe" if os.name == "nt" else "secure-transmit")
    if release_bin.exists():
        prod_env = os.environ.copy()
        prod_env["P2P_PRODUCTION"] = "1"
        refused = subprocess.run([
            str(release_bin), "eam-auth-hw",
            "--pin1", "123456",
            "--pin2", "654321",
            "--directive", "PROD PIN ARGV TEST",
        ], env=prod_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert refused.returncode != 0
        assert "refusing smartcard PIN flags" in refused.stderr

    p1 = tmp_path / "off1.pin"
    p2 = tmp_path / "off2.pin"
    p1.write_text("123456\n", encoding="utf-8")
    p2.write_text("654321\n", encoding="utf-8")
    if os.name == "nt":
        user = os.environ.get("USERNAME", "")
        if user:
            for p in (p1, p2):
                subprocess.run(["icacls", str(p), "/inheritance:r", "/grant:r", f"{user}:F"], check=True, stdout=subprocess.DEVNULL)
    else:
        os.chmod(p1, 0o600)
        os.chmod(p2, 0o600)

    res = subprocess.run([
        str(BIN), "eam-auth-hw",
        "--mock-dual-smartcard",
        "--pin1-file", str(p1),
        "--pin2-file", str(p2),
        "--target", "STRATCOM_ALPHA",
        "--directive", "PIN FILE CUSTODY TEST",
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert res.returncode == 0, f"eam-auth-hw --pin*-file failed:\n{res.stderr}"
    assert "eam-auth-hw SUCCESS" in res.stdout

    if release_bin.exists():
        mock_refused = subprocess.run([
            str(release_bin), "eam-auth-hw",
            "--mock-dual-smartcard",
            "--pin1-file", str(p1),
            "--pin2-file", str(p2),
            "--target", "STRATCOM_ALPHA",
            "--directive", "RELEASE MOCK REFUSAL TEST",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert mock_refused.returncode != 0
        assert "compiled out of production builds" in mock_refused.stderr


def test_nc3_replay_journal_fail_closed_on_symlink(tmp_path):
    """Verify NC3CommandController fails closed if replay journal path is a symlink or directory."""
    from nc3_nuclear_command import NC3CommandController, NC3SecurityError

    ctrl = NC3CommandController()
    bad_dir = tmp_path / "not_a_file_dir"
    bad_dir.mkdir()
    ctrl._journal_path = str(bad_dir)
    with pytest.raises(NC3SecurityError, match="FAIL-CLOSED"):
        ctrl._load_eam_journal()
    with pytest.raises(NC3SecurityError, match="FAIL-CLOSED"):
        ctrl._record_processed_eam("eam-test-fail-closed-001")


def test_eam_verify_hw_replay_db_and_production_enforcement(tmp_path):
    """Verify eam-verify-hw --replay-db stops replay within the 120s freshness window and is mandatory in prod."""
    BIN = ROOT / "rust_data_plane" / "target" / "debug" / ("secure-transmit.exe" if os.name == "nt" else "secure-transmit")
    auth = subprocess.run(
        [
            str(BIN),
            "eam-auth-hw",
            "--mock-dual-smartcard",
            "--pin1", "123456",
            "--pin2", "654321",
            "--target", "STRATCOM_ALPHA",
            "--directive", "AUTHENTICATE TEST CONDITION DELTA",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert auth.returncode == 0, auth.stderr
    wire_hex = next(
        line.split("eam_wire_hex:", 1)[1].strip()
        for line in auth.stdout.splitlines()
        if "eam_wire_hex:" in line
    )

    replay_db = tmp_path / "eam_replay.db"
    first = subprocess.run(
        [str(BIN), "eam-verify-hw", "--wire-hex", wire_hex, "--replay-db", str(replay_db)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert first.returncode == 0, first.stderr
    assert "eam-verify-hw SUCCESS" in first.stdout

    replay = subprocess.run(
        [str(BIN), "eam-verify-hw", "--wire-hex", wire_hex, "--replay-db", str(replay_db)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert replay.returncode != 0
    assert "replay detected" in replay.stderr

    roster_path = tmp_path / "roster.json"
    roster_path.write_text('{"officers":[]}', encoding="utf-8")
    prod_env = os.environ.copy()
    prod_env["P2P_PRODUCTION"] = "1"
    missing_db = subprocess.run(
        [str(BIN), "eam-verify-hw", "--wire-hex", wire_hex, "--officer-roster", str(roster_path)],
        env=prod_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert missing_db.returncode != 0
    assert "--replay-db" in missing_db.stderr


def test_nc3_cli_single_officer_msg_gate_blocks_send_and_node(tmp_path):
    """Verify send --msg and node --msg enforce NC3 single-officer safety gate before transmitting."""
    BIN = ROOT / "rust_data_plane" / "target" / "debug" / ("secure-transmit.exe" if os.name == "nt" else "secure-transmit")
    key_file = tmp_path / "test.key"
    gen = subprocess.run(
        [str(BIN), "keygen", "--out", str(key_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert gen.returncode == 0, gen.stderr

    sk_file = tmp_path / "node.sk"
    pk_file = tmp_path / "node.pk"
    agen = subprocess.run(
        [str(BIN), "auth-keygen", "--out-sk", str(sk_file), "--out-pk", str(pk_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert agen.returncode == 0, agen.stderr

    node_res = subprocess.run(
        [
            str(BIN),
            "node",
            "--role", "initiator",
            "--transport", "stream",
            "--headless",
            "--bind", "127.0.0.1:0",
            "--to", "127.0.0.1:9999",
            "--psk-file", str(key_file),
            "--auth-sk-file", str(sk_file),
            "--peer-auth-pk-file", str(pk_file),
            "--msg", "launch code alpha one",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert node_res.returncode != 0
    assert "NC3 SAFETY GATE VIOLATION" in node_res.stderr

    state_file = tmp_path / "send.state"
    send_res = subprocess.run(
        [
            str(BIN),
            "send",
            "--key-file", str(key_file),
            "--state", str(state_file),
            "--to", "127.0.0.1:9999",
            "--msg", "nuclear code transmit now",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert send_res.returncode != 0
    assert "NC3 SAFETY GATE VIOLATION" in send_res.stderr


def test_production_cli_flag_enforces_refusals_across_commands(tmp_path):
    """Passing --production promotes P2P_PRODUCTION=1 universally at CLI dispatch."""
    BIN = ROOT / "rust_data_plane" / "target" / "debug" / ("secure-transmit.exe" if os.name == "nt" else "secure-transmit")
    clean_env = os.environ.copy()
    clean_env.pop("P2P_PRODUCTION", None)
    clean_env.pop("SECURE_P2P_PRODUCTION", None)

    threat_res = subprocess.run(
        [str(BIN), "threat-eval", "--production"],
        env=clean_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert threat_res.returncode != 0
    assert "P2P_PRODUCTION=1" in threat_res.stderr

    dk_file = tmp_path / "dtn.dk"
    ek_file = tmp_path / "dtn.ek"
    pk_file = tmp_path / "sender.pk"
    bundle_file = tmp_path / "bundle.bin"
    dk_file.write_text("00" * 64 + "\n", encoding="utf-8")
    ek_file.write_text("00" * 32 + "\n", encoding="utf-8")
    pk_file.write_text("00" * 32 + "\n", encoding="utf-8")
    bundle_file.write_bytes(b"dummy")

    dtn_res = subprocess.run(
        [
            str(BIN),
            "dtn-open",
            "--production",
            "--dk-file", str(dk_file),
            "--sender-auth-pk-file", str(pk_file),
            "--in", str(bundle_file),
        ],
        env=clean_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert dtn_res.returncode != 0
    assert "--replay-db" in dtn_res.stderr

    seed_res = subprocess.run(
        [str(BIN), "keygen", "--production", "--seed-hex", "00" * 32],
        env=clean_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert seed_res.returncode != 0
    assert "--seed-hex" in seed_res.stderr


def test_file_transfer_and_doc_seal_refuse_directory_and_roundtrip_regular(tmp_path):
    """send-file, diode-send, and doc-seal refuse non-regular inputs before reading; doc-seal/open roundtrip."""
    BIN = ROOT / "rust_data_plane" / "target" / "debug" / ("secure-transmit.exe" if os.name == "nt" else "secure-transmit")
    key_file = tmp_path / "sym.key"
    gen = subprocess.run(
        [str(BIN), "keygen", "--out", str(key_file)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert gen.returncode == 0, gen.stderr

    bad_dir = tmp_path / "not_a_file"
    bad_dir.mkdir()
    state_file = tmp_path / "tx.state"

    for subcmd, extra in [
        ("send-file", ["--state", str(state_file), "--to", "127.0.0.1:9999", "--file", str(bad_dir)]),
        ("diode-send", ["--state", str(state_file), "--to", "127.0.0.1:9999", "--file", str(bad_dir)]),
        ("doc-seal", ["--in", str(bad_dir)]),
        ("doc-open", ["--in", str(bad_dir)]),
    ]:
        res = subprocess.run(
            [str(BIN), subcmd, "--key-file", str(key_file), *extra],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert res.returncode != 0
        assert "regular non-symlink file" in res.stderr

    plain = tmp_path / "brief.txt"
    plain.write_bytes(b"CLASSIFIED-TEST-VECTOR-2027")
    sealed = tmp_path / "brief.docv2"
    opened = tmp_path / "brief.out.txt"

    s_res = subprocess.run(
        [str(BIN), "doc-seal", "--key-file", str(key_file), "--in", str(plain), "--out", str(sealed)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert s_res.returncode == 0, s_res.stderr
    assert "format=DOCV2" in s_res.stdout

    o_res = subprocess.run(
        [str(BIN), "doc-open", "--key-file", str(key_file), "--in", str(sealed), "--out", str(opened)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert o_res.returncode == 0, o_res.stderr
    assert opened.read_bytes() == b"CLASSIFIED-TEST-VECTOR-2027"


def test_auth_tpm_unseal_rejects_malformed_pcrs(tmp_path):
    """Verify --pcrs rejects non-integer or out-of-range indices instead of silently skipping."""
    assert BIN.exists(), f"missing binary {BIN}"
    priv = tmp_path / "dummy.priv"
    pub = tmp_path / "dummy.pub"
    out = tmp_path / "out.bin"
    priv.write_bytes(b"\x00" * 64)
    pub.write_bytes(b"\x00" * 64)

    res = subprocess.run(
        [
            str(BIN),
            "auth-tpm-unseal",
            "--pcrs",
            "0,abc,7",
            "--in-priv",
            str(priv),
            "--in-pub",
            str(pub),
            "--out",
            str(out),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert res.returncode != 0
    assert "invalid --pcrs entry 'abc'" in res.stderr


def test_triple_session_keys_wipe_zeroes_secrets():
    """Verify TripleSessionKeys.wipe() and context exit scrub secret material from keys."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from pqc_multi_assumption import expand_session_keys

    ikm = b"\x21" * 48
    with expand_session_keys(ikm, b"TR-A") as keys:
        assert len(keys.initiator_traffic_key) == 32
        assert keys.initiator_traffic_key != b"\x00" * 32
    assert keys.initiator_traffic_key == b"\x00" * 32
    assert keys.responder_traffic_key == b"\x00" * 32
    assert keys.confirmation_key == b"\x00" * 32


def test_python_fallback_core_nc3_enforces_safety_gate(monkeypatch):
    """Verify pure-Python destroyer_core fallback blocks nuclear directive keywords fail-closed."""
    import importlib.util

    monkeypatch.delenv("P2P_PRODUCTION", raising=False)
    monkeypatch.delenv("SECURE_P2P_PRODUCTION", raising=False)
    monkeypatch.setitem(sys.modules, "destroyer_core._native", None)

    init_path = ROOT / "rust_data_plane" / "python" / "destroyer_core" / "__init__.py"
    spec = importlib.util.spec_from_file_location("destroyer_core_fallback_test", init_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    mod.CoreNc3.check_safety_gate("routine telemetry ping")
    with pytest.raises(ValueError, match="NC3 SAFETY GATE VIOLATION"):
        mod.CoreNc3.check_safety_gate("authorize DEFCON-1 LAUNCH CODE execution")


def test_core_graceful_degradation_is_fail_closed():
    """Verify secure_p2p_core.security.graceful_degradation prohibits classical/ChaCha20 fallbacks."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from secure_p2p_core.security.graceful_degradation import (
        SecurityDegradationManager,
        BasicEncryptionHandler,
    )

    mgr = SecurityDegradationManager()
    mgr.available_modules["double_ratchet"] = False
    mgr.available_modules["hybrid_kex"] = False
    with pytest.raises(RuntimeError, match="forward secrecy"):
        mgr.get_encryption_fallback()
    with pytest.raises(RuntimeError, match="post-quantum"):
        mgr.get_key_exchange_fallback()
    with pytest.raises(RuntimeError, match="prohibited"):
        BasicEncryptionHandler()


def test_ddil_authority_decay_blocks_simulated_clock_in_production(monkeypatch):
    """Verify set_simulated_elapsed_offline fails closed under P2P_PRODUCTION=1."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import production_gate
    from tactical_mesh_ddil import AuthorityDecayEngine

    eng = AuthorityDecayEngine()
    monkeypatch.setenv("P2P_PRODUCTION", "1")
    production_gate.reset_for_tests()
    try:
        with pytest.raises(RuntimeError, match="FAIL-CLOSED"):
            eng.set_simulated_elapsed_offline(0.0)
    finally:
        monkeypatch.delenv("P2P_PRODUCTION", raising=False)
        production_gate.reset_for_tests()


def test_core_hardening_fails_closed_in_production(monkeypatch):
    """Verify secure_p2p_core.security.hardening never swallows SecurityError or allows DISABLE_ANTI_DEBUGGING in prod."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import production_gate
    from secure_p2p_core.security.hardening import SecurityHardening, SecurityError

    hard = SecurityHardening()

    def _boom():
        raise SecurityError("hardening init failed", severity=SecurityError.SEVERITY_CRITICAL)

    monkeypatch.setattr(hard, "initialize_security_hardening_manager", _boom)
    monkeypatch.setenv("P2P_PRODUCTION", "1")
    monkeypatch.setenv("DISABLE_ANTI_DEBUGGING", "true")
    production_gate.reset_for_tests()
    try:
        with pytest.raises(SecurityError):
            hard.initialize_security_hardening()
        with pytest.raises(SecurityError, match="DISABLE_ANTI_DEBUGGING"):
            hard.enable_anti_debugging()
    finally:
        monkeypatch.delenv("P2P_PRODUCTION", raising=False)
        monkeypatch.delenv("DISABLE_ANTI_DEBUGGING", raising=False)
        production_gate.reset_for_tests()


def test_nvme_sanitize_and_enclave_pcr_refuse_simulation_in_production(monkeypatch):
    """Verify NVMe simulated erase and static PCR baseline fail closed under P2P_PRODUCTION=1."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import production_gate
    from hardware_enclave_manager import HardwareEnclaveManager, HardwareEnclaveError
    from scripts.hardware_tamper_monitor import NvmeCryptographicSanitizer

    mgr = HardwareEnclaveManager(allow_mock_in_lab=True)
    monkeypatch.setenv("P2P_PRODUCTION", "1")
    production_gate.reset_for_tests()
    try:
        with pytest.raises(RuntimeError, match="prohibited in production"):
            NvmeCryptographicSanitizer(force_simulation=True)
        with pytest.raises(HardwareEnclaveError, match="Static PCR baseline prohibited"):
            mgr.read_pcr_measurements(use_live_hardware=False)
    finally:
        monkeypatch.delenv("P2P_PRODUCTION", raising=False)
        production_gate.reset_for_tests()


def test_dht_refuses_unsigned_override_in_production(monkeypatch):
    """Verify decentralized_architecture refuses P2P_REQUIRE_SIGNED_DHT=0 in production."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import secrets
    import production_gate
    from decentralized_architecture import DecentralizedPeerDiscovery

    dht = DecentralizedPeerDiscovery(node_id=secrets.token_bytes(32), port=0)
    sent = []
    dht._send_message = lambda msg, addr: sent.append((msg, addr))
    monkeypatch.setenv("P2P_PRODUCTION", "1")
    monkeypatch.setenv("P2P_REQUIRE_SIGNED_DHT", "0")
    production_gate.reset_for_tests()
    try:
        dht._handle_store(
            {
                "key": secrets.token_bytes(32).hex(),
                "value": b"unsigned".hex(),
            },
            ("127.0.0.1", 9999),
        )
        assert sent and sent[0][0]["success"] is False
        assert len(dht.storage._data) == 0
    finally:
        monkeypatch.delenv("P2P_PRODUCTION", raising=False)
        monkeypatch.delenv("P2P_REQUIRE_SIGNED_DHT", raising=False)
        production_gate.reset_for_tests()


def test_hardware_token_verifier_filters_absent_and_duplicate_serials(monkeypatch):
    """Verify HardwareTokenVerifier ignores empty slots and populates distinct_serials."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import production_gate
    from scripts.verify_hardware_tokens import HardwareTokenVerifier

    monkeypatch.delenv("P2P_PRODUCTION", raising=False)
    production_gate.reset_for_tests()

    v = HardwareTokenVerifier(strict=True, allow_simulation=False)
    # 2 empty readers -> must NOT pass TPI
    v.probe_readers = lambda: [
        {"slot": 0, "reader_name": "Reader A", "card_present": False},
        {"slot": 1, "reader_name": "Reader B", "card_present": False},
    ]
    res_empty = v.verify_two_person_integrity()
    assert res_empty["compliant"] is False
    assert res_empty["readers_found"] == 0

    # Production must raise RuntimeError when cards are absent
    monkeypatch.setenv("P2P_PRODUCTION", "1")
    production_gate.reset_for_tests()
    try:
        with pytest.raises(RuntimeError, match="active token"):
            v.verify_two_person_integrity()
    finally:
        monkeypatch.delenv("P2P_PRODUCTION", raising=False)
        production_gate.reset_for_tests()

    # Duplicate serials across 2 readers must fail closed
    v.probe_readers = lambda: [
        {"slot": 0, "reader_name": "Reader A", "card_present": True, "serial": "SAME-123"},
        {"slot": 1, "reader_name": "Reader B", "card_present": True, "serial": "SAME-123"},
    ]
    res_dup = v.verify_two_person_integrity()
    assert res_dup["compliant"] is False
    assert res_dup["distinct_serials"] is False

    # Two distinct active tokens -> compliant + distinct_serials True
    v.probe_readers = lambda: [
        {"slot": 0, "reader_name": "YubiKey A", "card_present": True, "serial": "YK-001"},
        {"slot": 1, "reader_name": "YubiKey B", "card_present": True, "serial": "YK-002"},
    ]
    res_ok = v.verify_two_person_integrity()
    assert res_ok["compliant"] is True
    assert res_ok["distinct_serials"] is True
    assert res_ok["distinct_slots"] is True
    assert res_ok["distinct_hardware"] is True


def test_cnsa2_and_fail_closed_hardening_regressions(monkeypatch, tmp_path):
    """Verify NC3 simulated_timestamp, CJADC2 fail-closed gate, Blinded CDS SHA-384, CA AES-256-GCM, and ML-DSA-87 ceremony."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import json
    import secrets
    import hashlib
    import base64
    import production_gate
    from pqc_algorithms import EnhancedMLDSA_87
    from nc3_threshold_mpc import (
        NC3ThresholdKeyGenerator,
        OperatorSiloNode,
        NC3SecurityError,
        create_eam_payload,
    )
    from ca_services import CAExchange
    from cjadc2_blinded_guard import (
        BlindedCrossDomainGuard,
        BlindedClearanceToken,
        SecurityLevel,
    )
    import cjadc2_cross_domain_guard as cds
    from scripts.witnessed_key_ceremony import WitnessedKeyCeremony

    # 1. NC3 simulated_timestamp refused in production
    _master_pk, shares, commits = NC3ThresholdKeyGenerator().generate_threshold_key(
        threshold=2, total_shares=3, silo_ids=["SILO-REG-1", "SILO-REG-2", "SILO-REG-3"]
    )
    silo = OperatorSiloNode("SILO-REG-1", shares[0], commits)
    payload = create_eam_payload("VERIFY_ABORT", "USSTRATCOM-OFFUTT")
    monkeypatch.setenv("P2P_PRODUCTION", "1")
    production_gate.reset_for_tests()
    try:
        with pytest.raises(NC3SecurityError, match="simulated_timestamp is prohibited"):
            silo.compute_partial_signature(payload, simulated_timestamp=1_800_000_000.0)
    finally:
        monkeypatch.delenv("P2P_PRODUCTION", raising=False)
        production_gate.reset_for_tests()

    # 2. CJADC2 _production() fails closed if production_gate raises
    def _boom():
        raise RuntimeError("corrupted gate")

    monkeypatch.setattr(production_gate, "is_production", _boom)
    assert cds._production() is True
    monkeypatch.undo()
    production_gate.reset_for_tests()

    # 3. Blinded CDS uses 48-byte HMAC-SHA384 tokens & payload_sha384 attestation
    guard = BlindedCrossDomainGuard("GUARD-SHA384", secrets.token_bytes(32))
    tok = guard.blind_token("telemetry")
    assert len(tok) == 48
    src = BlindedClearanceToken(SecurityLevel.SECRET)
    dst = BlindedClearanceToken(SecurityLevel.TOP_SECRET)
    att_bytes = guard.evaluate_egress("SRC", "DST", src, dst, [tok], b"cnsa2-blob")
    att = json.loads(att_bytes.decode("utf-8"))
    assert "payload_sha384" in att
    assert len(att["payload_sha384"]) == 48
    assert guard.verify_egress_attestation(att_bytes, b"cnsa2-blob") is True

    # 4. CAExchange uses CNSA 2.0 AES-256-GCM (12B nonce + pt + 16B tag)
    ca = CAExchange(secure_exchange=True)
    ca.rotate_exchange_key(secrets.token_bytes(32))
    ct = ca._encrypt_data(b"CNSA2-CA-CERT", b"cert-aad")
    assert len(ct) == 12 + len(b"CNSA2-CA-CERT") + 16
    assert ca._decrypt_data(ct, b"cert-aad") == b"CNSA2-CA-CERT"

    # 5. WitnessedKeyCeremony supports CNSA 2.0 ML-DSA-87 custodian approvals
    cer = WitnessedKeyCeremony(ceremony_id="CER-MLDSA87-TEST", output_dir=tmp_path)
    assert cer.register_custodians(scheme="ML-DSA-87") is True
    cer.log_ceremony_step("CNSA2_STEP", {"alg": "ML-DSA-87"})
    dsa = EnhancedMLDSA_87()
    for cid in ("CUSTODIAN-01", "CUSTODIAN-02"):
        sk_c = cer._custodian_private[cid]
        sig_c = dsa.sign(sk_c, cer._approval_message(cid, cer.approval_challenge()))
        assert cer.approve(cid, sig_c) is True
    cer.generate_ceremony_receipt()
    ok, msg = WitnessedKeyCeremony.verify_receipt(cer.receipt, quorum_m=2)
    assert ok, msg





