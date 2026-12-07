"""End-to-end non-mocked verification for ST2027 stream transport,
privilege-separated Tor bridge (`secure-transmit-tor`), Tamaraw 496B Tor cell
quantization, and `--zero-footprint` fail-closed host security gates.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RUST_BIN = ROOT / "rust_data_plane" / "target" / "release" / (
    "secure-transmit.exe" if sys.platform == "win32" else "secure-transmit"
)
TOR_BIN = ROOT / "tor_transport" / "target" / "release" / (
    "secure-transmit-tor.exe" if sys.platform == "win32" else "secure-transmit-tor"
)


def _clean_lab_env() -> dict[str, str]:
    env = os.environ.copy()
    for k in ("SECURE_P2P_PRODUCTION", "P2P_PRODUCTION", "P2P_STRICT_SECURITY", "CNSA_2027_STRICT"):
        env.pop(k, None)
    env["P2P_LAB_MODE"] = "1"
    return env


def _provision_identity_and_psk(tmp_path: Path, env: dict[str, str]):
    psk_path = tmp_path / "psk.hex"
    psk_path.write_text("42" * 32, encoding="utf-8")
    os.chmod(psk_path, 0o600)

    i_sk = tmp_path / "init.sk"
    i_pk = tmp_path / "init.pk"
    r_sk = tmp_path / "resp.sk"
    r_pk = tmp_path / "resp.pk"

    for sk, pk in ((i_sk, i_pk), (r_sk, r_pk)):
        subprocess.run(
            [str(RUST_BIN), "auth-keygen", "--out-sk", str(sk), "--out-pk", str(pk)],
            check=True,
            env=env,
            capture_output=True,
            text=True,
        )
    return psk_path, i_sk, i_pk, r_sk, r_pk


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_stream_zero_footprint_roundtrip_and_no_disk_artifacts(tmp_path: Path):
    """Real loopback stream session: in-stream Noise_XXhfs + 496B Tor-aligned
    Tamaraw cells + zero `.state` or temp `.key` artifacts left on disk.
    """
    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)

    work_a = tmp_path / "node_resp"
    work_b = tmp_path / "node_init"
    work_a.mkdir()
    work_b.mkdir()

    resp_cmd = [
        str(RUST_BIN),
        "node",
        "--role", "responder",
        "--transport", "stream",
        "--zero-footprint",
        "--bind", "127.0.0.1:0",
        "--psk-file", str(psk_path),
        "--auth-sk-file", str(r_sk),
        "--peer-auth-pk-file", str(i_pk),
        "--quantum", "496",
        "--interval-ms", "20",
        "--tamaraw-l", "8",
        "--recv-count", "1",
        "--drain-ticks", "4",
        "--timeout-ms", "15000",
        "--headless",
    ]
    resp = subprocess.Popen(
        resp_cmd,
        cwd=work_a,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    try:
        listen_addr = None
        resp_lines: list[str] = []
        deadline = time.monotonic() + 10.0
        assert resp.stdout is not None
        while time.monotonic() < deadline:
            line = resp.stdout.readline()
            if not line:
                break
            resp_lines.append(line.strip())
            m = re.search(r"stream:\s+LISTENING\s+addr=(\S+)", line)
            if m:
                listen_addr = m.group(1)
                break

        assert listen_addr is not None, f"Responder failed to bind stream: {resp_lines}"

        def _drain_resp():
            assert resp.stdout is not None
            for extra in resp.stdout:
                resp_lines.append(extra.strip())

        t = threading.Thread(target=_drain_resp, daemon=True)
        t.start()

        init_res = subprocess.run(
            [
                str(RUST_BIN),
                "node",
                "--role", "initiator",
                "--transport", "stream",
                "--zero-footprint",
                "--to", listen_addr,
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "496",
                "--interval-ms", "20",
                "--tamaraw-l", "8",
                "--msg", "MILITARY-STREAM-TOR-QUANTUM-496",
                "--count", "12",
                "--timeout-ms", "15000",
                "--headless",
            ],
            cwd=work_b,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert init_res.returncode == 0, init_res.stdout + init_res.stderr
        assert "quantum=496B" in init_res.stdout
        assert "zero_footprint=true" in init_res.stdout
        if sys.platform == "win32":
            assert "dumps_suppressed=true" in init_res.stdout

        resp.wait(timeout=15)
        t.join(timeout=5)
        joined_resp = "\n".join(resp_lines)
        assert resp.returncode == 0, joined_resp
        assert "MILITARY-STREAM-TOR-QUANTUM-496" in joined_resp
        assert "ZEROIZE_AND_TERMINATED" in joined_resp

        # Verify zero .state / key artifacts leaked in either node's CWD.
        assert list(work_a.iterdir()) == []
        assert list(work_b.iterdir()) == []
    finally:
        if resp.poll() is None:
            resp.kill()
            resp.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_zero_footprint_refuses_static_key_fail_closed(tmp_path: Path):
    """--zero-footprint must fail closed when combined with --key-file."""
    env = _clean_lab_env()
    kf = tmp_path / "raw.key"
    kf.write_text("11" * 32, encoding="utf-8")
    res = subprocess.run(
        [
            str(RUST_BIN),
            "node",
            "--role", "responder",
            "--transport", "stream",
            "--zero-footprint",
            "--bind", "127.0.0.1:0",
            "--key-file", str(kf),
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "refuses static --key-file" in (res.stderr + res.stdout)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_tor_production_requires_client_auth_v3_fail_closed(tmp_path: Path):
    """In production posture, Tor nodes must refuse launching without ClientAuthV3."""
    env = os.environ.copy()
    env["SECURE_P2P_PRODUCTION"] = "1"
    env.pop("P2P_LAB_MODE", None)
    psk = tmp_path / "psk.hex"
    psk.write_text("33" * 32, encoding="utf-8")
    os.chmod(psk, 0o600)
    sk = tmp_path / "r.sk"
    pk = tmp_path / "p.pk"
    subprocess.run(
        [str(RUST_BIN), "auth-keygen", "--out-sk", str(sk), "--out-pk", str(pk)],
        check=True,
        env=_clean_lab_env(),
        capture_output=True,
    )

    resp = subprocess.run(
        [
            str(RUST_BIN),
            "node",
            "--role", "responder",
            "--tor",
            "--zero-footprint",
            "--psk-file", str(psk),
            "--auth-sk-file", str(sk),
            "--peer-auth-pk-file", str(pk),
            "--headless",
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert resp.returncode != 0
    err = resp.stderr + resp.stdout
    assert (
        "--tor-bridge-sha384" in err
        or "--onion-client-auth-pk" in err
        or "plaintext disk --auth-sk-file" in err
    )


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_tor_production_requires_bridge_sha384_pin_fail_closed(tmp_path: Path):
    """In production posture, --tor must fail closed without --tor-bridge-sha384 or P2P_TOR_BRIDGE_SHA384."""
    env = os.environ.copy()
    env["SECURE_P2P_PRODUCTION"] = "1"
    env.pop("P2P_LAB_MODE", None)
    env.pop("P2P_TOR_BRIDGE_SHA384", None)
    psk = tmp_path / "psk.hex"
    psk.write_text("44" * 32, encoding="utf-8")
    os.chmod(psk, 0o600)
    sk = tmp_path / "r.sk"
    pk = tmp_path / "p.pk"
    subprocess.run(
        [str(RUST_BIN), "auth-keygen", "--out-sk", str(sk), "--out-pk", str(pk)],
        check=True,
        env=_clean_lab_env(),
        capture_output=True,
    )
    resp = subprocess.run(
        [
            str(RUST_BIN),
            "node",
            "--role", "responder",
            "--tor",
            "--zero-footprint",
            "--onion-client-auth-pk", "descriptor:x25519:" + ("A" * 52),
            "--psk-file", str(psk),
            "--auth-sk-file", str(sk),
            "--peer-auth-pk-file", str(pk),
            "--headless",
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert resp.returncode != 0
    assert "--tor-bridge-sha384" in (resp.stderr + resp.stdout)


@pytest.mark.skipif(not TOR_BIN.exists(), reason="release secure-transmit-tor binary not built")
def test_tor_bridge_client_auth_keygen_and_clearnet_refusal(tmp_path: Path):
    """Verify embedded Arti bridge generates valid ClientAuthV3 keys, refuses overwrites, and refuses clearnet/IP targets."""
    gen = subprocess.run(
        [str(TOR_BIN), "--mode", "client-auth-keygen"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert re.search(r"CLIENT_AUTH_PK=descriptor:x25519:[A-Z2-7]{52}", gen.stdout)
    assert re.search(r"CLIENT_AUTH_SK_HEX=[0-9a-f]{64}", gen.stdout)

    pk_out = tmp_path / "cauth.pk"
    sk_out = tmp_path / "cauth.sk"
    subprocess.run(
        [str(TOR_BIN), "--mode", "client-auth-keygen", "--out-pk", str(pk_out), "--out-sk", str(sk_out)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert re.search(r"^descriptor:x25519:[A-Z2-7]{52}$", pk_out.read_text(encoding="utf-8").strip())
    assert re.search(r"^[0-9a-f]{64}$", sk_out.read_text(encoding="utf-8").strip())
    overwrite = subprocess.run(
        [str(TOR_BIN), "--mode", "client-auth-keygen", "--out-pk", str(pk_out), "--out-sk", str(sk_out)],
        capture_output=True,
        text=True,
    )
    assert overwrite.returncode != 0
    assert "overwrite" in (overwrite.stderr + overwrite.stdout)

    bad = subprocess.run(
        [str(TOR_BIN), "--mode", "initiator", "--to", "example.com:443"],
        capture_output=True,
        text=True,
    )
    assert bad.returncode != 0
    assert ".onion" in (bad.stderr + bad.stdout)


@pytest.mark.skipif(
    not (RUST_BIN.exists() and TOR_BIN.exists()),
    reason="release binaries not built",
)
def test_tor_bridge_bad_sha384_pin_refused_fail_closed(tmp_path: Path):
    """--tor-bridge-sha384 must verify the exact SHA-384 of secure-transmit-tor before spawning."""
    env = _clean_lab_env()
    psk_path, i_sk, _i_pk, _r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)
    gen = subprocess.run(
        [str(TOR_BIN), "--mode", "client-auth-keygen"],
        check=True,
        capture_output=True,
        text=True,
    )
    m_sk = re.search(r"CLIENT_AUTH_SK_HEX=([0-9a-f]{64})", gen.stdout)
    assert m_sk is not None
    cauth_sk = tmp_path / "client_auth.sk"
    cauth_sk.write_text(m_sk.group(1), encoding="utf-8")

    # Wrong 96-hex SHA-384 pin must fail closed before spawning Tor.
    wrong_pin = "00" * 48
    res = subprocess.run(
        [
            str(RUST_BIN),
            "node",
            "--role", "initiator",
            "--tor",
            "--zero-footprint",
            "--to", "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion:443",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(i_sk),
            "--peer-auth-pk-file", str(r_pk),
            "--onion-auth-sk-file", str(cauth_sk),
            "--tor-bridge-bin", str(TOR_BIN),
            "--tor-bridge-sha384", wrong_pin,
            "--headless",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode != 0
    assert "SHA-384 mismatch" in (res.stderr + res.stdout)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_pt_binary_bad_sha384_pin_refused_fail_closed(tmp_path: Path):
    """--pt-binary with mismatched --pt-sha384 must fail closed before spawning Tor."""
    env = _clean_lab_env()
    psk_path, i_sk, _i_pk, _r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)
    dummy_pt = tmp_path / ("lyrebird.exe" if sys.platform == "win32" else "lyrebird")
    dummy_pt.write_bytes(b"not-a-real-lyrebird-binary")

    res = subprocess.run(
        [
            str(RUST_BIN),
            "node",
            "--role", "initiator",
            "--tor",
            "--zero-footprint",
            "--to", "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion:443",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(i_sk),
            "--peer-auth-pk-file", str(r_pk),
            "--pt-binary", str(dummy_pt),
            "--pt-type", "webtunnel",
            "--pt-bridge", "webtunnel 127.0.0.1:443 0000000000000000000000000000000000000000 url=https://example.com/",
            "--pt-sha384", "ff" * 48,
            "--headless",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode != 0
    assert "SHA-384 mismatch" in (res.stderr + res.stdout)


def test_secure_p2p_cli_node_tor_gates_and_stream_roundtrip(tmp_path: Path):
    """secure_p2p.py node enforces Tor ClientAuthV3/PT gates in prod and forwards stream/zero-footprint."""
    prod_env = os.environ.copy()
    for weak_var in (
        "P2P_LAB_MODE",
        "P2P_ALLOW_CLASSICAL",
        "P2P_ALLOW_INSECURE_PLAINTEXT",
        "P2P_ALLOW_UNVERIFIED_TOFU",
        "P2P_ALLOW_INSECURE_DANE_BYPASS",
        "P2P_ALLOW_UNKEYED_CHUNKS",
        "P2P_ALLOW_LEGACY_CERTS",
        "P2P_ALLOW_LEGACY_KEY_MIGRATION",
        "P2P_ALLOW_LEGACY_AUDIT_CHAIN",
        "P2P_ALLOW_LEGACY_WORM_CHAIN",
        "P2P_ALLOW_SOFTWARE_FALLBACK",
        "P2P_REQUIRE_AUTH",
    ):
        prod_env.pop(weak_var, None)
    prod_env["P2P_PRODUCTION"] = "1"

    psk = tmp_path / "psk.hex"
    psk.write_text("77" * 32, encoding="utf-8")
    os.chmod(psk, 0o600)
    pk = tmp_path / "peer.pk"
    pk.write_text("01" * 2592, encoding="utf-8")
    os.chmod(pk, 0o600)

    # 1. Production --tor responder without --onion-client-auth-pk fails closed.
    r1 = subprocess.run(
        [
            sys.executable, str(ROOT / "secure_p2p.py"), "node",
            "--role", "responder",
            "--tor",
            "--zero-footprint",
            "--tor-bridge-sha384", "aa" * 48,
            "--psk-file", str(psk),
            "--auth-pkcs11-label", "HSM_KEY",
            "--auth-pk-file", str(pk),
            "--peer-auth-pk-file", str(pk),
        ],
        env=prod_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert r1.returncode != 0
    assert "ClientAuthV3" in (r1.stdout + r1.stderr)

    # 1b. Production --tor without --tor-bridge-sha384 fails closed.
    r1b = subprocess.run(
        [
            sys.executable, str(ROOT / "secure_p2p.py"), "node",
            "--role", "responder",
            "--tor",
            "--zero-footprint",
            "--onion-client-auth-pk", "descriptor:x25519:" + ("A" * 52),
            "--psk-file", str(psk),
            "--auth-pkcs11-label", "HSM_KEY",
            "--auth-pk-file", str(pk),
            "--peer-auth-pk-file", str(pk),
        ],
        env=prod_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert r1b.returncode != 0
    assert "--tor-bridge-sha384" in (r1b.stdout + r1b.stderr)

    # 2. Production --pt-binary without --pt-sha384 fails closed.
    dummy_pt = tmp_path / "lyrebird"
    dummy_pt.write_bytes(b"pt")
    r2 = subprocess.run(
        [
            sys.executable, str(ROOT / "secure_p2p.py"), "node",
            "--role", "responder",
            "--tor",
            "--tor-bridge-sha384", "aa" * 48,
            "--onion-client-auth-pk", "descriptor:x25519:" + ("A" * 52),
            "--pt-binary", str(dummy_pt),
            "--psk-file", str(psk),
            "--auth-pkcs11-label", "HSM_KEY",
            "--auth-pk-file", str(pk),
            "--peer-auth-pk-file", str(pk),
        ],
        env=prod_env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert r2.returncode != 0
    assert "--pt-sha384" in (r2.stdout + r2.stderr)

    # 3. Real stream loopback launch via secure_p2p.py node --transport stream --zero-footprint + /rekey
    if not RUST_BIN.exists():
        return
    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)
    resp = subprocess.Popen(
        [
            sys.executable, "-u", str(ROOT / "secure_p2p.py"), "node",
            "--role", "responder",
            "--transport", "stream",
            "--zero-footprint",
            "--bind", "127.0.0.1:0",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--quantum", "496",
            "--interval-ms", "20",
            "--tamaraw-l", "8",
            "--recv-count", "1",
            "--drain-ticks", "40",
            "--timeout-ms", "25000",
            "--headless",
        ],
        cwd=tmp_path,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    try:
        listen_addr = None
        lines: list[str] = []
        deadline = time.monotonic() + 20.0
        assert resp.stdout is not None
        while time.monotonic() < deadline:
            ln = resp.stdout.readline()
            if not ln:
                break
            lines.append(ln.strip())
            m = re.search(r"stream:\s+LISTENING\s+addr=(\S+)", ln)
            if m:
                listen_addr = m.group(1)
                break
        assert listen_addr is not None, "\n".join(lines)

        t = threading.Thread(
            target=lambda: lines.extend(x.strip() for x in resp.stdout),  # type: ignore[union-attr]
            daemon=True,
        )
        t.start()

        # Initiator sends /rekey then payload via stdin to exercise interactive PQ epoch rotation + dispatch
        init_res = subprocess.run(
            [
                sys.executable, str(ROOT / "secure_p2p.py"), "node",
                "--role", "initiator",
                "--transport", "stream",
                "--zero-footprint",
                "--to", listen_addr,
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "496",
                "--interval-ms", "20",
                "--tamaraw-l", "8",
                "--stdin",
                "--headless",
                "--count", "80",
                "--timeout-ms", "25000",
            ],
            input="/rekey\nDISPATCHER-STREAM-REKEY-OK\n",
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert init_res.returncode == 0, init_res.stdout + init_res.stderr
        resp.wait(timeout=15)
        t.join(timeout=5)
        joined = "\n".join(lines)
        assert resp.returncode == 0, joined
        assert "DISPATCHER-STREAM-REKEY-OK" in joined
        assert "Stream epoch advanced to 1" in joined, joined
    finally:
        if resp.poll() is None:
            resp.kill()
            resp.wait(timeout=5)


def test_stream_zero_footprint_doc_transfer_and_sha384_verification(tmp_path: Path):
    """Multi-fragment /doc transfer over 496B Tor-aligned stream with SHA-384 + safe filename checks."""
    if not RUST_BIN.exists():
        pytest.skip("rust release binary not built")
    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)

    src_doc = tmp_path / "sitrep_alpha.txt"
    doc_payload = (b"CLASSIFIED-TEST-SITREP-CELL-001 " * 64) + b"END"
    src_doc.write_bytes(doc_payload)
    expected_sha384 = hashlib.sha384(doc_payload).hexdigest()

    recv_dir = tmp_path / "received_docs"
    recv_dir.mkdir()

    resp = subprocess.Popen(
        [
            sys.executable, "-u", str(ROOT / "secure_p2p.py"), "node",
            "--role", "responder",
            "--transport", "stream",
            "--zero-footprint",
            "--bind", "127.0.0.1:0",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--recv-dir", str(recv_dir),
            "--quantum", "496",
            "--interval-ms", "15",
            "--tamaraw-l", "8",
            "--recv-count", "1",
            "--drain-ticks", "24",
            "--timeout-ms", "25000",
            "--headless",
        ],
        cwd=tmp_path,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    try:
        listen_addr = None
        lines: list[str] = []
        deadline = time.monotonic() + 20.0
        assert resp.stdout is not None
        while time.monotonic() < deadline:
            ln = resp.stdout.readline()
            if not ln:
                break
            lines.append(ln.strip())
            m = re.search(r"stream:\s+LISTENING\s+addr=(\S+)", ln)
            if m:
                listen_addr = m.group(1)
                break
        assert listen_addr is not None, "\n".join(lines)

        t = threading.Thread(
            target=lambda: lines.extend(x.strip() for x in resp.stdout),  # type: ignore[union-attr]
            daemon=True,
        )
        t.start()

        init_res = subprocess.run(
            [
                sys.executable, str(ROOT / "secure_p2p.py"), "node",
                "--role", "initiator",
                "--transport", "stream",
                "--zero-footprint",
                "--to", listen_addr,
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "496",
                "--interval-ms", "15",
                "--tamaraw-l", "8",
                "--stdin",
                "--headless",
                "--count", "60",
                "--timeout-ms", "25000",
            ],
            input=f"/doc {src_doc}\n",
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=25,
        )
        assert init_res.returncode == 0, init_res.stdout + init_res.stderr
        assert "[DOC_TRANSFER] Queued file=sitrep_alpha.txt" in init_res.stdout
        resp.wait(timeout=15)
        t.join(timeout=5)
        joined = "\n".join(lines)
        assert resp.returncode == 0, joined
        assert f"RECV_DOC" in joined and f"sha384={expected_sha384}" in joined, joined
        out_doc = recv_dir / "sitrep_alpha.txt"
        assert out_doc.is_file()
        assert out_doc.read_bytes() == doc_payload
    finally:
        if resp.poll() is None:
            resp.kill()
            resp.wait(timeout=5)


def _run_wire_observing_proxy(
    target_host: str, target_port: int
) -> tuple[str, dict[str, list[tuple[int, float]]], threading.Event]:
    """Listen on 127.0.0.1:0, forward bidirectional TCP byte streams untouched to
    (target_host, target_port), and parse every 2B-BE length-prefixed wire frame
    + arrival timestamp from byte 0 in both directions."""
    import socket

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(15.0)
    proxy_host, proxy_port = srv.getsockname()

    records: dict[str, list[tuple[int, float]]] = {"c2s": [], "s2c": []}
    rec_lock = threading.Lock()
    done_ev = threading.Event()

    def _pipe_and_record(src: socket.socket, dst: socket.socket, key: str):
        buf = bytearray()
        try:
            while True:
                chunk = src.recv(4096)
                if not chunk:
                    break
                t_now = time.perf_counter()
                dst.sendall(chunk)
                buf.extend(chunk)
                while len(buf) >= 2:
                    flen = int.from_bytes(buf[:2], "big")
                    if len(buf) < 2 + flen:
                        break
                    with rec_lock:
                        records[key].append((flen, t_now))
                    del buf[: 2 + flen]
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _serve():
        try:
            cli, _ = srv.accept()
            cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            upstream = socket.create_connection((target_host, target_port), timeout=10.0)
            upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            t1 = threading.Thread(target=_pipe_and_record, args=(cli, upstream, "c2s"), daemon=True)
            t2 = threading.Thread(target=_pipe_and_record, args=(upstream, cli, "s2c"), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=20.0)
            t2.join(timeout=20.0)
            cli.close()
            upstream.close()
        finally:
            srv.close()
            done_ev.set()

    threading.Thread(target=_serve, daemon=True).start()
    return f"{proxy_host}:{proxy_port}", records, done_ev


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_stream_wire_observer_constant_quantum_from_byte_zero_and_poisson(tmp_path: Path):
    """Non-mocked wire proxy proves:
    1) Zero unshaped Noise_XXhfs bursts (1665B / 8916B / 6000B): 100% of KEX + Rekey
       + Msg + Pre/Post cover wire frames in both directions equal exact 496B quantum.
    2) --poisson produces positive inter-frame timing jitter variance (no fixed 50Hz spike).
    """
    import statistics

    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)

    resp = subprocess.Popen(
        [
            str(RUST_BIN), "node",
            "--role", "responder",
            "--transport", "stream",
            "--zero-footprint",
            "--bind", "127.0.0.1:0",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--quantum", "496",
            "--interval-ms", "20",
            "--tamaraw-l", "8",
            "--poisson",
            "--pre-cover-ticks", "4",
            "--post-cover-ticks", "4",
            "--recv-count", "1",
            "--drain-ticks", "4",
            "--timeout-ms", "20000",
            "--headless",
        ],
        cwd=tmp_path,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    try:
        listen_addr = None
        lines: list[str] = []
        deadline = time.monotonic() + 10.0
        assert resp.stdout is not None
        while time.monotonic() < deadline:
            ln = resp.stdout.readline()
            if not ln:
                break
            lines.append(ln.strip())
            m = re.search(r"stream:\s+LISTENING\s+addr=(\S+)", ln)
            if m:
                listen_addr = m.group(1)
                break
        assert listen_addr is not None, "\n".join(lines)
        host, port_s = listen_addr.rsplit(":", 1)
        proxy_addr, records, done_ev = _run_wire_observing_proxy(host, int(port_s))

        t = threading.Thread(
            target=lambda: lines.extend(x.strip() for x in resp.stdout),  # type: ignore[union-attr]
            daemon=True,
        )
        t.start()

        init_res = subprocess.run(
            [
                sys.executable, str(ROOT / "secure_p2p.py"), "node",
                "--role", "initiator",
                "--transport", "stream",
                "--zero-footprint",
                "--to", proxy_addr,
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "496",
                "--interval-ms", "20",
                "--tamaraw-l", "8",
                "--poisson",
                "--pre-cover-ticks", "4",
                "--post-cover-ticks", "4",
                "--msg", "POISSON-QUANTUM-WIRE-PROOF",
                "--count", "16",
                "--timeout-ms", "20000",
                "--headless",
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=25,
        )
        assert init_res.returncode == 0, init_res.stdout + init_res.stderr
        assert "(poisson pacing)" in init_res.stdout
        resp.wait(timeout=15)
        t.join(timeout=5)
        assert done_ev.wait(timeout=5)
        joined = "\n".join(lines)
        assert resp.returncode == 0, joined
        assert "(poisson pacing)" in joined
        assert "POISSON-QUANTUM-WIRE-PROOF" in joined

        c2s = records["c2s"]
        s2c = records["s2c"]
        assert len(c2s) >= 20 and len(s2c) >= 20, f"c2s={len(c2s)}, s2c={len(s2c)}"
        # Strictly zero variable-size handshake/control/payload bursts on wire from byte 0!
        assert all(flen == 496 for flen, _ in c2s), f"non-496 c2s wire frame lengths: {[f for f, _ in c2s if f != 496]}"
        assert all(flen == 496 for flen, _ in s2c), f"non-496 s2c wire frame lengths: {[f for f, _ in s2c if f != 496]}"

        # Verify Poisson timing variance across wire intervals (not rigid periodic ticks).
        deltas = [t2 - t1 for (_, t1), (_, t2) in zip(c2s, c2s[1:]) if t2 > t1]
        assert len(deltas) >= 10
        assert statistics.stdev(deltas) > 0.001, f"intervals look flat deterministic: stdev={statistics.stdev(deltas)}"
    finally:
        if resp.poll() is None:
            resp.kill()
            resp.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_stream_burst_only_omits_idle_chaff_after_tamaraw_batch(tmp_path: Path):
    """--burst-only pads active bursts to a multiple of --tamaraw-l and suppresses idle chaff."""
    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)

    resp = subprocess.Popen(
        [
            str(RUST_BIN), "node",
            "--role", "responder",
            "--transport", "stream",
            "--zero-footprint",
            "--bind", "127.0.0.1:0",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--quantum", "496",
            "--interval-ms", "15",
            "--tamaraw-l", "8",
            "--burst-only",
            "--recv-count", "1",
            "--drain-ticks", "16",
            "--timeout-ms", "20000",
            "--headless",
        ],
        cwd=tmp_path,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    try:
        listen_addr = None
        lines: list[str] = []
        deadline = time.monotonic() + 10.0
        assert resp.stdout is not None
        while time.monotonic() < deadline:
            ln = resp.stdout.readline()
            if not ln:
                break
            lines.append(ln.strip())
            m = re.search(r"stream:\s+LISTENING\s+addr=(\S+)", ln)
            if m:
                listen_addr = m.group(1)
                break
        assert listen_addr is not None, "\n".join(lines)
        host, port_s = listen_addr.rsplit(":", 1)
        proxy_addr, records, done_ev = _run_wire_observing_proxy(host, int(port_s))

        t = threading.Thread(
            target=lambda: lines.extend(x.strip() for x in resp.stdout),  # type: ignore[union-attr]
            daemon=True,
        )
        t.start()

        init_res = subprocess.run(
            [
                sys.executable, str(ROOT / "secure_p2p.py"), "node",
                "--role", "initiator",
                "--transport", "stream",
                "--zero-footprint",
                "--to", proxy_addr,
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "496",
                "--interval-ms", "15",
                "--tamaraw-l", "8",
                "--burst-only",
                "--msg", "BURST-ONLY-TAMARAW",
                "--count", "48",
                "--timeout-ms", "20000",
                "--headless",
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=25,
        )
        assert init_res.returncode == 0, init_res.stdout + init_res.stderr
        assert "burst_only=true" in init_res.stdout
        resp.wait(timeout=15)
        t.join(timeout=5)
        assert done_ev.wait(timeout=5)
        joined = "\n".join(lines)
        assert resp.returncode == 0, joined
        assert "BURST-ONLY-TAMARAW" in joined

        # KEX (M1 padded to multiple of 8 = 8 + M3 padded to multiple of 8 = 16 -> 24 KEX frames)
        # + 1st batch (Advert + Msg padded to L=8 -> 8 frames) = 32 frames total for 48 active ticks!
        # Without burst_only, 24 KEX + 48 continuous ticks = 72 frames.
        c2s_lens = [flen for flen, _ in records["c2s"]]
        assert all(flen == 496 for flen in c2s_lens)
        assert len(c2s_lens) % 8 == 0, f"c2s frames not Tamaraw L=8 aligned: {len(c2s_lens)}"
        assert len(c2s_lens) < 48, f"burst_only failed to suppress idle ticks: total c2s frames={len(c2s_lens)}"
    finally:
        if resp.poll() is None:
            resp.kill()
            resp.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_dtn_0rtt_async_dead_drop_cli_roundtrip_and_pin_refusal(tmp_path: Path):
    """RFC 9171 0-RTT ML-KEM-1024 + pinned ML-DSA-87 dead-drop CLI flow:
    1) Recipient & senders generate keys offline cleanly (`dtn-keygen`, `auth-keygen`).
    2) Sender seals offline bundle (`dtn-seal`) without recipient online.
    3) Recipient opens with pinned sender ML-DSA-87 PK (`dtn-open`).
    4) Wrong pinned sender PK and tampered bundle bytes fail closed.
    """
    env = _clean_lab_env()
    _, s_sk, s_pk, wrong_sk, wrong_pk = _provision_identity_and_psk(tmp_path, env)

    r_dk = tmp_path / "recip.dtn.dk"
    r_ek = tmp_path / "recip.dtn.ek"
    kg = subprocess.run(
        [str(RUST_BIN), "dtn-keygen", "--out-dk", str(r_dk), "--out-ek", str(r_ek)],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert kg.returncode == 0, kg.stdout + kg.stderr
    assert "dtn-keygen: SUCCESS" in kg.stdout

    bundle_path = tmp_path / "dead_drop.bp7"
    seal = subprocess.run(
        [
            str(RUST_BIN), "dtn-seal",
            "--src-eid", "dtn://alpha/cmd",
            "--dst-eid", "dtn://bravo/rx",
            "--recipient-ek-file", str(r_ek),
            "--auth-sk-file", str(s_sk),
            "--msg", "ASYNC-DEAD-DROP-0RTT-VERIFIED",
            "--out", str(bundle_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert seal.returncode == 0, seal.stdout + seal.stderr
    assert "dtn-seal: SUCCESS" in seal.stdout

    # Open with correct pinned sender PK -> succeeds cleanly.
    out_plain = tmp_path / "opened.txt"
    open_ok = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(r_dk),
            "--sender-auth-pk-file", str(s_pk),
            "--in", str(bundle_path),
            "--out", str(out_plain),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert open_ok.returncode == 0, open_ok.stdout + open_ok.stderr
    assert out_plain.read_bytes() == b"ASYNC-DEAD-DROP-0RTT-VERIFIED"

    # Open expecting attacker/wrong sender PK -> fail-closed KeyMismatch.
    bad_pin = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(r_dk),
            "--sender-auth-pk-file", str(wrong_pk),
            "--in", str(bundle_path),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert bad_pin.returncode != 0
    assert "KeyMismatch" in (bad_pin.stdout + bad_pin.stderr)

    # Corrupt ciphertext/bundle tail byte -> fail-closed.
    tampered = tmp_path / "tampered.bp7"
    raw = bytearray(bundle_path.read_bytes())
    raw[-100] ^= 0xFF
    tampered.write_bytes(bytes(raw))
    bad_sig = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(r_dk),
            "--sender-auth-pk-file", str(s_pk),
            "--in", str(tampered),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert bad_sig.returncode != 0


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_udp_node_ephemeral_kex_writes_zero_temp_key_files(tmp_path: Path):
    """UDP ephemeral KEX keeps session keys in LockedKey32 RAM with ZERO TEMP .key files."""
    import socket

    def _free_port() -> int:
        while True:
            st = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            st.bind(("127.0.0.1", 0))
            p = st.getsockname()[1]
            su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                su.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
            finally:
                su.close()
                st.close()

    env = _clean_lab_env()
    iso_tmp = tmp_path / "isolated_tmp"
    iso_tmp.mkdir()
    env["TMP"] = str(iso_tmp)
    env["TEMP"] = str(iso_tmp)
    env["TMPDIR"] = str(iso_tmp)

    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)
    p_resp = _free_port()
    p_init = _free_port()
    addr_resp = f"127.0.0.1:{p_resp}"
    addr_init = f"127.0.0.1:{p_init}"

    resp = subprocess.Popen(
        [
            str(RUST_BIN), "node",
            "--role", "responder",
            "--transport", "udp",
            "--bind", addr_resp,
            "--to", addr_init,
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--state", str(tmp_path / "resp.state"),
            "--interval-ms", "20",
            "--recv-count", "1",
            "--drain-ticks", "4",
            "--timeout-ms", "15000",
            "--headless",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    init_proc = None
    try:
        resp_lines: list[str] = []
        resp_listening = threading.Event()
        resp_active = threading.Event()

        def _pump_resp():
            assert resp.stdout is not None
            for ln in resp.stdout:
                resp_lines.append(ln)
                if "[KEX] Listening" in ln:
                    resp_listening.set()
                if "channel: ACTIVE" in ln:
                    resp_active.set()

        t_resp = threading.Thread(target=_pump_resp, daemon=True)
        t_resp.start()
        assert resp_listening.wait(timeout=10.0), "".join(resp_lines)
        time.sleep(0.15)

        init_proc = subprocess.Popen(
            [
                str(RUST_BIN), "node",
                "--role", "initiator",
                "--transport", "udp",
                "--bind", addr_init,
                "--to", addr_resp,
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--state", str(tmp_path / "init.state"),
                "--interval-ms", "20",
                "--timeout-ms", "15000",
                "--headless",
                "--stdin",
            ],
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        init_lines: list[str] = []
        init_active = threading.Event()

        def _pump_init():
            assert init_proc.stdout is not None
            for ln in init_proc.stdout:
                init_lines.append(ln)
                if "channel: ACTIVE" in ln:
                    init_active.set()

        t_init = threading.Thread(target=_pump_init, daemon=True)
        t_init.start()
        assert resp_active.wait(timeout=10.0), "".join(resp_lines)
        assert init_active.wait(timeout=10.0), "".join(init_lines)
        assert init_proc.stdin is not None
        init_proc.stdin.write("UDP-RAM-ONLY-KEX-OK\n")
        init_proc.stdin.flush()
        out_resp = ""
        resp_rc = resp.wait(timeout=15)
        t_resp.join(timeout=2.0)
        out_resp = "".join(resp_lines)
        init_proc.stdin.write("/zeroize\n")
        init_proc.stdin.flush()
        init_proc.stdin.close()
        init_rc = init_proc.wait(timeout=15)
        t_init.join(timeout=2.0)
        out_init = "".join(init_lines)
        assert init_rc == 0, out_init
        assert "(zero disk key)" in out_init
        assert resp_rc == 0, out_resp
        assert "UDP-RAM-ONLY-KEX-OK" in out_resp
        assert "(zero disk key)" in out_resp
        assert list(iso_tmp.glob("st2027_ephem_*")) == []
    finally:
        if init_proc is not None and init_proc.poll() is None:
            init_proc.kill()
            init_proc.wait(timeout=5)
        if resp.poll() is None:
            resp.kill()
            resp.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_dtn_anonymous_sealed_sender_and_decoy_hide_metadata(tmp_path: Path):
    """Verify BP7AN1 Key-Private ML-KEM-1024 sealed-sender DTN + decoy envelopes
    equalize packet length to 16 KiB, strip plaintext EIDs / BP7PQC / sender ML-DSA PK,
    refuse legacy BP7PQC downgrade under --anonymous, and fail closed on wrong pin / tamper.
    """
    env = _clean_lab_env()
    _, i_sk, i_pk, _r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)
    sender_pk_bytes = bytes.fromhex(i_pk.read_text(encoding="utf-8").strip())

    dk_path = tmp_path / "recip.dk"
    ek_path = tmp_path / "recip.ek"
    kg = subprocess.run(
        [str(RUST_BIN), "dtn-keygen", "--out-dk", str(dk_path), "--out-ek", str(ek_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert kg.returncode == 0, kg.stdout + kg.stderr
    recip_ek_bytes = bytes.fromhex(ek_path.read_text(encoding="utf-8").strip())

    legacy_path = tmp_path / "legacy.bp7"
    anon_short_path = tmp_path / "anon_short.bp7"
    anon_long_path = tmp_path / "anon_long.bp7"
    decoy_path = tmp_path / "decoy.bp7"

    res_legacy = subprocess.run(
        [
            str(RUST_BIN), "dtn-seal",
            "--src-eid", "dtn://alpha.nc3",
            "--dst-eid", "dtn://bravo.nc3",
            "--recipient-ek-file", str(ek_path),
            "--out", str(legacy_path),
            "--msg", "LEGACY-UNSEALED",
            "--auth-sk-file", str(i_sk),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res_legacy.returncode == 0, res_legacy.stdout + res_legacy.stderr
    assert legacy_path.read_bytes().startswith(b"BP7PQC")

    long_msg = "ALPHA-LONG-PAYLOAD-" + ("Z" * 500)
    for out_p, msg in ((anon_short_path, "A"), (anon_long_path, long_msg)):
        res = subprocess.run(
            [
                str(RUST_BIN), "dtn-seal",
                "--src-eid", "dtn://alpha.nc3",
                "--dst-eid", "dtn://bravo.nc3",
                "--recipient-ek-file", str(ek_path),
                "--out", str(out_p),
                "--msg", msg,
                "--auth-sk-file", str(i_sk),
                "--anonymous",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert res.returncode == 0, res.stdout + res.stderr
        assert "anon=true" in res.stdout

    res_decoy = subprocess.run(
        [str(RUST_BIN), "dtn-decoy", "--out", str(decoy_path), "--bucket-bytes", "16384"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res_decoy.returncode == 0, res_decoy.stdout + res_decoy.stderr

    short_raw = anon_short_path.read_bytes()
    long_raw = anon_long_path.read_bytes()
    decoy_raw = decoy_path.read_bytes()

    assert len(short_raw) == 16384
    assert len(long_raw) == 16384
    assert len(decoy_raw) == 16384
    assert short_raw.startswith(b"BP7AN1")
    assert long_raw.startswith(b"BP7AN1")
    assert decoy_raw.startswith(b"BP7AN1")

    for raw in (short_raw, long_raw, decoy_raw):
        assert b"BP7PQC" not in raw
        assert b"dtn://alpha.nc3" not in raw
        assert b"dtn://bravo.nc3" not in raw
        assert sender_pk_bytes[:32] not in raw
        assert recip_ek_bytes[:32] not in raw
    assert b"ALPHA-LONG-PAYLOAD" not in long_raw

    out_short = tmp_path / "open_short.txt"
    out_long = tmp_path / "open_long.txt"
    for in_p, out_p, expected in (
        (anon_short_path, out_short, b"A"),
        (anon_long_path, out_long, long_msg.encode("utf-8")),
    ):
        opened = subprocess.run(
            [
                str(RUST_BIN), "dtn-open",
                "--dk-file", str(dk_path),
                "--sender-auth-pk-file", str(i_pk),
                "--in", str(in_p),
                "--out", str(out_p),
                "--anonymous",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert opened.returncode == 0, opened.stdout + opened.stderr
        assert out_p.read_bytes() == expected

    # Fail closed on legacy BP7PQC downgrade when --anonymous is enforced
    downgrade = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dk_path),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(legacy_path),
            "--anonymous",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert downgrade.returncode != 0

    # Fail closed on CSPRNG decoy envelope
    open_decoy = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dk_path),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(decoy_path),
            "--anonymous",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert open_decoy.returncode != 0

    # Fail closed on wrong pinned sender identity
    wrong_pin = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dk_path),
            "--sender-auth-pk-file", str(r_pk),
            "--in", str(anon_short_path),
            "--anonymous",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert wrong_pin.returncode != 0

    # Fail closed on bit-flipped ciphertext tampering
    tampered_path = tmp_path / "tampered.bp7"
    tampered_bytes = bytearray(short_raw)
    tampered_bytes[-10] ^= 0xFF
    tampered_path.write_bytes(bytes(tampered_bytes))
    tampered = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dk_path),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(tampered_path),
            "--anonymous",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert tampered.returncode != 0

    # Fail closed if --bucket-bytes is passed without --anonymous
    bad_flags = subprocess.run(
        [
            str(RUST_BIN), "dtn-seal",
            "--src-eid", "dtn://a",
            "--dst-eid", "dtn://b",
            "--recipient-ek-file", str(ek_path),
            "--out", str(tmp_path / "bad.bp7"),
            "--msg", "X",
            "--auth-sk-file", str(i_sk),
            "--bucket-bytes", "16384",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert bad_flags.returncode != 0


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_mixnet_3hop_pq_onion_relay_live_and_replay_refusal(tmp_path: Path):
    """End-to-end 3-hop PQ Outfox/Sphinx Stop-and-Go TCP mixnet carrying a nested 16 KiB
    BP7AN1 Key-Private sealed-sender DTN bundle, plus decoy indistinguishability & anti-replay.
    """
    import socket

    env = _clean_lab_env()
    _, i_sk, i_pk, _r_sk, _r_pk = _provision_identity_and_psk(tmp_path, env)

    dtn_dk = tmp_path / "recip_dtn.dk"
    dtn_ek = tmp_path / "recip_dtn.ek"
    subprocess.run(
        [str(RUST_BIN), "dtn-keygen", "--out-dk", str(dtn_dk), "--out-ek", str(dtn_ek)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    inner_bp7an1 = tmp_path / "inner.bp7an1"
    subprocess.run(
        [
            str(RUST_BIN), "dtn-seal",
            "--src-eid", "dtn://mix-sender",
            "--dst-eid", "dtn://mix-recip",
            "--recipient-ek-file", str(dtn_ek),
            "--out", str(inner_bp7an1),
            "--msg", "STOP-AND-GO-MIX-BP7AN1-OK",
            "--auth-sk-file", str(i_sk),
            "--anonymous",
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )

    relays = []
    for k in range(3):
        dk = tmp_path / f"mix_{k}.dk"
        ek = tmp_path / f"mix_{k}.ek"
        subprocess.run(
            [str(RUST_BIN), "mix-keygen", "--out-dk", str(dk), "--out-ek", str(ek)],
            check=True, env=env, capture_output=True, text=True, timeout=15,
        )
        relays.append((dk, ek))

    final_dir = tmp_path / "mix_final"
    final_dir.mkdir()
    procs = []
    addrs = []
    try:
        for k in range(2, -1, -1):
            cmd = [
                str(RUST_BIN), "mix-relay",
                "--dk-file", str(relays[k][0]),
                "--bind", "127.0.0.1:0",
                "--max-packets", "1",
                "--timeout-ms", "15000",
            ]
            if k == 2:
                cmd.extend(["--final-dir", str(final_dir)])
            p = subprocess.Popen(
                cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
            )
            procs.append(p)
            assert p.stdout is not None
            listen_addr = None
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                ln = p.stdout.readline()
                if not ln:
                    break
                m = re.search(r"mix-relay:\s+LISTENING\s+(\S+)", ln)
                if m:
                    listen_addr = m.group(1)
                    break
            assert listen_addr is not None
            addrs.append((k, listen_addr))
        addr_map = dict(addrs)

        pkt_path = tmp_path / "onion.stmix1"
        route_spec = f"{relays[0][1]}@{addr_map[1]},{relays[1][1]}@{addr_map[2]},{relays[2][1]}@final.drop"
        seal_res = subprocess.run(
            [
                str(RUST_BIN), "mix-seal",
                "--route", route_spec,
                "--in", str(inner_bp7an1),
                "--out", str(pkt_path),
                "--delay-mean-ms", "20",
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert seal_res.returncode == 0, seal_res.stdout + seal_res.stderr
        pkt_bytes = pkt_path.read_bytes()
        assert len(pkt_bytes) == 32768
        assert pkt_bytes.startswith(b"STMIX1")
        assert b"BP7AN1" not in pkt_bytes
        assert b"final.drop" not in pkt_bytes

        decoy_path = tmp_path / "decoy.stmix1"
        dec_res = subprocess.run(
            [str(RUST_BIN), "mix-decoy", "--out", str(decoy_path)],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert dec_res.returncode == 0, dec_res.stdout + dec_res.stderr
        assert len(decoy_path.read_bytes()) == 32768
        assert decoy_path.read_bytes().startswith(b"STMIX1")

        # Transmit outer packet into Hop 0 TCP mix relay
        h0, p0_s = addr_map[0].rsplit(":", 1)
        with socket.create_connection((h0, int(p0_s)), timeout=5) as s:
            s.sendall(pkt_bytes)

        for p in procs:
            out, _ = p.communicate(timeout=15)
            assert p.returncode == 0, out

        delivered = list(final_dir.glob("mix_*.bin"))
        assert len(delivered) == 1
        assert delivered[0].read_bytes() == inner_bp7an1.read_bytes()

        # Verify nested BP7AN1 opens cleanly with pinned sender key
        recovered_txt = tmp_path / "final_msg.txt"
        open_res = subprocess.run(
            [
                str(RUST_BIN), "dtn-open",
                "--dk-file", str(dtn_dk),
                "--sender-auth-pk-file", str(i_pk),
                "--in", str(delivered[0]),
                "--out", str(recovered_txt),
                "--anonymous",
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert open_res.returncode == 0, open_res.stdout + open_res.stderr
        assert recovered_txt.read_bytes() == b"STOP-AND-GO-MIX-BP7AN1-OK"

        # Verify mix-peel persistent --replay-db rejects duplicate packets fail closed
        rdb = tmp_path / "relay0.replay"
        peel1 = tmp_path / "hop1.stmix1"
        p1 = subprocess.run(
            [
                str(RUST_BIN), "mix-peel",
                "--dk-file", str(relays[0][0]),
                "--in", str(pkt_path),
                "--out", str(peel1),
                "--replay-db", str(rdb),
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert p1.returncode == 0, p1.stdout + p1.stderr
        assert peel1.read_bytes().startswith(b"STMIX1") and len(peel1.read_bytes()) == 32768
        p2 = subprocess.run(
            [
                str(RUST_BIN), "mix-peel",
                "--dk-file", str(relays[0][0]),
                "--in", str(pkt_path),
                "--out", str(tmp_path / "hop1_dup.stmix1"),
                "--replay-db", str(rdb),
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert p2.returncode != 0
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_pir_multi_server_it_xor_cli_roundtrip_and_tamper_refusal(tmp_path: Path):
    """End-to-end 3-server Information-Theoretic XOR-PIR retrieval of a 16 KiB BP7AN1 bundle
    from an untrusted mirrored dead-drop board containing indistinguishable decoy records.
    """
    env = _clean_lab_env()
    _, i_sk, i_pk, _r_sk, _r_pk = _provision_identity_and_psk(tmp_path, env)
    dk = tmp_path / "recip.dk"
    ek = tmp_path / "recip.ek"
    subprocess.run(
        [str(RUST_BIN), "dtn-keygen", "--out-dk", str(dk), "--out-ek", str(ek)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )

    target_blob = tmp_path / "slot5.bp7"
    subprocess.run(
        [
            str(RUST_BIN), "dtn-seal",
            "--src-eid", "dtn://pir-src",
            "--dst-eid", "dtn://pir-dst",
            "--recipient-ek-file", str(ek),
            "--out", str(target_blob),
            "--msg", "IT-PIR-SLOT5-RECOVERED",
            "--auth-sk-file", str(i_sk),
            "--anonymous",
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )

    board = bytearray()
    for slot in range(8):
        if slot == 5:
            rec = target_blob.read_bytes()
        else:
            dec = tmp_path / f"dec_{slot}.bp7"
            subprocess.run(
                [str(RUST_BIN), "dtn-decoy", "--out", str(dec), "--bucket-bytes", "16384"],
                check=True, env=env, capture_output=True, text=True, timeout=15,
            )
            rec = dec.read_bytes()
        assert len(rec) == 16384
        board.extend(rec)
    store_path = tmp_path / "board.bin"
    store_path.write_bytes(bytes(board))

    q_prefix = tmp_path / "q"
    q_res = subprocess.run(
        [
            str(RUST_BIN), "pir-query",
            "--records", "8",
            "--index", "5",
            "--servers", "3",
            "--out-prefix", str(q_prefix),
        ],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert q_res.returncode == 0, q_res.stdout + q_res.stderr

    replies = []
    for m in range(3):
        rep = tmp_path / f"reply_{m}.pirr"
        s_res = subprocess.run(
            [
                str(RUST_BIN), "pir-serve",
                "--store", str(store_path),
                "--record-bytes", "16384",
                "--query", f"{q_prefix}.{m}.pirq",
                "--out", str(rep),
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert s_res.returncode == 0, s_res.stdout + s_res.stderr
        replies.append(str(rep))

    rec_blob = tmp_path / "recovered.bp7"
    r_res = subprocess.run(
        [str(RUST_BIN), "pir-recover", "--in", ",".join(replies), "--out", str(rec_blob)],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert r_res.returncode == 0, r_res.stdout + r_res.stderr
    assert rec_blob.read_bytes() == target_blob.read_bytes()

    opened = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dk),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(rec_blob),
            "--anonymous",
        ],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert opened.returncode == 0, opened.stdout + opened.stderr
    assert "IT-PIR-SLOT5-RECOVERED" in opened.stdout

    # Missing 3rd share (2 out of 3 shares only) yields random noise and fails AEAD open
    partial = tmp_path / "partial.bp7"
    subprocess.run(
        [str(RUST_BIN), "pir-recover", "--in", ",".join(replies[:2]), "--out", str(partial)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    bad_open = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dk),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(partial),
            "--anonymous",
        ],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert bad_open.returncode != 0


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_stream_min_session_cells_equalizes_total_wire_cells(tmp_path: Path):
    """Verify --min-session-cells pads stream sessions to at least N fixed-quantum wire frames
    even when --burst-only and small --count would otherwise terminate early.
    """
    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)

    resp = subprocess.Popen(
        [
            str(RUST_BIN), "node",
            "--role", "responder",
            "--transport", "stream",
            "--zero-footprint",
            "--bind", "127.0.0.1:0",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--quantum", "496",
            "--interval-ms", "10",
            "--tamaraw-l", "4",
            "--burst-only",
            "--min-session-cells", "24",
            "--recv-count", "1",
            "--drain-ticks", "2",
            "--timeout-ms", "15000",
            "--headless",
        ],
        cwd=tmp_path,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    try:
        listen_addr = None
        lines: list[str] = []
        deadline = time.monotonic() + 8.0
        assert resp.stdout is not None
        while time.monotonic() < deadline:
            ln = resp.stdout.readline()
            if not ln:
                break
            lines.append(ln.strip())
            m = re.search(r"stream:\s+LISTENING\s+addr=(\S+)", ln)
            if m:
                listen_addr = m.group(1)
                break
        assert listen_addr is not None
        host, port_s = listen_addr.rsplit(":", 1)
        proxy_addr, records, done_ev = _run_wire_observing_proxy(host, int(port_s))

        init_res = subprocess.run(
            [
                str(RUST_BIN), "node",
                "--role", "initiator",
                "--transport", "stream",
                "--zero-footprint",
                "--to", proxy_addr,
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "496",
                "--interval-ms", "10",
                "--tamaraw-l", "4",
                "--burst-only",
                "--min-session-cells", "36",
                "--msg", "WINDOW-PAD-OK",
                "--count", "8",
                "--timeout-ms", "15000",
                "--headless",
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert init_res.returncode == 0, init_res.stdout + init_res.stderr
        assert done_ev.wait(timeout=5.0)
        resp_out, _ = resp.communicate(timeout=10)
        assert resp.returncode == 0, resp_out
        assert "WINDOW-PAD-OK" in resp_out
        c2s_lens = [flen for flen, _ in records["c2s"]]
        s2c_lens = [flen for flen, _ in records["s2c"]]
        assert all(fl == 496 for fl in c2s_lens)
        assert all(fl == 496 for fl in s2c_lens)
        assert len(c2s_lens) >= 24 + 3  # KEX cells + >=24 fixed-window post-KEX cells
        assert len(s2c_lens) >= 24 + 3
    finally:
        if resp.poll() is None:
            resp.kill()
            resp.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_mix_relay_persistent_replay_db_survives_restart_and_production_gate(tmp_path: Path):
    """Verify mix-relay requires --replay-db in P2P_PRODUCTION=1 and refuses replayed
    STMIX1 onion packets across relay process restarts.
    """
    import socket

    env = _clean_lab_env()
    dk = tmp_path / "relay.dk"
    ek = tmp_path / "relay.ek"
    subprocess.run(
        [str(RUST_BIN), "mix-keygen", "--out-dk", str(dk), "--out-ek", str(ek)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )

    prod_env = env.copy()
    prod_env["P2P_PRODUCTION"] = "1"
    prod_env.pop("P2P_LAB_MODE", None)
    no_db = subprocess.run(
        [
            str(RUST_BIN), "mix-relay",
            "--dk-file", str(dk),
            "--bind", "127.0.0.1:0",
            "--timeout-ms", "500",
        ],
        env=prod_env, capture_output=True, text=True, timeout=15,
    )
    assert no_db.returncode != 0

    pkt_path = tmp_path / "pkt.stmix1"
    subprocess.run(
        [
            str(RUST_BIN), "mix-seal",
            "--route", f"{ek}@final.drop",
            "--msg", "REPLAY-PERSIST-OK",
            "--out", str(pkt_path),
            "--delay-mean-ms", "0",
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    pkt_bytes = pkt_path.read_bytes()

    rdb = tmp_path / "relay.replay"
    final_dir = tmp_path / "final_out"
    final_dir.mkdir()

    def _run_relay(max_packets: int, timeout_ms: int):
        cmd = [
            str(RUST_BIN), "mix-relay",
            "--dk-file", str(dk),
            "--bind", "127.0.0.1:0",
            "--replay-db", str(rdb),
            "--final-dir", str(final_dir),
            "--timeout-ms", str(timeout_ms),
        ]
        if max_packets > 0:
            cmd.extend(["--max-packets", str(max_packets)])
        p = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        assert p.stdout is not None
        listen_addr = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            ln = p.stdout.readline()
            if not ln:
                break
            m = re.search(r"mix-relay:\s+LISTENING\s+(\S+)", ln)
            if m:
                listen_addr = m.group(1)
                break
        assert listen_addr is not None
        return p, listen_addr

    p1, addr1 = _run_relay(max_packets=1, timeout_ms=10000)
    try:
        h1, port1 = addr1.rsplit(":", 1)
        with socket.create_connection((h1, int(port1)), timeout=5) as s:
            s.sendall(pkt_bytes)
        out1, _ = p1.communicate(timeout=12)
        assert p1.returncode == 0, out1
    finally:
        if p1.poll() is None:
            p1.kill()
            p1.wait(timeout=5)

    assert len(list(final_dir.glob("mix_*.bin"))) == 1
    assert rdb.exists() and len(rdb.read_text(encoding="utf-8").strip()) == 64

    p2, addr2 = _run_relay(max_packets=0, timeout_ms=1200)
    try:
        h2, port2 = addr2.rsplit(":", 1)
        with socket.create_connection((h2, int(port2)), timeout=5) as s:
            s.sendall(pkt_bytes)
        out2, _ = p2.communicate(timeout=12)
        assert p2.returncode == 0, out2
    finally:
        if p2.poll() is None:
            p2.kill()
            p2.wait(timeout=5)

    # Replay across process restart must NOT deliver a duplicate file.
    assert len(list(final_dir.glob("mix_*.bin"))) == 1


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_pir_server_and_pir_fetch_live_network_mirrors(tmp_path: Path):
    """Spin up 3 live TCP pir-server mirrors serving an 8-slot 16 KiB BP7AN1 board,
    retrieve index 5 privately via pir-fetch, verify inner message, and reject duplicate
    endpoints under P2P_PRODUCTION=1.
    """
    env = _clean_lab_env()
    _, i_sk, i_pk, _r_sk, _r_pk = _provision_identity_and_psk(tmp_path, env)
    dk = tmp_path / "recip.dk"
    ek = tmp_path / "recip.ek"
    subprocess.run(
        [str(RUST_BIN), "dtn-keygen", "--out-dk", str(dk), "--out-ek", str(ek)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    target_blob = tmp_path / "slot5.bp7"
    subprocess.run(
        [
            str(RUST_BIN), "dtn-seal",
            "--src-eid", "dtn://pir-net-src",
            "--dst-eid", "dtn://pir-net-dst",
            "--recipient-ek-file", str(ek),
            "--out", str(target_blob),
            "--msg", "LIVE-TCP-PIR-OK",
            "--auth-sk-file", str(i_sk),
            "--anonymous",
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )

    board = bytearray()
    for slot in range(8):
        if slot == 5:
            rec = target_blob.read_bytes()
        else:
            dec = tmp_path / f"dec_{slot}.bp7"
            subprocess.run(
                [str(RUST_BIN), "dtn-decoy", "--out", str(dec), "--bucket-bytes", "16384"],
                check=True, env=env, capture_output=True, text=True, timeout=15,
            )
            rec = dec.read_bytes()
        board.extend(rec)
    store_path = tmp_path / "board.bin"
    store_path.write_bytes(bytes(board))

    servers = []
    addrs = []
    try:
        for _ in range(3):
            p = subprocess.Popen(
                [
                    str(RUST_BIN), "pir-server",
                    "--store", str(store_path),
                    "--record-bytes", "16384",
                    "--bind", "127.0.0.1:0",
                    "--max-requests", "1",
                    "--timeout-ms", "15000",
                ],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
            )
            servers.append(p)
            assert p.stdout is not None
            listen_addr = None
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                ln = p.stdout.readline()
                if not ln:
                    break
                m = re.search(r"pir-server:\s+LISTENING\s+(\S+)", ln)
                if m:
                    listen_addr = m.group(1)
                    break
            assert listen_addr is not None
            addrs.append(listen_addr)

        rec_out = tmp_path / "fetched.bp7"
        f_res = subprocess.run(
            [
                str(RUST_BIN), "pir-fetch",
                "--mirrors", ",".join(addrs),
                "--records", "8",
                "--index", "5",
                "--out", str(rec_out),
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert f_res.returncode == 0, f_res.stdout + f_res.stderr
        assert rec_out.read_bytes() == target_blob.read_bytes()

        for p in servers:
            out, _ = p.communicate(timeout=10)
            assert p.returncode == 0, out

        opened = subprocess.run(
            [
                str(RUST_BIN), "dtn-open",
                "--dk-file", str(dk),
                "--sender-auth-pk-file", str(i_pk),
                "--in", str(rec_out),
                "--anonymous",
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert opened.returncode == 0, opened.stdout + opened.stderr
        assert "LIVE-TCP-PIR-OK" in opened.stdout

        prod_env = env.copy()
        prod_env["P2P_PRODUCTION"] = "1"
        prod_env.pop("P2P_LAB_MODE", None)
        dup_res = subprocess.run(
            [
                str(RUST_BIN), "pir-fetch",
                "--mirrors", f"{addrs[0]},{addrs[0]}",
                "--records", "8",
                "--index", "5",
                "--out", str(tmp_path / "dup.bp7"),
            ],
            env=prod_env, capture_output=True, text=True, timeout=15,
        )
        assert dup_res.returncode != 0
    finally:
        for p in servers:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_production_check_cli_enforces_no_lab_and_strict_hardware_fail_closed(tmp_path: Path):
    """Verify release production-check runs POST self-tests cleanly without false ATO claims,
    refuses --strict-hardware when hardware PKCS#11/TPM is unavailable, and rejects lab builds.
    """
    import json

    env = _clean_lab_env()
    # Standalone CLI executable must not depend on python3xx.dll / libpython in PATH.
    isolated_env = {"SystemRoot": env.get("SystemRoot", r"C:\Windows"), "PATH": r"C:\Windows\System32;C:\Windows"} if sys.platform == "win32" else {"PATH": "/usr/bin:/bin"}
    help_res = subprocess.run(
        [str(RUST_BIN), "--help"],
        env=isolated_env, capture_output=True, text=True, timeout=15,
    )
    assert help_res.returncode == 2, f"standalone --help failed (rc={help_res.returncode:#x}): {help_res.stderr}"
    assert "secure-transmit" in help_res.stderr

    res = subprocess.run(
        [str(RUST_BIN), "production-check"],
        env=env, capture_output=True, text=True, timeout=20,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "selftest: bp7an1-dtn ok, mixnet-stmix1 ok, it-xor-pir ok" in res.stderr
    payload = json.loads(res.stdout.strip().splitlines()[-1])
    assert payload["no_lab_surfaces"] is True
    assert payload["crypto_selftest"] is True
    assert payload["accredited_government_ato"] is False
    if TOR_BIN.exists():
        assert payload["tor_bridge_present"] is True, payload

    strict_env = env.copy()
    strict_env["P2P_PRODUCTION"] = "1"
    strict_env.pop("P2P_LAB_MODE", None)
    strict_env["P2P_PKCS11_MODULE"] = str(tmp_path / "missing_pkcs11_module.so")
    strict_res = subprocess.run(
        [str(RUST_BIN), "production-check", "--strict-hardware"],
        env=strict_env, capture_output=True, text=True, timeout=20,
    )
    assert strict_res.returncode != 0

    lab_bin = ROOT / "rust_data_plane" / "target" / "debug" / (
        "secure-transmit.exe" if sys.platform == "win32" else "secure-transmit"
    )
    if lab_bin.exists():
        probe = subprocess.run(
            [str(lab_bin), "cot-beacon"],
            env=env, capture_output=True, text=True, timeout=20,
        )
        if "not available in production builds" not in probe.stdout + probe.stderr:
            lab_res = subprocess.run(
                [str(lab_bin), "production-check"],
                env=env, capture_output=True, text=True, timeout=20,
            )
            assert lab_res.returncode != 0


def test_deploy_production_check_only_succeeds(tmp_path: Path):
    """Verify scripts/deploy_production.py --check-only passes with P2P_PRODUCTION=1,
    verifies all critical_modules.hashes entries, and never claims accredited ATO.
    """
    import json

    env = _clean_lab_env()
    env["P2P_PRODUCTION"] = "1"
    report_path = tmp_path / "deploy_report.json"
    res = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "deploy_production.py"),
            "--check-only",
            "--report-out",
            str(report_path),
        ],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert report_path.is_file()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["ready_for_production"] is True
    assert report["accredited_government_ato"] is False
    assert report["checks"]["errors"] == 0


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_phase1_udp_channel_terminal_interop_and_channel_psk_kex(tmp_path: Path):
    """Phase 1 regression:
    1) `channel` supports `--psk-file` KEX directly without raw `--key-file`.
    2) Headless `channel` (`cmd_channel_core`) and interactive `terminal`
       (`cmd_terminal_core`) share Epoch-0 `pcs_ratchet.current_frame_key()`
       and interoperate over UDP loopback.
    """
    import socket

    def _free_dual_port() -> int:
        for _ in range(32):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as st:
                st.bind(("127.0.0.1", 0))
                port = st.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as su:
                try:
                    su.bind(("127.0.0.1", port))
                    return port
                except OSError:
                    continue
        raise RuntimeError("failed to find free dual TCP/UDP port")

    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)

    p_resp = _free_dual_port()
    p_init = _free_dual_port()
    state_r = tmp_path / "chan_resp.state"
    state_i = tmp_path / "term_init.state"

    resp_cmd = [
        str(RUST_BIN),
        "channel",
        "--role", "responder",
        "--bind", f"127.0.0.1:{p_resp}",
        "--to", f"127.0.0.1:{p_init}",
        "--state", str(state_r),
        "--psk-file", str(psk_path),
        "--auth-sk-file", str(r_sk),
        "--peer-auth-pk-file", str(i_pk),
        "--interval-ms", "25",
        "--recv-count", "1",
        "--drain-ticks", "4",
        "--timeout-ms", "15000",
    ]
    init_cmd = [
        str(RUST_BIN),
        "terminal",
        "--role", "initiator",
        "--bind", f"127.0.0.1:{p_init}",
        "--to", f"127.0.0.1:{p_resp}",
        "--state", str(state_i),
        "--psk-file", str(psk_path),
        "--auth-sk-file", str(i_sk),
        "--peer-auth-pk-file", str(r_pk),
        "--interval-ms", "25",
        "--timeout-ms", "15000",
    ]

    resp = subprocess.Popen(
        resp_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    init = None
    try:
        # Wait until KEX listener owns p_resp without consuming single-shot accept().
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and resp.poll() is None:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                try:
                    probe.bind(("127.0.0.1", p_resp))
                except OSError:
                    break
            time.sleep(0.05)

        init = subprocess.Popen(
            init_cmd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        assert resp.stdout is not None and init.stdin is not None
        resp_lines: list[str] = []
        deadline = time.monotonic() + 12.0
        resp_active = False
        while time.monotonic() < deadline:
            ln = resp.stdout.readline()
            if not ln:
                break
            resp_lines.append(ln.strip())
            if "channel: ACTIVE" in ln:
                resp_active = True
                break
        assert resp_active, "\n".join(resp_lines)

        # Now that responder UDP socket is bound, send message from interactive terminal stdin.
        init.stdin.write("PHASE1-EPOCH0-INTEROP-OK\n")
        init.stdin.flush()

        resp_tail, _ = resp.communicate(timeout=15)
        resp_out = "\n".join(resp_lines) + "\n" + (resp_tail or "")
        init_out, _ = init.communicate("/quit\n", timeout=15)
        assert init.returncode == 0, init_out
        assert resp.returncode == 0, resp_out
        assert "RECV_MSG" in resp_out, resp_out
        assert "PHASE1-EPOCH0-INTEROP-OK" in resp_out, resp_out
    finally:
        if init is not None and init.poll() is None:
            init.kill()
            init.wait(timeout=5)
        if resp.poll() is None:
            resp.kill()
            resp.wait(timeout=5)


@pytest.mark.skipif(
    not (RUST_BIN.exists() and TOR_BIN.exists()),
    reason="release secure-transmit and secure-transmit-tor binaries required",
)
def test_phase1_tor_stdin_without_trailing_newline_does_not_deadlock(tmp_path: Path):
    """Phase 1 regression: `node --tor --onion-auth-sk-stdin` appends trailing `\\n`
    if stdin closed at EOF without newline so `secure-transmit-tor` does not hang
    forever on `read_line()`.
    """
    env = _clean_lab_env()
    psk_path, i_sk, _i_pk, _r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)
    onion_target = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion:443"
    # Send valid 64-hex ClientAuthV3 sk WITHOUT trailing '\n'.
    auth_sk_no_nl = "11" * 32

    res = subprocess.run(
        [
            str(RUST_BIN),
            "node",
            "--tor",
            "--role", "initiator",
            "--to", onion_target,
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(i_sk),
            "--peer-auth-pk-file", str(r_pk),
            "--onion-auth-sk-stdin",
            "--tor-bridge-bin", str(TOR_BIN),
            "--kex-timeout-ms", "1500",
            "--headless",
        ],
        env=env,
        input=auth_sk_no_nl,
        capture_output=True,
        text=True,
        timeout=15,
    )
    combined = res.stdout + res.stderr
    assert res.returncode != 0
    assert "[TOR-BRIDGE] Bootstrapping" in combined, combined


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_phase2_dtn_open_replay_db_and_mix_bucket_alignment(tmp_path: Path):
    """Phase 2 regression:
    1) `dtn-seal --anonymous --bucket-bytes mix` fits >6 KiB payloads (`26,118B`)
       cleanly inside `32,768B STMIX1` without hitting the 32 KiB power-of-2 cliff.
    2) `dtn-open --replay-db PATH` rejects duplicate opens within `lifetime_ms`,
       and `P2P_PRODUCTION=1` refuses `dtn-open` without `--replay-db`.
    """
    env = _clean_lab_env()
    _, i_sk, i_pk, _r_sk, _r_pk = _provision_identity_and_psk(tmp_path, env)
    dtn_dk = tmp_path / "recip.dk"
    dtn_ek = tmp_path / "recip.ek"
    subprocess.run(
        [str(RUST_BIN), "dtn-keygen", "--out-dk", str(dtn_dk), "--out-ek", str(dtn_ek)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    mix_dk = tmp_path / "mix.dk"
    mix_ek = tmp_path / "mix.ek"
    subprocess.run(
        [str(RUST_BIN), "mix-keygen", "--out-dk", str(mix_dk), "--out-ek", str(mix_ek)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )

    # 8,500B payload would normally cross 16 KiB BP7AN1 and jump to 32,768B (> 26,118B STMIX1 max),
    # whereas `--bucket-bytes mix` aligns cleanly to 26,118B.
    big_msg = tmp_path / "big_order.bin"
    payload = b"PHASE2-DTN-MIX-ALIGN:" + (b"Z" * 8479)
    big_msg.write_bytes(payload)

    bp7_mix = tmp_path / "aligned.bp7an1"
    seal_res = subprocess.run(
        [
            str(RUST_BIN), "dtn-seal",
            "--src-eid", "dtn://cmd-a",
            "--dst-eid", "dtn://cmd-b",
            "--recipient-ek-file", str(dtn_ek),
            "--auth-sk-file", str(i_sk),
            "--in", str(big_msg),
            "--out", str(bp7_mix),
            "--anonymous",
            "--bucket-bytes", "mix",
        ],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert seal_res.returncode == 0, seal_res.stdout + seal_res.stderr
    assert len(bp7_mix.read_bytes()) == 26118

    stmix_path = tmp_path / "wrapped.stmix1"
    subprocess.run(
        [
            str(RUST_BIN), "mix-seal",
            "--route", f"{mix_ek}@final.drop",
            "--in", str(bp7_mix),
            "--out", str(stmix_path),
            "--delay-mean-ms", "0",
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    peeled_path = tmp_path / "peeled.bp7an1"
    subprocess.run(
        [
            str(RUST_BIN), "mix-peel",
            "--dk-file", str(mix_dk),
            "--in", str(stmix_path),
            "--out", str(peeled_path),
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    assert peeled_path.read_bytes() == bp7_mix.read_bytes()

    replay_db = tmp_path / "dtn_open.replay"
    opened_out = tmp_path / "opened.bin"
    o1 = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dtn_dk),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(peeled_path),
            "--out", str(opened_out),
            "--replay-db", str(replay_db),
            "--anonymous",
        ],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert o1.returncode == 0, o1.stdout + o1.stderr
    assert opened_out.read_bytes() == payload

    # Replaying exact same bundle within lifetime must fail closed.
    o2 = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dtn_dk),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(peeled_path),
            "--out", str(tmp_path / "opened_dup.bin"),
            "--replay-db", str(replay_db),
            "--anonymous",
        ],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert o2.returncode != 0
    assert "replay detected" in (o2.stdout + o2.stderr)

    # Production mode refuses stateless dtn-open without --replay-db.
    prod_env = env.copy()
    prod_env["P2P_PRODUCTION"] = "1"
    prod_env.pop("P2P_LAB_MODE", None)
    no_db = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dtn_dk),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(peeled_path),
            "--anonymous",
        ],
        env=prod_env, capture_output=True, text=True, timeout=15,
    )
    assert no_db.returncode != 0
    assert "--replay-db" in (no_db.stdout + no_db.stderr)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_phase2_mix_relay_ssrf_and_slowloris_do_not_stall_accept(tmp_path: Path):
    """Phase 2 regression:
    1) Slowloris TCP client holding an incomplete connection open does NOT block
       subsequent valid `STMIX1` packet delivery in `mix-relay`.
    2) Link-local cloud metadata `next_hop` (`169.254.169.254:80`) is dropped by SSRF policy.
    """
    import socket

    env = _clean_lab_env()
    dk = tmp_path / "relay.dk"
    ek = tmp_path / "relay.ek"
    subprocess.run(
        [str(RUST_BIN), "mix-keygen", "--out-dk", str(dk), "--out-ek", str(ek)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    final_dir = tmp_path / "final_drop"
    final_dir.mkdir()
    replay_db = tmp_path / "relay.replay"

    pkt_valid = tmp_path / "valid.stmix1"
    subprocess.run(
        [
            str(RUST_BIN), "mix-seal",
            "--route", f"{ek}@final.drop",
            "--msg", "NON-BLOCKING-MIX-WORKER-OK",
            "--out", str(pkt_valid),
            "--delay-mean-ms", "0",
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )

    dk2 = tmp_path / "relay2.dk"
    ek2 = tmp_path / "relay2.ek"
    subprocess.run(
        [str(RUST_BIN), "mix-keygen", "--out-dk", str(dk2), "--out-ek", str(ek2)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    pkt_ssrf = tmp_path / "ssrf.stmix1"
    subprocess.run(
        [
            str(RUST_BIN), "mix-seal",
            "--route", f"{ek}@169.254.169.254:80,{ek2}@final.drop",
            "--msg", "SSRF-BLOCKED",
            "--out", str(pkt_ssrf),
            "--delay-mean-ms", "0",
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )

    relay = subprocess.Popen(
        [
            str(RUST_BIN), "mix-relay",
            "--dk-file", str(dk),
            "--bind", "127.0.0.1:0",
            "--replay-db", str(replay_db),
            "--final-dir", str(final_dir),
            "--max-packets", "2",
            "--timeout-ms", "12000",
        ],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    slow_sock = None
    try:
        assert relay.stdout is not None
        listen_addr = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            ln = relay.stdout.readline()
            if not ln:
                break
            m = re.search(r"mix-relay:\s+LISTENING\s+(\S+)", ln)
            if m:
                listen_addr = m.group(1)
                break
        assert listen_addr is not None
        host, port_s = listen_addr.rsplit(":", 1)
        port = int(port_s)

        # Open a slowloris connection and keep it open with 6 partial bytes.
        slow_sock = socket.create_connection((host, port), timeout=5)
        slow_sock.sendall(b"STMIX1")

        # While slowloris socket is still stalled, send SSRF packet + valid packet.
        with socket.create_connection((host, port), timeout=5) as s1:
            s1.sendall(pkt_ssrf.read_bytes())
        with socket.create_connection((host, port), timeout=5) as s2:
            s2.sendall(pkt_valid.read_bytes())

        out, _ = relay.communicate(timeout=15)
        assert relay.returncode == 0, out
        assert "SSRF/POLICY_DROP" in out, out
        delivered = list(final_dir.glob("mix_*.bin"))
        assert len(delivered) == 1
        assert delivered[0].read_bytes() == b"NON-BLOCKING-MIX-WORKER-OK"
    finally:
        if slow_sock is not None:
            slow_sock.close()
        if relay.poll() is None:
            relay.kill()
            relay.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_phase2_pir_pack_and_encrypted_production_pir_mirrors(tmp_path: Path):
    """Phase 2 regression:
    1) `pir-pack --dir` packs uniform 16 KiB `BP7AN1` records into a flat store.
    2) Encrypted PIR (`--psk-file` + ML-DSA-87 mutual auth) retrieves index 2 over
       live TCP mirrors without exposing plaintext `PIRQ1`/`PIRR1` on the wire.
    3) `P2P_PRODUCTION=1` refuses plaintext `pir-server`/`pir-fetch` and rejects
       IPv4-mapped loopback aliases (`127.0.0.1:P,[::ffff:127.0.0.1]:P`) as duplicates.
    """
    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)
    dtn_dk = tmp_path / "recip.dk"
    dtn_ek = tmp_path / "recip.ek"
    subprocess.run(
        [str(RUST_BIN), "dtn-keygen", "--out-dk", str(dtn_dk), "--out-ek", str(dtn_ek)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )

    board_dir = tmp_path / "board_records"
    board_dir.mkdir()
    for slot in range(4):
        p = board_dir / f"0{slot}_rec.bp7"
        if slot == 2:
            subprocess.run(
                [
                    str(RUST_BIN), "dtn-seal",
                    "--src-eid", "dtn://pir-enc-src",
                    "--dst-eid", "dtn://pir-enc-dst",
                    "--recipient-ek-file", str(dtn_ek),
                    "--out", str(p),
                    "--msg", "ENCRYPTED-PIR-CHANNEL-VERIFIED",
                    "--auth-sk-file", str(i_sk),
                    "--anonymous",
                ],
                check=True, env=env, capture_output=True, text=True, timeout=15,
            )
        else:
            subprocess.run(
                [str(RUST_BIN), "dtn-decoy", "--out", str(p), "--bucket-bytes", "16384"],
                check=True, env=env, capture_output=True, text=True, timeout=15,
            )

    store_path = tmp_path / "packed_store.bin"
    pack_res = subprocess.run(
        [str(RUST_BIN), "pir-pack", "--dir", str(board_dir), "--out", str(store_path)],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert pack_res.returncode == 0, pack_res.stdout + pack_res.stderr
    assert store_path.stat().st_size == 4 * 16384

    servers = []
    addrs = []
    try:
        for _ in range(2):
            p = subprocess.Popen(
                [
                    str(RUST_BIN), "pir-server",
                    "--store", str(store_path),
                    "--record-bytes", "16384",
                    "--bind", "127.0.0.1:0",
                    "--psk-file", str(psk_path),
                    "--auth-sk-file", str(r_sk),
                    "--peer-auth-pk-file", str(i_pk),
                    "--max-requests", "1",
                    "--timeout-ms", "15000",
                ],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
            )
            servers.append(p)
            assert p.stdout is not None
            listen_addr = None
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline:
                ln = p.stdout.readline()
                if not ln:
                    break
                m = re.search(r"pir-server:\s+LISTENING\s+(\S+)", ln)
                if m:
                    listen_addr = m.group(1)
                    break
            assert listen_addr is not None
            addrs.append(listen_addr)

        rec_out = tmp_path / "fetched_enc.bp7"
        f_res = subprocess.run(
            [
                str(RUST_BIN), "pir-fetch",
                "--mirrors", ",".join(addrs),
                "--records", "4",
                "--index", "2",
                "--out", str(rec_out),
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--mirror-auth-pk-files", f"{r_pk},{r_pk}",
            ],
            env=env, capture_output=True, text=True, timeout=20,
        )
        assert f_res.returncode == 0, f_res.stdout + f_res.stderr
        assert rec_out.read_bytes() == (board_dir / "02_rec.bp7").read_bytes()

        for p in servers:
            out, _ = p.communicate(timeout=10)
            assert p.returncode == 0, out

        opened = subprocess.run(
            [
                str(RUST_BIN), "dtn-open",
                "--dk-file", str(dtn_dk),
                "--sender-auth-pk-file", str(i_pk),
                "--in", str(rec_out),
                "--replay-db", str(tmp_path / "pir_dtn.replay"),
                "--anonymous",
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert opened.returncode == 0, opened.stdout + opened.stderr
        assert "ENCRYPTED-PIR-CHANNEL-VERIFIED" in opened.stdout

        # Production posture checks: refuse plaintext PIR + IPv4-mapped duplicate mirrors.
        prod_env = env.copy()
        prod_env["P2P_PRODUCTION"] = "1"
        prod_env.pop("P2P_LAB_MODE", None)
        no_psk_srv = subprocess.run(
            [
                str(RUST_BIN), "pir-server",
                "--store", str(store_path),
                "--record-bytes", "16384",
                "--bind", "127.0.0.1:0",
                "--timeout-ms", "1000",
            ],
            env=prod_env, capture_output=True, text=True, timeout=10,
        )
        assert no_psk_srv.returncode != 0
        assert "--psk-file" in (no_psk_srv.stdout + no_psk_srv.stderr)

        p0 = addrs[0].rsplit(":", 1)[1]
        v6_alias_dup = subprocess.run(
            [
                str(RUST_BIN), "pir-fetch",
                "--mirrors", f"127.0.0.1:{p0},[::ffff:127.0.0.1]:{p0}",
                "--records", "4",
                "--index", "2",
                "--out", str(tmp_path / "alias_dup.bp7"),
                "--allow-loopback-mirrors",
            ],
            env=prod_env, capture_output=True, text=True, timeout=10,
        )
        assert v6_alias_dup.returncode != 0
        assert "distinct" in (v6_alias_dup.stdout + v6_alias_dup.stderr)
    finally:
        for p in servers:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
def test_phase1_and_2_production_readiness_edge_cases(tmp_path: Path):
    """Production readiness regressions across Phase 1 & Phase 2:
    1) DTN future timestamp & u64::MAX lifetime refusal + dtn-seal invalid flag refusal.
    2) mix-relay reports FORWARD_ERR cleanly on unreachable next_hop (never false FORWARD).
    3) pir-pack --dir ignores OS metadata files (desktop.ini, .DS_Store, Thumbs.db).
    4) UDP `node --transport udp --zero-footprint` operates in RAM with zero `.state`/`.nvck` files.
    5) Pre-AEAD spoofed/wrong-size UDP packets do NOT trip ZeroTrust DoS lockout on `channel`.
    6) `kex-listen --timeout-ms 0` waits indefinitely instead of timing out at 0ms.
    7) `node --transport stream --burst-only` completes multi-epoch rekey rollovers.
    """
    import socket
    import struct

    def free_tcp_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def free_udp_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)

    # 1. DTN future timestamp, u64::MAX lifetime, and bad seal options refusal.
    dtn_dk = tmp_path / "dtn.dk"
    dtn_ek = tmp_path / "dtn.ek"
    subprocess.run(
        [str(RUST_BIN), "dtn-keygen", "--out-dk", str(dtn_dk), "--out-ek", str(dtn_ek)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    for bad_args in (
        ["--lifetime-ms", "not-a-number"],
        ["--lifetime-ms", "0"],
        ["--hop-limit", "0"],
    ):
        r_bad = subprocess.run(
            [
                str(RUST_BIN), "dtn-seal",
                "--recipient-ek-file", str(dtn_ek),
                "--out", str(tmp_path / "should_not_exist.bp7"),
                "--msg", "bad",
                "--auth-sk-file", str(i_sk),
                *bad_args,
            ],
            env=env, capture_output=True, text=True, timeout=10,
        )
        assert r_bad.returncode != 0

    good_bp7 = tmp_path / "good.bp7"
    subprocess.run(
        [
            str(RUST_BIN), "dtn-seal",
            "--src-eid", "dtn://a", "--dst-eid", "dtn://b",
            "--recipient-ek-file", str(dtn_ek),
            "--out", str(good_bp7),
            "--msg", "timing-check",
            "--auth-sk-file", str(i_sk),
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    wire = bytearray(good_bp7.read_bytes())
    # Skip header (6 magic + 1 ver + 8 flags + 1 crc_type = 16) + 3 length-prefixed EIDs
    off = 16
    for _ in range(3):
        eid_len = struct.unpack(">H", wire[off:off + 2])[0]
        off += 2 + eid_len
    future_wire = bytearray(wire)
    future_ms = int(time.time() * 1000) + 3_600_000
    future_wire[off:off + 8] = struct.pack(">Q", future_ms)
    future_bp7 = tmp_path / "future.bp7"
    future_bp7.write_bytes(future_wire)
    r_fut = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dtn_dk),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(future_bp7),
        ],
        env=env, capture_output=True, text=True, timeout=10,
    )
    assert r_fut.returncode != 0
    assert "future clock skew" in (r_fut.stdout + r_fut.stderr)

    max_life_wire = bytearray(wire)
    max_life_wire[off + 16:off + 24] = struct.pack(">Q", (1 << 64) - 1)
    max_life_bp7 = tmp_path / "max_life.bp7"
    max_life_bp7.write_bytes(max_life_wire)
    r_max = subprocess.run(
        [
            str(RUST_BIN), "dtn-open",
            "--dk-file", str(dtn_dk),
            "--sender-auth-pk-file", str(i_pk),
            "--in", str(max_life_bp7),
        ],
        env=env, capture_output=True, text=True, timeout=10,
    )
    assert r_max.returncode != 0
    assert "lifetime_ms out of safe bounds" in (r_max.stdout + r_max.stderr)

    # 2. mix-relay dead next-hop emits FORWARD_ERR and does not claim FORWARD.
    m0_dk = tmp_path / "m0.dk"
    m0_ek = tmp_path / "m0.ek"
    m1_ek = tmp_path / "m1.ek"
    subprocess.run(
        [str(RUST_BIN), "mix-keygen", "--out-dk", str(m0_dk), "--out-ek", str(m0_ek)],
        check=True, env=env, capture_output=True, text=True, timeout=10,
    )
    subprocess.run(
        [str(RUST_BIN), "mix-keygen", "--out-dk", str(tmp_path / "m1.dk"), "--out-ek", str(m1_ek)],
        check=True, env=env, capture_output=True, text=True, timeout=10,
    )
    dead_port = free_tcp_port()
    mix_pkt = tmp_path / "dead_hop.stmix"
    subprocess.run(
        [
            str(RUST_BIN), "mix-seal",
            "--route", f"{m0_ek}@127.0.0.1:{dead_port},{m1_ek}@dest",
            "--msg", "dead-hop-test",
            "--delay-mean-ms", "0",
            "--out", str(mix_pkt),
        ],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    relay_proc = subprocess.Popen(
        [
            str(RUST_BIN), "mix-relay",
            "--dk-file", str(m0_dk),
            "--bind", "127.0.0.1:0",
            "--allow-loopback-hops",
            "--max-packets", "1",
            "--timeout-ms", "8000",
        ],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    try:
        relay_addr = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            ln = relay_proc.stdout.readline()
            if not ln:
                break
            m = re.search(r"mix-relay:\s+LISTENING\s+(\S+)", ln)
            if m:
                relay_addr = m.group(1)
                break
        assert relay_addr is not None
        rh, rp = relay_addr.rsplit(":", 1)
        with socket.create_connection((rh, int(rp)), timeout=5) as s:
            s.sendall(mix_pkt.read_bytes())
        relay_out, _ = relay_proc.communicate(timeout=10)
        assert "mix-relay: FORWARD_ERR" in relay_out
        assert "mix-relay: FORWARD next=" not in relay_out
    finally:
        if relay_proc.poll() is None:
            relay_proc.kill()
            relay_proc.wait(timeout=5)

    # 3. pir-pack --dir ignores OS metadata files.
    pir_dir = tmp_path / "pir_dir"
    pir_dir.mkdir()
    (pir_dir / "rec0.bin").write_bytes(b"A" * 64)
    (pir_dir / "rec1.bin").write_bytes(b"B" * 64)
    (pir_dir / "desktop.ini").write_text("[.ShellClassInfo]\n", encoding="utf-8")
    (pir_dir / ".DS_Store").write_bytes(b"\x00\x01\x02")
    (pir_dir / "Thumbs.db").write_bytes(b"\x03\x04\x05")
    pir_store = tmp_path / "pir_clean.store"
    pack_res = subprocess.run(
        [str(RUST_BIN), "pir-pack", "--dir", str(pir_dir), "--out", str(pir_store)],
        env=env, capture_output=True, text=True, timeout=10,
    )
    assert pack_res.returncode == 0, pack_res.stdout + pack_res.stderr
    assert "records=2" in pack_res.stdout
    assert pir_store.stat().st_size == 128

    # 4. UDP `node --zero-footprint` leaves zero .state / .nvck / .crl_seq files & refuses --state.
    zfp_dir = tmp_path / "zfp_udp_work"
    zfp_dir.mkdir()
    bad_zfp = subprocess.run(
        [
            str(RUST_BIN), "node",
            "--role", "responder", "--transport", "udp", "--zero-footprint", "--headless",
            "--bind", f"127.0.0.1:{free_udp_port()}",
            "--to", f"127.0.0.1:{free_udp_port()}",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--state", str(zfp_dir / "forbidden.state"),
        ],
        env=env, cwd=str(zfp_dir), capture_output=True, text=True, timeout=10,
    )
    assert bad_zfp.returncode != 0
    assert "--state" in (bad_zfp.stdout + bad_zfp.stderr)

    zkex_p = free_tcp_port()
    z_a = free_udp_port()
    z_b = free_udp_port()
    zr = subprocess.Popen(
        [
            str(RUST_BIN), "node",
            "--role", "responder", "--transport", "udp", "--zero-footprint", "--headless",
            "--bind", f"127.0.0.1:{zkex_p}",
            "--to", f"127.0.0.1:{z_a}",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--quantum", "512", "--interval-ms", "20", "--count", "12", "--timeout-ms", "10000",
        ],
        env=env, cwd=str(zfp_dir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    zi = None
    try:
        # Wait for KEX port to bind, note responder binds UDP only after KEX; so pass explicit UDP bind?
        # Wait: cmd_node shares `--bind` between KEX and UDP (TCP & UDP ports can match!).
        time.sleep(0.25)
        zi = subprocess.run(
            [
                str(RUST_BIN), "node",
                "--role", "initiator", "--transport", "udp", "--zero-footprint", "--headless",
                "--bind", f"127.0.0.1:{z_a}",
                "--to", f"127.0.0.1:{zkex_p}",
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "512", "--interval-ms", "20", "--msg", "ZFP-UDP-OK",
                "--count", "12", "--timeout-ms", "10000",
            ],
            env=env, cwd=str(zfp_dir), capture_output=True, text=True, timeout=15,
        )
        zr_out, _ = zr.communicate(timeout=15)
        assert zi.returncode == 0, zi.stdout + zi.stderr
        assert zr.returncode == 0, zr_out
        assert "ZFP-UDP-OK" in zr_out
        assert list(zfp_dir.glob("*.state*")) == []
        assert list(zfp_dir.glob("*.nvck*")) == []
        assert list(zfp_dir.glob("*.crl_seq*")) == []
    finally:
        if zr.poll() is None:
            zr.kill()
            zr.wait(timeout=5)

    # 5. Pre-AEAD spoofed/wrong-size UDP packets do NOT trigger ZeroTrust lockout.
    u_r_kex = free_tcp_port()
    u_i_udp = free_udp_port()
    ch_r = subprocess.Popen(
        [
            str(RUST_BIN), "channel",
            "--role", "responder", "--zero-footprint",
            "--bind", f"127.0.0.1:{u_r_kex}",
            "--to", f"127.0.0.1:{u_i_udp}",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--quantum", "512", "--interval-ms", "20", "--recv-count", "1", "--timeout-ms", "10000",
        ],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    ch_i = None
    try:
        ch_i = subprocess.Popen(
            [
                str(RUST_BIN), "channel",
                "--role", "initiator", "--zero-footprint",
                "--bind", f"127.0.0.1:{u_i_udp}",
                "--to", f"127.0.0.1:{u_r_kex}",
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "512", "--interval-ms", "30",
                "--msg", "SURVIVED-PRE-AEAD-FLOOD",
                "--count", "15", "--timeout-ms", "10000",
            ],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        # Wait briefly until responder moves past KEX and binds UDP u_r_kex, then flood 10 spoofed packets.
        time.sleep(0.6)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as atk:
            for _ in range(5):
                atk.sendto(b"SHORT-SPOOF", ("127.0.0.1", u_r_kex))
                atk.sendto(os.urandom(512), ("127.0.0.1", u_r_kex))
        ch_i_out, _ = ch_i.communicate(timeout=15)
        ch_r_out, _ = ch_r.communicate(timeout=15)
        assert ch_i.returncode == 0, ch_i_out
        assert ch_r.returncode == 0, ch_r_out
        assert "SURVIVED-PRE-AEAD-FLOOD" in ch_r_out
        assert "ZERO_TRUST_INGRESS_DROP" not in ch_r_out
    finally:
        for p in (ch_r, ch_i):
            if p is not None and p.poll() is None:
                p.kill()
                p.wait(timeout=5)

    # 6. `kex-listen --timeout-ms 0` (infinite) does not immediately time out at 0ms.
    kex_inf_p = free_tcp_port()
    k_listen = subprocess.Popen(
        [
            str(RUST_BIN), "kex-listen",
            "--bind", f"127.0.0.1:{kex_inf_p}",
            "--out-key", str(tmp_path / "inf_resp.key"),
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--timeout-ms", "0",
        ],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        time.sleep(0.35)
        assert k_listen.poll() is None, "kex-listen --timeout-ms 0 exited prematurely"
        k_conn = subprocess.run(
            [
                str(RUST_BIN), "kex-connect",
                "--to", f"127.0.0.1:{kex_inf_p}",
                "--out-key", str(tmp_path / "inf_init.key"),
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--timeout-ms", "8000",
            ],
            env=env, capture_output=True, text=True, timeout=12,
        )
        kl_out, _ = k_listen.communicate(timeout=10)
        assert k_conn.returncode == 0, k_conn.stdout + k_conn.stderr
        assert k_listen.returncode == 0, kl_out
    finally:
        if k_listen.poll() is None:
            k_listen.kill()
            k_listen.wait(timeout=5)

    # 7. `node --transport stream --burst-only` completes multi-epoch rekey rollover.
    st_port = free_tcp_port()
    st_r = subprocess.Popen(
        [
            str(RUST_BIN), "node",
            "--role", "responder", "--transport", "stream", "--zero-footprint", "--headless",
            "--bind", f"127.0.0.1:{st_port}",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--quantum", "496", "--tamaraw-l", "4", "--burst-only",
            "--interval-ms", "15", "--count", "200", "--timeout-ms", "15000",
        ],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        st_i = subprocess.run(
            [
                str(RUST_BIN), "node",
                "--role", "initiator", "--transport", "stream", "--zero-footprint", "--headless",
                "--to", f"127.0.0.1:{st_port}",
                "--psk-file", str(psk_path),
                "--auth-sk-file", str(i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "496", "--tamaraw-l", "4", "--burst-only",
                "--interval-ms", "15", "--rekey-interval", "24", "--count", "160",
                "--msg", "BURST-MULTI-EPOCH", "--timeout-ms", "15000",
            ],
            env=env, capture_output=True, text=True, timeout=25,
        )
        st_r_out, _ = st_r.communicate(timeout=15)
        assert st_i.returncode == 0, st_i.stdout + st_i.stderr
        assert st_r.returncode == 0, st_r_out
        assert "BURST-MULTI-EPOCH" in st_r_out
        assert "Stream epoch advanced to 1" in st_r_out
        assert "Stream epoch advanced to 2" in st_r_out
        assert "Stream epoch advanced to 1" in st_i.stdout
        assert "Stream epoch advanced to 2" in st_i.stdout
        assert "RATCHET_CONFIRM_RECV epoch=1" in st_i.stdout
        assert "RATCHET_CONFIRM_RECV epoch=2" in st_i.stdout
    finally:
        if st_r.poll() is None:
            st_r.kill()
            st_r.wait(timeout=5)


@pytest.mark.skipif(not RUST_BIN.exists(), reason="release secure-transmit binary not built")
@pytest.mark.parametrize("mismatch_kind", ["wrong_psk", "wrong_identity_sk"])
def test_stream_initiator_rejects_unconfirmed_kex_fail_closed(tmp_path: Path, mismatch_kind: str):
    """Fail-closed key-confirmation regression: when Responder rejects M3 due to PSK
    mismatch or wrong ML-DSA-87 initiator identity key, Initiator must exit non-zero
    and must NOT print `stream: ACTIVE`.
    """
    import socket

    env = _clean_lab_env()
    psk_path, i_sk, i_pk, r_sk, r_pk = _provision_identity_and_psk(tmp_path, env)
    bad_psk = tmp_path / "bad.psk"
    bad_psk.write_text(("cd" * 32) + "\n", encoding="ascii")
    rogue_sk = tmp_path / "rogue.sk"
    rogue_pk = tmp_path / "rogue.pk"
    subprocess.run(
        [str(RUST_BIN), "auth-keygen", "--out-sk", str(rogue_sk), "--out-pk", str(rogue_pk)],
        check=True, env=env, capture_output=True, text=True, timeout=15,
    )
    if os.name == "nt":
        subprocess.run(
            ["icacls", str(bad_psk), "/inheritance:r", "/grant:r", f"{os.getlogin()}:(F)"],
            check=False, capture_output=True,
        )
        subprocess.run(
            ["icacls", str(rogue_sk), "/inheritance:r", "/grant:r", f"{os.getlogin()}:(F)"],
            check=False, capture_output=True,
        )

    sock_tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock_tmp.bind(("127.0.0.1", 0))
    port = sock_tmp.getsockname()[1]
    sock_tmp.close()

    resp = subprocess.Popen(
        [
            str(RUST_BIN), "node",
            "--role", "responder", "--transport", "stream", "--zero-footprint", "--headless",
            "--bind", f"127.0.0.1:{port}",
            "--psk-file", str(psk_path),
            "--auth-sk-file", str(r_sk),
            "--peer-auth-pk-file", str(i_pk),
            "--quantum", "496", "--interval-ms", "20", "--tamaraw-l", "4",
            "--kex-timeout-ms", "10000", "--timeout-ms", "10000",
        ],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        time.sleep(0.25)
        init_res = subprocess.run(
            [
                str(RUST_BIN), "node",
                "--role", "initiator", "--transport", "stream", "--zero-footprint", "--headless",
                "--to", f"127.0.0.1:{port}",
                "--psk-file", str(bad_psk if mismatch_kind == "wrong_psk" else psk_path),
                "--auth-sk-file", str(rogue_sk if mismatch_kind == "wrong_identity_sk" else i_sk),
                "--peer-auth-pk-file", str(r_pk),
                "--quantum", "496", "--interval-ms", "20", "--tamaraw-l", "4",
                "--msg", "MUST-NOT-SEND-ON-UNCONFIRMED-KEX",
                "--kex-timeout-ms", "10000", "--timeout-ms", "10000",
            ],
            env=env, capture_output=True, text=True, timeout=15,
        )
        resp_out, _ = resp.communicate(timeout=10)
        assert resp.returncode != 0, f"Responder unexpectedly succeeded: {resp_out}"
        assert init_res.returncode != 0, f"Initiator unexpectedly exited 0: {init_res.stdout}\n{init_res.stderr}"
        assert "stream: ACTIVE" not in init_res.stdout
        assert "stream: ZEROIZE_AND_TERMINATED" not in init_res.stdout
    finally:
        if resp.poll() is None:
            resp.kill()
            resp.wait(timeout=5)
