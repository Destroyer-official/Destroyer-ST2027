"""Two real CLI processes, ephemeral software identities, no production devices."""
import os
from pathlib import Path
import queue
import socket
import subprocess
import threading
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "rust_data_plane/target"))
BIN = (TARGET / "release" / ("secure-transmit.exe" if os.name == "nt" else "secure-transmit")).resolve()
pytestmark = pytest.mark.skipif(not BIN.is_file(), reason="requires native release binary")


class Station:
    def __init__(self, cwd, env, args):
        self.log = []
        self.lines = queue.Queue()
        self.proc = subprocess.Popen(
            [BIN, *args], cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding="utf8", errors="replace",
        )
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.proc.stdout:
            self.log.append(line)
            self.lines.put(line)
        self.lines.put(None)

    def until(self, token):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                line = self.lines.get(timeout=max(.01, deadline - time.monotonic()))
            except queue.Empty:
                break
            if line is None:
                break
            if token in line:
                return line
        pytest.fail(f"Missing {token!r} in {self.log}")

    def send(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def finish(self, success=True):
        code = self.proc.wait(timeout=15)
        self.reader.join(2)
        assert (code == 0) == success, "".join(self.log)
        return "".join(self.log)

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=5)
        self.reader.join(2)
        self.proc.stdout.close()
        self.proc.stdin.close()


@pytest.fixture
def lab(tmp_path):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("P2P_", "SECURE_P2P_", "ST2027_", "CNSA_"))}
    for name in ("a", "b", "other"):
        subprocess.run([BIN, "auth-keygen", "--out-sk", name + ".sk", "--out-pk", name + ".pk"],
                       cwd=tmp_path, env=env, check=True, capture_output=True, timeout=10)
    for key in ("shared", "different"):
        subprocess.run([BIN, "keygen", "--out", key], cwd=tmp_path, env=env,
                       check=True, capture_output=True, timeout=10)
    work = tmp_path / "work"
    work.mkdir()
    peers = []

    def start(role, transport, addr, to, wrong=None, terminal=False):
        local, peer = ("a", "b") if role == "responder" else ("b", "a")
        args = ["node", "--transport", transport, "--role", role,
                "--interval-ms", "5", "--quantum", "496" if transport == "stream" else "512",
                "--zero-footprint", "--require-mutual-auth", "--timeout-ms", "25000",
                "--auth-sk-file", str(tmp_path / (local + ".sk")),
                "--peer-auth-pk-file", str(tmp_path / ("other.pk" if wrong == "pin" else peer + ".pk")),
                "--psk-file", str(tmp_path / ("different" if wrong == "psk" else "shared"))]
        if not terminal:
            args += ["--headless", "--stdin"]
        if addr:
            args += ["--bind", addr]
        if to:
            args += ["--to", to]
        p = Station(work, env, args)
        peers.append(p)
        return p

    yield start, env, work
    for peer in peers:
        peer.close()
    assert list(work.iterdir()) == []


def pair(start, transport, wrong=None, terminal=False):
    if transport == "stream":
        a = start("responder", transport, "127.0.0.1:0", None, terminal=terminal)
        addr = a.until("LISTENING addr=").split("addr=")[1].split()[0]
        return a, start("initiator", transport, None, addr, wrong, terminal)
    with socket.socket() as sa, socket.socket() as sb:
        sa.bind(("127.0.0.1", 0))
        sb.bind(("127.0.0.1", 0))
        aa, ab = [f"127.0.0.1:{s.getsockname()[1]}" for s in (sa, sb)]
    a = start("responder", transport, aa, ab, terminal=terminal)
    time.sleep(.5)
    return a, start("initiator", transport, ab, aa, wrong, terminal)


@pytest.mark.parametrize("transport", ["udp", "stream"])
@pytest.mark.parametrize("terminal", [False, True])
def test_authenticated_lifecycle(lab, transport, terminal):
    a, b = pair(lab[0], transport, terminal=terminal)
    for peer in (a, b):
        peer.until("PEER_ADVERT_STORED epoch=0")
    a.send("before-switch")
    b.until("before-switch")
    b.send("/rekey")
    a.until("RATCHET_STEP_RECV epoch=1")
    b.until("RATCHET_CONFIRM_RECV epoch=1")
    b.send("after-switch\x1b[2J")
    received = a.until("after-switch")
    assert "\x1b" not in received
    a.send("return-path")
    b.until("return-path")
    # Rotate again after the peer has advertised a fresh hybrid bundle.
    # The stream and UDP terminal print slightly different status labels.
    b.send("/rekey")
    a.until("RATCHET_STEP_RECV epoch=2")
    b.until("RATCHET_CONFIRM_RECV epoch=2")
    b.send("last-message")
    b.send("/quit")
    a.until("last-message")
    if transport == "udp":
        a.send("/quit")
    for peer in (a, b):
        output = peer.finish()
        assert "TERMINATED" in output
        if transport == "stream":
            assert "AUTHENTICATED_CLOSE" in output


@pytest.mark.parametrize("transport", ["stream", "udp"])
@pytest.mark.parametrize("wrong", ["pin", "psk"])
def test_no_plaintext_before_confirmation(lab, transport, wrong):
    a, b = pair(lab[0], transport, wrong)
    for peer in (a, b):
        output = peer.finish(False)
        assert all(s not in output for s in ("ACTIVE", "EMIT_MSG", "RECV_MSG", "PEER_ADVERT_STORED"))


def test_stream_eof_drains_input(lab):
    a, b = pair(lab[0], "stream", terminal=True)
    b.until("ACTIVE")
    b.send("last-before-eof")
    b.proc.stdin.close()
    a.until("last-before-eof")
    assert "ZEROIZE_AND_TERMINATED" in b.finish()
    assert "ZEROIZE_AND_TERMINATED" in a.finish()


def test_production_refuses_before_network_or_writes(lab):
    _, env, work = lab
    for args in (["kex-listen", "--out-key", "exported"], ["kex-connect", "--out-key", "exported"],
                 ["send", "--key-file", "missing"], ["recv", "--key-stdin"],
                 ["send-file", "--key-file", "missing"], ["recv-file", "--key-stdin"],
                 ["diode-send"], ["diode-recv"], ["stream-chaff"], ["terminal", "--sas", "fake"],
                 ["node", "--msg", "no-plaintext"], ["node", "--lab"],
                 ["node", "--burst-only"], ["node", "--rekey-interval", "0"],
                 ["node", "--role", "initiator", "--role", "responder"],
                 ["terminal", "--state", "state"], ["channel", "--auth-tpm-sealed", "key"]):
        result = subprocess.run([BIN, *args, "--production", "--zero-footprint"], cwd=work,
                                env=env, capture_output=True, text=True, timeout=5)
        assert result.returncode != 0
        assert "production" in result.stderr.lower()
        assert "no-plaintext" not in result.stdout + result.stderr
        assert "LISTENING" not in result.stdout


def test_stream_interruption_cannot_claim_clean_shutdown(lab):
    a, b = pair(lab[0], "stream")
    a.until("ACTIVE")
    b.until("ACTIVE")
    b.proc.kill()
    log = a.finish(False)
    assert "AUTHENTICATED_CLOSE" not in log and "TERMINATED" not in log


def test_emergency_exit_does_not_wait_for_peer(lab):
    a, b = pair(lab[0], "stream")
    b.until("ACTIVE")
    b.send("/zeroize")
    assert "ZEROIZE_AND_TERMINATED" in b.finish()
    assert "AUTHENTICATED_CLOSE" not in a.finish(False)
