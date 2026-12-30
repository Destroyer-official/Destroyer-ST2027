"""Two real CLI processes, ephemeral software identities, no production devices."""
import errno
import os
from pathlib import Path
import queue
import secrets
import socket
import subprocess
import tempfile
import threading
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "rust_data_plane/target"))
BIN = (TARGET / "release" / ("secure-transmit.exe" if os.name == "nt" else "secure-transmit")).resolve()
pytestmark = pytest.mark.skipif(not BIN.is_file(), reason="requires native release binary")


class Station:
    def __init__(self, cwd, env, args, executable=BIN, *, console=False):
        self.log = []
        self.lines = queue.Queue()
        options = {}
        if console and os.name == "nt":
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = subprocess.SW_HIDE
            options.update(creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup)
        self.proc = subprocess.Popen(
            [executable, *args], cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding="utf8", errors="replace", **options,
        )
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self):
        for line in self.proc.stdout:
            self.log.append(line)
            self.lines.put(line)
        self.lines.put(None)

    def until(self, token, timeout=15):
        deadline = time.monotonic() + timeout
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
def station_root():
    # pytest normally retains several runs. Delete disposable credentials
    # even when provisioning fails before the lab fixture yields.
    with tempfile.TemporaryDirectory() as directory:
        yield Path(directory)


@pytest.fixture
def lab(station_root):
    yield from software_lab(station_root)


def software_lab(station_root, *, environment=None):
    source = os.environ if environment is None else environment
    env = {k: v for k, v in source.items()
           if not k.upper().startswith(("P2P_", "SECURE_P2P_", "ST2027_", "CNSA_"))}
    for name in ("a", "b", "other"):
        subprocess.run([BIN, "auth-keygen", "--out-sk", name + ".sk", "--out-pk", name + ".pk"],
                       cwd=station_root, env=env, check=True, capture_output=True, timeout=10)
    for key in ("shared", "different"):
        subprocess.run([BIN, "keygen", "--out", key], cwd=station_root, env=env,
                       check=True, capture_output=True, timeout=10)
    work = station_root / "work"
    work.mkdir()
    peers = []

    def start(role, transport, addr, to, wrong=None, terminal=False, extra=()):
        local, peer = ("a", "b") if role == "responder" else ("b", "a")
        args = ["node", "--transport", transport, "--role", role,
                "--interval-ms", "5", "--quantum", "496" if transport == "stream" else "512",
                "--zero-footprint", "--require-mutual-auth", "--timeout-ms", "25000",
                "--auth-sk-file", str(station_root / (local + ".sk")),
                "--peer-auth-pk-file", str(station_root / ("other.pk" if wrong == "pin" else peer + ".pk")),
                "--psk-file", str(station_root / ("different" if wrong == "psk" else "shared"))]
        if not terminal:
            args += ["--headless", "--stdin"]
        if addr:
            args += ["--bind", addr]
        if to:
            args += ["--to", to]
        args.extend(extra)
        p = Station(work, env, args)
        peers.append(p)
        return p

    yield start, env, work
    for peer in peers:
        peer.close()
    assert list(work.iterdir()) == []


def pair(start, transport, wrong=None, terminal=False, udp_args=()):
    if transport == "stream":
        a = start("responder", transport, "127.0.0.1:0", None, terminal=terminal)
        addr = a.until("LISTENING addr=").split("addr=")[1].split()[0]
        return a, start("initiator", transport, None, addr, wrong, terminal)
    # The handshake uses TCP and the data plane reuses the port for UDP.
    # Reserve both protocols during selection. A free TCP port alone may
    # already belong to another process on UDP.
    from contextlib import ExitStack

    with ExitStack() as stack:
        endpoints = []
        # Windows may allocate consecutive TCP ports inside a large UDP
        # exclusion range. Spread attempts across unprivileged ports.
        for port in secrets.SystemRandom().sample(range(16384, 65536), 64):
            with ExitStack() as attempt:
                tcp = attempt.enter_context(socket.socket())
                udp = attempt.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                try:
                    tcp.bind(("127.0.0.1", port))
                    udp.bind(tcp.getsockname())
                except OSError as exc:
                    if exc.errno not in (errno.EADDRINUSE, errno.EACCES, 10013, 10048):
                        raise
                    continue
                stack.enter_context(attempt.pop_all())
            endpoints.append(f"127.0.0.1:{port}")
            if len(endpoints) == 2:
                break
        assert len(endpoints) == 2
        aa, ab = endpoints
    a = start("responder", transport, aa, ab, terminal=terminal, extra=udp_args)
    time.sleep(.5)
    return a, start("initiator", transport, ab, aa, wrong, terminal, extra=udp_args)


@pytest.mark.parametrize("transport", ["udp", "stream"])
@pytest.mark.parametrize("terminal", [False, True])
def test_authenticated_lifecycle(lab, transport, terminal):
    a, b = pair(lab[0], transport, terminal=terminal)
    for peer in (a, b):
        peer.until("PEER_ADVERT_STORED epoch=0")
        if transport == "stream":
            peer.until("stream: ACTIVE")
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


def test_responder_quits_while_initiator_sends_rotation(lab):
    alpha, bravo = pair(lab[0], "stream", terminal=True)
    for peer in (alpha, bravo):
        peer.until("stream: ACTIVE")
    bravo.send("/rekey")
    bravo.until("Rekey step emitted for Epoch 1")
    alpha.send("/quit")
    alpha.until("RATCHET_STEP_RECV epoch=1")
    bravo.until("RATCHET_CONFIRM_RECV epoch=1")
    for peer in (alpha, bravo):
        log = peer.finish()
        assert "AUTHENTICATED_CLOSE" in log
        assert "drops=0" in log


@pytest.mark.parametrize("both_request", [False, True])
def test_ordered_stream_responder_request_has_one_coordinator(lab, both_request):
    alpha, bravo = pair(lab[0], "stream", terminal=True)
    for station in (alpha, bravo):
        station.until("stream: ACTIVE")
    alpha.send("/rekey")
    if both_request:
        bravo.send("/rekey")
    alpha.until("RATCHET_STEP_RECV epoch=1")
    bravo.until("RATCHET_CONFIRM_RECV epoch=1")
    alpha.send("after-request")
    bravo.until("after-request")
    bravo.send("after-confirmation")
    alpha.until("after-confirmation")
    alpha.send("/quit")
    for station in (alpha, bravo):
        log = station.finish()
        assert "AUTHENTICATED_CLOSE" in log
        assert "conflicting ratchet step" not in log
        assert "drops=0" in log
    assert "Rekey step emitted" not in "".join(alpha.log)
    assert "".join(bravo.log).count("Rekey step emitted for Epoch 1") == 1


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
                 ["node", "--auth-pkcs11-label", "test", "--typo"],
                 ["node", "--auth-pkcs11-label", "test", "--psk-file", "--require-mutual-auth"],
                 ["node", "--auth-pkcs11-label", "test", "--transport", "stream", "--tor"],
                 ["node", "--auth-pkcs11-label", "test", "--transport", "udp", "--recv-dir", "out"],
                 ["node", "--auth-pkcs11-label", "test", "--ca", "one", "--ca-file", "two"],
                 ["node", "--burst-only"], ["node", "--rekey-interval", "0"],
                 ["node", "--role", "initiator", "--role", "responder"],
                 ["terminal", "--state", "state"], ["channel", "--auth-tpm-sealed", "key"]):
        result = subprocess.run([BIN, *args, "--production", "--zero-footprint"], cwd=work,
                                env=env, capture_output=True, text=True, timeout=5)
        assert result.returncode != 0
        assert "production" in result.stderr.lower()
        assert "no-plaintext" not in result.stdout + result.stderr
        assert "LISTENING" not in result.stdout


def test_invalid_tor_target_is_not_echoed(lab, station_root):
    _, env, work = lab
    target = "private-endpoint-fixture.onion:443"
    result = subprocess.run(
        [BIN, "node", "--tor", "--role", "initiator", "--to", target,
         "--zero-footprint", "--require-mutual-auth", "--auth-sk-file", station_root / "a.sk",
         "--peer-auth-pk-file", station_root / "b.pk", "--psk-file", station_root / "shared"],
        cwd=work, env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode != 0
    assert "invalid Tor .onion target" in result.stderr
    assert "private-endpoint-fixture" not in result.stderr + result.stdout


def test_tor_worker_environment_isolated(lab, station_root):
    """An offline worker checks isolation and exits after a stalled handshake."""
    import hashlib
    import shutil

    compiler = shutil.which("rustc")
    if not compiler:
        pytest.skip("requires rustc for the offline child fixture")
    _, env, work = lab
    fixture = station_root / "env_check.rs"
    child = station_root / ("env_check.exe" if os.name == "nt" else "env_check")
    fixture.write_text("""
fn main() {
    for name in ["STATION_PRIVATE_MARKER", "HTTPS_PROXY", "P2P_HSM_PIN_FILE"] {
        if std::env::var_os(name).is_some() {
            eprintln!("UNEXPECTED_INHERITANCE");
            return;
        }
    }
    if std::env::temp_dir().is_dir() {
        eprintln!("ISOLATED_WORKER");
    }
    eprintln!("[CONNECTED]");
    std::io::copy(&mut std::io::stdin(), &mut std::io::sink()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(100));
    std::fs::write("worker-finished", b"IPC closed").unwrap();
}
""", encoding="utf8")
    subprocess.run([compiler, str(fixture), "-o", str(child)], check=True, timeout=60)
    pin = hashlib.sha384(child.read_bytes()).hexdigest()
    result = subprocess.run(
        [BIN, "node", "--tor", "--role", "responder", "--zero-footprint",
         "--require-mutual-auth", "--auth-sk-file", station_root / "a.sk",
         "--peer-auth-pk-file", station_root / "b.pk", "--psk-file", station_root / "shared",
         "--tor-bridge-bin", child, "--tor-bridge-sha384", pin,
         "--onion-client-auth-pk", "descriptor:x25519:" + "A" * 52,
         "--kex-timeout-ms", "1500", "--headless"],
        env=dict(env, STATION_PRIVATE_MARKER="test", HTTPS_PROXY="test",
                 P2P_HSM_PIN_FILE="unused-test-path"),
        cwd=work, capture_output=True, text=True, timeout=20, check=False,
    )
    assert result.returncode != 0
    assert "UNEXPECTED_INHERITANCE" not in result.stdout
    assert "ISOLATED_WORKER" in result.stdout, result.stderr
    assert "ACTIVE" not in result.stdout
    assert "AUTHENTICATED_CLOSE" not in result.stdout
    assert "shutdown incomplete" not in result.stderr
    marker = work / "worker-finished"
    assert marker.read_bytes() == b"IPC closed"
    marker.unlink()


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

@pytest.mark.parametrize("stalled_peer", [False, True])
def test_startup_deadline_covers_accept_and_stalled_handshake(lab, stalled_peer):
    start, _, _ = lab
    a = start("responder", "stream", "127.0.0.1:0", None, extra=["--kex-timeout-ms", "1000"])
    endpoint = a.until("LISTENING addr=").split("addr=")[1].split()[0]
    with socket.socket() as peer:
        if stalled_peer:
            host, port = endpoint.rsplit(":", 1)
            peer.connect((host, int(port)))
        log = a.finish(False)
    assert "timed out" in log or "KEX failed" in log
    assert "ACTIVE" not in log and "EMIT_MSG" not in log


def test_unprovisioned_document_directory_refused_before_listening(lab, station_root):
    start, _, _ = lab
    directory = station_root / "not-provisioned"
    a = start("responder", "stream", "127.0.0.1:0", None, extra=["--recv-dir", str(directory)])
    log = a.finish(False)
    assert "--recv-dir" in log and "LISTENING" not in log
    assert not directory.exists()


@pytest.mark.parametrize("collision", [True, False])
def test_document_commit_or_abort(lab, station_root, collision):
    start, _, _ = lab
    directory = station_root / "inbox"
    directory.mkdir(mode=0o700)
    source = station_root / "binary.dat"
    source.write_bytes(bytes(range(256)) * 9 + b"\x00")
    dest = directory / source.name
    if collision:
        dest.write_bytes(b"keep-original")
    a = start("responder", "stream", "127.0.0.1:0", None, extra=["--recv-dir", str(directory)])
    endpoint = a.until("LISTENING addr=").split("addr=")[1].split()[0]
    b = start("initiator", "stream", None, endpoint)
    b.until("stream: ACTIVE")
    b.send("/doc " + str(source))
    b.send("/quit")
    output = a.finish(not collision)
    other = b.finish(not collision)
    assert list(directory.iterdir()) == [dest]
    if collision:
        assert dest.read_bytes() == b"keep-original"
        assert "private document write refused" in output
        assert "RECV_DOC" not in output
        assert "AUTHENTICATED_CLOSE" not in output + other
    else:
        assert dest.read_bytes() == source.read_bytes()
        assert "RECV_DOC" in output and "saved=private-file" in output
        assert "AUTHENTICATED_CLOSE" in output and "AUTHENTICATED_CLOSE" in other
        if os.name != "nt":
            assert dest.stat().st_mode & 0o077 == 0


def test_fresh_sessions_do_not_reuse_sas(lab):
    codes = []
    for _ in range(2):
        a, b = pair(lab[0], "stream")
        left, right = (p.until("stream: ACTIVE").split("sas=")[1].split()[0] for p in (a, b))
        assert left == right
        codes.append(left)
        b.send("/quit")
        a.finish()
        b.finish()
    assert codes[0] != codes[1]


def test_short_udp_session_counts_only_after_signed_startup(lab):
    # At 512 bytes, each signed advert alone needs more than twelve cells.
    a, b = pair(lab[0], "udp", udp_args=("--count", "12"))
    b.send("short-session")
    a.until("short-session")
    for peer in (a, b):
        output = peer.finish()
        assert output.index("PEER_ADVERT_STORED epoch=0") < output.index("channel: ACTIVE")
        assert "TERMINATED" in output

def developer_args(root, role, endpoint):
    responder = role == "responder"
    local, peer = ("a", "b") if responder else ("b", "a")
    return ["node", "--developer-session", "--transport", "stream", "--role", role,
            "--bind" if responder else "--to", endpoint,
            "--zero-footprint", "--require-mutual-auth", "--require-cookie",
            "--auth-sk-file", root / (local + ".sk"), "--auth-pk-file", root / (local + ".pk"),
            "--peer-auth-pk-file", root / (peer + ".pk"), "--psk-file", root / "shared"]


def test_developer_refuses_downgrade_before_listening(lab, station_root):
    _, env, work = lab
    good = developer_args(station_root, "responder", "127.0.0.1:0")
    def refused(args, **overrides):
        child = subprocess.run([BIN, *args], cwd=work, env={**env, **overrides},
                               capture_output=True, timeout=8)
        assert child.returncode != 0 and b"FAIL" in child.stderr
        assert b"LISTENING" not in child.stdout

    for setting in ("P2P_REQUIRE_HARDWARE", "P2P_HARDWARE_STRICT", "P2P_TS_MODE",
                    "P2P_PRODUCTION", "P2P_PKCS11_MODULE", "P2P_ALLOW_UNLOCKED_MEM"):
        refused(good, **{setting: "1"})
    for setting in ("P2P_REQUIRE_HARDWARE", "P2P_HARDWARE_STRICT"):
        refused([v for v in good if v != "--developer-session"], **{setting: "1"})
    for option in ("--production", "--burst-only", "--lab", "--strict-hardware"):
        refused(good + [option])
    refused(good + ["--auth-sk-file", station_root / "b.sk"])
    refused([v for v in good if v != "--require-cookie"])
    refused([station_root / "other.pk" if v == station_root / "a.pk" else v for v in good])
    refused(good[:-1] + [station_root / "a.sk"])


@pytest.mark.parametrize("launcher", [False, pytest.param(True, marks=pytest.mark.skipif(
    os.name != "nt", reason="Windows station launcher"))])
def test_developer_stream_lifecycle(lab, station_root, launcher):
    import hashlib
    import shutil

    _, env, work = lab
    if launcher:
        script = station_root / "scripts/start_station.ps1"
        script.parent.mkdir()
        shutil.copyfile(ROOT / "scripts/start_station.ps1", script)
        binary = station_root / "rust_data_plane/target/release/secure-transmit.exe"
        binary.parent.mkdir(parents=True)
        shutil.copyfile(BIN, binary)
        env["P2P_NATIVE_SHA384"] = hashlib.sha384(binary.read_bytes()).hexdigest()

    def start(role, addr):
        station_dir = work / role
        station_dir.mkdir()
        if not launcher:
            return Station(station_dir, env, developer_args(station_root, role, addr), console=True)
        local, peer, station, setting = (("a", "b", "alpha", "BIND_ENDPOINT") if role == "responder"
                                          else ("b", "a", "bravo", "PEER_ENDPOINT"))
        # Keep PowerShell's own module cache outside the session work directory.
        settings = dict(env, PSModuleAnalysisCachePath=str(station_root / "ModuleAnalysisCache"),
                        LOCALAPPDATA=str(station_root), P2P_AUTH_SK_FILE=str(station_root / (local + ".sk")),
                        P2P_AUTH_PK_FILE=str(station_root / (local + ".pk")),
                        P2P_PEER_AUTH_PK_FILE=str(station_root / (peer + ".pk")),
                        P2P_PSK_FILE=str(station_root / "shared"))
        for key in ("AUTH_PK", "PEER_AUTH_PK"):
            public_file = Path(settings["P2P_" + key + "_FILE"])
            settings["P2P_" + key + "_SHA384"] = hashlib.sha384(public_file.read_bytes()).hexdigest()
        settings["P2P_" + setting] = addr
        shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        return Station(station_dir, settings, ["-NoProfile", "-NonInteractive", "-File", script,
                                        "-Station", station, "-DeveloperSoftware"], shell, console=True)

    a = start("responder", "127.0.0.1:0")
    b = None
    try:
        # Allow cold PowerShell startup on shared Windows runners only.
        addr = a.until("LISTENING addr=", timeout=45 if launcher else 15).split("addr=")[1].split()[0]
        b = start("initiator", addr)
        codes = []
        for peer in (a, b):
            peer.until("COOKIE_GATE", timeout=45 if launcher else 15)
            banner = peer.until("stream: ACTIVE")
            codes.append(banner.split("sas=")[1].split()[0])
        assert codes[0] and codes[0] == codes[1]
        a.send("exercise-alpha-ready")
        b.until("exercise-alpha-ready")
        b.send("exercise-bravo-ready")
        a.until("exercise-bravo-ready")
        if launcher:
            for key_path in (station_root / n for n in ("a.pk", "b.pk", "a.sk", "b.sk", "shared")):
                with pytest.raises(PermissionError):
                    with key_path.open("r+b"):
                        pass
        b.send("/rekey")
        b.until("RATCHET_CONFIRM_RECV epoch=1")
        a.send("developer-message")
        b.until("developer-message")
        b.send("exercise-bravo-complete")
        a.until("exercise-bravo-complete")
        b.send("/quit")
        for peer in (a, b):
            output = peer.finish()
            assert "DEVELOPMENT ONLY" in output and "AUTHENTICATED_CLOSE" in output
    finally:
        a.close()
        if b:
            b.close()
        for role in ("responder", "initiator"):
            directory = work / role
            if directory.exists():
                directory.rmdir()  # Any unexpected session files fail the test.


@pytest.mark.parametrize("collision", ["psk", "seed", "public", "same"])
def test_provisioning_does_not_replace_existing_keys(lab, station_root, collision):
    _, env, work = lab
    existing = station_root / "shared"
    before = existing.read_bytes()
    seed, public = station_root / "new.sk", station_root / "new.pk"
    if collision == "psk":
        args = ["keygen", "--out", existing]
    else:
        args = ["auth-keygen", "--out-sk", existing if collision == "seed" else seed,
                "--out-pk", {"public": existing, "same": seed}.get(collision, public)]
    result = subprocess.run([BIN, *args], cwd=work, env=env, capture_output=True, timeout=10)
    assert result.returncode != 0
    assert existing.read_bytes() == before
    assert not seed.exists() and not public.exists()
    assert before.strip() not in result.stdout + result.stderr
