"""Opt-in public Tor exercise for two disposable Windows software stations."""

import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import psutil
import pytest
import test_native_session_lifecycle as t


def rotations(station, event):
    pattern = re.compile(rf"RATCHET_{event}_RECV epoch=(\d+)\b")
    return {int(m[1]) for line in station.log if (m := pattern.search(line))}


def startup_progress(lines):
    """Return only known stage names and counts, never worker text."""
    phase = "launch"
    retries = 0
    for line in lines:
        if line.startswith("[TOR-BRIDGE] Rendezvous retry "):
            retries += 1
        for marker, label in (
            ("[TOR-BRIDGE] Bootstrapping", "bootstrap"),
            ("[TOR-BRIDGE] Publishing", "publication"),
            ("[ONION] ", "waiting-for-peer"),
            ("[TOR-BRIDGE] Starting Tor rendezvous", "rendezvous"),
            ("[CONNECTED]", "connected"),
            ("[COOKIE_GATE]", "cookie-verified"),
            ("stream: ACTIVE", "authenticated"),
        ):
            if line.startswith(marker):
                phase = label
    return phase, retries


def request_rotation(alpha, bravo, sender):
    # The message reader may already have consumed automatic rotation events.
    # Require the same new epoch in both histories after this request.
    seen = rotations(alpha, "STEP") | rotations(bravo, "CONFIRM")
    baseline = max(seen, default=0)
    sender.send("/rekey")
    deadline = time.monotonic() + 125
    while time.monotonic() < deadline:
        common = rotations(alpha, "STEP") & rotations(bravo, "CONFIRM")
        if any(epoch > baseline for epoch in common):
            return max(common)
        if any(p.proc.poll() is not None for p in (alpha, bravo)):
            break
        time.sleep(0.1)
    raise AssertionError("no matching fresh rotation")

if __name__ != "__main__":
    raise ImportError("Run this exercise explicitly as a script")
require_platform = sys.argv[-1] == "--require-windows-platform"
if require_platform:
    sys.argv.pop()
if (
    not __debug__
    or os.name != "nt"
    or sys.argv[1:] not in (["alpha"], ["bravo"], ["timeout"],
                            ["alpha", "--extended"], ["bravo", "--extended"])
):
    sys.exit("Requires normal Windows Python with alpha, bravo or timeout")

if "CARGO_TARGET_DIR" not in os.environ:
    sys.exit("Set CARGO_TARGET_DIR to the shared build directory")
bridge = (t.TARGET / "release/secure-transmit-tor.exe").resolve()
for exe in (t.BIN, bridge):
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    assert digest == os.environ["CHECK_" + exe.stem.replace("-", "_").upper()].lower()
    print(exe.name, digest)
pin = hashlib.sha384(bridge.read_bytes()).hexdigest()
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    # Keep unrelated developer credentials and proxy settings out of both
    # native process trees, including the disposable key generation commands.
    system_root = os.environ["SystemRoot"]
    console_host = Path(system_root) / "System32" / "conhost.exe"
    station_env = {
        "SystemRoot": system_root,
        "WINDIR": system_root,
        "PATH": str(Path(system_root) / "System32"),
        "TEMP": str(root),
        "TMP": str(root),
        "USERNAME": os.environ["USERNAME"],
    }
    lab = t.software_lab(root, environment=station_env)
    _, env, _ = next(lab)
    peers = []
    done = threading.Event()
    children = {}
    samples = 0
    failures = 0
    events = set()
    public_workers = set()
    monitor_finished = threading.Event()

    def watch():
        global samples, failures
        while not done.wait(0.4):
            for i, p in enumerate(peers):
                if p.proc.poll() is not None:
                    continue
                try:
                    parent = psutil.Process(p.proc.pid)
                    if Path(parent.exe()) != t.BIN:
                        failures += 1
                        continue
                    for c in [parent] + parent.children(recursive=True):
                        image = Path(c.exe())
                        if c != parent:
                            if image not in (bridge, console_host) or c.ppid() != parent.pid:
                                events.add((i, "unrecognized", "unexpected child"))
                                failures += 1
                                continue
                            children[c.pid] = c
                        for s in c.net_connections(kind="inet"):
                            if c == parent or image != bridge:
                                events.add((i, image.name, s.status))
                                failures += 1
                                continue
                            events.add((i, bridge.name, s.status))
                            if s.status == psutil.CONN_ESTABLISHED and s.raddr:
                                address = ipaddress.ip_address(s.raddr.ip)
                                if address.is_global and not address.is_multicast:
                                    public_workers.add(i)
                        samples += 1
                except psutil.NoSuchProcess:
                    pass
                except psutil.Error:
                    failures += 1
        monitor_finished.set()

    def start(i, timeout_ms, addr=None):
        wd = root / ("alpha" if i == 0 else "bravo")
        wd.mkdir()
        for source, dest in [
            ("ab"[i] + ".sk", "local.sk"),
            ("ba"[i] + ".pk", "peer.pk"),
            ("ca.pk" if not i else "ca.sk", "client"),
        ]:
            if source.endswith(".sk"):
                (root / source).rename(wd / dest)
            else:
                shutil.copyfile(root / source, wd / dest)
        args = [
            "node",
            "--role",
            "responder" if not i else "initiator",
            "--tor",
            "--zero-footprint",
            "--require-cookie",
            "--require-mutual-auth",
            "--psk-file",
            root / "shared",
            "--auth-sk-file",
            wd / "local.sk",
            "--peer-auth-pk-file",
            wd / "peer.pk",
            "--tor-bridge-bin",
            bridge,
            "--tor-bridge-sha384",
            pin,
            "--kex-timeout-ms",
            str(timeout_ms),
        ]
        if require_platform:
            args.append("--require-windows-platform")
        if i:
            args += ["--to", addr, "--onion-auth-sk-file", wd / "client"]
        else:
            args += [
                "--onion-client-auth-pk",
                wd.joinpath("client").read_text().strip(),
            ]
        p = t.Station(wd, dict(env, TEMP=str(wd), TMP=str(wd)), args, console=True)
        peers.append(p)
        return p

    worker = threading.Thread(target=watch, daemon=True)
    worker.start()
    stage = "provisioning"
    try:
        subprocess.run(
            [
                bridge,
                "--mode",
                "client-auth-keygen",
                "--out-pk",
                root / "ca.pk",
                "--out-sk",
                root / "ca.sk",
            ],
            cwd=root,
            env=env,
            capture_output=True,
            check=True,
            timeout=10,
        )
        if "timeout" in sys.argv:
            stage = "startup deadline"
            a = start(0, 9000)
            a.proc.wait(timeout=25)
            a.reader.join(3)
            assert a.proc.returncode != 0
            print(
                "worker timeout reported",
                any("bridge startup timed out" in l for l in a.log),
            )
            assert any("bridge startup timed out" in l for l in a.log)
            assert not any(
                "ACTIVE" in l or "EMIT_MSG" in l or "AUTHENTICATED_CLOSE" in l
                for l in a.log
            )
            time.sleep(1)
            assert not list(root.glob("*/st2027_arti_*"))
            done.set()
            worker.join(3)
            assert monitor_finished.is_set() and not worker.is_alive() and not failures
            assert children and not any(c.is_running() for c in children.values())
            print("bounded startup failure and cleanup passed")
            raise SystemExit(0)
        # Publication consumes part of the pair's budget. Give the later
        # client a shorter timer so its worker can exit before the listener.
        stage = "service publication"
        deadline = time.monotonic() + 600
        a = start(0, 600000)
        addr = a.until("[ONION] ", 615).split("[ONION] ")[1].strip()
        assert re.fullmatch(r"[a-z2-7]{56}\.onion:\d+", addr)
        print("published test service")
        stage = "authentication"
        remaining = int((deadline - time.monotonic() - 10) * 1000)
        assert remaining >= 9000
        b = start(1, remaining, addr)
        banners = [p.until("stream: ACTIVE", max(1, deadline - time.monotonic() + 15))
                   for p in (b, a)]
        assert all("TOR-ONION-STREAM" in x for x in banners)
        assert all("peer=ephemeral-onion-peer" in x for x in banners)
        sas = [x.split("sas=")[1].split()[0] for x in banners]
        assert sas[0] and sas[0] == sas[1]
        print("both active over Tor; matching SAS")
        rounds = 8 if "--extended" in sys.argv else 3
        for i in range(rounds):
            for src, dst, msg in [(a, b, "hello-bravo-"), (b, a, "hi-alpha-")]:
                stage = f"delivery round {i} to {'Bravo' if dst is b else 'Alpha'}"
                src.send(msg + str(i))
                delivered = dst.until(msg + str(i), 125)
                assert "RECV_MSG" in delivered and delivered.rstrip().endswith("payload=" + msg + str(i))
            print("received both messages round", i)
            if i < rounds - 1:
                src = b if i % 2 == 0 else a
                stage = f"rotation {i + 1}"
                print("confirmed fresh epoch", request_rotation(a, b, src))
        stage = "authenticated shutdown"
        (a if "alpha" in sys.argv else b).send("/quit")
        # A rotation may already be in flight. Allow for the native drain
        # (120s), close handshake (30s) and worker exit (15s) on both sides.
        # Use one overall watchdog, never a fresh budget per station.
        shutdown_deadline = time.monotonic() + 180
        for p in peers:
            p.proc.wait(timeout=max(0, shutdown_deadline - time.monotonic()))
        print("exit codes", [p.proc.returncode for p in peers])
        done.set()
        worker.join(3)
        assert monitor_finished.is_set() and not worker.is_alive()
        for p in peers:
            assert "AUTHENTICATED_CLOSE" in p.finish()
        print("authenticated close both")
        assert not any(addr.split(":")[0] in line for line in b.log)
        print("initiator address redaction passed")
        print("initiator progress", *startup_progress(b.log))
        stage = "transport evidence and cleanup"
        for peer, prefix in [(a, "hi-alpha-"), (b, "hello-bravo-")]:
            received = [line.rstrip().partition("payload=")[2] for line in peer.log if "RECV_MSG" in line]
            assert received == [prefix + str(i) for i in range(rounds)]
        print("all messages received exactly once and in order", rounds * 2)
        assert all(any("drops=0" in l for l in p.log) for p in peers)
        assert public_workers == {0, 1}
        print("both verified Tor workers observed with public connections")
        assert not failures
        assert not list(root.glob("*/st2027_arti_*"))
        print("no reported drops, child-only sockets, work directories cleared")
    except (pytest.fail.Exception, AssertionError, OSError, subprocess.SubprocessError) as e:
        print("exercise failed", stage, type(e).__name__, [p.proc.poll() for p in peers])
        # Keep addresses and messages out of diagnostics. EOF can arrive
        # just before Windows makes a worker's exit status available.
        for index, peer in enumerate(peers):
            print("station", index, "progress", *startup_progress(peer.log))
            if not peer.reader.is_alive():
                try:
                    peer.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
            categories = ("timeout", "timed out", "bootstrap", "unavailable",
                          "refused", "failed", "closed", "panic", "denied")
            print("station", index, "exit", peer.proc.poll(), "diagnostics",
                  [word for word in categories if any(word in line.lower() for line in peer.log)])
        if len(peers) == 2:
            print("latest step and confirmation",
                  max(rotations(peers[0], "STEP"), default=0),
                  max(rotations(peers[1], "CONFIRM"), default=0))
        sys.exit(1)
    finally:
        if stage == "authentication":
            # Do not immediately kill the other worker during a paired timeout.
            for p in peers:
                if p.proc.poll() is None:
                    try:
                        p.proc.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        pass
        for p in peers:
            p.close()
        done.set()
        worker.join(3)
        time.sleep(2)
        print(
            "process samples",
            samples,
            "errors",
            failures,
            "socket states",
            sorted(events),
        )
        print("remaining children", sum(c.is_running() for c in children.values()))
        survivors = [c for c in children.values() if c.is_running()]
        for c in survivors:
            if c.is_running() and Path(c.exe()) == bridge:
                c.kill()
                c.wait(timeout=8)
        print("residual temp dirs", len(list(root.glob("*/st2027_arti_*"))))
        lab.close()
        assert not any(c.is_running() for c in children.values())
        assert not survivors
