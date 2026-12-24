"""Opt-in public Tor exercise for two disposable Windows software stations."""

import hashlib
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

if __name__ != "__main__":
    raise ImportError("Run this exercise explicitly as a script")
if (
    not __debug__
    or os.name != "nt"
    or sys.argv[1:] not in (["alpha"], ["bravo"], ["timeout"])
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
    lab = t.software_lab(root)
    _, env, _ = next(lab)
    peers = []
    done = threading.Event()
    children = {}
    samples = 0
    failures = 0
    events = set()

    def watch():
        global samples, failures
        while not done.wait(0.4):
            for i, p in enumerate(peers):
                try:
                    parent = psutil.Process(p.proc.pid)
                    for c in [parent] + parent.children(recursive=True):
                        if c != parent:
                            children[c.pid] = c
                        for s in c.net_connections(kind="inet"):
                            events.add((i, c.name(), s.status))
                        samples += 1
                except psutil.NoSuchProcess:
                    pass
                except psutil.Error:
                    failures += 1

    def start(i, addr=None):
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
            "9000" if "timeout" in sys.argv else "300000",
        ]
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
            a = start(0)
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
            assert not worker.is_alive() and not failures
            assert children and not any(c.is_running() for c in children.values())
            print("bounded startup failure and cleanup passed")
            raise SystemExit(0)
        a = start(0)
        addr = a.until("[ONION] ", 220).split("[ONION] ")[1].strip()
        assert re.fullmatch(r"[a-z2-7]{56}\.onion:\d+", addr)
        print("published test service")
        b = start(1, addr)
        banners = [p.until("stream: ACTIVE", 225) for p in (b, a)]
        assert all("TOR-ONION-STREAM" in x for x in banners)
        sas = [x.split("sas=")[1].split()[0] for x in banners]
        assert sas[0] and sas[0] == sas[1]
        print("both active over Tor; matching SAS")
        for i in range(3):
            for src, dst, msg in [(a, b, "hello-bravo-"), (b, a, "hi-alpha-")]:
                src.send(msg + str(i))
                dst.until(msg + str(i), 35)
            print("received both messages epoch", i)
            if i < 2:
                src = b if i == 0 else a
                src.send("/rekey")
                a.until("RATCHET_STEP_RECV epoch=" + str(i + 1), 45)
                b.until("RATCHET_CONFIRM_RECV epoch=" + str(i + 1), 45)
        (a if "alpha" in sys.argv else b).send("/quit")
        for p in peers:
            p.proc.wait(timeout=35)
        print("exit codes", [p.proc.returncode for p in peers])
        done.set()
        worker.join(3)
        assert not worker.is_alive()
        for p in peers:
            assert "AUTHENTICATED_CLOSE" in p.finish()
        print("authenticated close both")
        assert all(any("drops=0" in l for l in p.log) for p in peers)
        assert all(
            any(
                index == i
                and name == "secure-transmit-tor.exe"
                and state == "ESTABLISHED"
                for index, name, state in events
            )
            for i in range(2)
        )
        assert all(name == "secure-transmit-tor.exe" for i, name, state in events)
        assert not failures
        assert not list(root.glob("*/st2027_arti_*"))
        print("no reported drops, child-only sockets, work directories cleared")
    except (pytest.fail.Exception, AssertionError, OSError, subprocess.SubprocessError) as e:
        print("exercise failed", type(e).__name__)
        sys.exit(1)
    finally:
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
