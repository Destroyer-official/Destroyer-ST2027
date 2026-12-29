"""Offline tests with inert files, no live PKCS#11 calls."""
import hashlib
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

import dependency_security_verifier as verifier

ROOT = Path(__file__).resolve().parents[1]


def test_versioned_posix_provider_must_pass_pin_before_loading(monkeypatch, tmp_path):
    library = tmp_path / "liboqs.so.0.16.0"
    library.write_bytes(b"inert provider")
    monkeypatch.setattr(sys, "platform", "linux")
    gate = verifier.DependencySecurityVerifier()
    probe = Mock(return_value=("0.16.0", True))
    load = Mock()
    monkeypatch.setattr(gate, "_validate_file_basic", lambda path: True)
    monkeypatch.setattr(verifier, "verify_liboqs_native_version", probe)
    monkeypatch.setattr(verifier.ctypes, "CDLL", load)
    monkeypatch.setenv("P2P_OQS_POSIX_SHA384", hashlib.sha384(library.read_bytes()).hexdigest())
    args = ("liboqs.so", str(library), verifier.VerificationLevel.CRITICAL)
    assert gate.verify_dependency(*args)
    probe.assert_called_once_with(str(library))
    load.assert_called_once_with(str(library))
    library.write_bytes(b"changed provider")
    assert not gate.verify_dependency(*args)
    assert probe.call_count == load.call_count == 1


@pytest.mark.skipif(os.name != "nt", reason="Windows station launcher")
def test_station_preflight_and_rejection_without_launch(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    script = scripts / "start_station.ps1"
    script.write_bytes((ROOT / "scripts/start_station.ps1").read_bytes())
    binary = tmp_path / "rust_data_plane/target/release/secure-transmit.exe"
    binary.parent.mkdir(parents=True)
    # This inert stand-in checks both child environments without a real token.
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    stub = tmp_path / "Probe.cs"
    stub.write_text("""
using System;
public class Probe {
    public static int Main(string[] args) {
        foreach (string key in Environment.GetEnvironmentVariables().Keys) {
            if (key.StartsWith("P2P_ALPHA_") || key.StartsWith("P2P_BRAVO_") ||
                key == "P2P_AUTH_SK_FILE" || key == "P2P_PSK_FILE") return 3;
        }
        string pin = Environment.GetEnvironmentVariable("P2P_HSM_PIN_FILE");
        if (args.Length == 1 && args[0] == "windows-platform-check")
            return pin == null && Environment.GetEnvironmentVariable("DENY_PLATFORM") == null ? 0 : 4;
        return args[0] == "node" && Array.IndexOf(args, "--require-windows-platform") >= 0 &&
            pin == Environment.GetEnvironmentVariable("EXPECTED_PIN_PATH") ? 0 : 5;
    }
}
""")
    subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command",
                    "Add-Type -Path $env:PROBE_SRC -OutputAssembly $env:PROBE_EXE "
                    "-OutputType ConsoleApplication -ErrorAction Stop"],
                   env=dict(os.environ, LIB="", PROBE_SRC=str(stub), PROBE_EXE=str(binary)), check=True, timeout=60)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("P2P_", "SECURE_P2P_"))}
    digest = hashlib.sha384(binary.read_bytes()).hexdigest()
    env.update(P2P_NATIVE_SHA384=digest, P2P_PKCS11_MODULE=str(binary),
               P2P_PKCS11_SHA384=digest, P2P_ALPHA_AUTH_PKCS11_LABEL="test")
    for var, value in (("AUTH_PK_FILE", b"01" * 2592), ("PEER_AUTH_PK_FILE", b"02" * 2592),
                       ("HSM_PIN_FILE", b"inert"), ("PSK_FILE", b"ab" * 32)):
        path = tmp_path / var
        path.write_bytes(value)
        env["P2P_ALPHA_" + var] = str(path)
        if var.endswith("_PK_FILE"):
            env["P2P_ALPHA_" + var.removesuffix("_FILE") + "_SHA384"] = hashlib.sha384(value).hexdigest()

    def preflight(*flags, station="alpha", pair=True, launch=False, **overrides):
        return subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-File", script,
                               *(("-Pair",) if pair else ()), "-Station", station,
                               *([] if launch else ["-Preflight"]), *flags],
                              env={**env, **overrides}, capture_output=True, timeout=45).returncode

    assert preflight() == 0
    assert preflight(DENY_PLATFORM="1") != 0
    assert preflight(launch=True, EXPECTED_PIN_PATH=env["P2P_ALPHA_HSM_PIN_FILE"],
                     P2P_HSM_PIN_FILE="unused", P2P_BRAVO_AUTH_SK_FILE="other",
                     P2P_PSK_FILE="unused", P2P_AUTH_SK_FILE="unused") == 0
    assert preflight(P2P_ALPHA_HSM_PIN_FILE=env["P2P_ALPHA_PSK_FILE"]) != 0
    assert preflight(P2P_ALPHA_PSK_FILE=env["P2P_ALPHA_HSM_PIN_FILE"]) != 0
    assert preflight(P2P_ALPHA_BIND_ENDPOINT="[::1]:9060") == 0
    for endpoint in ("127.1:9000", "localhost:9000", "[127.0.0.1]:9000", "127.0.0.1:65536"):
        assert preflight(P2P_ALPHA_BIND_ENDPOINT=endpoint) != 0
    unspecified = str(ipaddress.IPv4Address(0))
    assert ipaddress.ip_address(unspecified).is_unspecified
    for host in (unspecified, "192.168.1.2", "203.0.113.1", "169.254.2.3", "[::]", "[::ffff:127.0.0.1]", "[2001:db8::1]"):
        assert preflight(P2P_ALPHA_BIND_ENDPOINT=host + ":9060") != 0
    bravo = {k.replace("_ALPHA_", "_BRAVO_"): v for k, v in env.items() if "_ALPHA_" in k}
    assert preflight(station="bravo", pair=False, **bravo) == 0
    for remote in ("203.0.113.2:9060", "127.0.0.1:0", "169.254.2.3:9060"):
        assert preflight(station="bravo", pair=False, P2P_BRAVO_PEER_ENDPOINT=remote, **bravo) != 0
    assert preflight("-IsolatedLink", P2P_ALPHA_BIND_ENDPOINT="169.254.2.3:9060") != 0
    assert preflight("-IsolatedLink", pair=False, P2P_ALPHA_BIND_ENDPOINT="169.254.2.3:9060") == 0
    assert preflight("-IsolatedLink", station="bravo", pair=False,
                     P2P_BRAVO_PEER_ENDPOINT="169.254.2.3:9060", **bravo) == 0
    for remote in ("", "203.0.113.1:9060", "169.254.0.1:9060", "169.254.255.1:9060", "169.254.1.2:0"):
        assert preflight("-IsolatedLink", pair=False, P2P_ALPHA_BIND_ENDPOINT=remote) != 0
    assert preflight(P2P_BRAVO_HSM_PIN="fixture") != 0
    assert preflight(P2P_ALPHA_AUTH_PK_SHA384="") != 0
    assert preflight(P2P_ALPHA_PEER_AUTH_PK_SHA384="a" * 96) != 0
    assert preflight(P2P_NATIVE_SHA384="0" * 96) != 0
    assert preflight(P2P_ALPHA_AUTH_PK_FILE=str(tmp_path / "PEER_AUTH_PK_FILE")) != 0
    assert preflight(P2P_ALPHA_AUTH_PKCS11_LABEL="--lab") != 0
    assert preflight(P2P_ALPHA_PSK_FILE="", P2P_PSK_FILE=str(tmp_path / "PSK_FILE")) != 0

    assert preflight(P2P_PKCS11_SHA384="0" * 96) != 0
    seed = tmp_path / "seed"
    seed.write_bytes(b"cd" * 32)
    env["P2P_ALPHA_AUTH_SK_FILE"] = str(seed)
    assert preflight("-DeveloperSoftware") != 0
    for key in ("P2P_PKCS11_MODULE", "P2P_PKCS11_SHA384", "P2P_ALPHA_AUTH_PKCS11_LABEL",
                "P2P_ALPHA_HSM_PIN_FILE"):
        del env[key]
    assert preflight() != 0
    assert preflight("-DeveloperSoftware") == 0
    assert preflight("-DeveloperSoftware", P2P_ALPHA_AUTH_SK_FILE=str(tmp_path) + r"\.\PSK_FILE") != 0
    (tmp_path / "PEER_AUTH_PK_FILE").write_bytes(b"03" * 2592)
    assert preflight("-DeveloperSoftware") != 0
    (tmp_path / "PEER_AUTH_PK_FILE").write_bytes(b"02" * 2592)
    for key in ("P2P_PRODUCTION", "SECURE_P2P_PRODUCTION", "P2P_TS_MODE",
                "P2P_REQUIRE_HARDWARE", "P2P_HARDWARE_STRICT", "P2P_HSM_PIN", "P2P_LAB_MODE"):
        assert preflight("-DeveloperSoftware", **{key: "1"}) != 0
