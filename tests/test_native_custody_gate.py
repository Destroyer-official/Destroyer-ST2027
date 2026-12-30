"""Offline deployment decisions and native CLI refusals. No token is provisioned."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import deploy_production as deploy


EXE = ".exe" if os.name == "nt" else ""
RELEASE = Path(os.environ.get("CARGO_TARGET_DIR", deploy.ROOT / "rust_data_plane/target"))
BIN = (RELEASE / "release" / f"secure-transmit{EXE}").resolve()


class DeploymentEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.manifest = root / "critical_modules.hashes"
        self.manifest.write_bytes((deploy.ROOT / self.manifest.name).read_bytes())
        for name in json.loads(self.manifest.read_bytes()):
            target = root / name
            self.assertTrue(target.resolve().is_relative_to(root))
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes((deploy.ROOT / name).read_bytes())
        self.bin = root / f"rust_data_plane/target/release/secure-transmit{EXE}"
        self.tor = root / f"tor_transport/target/release/secure-transmit-tor{EXE}"
        self.public = root / "enrolled.pub"
        for path in (self.bin, self.tor, self.public):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(path.name.encode())
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(deploy, "ROOT", root))
        stack.enter_context(patch.dict(os.environ, {
            "P2P_NATIVE_SHA384": hashlib.sha384(self.bin.read_bytes()).hexdigest(),
            "P2P_TOR_BRIDGE_SHA384": hashlib.sha384(self.tor.read_bytes()).hexdigest(),
            "P2P_HSM_PUBLIC_KEY_FILE": str(self.public),
        }))
        self.run_native = stack.enter_context(patch.object(deploy.subprocess, "run"))
        self.check = deploy.ProductionDeployer(check_only=True).check_native_binaries_and_manifest
        self.evidence = dict(
            production_env=True, no_lab_surfaces=True, crypto_selftest=True, memlock_supported=True,
            os_hardening_dumps_suppressed=True, tpm2_present=True, pkcs11_token_present=True,
            pkcs11_signing_verified=True, tor_bridge_present=True, tor_bridge_verified=True,
            accredited_government_ato=False,
        )
        if os.name == "nt":
            self.evidence["windows_secure_boot"] = True

    def set_bridge_lock(self, *versions):
        rel = "tor_transport/Cargo.lock"
        text = 'version = 4\n[[package]]\nname="tor_transport"\nversion="0.1.0"\n'
        for version in versions:
            text += f'[[package]]\nname="rsa"\nversion="{version}"\n'
        raw = text.encode()
        (self.manifest.parent / rel).write_bytes(raw)
        manifest = json.loads(self.manifest.read_bytes())
        manifest[rel] = dict(size_bytes=len(raw), sha512=hashlib.sha512(raw).hexdigest(),
                             sha3_512=hashlib.sha3_512(raw).hexdigest())
        self.manifest.write_text(json.dumps(manifest))

    def test_advisory_veto_precedes_hardware_even_with_matching_hashes(self):
        self.run_native.return_value.stdout = json.dumps(self.evidence)
        for versions in (("0.9.10",), ("0.10.0", "0.9.10"), ("0.10.0-rc.1",), ("bad",)):
            self.set_bridge_lock(*versions)
            self.assertFalse(self.check(), versions)
        for invalid in (b"", b"invalid", b"version=4\npackage=[]", b"\xff"):
            self.assertFalse(deploy._bridge_lock_permitted(invalid))
        self.run_native.assert_not_called()

    def test_strict_invocation_and_complete_evidence(self):
        self.run_native.return_value.stdout = json.dumps(self.evidence)
        self.assertTrue(self.check())
        self.run_native.assert_called_once()
        call = self.run_native.call_args
        self.assertTrue(call.kwargs["check"])
        self.assertEqual(call.args[0], [
            str(self.bin), "production-check", "--production", "--strict-hardware",
            "--tor-bridge-bin", str(self.tor), "--auth-pk-file", str(self.public),
        ])

    def test_missing_or_misleading_evidence(self):
        for name in self.evidence:
            partial = self.evidence.copy()
            del partial[name]
            self.run_native.return_value.stdout = json.dumps(partial)
            self.assertFalse(self.check(), name)
        for value in (False, 1, "true", None):
            if os.name == "nt":
                self.run_native.return_value.stdout = json.dumps(dict(self.evidence, windows_secure_boot=value))
                self.assertFalse(self.check())
            self.run_native.return_value.stdout = json.dumps(dict(self.evidence, pkcs11_signing_verified=value))
            self.assertFalse(self.check())
        for invalid in ("", "[]", '{"production_env":false,' + json.dumps(self.evidence)[1:]):
            self.run_native.return_value.stdout = invalid
            self.assertFalse(self.check())
        self.run_native.side_effect = subprocess.CalledProcessError(1, "production-check")
        self.assertFalse(self.check())

    def test_acceptance_inputs_are_required_and_checked(self):
        from scripts.native_inventory import ACCEPTANCE_INPUTS, verify_acceptance_inputs
        root = self.manifest.parent
        original = json.loads(self.manifest.read_bytes())
        verify_acceptance_inputs(root)
        for name in ACCEPTANCE_INPUTS:
            with self.subTest(name=name):
                path = root / name
                content = path.read_bytes()
                path.write_bytes(content + b"changed")
                with self.assertRaises(ValueError):
                    verify_acceptance_inputs(root)
                path.write_bytes(content)
                self.manifest.write_text(json.dumps({k: v for k, v in original.items() if k != name}))
                with self.assertRaises(ValueError):
                    verify_acceptance_inputs(root)
                self.manifest.write_text(json.dumps(original))
        self.run_native.assert_not_called()

    def test_omitted_native_modules_block_before_signing(self):
        original = json.loads(self.manifest.read_bytes())
        self.run_native.return_value.stdout = json.dumps(self.evidence)
        for name in ("lib.rs", "session.rs", "replay.rs", "kex_auth.rs", "bin/verify_binaries.rs"):
            rel = "rust_data_plane/src/" + name
            self.assertIn(rel, original)
            self.manifest.write_text(json.dumps({k: v for k, v in original.items() if k != rel}))
            self.assertFalse(self.check(), rel)
        self.run_native.assert_not_called()

    def test_unexpected_native_source_blocks_before_signing(self):
        self.run_native.return_value.stdout = json.dumps(self.evidence)
        for name in ("tor_transport/build.rs", "rust_data_plane/src/extra.rs",
                     "tor_transport/src/extra.rs"):
            path = self.manifest.parent / name
            path.write_bytes(b"// fixture")
            self.assertFalse(self.check(), name)
            path.unlink()
        self.run_native.assert_not_called()

    def test_missing_file_and_record_do_not_change_the_baseline(self):
        rel = "rust_data_plane/src/replay.rs"
        data = json.loads(self.manifest.read_bytes())
        del data[rel]
        self.manifest.write_text(json.dumps(data))
        (self.manifest.parent / rel).unlink()
        self.assertFalse(self.check())
        self.run_native.assert_not_called()

    def test_ambiguous_source_records_are_rejected(self):
        from scripts.native_inventory import read_inventory

        raw = self.manifest.read_text()
        for prefix in ('"rust_data_plane/src/main.rs": {},', '"../outside": {"size_bytes": 1},',
                       '"C:/outside": {"size_bytes": 1},'):
            self.manifest.write_text("{" + prefix + raw[1:])
            with self.assertRaises(ValueError):
                read_inventory(self.manifest.parent)
        self.run_native.assert_not_called()

    def test_untracked_bridge_build_script_is_rejected(self):
        path = self.manifest.parent / "tor_transport/vendor/tor-llcrypto-0.49.0/build.rs"
        path.write_bytes(b"fn main() {}")
        self.run_native.return_value.stdout = json.dumps(self.evidence)
        self.assertFalse(self.check())
        self.run_native.assert_not_called()

    def test_unverified_inputs_never_start_native_code(self):
        for path in (self.bin, self.tor, self.manifest.parent / "rust_data_plane/src/auth.rs"):
            original = path.read_bytes()
            path.write_bytes(original + b"changed")
            self.assertFalse(self.check())
            path.write_bytes(original)
        self.public.unlink()
        self.assertFalse(self.check())
        self.public.write_bytes(b"fixture")
        incomplete = json.loads(self.manifest.read_bytes())
        del incomplete["rust_data_plane/src/ratchet.rs"]
        self.manifest.write_text(json.dumps(incomplete))
        self.assertFalse(self.check())
        self.manifest.write_text("{}")
        self.assertFalse(self.check())
        self.run_native.assert_not_called()


@unittest.skipUnless(BIN.exists(), "build secure-transmit --release --no-default-features first")
class NativeCustody(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = {k: v for k, v in os.environ.items()
                    if k.upper() in {"SYSTEMROOT", "WINDIR", "TMP", "TEMP", "PATH", "USERNAME"}}
        self.env["P2P_PKCS11_MODULE"] = str(self.root / "missing-driver")

    def cli(self, *args, **env):
        return subprocess.run([str(BIN), *args], cwd=self.root, capture_output=True,
                              text=True, timeout=60, env={**self.env, **env})

    def test_diagnostic_does_not_attempt_to_open_configured_token(self):
        fixture = self.root / "unused-bridge"
        fixture.write_bytes(b"inert fixture")
        fixture.chmod(0o700)
        result = self.cli("production-check", "--tor-bridge-bin", str(fixture),
                          P2P_PKCS11_DEVICE="softhsm",
                          P2P_PKCS11_LABEL="unavailable-test-token")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertIs(report["tor_bridge_verified"], False)
        self.assertEqual(report["pkcs11_detail"], "not requested")
        self.assertIs(report["pkcs11_token_present"], False)
        self.assertIs(report["pkcs11_signing_verified"], False)

    def test_tor_settings_checked_before_platform_and_credentials(self):
        for role, expected in (("initiator", "--onion-auth-sk-file"),
                               ("responder", "--onion-client-auth-pk")):
            args = ("node", "--production", "--transport", "tor", "--role", role,
                    "--zero-footprint", "--auth-pkcs11-label", "fixture",
                    "--require-windows-platform")
            for extra, message in (((), "--tor-bridge-sha384"),
                                   (("--tor-bridge-sha384", "0" * 96), expected)):
                result = self.cli(*args, *extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertNotIn("LISTENING", result.stdout)
        self.assertFalse(list(self.root.iterdir()))

    def test_platform_requirement_rejects_ambiguous_arguments(self):
        flag = "--require-windows-platform"
        for args in (["node", flag, flag], ["node", flag + "=false"], ["keygen", flag]):
            result = self.cli(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("standalone node flag", result.stderr)
            self.assertNotIn("LISTENING", result.stdout)

    def test_platform_check_is_separate_from_signer_custody(self):
        check = self.cli("windows-platform-check")
        if check.returncode == 0:
            self.assertEqual(os.name, "nt")
            self.assertIn("Signing custody untested", check.stdout)
        else:
            self.assertIn("TPM 2.0 and Secure Boot required", check.stderr)
        self.assertFalse(list(self.root.iterdir()))

    def test_disk_key_refusal_precedes_all_writes(self):
        args = ["auth-keygen", "--out-sk", "seed", "--out-pk", "public"]
        for name in ("P2P_PRODUCTION", "SECURE_P2P_PRODUCTION", "P2P_TS_MODE"):
            result = self.cli(*args, **{name: "private-invalid-value"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("disk seed export", result.stderr)
            self.assertNotIn("private-invalid-value", result.stderr)
        for flag in ("--production", "--production=1"):
            self.assertNotEqual(self.cli(*args, flag).returncode, 0)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_lab_signature_roundtrip_and_production_refusal(self):
        (self.root / "input").write_bytes(b"offline fixture")
        self.assertEqual(self.cli("auth-keygen", "--out-sk", "seed", "--out-pk", "public").returncode, 0)
        args = ["auth-sign", "--sk-file", "seed", "--in", "input", "--out", "sig"]
        self.assertNotEqual(self.cli(*args, "--production").returncode, 0)
        self.assertFalse((self.root / "sig").exists())
        self.assertEqual(self.cli(*args).returncode, 0)
        result = self.cli("auth-verify", "--pk-file", "public", "--in", "input", "--sig-file", "sig")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_driver_pin_and_selector_validation_without_loading_driver(self):
        path = self.root / "inert-module"
        path.write_bytes(b"pin test only")
        self.env.update(P2P_PRODUCTION="1", P2P_PKCS11_MODULE=str(path))
        for pin in ("", "bad", "0" * 96):
            self.assertNotEqual(self.cli("hsm-probe", P2P_PKCS11_SHA384=pin).returncode, 0)
        self.assertNotEqual(self.cli("hsm-probe").returncode, 0)
        self.env["P2P_PKCS11_SHA384"] = hashlib.sha384(path.read_bytes()).hexdigest()
        result = self.cli("hsm-probe")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("untested", result.stdout)
        for setting in ("P2P_HSM_SLOT", "P2P_HSM_KEY_ID", "P2P_HSM_PIN", "P2P_HSM_PIN_FILE"):
            result = self.cli("hsm-probe", **{setting: "private-invalid-value"})
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("private-invalid-value", result.stdout + result.stderr)

    def test_strict_hardware_does_not_accept_driver_absence(self):
        # Pin an inert file. production-check only hashes it, never executes it.
        fixture = self.root / "bridge"
        fixture.write_bytes(b"fixture")
        fixture.chmod(0o700)
        (self.root / "public").write_text("00" * 2592)
        self.env["P2P_TOR_BRIDGE_SHA384"] = hashlib.sha384(fixture.read_bytes()).hexdigest()
        result = self.cli("production-check", "--production", "--strict-hardware",
                          "--tor-bridge-bin", str(fixture), "--auth-pk-file", "public")
        self.assertNotEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertIs(data["production_env"], True)
        if os.name == "nt":
            self.assertIs(type(data["windows_secure_boot"]), bool)
            self.assertEqual(self.cli("windows-platform-check").returncode == 0,
                             data["windows_secure_boot"] and data["tpm2_present"])
        else:
            self.assertIsNone(data["windows_secure_boot"])
        self.assertIs(data["pkcs11_signing_verified"], False)
        self.assertIs(data["accredited_government_ato"], False)
        self.assertNotIn("pkcs11_serial", data)
