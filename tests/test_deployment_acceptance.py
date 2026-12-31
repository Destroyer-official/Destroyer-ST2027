"""Deployment decisions with isolated administrative fixtures."""
from contextlib import ExitStack, chdir, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from scripts import deploy_production as deployment
from scripts import verify_stage9_current as register
import verify_deployment


class DeploymentAcceptance(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stdout = self.stack.enter_context(redirect_stdout(io.StringIO()))
        self.report = Path(self.stack.enter_context(tempfile.TemporaryDirectory())) / "report.json"
        self.deploy = deployment.ProductionDeployer(report_out=str(self.report))
        self.verify = self.stack.enter_context(patch.object(register, "verify", return_value=[]))
        self.checks = {}
        for name in ("check_python_version", "check_required_files", "check_environment_variables",
                     "check_dll_signatures", "check_dependencies", "setup_production_config",
                     "run_security_validator", "check_native_binaries_and_manifest", "compute_file_hashes"):
            self.checks[name] = self.stack.enter_context(patch.object(self.deploy, name, return_value=True))

    def blocked_before_checks(self):
        self.assertFalse(self.deploy.deploy())
        data = json.loads(self.report.read_text())
        self.assertFalse(data["ready_for_production"])
        self.assertFalse(data["release_authorized"])
        for check in self.checks.values():
            check.assert_not_called()
        return data

    def test_unresolved_cases_block_install(self):
        self.verify.return_value = ["V04", "V11"]
        self.assertEqual(self.blocked_before_checks()["acceptance_pending"], ["V04", "V11"])

    def test_inventory_failure_prevents_acceptance_verification(self):
        with patch("scripts.native_inventory.verify_acceptance_inputs",
                   side_effect=ValueError("private-path")):
            self.assertIsNone(self.blocked_before_checks()["acceptance_pending"])
        self.verify.assert_not_called()
        self.assertNotIn("private-path", self.stdout.getvalue() + self.report.read_text())

    def test_missing_evidence_suppresses_detail(self):
        self.verify.side_effect = FileNotFoundError("private-path")
        self.assertIsNone(self.blocked_before_checks()["acceptance_pending"])
        self.assertNotIn("private-path", self.stdout.getvalue() + self.report.read_text())

    def test_malformed_evidence_is_not_a_pass(self):
        self.verify.return_value = None
        self.blocked_before_checks()

    def test_empty_initial_report_is_not_ready(self):
        self.assertFalse(self.deploy.generate_deployment_report()["ready_for_production"])

    def test_production_cli_stops_before_local_probes(self):
        self.verify.return_value = ["V11"]
        for args in (["--production"], []):
            with patch.dict(os.environ), patch("production_gate.is_ts_mode", return_value=True), \
                    patch.object(verify_deployment, "DeploymentVerifier") as local:
                self.assertEqual(verify_deployment.main(args), 1)
                if args:
                    self.assertEqual(os.environ["P2P_PRODUCTION"], "1")
                local.assert_not_called()

    def test_strict_verification_rejects_skipped_checks(self):
        with patch("production_gate.is_ts_mode", return_value=True), \
                patch.object(verify_deployment, "DeploymentVerifier") as local, \
                chdir(self.report.parent):
            local.return_value.baseline_data = {}
            local.return_value.run_all_verifications.return_value = SimpleNamespace(
                all_passed=True, summary={"SKIP": 1}, timestamp=deployment.datetime.now(), recommendations=[])
            self.assertEqual(verify_deployment.main([]), 1)
            baseline = self.report.parent / "notupload/backup/baseline_verification.json"
            saved = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertIs(saved["all_passed"], False)
            self.assertIs(saved["release_authorized"], False)
            self.assertEqual(saved["summary"]["SKIP"], 1)

    def test_unreported_false_result_is_a_failure(self):
        verifier = verify_deployment.DeploymentVerifier()
        for name in dir(verifier):
            if name.startswith("verify_"):
                self.stack.enter_context(patch.object(verifier, name, return_value=name != "verify_host_posture"))
        with patch.object(verifier, "generate_baseline_report", return_value={
            "core_modules": {}, "total_functions": 0, "large_files": {},
        }):
            report = verifier.run_all_verifications()
        self.assertFalse(report.all_passed)
        self.assertEqual(report.summary["FAIL"], 1)

    def test_late_failure_never_installs(self):
        self.checks["check_native_binaries_and_manifest"].return_value = False
        self.assertFalse(self.deploy.deploy())
        self.checks["setup_production_config"].assert_called_once()
        self.assertFalse(self.deploy.local_checks_complete)

    def test_check_only_never_installs_or_authorizes(self):
        self.deploy.check_only = True
        self.assertTrue(self.deploy.deploy())
        self.checks["setup_production_config"].assert_called_once()
        self.assertFalse(json.loads(self.report.read_text())["release_authorized"])

    def test_no_report_overwrite(self):
        self.verify.return_value = ["V08"]
        self.report.write_bytes(b"original")
        with self.assertRaises(FileExistsError):
            self.deploy.deploy()
        self.assertEqual(self.report.read_bytes(), b"original")
        self.verify.assert_not_called()

    def test_configuration_changes_stop_installation(self):
        from liboqs_wrapper import LibOQS_MLDSA_87
        verifier = LibOQS_MLDSA_87()
        public, private = verifier.keygen()
        folder = self.report.parent
        (folder / "config_production.json.mldsa87.pub").write_bytes(public)
        first = b'{"monotonic_counter":1}'
        (folder / "config_production.json").write_bytes(first)
        (folder / "config_production.json.mldsa87.sig").write_bytes(verifier.sign(private, first))
        original = Path.cwd()
        try:
            os.chdir(folder)
            pin = hashlib.sha384(public).hexdigest()
            for invalid in ("", "0" * 96):
                with patch.dict(os.environ, P2P_CONFIG_SIGNER_SHA384=invalid):
                    self.assertFalse(deployment.ProductionDeployer().setup_production_config())
            with patch.dict(os.environ, P2P_CONFIG_SIGNER_SHA384=pin):
                other = deployment.ProductionDeployer()
                other.pending_cases = []
                for data in (first, b'{"monotonic_counter":2}'):
                    Path("config_production.json").write_bytes(data)
                    Path("config_production.json.mldsa87.sig").write_bytes(verifier.sign(private, data))
                    if other.local_checks_complete:
                        self.assertFalse(other.setup_production_config())
                    else:
                        self.assertTrue(other.setup_production_config())
                        other.local_checks_complete = True
                    self.assertFalse(Path("config.json").exists())
                    self.assertFalse(Path("config.json.mldsa87.sig").exists())
        finally:
            os.chdir(original)

    def test_no_database_value_in_console_or_report(self):
        other = deployment.ProductionDeployer(check_only=True)
        with patch.dict(os.environ, DATABASE_URL="private-value"), patch("production_gate.is_ts_mode", return_value=True):
            other.check_environment_variables()
        self.assertNotIn("private-value", self.stdout.getvalue() + json.dumps(other.generate_deployment_report()))
