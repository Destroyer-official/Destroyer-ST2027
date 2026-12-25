#!/usr/bin/env python3
"""
Production Deployment Script for Military P2P System

This script prepares and validates the system for production deployment.
This is a preparation check. Release authorization is a separate decision.

Usage:
    python deploy_production.py [--check-only] [--generate-keys]
"""

import os
import sys
import json
import tempfile
import hashlib
import hmac
import argparse
# AUDITED (B404): subprocess use verified list-form argv, zero shell=True repo-wide
import subprocess  # nosec: B404
from pathlib import Path
from datetime import datetime

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("Duplicate evidence field")
        fields[key] = value
    return fields


def _bridge_lock_permitted(raw: bytes) -> bool:
    """Offline veto for RUSTSEC-2023-0071, independent of binary identity.

    This is a minimum version check only. CI must still audit all advisories.
    """
    import re
    try:
        import tomllib
        lock = tomllib.loads(raw.decode("utf-8"))
        packages = lock.get("package")
        if lock.get("version") != 4 or not isinstance(packages, list):
            return False
        bridge = False
        for package in packages:
            if not isinstance(package, dict):
                return False
            name, version = package.get("name"), package.get("version")
            if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
                return False
            if name == "tor_transport":
                bridge = True
            if name == "rsa":
                # Require a stable release. Reject mixed vulnerable and patched graphs.
                if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:[.](?:0|[1-9][0-9]*)){2}", version):
                    return False
                if tuple(map(int, version.split("."))) < (0, 10, 0):
                    return False
        return bridge
    except (ImportError, ValueError, RecursionError):
        return False


def _pinned_binary(path: Path, setting: str) -> bool:
    pin = os.environ.get(setting, "").strip().lower()
    if len(pin) != 96 or not pin.isascii() or not path.is_file() or path.is_symlink():
        return False
    digest = hashlib.sha384()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return hmac.compare_digest(digest.hexdigest(), pin)


class ProductionDeployer:
    """Handles production deployment preparation and validation."""
    
    REQUIRED_ENV_VARS = [
        'P2P_PRODUCTION',
        'DATABASE_URL',
    ]
    
    RECOMMENDED_ENV_VARS = [
        'P2P_REQUIRE_AUTH',
        'P2P_HSM_REQUIRED',
        'SIEM_ENDPOINT',
        'P2P_LOG_LEVEL',
    ]
    
    REQUIRED_FILES = [
        'secure_transmit_2027.py',
        'noise_pq.py',
        'destroyer_node.py',
        'ts_runtime.py',
        'pqc_algorithms.py',
        'military_security_enforcement.py',
        'cnsa2_policy_engine.py',
        'nist_level5_policy_engine.py',
        'double_ratchet.py',
        'hybrid_kex.py',
        'liboqs_wrapper.py',
        'critical_modules.hashes',
        'rust_data_plane/src/main.rs',
        'tor_transport/src/main.rs',
    ]

    WINDOWS_NATIVE_LIBS = [
        'libsodium.dll',
        'oqs.dll',
    ]

    # Patterns excluded from clean production packaging/deployment
    EXCLUDED_FROM_PRODUCTION = [
        'test_*.py',
        'benchmark_*.py',
        'run_*.py',
        'generate_*.py',
        'update_*.py',
        'mark_*.py',
        'tests/**',
        'notupload/**',
        '*.bat',
        '*.log',
        'deployment_report_*.json',
    ]
    
    def __init__(self, check_only: bool = False, report_out: str | None = None):
        self.check_only = check_only
        self.report_out = report_out
        self.errors = []
        self.warnings = []
        self.passed = []
        self.pending_cases = None
        self.local_checks_complete = False
        self._verified_config = None

    def check_acceptance(self) -> bool:
        """Validate the retained evidence before performing local deployment work."""
        self.pending_cases = None
        try:
            from scripts.verify_stage9_current import verify
            pending = verify()
            if not isinstance(pending, list) or any(
                not isinstance(case, str) or case not in {f"V{i:02}" for i in range(1, 26)}
                for case in pending
            ):
                raise ValueError("Invalid case list")
        except Exception:
            self.log_error("Acceptance evidence could not be verified")
            return False
        self.pending_cases = pending
        if pending:
            self.log_error("Unresolved acceptance cases " + ", ".join(pending))
            return False
        self.log_pass("Scoped acceptance checks complete")
        return True
        
    def log_pass(self, message: str):
        self.passed.append(message)
        print(f"PASS {message}")
        
    def log_warn(self, message: str):
        self.warnings.append(message)
        print(f"WARN {message}")
        
    def log_error(self, message: str):
        self.errors.append(message)
        print(f"FAIL {message}")
    
    def check_python_version(self) -> bool:
        """Verify Python version is 3.10+."""
        version = sys.version_info
        if version.major >= 3 and version.minor >= 10:
            self.log_pass(f"Python version: {version.major}.{version.minor}.{version.micro}")
            return True
        else:
            self.log_error(f"Python 3.10+ required, found {version.major}.{version.minor}")
            return False
    
    def check_required_files(self) -> bool:
        """Verify all required files exist."""
        all_present = True
        required = list(self.REQUIRED_FILES)
        if sys.platform == 'win32':
            required.extend(self.WINDOWS_NATIVE_LIBS)
        for filename in required:
            if (ROOT / filename).exists() or Path(filename).exists():
                self.log_pass(f"Found: {filename}")
            else:
                self.log_error(f"Missing: {filename}")
                all_present = False
        return all_present
    
    def check_environment_variables(self) -> bool:
        """Check required and recommended environment variables."""
        all_required = True
        
        # Check canonical production/TS posture (unknown values fail closed).
        from production_gate import is_ts_mode, production_reason
        _any_strict = is_ts_mode()
        prod_mode = production_reason() or (
            'P2P_TS_MODE' if os.environ.get('P2P_TS_MODE', '').strip().lower()
            in ('1', 'true', 'yes', 'on') else None
        )
        if _any_strict or prod_mode:
            self.log_pass("Environment: Production mode is set")
        else:
            self.log_error("Environment: P2P_PRODUCTION=1 / SECURE_P2P_PRODUCTION=true is NOT set (required for production fail-closed enforcement)")
            all_required = False

        for name in ("P2P_DLL_SIGNER_SHA384", "P2P_CONFIG_SIGNER_SHA384"):
            if not os.environ.get(name, "").strip():
                self.log_error(f"Missing trusted signer pin {name}")
                all_required = False

        if os.environ.get('DATABASE_URL'):
            self.log_pass("Environment: DATABASE_URL is set")
        else:
            self.log_pass("Environment: Using default local SQLite store")
        
        for var in self.RECOMMENDED_ENV_VARS:
            if os.environ.get(var):
                self.log_pass(f"Environment: {var} is set")
            else:
                self.log_warn(f"Environment: {var} is not set (recommended)")
        
        return all_required
    
    def check_dll_signatures(self) -> bool:
        """Require a trusted Ed25519 signer and matching hashes for both DLLs."""
        from cryptography.hazmat.primitives import serialization
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        dlls = [
            ('libsodium.dll', 'libsodium.dll.sig', 'libsodium.dll.hashes', 'libsodium.dll.pub'),
            ('oqs.dll', 'oqs.dll.sig', 'oqs.dll.hashes', 'oqs.dll.pub'),
        ]
        all_verified = True

        for dll, sig_file, hash_file, pub_file in dlls:
            dll_p = Path(dll)
            if not dll_p.exists():
                self.log_error(f"DLL missing: {dll}")
                all_verified = False
                continue
            try:
                dll_bytes = dll_p.read_bytes()
            except Exception as e:
                self.log_error(f"DLL unreadable {dll}: {e}")
                all_verified = False
                continue
            # Hashes
            hp = Path(hash_file)
            if hp.exists():
                try:
                    expected = json.loads(hp.read_text(encoding='utf-8'))
                    if (
                        not hmac.compare_digest(hashlib.sha512(dll_bytes).hexdigest(), str(expected.get("sha512", "")))
                        or not hmac.compare_digest(hashlib.sha3_512(dll_bytes).hexdigest(), str(expected.get("sha3_512", "")))
                    ):
                        self.log_error(f"Hash mismatch (tamper?): {dll}")
                        all_verified = False
                        continue
                except Exception as e:
                    self.log_error(f"Hash verify error {dll}: {e}")
                    all_verified = False
                    continue
            else:
                self.log_error(f"Hash metadata missing: {hash_file}")
                all_verified = False
                continue
            # Ed25519
            sp, pp = Path(sig_file), Path(pub_file)
            if not sp.exists() or not pp.exists():
                self.log_error(f"Signature/pubkey missing: {sig_file} / {pub_file}")
                all_verified = False
                continue
            try:
                pub_bytes = pp.read_bytes()
                pinned_dll_fp = os.environ.get("P2P_DLL_SIGNER_SHA384", "").strip().lower()
                if not hmac.compare_digest(hashlib.sha3_384(pub_bytes).hexdigest(), pinned_dll_fp):
                    raise ValueError("DLL signer public key does not match P2P_DLL_SIGNER_SHA384 pin")
                pub_key = serialization.load_pem_public_key(pub_bytes)
                if not isinstance(pub_key, Ed25519PublicKey):
                    raise ValueError("Invalid DLL signing algorithm")
                pub_key.verify(sp.read_bytes(), dll_bytes)
                self.log_pass(f"Verified signature+hashes: {dll}")
            except InvalidSignature:
                self.log_error(f"INVALID signature (tamper?): {dll}")
                all_verified = False
            except Exception as e:
                self.log_error(f"Signature verify error {dll}: {e}")
                all_verified = False

        return all_verified
    
    def compute_file_hashes(self) -> dict:
        """Compute SHA-384 hashes of critical files."""
        hashes = {}
        critical_files = ['libsodium.dll', 'oqs.dll', 'secure_p2p.py', 'pqc_algorithms.py', 'rust_data_plane/src/main.rs', 'tor_transport/src/main.rs']
        
        for filename in critical_files:
            p = ROOT / filename if (ROOT / filename).exists() else Path(filename)
            if p.exists():
                with open(p, 'rb') as f:
                    file_hash = hashlib.sha384(f.read()).hexdigest()
                hashes[filename] = file_hash
                print(f"   {filename}: {file_hash[:32]}...")
        
        return hashes

    def check_native_binaries_and_manifest(self) -> bool:
        """Require approved release bytes and a successful hardware signing challenge."""
        ok = True
        manifest_path = ROOT / 'critical_modules.hashes'
        if not manifest_path.exists():
            self.log_error("Missing critical_modules.hashes")
            return False
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields)
            required = {"scripts/deploy_production.py", "secure_transmit_2027.py", "rust_data_plane/src/main.rs",
                        "tor_transport/src/main.rs", "dependency_security_verifier.py", "ts_runtime.py",
                        "rust_data_plane/src/auth.rs", "rust_data_plane/src/policy.rs",
                        "rust_data_plane/src/hardware_enclave.rs", "production_gate.py",
                        "trust_anchor.py", "rust_data_plane/src/x509.rs", "boot_config_trust.py",
                        "config.py", "utils/config_manager.py", "scripts/sign_boot_config.py"}
            required.update({
                "network/session_manager.py", "session_shutdown.py", "utils/error_handler.py",
                "secure_p2p_core/utils/error_handler.py", "file_transfer.py", "secure_file_sharing.py",
                "entropy_manager.py", "triple_hybrid_kem.py", "pqc_algorithms.py",
                "protocol_manager.py", "operational_security.py", "scripts/hardware_tamper_monitor.py",
                "ca_services.py", "dep_impl.py", "cryptographic_errors.py",
                "air_gapped_operation.py", "hybrid_kex_legacy.py",
            })
            required.update({"secure_p2p.py", "platform_hsm_interface.py", "liboqs_wrapper.py", "scripts/start_station.ps1",
                             "scripts/witnessed_key_ceremony.py", "launch_native_terminals.bat",
                             "launch_tactical_terminals.bat", "launch_two_terminals.bat",
                             "launch_two_terminals_ipv6.bat"})
            required.update(f"rust_data_plane/src/{module}.rs" for module in (
                "ratchet", "frame", "aead", "stream_transport", "pacing", "kem", "handshake",
                "memlock", "keystore", "fragment", "doc_transfer", "tpm_nv",
            ))
            required.update({"tor_transport/Cargo.toml", "tor_transport/Cargo.lock", "tor_transport/deny.toml"})
            required.update({
                "scripts/package_cmt_laboratory_submittal.py", "scripts/verify_ato_deployment_package.py",
                "scripts/deploy_canary_pilot.py", "cato_continuous_monitoring_engine.py",
            })
            required.update({"rust_data_plane/build.rs", "rust_data_plane/Cargo.toml", "rust_data_plane/Cargo.lock"})
            required.update(f"{prefix}_{station}.bat"
                            for prefix in ("start_native_terminal", "start_tactical", "start_terminal")
                            for station in ("alpha", "bravo"))
            # Cargo path patches lack registry checksums. Cover the full local
            # source tree, including any unexpected build scripts.
            vendor = ROOT / "tor_transport/vendor"
            if vendor.is_symlink() or not vendor.is_dir():
                self.log_error("Missing or redirected bridge dependencies")
                return False
            for item in vendor.rglob("*"):
                if item.is_symlink():
                    self.log_error("Redirected bridge dependency")
                    return False
                if item.is_file():
                    required.add(item.relative_to(ROOT).as_posix())
            if not isinstance(manifest, dict) or not required.issubset(manifest):
                self.log_error("Critical source manifest is incomplete")
                return False
            for rel, spec in manifest.items():
                fp = ROOT / rel
                if not fp.resolve().is_relative_to(ROOT) or fp.is_symlink() or not fp.is_file():
                    self.log_error(f"Critical module missing: {rel}")
                    ok = False
                    continue
                raw = fp.read_bytes()
                # Git checks out source text with platform-specific line endings.
                # Executables below always require exact byte-for-byte pins.
                if fp.suffix in {".py", ".rs", ".bat", ".ps1", ".toml", ".lock"}:
                    raw = raw.replace(b"\r\n", b"\n")
                matched = (
                    len(raw) == spec.get("size_bytes")
                    and hashlib.sha512(raw).hexdigest() == spec.get("sha512")
                    and hashlib.sha3_512(raw).hexdigest() == spec.get("sha3_512")
                )
                if matched and rel == "tor_transport/Cargo.lock" and not _bridge_lock_permitted(raw):
                    self.log_error("Tor lockfile invalid or blocked by RUSTSEC-2023-0071")
                    ok = False
                    continue
                if not matched:
                    self.log_error(f"Critical module hash mismatch: {rel}")
                    ok = False
                else:
                    self.log_pass(f"Manifest verified: {rel}")
        except (OSError, ValueError, AttributeError, RuntimeError):
            self.log_error("Failed verifying critical_modules.hashes")
            return False

        exe = '.exe' if sys.platform == 'win32' else ''
        rust_bin = ROOT / 'rust_data_plane' / 'target' / 'release' / f'secure-transmit{exe}'
        tor_bin = ROOT / 'tor_transport' / 'target' / 'release' / f'secure-transmit-tor{exe}'
        if not ok:
            return False
        try:
            for binary, pin in ((rust_bin, "P2P_NATIVE_SHA384"), (tor_bin, "P2P_TOR_BRIDGE_SHA384")):
                if not _pinned_binary(binary, pin):
                    self.log_error(f"Missing or mismatched release binary pin {pin}")
                    return False
            public = Path(os.environ.get("P2P_HSM_PUBLIC_KEY_FILE", ""))
            if not public.is_absolute() or public.is_symlink() or not public.is_file():
                self.log_error("Missing enrolled P2P_HSM_PUBLIC_KEY_FILE")
                return False
            res = subprocess.run(  # nosec: B603
                [str(rust_bin), "production-check", "--production", "--strict-hardware",
                 "--tor-bridge-bin", str(tor_bin), "--auth-pk-file", str(public)],
                capture_output=True, text=True, timeout=60, check=True,
            )
            evidence = json.loads(res.stdout, object_pairs_hook=_unique_fields)
            checks = (
                "production_env", "no_lab_surfaces", "crypto_selftest", "memlock_supported",
                "os_hardening_dumps_suppressed", "tpm2_present", "pkcs11_token_present",
                "pkcs11_signing_verified", "tor_bridge_present", "tor_bridge_verified",
            )
            if (not isinstance(evidence, dict) or any(evidence.get(key) is not True for key in checks)
                    or evidence.get("accredited_government_ato") is not False):
                self.log_error("Native strict hardware evidence incomplete")
                return False
        except (OSError, ValueError, subprocess.SubprocessError):
            self.log_error("Native strict hardware validation failed")
            return False
        self.log_pass("Native strict hardware and enrolled signing checks passed")
        return True

    def setup_production_config(self) -> bool:
        """Recheck the pinned boot bundle before installing its verified bytes."""
        try:
            from boot_config_trust import check_counter, verify_boot_config
            bundle = verify_boot_config("config_production.json", require_detached=True)
            check_counter(bundle)
        except Exception:
            self.log_error("Pinned ML-DSA-87 configuration or counter verification failed")
            return False

        if self.check_only or not self.local_checks_complete:
            self._verified_config = bundle
            self.log_pass("Verified pinned ML-DSA-87 configuration and counter")
            return True

        if self.errors or self.pending_cases != [] or bundle != self._verified_config:
            self.log_error("Configuration installation requires unchanged verified inputs")
            return False

        # Stage on the destination volume. Publish the signed content last.
        # A crash between replacements must leave either a valid pair or a
        # signature mismatch that the production boot loader refuses.
        try:
            files = {
                "config.json.mldsa87.pub": bundle.public,
                "config.json.mldsa87.sig": bundle.signature,
                "config.json": bundle.raw,
            }
            if any(os.path.lexists(name) and (Path(name).is_symlink() or not Path(name).is_file())
                   for name in files):
                raise ValueError("Unsafe configuration destination")
            with tempfile.TemporaryDirectory(dir=".") as temp:
                staging = Path(temp)
                for name, data in files.items():
                    with (staging / name).open("xb") as output:
                        output.write(data)
                        output.flush()
                        os.fsync(output.fileno())
                if Path("config.json").exists():
                    backup = Path(tempfile.mkdtemp(prefix="config_backup_", dir="."))
                    for name in files:
                        if Path(name).exists():
                            (backup / name).write_bytes(Path(name).read_bytes())
                for name in files:
                    os.replace(staging / name, name)
            if verify_boot_config("config.json", require_detached=True) != bundle:
                raise ValueError("Installed bundle mismatch")
        except Exception:
            self.log_error("Configuration installation failed. Verify the complete bundle before startup")
            return False
        self.log_pass("Installed and verified pinned ML-DSA-87 configuration")
        return True

    def run_security_validator(self) -> bool:
        """Run the security validator script."""
        if not Path('security_validator.py').exists():
            self.log_error("security_validator.py not found")
            return False
        
        try:
            cmd = [sys.executable, 'security_validator.py', '--strict', '--config', 'config_production.json']
            # AUDITED (B603): list-form argv (shell=False by default), zero shell=True repo-wide (verified)
            result = subprocess.run(  # nosec: B603
                cmd,
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode == 0:
                self.log_pass("Security validation passed")
                return True
            else:
                self.log_error("Security validation failed")
                return False
        except subprocess.TimeoutExpired:
            self.log_error("Security validation timed out")
            return False
        except Exception as e:
            self.log_error(f"Security validation error: {e}")
            return False
    
    def check_dependencies(self) -> bool:
        """Verify all Python dependencies are installed."""
        required_packages = [
            'cryptography',
            'psutil',
            'Crypto',
            'yaml',
        ]
        
        all_installed = True
        for package in required_packages:
            try:
                __import__(package)
                self.log_pass(f"Package: {package}")
            except ImportError:
                self.log_error(f"Package missing: {package}")
                all_installed = False
        
        return all_installed
    
    def generate_deployment_report(self) -> dict:
        """Generate deployment readiness report."""
        report = {
            'timestamp': datetime.now().isoformat(),
            'system': {
                'python_version': f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
                'platform': sys.platform,
            },
            'checks': {
                'passed': len(self.passed),
                'warnings': len(self.warnings),
                'errors': len(self.errors),
            },
            'passed_items': self.passed,
            'warnings': self.warnings,
            'errors': self.errors,
            'acceptance_pending': self.pending_cases,
            'local_checks_complete': self.local_checks_complete,
            'ready_for_production': self.local_checks_complete and self.pending_cases == [] and not self.errors,
            'release_authorized': False,
            'accredited_government_ato': False,
        }
        
        return report
    
    def deploy(self) -> bool:
        """Run full deployment preparation."""
        print("=" * 60)
        print("MILITARY P2P PRODUCTION DEPLOYMENT")
        print(f"Mode: {'CHECK ONLY' if self.check_only else 'FULL DEPLOYMENT'}")
        print("=" * 60)
        print()
        
        self.local_checks_complete = False
        self._verified_config = None
        if self.report_out and os.path.lexists(self.report_out):
            raise FileExistsError("Use a new deployment report path")
        if self.check_acceptance() and not self.errors:
            if Path.cwd().resolve() != ROOT:
                self.log_error("Run deployment checks from the repository root")
            else:
                for check in (self.check_python_version, self.check_required_files,
                              self.check_environment_variables, self.check_dll_signatures,
                              self.check_dependencies, self.setup_production_config,
                              self.run_security_validator, self.check_native_binaries_and_manifest):
                    try:
                        passed = check()
                    except Exception:
                        self.log_error("Local deployment check could not complete")
                        break
                    if passed is not True or self.errors:
                        if not self.errors:
                            self.log_error("Required deployment check did not pass")
                        break
                else:
                    self.compute_file_hashes()
                    self.local_checks_complete = True
                    if not self.check_only and self.setup_production_config() is not True:
                        self.log_error("Configuration installation failed")
        
        # Generate report
        report = self.generate_deployment_report()

        if self.report_out:
            report_file = self.report_out
            Path(report_file).parent.mkdir(parents=True, exist_ok=True)
            with open(report_file, 'x', encoding='utf-8') as f:
                json.dump(report, f, indent=2)
            print(f"Report saved to: {report_file}")
            print()
        elif not self.check_only and self.local_checks_complete:
            report_file = f"deployment_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(report_file, 'x', encoding='utf-8') as f:
                json.dump(report, f, indent=2)
            print(f"Report saved to: {report_file}")
            print()
        
        # Summary
        print("=" * 60)
        print("DEPLOYMENT SUMMARY")
        print("=" * 60)
        print(f"Passed:   {len(self.passed)}")
        print(f"Warnings: {len(self.warnings)}")
        print(f"Errors:   {len(self.errors)}")
        print()
        
        if report["ready_for_production"]:
            print("PASS Deployment checks complete. Separate release authorization required.")
            return True
        else:
            print("FAIL NOT READY - Fix errors before deployment")
            return False


def main():
    parser = argparse.ArgumentParser(description='Production Deployment Script')
    parser.add_argument('--check-only', action='store_true',
                        help='Only check readiness, do not modify files')
    parser.add_argument('--generate-keys', action='store_true',
                        help='Generate new signing keys')
    parser.add_argument('--report-out', default=None,
                        help='Optional JSON path for saving the deployment readiness report')
    args = parser.parse_args()
    
    deployer = ProductionDeployer(check_only=args.check_only, report_out=args.report_out)
    try:
        success = deployer.deploy()
    except OSError:
        parser.error("Deployment or report I/O failed. Verify the output location and use a new report path.")
    
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()

