#!/usr/bin/env python3
"""
Signed Reproducible Build Verification Script
=============================================
Checks local DLL signatures, source digests, advisories and signed inventories.
This does not independently rebuild binaries or establish accreditation.
"""

import os
import sys
import tempfile
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# Set project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def hash_file(filepath: Path) -> dict:
    """Computes SHA-256, SHA-512, and SHA3-512 for a given file."""
    with open(filepath, "rb") as f:
        data = f.read()
    return {
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "sha3_512": hashlib.sha3_512(data).hexdigest(),
    }


def _publish(path, payload):
    """Replace one complete file without truncating an existing file in place."""
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        staged = Path(handle.name)
        try:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        except BaseException:
            handle.close()
            staged.unlink(missing_ok=True)
            raise
    try:
        os.replace(staged, path)
    finally:
        staged.unlink(missing_ok=True)


def _verify_ci_inventory(directory, verifier):
    """Check the exact archived bytes without trusting the CI key for release."""
    names = ("cyclonedx_sbom.json", "spdx_sbom.json", "cbom.json")
    expected = {name + suffix for name in names
                for suffix in ("", ".mldsa87.pub", ".mldsa87.sig")}
    if directory.is_symlink() or {p.name for p in directory.iterdir()} != expected:
        raise ValueError("Unexpected inventory bundle")
    blobs = {}
    for name in sorted(expected):
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Invalid inventory file")
        blobs[name] = path.read_bytes()
    public = blobs[names[0] + ".mldsa87.pub"]
    for name in names:
        if (not blobs[name] or not public or blobs[name + ".mldsa87.pub"] != public
                or verifier.verify(public, blobs[name], blobs[name + ".mldsa87.sig"]) is not True):
            raise ValueError("CI inventory signature mismatch")
    return {"key_scope": "ephemeral_ci", "release_authorized": False,
            "sha256": {k: hashlib.sha256(v).hexdigest() for k, v in blobs.items()}}


def run_reproducible_build_verification(output_dir: Optional[Path] = None, *, ci_inventory=None):
    print("=" * 78)
    print("REPRODUCIBLE BUILD & SUPPLY CHAIN INTEGRITY VERIFICATION (SLSA-ALIGNED)")
    print("=" * 78)

    sbom_dir = PROJECT_ROOT / "compliance_reports"
    reports_dir = Path(output_dir) if output_dir is not None else sbom_dir
    reports_dir.mkdir(parents=True, exist_ok=True)

    results = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "verification_standard": "Local artifact and inventory consistency checks",
        "release_authorized": False,
        "independent_rebuild_verified": False,
        "binaries": {},
        "core_modules": {},
        "sbom_status": {},
        "overall_status": "PENDING"
    }

    all_passed = True
    # Invalidate a previous run before any verifier or provider can fail.
    receipt = reports_dir / "signed_reproducible_build_receipt.json"
    detached = receipt.with_suffix(".json.sig")
    if receipt.is_symlink() or detached.is_symlink():
        return 1
    _publish(receipt, json.dumps(results, indent=2).encode("utf-8"))
    detached.unlink(missing_ok=True)

    # 1. Verify Native DLL Cryptographic Boundaries
    dll_targets = ["oqs.dll", "libsodium.dll"]
    print("\n[*] Validating Native Cryptographic Binaries (oqs.dll, libsodium.dll)...")
    from production_gate import is_production
    from scripts.native_inventory import verify_dll
    for dll_name in dll_targets:
        try:
            entry = verify_dll(PROJECT_ROOT, dll_name, require_pin=is_production())
        except (OSError, ValueError, TypeError, ImportError):
            all_passed = False
            entry = {"status": "FAIL", "signer_pin_verified": False}
        results["binaries"][dll_name] = entry
        print(f"  {dll_name}: {entry['status']}")

    # 2. Verify Core Python Source Modules
    print("\n[*] Auditing Core Defense Python Module Integrity...")
    critical_modules = [
        "platform_hsm_interface.py",
        "cnsa2_policy_engine.py",
        "audit_logging_system.py",
        "pqc_algorithms.py",
        "metadata_resistance.py",
        "network_adversary_resistance.py",
        "secure_p2p.py"
    ]
    merkle_hasher = hashlib.sha512()
    for mod_name in critical_modules:
        mod_path = PROJECT_ROOT / mod_name
        if not mod_path.exists():
            print(f"  [-] FAIL: Missing core module {mod_name}")
            all_passed = False
            continue
        mod_hashes = hash_file(mod_path)
        merkle_hasher.update(mod_hashes["sha3_512"].encode('utf-8'))
        results["core_modules"][mod_name] = {
            "size_bytes": mod_hashes["size_bytes"],
            "sha3_512": mod_hashes["sha3_512"]
        }
        print(f"  [+] {mod_name:<32}: SHA3-512: {mod_hashes['sha3_512'][:16]}... ({mod_hashes['size_bytes']} B)")

    source_tree_merkle_root = merkle_hasher.hexdigest()
    results["source_tree_merkle_root"] = source_tree_merkle_root
    print(f"\n  [=] Core Modules Merkle Root: {source_tree_merkle_root[:24]}...")

    # Use the same native inventory as the deployment preflight.
    print("\n[*] Checking release source inventory and digests...")
    manifest_path = PROJECT_ROOT / "critical_modules.hashes"
    if not manifest_path.exists():
        print(f"  [-] FAIL: Missing hash manifest {manifest_path.name}")
        all_passed = False
    else:
        try:
            from scripts.native_inventory import read_inventory
            expected = read_inventory(PROJECT_ROOT)
            gate_passed = True
            results["critical_modules_manifest"] = {}
            for name, exp in expected.items():
                fpath = PROJECT_ROOT / name
                if not fpath.exists():
                    print(f"  [-] FAIL: Missing critical file {name}")
                    gate_passed = False
                    all_passed = False
                    continue
                actual = hash_file(fpath)
                match = (
                    actual["sha512"] == exp["sha512"] and
                    actual["sha3_512"] == exp["sha3_512"] and
                    actual["size_bytes"] == exp["size_bytes"]
                )
                if not match and fpath.suffix in (".rs", ".py", ".md", ".json", ".txt", ".bat", ".ps1", ".toml", ".lock", ".csv"):
                    raw = fpath.read_bytes()
                    raw_lf = raw.replace(b"\r\n", b"\n")
                    raw_crlf = raw_lf.replace(b"\n", b"\r\n")
                    for cand in (raw_lf, raw_crlf):
                        if (hashlib.sha512(cand).hexdigest() == exp["sha512"] and
                            hashlib.sha3_512(cand).hexdigest() == exp["sha3_512"] and
                            len(cand) == exp["size_bytes"]):
                            match = True
                            actual = {
                                "size_bytes": len(cand),
                                "sha512": exp["sha512"],
                                "sha3_512": exp["sha3_512"],
                            }
                            break
                results["critical_modules_manifest"][name] = {
                    "expected_sha3_512": exp["sha3_512"],
                    "actual_sha3_512": actual["sha3_512"],
                    "matched": match
                }
                status = "MATCH" if match else "DRIFT"
                if not match:
                    gate_passed = False
                    all_passed = False
                print(f"  [{'+' if match else '-'}] {name}: {status} (sha3_512={actual['sha3_512'][:16]}...)")
            if gate_passed:
                print("  [+] All critical modules match manifest")
                # Version 2 covers nested binaries, vendor sources and the
                # same canonical source bytes as the manifest checks.
                names = sorted(set(expected) | set(critical_modules) | {"config/production.toml"})
                digest = hashlib.sha3_512()
                for name in names:
                    if name in expected:
                        value = results["critical_modules_manifest"][name]["actual_sha3_512"]
                    else:
                        value = hash_file(PROJECT_ROOT / name)["sha3_512"]
                    digest.update(f"{name}:{value}".encode("utf-8"))
                results["full_source_merkle_root"] = digest.hexdigest()
                results["full_source_file_count"] = len(names)
                results["full_source_inventory_version"] = 2
                results["full_source_scope_description"] = (
                    "Critical manifest, core Python modules and production configuration"
                )
        except Exception as e:
            print(f"  [-] FAIL: Manifest verification error: {e}")
            all_passed = False

    try:
        if not all_passed:
            raise ValueError("provider or inventory checks failed")
        from scripts.audit_pins import require_clean_mirror
        results["offline_advisory_pins_checked"] = require_clean_mirror()
    except Exception:
        results["offline_advisory_pins_checked"] = 0
        print("  [-] FAIL: signed offline advisory check failed")
        all_passed = False

    # 3. Verify SBOM Artifacts and Signatures
    print("\n[*] Verifying Software Bill of Materials (SBOM) Artifacts & Signatures...")
    cdx_path = sbom_dir / "cyclonedx_sbom.json"
    spdx_path = sbom_dir / "spdx_sbom.json"
    anchor_pub_path = PROJECT_ROOT / "certs" / "sbom_mldsa87_signer.pub"

    cdx_valid = cdx_path.exists() and cdx_path.stat().st_size > 0
    spdx_valid = spdx_path.exists() and spdx_path.stat().st_size > 0
    cdx_sig_valid = False
    spdx_sig_valid = False

    if all_passed and cdx_valid and spdx_valid and anchor_pub_path.exists():
        try:
            from liboqs_wrapper import LibOQS_MLDSA_87
            verifier = LibOQS_MLDSA_87()
            anchor_pk = anchor_pub_path.read_bytes()

            cdx_sig_path = cdx_path.with_suffix(cdx_path.suffix + ".mldsa87.sig")
            if cdx_sig_path.exists():
                cdx_bytes = cdx_path.read_bytes()
                sig_bytes = cdx_sig_path.read_bytes()
                cdx_sig_valid = verifier.verify(anchor_pk, cdx_bytes, sig_bytes)
                if not cdx_sig_valid:
                    if b"\r\n" in cdx_bytes:
                        cdx_sig_valid = verifier.verify(anchor_pk, cdx_bytes.replace(b"\r\n", b"\n"), sig_bytes)
                    else:
                        cdx_sig_valid = verifier.verify(anchor_pk, cdx_bytes.replace(b"\n", b"\r\n"), sig_bytes)

            spdx_sig_path = spdx_path.with_suffix(spdx_path.suffix + ".mldsa87.sig")
            if spdx_sig_path.exists():
                spdx_bytes = spdx_path.read_bytes()
                sig_bytes = spdx_sig_path.read_bytes()
                spdx_sig_valid = verifier.verify(anchor_pk, spdx_bytes, sig_bytes)
                if not spdx_sig_valid:
                    if b"\r\n" in spdx_bytes:
                        spdx_sig_valid = verifier.verify(anchor_pk, spdx_bytes.replace(b"\r\n", b"\n"), sig_bytes)
                    else:
                        spdx_sig_valid = verifier.verify(anchor_pk, spdx_bytes.replace(b"\n", b"\r\n"), sig_bytes)
        except Exception as e:
            print(f"  [-] SBOM signature verification error: {e}")

    results["sbom_status"] = {
        "cyclonedx_v1_5_present": cdx_valid,
        "cyclonedx_path": str(cdx_path.relative_to(PROJECT_ROOT)) if cdx_valid else None,
        "cyclonedx_mldsa87_signature_verified": cdx_sig_valid,
        "spdx_v2_3_present": spdx_valid,
        "spdx_path": str(spdx_path.relative_to(PROJECT_ROOT)) if spdx_valid else None,
        "spdx_mldsa87_signature_verified": spdx_sig_valid,
        "anchor_public_key_present": anchor_pub_path.is_file(),
        "trusted_anchor_verified": cdx_sig_valid is True and spdx_sig_valid is True,
    }
    print(f"  [+] CycloneDX v1.5 SBOM: {'PRESENT' if cdx_valid else 'MISSING'} (Sig: {'VALID' if cdx_sig_valid else 'FAIL'})")
    print(f"  [+] SPDX v2.3 SBOM:      {'PRESENT' if spdx_valid else 'MISSING'} (Sig: {'VALID' if spdx_sig_valid else 'FAIL'})")

    if not (cdx_valid and spdx_valid and cdx_sig_valid and spdx_sig_valid):
        all_passed = False

    if ci_inventory is not None and all_passed:
        try:
            if is_production():
                raise ValueError("Evaluation inventory refused in production")
            results["ci_inventory"] = _verify_ci_inventory(Path(ci_inventory), verifier)
        except Exception:
            print("CI inventory validation failed")
            all_passed = False
    return _write_receipt(reports_dir, results, all_passed, anchor_pub_path)


def _write_receipt(reports_dir, results, passed, anchor):
    """Report signature status independently of the source and SBOM checks."""
    receipt = reports_dir / "signed_reproducible_build_receipt.json"
    detached = receipt.with_suffix(".json.sig")
    key = PROJECT_ROOT / "certs" / "sbom_mldsa87_signer.sk"
    if receipt.is_symlink() or detached.is_symlink():
        print("Receipt output cannot be a symbolic link")
        return 1
    detached.unlink(missing_ok=True)
    results["overall_status"] = "FAIL"
    results["receipt_signature_status"] = "not_attempted"
    if passed:
        try:
            from production_gate import is_production
            if is_production():
                # This local utility cannot establish hardware signer custody.
                results["receipt_signature_status"] = "external_signing_required"
            elif not key.exists():
                results["receipt_signature_status"] = "unsigned"
                results["overall_status"] = "PASS"
            else:
                from liboqs_wrapper import LibOQS_MLDSA_87
                if key.is_symlink() or not key.is_file() or not anchor.is_file():
                    raise ValueError("invalid local signing inputs")
                signer = LibOQS_MLDSA_87()
                candidate = dict(results, overall_status="PASS", receipt_signature_status="verified")
                payload = json.dumps(candidate, indent=2).encode("utf-8")
                signature = signer.sign(key.read_bytes(), payload)
                if signer.verify(anchor.read_bytes(), payload, signature) is not True:
                    raise ValueError("signature rejected")
                _publish(detached, signature)
                results.update(candidate)
        except Exception:
            detached.unlink(missing_ok=True)
            results["receipt_signature_status"] = "failed"
            results["overall_status"] = "FAIL"
    _publish(receipt, json.dumps(results, indent=2).encode("utf-8"))
    print("Build checks", results["overall_status"], "receipt signature", results["receipt_signature_status"])
    return 0 if results["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(run_reproducible_build_verification())
