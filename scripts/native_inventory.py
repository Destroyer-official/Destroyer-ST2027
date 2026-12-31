"""Shared release inventory checks. Run before reading manifest-selected files."""

import hashlib
import hmac
import json
import os
import stat
from pathlib import Path, PureWindowsPath

# Keep a baseline independent of both the manifest and the current directory
# listing so removing a source file and its record together is detectable.
_MODULES = [
    "acd",
    "aead",
    "attest",
    "auth",
    "bin/verify_binaries",
    "blinded_cds",
    "chaff",
    "chameleon",
    "cookie",
    "cot",
    "ct",
    "diode",
    "doc_transfer",
    "dtn_bundle",
    "fec",
    "ffi",
    "formal_proofs",
    "fragment",
    "frame",
    "fso_transceiver",
    "group_ratchet",
    "handshake",
    "hardware_enclave",
    "kem",
    "kex_auth",
    "kex_combiner",
    "keystore",
    "lib",
    "main",
    "memlock",
    "memory_guard",
    "mixnet",
    "mmhs",
    "nc3",
    "nc3_mpc",
    "net",
    "nostd_microcore",
    "os_hardening",
    "pacing",
    "pad",
    "pipeline",
    "pir",
    "pir_byzantine",
    "pki",
    "policy",
    "pq_zkp",
    "ptt",
    "purge",
    "ratchet",
    "replay",
    "sdr_dsss",
    "session",
    "shaper",
    "stream_transport",
    "tpm_nv",
    "x509",
    "zero_trust",
]


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest field")
        result[key] = value
    return result


def _mode(path: Path) -> int:
    info = path.lstat()
    if (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("redirected source path")
    return info.st_mode


def verify_dll(root: Path, name: str, *, require_pin: bool) -> dict:
    """Bind every check to one in-memory copy of the project DLL."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if name not in ("oqs.dll", "libsodium.dll") or not stat.S_ISDIR(_mode(root)):
        raise ValueError("invalid DLL inventory")

    def read(suffix):
        path = root / (name + suffix)
        if not stat.S_ISREG(_mode(path)):
            raise ValueError("invalid DLL input")
        return path.read_bytes()

    data = read("")
    manifest = json.loads(read(".hashes"), object_pairs_hook=_unique)
    hashes = dict(size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
                  sha512=hashlib.sha512(data).hexdigest(), sha3_512=hashlib.sha3_512(data).hexdigest())
    if (not data or not isinstance(manifest, dict) or type(manifest.get("size")) is not int
            or manifest["size"] != len(data)
            or any(manifest.get(k) != hashes[k] for k in ("sha512", "sha3_512"))):
        raise ValueError("DLL inventory mismatch")

    public = read(".pub")
    pin = os.environ.get("P2P_DLL_SIGNER_SHA384")
    # Preserve deployment's existing SHA3-384 fingerprint over the PEM bytes.
    if require_pin or pin is not None:
        if not hmac.compare_digest(hashlib.sha3_384(public).hexdigest(), (pin or "").strip().lower()):
            raise ValueError("DLL signer pin mismatch")
    key = serialization.load_pem_public_key(public)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("invalid DLL signing algorithm")
    try:
        key.verify(read(".sig"), data)
    except InvalidSignature as exc:
        raise ValueError("invalid DLL signature") from exc
    return dict(hashes=hashes, signature_verified=True, manifest_matched=True,
                signer_pin_verified=pin is not None, status="PASS")


def _files(directory: Path):
    if not stat.S_ISDIR(_mode(directory)):
        raise ValueError("missing source directory")
    for path in directory.iterdir():
        mode = _mode(path)
        if stat.S_ISDIR(mode):
            yield from _files(path)
        elif stat.S_ISREG(mode):
            yield path
        else:
            raise ValueError("unsupported source file")


ACCEPTANCE_INPUTS = (
    "docs/stage9/current.csv",
    "scripts/native_inventory.py",
    "scripts/deploy_production.py",
    "scripts/verify_stage9.py",
    "scripts/verify_stage9_current.py",
    "scripts/verify_v09_candidate.py",
    "scripts/compare_native_builds.py",
    "scripts/native_release.py",
    "verify_deployment.py",
)


def verify_acceptance_inputs(root: Path) -> None:
    """Check the acceptance register and verifier sources before importing them."""
    records = read_inventory(root)
    for name in ACCEPTANCE_INPUTS:
        data = (root / name).read_bytes().replace(b"\r\n", b"\n")
        record = records[name]
        if (not data or len(data) != record["size_bytes"]
                or hashlib.sha512(data).hexdigest() != record.get("sha512")
                or hashlib.sha3_512(data).hexdigest() != record.get("sha3_512")):
            raise ValueError("Acceptance input differs from the source inventory")


def read_inventory(root: Path) -> dict:
    path = root / "critical_modules.hashes"
    if not stat.S_ISREG(_mode(path)):
        raise ValueError("invalid manifest")
    records = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    if not isinstance(records, dict) or not records:
        raise ValueError("invalid manifest structure")
    required = {f"rust_data_plane/src/{name}.rs" for name in _MODULES}
    required.update(ACCEPTANCE_INPUTS)
    required.update(
        {
            "scripts/native_inventory.py",
            "scripts/deploy_production.py",
            "scripts/verify_reproducible_build.py",
            "scripts/audit_pins.py",
            "scripts/generate_production_sbom.py",
            "report_trust.py",
            "certs/audit_signer.mldsa87.pub",
            "requirements.txt",
            "requirements-test.txt",
            "rust_data_plane/build.rs",
            "tor_transport/src/main.rs",
            "tor_transport/deny.toml",
        }
    )
    for crate in ("rust_data_plane", "tor_transport"):
        base = root / crate
        if not stat.S_ISDIR(_mode(base)):
            raise ValueError("invalid crate directory")
        required.update({f"{crate}/Cargo.toml", f"{crate}/Cargo.lock"})
        if os.path.lexists(base / "build.rs"):
            required.add(f"{crate}/build.rs")
        for folder in ("src", "vendor") if crate == "tor_transport" else ("src",):
            required.update(
                p.relative_to(root).as_posix() for p in _files(base / folder)
            )
    if not required.issubset(records):
        raise ValueError("incomplete native source manifest")
    for name, spec in records.items():
        parts = name.split("/")
        if (
            not isinstance(spec, dict)
            or type(spec.get("size_bytes")) is not int
            or PureWindowsPath(name).anchor
            or "\\" in name
            or ":" in name
            or any(part in ("", ".", "..") for part in parts)
        ):
            raise ValueError("invalid manifest entry")
        current = root
        for part in parts:
            current = current / part
            mode = _mode(current)
        if not stat.S_ISREG(mode):
            raise ValueError("manifest entry is not a file")
    return records
