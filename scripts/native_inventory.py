"""Shared release inventory checks. Run before reading manifest-selected files."""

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


def read_inventory(root: Path) -> dict:
    path = root / "critical_modules.hashes"
    if not stat.S_ISREG(_mode(path)):
        raise ValueError("invalid manifest")
    records = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    if not isinstance(records, dict) or not records:
        raise ValueError("invalid manifest structure")
    required = {f"rust_data_plane/src/{name}.rs" for name in _MODULES}
    required.update(
        {
            "scripts/native_inventory.py",
            "scripts/deploy_production.py",
            "scripts/verify_reproducible_build.py",
            "scripts/audit_pins.py",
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
