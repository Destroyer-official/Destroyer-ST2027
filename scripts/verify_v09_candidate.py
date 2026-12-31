"""Offline V09 evidence check for a retained unsigned Linux package."""
import argparse
import json
from pathlib import Path

from scripts import native_release as release

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/stage9/linux-candidate.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(directory, evidence, root=ROOT):
    require(directory.is_dir() and not directory.is_symlink(), "Expected a package directory")
    expected = {*release.PRODUCTS, release.ARCHIVE, "native-build.json",
                "cyclonedx_sbom.json", "spdx_sbom.json", "v09.json"}
    require({p.name for p in directory.iterdir()} == expected, "Unexpected candidate file set")
    hashes = {name: release.digest(directory / name) for name in expected}
    require(hashes == evidence["candidate_sha256"], "Candidate bytes changed")
    for name, digest in evidence["source_sha256"].items():
        path = root / name
        require(path.resolve().is_relative_to(root.resolve()), "Invalid source path")
        require(release.digest(path) == digest, f"Source changed: {name}")
    receipt = json.loads((directory / "v09.json").read_bytes())
    record = json.loads((directory / "native-build.json").read_bytes())
    require(receipt["signed"] is False, "Expected the unsigned comparison report")
    require(receipt["sha256"] == {k: v for k, v in hashes.items() if k != "v09.json"},
            "Receipt file list or checksums differ")
    require(record["revision"] == receipt["revision"] == evidence["snapshot_revision"],
            "Revision mismatch")
    require(record["target"] == receipt["target"] == "x86_64-unknown-linux-gnu"
            and record["profile"] == "release", "Unexpected target or profile")
    require(record["archive_sha256"] == hashes[release.ARCHIVE], "Archive hash mismatch")
    require(set(record["products"]) == set(release.PRODUCTS), "Unexpected products")
    packages = set()
    for name, (crate, flags) in release.PRODUCTS.items():
        item = record["products"][name]
        require(item["crate"] == crate and item["cargo_flags"] == flags, "Build settings differ")
        require(item["sha256"] == hashes[name], "Executable hash mismatch")
        require(item["lock_sha256"] == release.digest(root / crate / "Cargo.lock"), "Lock changed")
        require(item["packages"], "Empty dependency graph")
        packages.update(item["packages"])
    require(len(packages) == receipt["distinct_cargo_packages"], "Package count mismatch")
    release.package(directory, record, verify=True)
    for name, document in release.inventories(record, evidence["timestamp"]).items():
        require(document == json.loads((directory / name).read_bytes()), f"Inventory differs: {name}")
    return len(packages)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--source-root", type=Path, default=ROOT,
                        help="source snapshot to compare (defaults to the current checkout)")
    args = parser.parse_args()
    try:
        count = verify(args.directory, json.loads(EVIDENCE.read_bytes()), args.source_root.resolve())
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Unsigned V09 candidate verified locally. Two executables, {count} Cargo packages.")


if __name__ == "__main__":
    main()
