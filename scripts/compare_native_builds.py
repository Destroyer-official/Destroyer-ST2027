"""Compare two local unsigned Linux builds without executing either one."""
import argparse
import json
import re
import tarfile
from pathlib import Path

from scripts import native_release as native

FILES = (*native.PRODUCTS, native.ARCHIVE, "native-build.json", "cyclonedx_sbom.json",
         "spdx_sbom.json", "v09.json")


def unique(fields):
    item = dict(fields)
    if len(item) != len(fields):
        raise ValueError("Duplicate JSON field")
    return item


def inspect(directory):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Expected an unsigned build directory")
    if {path.name for path in directory.iterdir()} != set(FILES):
        raise ValueError("Missing or additional candidate file")
    hashes = {name: native.digest(directory / name) for name in FILES}
    docs = {name: json.loads((directory / name).read_bytes(), object_pairs_hook=unique)
            for name in FILES if name.endswith(".json")}
    record = docs["native-build.json"]
    receipt = docs["v09.json"]
    if (not re.fullmatch("[0-9a-f]{40}", record["revision"])
            or record["target"] != "x86_64-unknown-linux-gnu" or record["profile"] != "release"
            or record["revision"] != receipt["revision"] or record["target"] != receipt["target"]
            or receipt["signed"] is not False):
        raise ValueError("Expected a consistent unsigned Linux release")
    if receipt["sha256"] != {name: h for name, h in hashes.items() if name != "v09.json"}:
        raise ValueError("Comparison receipt differs from candidate bytes")
    if record["archive_sha256"] != hashes[native.ARCHIVE] or set(record["products"]) != set(native.PRODUCTS):
        raise ValueError("Package identity differs")
    packages = set()
    for name, (crate, flags) in native.PRODUCTS.items():
        item = record["products"][name]
        if (item["sha256"] != hashes[name] or item["crate"] != crate
                or item["cargo_flags"] != flags or not item["packages"]):
            raise ValueError(f"Unexpected build record for {name}")
        packages.update(item["packages"])
    if len(packages) != receipt["distinct_cargo_packages"]:
        raise ValueError("Unexpected Cargo package count")
    native.package(directory, record, verify=True)
    timestamp = docs["cyclonedx_sbom.json"]["metadata"]["timestamp"]
    for name, expected in native.inventories(record, timestamp).items():
        if docs[name] != expected:
            raise ValueError(f"Inconsistent inventory: {name}")
    if hashes != {name: native.digest(directory / name) for name in FILES}:
        raise ValueError("File changed during comparison")
    return hashes, record


def compare(first, second):
    if first.samefile(second):
        raise ValueError("Two distinct directories are required")
    a, original = inspect(first)
    b, rebuilt = inspect(second)
    if original["revision"] != rebuilt["revision"]:
        raise ValueError("Different source revisions")
    return {
        "revision": original["revision"],
        "target": original["target"],
        "matching_cargo_graphs": all(
            original["products"][name]["packages"] == rebuilt["products"][name]["packages"]
            for name in native.PRODUCTS
        ),
        "different_files": sorted(name for name in FILES if a[name] != b[name]),
        "first_sha256": a,
        "second_sha256": b,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()
    try:
        result = compare(args.first, args.second)
    except (ValueError, OSError, KeyError, TypeError, tarfile.TarError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))
    return int(bool(result["different_files"]))


if __name__ == "__main__":
    raise SystemExit(main())
