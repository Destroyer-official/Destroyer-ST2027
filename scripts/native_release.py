"""Build and compare native package evidence without accessing signing material."""
import hashlib
import json
import re
import subprocess
import tarfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PRODUCTS = {
    "secure-transmit": ("rust_data_plane", ["--no-default-features"]),
    "secure-transmit-tor": ("tor_transport", []),
}
ARCHIVE = "native-release.tar"


def digest(path):
    if path.is_symlink() or not path.is_file() or not path.stat().st_size:
        raise ValueError(f"Expected a nonempty regular file: {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def cargo_components(crate, flags, target):
    output = subprocess.check_output([
        "cargo", "tree", "--locked", "--offline", "--target", target,
        "--manifest-path", str(ROOT / crate / "Cargo.toml"), *flags,
        "--prefix", "none", "--edges", "normal,no-proc-macro", "--format", "{p}",
    ], cwd=ROOT, text=True)
    packages = set()
    for line in output.splitlines():
        match = re.fullmatch(r"([\w-]+) v([^ ]+)(?: \(.+\))?", line)
        if not match:
            raise ValueError("Unexpected Cargo tree entry")
        packages.add(match.groups())
    if not packages:
        raise ValueError("Empty Cargo graph")
    return sorted(f"pkg:cargo/{name}@{version}" for name, version in packages)


def build_record(directory, revision, target):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Invalid source revision")
    if target != "x86_64-unknown-linux-gnu":
        raise ValueError("Expected the Linux GNU build target")
    record = {
        "revision": revision, "target": target, "profile": "release",
        "inventory_scope": "packaged executables and Cargo normal dependencies excluding proc macros",
        "generators": {name: digest(ROOT / "scripts" / name) for name in
                       ("native_release.py", "generate_production_sbom.py")},
        "products": {},
    }
    for name, (crate, flags) in PRODUCTS.items():
        source = ROOT / crate / "target" / "release" / name
        sha = digest(source)
        with source.open("rb") as binary:
            header = binary.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
            raise ValueError(f"Expected an x86-64 ELF executable: {name}")
        if digest(directory / name) != sha:
            raise ValueError(f"Build output differs from staged executable: {name}")
        record["products"][name] = {
            "sha256": sha, "cargo_flags": flags, "crate": crate,
            "lock_sha256": digest(ROOT / crate / "Cargo.lock"),
            "packages": cargo_components(crate, flags, target),
        }
    return record


def package(directory, record, verify):
    path = directory / ARCHIVE
    if not verify:
        with tarfile.open(path, "x:", format=tarfile.USTAR_FORMAT) as archive:
            for name in PRODUCTS:
                member = tarfile.TarInfo(name)
                member.size = (directory / name).stat().st_size
                member.mode = 0o755
                with (directory / name).open("rb") as stream:
                    archive.addfile(member, stream)
    record["archive_sha256"] = digest(path)
    with tarfile.open(path, "r:") as archive:
        if archive.getnames() != list(PRODUCTS):
            raise ValueError("Unexpected native package contents")
        for member in archive:
            if not member.isfile() or member.mode != 0o755:
                raise ValueError("Invalid native package entry")
            with archive.extractfile(member) as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            if actual != record["products"][member.name]["sha256"]:
                raise ValueError("Packaged executable differs from the build")


def inventories(record, timestamp):
    revision = record["revision"]
    product = "st2027-native-" + record["target"]
    identity = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(record, sort_keys=True))
    root = "SPDXRef-root"
    cdx = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": f"urn:uuid:{identity}",
        "metadata": {"timestamp": timestamp, "component": {
            "type": "application", "name": product, "version": revision,
            "hashes": [{"alg": "SHA-256", "content": record["archive_sha256"]}],
        }},
        "components": [],
    }
    spdx = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": product, "documentNamespace": f"urn:uuid:{identity}",
        "creationInfo": {"created": timestamp, "creators": ["Tool: native_release.py"]},
        "packages": [], "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES", "relatedSpdxElement": root}],
    }

    def add(name, version, ref, sha=None, purl=None):
        pkg = {"name": name, "versionInfo": version, "SPDXID": ref,
               "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
               "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
               "copyrightText": "NOASSERTION"}
        component = {"name": name, "version": version, "bom-ref": ref,
                     "type": "library" if purl else "file"}
        if sha:
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": sha}]
            component["hashes"] = [{"alg": "SHA-256", "content": sha}]
        if purl:
            pkg["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER",
                                    "referenceType": "purl", "referenceLocator": purl}]
            component["purl"] = purl
        spdx["packages"].append(pkg)
        if ref != root:
            cdx["components"].append(component)
            spdx["relationships"].append({"spdxElementId": root,
                "relationshipType": "DEPENDS_ON" if purl else "CONTAINS",
                "relatedSpdxElement": ref})

    add(product, revision, root, record["archive_sha256"])
    packages = set()
    for name, info in record["products"].items():
        add(name, revision, "SPDXRef-" + name, info["sha256"])
        packages.update(info["packages"])
    for index, purl in enumerate(sorted(packages)):
        name, version = purl.removeprefix("pkg:cargo/").split("@")
        add(name, version, f"SPDXRef-crate-{index}", purl=purl)
    return {"native-build.json": record, "cyclonedx_sbom.json": cdx, "spdx_sbom.json": spdx}


def prepare(directory, revision, target, epoch, *, verify=False):
    timestamp = datetime.fromtimestamp(int(epoch), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = build_record(directory, revision, target)
    package(directory, record, verify)
    for name, doc in inventories(record, timestamp).items():
        path = directory / name
        expected = (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode()
        if verify:
            if path.is_symlink() or path.read_bytes() != expected:
                raise ValueError(f"Native inventory mismatch: {name}")
        else:
            with path.open("xb") as stream:
                stream.write(expected)
