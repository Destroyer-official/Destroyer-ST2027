#!/usr/bin/env python3
"""Pin-scoped OSV audit for 2028 hardening (fail-closed online & offline).

Queries https://api.osv.dev/v1/query for each pinned package in
requirements.txt + requirements-test.txt and fails on any known
vulnerability. Supports verified, fresh, ML-DSA-87-signed offline mirrors
with full pin coverage so air-gapped verification cannot pass on stale,
unsigned, incomplete, or unreachable data.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

PIN_FILES = [REPO / "requirements.txt", REPO / "requirements-test.txt"]
DEFAULT_MIRROR = REPO / "compliance_reports" / "cve_scan_offline.json"
OSV_URL = "https://api.osv.dev/v1/query"
TIMEOUT = 30
MAX_MIRROR_AGE_DAYS = 30


def parse_pins() -> list[tuple[str, str]]:
    pins = []
    for fn in PIN_FILES:
        if not fn.is_file() or fn.is_symlink():
            raise RuntimeError("Required pin file unavailable")
        before = len(pins)
        buf = ""
        for line in fn.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.endswith("\\"):
                buf += s[:-1].strip() + " "
                continue
            buf += s
            m = re.fullmatch(r"([\w.-]+)==([\w.+-]+)(?:\s+--hash=sha256:[a-fA-F0-9]{64})*", buf, re.ASCII)
            if not m:
                raise RuntimeError(f"Unsupported requirement in {fn.name}")
            pins.append((m.group(1), m.group(2)))
            buf = ""
        if buf or len(pins) == before:
            raise RuntimeError(f"Empty or unfinished pin file: {fn.name}")
    seen = {}
    for n, v in pins:
        canonical = re.sub(r"[-_.]+", "-", n.lower())
        if canonical in seen:
            raise RuntimeError(f"Duplicate package pin: {n}")
        seen[canonical] = (n, v)
    return sorted(seen.values())


def _unique(fields):
    result = {}
    for name, value in fields:
        if name in result:
            raise ValueError("duplicate JSON field")
        result[name] = value
    return result


def _osv_ids(data):
    if not isinstance(data, dict) or set(data) - {"vulns"}:
        raise ValueError("unexpected OSV response")
    rows = data.get("vulns", [])
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"].strip()
        for row in rows
    ):
        raise ValueError("invalid OSV findings")
    return [row["id"] for row in rows]


def osv_query(name: str, version: str) -> dict:
    import ssl

    payload = json.dumps({"package": {"name": name, "ecosystem": "PyPI"}, "version": version}).encode()
    req = urllib.request.Request(OSV_URL, data=payload, headers={"Content-Type": "application/json"})
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    with urllib.request.urlopen(req, context=ctx, timeout=TIMEOUT) as r:  # nosec B310 - https-only + verified ctx + timeout
        data = json.loads(r.read().decode(), object_pairs_hook=_unique)
        _osv_ids(data)
        return data


def _is_production_posture() -> bool:
    try:
        from production_gate import is_production
        return bool(is_production())
    except (ImportError, RuntimeError, ValueError, OSError):
        return True


def _verify_mirror_signature(mirror_file: Path, raw: bytes, *, require_signature: bool) -> None:
    sig_path = mirror_file.with_name(mirror_file.name + ".mldsa87.sig")
    if not sig_path.exists():
        if require_signature:
            raise RuntimeError(f"Offline mirror signature missing (fail-closed): {sig_path}")
        return
    from liboqs_wrapper import LibOQS_MLDSA_87

    pub_path = REPO / "certs" / "audit_signer.mldsa87.pub"
    verifier = LibOQS_MLDSA_87()
    if pub_path.is_symlink() or sig_path.is_symlink() or not verifier.verify(
        pub_path.read_bytes(), raw, sig_path.read_bytes()
    ):
        raise RuntimeError(
            f"Offline mirror ML-DSA-87 signature verification FAILED for {mirror_file} (fail-closed)"
        )


def load_and_validate_mirror(
    mirror_file: Path,
    pins: list[tuple[str, str]],
    *,
    require_signature: bool = False,
) -> dict[tuple[str, str], list]:
    """Load, verify freshness/signature/coverage, and return {(pkg_lower, ver): vulns}."""
    if not mirror_file.is_file() or mirror_file.is_symlink():
        raise RuntimeError(f"Offline mirror file missing: {mirror_file} (fail-closed)")

    raw = mirror_file.read_bytes()
    _verify_mirror_signature(mirror_file, raw, require_signature=require_signature)

    try:
        db = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError) as exc:
        raise RuntimeError(f"Invalid offline mirror JSON {mirror_file}: {exc}") from exc

    now = datetime.now(UTC)
    if isinstance(db, dict):
        if db.get("schema_version") != "2.0" or db.get("source") != OSV_URL:
            raise RuntimeError("Unsupported offline mirror format or source")
        if db.get("skipped_offline"):
            raise RuntimeError(
                "Offline mirror is marked 'skipped_offline' instead of verified clean (fail-closed)"
            )
        gen_raw = db.get("generated_utc")
        if not isinstance(gen_raw, str) or not gen_raw.strip():
            raise RuntimeError("Offline mirror missing required 'generated_utc' timestamp (fail-closed)")
        try:
            gen_dt = datetime.fromisoformat(gen_raw)
            if gen_dt.tzinfo is None:
                raise ValueError("timezone required")
        except ValueError as exc:
            raise RuntimeError(f"Invalid offline mirror timestamp {gen_raw!r}: {exc}") from exc

        max_age = db.get("max_age_days")
        if type(max_age) is not int or not 1 <= max_age <= MAX_MIRROR_AGE_DAYS:
            raise RuntimeError("invalid mirror lifetime")
        if gen_dt > now + timedelta(minutes=5):
            raise RuntimeError(f"Offline mirror timestamp is far in the future ({gen_raw}) (fail-closed)")
        if (now - gen_dt) > timedelta(days=max_age):
            raise RuntimeError(
                f"Offline mirror expired (generated {gen_raw}, max_age_days={max_age}) (fail-closed)"
            )
        items = db.get("packages")
        if not isinstance(items, list) or not items:
            raise RuntimeError("Offline mirror missing 'packages' list (fail-closed)")
    else:
        raise TypeError("Offline mirror requires dated object records")
    if not pins or type(db.get("pin_count")) is not int or db["pin_count"] != len(items) or len(items) != len(pins):
        raise RuntimeError("Offline mirror package count mismatch")

    index: dict[tuple[str, str], list] = {}
    for item in items:
        if not isinstance(item, dict) or not item:
            raise RuntimeError("Invalid mirror record")
        pkg = item.get("package")
        ver = item.get("version")
        if not isinstance(pkg, str) or not isinstance(ver, str) or (pkg.lower(), ver) in index:
            raise RuntimeError("Invalid or duplicate mirror package")
        pkg = pkg.lower()
        if item.get("skipped_offline"):
            raise RuntimeError(
                f"Offline mirror marks {pkg}=={ver} as 'skipped_offline' instead of verified clean (fail-closed)"
            )
        vulns = item.get("osv_ids")
        if ("vulns" in item or not isinstance(vulns, list)
                or any(not isinstance(v, str) or not v.strip() for v in vulns)
                or item.get("status") != ("vulnerable" if vulns else "clean")):
            raise RuntimeError("Invalid or inconsistent mirror findings")
        index[(pkg, ver)] = vulns

    missing = [(n, v) for n, v in pins if (n.lower(), v) not in index]
    if missing:
        raise RuntimeError(
            f"Offline mirror omits {len(missing)} pinned package(s): "
            f"{', '.join(f'{n}=={v}' for n, v in missing[:5])} (fail-closed)"
        )
    return index


def require_clean_mirror() -> int:
    """Offline release check with mandatory signature and current pin coverage."""
    pins = parse_pins()
    findings = load_and_validate_mirror(DEFAULT_MIRROR, pins, require_signature=True)
    if any(findings.values()):
        raise RuntimeError("Offline mirror contains unresolved package advisories")
    return len(pins)


def generate_mirror(mirror_file: Path, pins: list[tuple[str, str]]) -> int:
    """Query live OSV for every pin, write compliance mirror JSON, and sign with audit_signer."""
    from liboqs_wrapper import LibOQS_MLDSA_87
    from report_trust import audit_signer_paths, load_or_create_audit_signer

    anchor = (REPO / "certs" / "audit_signer.mldsa87.pub").read_bytes()
    public, secret = audit_signer_paths()
    if (not public.is_file() or public.is_symlink() or public.read_bytes() != anchor
            or not secret.is_file() or secret.is_symlink()):
        raise RuntimeError("Provision the existing audit signer before refreshing the mirror")
    if not pins or pins != parse_pins():
        raise RuntimeError("Mirror generation requires the complete current pin set")

    packages = []
    vulns_found = 0
    print(f"Generating signed OSV offline mirror for {len(pins)} pinned packages -> {mirror_file}")
    for name, ver in pins:
        data = osv_query(name, ver)
        vuln_ids = _osv_ids(data)
        if vuln_ids:
            vulns_found += 1
        packages.append(
            {
                "package": name,
                "version": ver,
                "osv_ids": vuln_ids,
                "status": "vulnerable" if vuln_ids else "clean",
            }
        )

    payload = {
        "schema_version": "2.0",
        "generated_utc": datetime.now(UTC).isoformat(),
        "max_age_days": MAX_MIRROR_AGE_DAYS,
        "source": OSV_URL,
        "pin_count": len(packages),
        "packages": packages,
    }
    raw_bytes = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    mirror_file.parent.mkdir(parents=True, exist_ok=True)
    pk, sk = load_or_create_audit_signer()
    if pk != anchor:
        raise RuntimeError("Unrecognized audit signer")
    sig = LibOQS_MLDSA_87().sign(sk, raw_bytes)
    sig_path = mirror_file.with_name(mirror_file.name + ".mldsa87.sig")
    with tempfile.TemporaryDirectory(dir=mirror_file.parent) as directory:
        candidate = Path(directory) / mirror_file.name
        candidate_sig = candidate.with_name(sig_path.name)
        candidate.write_bytes(raw_bytes)
        candidate_sig.write_bytes(sig)
        load_and_validate_mirror(candidate, pins, require_signature=True)
        # A reader between replacements rejects the mismatched pair.
        candidate_sig.replace(sig_path)
        candidate.replace(mirror_file)
    print(
        f"Wrote {mirror_file} (sha384={hashlib.sha384(raw_bytes).hexdigest()[:16]}...) "
        f"and signature {sig_path.name} ({len(sig)}B ML-DSA-87)"
    )
    if vulns_found:
        print(f"FAIL: {vulns_found} package(s) reported known vulnerabilities")
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Pin-scoped vulnerability auditor (supports online OSV and air-gapped signed mirror)"
    )
    parser.add_argument("--offline", action="store_true", help="Air-gapped operation: use local vulnerability mirror")
    parser.add_argument("--mirror", default=None, help="Path to local vulnerability mirror JSON file")
    parser.add_argument("--require-signature", action="store_true", help="Compatibility flag. All CLI mirror reads require a signature.")
    parser.add_argument(
        "--generate-mirror",
        action="store_true",
        help="Query live OSV and write a fresh ML-DSA-87-signed offline mirror JSON",
    )
    args = parser.parse_args(argv)

    try:
        pins = parse_pins()
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"FAIL: invalid pin inventory ({type(exc).__name__})", file=sys.stderr)
        return 1
    mirror_file = Path(args.mirror) if args.mirror else DEFAULT_MIRROR
    prod_mode = _is_production_posture()
    offline_mode = args.offline or (os.environ.get("P2P_AIRGAP_MODE", "").strip().lower() in ("1", "true", "yes"))
    if args.generate_mirror:
        if offline_mode:
            print("FAIL: mirror refresh requires network access", file=sys.stderr)
            return 1
        return generate_mirror(mirror_file, pins)

    if offline_mode:
        print(f"Auditing {len(pins)} pinned packages against offline mirror: {mirror_file}...")
        try:
            mirror_index = load_and_validate_mirror(mirror_file, pins, require_signature=True)
        except (ImportError, OSError, RuntimeError, TypeError, ValueError) as exc:
            print(f"FAIL: offline mirror validation failed: {exc}", file=sys.stderr)
            return 1
    else:
        print(f"Auditing {len(pins)} pinned packages against OSV...")
        mirror_index = None

    failures = []
    query_errors = []
    for name, ver in pins:
        try:
            if offline_mode:
                data = {"vulns": mirror_index[(name.lower(), ver)]}
            else:
                data = osv_query(name, ver)
        except (OSError, RuntimeError, TypeError, ValueError) as e:
            if not prod_mode and mirror_file.exists():
                try:
                    if mirror_index is None:
                        mirror_index = load_and_validate_mirror(
                            mirror_file, pins, require_signature=True
                        )
                    print(f"  WARN {name}=={ver}: OSV unreachable ({e}), using verified offline mirror")
                    data = {"vulns": mirror_index[(name.lower(), ver)]}
                except (ImportError, OSError, RuntimeError, TypeError, ValueError) as mirror_exc:
                    print(f"  ERROR {name}=={ver}: OSV unreachable ({e}) and offline mirror invalid ({mirror_exc})")
                    query_errors.append((name, ver))
                    continue
            else:
                print(f"  ERROR {name}=={ver}: OSV query failed ({e})")
                query_errors.append((name, ver))
                continue

        vulns = data.get("vulns", [])
        if vulns:
            for v in vulns:
                if isinstance(v, dict):
                    vid = v.get("id", "?")
                    sev = "".join(f" {s.get('type')}:{s.get('score', '')}" for s in v.get("severity", []))
                else:
                    vid = str(v)
                    sev = ""
                print(f"  FAIL {name}=={ver}: {vid}{sev}")
            failures.append((name, ver, len(vulns)))
        else:
            print(f"  OK   {name}=={ver}: no known vulns")

    if failures:
        print(f"\n{len(failures)} pinned package(s) with known vulns - FAIL")
        return 1
    if query_errors:
        print(f"\n{len(query_errors)} pinned package(s) could not be audited - FAIL (fail-closed)")
        return 1
    print("\nAll pinned packages clean - PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
