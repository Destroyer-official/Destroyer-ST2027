"""Offline consistency checks for the local Stage 9 evidence. No release authority."""
import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARIES = {
    "release": "rust_data_plane/target/release/secure-transmit.exe",
    "lab": "rust_data_plane/target/debug/secure-transmit.exe",
    "runtime": "ts_rt/target/release/ts_rt.dll",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def rows(path):
    with path.open(encoding="utf8", newline="") as stream:
        return list(csv.DictReader(stream))


def unique(items):
    result = dict(items)
    require(len(result) == len(items), "duplicate JSON field")
    return result


def verify(root, build=None):
    docs = root / "docs"
    report = docs / "stage9/results.json"
    data = json.loads(report.read_text(encoding="utf8"), object_pairs_hook=unique)
    report_hash = digest(report)
    hashes = data["sha256"]
    require(set(hashes) == {"source", *BINARIES}, "artifact list changed")
    for name, value in hashes.items():
        require(re.fullmatch("[a-f0-9]{64}", value), f"invalid digest for {name}")
    if build:
        for name, relative in BINARIES.items():
            require(digest(build / relative) == hashes[name], f"binary changed {name}")

    manifest = docs / "stage8/source.sha256"
    require(digest(manifest) == hashes["source"], "source manifest changed")
    sources = set()
    for line in manifest.read_text(encoding="utf8").splitlines():
        expected, relative = line.split("  ", 1)
        path = (root / relative).resolve()
        require(path.is_relative_to(root) and path not in sources, f"invalid path {relative}")
        require(digest(path) == expected, f"source changed {relative}")
        sources.add(path)

    suites = data["passed"]
    require(set(suites) == {"focused", "native", "transfer", "node"}, "missing or extra suite")
    passed = set()
    for suite, tests in suites.items():
        require(isinstance(tests, list) and tests, f"empty suite {suite}")
        for test in tests:
            module, _, name = test.partition("::")
            require(name and (root / module).resolve() in sources, f"unbound test {test}")
            require(test not in passed, f"duplicate test {test}")
            passed.add(test)
    counts = Counter(t.split("::")[0] for t in suites["focused"])
    summary = rows(docs / "stage8/regression-results.csv")
    require(len(summary) == len(counts), "focused module count changed")
    for row in summary:
        require(all(row[k] == "0" for k in ("failed", "errors", "skipped")), "non-pass in summary")
        require(counts.pop(row["module"]) == int(row["passed"]), "focused count mismatch")

    plan = rows(docs / "stage7/acceptance.csv")
    results = rows(docs / "stage9/acceptance.csv")
    ids = [f"V{i:02}" for i in range(1, 26)]
    for table in (plan, results):
        require([r["case"] for r in table] == ids, "expected V01 through V25 once in order")
    require(set(data["cases"]) == set(ids), "evidence case list changed")
    require(re.fullmatch("[a-f0-9]{40}", data["revision"]), "invalid base revision")
    unresolved = []
    for expected, row in zip(plan, results):
        key = row["case"]
        require(all(x and x.strip() for x in row.values()), f"{key} empty field")
        for field in ("finding", "priority", "proposed_owner", "environment",
                      "condition", "expected", "evidence_required"):
            require(expected[field] == row[field], f"{key} changed {field}")
        require(row["revision"] == data["revision"] and row["observation_host"] == data["host"],
                f"{key} run mismatch")
        require(row["artifact_digest"] == hashes[row["artifact"]], f"{key} artifact mismatch")
        require(row["results_sha256"] == report_hash, f"{key} results changed")
        require(row["result_reference"] == f"results.json#/cases/{key}", f"{key} bad reference")
        evidence = data["cases"][key]
        for field in ("status", "profile", "artifact"):
            require(row[field] == evidence[field], f"{key} changed {field}")
        require(row["reason"] == evidence["observation"], f"{key} changed observation")
        tests = evidence["tests"]
        require(isinstance(tests, list) and set(tests) <= passed and len(set(tests)) == len(tests),
                f"{key} invalid test references")
        require(row["status"] in {"passed", "blocked", "failed", "skipped"}, f"{key} invalid status")
        if row["status"] == "passed":
            require(tests and row["environment"] in {"software", "integration"},
                    f"{key} unsupported local pass")
        else:
            unresolved.append(key)
    return len(passed), unresolved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-root", type=Path, help="also compare the three retained binary files")
    parser.add_argument("--require-all", action="store_true", help="exit 1 for any unresolved case")
    args = parser.parse_args()
    try:
        total, unresolved = verify(ROOT, args.build_root)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, csv.Error) as exc:
        parser.error(str(exc))
    print(f"Consistent local evidence for {total} tests. {25-len(unresolved)}/25 cases passed.")
    if unresolved:
        print("Unresolved cases", ", ".join(unresolved))
    return int(args.require_all and bool(unresolved))


if __name__ == "__main__":
    raise SystemExit(main())
