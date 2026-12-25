"""Verify cumulative Stage 9 evidence offline. This cannot authorize a release."""
import argparse
import csv
import hashlib
import json
from itertools import product
import re
import tarfile
from pathlib import Path

from scripts import compare_native_builds, verify_v09_candidate
from scripts.verify_stage9 import ROOT, digest, require, rows, unique, verify as verify_original

REPORTS = ("current.csv", "inventory-ci.json", "recovery.json", "linux-recovery.json",
           "linux-candidate.json", "release-transfer.json", "station-preflight.json",
           "wsl-checks.json", "continuity-candidate.json", "rebuild.json", "receiver.json",
           "windows-regression.json", "expanded-regression.json", "relocated-build.json",
           "target-review.md", "target-trials.csv")


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def verify_register(original, current, docs, linux):
    require(len(original) == len(current) == 25, "Expected 25 acceptance cases")
    continuity = read(docs / "continuity-candidate.json")
    for prior, row in zip(original, current):
        key = prior["case"]
        require(set(row) == set(prior) and all(v and v.strip() for v in row.values()),
                f"{key} invalid fields")
        expected = prior.copy()
        if key == "V09":
            expected.update(status="passed", revision=linux["snapshot_revision"],
                            profile="local unsigned Linux release candidate",
                            artifact="native-release.tar", result_reference="linux-candidate.json",
                            observation_host=linux["platform"],
                            artifact_digest=linux["candidate_sha256"]["native-release.tar"])
        if key == "V13":
            expected.update(status="blocked", artifact="native-release.tar",
                            profile="production refusal and persistence checks",
                            observation_host="Windows AMD64 and WSL Ubuntu 24.04 x86_64",
                            revision=continuity["revision"],
                            artifact_digest=continuity["candidate_sha256"]["native-release.tar"],
                            result_reference="continuity-candidate.json")
        if key in {"V09", "V13"}:
            expected.update(results_sha256=digest(docs / expected["result_reference"]),
                            reason=row["reason"])
        require(row == expected, f"{key} unexpected register change")
    return [row["case"] for row in current if row["status"] != "passed"]


def verify_observations(result, executable):
    require(result["executable_sha256"] == executable and result["hardware_used"] is False,
            "Wrong local observation scope")
    require(result["control_datagrams"] == 1 and result["control_receiver_exit"] == 3
            and result["observation_ms"] == 500, "Missing continuity control")
    expected = set(product(("send", "recv"),
                           ("missing-index", "invalid-index", "reanchor-refused"),
                           ("existing", "absent", "empty")))
    for obs in result["observations"]:
        key = obs["operation"], obs["condition"], obs["state"]
        require(key in expected, "Unknown or duplicate continuity case")
        expected.remove(key)
        require(obs["exit"] == 1, "Expected checkpoint refusal")
        if obs["operation"] == "send":
            require(obs["datagrams"] == 0, "Unexpected datagram on refusal")
        else:
            require(obs["datagrams"] is None, "Datagram observation only applies to send")
        if obs["state"] == "existing":
            require(obs["state_bytes"] == 328 and obs["files"] == 2, "Existing state mismatch")
        else:
            require(obs["state_bytes"] == 0 and obs["files"] == 1, "Persisted unapproved state")
    require(not expected, "Incomplete continuity matrix")


def verify_continuity(root, original, record):
    revision = record["revision"]
    require(re.fullmatch("[a-f0-9]{40}", revision) and revision == record["snapshot_revision"],
            "Bad continuity snapshot identity")
    require(record["case"] == "V13" and record["status"] == "blocked"
            and record["parent_revision"] == original["snapshot_revision"], "Wrong V13 scope")
    directory = root / "target" / ("continuity-" + revision[:12])
    require(digest(directory / "inputs.bundle") == record["snapshot_bundle_sha256"],
            "Continuity input bundle changed")
    sources = dict(original["source_sha256"])
    main = "rust_data_plane/src/main.rs"
    require(sources[main] != record["source_sha256"][main], "Expected updated state handling")
    sources[main] = record["source_sha256"][main]
    require(sources == record["source_sha256"], "Unexpected continuity build input changes")
    require(verify_v09_candidate.verify(directory / "linux", record, root)
            == original["distinct_cargo_packages"], "Changed dependency count")
    require(record["probe_sha256"] == digest(root / "scripts/check_local_continuity.py"),
            "Continuity probe changed")
    lab = read(directory / "linux-regression.json")
    cases = record["windows_regression"]
    require(lab == record["linux_regression"] and len(set(cases)) == len(cases) == 12
            and lab["passed"] == cases[:11]
            and lab["test_sha256"] == digest(root / "tests/test_rust_standalone_binary.py"),
            "Local process regression evidence changed")
    for platform, name in (("windows", "secure-transmit.exe"), ("linux", "secure-transmit")):
        executable = record["executable_sha256"][platform]
        require(digest(directory / platform / name) == executable, "Changed continuity executable")
        result_path = directory / ("linux-result.json" if platform == "linux" else "windows/result.json")
        require(read(result_path) == record["local_results"][platform], "Local result differs")
        verify_observations(record["local_results"][platform], executable)


def verify_receiver(root, continuity, report):
    revision = continuity["revision"]
    directory = root / "target" / ("continuity-" + revision[:12])
    require(report["case"] == "V13" and report["status"] == "blocked"
            and report["revision"] == revision, "Wrong receiver scope")
    require(report["probe_sha256"] == digest(root / "scripts/check_continuity_receiver.py"),
            "Receiver probe changed")
    require(set(report["runs"]) == {"windows", "linux"}, "Missing receiver host")
    for platform, runs in report["runs"].items():
        expected = dict(executable_sha256=continuity["executable_sha256"][platform],
                        hardware_used=False, production_receiver=False,
                        controls_accepted=2, refused_messages_accepted=0, receiver_exit=3,
                        sender_exits={"missing-index": 1, "invalid-index": 1, "reanchor-refused": 1})
        require(json.dumps(runs, sort_keys=True) == json.dumps([expected] * 3, sort_keys=True),
                "Invalid local receiver observations")
        require(runs == read(directory / f"{platform}-receiver.json"), "Receiver record differs")


def verify_rebuilds(root, original, continuity, report):
    old = root / "target" / ("v09-local-" + original["snapshot_revision"][:12])
    base = root / "target" / ("continuity-" + continuity["revision"][:12])
    require(report["comparator_sha256"] == digest(root / "scripts/compare_native_builds.py"),
            "Build comparator changed")
    pairs = {"control": (old, base / "path-control"),
             "original": (old, base / "repeated"),
             "updated": (base / "linux", base / "mapped")}
    require(set(report["comparisons"]) == set(pairs), "Incomplete build comparison set")
    for key, paths in pairs.items():
        actual = compare_native_builds.compare(*paths)
        require(actual == report["comparisons"][key], f"Changed build comparison: {key}")
    require(digest(base / "clean-secure-transmit") == report["clean_executable_sha256"]
            == continuity["executable_sha256"]["linux"], "Clean executable differs")
    verify_full_build(root, base, continuity, report["full_build"])


def verify_full_build(root, base, continuity, clean, *, relocated=False):
    folder, runner = ("relocated", "relocated") if relocated else ("full", "offline")
    require(clean["runner_sha256"] == digest(root / f"scripts/rebuild_native_{runner}.sh")
            and clean["bundle_sha256"] == continuity["snapshot_bundle_sha256"],
            "Clean build inputs differ")
    comparison = compare_native_builds.compare(base / "linux", base / folder)
    require(comparison == clean["comparison"] and not comparison["different_files"]
            and comparison["matching_cargo_graphs"]
            and comparison["revision"] == continuity["revision"]
            and comparison["first_sha256"] == continuity["candidate_sha256"],
            "Full rebuild does not match the retained package")


def verify_regression(root, report):
    selection = root / "docs/stage8/regression-args.txt"
    require(report["selection_sha256"] == digest(selection), "Changed regression selection")
    modules = {line.split("::")[0] for line in selection.read_text(encoding="utf8").splitlines()}
    inputs = modules | {"pytest.ini", "tests/conftest.py", ".github/workflows/defense_ci.yml",
                        "scripts/start_station.ps1", "scripts/native_release.py", "rust_data_plane/src/main.rs"}
    require(report["inputs_sha256"] == {name: digest(root / name) for name in inputs},
            "Regression inputs differ")
    passed = report["passed"]
    require(set(passed) == modules and all(passed.values())
            and all(report[name] == 0 for name in ("failed", "errors", "skipped")),
            "Incomplete Windows regression")
    names = [name for cases in passed.values() for name in cases]
    require(len(names) == len(set(names)) == 276, "Unexpected Windows regression count")
    for module, cases in passed.items():
        prefix = module.removesuffix(".py").replace("/", ".")
        require(all(name.startswith((prefix + "::", prefix + ".")) for name in cases),
                "Regression module differs")


def verify_expanded(root, report, previous):
    selected = report["selection"]
    require(len(set(selected)) == len(selected) == 13 and not set(selected).intersection(previous["passed"]),
            "Unexpected regression selection or overlap")
    require(all(re.fullmatch(r"tests/test_[a-z0-9_]+\.py", name) for name in selected),
            "Invalid regression path")
    require(report["inputs_sha256"] == {name: digest(root / name) for name in selected},
            "Changed additional test source")
    cases = report["case_ids"]
    require(all(re.fullmatch(r"tests\.test_[a-z0-9_]+(?:\.\w+)*::.+", name) for name in cases),
            "Invalid additional test identifier")
    modules = {name.split("::")[0].split(".")[1] for name in cases}
    require(len(cases) == len(set(cases)) == 111 and modules == {Path(s).stem for s in selected}
            and all(report[field] == 0 for field in ("failed", "errors", "skipped")),
            "Incomplete additional regressions")
    inventory = root / "target/stage9-expanded-inputs.json"
    require(digest(inventory) == report["input_inventory_sha256"], "Changed test inventory")
    retained = read(inventory)
    require(len(retained) == report["input_count"] == 436
            and all(retained.get(name) == report["inputs_sha256"][name] for name in selected),
            "Test inventory and selection differ")


DEPLOYMENT_TEST = "tests/test_tor_and_stream_plane.py"
DEPLOYMENT_TEST_SHA256 = "861bf458409f40b8aebb9b7543e3d4ea781c35e01da88500611d7d8e913ff44a"


# The checkout also tests a missing local evidence archive. Only the deployment
# test body may differ, and the historical register is still checked separately.
MISSING_EVIDENCE_TEST_LF_SHA256 = "44ac25ff01853673c96c459e205d32c5607eb18daf6a08694b169ee0195fa57e"

def verify_deployment_test(root, old):
    """Check both versions. Only the unexecuted deployment test changed."""
    current = root / DEPLOYMENT_TEST
    previous = old / DEPLOYMENT_TEST
    require(not current.is_symlink() and current.resolve().is_relative_to(root)
            and (digest(current) == DEPLOYMENT_TEST_SHA256
                 or hashlib.sha256(current.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
                 == MISSING_EVIDENCE_TEST_LF_SHA256), "Changed deployment regression")

    def outside_function(path, name):
        data = path.read_bytes().replace(b"\r\n", b"\n")
        before, start, rest = data.partition(b"def " + name + b"(")
        _, end, after = rest.partition(b"@pytest.mark.skipif(not RUST_BIN.exists()")
        require(start and end, "Deployment test boundaries changed")
        return before, after

    require(outside_function(previous, b"test_deploy_production_check_only_succeeds")
            == outside_function(current, b"test_deployment_refuses_open_acceptance_cases"),
            "Unrelated test source changed")


def verify(root=ROOT):
    docs = root / "docs/stage9"
    retained = root / "target/stage9-evidence"
    old = retained / "original"
    verify_original(old, old)
    verify_deployment_test(root, old)
    for relative in ("stage7/acceptance.csv", "stage8/source.sha256",
                     "stage8/regression-results.csv", "stage9/acceptance.csv", "stage9/results.json"):
        require(digest(old / "docs" / relative) == digest(root / "docs" / relative),
                f"Original evidence differs: {relative}")

    index = read(docs / "current-hashes.json")
    require(index == {name: digest(docs / name) for name in REPORTS}, "Current evidence changed")
    windows = read(docs / "recovery.json")
    linux = read(docs / "linux-candidate.json")
    guard = read(docs / "linux-recovery.json")
    continuity = read(docs / "continuity-candidate.json")
    verify_continuity(root, linux, continuity)
    verify_receiver(root, continuity, read(docs / "receiver.json"))
    previous = read(docs / "windows-regression.json")
    verify_regression(root, previous)
    verify_expanded(root, read(docs / "expanded-regression.json"), previous)
    base = root / "target" / ("continuity-" + continuity["revision"][:12])
    verify_full_build(root, base, continuity, read(docs / "relocated-build.json"), relocated=True)
    verify_rebuilds(root, linux, continuity, read(docs / "rebuild.json"))
    ci = read(docs / "inventory-ci.json")
    station = read(docs / "station-preflight.json")
    require(station["case"] == "V08" and station["status"] == "blocked",
            "Preflight cannot establish station acceptance")
    require(station["release_sha256"] == windows["windows_executable_sha256"]["release"],
            "Station executable differs from recovery build")
    require(set(station["failed_before"]) <= set(station["passed_after"])
            and station["failed_before"] and len(station["passed_after"]) == len(set(station["passed_after"])),
            "Missing station regression evidence")
    transfer = read(docs / "release-transfer.json")
    require(transfer["case"] == "V11" and transfer["status"] == "blocked",
            "Local transfer tests cannot establish release approval")
    workflow = ".github/workflows/defense_ci.yml"
    ci_inputs = dict(ci["source_sha256"])
    require(ci_inputs.pop(workflow) == transfer["previous_workflow_sha256"]
            == digest(retained / "v09/defense_ci.yml"), "V09 workflow snapshot differs")
    require(workflow in transfer["source_sha256"], "Missing current workflow digest")
    original = rows(docs / "acceptance.csv")
    require(windows["base_revision"] == linux["base_revision"] == ci["base_revision"]
            == original[0]["revision"], "Base revision mismatch")
    require(windows["previous_manifest_sha256"] == digest(root / "docs/stage8/source.sha256"),
            "Wrong historical source manifest")

    # Only the explicitly recorded follow-up files may differ from the original.
    updated = {".github/workflows/defense_ci.yml", "rust_data_plane/src/main.rs",
               "rust_data_plane/src/tpm_nv.rs", "scripts/start_station.ps1",
               "tests/test_stage8_lifecycle.py"}
    changes = {}
    for inputs in (ci_inputs, transfer["source_sha256"], station["source_sha256"],
                   windows["changed_and_test_input_sha256"],
                   linux["source_sha256"]):
        for relative, expected in inputs.items():
            # Older runs used the source captured before the V13 persistence fix.
            base = retained / "v09" if relative == "rust_data_plane/src/main.rs" else root
            if relative == DEPLOYMENT_TEST:
                base = old
            path = (base / relative).resolve()
            require(path.is_relative_to(root) and digest(path) == expected,
                    f"Changed input: {relative}")
            changes[relative] = expected
    for line in (root / "docs/stage8/source.sha256").read_text(encoding="utf8").splitlines():
        expected, relative = line.split("  ", 1)
        if relative in updated:
            require(relative in changes, f"Missing updated digest: {relative}")
        else:
            base = old if relative == DEPLOYMENT_TEST else root
            require(digest(base / relative) == expected, f"Changed input: {relative}")

    revision = linux["snapshot_revision"]
    require(re.fullmatch("[a-f0-9]{40}", revision), "Invalid Ubuntu snapshot revision")
    require(linux["case"] == "V09" and linux["status"] == "passed"
            and linux["release_authorized"] is False, "V09 must remain unsigned")
    bundle = root / "target" / f"v09-inputs-{revision[:12]}.bundle"
    require(digest(bundle) == linux["snapshot_bundle_sha256"], "Build input bundle changed")
    directory = root / "target" / f"v09-local-{revision[:12]}"
    count = verify_v09_candidate.verify(directory, linux, retained / "v09")
    require(count == linux["distinct_cargo_packages"], "Linux package count differs")
    for profile in ("debug", "release"):
        path = retained / "recovery" / profile / "secure-transmit.exe"
        require(digest(path) == windows["windows_executable_sha256"][profile],
                f"Windows recovery executable changed: {profile}")
    require(guard["case"] == windows["case"] == "V13"
            and guard["status"] == windows["status"] == "blocked", "Unsupported V13 verdict")
    require(guard["snapshot_revision"] == revision and guard["corrected_guest_exit"] == 0,
            "Linux recovery run mismatch")
    require(guard["extra_test_file_sha256"] ==
            changes["rust_data_plane/tests/checkpoint_continuity.rs"], "Recovery test drift")
    passed = windows["passed"]
    cases = passed["release_guard"] + passed["debug_integration"]
    require(len(set(cases)) == 6 and sorted(guard["passed"]) == sorted(cases),
            "Linux recovery test identities differ")
    pending = verify_register(original, rows(docs / "current.csv"), docs, linux)
    wsl = read(docs / "wsl-checks.json")
    require(wsl["candidate_revision"] == revision and wsl["cargo_packages_verified"] == count
            and wsl["archive_sha256"] == linux["candidate_sha256"]["native-release.tar"],
            "WSL comparison refers to a different package")
    require(wsl["unresolved"] == pending and wsl["strict_exit"] == int(bool(pending))
            and wsl["signed"] is False, "WSL decision mismatch")
    return pending


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-all", action="store_true", help="exit 1 for unresolved cases")
    args = parser.parse_args()
    try:
        pending = verify()
    except (OSError, KeyError, TypeError, ValueError, AttributeError, csv.Error, tarfile.TarError) as exc:
        parser.error(str(exc))
    print(f"Verified cumulative evidence. {25-len(pending)}/25 scoped cases passed.")
    if pending:
        print("Unresolved cases", ", ".join(pending))
    return int(args.require_all and bool(pending))


if __name__ == "__main__":
    raise SystemExit(main())
