# ST2027 independent assessment intake

**Decision — evaluation only. Operational release is blocked.** Use disposable identities and synthetic data in an approved lab. This document records the software review and lists the original evidence still needed. It grants no authority to handle classified material.

## Scope and provenance

### Inventory signatures

For release inventories, provision the signing material separately. The generator refuses to replace an unavailable key or to substitute another public key when a specific one is requested. Keep the approved public key outside the candidate bundle.

The evaluation workflow explicitly uses `--ci-ephemeral` with a new output directory. Its receipt separates `sbom_status` for the checked-in inventories from `ci_inventory` for the fresh files. Verify all nine archived file digests against `ci_inventory.sha256`. The three generated inventories share one disposable signer. These signatures check consistency within the run and grant no release authority. Earlier receipts lacking this section cannot establish which generated files were archived.

### Build receipts

The local build receipt checks consistency only. Production requires an independently provisioned DLL signer fingerprint in `P2P_DLL_SIGNER_SHA384` (SHA3-384 of the public PEM bytes). A local offline check without the pin reports `signer_pin_verified=false`. A supplied but incorrect pin fails even offline. Never derive a trusted pin from the bundle being assessed. Preserve the original build and a separate witnessed rebuild before making any reproducibility claim.

Identify the candidate by the full Git revision in the accompanying review record. Retrieve that revision from the authorized repository. Verify the archive digest over a separate trusted channel. An unsigned digest detects changes but cannot authenticate the publisher. The review packet contains no private keys or operational binaries.

The two-console runs used one Windows account, release Rust processes, software identities and public Tor. See [the software record](software-handoff.md) and [session procedure](native-session-lifecycle.md). These checks cannot establish independent device custody, anonymity, secure erasure or field reliability. The Windows platform check changed the native client. Keep the new run separate from earlier binary results.

## Stop conditions

1. Require passing Windows and Linux workflows for the exact candidate. Preserve each original test report and every failed or cancelled result. The prior [workflow](https://github.com/Destroyer-official/Destroyer-ST2027/actions/runs/52332677263) had two outstanding nuclear-command test failures. Refer those to the responsible authority. Keep their tests enabled.
2. Verify the source manifest, signed advisory snapshot and dependency versions. Repeat the online review when the snapshot expires or a pin changes. Preserve the source and binary hashes separately.
3. Run `python -B -m scripts.verify_stage9_current --require-all` from the candidate root with the original evidence tree available. Exit 2 indicates an evidence or verification error. Exit 1 indicates unresolved cases. Neither permits release. A zero exit only indicates consistency of the supplied records.
4. The [historical register](stage9/current.csv) lists 19 passes and six blocked cases. The three referenced report hashes matched local copies during intake. The original retained build tree was unavailable. Do not transfer historical passes to a new build. Obtain the originals from custody or establish new witnessed evidence under a separate revision.

## Evidence requested from the laboratory

The 31 December 2026 recovery check matched the historical source manifest and both V13 recovery executables against their recorded SHA-256 values. These executables belong to the later recovery checks. They cannot substitute for the original release, lab and runtime binaries. The original Linux archive and build input bundle were also unavailable. Keep the recovered records separate from any new candidate.

For each new build, retain the exact source revision, source inventory, compiler and build flags, original binaries, test reports and signed release evidence under the laboratory's custody controls. Keep failed attempts alongside successful attempts. Rebuilding from a matching source tree does not recover an original artifact.

| Case | Evidence to return |
| --- | --- |
| V04 | Device and provider attestations tied to the exact operation and candidate. |
| V05 | Authorized unavailability test showing refusal with no fallback session. |
| V08 | Independent Windows station inventories, executable hashes and separate authenticated session outcomes. |
| V11 | Approved release job, signer identity, verified signatures and matching generated and delivered digests. |
| V13 | Witnessed interruption and state-loss results with process exits and receiver acceptance counts. |
| V15 | Physical reboot evidence linked to the approved checkpoint store and recovery profile. |

Record the UTC time, assessor, approved scope, device identifiers, exact binary hashes and evidence digests. Keep original evidence under the assessor's access controls. Never put PINs, signing material, message text, onion addresses or live credentials in this packet. Return a separate signed assessment and decision through the authorized channel.
