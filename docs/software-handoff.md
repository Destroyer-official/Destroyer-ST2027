# ST2027 software evaluation handoff

**Release decision: blocked.** Use disposable test identities and synthetic data. This review provides no military accreditation, quantified security comparison, or guarantee against a compromised endpoint. The independent assessor must identify the exact source revision, toolchain, binary hashes, device inventory and approved operating conditions before repeating any checks.

## Tor bridge startup revision on 2026-12-29

The bridge now uses the existing worker deadline for bounded publication and stops the multi-responder startup timer after its first accepted stream reaches the queue. An independent 120-second publication cutoff could previously terminate a longer attempt. The earlier failed attempt did not retain enough diagnostic information to establish its cause.

On one Windows host the rebuilt release bridge passed the forced startup timeout check. Two fresh public Tor sessions used disposable software identities with the Windows platform requirement enabled. Bravo initiated shutdown after six messages and two rotations. Alpha initiated shutdown after sixteen messages and seven rotations. Both runs matched authentication strings, delivered every synthetic message once in order and completed authenticated shutdown on both peers. The monitor recorded 755 and 1,027 process samples respectively, with no sampling errors, public sockets observed only in bridge workers, and no remaining children or session directories. The multi-responder mode was not exercised on public Tor.

The client SHA-256 remained `1416551dbbcaa38416b77a20f731840882b73081ef444eef32ed1861f477e76b`. The new bridge SHA-256 was `eabc0130c14b7d95ab3fa005b5e06ef5d74690490ec5b342f73b4de528da6bd3`. Both the signed offline mirror and live OSV checks passed for 29 Python pins. These checks do not cover unlisted dependencies.

## Mandatory Windows production checks on 2026-12-29

The updated native production session commands and Windows launcher require TPM 2.0 and Secure Boot. The deployment checker requires explicit Windows Secure Boot evidence. The updated launcher limits child environment inheritance and holds credential files open against changes. The test driver used an inert signer fixture for launcher argument checks. Physical signing remains unverified.

Windows release results include 317 library tests, 98 selected regressions and Clippy with warnings denied. The first public Tor attempt stopped during service publication before any message exchange. The cause remains undetermined. Cleanup found no remaining children or session directories. After adding diagnostic categories to the test driver, a retry on the same binaries with two disposable software identities delivered six of six messages in order across two rotations. Both clients authenticated shutdown and exited zero. The monitor recorded 681 samples with no sampling errors and observed public sockets only on the two workers. It found no remaining children or session directories.

Client SHA-256 was `1416551dbbcaa38416b77a20f731840882b73081ef444eef32ed1861f477e76b`. The bridge hash was unchanged from the preceding evaluation below. These single-host results do not establish independent custody or reliable service availability.

## Earlier Windows platform evaluation on 2026-12-29

The test host reported TPM 2.0, Secure Boot and running virtualization-based security. The configured SoftHSM module is software. The pinned PowerShell preflight passed in explicit software mode with disposable files and refused default hardware mode without a provisioned signer. No TPM credentials were provisioned or used to sign.

With `--require-windows-platform` on both native nodes, the no-peer timeout check passed. A two-console public Tor session on the same host delivered all six synthetic messages exactly once in order across two rotations. Both peers authenticated shutdown and exited zero. Across 1,259 process samples, the monitor reported no errors and observed public connections only in the Tor workers. It found no remaining children or session work directories after exit. Sampling cannot exclude activity between observations.

| Windows release executable | SHA-256 |
| --- | --- |
| secure-transmit.exe | `13be291fa54e09e9c0446c8e484c67b81147e0bda6f461b920843b834e33acf6` |
| secure-transmit-tor.exe | `4227b5e73bc6de01b23b6832e3989d16e47439b5cad75be7a0d44f4ebf941239` |

## Release inventory and receipt interpretation

The deployment preflight and build verifier share [the native inventory](../scripts/native_inventory.py). The manifest now covers 190 files, including all 57 Rust files in the data plane source tree, the Tor bridge source, vendored bridge dependencies, the advisory audit code, the audit public key and both Python requirements files. New source files require reviewed digest entries. Intentional removals also require a baseline review. Compare the inventory against an independently trusted revision. A manifest stored alongside source cannot establish authenticity on its own.

Both checks require a signed advisory snapshot covering the exact Python package pins. Run `python scripts/audit_pins.py --offline --require-signature` before release review. The 30-day limit still applies. Refresh before expiry or whenever pins change. An authorized signer on a connected workstation can run `python scripts/audit_pins.py --generate-mirror` with the existing audit identity. This sends package names and versions to OSV. Verify the resulting JSON and detached signature together before transferring them. A fresh snapshot covers the queried versions and known OSV findings at that time. It makes no claim about other software or newly disclosed issues.

Version 2 of the receipt inventory includes nested source files. Its aggregate digest is not comparable to earlier receipts. The historical receipt filename is unchanged. Check `receipt_signature_status` separately from `overall_status`. An offline software check can pass with an unsigned receipt. In production the local verifier returns failure with `external_signing_required` after successful input checks. A custodian must use the separate approved signing process. Independently verify any detached signature against the trusted anchor before relying on a receipt. A test result grants no deployment authority.

## Start, connect, exchange and exit

Follow the [station procedure](native-session-lifecycle.md). Use separate private directories and two independent enrollment records. For software evaluation, explicitly select `-DeveloperSoftware`. The hardware default refuses missing credentials. Attaching hardware requires controlled enrollment and updated pins. Do not carry software identity seeds into operational use.

1. Check the approved executable, local and peer public files and protected PSK. Confirm that a changed public file, absent pin, inherited plaintext PIN or malformed destination prevents startup. Repeat with a missing token in hardware mode. Never try incorrect PINs.
2. Verify the peer mapping and compare the short authentication strings independently. Stop on any mismatch. Exchange synthetic text both ways. Rotate keys and repeat after both stations show the new epoch.
3. Require authenticated stream closure on both consoles. Repeat with an interrupted stream and record the error separately. Inspect residual files and logs without retaining secret values. Cleanup calls cannot prove memory erasure.
4. For the Python components, use the [signed configuration procedure](boot-config-trust.md). Each production load requires a fresh signed counter. This is a separate control from native station arguments. The Python compatibility session refuses production use. Its local quote provider cannot establish device trust.

## Compatibility queue

Python shutdown discards the pending queue by default. Production disallows persistence. Lab persistence requires both `P2P_PERSIST_QUEUE=true` and an explicit private `P2P_QUEUE_KEY` passphrase. The V2 encrypted file uses AES-GCM and PBKDF2-HMAC-SHA512. Keep the same `P2P_QUEUE_PBKDF2_ITERATIONS` setting for recovery. No automatic recovery was added. Never use production material in these experiments.

## Local checks on Windows

- 314 selected Python checks passed across signed configuration, deployment gates, compatibility sessions and shutdown, key exchange profiles, file handling and related regressions.
- 36 separate launcher, native session and custody checks passed, including loopback sessions, rekey, close and public file protection. Paired processes share one host.
- Python 3.15.2 compiled 537 tracked Python sources. Ruff F821/F822/F823 reported two unresolved references in separate command and tracker paths, `_gate_is_prod` in `secure_p2p.py` and `json` in `simple_chat_implementation.py`. Exclude those paths from evaluation pending separate review.
- The deployment check refused unverifiable acceptance evidence. No full clean platform matrix was established. The prior GitHub run on fe9248c reported failures in `test_nc3_cli_single_officer_msg_gate_blocks_send_and_node` and `test_05_strict_mode_refuses_legacy_fallback`. Keep these failures visible. The Tor dependency finding from that run is addressed in the bridge migration below.

## Independent assessment

Retain the [acceptance register](stage9/current.csv) and resolve V04, V05, V08, V11, V13 and V15 against authenticated originals. The missing historical evidence cannot be replaced by a new local run. Validate enrolled physical signers, independently verified measured boot, separate devices, interruption and recovery, and protected release signing. Recheck dependencies and run the complete platform suites on the candidate. Record failures and skips alongside passes. Only the responsible authority can approve a defined deployment.

## Single-host internet exercise on 4d39462 with updated test harness

Windows reported TPM 2.0 ready for storage and attestation. The project TBS provider returned two distinct nonzero 32-byte GetRandom responses. This checks availability only. The configured PKCS#11 module was SoftHSM. No hardware identity signing or remote attestation occurred.

Two separate hidden Windows consoles ran the native developer stream under one account using disposable identities and a shared test PSK. The tested release executable had SHA-256 digest `31C22BFFBD6E2B05A2537E098EA92F92F0775D12C646F03EFF7A7EACFCA4E492`. This identifies the local build only.

A temporary external test adapter bound only to loopback and sent native stream bytes as binary frames over TLS to echo.websocket.org. It forwarded the returned bytes to the opposite process only after matching each outgoing batch digest in order. Both directions shared one outbound WebSocket. Alpha sent 64,242 bytes and Bravo sent 80,676 bytes through the echo path, excluding WebSocket and TLS overhead. The harness compared the displayed authentication strings, checked receipt of two greetings, confirmed epoch 1, checked two further messages and required authenticated closure on both sides. Both station working directories were empty at exit.

The adapter was used only for this exercise. The service could observe network metadata and protocol traffic. Do not use public echo services with real credentials or sensitive data. This route does not test independent networks, NAT traversal, direct internet listeners, relay tampering or a compromised host. Same-host comparison cannot replace independent operator verification.

The local native lifecycle suite passed 26 tests with the strict release executable. An initial run hit a Windows permission error during pytest cleanup of its shared temporary directory. A separate temporary root resolved the runner error. The updated fixture removes generated credentials during normal teardown, including provisioning errors. Abrupt process termination and storage remnants remain outside that guarantee.

## Two PowerShell stations over a public broker at 24128c3

Two separate Windows PowerShell consoles started Alpha and Bravo through copies of the reviewed station launcher in explicit developer mode with distinct disposable identities. Both used the executable digest recorded above. A temporary test adapter connected each local native stream to its own outbound TLS 1.3 MQTT connection to broker.emqx.io on port 8883. The adapter forwarded received data only through broker callbacks, with separate random topics, an additional disposable AES-GCM envelope, sequence checks and no retained publications. No direct station-to-station TCP connection was used. Local sockets connected each station to the harness. Both stations, both adapter clients and the comparison of authentication strings shared one Windows host.

Two initial attempts observed sequence gaps and failed to reach active messaging. The cause of the gaps was not established. With QoS 1, 380 ms batching and a 6000-byte read limit, the exercise observed the following.

- Both authentication strings matched. The stations exchanged greetings, confirmed epoch 1, exchanged two more replies and both reported authenticated closure. Alpha received 30 batches (96,612 native bytes) and Bravo received 29 (96,114 native bytes).
- A fresh pair exchanged greetings. After disconnecting Bravo's broker client, the next message did not arrive during a three-second observation while the local sockets and processes remained open. Closing the adapter sockets then produced errors on both stations without authenticated closure. This did not measure automatic detection time for a silent outage.

This is a manual test record. The public broker and temporary adapter are outside the application. Never put sensitive traffic on this test setup. A broker can observe metadata. Separate physical hosts, direct internet connectivity, automatic outage detection and enrolled hardware custody remain unverified.

## Tor bridge dependency migration

The original Arti 0.49.0 dependency graph failed the locked advisory check for rsa 0.9.10. [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) lists 0.10.0 as the minimum patched version. The previous deployment guard remains active and rejects vulnerable, mixed and malformed RSA version records. It operates on the normalized lockfile bytes checked against the manifest.

The bridge now uses rsa 0.10.0 and crypto-bigint 0.7.12. Three scoped [source patches](../tor_transport/vendor/NOTICE.md) are maintained locally until compatible upstream releases are available. The bridge rejects SSH RSA key storage and retains Tor legacy public signature verification. These changes do not alter application identity keys or provide a post-quantum Tor network. The deployment manifest covers local dependency sources and rejects extra files under the vendor tree.

Windows checks passed for 12 offline bridge tests, the upstream public signature and DER interoperability fixture, and 23 selected deployment, custody and startup tests. The positive deployment fixture uses the actual lockfile with simulated hardware evidence. The full locked cargo-deny check passed with warnings including duplicate dependency versions. No advisory suppression was added.

Repeat these checks from the repository root with the locked dependencies available.

```powershell
cargo test --manifest-path tor_transport/Cargo.toml --locked --offline
Push-Location tor_transport
try { cargo deny --locked check } finally { Pop-Location }
```

This is local software evidence. The separate cargo-audit check, cross-platform CI, independent review of the downstream patches, live Tor behavior and release provenance still require verification. That offline run involved no hardware signing, public Tor session or anonymity verification. The Windows launcher remains loopback by default. Deployment is blocked.

## Live Tor console exercise on Windows

Two separate native Windows console processes shared one host and account. The temporary harness used disposable software credentials, the release messaging executable and a debug bridge built from the patched lockfile. Only the two test stations were involved. It sampled sockets on the test process trees, compared the two authentication strings, checked receipt of synthetic text in each direction before and after rekey and counted bridge work directories before removing the harness directory. No third-party endpoint testing was performed.

The first attempt timed out waiting for the service to become reachable. In the second, Bravo rejected a copied authorization file because copying lost the explicit Windows owner permission. Alpha timed out and one work directory remained. A fresh pair using the originally permissioned files exchanged four messages over Tor and confirmed epoch 1. Both clients reported authenticated closure, but two work directories still existed. The harness removed them. A timeout, forced termination or power loss can still leave files. Do not infer secure erasure from an empty directory.

The bridge now requires both output paths for client authorization generation. It refuses to print private keys or overwrite existing files. Use the generated private file under its original restricted permissions. Verify the pair before enrollment. If the public output fails after the private file is written, the private file remains and the command reports failure.

Two intermediate builds delivered the messages but failed to confirm both shutdowns. Closing the writer immediately could end a circuit while the final close was in transit. The single-stream bridge now allows up to four seconds after flushing local input for pending traffic to drain before shutting down the writer. A partial frame header or payload is an error. The client releases session key owners before waiting for the worker, and requires successful worker exit before reporting authenticated closure. The worker reports failure if its temporary directory remains. A separate test covers simultaneous EOF.

### Final retest

Both consoles reached TOR-ONION-STREAM with matching authentication strings. Each received a message before and after confirmed rotation to epoch 1. Both reported authenticated close and returned zero. In 1,155 process samples without sampling errors, only the two Tor workers showed network sockets. No surviving child or bridge work directory was observed before harness cleanup. This is one successful run on this build. Sampling cannot exclude brief connections, system-level network activity, memory remnants or correlation. No packet capture, independent devices, release-mode bridge, hardware-backed signing or anonymity assurance was established. The startup timeout case above remains a cleanup concern.

| Local binary | SHA-256 |
| --- | --- |
| Release messaging client | `0D7E17A50A8FF24B1FD76852D86FFD20C6A351F2F6AE8850F0A2C91D195761D8` |
| Debug Tor bridge | `0F5B81043BB8FAA0386729EF2E40FD5DF521CFF4A1FB8D4403D164300C6FB820` |

The locked offline Rust suite passed 17 checks. Four Python command-line tests were also invoked directly with the above binaries. The release client passed 47 selected local lifecycle, custody and deployment checks. The 21 custody and deployment checks were repeated against the final bridge source manifest. Earlier debug builds and the public broker exercise are separate runs. The default launcher remains loopback only.
## Release client and release bridge exercise

The [Windows exercise](native-session-lifecycle.md#repeat-the-public-tor-exercise) ran two separate native consoles under one account using software identities and synthetic text. It explicitly selected Tor. Python provisioned the lab, drove the consoles and sampled their process trees. The Rust executables handled the messaging protocol and Tor transport.

| Windows x64 executable | SHA-256 of tested local build |
| --- | --- |
| secure-transmit.exe | `586CFEB45C453F9E054EED69F5DA7AD78FE1F706EF9CD736238E3026591C4066` |
| secure-transmit-tor.exe | `D071E59EEDF97DB0FC56B30F86177D58D2F0F9494B5878FAFE435F32FA4E5411` |

Earlier release attempts exposed overlapping rotation requests and shutdown failures on whichever station requested closure. The ordered stream now has one coordinator. Both stations must upgrade together. The bridge accepts a boundary disconnect during drain after local EOF and successful flush. Early disconnects and truncated frames remain errors. The client requires authenticated closure and a successful worker exit.

A nine-second startup limit with no peer produced the expected worker timeout. No active session, surviving child or residual bridge work directory was observed.

Two fresh public Tor pairs completed. Alpha requested closure in the first and Bravo in the second. Each pair matched authentication strings, delivered six messages across two rotations, reported zero drops and authenticated closure on both consoles. All four client exits were zero. Only Tor workers showed sockets across 764 and 1,650 process samples respectively, with zero sampling errors. No surviving children or residual bridge directories were observed before harness cleanup. These observations cannot establish anonymity, complete erasure or independent device security.

Local checks passed for 317 release Rust library tests, 19 Rust bridge tests and 45 selected release CLI and custody checks. Bandit reported zero medium or higher findings across 538 tracked Python files. Both cargo-deny checks passed with warnings. The staged content matched all 143 integrity records. These are scoped checks. Release remains blocked pending the outstanding acceptance evidence and independent review.

## Public Tor retest with coordinated shutdown

Two Windows console processes used synthetic messages, fresh software identities, one Windows account and the public Tor network. The release client SHA-256 was `D9FBDC792A778FC5694405D6F533B4CE84BFAC6BA645165F5232759FA9720D60`. The release bridge SHA-256 was `4227B5E73BC6DE01B23B6832E3989D16E47439B5CAD75BE7A0D44F4EBF941239`. Both were built locally with locked dependencies. These hashes identify this exercise only. The subsequent relocation of a Rust test module was checked with the library suite and Clippy.

Earlier attempts stalled at authentication or failed to observe a second rotation. One interrupted startup left a bridge directory until the disposable parent folder was removed. A later pair delivered all messages but failed to close while a step was unconfirmed. The harness now shares its startup budget across stations and checks both event histories. The responder now requests shutdown and remains available to finish an outstanding rotation before the initiator sends the first authenticated close. Upgrade both peers together.

| First to request exit | Messages delivered | Fresh epochs observed after requests | Process samples | Exit codes |
| --- | --- | --- | --- | --- |
| Alpha | 6 of 6 | 1 and 3 | 2,361 | 0 and 0 |
| Bravo | 6 of 6 | 1 and 3 | 1,638 | 0 and 0 |

Both retests matched authentication strings and observed public connections from both Tor workers. Both peers authenticated shutdown with zero reported drops. No unexpected sampled sockets, sampling errors, remaining children or bridge directories were observed. The separate nine-second no-peer test refused startup and cleaned up. The earlier paired timeout cleanup failure has not been independently reproduced under the new shared deadline.

Local checks passed for 52 selected release cases, 317 Rust library cases, Clippy on release data-plane targets without default features and 143 integrity records. Sampling cannot establish anonymity or complete cleanup. One shared host cannot establish independent custody. Hardware, signing, recovery and independent acceptance remain outstanding.

## Tor worker environment and failed startup

An offline child fixture reproduced inheritance of synthetic parent settings before the fix. The new test checks that a provider PIN path marker, proxy marker and unrelated application marker stay out of the child. A stalled handshake then closes the pipes and the fixture completes delayed cleanup without reporting an active session. The client uses an absolute executable path at pinning and spawn. See [worker isolation](native-session-lifecycle.md#native-worker-isolation) for limitations.

The Windows release client SHA-256 was `B62E963F144D6C2EA795079813B0290E8A30E576922BFD2CF37415CF8B44CF48`. The bridge SHA-256 was `4227B5E73BC6DE01B23B6832E3989D16E47439B5CAD75BE7A0D44F4EBF941239`. Local checks passed for 53 selected cases, release Clippy without default features, 143 integrity records and the nine-second no-peer timeout.

An initial pair delivered all messages, but the driver stopped after 35 seconds of shutdown with a rotation still pending. Its shutdown result remains unknown. The driver now shares a 180-second watchdog across both clients during shutdown. The native timeouts are unchanged.

Fresh public Tor runs with software identities on one Windows host delivered six synthetic messages each. Alpha requested closure first in one run (confirmed epochs 1 and 3, 1,974 process samples). Bravo requested closure first in the other (confirmed epochs 1 and 2, 1,941 samples). All four exits were zero with authenticated closure. Both workers had public connections in each run. There were no observed client sockets, sampling errors, reported drops, surviving children or residual bridge directories. These are scoped observations. Hardware signing, independent hosts, forced power loss, process isolation and anonymity remain unverified.

## Signed advisory refresh and extended Tor exercise

On 2026-12-28 the connected audit queried all 29 pinned Python package versions. OSV returned no advisories for those versions. The existing local audit identity signed the snapshot, and the staged JSON and detached signature passed offline validation against the repository public key. The validity window remains 30 days. No release binary or deployment approval was signed.

The unchanged Windows release pair identified in the preceding section passed the no-peer startup timeout and three fresh public Tor sessions. Alpha and Bravo each requested shutdown in a standard session. In the extended Alpha-first session, both clients received all 16 synthetic messages exactly once and in order and confirmed seven fresh epochs. The three pairs delivered 28 messages in total. All six exits were zero with authenticated close. There were 792, 1,287 and 1,733 process samples respectively with no monitoring errors. No remaining worker or bridge directory was observed. These single-host tests cannot establish independent hardware custody or anonymity.

The local run passed 317 Rust release library tests and 89 selected Python and native client checks after a TCP/UDP test fixture port reservation failure was corrected. All 190 staged inventory records matched. These checks do not replace full CI or the open acceptance cases.
