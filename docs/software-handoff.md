# ST2027 software evaluation handoff

**Release decision: blocked.** Use disposable test identities and synthetic data. This review provides no military accreditation, quantified security comparison, or guarantee against a compromised endpoint. The independent assessor must identify the exact source revision, toolchain, binary hashes, device inventory and approved operating conditions before repeating any checks.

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

This is local software evidence. The separate cargo-audit check, cross-platform CI, independent review of the downstream patches, live Tor behavior and release provenance still require verification. No hardware signing, public Tor session or anonymity verification was performed. The Windows launcher remains loopback by default. Deployment is blocked.
