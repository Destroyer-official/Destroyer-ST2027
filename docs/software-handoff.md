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
- The deployment check refused unverifiable acceptance evidence. No full clean platform matrix was established. The prior GitHub run on fe9248c reported failures in `test_nc3_cli_single_officer_msg_gate_blocks_send_and_node` and `test_05_strict_mode_refuses_legacy_fallback`. Keep these failures visible. The Tor bridge dependency advisory RUSTSEC-2023-0071 also remains open.

## Independent assessment

Retain the [acceptance register](stage9/current.csv) and resolve V04, V05, V08, V11, V13 and V15 against authenticated originals. The missing historical evidence cannot be replaced by a new local run. Validate enrolled physical signers, independently verified measured boot, separate devices, interruption and recovery, and protected release signing. Recheck dependencies and run the complete platform suites on the candidate. Record failures and skips alongside passes. Only the responsible authority can approve a defined deployment.
