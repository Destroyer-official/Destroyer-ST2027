# Post-Quantum Communications Architecture (ST2027)

## High-Assurance Transport Protocol for National Security Systems over Untrusted Networks

---

### Document Identification & Defense Standardization Metadata

```text
Document Identifier   : TM-ST2027-SPEC-2027.2
Standard Practice     : Aligned with MIL-STD-961E Content Architecture & Format
Classification Marking: UNCLASSIFIED // DEFENSE TECHNICAL RECORD
Security Architecture : NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)
Cryptographic Roots   : NIST FIPS 203 (ML-KEM-1024), NIST FIPS 204 (ML-DSA-87), NIST P-384
Transport Profile     : Fixed 1232B Wire Cells, 50ms Constant-Rate Traffic Pacing (20.0 Hz)
Hardware Trust Base   : Discrete TPM 2.0 (ISO/IEC 11889) + PKCS#11 v2.40 Hardware Silicon
Dual-Authorization    : DoD Directive 5210.41M / CJCSI 3260.01E Two-Person Integrity (TPI)
Operational Release   : Baseline 2027.3+ (Pre-Evaluation Controlled Baseline)
Evaluation Status     : CONTROLLED PRE-EVALUATION ENGINEERING BASELINE (Software/CI Gates Verified; Not Lab-Certified or Accredited; Laboratory Submittal Packet Prepared)
```

---

## Document Control & Revision Summary

| Baseline | Scope & Engineering Changes | Control Authority |
| :--- | :--- | :--- |
| `Baseline 2027.3+` (`2026-12-10`) | **Hardening Finalization:** Wired `mix-relay --v2 --loopback-route` / `--loopback-entry` active `$n-1$` loopback heartbeats with fail-closed `exit(4)` on `BlendingAttackAbort` (required under `--strategic-mode --epoch-ms`); refactored `Hqc256Keypair` to deterministic `Zeroize`/`ZeroizeOnDrop`; expanded `cmd_selftest()`/`production-check` POST for `sp800_227_key_combine`, `Hqc256Keypair`, `FrameKeyEtM`, `shard_payload_v2`, `EpochManifest`/`Stmix2EpochBatcher`, and `pir_byzantine`; enforced `--pt-type webtunnel` when `--pt-binary` is passed under `--strategic-mode` in `tor_transport` (`obfs4` refused); verified `2,098 passed, 28 skipped, 0 failed` across `2,126` `pytest` checks. | Pre-Evaluation Engineering Control Board |
| `Baseline 2027.3` (`2026-12-09`) | **2027–2030+ Maximum-Assurance Upgrade:** Added pure-Rust code-based KEM hedging (`HQC-256` & `Classic McEliece 8192128f`), NIST SP 800-227 IND-CCA2 `KeyCombine` (`kex_combiner.rs`), FIPS 205 `SLH-DSA-SHA2-256s` stateless hash-based signatures (`auth.rs`), CNSA 2.0 `AES-256-CTR + HMAC-SHA-384` Encrypt-then-MAC with independent CSPRNG nonce header masking and `<= 10_000` frame cap (`aead.rs`), uniform `96 KiB BP7AN2` dual-KEM/dual-sig envelopes with optional `--otp-pad-file` (`dtn_bundle.rs`), synchronous 5-hop `128 KiB STMIX2` Outfox mixnet with DP dummy batching and `$n-1$` loopback probe abort (`mixnet.rs`), branchless constant-time $\mathrm{GF}(2^{16})$ Byzantine IT-PIR `PIRQ2`/`PIRR2` with Devet-Goldberg-Heninger coalition consensus (`pir_byzantine.rs`), `--strategic-mode` lockdown (`--tor-circuits 1`, no clearnet/chameleon, mandatory `STMIX2`/Byzantine PIR), expanded DudeCT tests, and ProVerif `st2027_bp7an2_stmix2.pv`. | Pre-Evaluation Engineering Control Board |
| `Baseline 2027.2+` (`2026-12-08`) | Completed live two-terminal Stream (`192.168.31.182`, `Tamaraw-L=8`, Poisson pacing, signed `/rekey`, SHA-384 `/doc`, NSA RTB ingress block, NC3 gate) & Tor v3 (`ClientAuthV3`) verification; fixed `cmd_stream_node` signed `ML-DSA-87` `/rekey` and Tamaraw `L`-batch exit/EOF tail padding (`align_tamaraw_tail`), aligned `CorePqZkp` Ristretto255 FFI verifier, upgraded `blinded_cds` (`SHA-384`/`HMAC-SHA-384`), `CAExchange` (`AES-256-GCM`+`HKDF-SHA384`), witnessed key ceremony (`ML-DSA-87`), and WinSCard/OpenSC dual-token card-presence filtering (`verify_hardware_tokens.py`); normalized GitHub Markdown display math blocks across docs. | Pre-Evaluation Engineering Control Board |
| `Baseline 2027.2+` (`607b792`) | Enforced universal `--production` CLI promotion & `reject_forbidden_cli` at dispatch (`main.rs`), fail-closed `dumps_suppressed` checks across 16+ secret-handling commands, Verify-Before-Decapsulate ordering in `kex-listen`, bounded non-symlink file I/O & `ct::ct_eq` root digest verification; added `cnsa2_policy_engine.py` 2027–2031 phase milestones & SP 800-208 firmware rules, `crypto_agility_2027.py` `AEADProvider`, `AES-256-GCM` across CJADC2/Onion/Multi-Device/TLS, `ENC_SHARE\x03` SHA-384 & audit HMAC-SHA384 upgrades, `Hkdf::<Sha384>`, web mTLS `do_GET()`, and `cargo deny check` across all 4 crates. | Pre-Evaluation Engineering Control Board |
| `Baseline 2027.2` | Added `BP7AN1` anonymous DTN dead-drops, `STMIX1` 1..4-hop PQ mixnet, `PIRQ1`/`PIRR1` IT-XOR-PIR (`pir-pack`), Conflux `--tor-circuits 2..4` bridge, Windows OpenSSL 3.5.9 FIPS / `libykcs11.dll` / `SoftHSM2` lab boundary docs, and MIL-STD-961E VCRM, Order of Precedence & Acronyms appendix. | Pre-Evaluation Engineering Control Board |

## Table of Contents

- [0. Evaluator Disclosures, Formal Boundaries & Operational Ethics](#0-evaluator-disclosures-formal-boundaries--operational-ethics-read-this-first)
- [0.1 Complete Layer-by-Layer Security Architecture & Engineering Rationale (Layers 1–10)](#01-complete-layer-by-layer-security-architecture--engineering-rationale-layers-110)
- [1. Architectural Reality & Triple-Plane System Topology](#1-architectural-reality--triple-plane-system-topology)
- [2. Defense Communication Topologies & Operational Doctrine](#2-defense-communication-topologies--operational-doctrine-operational-environment-matrix)
- [3. Cryptographic Stack & Mathematical Specifications](#3-cryptographic-stack--mathematical-specifications)
- [4. End-to-End Architectural Security Flow: From Silicon to Wire](#4-end-to-end-architectural-security-flow-from-silicon-to-wire)
- [5. Hardware Security Architecture: Prerequisites, Physical Interfaces & Exact Guarantees](#5-hardware-security-architecture-prerequisites-physical-interfaces--exact-guarantees)
- [6. Comparative Engineering Analysis](#6-comparative-engineering-analysis-st2027-vs-contemporary-paradigms)
- [7. Combined Defense-in-Depth Matrix](#7-combined-defense-in-depth-matrix-software--hardware-combined-security-posture)
- [8. Formal Protocol Specification & Wire Format Layout](#8-formal-protocol-specification--wire-format-layout)
- [9. Machine-Checked Formal Analysis & Bounded Model Checking](#9-machine-checked-formal-analysis--bounded-model-checking)
- [10. Master Documentation Compendium & The 7 Research Tracks](#10-master-documentation-compendium--the-7-research-tracks)
  - [10.1 Complete Crate, Module & Directory Inventory](#101-complete-crate-module--directory-inventory)
- [11. Implementation Engines, Toolchain Prerequisites & Operational Quick Start](#11-implementation-engines-toolchain-prerequisites--operational-quick-start)
  - [11.13 Complete Flag Reference, Worked Examples & Explorer/Two-PC Walkthroughs](#1113-complete-flag-reference-worked-examples--explorertwo-pc-walkthroughs)
- [12. Standards & Authorizing Official (AO) Compliance Matrix](#12-standards--authorizing-official-ao-compliance-matrix)
- [13. Automated Verification Test Suite & Quality Gates](#13-automated-verification-test-suite--quality-gates)
- [14. Residual Risk Register & Evaluator Non-Claims](#14-residual-risk-register--evaluator-non-claims)
- [15. Primary References & Standard Specifications](#15-primary-references--standard-specifications)
- [16. License & Attribution](#16-license--attribution)
- [17. Acronyms & Definitions](#17-acronyms--definitions)

---

## Abstract

This technical manual presents the architectural baseline, protocol specifications, symbolic verification models, and operational runbooks for **Secure Transmit 2027 (ST2027)**. Engineered for high-assurance National Security Systems (NSS), ST2027 replaces legacy non-hybridized classical schemes (RSA, standalone non-hybrid ECDH, ECDSA) with **NSA CNSA Suite 2.0** algorithms on its authoritative production path: **NIST FIPS 203 ML-KEM-1024**, **NIST FIPS 204 ML-DSA-87**, **AES-256-GCM**, and **SHA-384**. During the sovereign transition window, a classical leg is retained strictly inside standards-track hybrid key exchanges: the authoritative standalone native Rust data plane (`secure-transmit`) and `HybridKeyExchange2027` pair P-384 ECDH with ML-KEM-1024 (`SecP384r1MLKEM1024`, CNSA 2.0 Category 5). For TLS 1.3 links (`tls_pq_policy.py` / `tls_channel_manager.py`), this follows IETF RFC 10024 and OpenSSL 3.5; the custom UDP/stream protocol in `kex_auth.rs` reuses those same hybrid components with its own mutually authenticated transcript and HKDF-SHA384 schedule, rendering classical-only operation structurally unrepresentable in production builds (`--no-default-features`). By contrast, the quarantined Python `--lab` `SecureP2PChat` / `hybrid_kex_legacy` path retains legacy X25519 + ML-KEM-1024 compatibility bindings for isolated non-production evaluation and is strictly prohibited when `P2P_PRODUCTION=1`.

The platform implements post-quantum cryptographic algorithms targeting NSA CNSA Suite 2.0 Category 5 strength against Cryptanalytically Relevant Quantum Computers (CRQCs) executing Shor's or Grover's algorithms, mitigates localized packet-size and keystroke timing correlation via constant-rate 50ms cell pacing and Poisson cover cells (subject to the Anonymity Trilemma boundary in Section 0), provides simplex optical data diode framing with Cauchy-Reed-Solomon erasure coding ($K=8, M=4$) when deployed over single-strand fiber hardware, and mandates dual-smartcard split knowledge for Nuclear Command and Control (NC3) directives when physical CCID hardware is attached.

---

## 0. Evaluator Disclosures, Formal Boundaries & Operational Ethics (Read This First)

To maintain absolute scientific transparency and prevent unearned accreditation claims:

> [!CAUTION]
> **MANDATORY COMPLIANCE DISCLOSURE (PRE-EVALUATION STATUS):**  
> This software is an engineering baseline designed to meet the technical specifications of CNSA 2.0. It has not undergone accredited laboratory evaluation (FIPS 140-3 CMVP / Common Criteria) and does not possess a government Authority to Operate (ATO). All cryptographic and security claims in this repository are subject to the evaluation boundaries, mathematical assumptions, and threat models explicitly documented herein.

> [!IMPORTANT]
> **NATIVE DATA-PLANE VS. RUNTIME MEMORY RESIDUALS (CPYTHON IMMUTABLE BYTES OBJECT RETENTION):**  
> Python immutable `bytes` objects cannot be wiped deterministically due to runtime garbage collector copies. High-assurance operational deployments must execute via the standalone native Rust data-plane (`secure-transmit`).  
> In the CPython runtime, `bytes` objects are immutable and allocated through internal memory pools (`obmalloc` arenas). When Python handles cryptographic plaintext or keys, the garbage collector may copy or defer freeing these buffers, making deterministic zeroization impossible in Python.
> **Fix & Control-Plane Boundary:** All operational command-and-control loops and active traffic transit run strictly in the native Rust binary (`secure-transmit node`, `secure-transmit terminal`, `secure-transmit channel`). Native Rust enforces memory-locking (`VirtualLock` on Windows / `mlock` on POSIX), `ZeroizeOnDrop`, and explicit compiler barriers (`compiler_fence(Ordering::SeqCst)`). The Python runtime is restricted solely to offline build orchestration, automated testing, and non-transit utilities, strictly prohibiting any network or key transit through Python in production (`P2P_PRODUCTION=1`).

> [!WARNING]
> **STATISTICAL TRAFFIC ANALYSIS RESISTANCE SCOPE:**  
> Constant-rate traffic shaping (50ms interval) provides statistical masking against localized ISP/packet sniffers. It does not provide mathematical security against a global passive adversary with full autonomous network vantage points.
> **Implemented Layered Countermeasures & Mathematical Boundary (See [Section 3.12](#312-keystroke-timing-decoupling-isochronous-wire-pacing--memoryless-poisson-camouflage)):** To close every solvable metadata leakage vector around single-circuit Tor/constant-rate shaping, the native Rust data plane additionally implements `PacedKexConfig` `496B` Tamaraw handshake pacing from byte 0, `--tor-circuits 2..=4` Conflux-style multipath striping via `TorClient::isolated_client()`, `--min-session-cells` fixed-volume session window cell padding, `STMIX1` `1..=4`-hop Post-Quantum `ML-KEM-1024` layered onion mixing with Stop-and-Go Poisson relays (`mix-keygen`/`mix-seal`/`mix-peel`/`mix-decoy`/`mix-relay`), `BP7AN1` Key-Private sealed-sender `>= 16 KiB` DTN dead-drops (`dtn-seal --anonymous`/`dtn-decoy`), and `2..=8`-server Information-Theoretic XOR-PIR (`pir-query`/`pir-serve`/`pir-recover`/`pir-server`/`pir-fetch`). Low-latency bidirectional links still face the information-theoretic Anonymity Trilemma against an omniscient GPA, whereas `STMIX1` and IT-XOR-PIR achieve strong unlinkability when deployed with independent crowd mix volume and >=1 non-colluding hop/mirror.

---

## 0.1 Complete Layer-by-Layer Security Architecture & Engineering Rationale (Layers 1–10)

Every security control in ST2027 is documented below by layer: **what is implemented in code**, **why that exact mechanism defeats threats that break weaker designs**, and **exact hardware/external boundaries** (with zero unverified accreditation claims).

| Layer | Security Objective | Concrete Implementation & Modules | Why This Choice Beats Weaker Alternatives | Honest Operational & Hardware Boundary |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Host Boot, Firmware & Bus Isolation** | `platform_hsm_interface.py` (`get_host_security_posture`), `ts_runtime.py`, `scripts/verify_host_hardening.py`, `verify_deployment.py` | Cryptography in RAM fails immediately if an unsigned kernel driver, pre-boot rootkit, or rogue PCIe/Thunderbolt device reads RAM via DMA. Auditing UEFI Secure Boot, VBS/HVCI (`VTL 1`), IOMMU / Kernel DMA Protection, Linux `kernel_lockdown`, and TPM 2.0 presence blocks execution before secret keys are unlocked on exposed hosts. | Software can inspect posture and fail-closed (`TSRequiredError`), but cannot invent physical IOMMU, VBS/HVCI, or UEFI Secure Boot enforcement where hardware/BIOS lacks it. |
| **2** | **Memory Safety, Process Hardening & TCB Split** | `rust_data_plane/src/` (`os_hardening.rs`, `memlock.rs`, `memory_guard.rs`), `ts_rt/src/lib.rs`, `--no-default-features` release binary | C/C++ network parsers suffer buffer/use-after-free bugs, and garbage-collected runtimes (`CPython`, JVM, browser DOM) copy immutable secrets across un-wipeable heap arenas and swap. Pure-Rust bounds/ownership plus `VirtualLock`/`mlock` (`LockedKey32`), `ZeroizeOnDrop`, `compiler_fence(SeqCst)`, `PAGE_GUARD` canaries, ACG/dynamic-code blocks, and crash-dump suppression isolate live secrets and strip `--lab` simulation code out at compile time. | Under `P2P_PRODUCTION=1`, Python is blocked from key/network transit (`ControlPlaneBoundaryViolation`); cold-boot DRAM attacks still require hardware encryption / physical SCIF security. |
| **3** | **Hardware Key Custody, Anti-Rollback & TPI** | `rust_data_plane/src/auth.rs` (`cryptoki` PKCS#11 v2.40: `libykcs11.dll`, `opensc-pkcs11.dll`, `cryptoki.dll`), `tpm_nv.rs` (PCR `[0,1,2,3,7]` + NV `0x01800001`), `nc3.rs`, `nc3_mpc.rs` | Disk keyfiles allow offline theft and VM/snapshot rollback attacks. Keeping `ML-DSA-87` signing keys non-exportable inside PKCS#11 HSM/smartcard silicon (`--auth-sk-file` rejected in production) or sealed to measured boot PCRs blocks extraction; TPM NVRAM monotonic counters reject stale state snapshots; and dual-smartcard Two-Person Integrity (`eam-auth-hw`) mandates distinct slots, serials, keys, PIN file/stdin custody, and $\Delta t \le 2000\text{ ms}$ hardware timestamps. | Dev machines without CCID tokens or `tpm2-nvread` intentionally show `[WARN]` in `verify_deployment.py` and fail-closed in strict production; `SoftHSM2` is strictly lab-only and refused in `P2P_PRODUCTION=1`. |
| **4** | **Post-Quantum Identity, Peer Pinning & Fault Defense** | `rust_data_plane/src/auth.rs`, `kex_auth.rs`, `x509.rs`, `pki.rs`, `pqc_algorithms.py` (`ML-DSA-87` FIPS 204, `SLH-DSA-256f` FIPS 205, RFC 9881) | Classical ECDSA/RSA fail against Shor's algorithm, Trust-On-First-Use (TOFU) permits silent initial-contact MitM, and unprotected lattice signers leak secret vectors under laser/voltage fault injection. Enforcing explicit out-of-band pinned `2592B` `ML-DSA-87` keys (zero TOFU in prod) defeats MitM + CRQCs at NIST Category 5, while mandatory in-memory **Verify-After-Sign (VAS)** halts and scrubs secrets if a faulted signature is detected. | Production native KEX pins `ML-DSA-87` + PSK; dual-signature `ML-DSA-87 + SLH-DSA-256f` hash diversity operates in `pqc_algorithms.py`; `verify-binaries` verifies native `.dll` digests out-of-process. |
| **5** | **Hybrid Post-Quantum Key Exchange & Epoch Ratchet** | `rust_data_plane/src/kex_auth.rs`, `kem.rs`, `kex_combiner.rs`, `ratchet.rs` (`SecP384r1MLKEM1024`, `--psk-file`, `FTYPE_IN_BAND_EPOCH_REKEY` `0x07`) | Single-family PQ KEMs risk future algebraic breaks; X25519 only yields 128-bit classical strength below CNSA 2.0 P-384 (192-bit); static keys lack Forward Secrecy (FS) and Post-Compromise Security (PCS). Dual-PRF `HKDF-SHA384` combines `ML-KEM-1024` + `P-384` + mandatory `256-bit PSK` + SHA-384 transcript + mutual confirm HMACs + 128-bit SAS, remaining confidential unless *all three* fail; epoch ratchets re-encapsulate every `10,000` pkts / `10 MiB` (after verifying MAC + `ML-DSA-87` sig) to heal RAM compromise. | Quarantined Python `--lab` `hybrid_kex_legacy` / `Noise_XXhfs` paths are barred when `P2P_PRODUCTION=1` or `P2P_STANDARDS_TRACK_ONLY=1`; optional `kex_combiner.rs` adds Classic McEliece 8192128f. |
| **6** | **CNSA 2.0 AEAD Record Layer, Whitening & Nonce Durability** | `rust_data_plane/src/aead.rs`, `frame.rs`, `pad.rs`, `cnsa_crypto_gateway.py` (`AES-256-GCM`, `STSTATE3` `328B` + `.seqlog`) | Non-CNSA ciphers violate cipher uniformity, random 96-bit GCM nonces face collision bounds, unpersisted counters reuse nonces after crashes, and cleartext headers reveal sequence/control types. Native Rust structurally excludes ChaCha20/Poly1305, reserves monotonic `seq` in HMAC-SHA384 `STSTATE3` + `fs2` lock **before** sealing (`Uint64BE(seq) \|\| dir \|\| 0`), masks the 11B header using `SHA384(hp_key \|\| tag)` (authenticating *unmasked* AAD), and pads cells to `{256, 512, 1232}`B quanta. | Python envelopes rely on `fsync`-persisted SQLite `gcm_nonce_ledger.db`; protection against disk-image rollback across reboots requires Layer 3 TPM 2.0 NV counters. |
| **7** | **Anti-Replay Window, Anti-DoS & Constant-Time Ops** | `rust_data_plane/src/replay.rs` (RFC 6479 1024-pkt circular bitmap), `cookie.rs`, `ct.rs`, `net.rs`, `tests/dudect_ct.rs` | Naive replay windows corrupted by unauthenticated packets enable trivial DoS, stateful handshakes suffer CPU exhaustion from `ML-KEM` floods, error replies aid RF/network scanning, and secret-dependent branches leak keys. Decoupling `check(S)` before AEAD from `mark(S)` post-GHASH stops window spoofing; stateless HMAC cookies block floods before RAM allocation; silent drops emit zero ICMP/RST probes; and branchless `ct.rs` passes DudeCT $\|t\| < 4.5$. | DudeCT detects timing variance over sample sweeps cleanly in CI, not a formal microarchitectural hardware guarantee. |
| **8** | **Metadata Defense, Embedded Tor v3, Mixnet, DTN & PIR** | `tor_transport/src/main.rs` (`arti-client 0.48.0`, `ClientAuthV3`, `vanguards = Full`, `--tor-circuits 1..4`), `shaper.rs`, `mixnet.rs` (`STMIX1`), `dtn_bundle.rs` (`BP7AN1`), `pir.rs` | External Tor SOCKS5 ports risk localhost leaks and disk key traces; standard KEX/typing leaks traffic bursts and keystroke cadence (Song et al.); single Tor circuits correlate under flow bursts; and board downloads expose message index. In-process stdin/stdout Arti keeps keys RAM-only; `496B` Tamaraw cells pace KEX from byte 0; FIFO keystroke decoupling + Poisson chaff mask local patterns; `--tor-circuits 2..4` stripes across isolated circuits; `STMIX1` (`32 KiB`) + `BP7AN1` (`>=16 KiB` IK-CCA) decouple async delivery; and `2..8`-mirror IT-XOR-PIR hides read indices. | Bounded by the Anonymity Trilemma: low-latency bidirectional transport cannot defeat an omniscient GPA watching both endpoints; async `STMIX1`/IT-PIR secrecy needs independent live mix cover and $\ge 2$ non-colluding mirrors. |
| **9** | **Cross-Domain Diodes, RED/BLACK Binding & MLS Guard** | `rust_data_plane/src/diode.rs`, `fec.rs` (Cauchy-RS over $GF(2^8)$, $K=8, M=4$), `ts_hw_layer.py` (`verify_red_black`), `blinded_cds.rs`, `cjadc2_blinded_guard.py` | Bidirectional TCP links permit reverse command/exfiltration paths back into a higher-classification enclave, wildcard binds (`0.0.0.0`/`::`) mix cleartext RED and external BLACK networks, and standard proxies decrypt payloads at boundaries. Simplex write-only sockets (`SO_RCVBUF=0`) + Cauchy-RS FEC reconstruct exact files from any $K$ of $K+M$ frames (up to 33.3% loss) with zero reverse ACK packets; RED/BLACK adapter checks enforce NIC separation; and `blinded_cds` evaluates hash-committed Bell-LaPadula dominance + keyed HMAC-SHA-384 (`48`-byte token) trapdoor word filters without payload decryption. | Physical unidirectionality strictly requires single-strand optical diode hardware; `blinded_cds.rs` uses keyed HMAC exact-token matching (not FHE). |
| **10** | **Active Defense, Tamper-Evident Audit, Supply Chain & Purge** | `rust_data_plane/src/acd.rs`, `zero_trust.rs`, `purge.rs`, `bin/verify_binaries.rs`, `audit_logging_system.py`, `scripts/verify_reproducible_build.py`, `scripts/audit_pins.py` | Unsigned native DLLs subvert Python crypto gates at startup, plain log files allow silent truncation after compromise, and `unlink()` leaves key blocks on disk. `verify-binaries` verifies SHA-384/SHA3-512 digests out-of-process alongside Ed25519 pins (`dependency_security_verifier.py`); `audit_logging_system.py` chains SHA3-256 digests with a keyed `.anchor` HMAC; ACD escalates replay/cookie anomalies through throttle/quarantine/ejection; and `purge.rs` performs NIST SP 800-88 3-pass wipe + `sync_all` + unlink plus ANSI `\x1b[2J\x1b[3J\x1b[H` console clear. | Software overwrite cannot reach SSD/NVMe controller wear-leveled spare blocks without hardware NVMe cryptographic erase; CI audits verify software pins/tests, not external ATO. |

---

## 1. Architectural Reality & Triple-Plane System Topology

The ST2027 Trusted Computing Base (TCB) maintains strict physical and logical isolation across three distinct operational planes:

```text
+---------------------------------------------------------------------------------------------------------+
|                                    REPOSITORY ARCHITECTURAL REALITY                                     |
+---------------------------------------------------------------------------------------------------------+
|                                                                                                         |
|  [PLANE 1: HIGH-ASSURANCE STANDALONE RUST DATA PLANE & TOR BRIDGE] (Production Core Target)                  |
|  * Crates: rust_data_plane/ (`secure-transmit`) + tor_transport/ (`secure-transmit-tor`, Arti 0.48.0)    |
|  * Toolchain: Pure native Rust (`--no-default-features` strips lab surfaces; zero ChaCha20, zero Tor deps)|
|  * Cryptography: Pure-Rust ML-DSA-87 + ML-KEM-1024 + P-384 (SecP384r1MLKEM1024), AES-256-GCM           |
|  * Hardware Interface: PKCS#11 v2.40 HSM silicon (cryptoki) + TPM 2.0 NVRAM Monotonic Counters          |
|  * Anti-Replay: 1024-packet circular sliding bitmask window (RFC 6479, 32 x u64 words, constant-time)  |
|  * Anti-SIGINT: 50ms constant-rate transmission clock, 256/512/1232B quantization, Poisson chaff stream  |
|  * Memory Hygiene: Explicit VirtualLock/mlock key buffers (LockedKey32), ZeroizeOnDrop, compiler fences  |
|                                                                                                         |
|  [PLANE 2: NATIVE SYSTEM SECURITY CORE CDYLIB] (Native Memory Protection Layer)                         |
|  * Directory: ts_rt/ (C-ABI shared dynamic library: ts_rt.dll / libts_rt.so)                            |
|  * Primitives: Win32 VirtualLock / POSIX mlock, Windows DPAPI CryptProtectMemory, PAGE_GUARD tripwires  |
|  * Volatile Sanitization: Multi-pass DoD 5220.22-M memory zeroization with compiler fence barriers      |
|  * Constant-Time Comparisons: tsrt_ct_equal branchless verification to prevent timing side channels     |
|                                                                                                         |
|  [PLANE 3: PYTHON MASTER CONTROL & SIMULATION ORCHESTRATOR] (Laboratory Reference & Diagnostic Surface) |
|  * Modules: secure_transmit_2027.py, secure_p2p.py, tactical_operator_console.py                        |
|  * Role: Pre-flight orchestration, hardware health audit, test harness automation, C4ISR console        |
|  * Bound Primitives: LibOQS C bindings (oqs.dll v0.16.0), Windows CNG TBS API, PyCryptodome             |
|  * Operational Constraint: Quarantined to lab/orchestration; blocked from standalone production transit |
|                                                                                                         |
+---------------------------------------------------------------------------------------------------------+
```

---

## 2. Defense Communication Topologies & Operational Doctrine (Operational Environment Matrix)

ST2027 operates across six standardized operational environments, enforcing tailored combinations of transport framing, cryptographic policy, and hardware security gates:

```text
+-----------------------------------------------------------------------------------------------------------------------------+
|                                        ST2027 OPERATIONAL DEPLOYMENT MATRIX                                                 |
+-------------------+-----------------------------+-------------------------------+--------------------------+----------------+
| Environment /     | Underlying Physical /       | Cryptographic Session         | Hardware Security Anchor | Operational    |
| Topology          | Network Transit             | & Framing Baseline            | & Anti-Rollback Gate     | Doctrine       |
+-------------------+-----------------------------+-------------------------------+--------------------------+----------------+
| 1. Tactical Radio | VHF / UHF / HF Tactical     | Stateless Cookie Gate +       | Discrete TPM 2.0 NVRAM   | Non-emitting   |
|    (DDIL Edge)    | Line-of-Sight (LOS) Datagram| Fixed 1232B Cell Quantization | Monotonic Counter        | Silent-Drop    |
+-------------------+-----------------------------+-------------------------------+--------------------------+----------------+
| 2. Adversarial    | Public Internet / Multi-Hop | Noise_XXhfs Handshake +       | Host-hardened UEFI /     | Continuous     |
|    Public WAN     | Tor v3 Onion Transport      | SecP384r1MLKEM1024 hybrid     | VBS / HVCI Hypervisor    | 50ms Pacing    |
+-------------------+-----------------------------+-------------------------------+--------------------------+----------------+
| 3. Cross-Domain   | Simplex Physical Optical    | Cauchy-Reed-Solomon MDS FEC   | Physically Severed       | Unidirectional |
|    (RED / BLACK)  | Single-Strand Fiber Glass   | over GF(2^8) (K=8, M=4)       | Return Optic Strand      | Zero-ACK Wire  |
+-------------------+-----------------------------+-------------------------------+--------------------------+----------------+
| 4. Air-Gapped     | Removable Physical Media    | Offline Removable Envelopes + | Threshold 3-of-5         | SCIF Couriers  |
|    Enclave        | (USB / Solid-State Drive)   | Monotonic Sequence Token      | Custodian Quorum Signatures| Manual Key Fill|
+-------------------+-----------------------------+-------------------------------+--------------------------+----------------+
| 5. Joint Mesh     | Tactical IP MANET /         | In-Band Epoch Rekeying (CER) +| PKCS#11 Hardware HSM     | Multi-Domain   |
|    (CJADC2)       | Link-16 Tactical Data Net   | MIL-STD-6090 CoT XML + ML-DSA | Silicon (YubiKey 5 FIPS) | Low-Latency    |
+-------------------+-----------------------------+-------------------------------+--------------------------+----------------+
| 6. Strategic NC3  | Dedicated Defense Switched  | Concurrent Dual-Smartcard     | Independent Hardware USB | Two-Person     |
|    Command Node   | Network (DSN) / Fiber Ring  | Split Knowledge + Delta-t<=2s | CCID Readers (Slots 0/1) | Integrity (TPI)|
+-------------------+-----------------------------+-------------------------------+--------------------------+----------------+
```

### Operational Rules per Topology

- **Topology 1 (Tactical Edge DDIL Radio):** Uses direct **IPv6 UDP** (never routed through Tor). Engineered for high-frequency (HF) / VHF tactical networks, unmanned aerial systems (UAS), and mobile ad-hoc networks (MANET). Eliminates TCP connection overhead. Prevents network amplification attacks via stateless cookie gates ([`rust_data_plane/src/cookie.rs`](rust_data_plane/src/cookie.rs)). Corrupted datagrams are dropped silently without ICMP or wire error emission to prevent RF direction-finding geolocation.
- **Topology 2 (Adversarial Public WAN):** Operates exclusively via privilege-separated embedded Arti (`tor_transport` / `secure-transmit-tor`, `arti-client 0.48.0` with `ArtiEphemeralKeystore` + `ClientAuthV3` Restricted Discovery + `vanguards = Full`) over anonymous stdin/stdout pipes with zero external `tor.exe` or SOCKS5 TCP loopback sockets. In-stream `Noise_XXhfs` (`SecP384r1MLKEM1024` + `ML-DSA-87` + `--psk-file`) keys flow directly in locked Rust memory with `--zero-footprint` (`--tamaraw-l` fixed 496-byte Tor relay cells + `TamarawShaper` cover padding).
- **Topology 3 (RED/BLACK Cross-Domain Boundary):** Unidirectional data transfer across physically severed optical fiber links. The transmit photodiode on the classified RED enclave pushes Cauchy-Reed-Solomon encoded frames to a receiver on the unclassified BLACK enclave; reverse propagation is physically prevented by the absent return glass (`0.000` bps backchannel).
- **Topology 4 (Air-Gapped Facility Station):** Designed for accredited SCIF operations. Ephemeral keys are exchanged using offline removable media envelopes authenticated via 3-of-5 threshold ML-DSA-87 signatures. Monotonic sequence counters prevent replay of expired command bundles.
- **Topology 5 (Joint All-Domain CJADC2 Mesh):** Tactical situational awareness tracks formatted as NATO MIL-STD-6090 Cursor-on-Target (CoT) XML authenticated with FIPS 204 ML-DSA-87 signatures.
- **Topology 6 (Strategic Command / Two-Person Rule):** Emergency Action Messages (`/eam`) require concurrent dual-officer authorization. Two distinct cryptographic signatures generated by independent authorized operator smartcards must be verified within a 2.0-second delta.

---

## 2.1. Modular Defense Subsystems & Engineering Maturity (Phases A through L)

ST2027 includes 12 modular defense subsystems spanning hardware custody, combiners, transport shaping, cross-domain filtering, and formal contracts (noting explicitly which are full wire engines vs. architectural models or hardware-dependent codecs):

| Phase | Subsystem Domain | Implemented Capabilities & Honest Scope | Implementation Modules | Verification |
| :---: | :--- | :--- | :--- | :--- |
| **A** | **seL4 Microkit MILS Spec & Model** | Architecture specification (`system.xml` + `validate_mils.py --strict`) & Red/Crypto/Black domain state model; hardware MMU isolation requires deploying on a physical seL4 Microkit image. | [`sel4_mils_appliance/`](sel4_mils_appliance/)<br>[`sovereign_sel4_appliance.py`](sovereign_sel4_appliance.py) | `cargo test --manifest-path sel4_mils_appliance/Cargo.toml`<br>`python sel4_mils_appliance/validate_mils.py --strict`<br>`pytest tests/test_sel4_mils_spec.py` |
| **B** | **Hardware Silicon Enclave** | TPM 2.0 PCR sealing `[0..7]`, PKCS#11 v2.40 HSM, Windows CNG Platform Crypto Provider, and NV anti-rollback interfaces (hardware behavior verified when TPM/HSM attached). | [`rust_data_plane/src/hardware_enclave.rs`](rust_data_plane/src/hardware_enclave.rs)<br>[`hardware_enclave_manager.py`](hardware_enclave_manager.py) | `pytest tests/test_hardware_enclave_custody.py` |
| **C** | **Multi-Assumption PQ Combiner** | 3-way hybrid key combiner (`ML-KEM-1024` + `Classic McEliece 8192128f` + 256-bit hardware PSK) under Dual/Triple-PRF HKDF-SHA384. | [`rust_data_plane/src/kex_combiner.rs`](rust_data_plane/src/kex_combiner.rs)<br>[`pqc_multi_assumption.py`](pqc_multi_assumption.py) | `pytest tests/test_pqc_multi_assumption_combiner.py` |
| **D** | **Decentralized Threshold MPC NC3** | $t$-of-$n$ blinded `FROST_P384_V2` / Schnorr threshold signing + `ML-DSA-87` genesis & quorum binding with strict $\Delta t \le 2000\text{ ms}$ skew check. | [`rust_data_plane/src/nc3_mpc.rs`](rust_data_plane/src/nc3_mpc.rs)<br>[`nc3_threshold_mpc.py`](nc3_threshold_mpc.py) | `pytest tests/test_nc3_threshold_mpc.py` |
| **E** | **Simplex Optical Diode & FEC** | Write-only UDP framing (`SO_RCVBUF=0`) with Cauchy-Reed-Solomon erasure coding ($K=8, M=4$, tolerating 33.3% loss); requires physical single-strand fiber diode for physical unidirectionality. | [`rust_data_plane/src/diode.rs`](rust_data_plane/src/diode.rs)<br>[`optical_diode_controller.py`](optical_diode_controller.py) | `pytest tests/test_optical_diode_fec.py` |
| **F** | **Chameleon Traffic Morpher** | Encapsulates encrypted cells into RFC 3550 RTP/Opus (`WebRtcMorpher`) or RFC 9369 QUIC v2 short headers (`QuicMorpher`) with anti-replay verification before demorphing. | [`rust_data_plane/src/chameleon.rs`](rust_data_plane/src/chameleon.rs)<br>[`network/traffic_morpher.py`](network/traffic_morpher.py) | `pytest tests/test_chameleon_traffic_morphing.py` |
| **G** | **Asynchronous DTN & 0-RTT Mesh** | RFC 9171 Bundle Protocol v7 (`BP7PQC`) & Key-Private sealed-sender (`BP7AN1`, `>=16 KiB` buckets) 0-RTT `ML-KEM-1024` + `ML-DSA-87` envelopes for disrupted links. | [`rust_data_plane/src/dtn_bundle.rs`](rust_data_plane/src/dtn_bundle.rs)<br>[`network/dtn_mesh_router.py`](network/dtn_mesh_router.py) | `pytest tests/test_dtn_zero_rtt_mesh.py` |
| **H** | **Ring-Signature Identity (`bLSAG`)** | Classical Ristretto255 `bLSAG` anonymous ring signatures with epoch nullifiers (`IS_POST_QUANTUM == false`; `verify_strict_pq()` refuses fail-closed until a PQ STARK/MPCitH prover is integrated). | [`rust_data_plane/src/pq_zkp.rs`](rust_data_plane/src/pq_zkp.rs)<br>[`identity/pq_zkp_verifier.py`](identity/pq_zkp_verifier.py) | `pytest tests/test_pq_zkp_identity.py` |
| **I** | **Tactical SDR DSSS Baseband Codec** | Baseband `cf32`/`cs16` I/Q synthesis & despreading using Barker-13 sync + LFSR/Gold DSSS ($N \in \{127..1023\}$) + RRC pulse shaping ($\alpha=0.35$); requires external USRP/HackRF hardware. | [`rust_data_plane/src/sdr_dsss.rs`](rust_data_plane/src/sdr_dsss.rs)<br>[`tactical_sdr_controller.py`](tactical_sdr_controller.py) | `pytest tests/test_sdr_dsss_waveforms.py` |
| **J** | **Keyed HMAC-Blinded CDS Guard** | Evaluates Bell-LaPadula clearance dominance on SHA-384 hash-committed labels/compartments and matches prohibited dictionary tokens via keyed HMAC-SHA-384 (`48`-byte) trapdoors (not FHE or regex). | [`rust_data_plane/src/blinded_cds.rs`](rust_data_plane/src/blinded_cds.rs)<br>[`cjadc2_blinded_guard.py`](cjadc2_blinded_guard.py) | `pytest tests/test_blinded_cross_domain_guard.py` |
| **K** | **Deductive Formal Code Contracts** | Kani/CBMC bounded harnesses (`rust_data_plane/tests/kani_harness.rs`), Z3 SMT contract verifier (`verify_mathematical_contracts.py`), and `formal_proofs.rs` invariant checks. | [`rust_data_plane/src/formal_proofs.rs`](rust_data_plane/src/formal_proofs.rs)<br>[`scripts/verify_mathematical_contracts.py`](scripts/verify_mathematical_contracts.py) | `pytest tests/test_formal_code_contracts.py` |
| **L** | **Free-Space Optical (FSO) Codec** | Software rateless Luby Transform (`FountainPacket`) visual/optical framing + CRC-32 + LFSR (`0x80000057`) DC-balancing scrambler; physical TEMPEST attenuation requires accredited shielded optics. | [`rust_data_plane/src/fso_transceiver.rs`](rust_data_plane/src/fso_transceiver.rs)<br>[`hardware/visual_airgap_diode.py`](hardware/visual_airgap_diode.py) | `pytest tests/test_visual_airgap_transceiver.py` |

---

## 3. Cryptographic Stack & Mathematical Specifications

The ST2027 cryptographic architecture adheres strictly to the **NSA Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)** mandate. Every cryptographic primitive, state ratchet, and wire framing structure is grounded in formal mathematical reduction proofs and verifiable algorithmic logic:

```text
+---------------------------------------------------------------------------------------------------------+
|                                    ST2027 CRYPTOGRAPHIC PRIMITIVE SUITE                                 |
+---------------------------------------------------------------------------------------------------------+
|  Primary PQC KEM       : NIST FIPS 203 ML-KEM-1024 (Module-LWE over R_q, Category 5)                   |
|  Classical Hedge KEM   : NIST FIPS 186-5 SecP384r1 (NIST P-384 ECDH, 192-bit classical security)        |
|  Hybrid Combiner       : SecP384r1 + ML-KEM-1024 (TLS 1.3 via RFC 10024; UDP/stream custom HKDF-SHA384)   |
|  Primary Digital Sig   : NIST FIPS 204 ML-DSA-87 (Module-SIS / Module-LWE, Category 5)                  |
|  State-Resistant Sig   : NIST FIPS 205 SLH-DSA-256f (Stateless Hash-Based, SHAKE-256 Fast)              |
|  Record Layer AEAD     : NIST SP 800-38D AES-256-GCM (Deterministic Composite 96-bit Nonces)           |
|  Key Derivation & PRF  : RFC 5869 HKDF-SHA384 / FIPS 202 HKDF-SHA3-512                                  |
|  Erasure Coding        : Cauchy Reed-Solomon Maximum Distance Separable (MDS) over GF(2^8) (K=8, M=4)    |
|  Anti-Replay Window    : RFC 6479 Decoupled Sliding Bitmask (1024-packet window, 32 x u64) + TPM 2.0 NV |
|  Secret Sharing (NC3)  : (2, 2) Split Knowledge (spo_dpo.py/nc3.rs) & (t,n) Shamir/Feldman (nc3_mpc.rs)|
+---------------------------------------------------------------------------------------------------------+
```

---

### 3.1 Post-Quantum Key Encapsulation Mechanism (NIST FIPS 203 ML-KEM-1024)

- **Primary Mechanism:** NIST FIPS 203 **ML-KEM-1024** (Module-Lattice-Based Key-Encapsulation Mechanism, NIST Security Category 5).
- **Mathematical Specification:**
  Let $R_q = \mathbb{Z}_q[X]/(X^n + 1)$ denote the cyclotomic polynomial ring where degree $n = 256$ and prime modulus $q = 3329$. Let module rank $k = 4$.
  Centered binomial error distribution $\beta_\eta$ of parameter $\eta = 2$ samples polynomials $f(X) = \sum_{i=0}^{255} f_i X^i$ where:

$$
f_i = \sum_{j=1}^{\eta} (a_j - b_j), \quad a_j, b_j \leftarrow_{\text{R}} \{0, 1\}
$$

  The Module Learning With Errors ($\text{M-LWE}_{k, q, \eta}$) problem requires distinguishing pairs $(\mathbf{A}, \mathbf{A}\mathbf{s} + \mathbf{e})$ from uniform random pairs $(\mathbf{A}, \mathbf{u})$ over $R_q^{k \times k} \times R_q^k$, where secret vector $\mathbf{s} \leftarrow \beta_{\eta}^k$ and error vector $\mathbf{e} \leftarrow \beta_{\eta}^k$.

- **Key Generation & Encapsulation:**
  1. $\mathbf{A} \in R_q^{k \times k} \leftarrow \mathrm{XOF}(\rho)$ where $\rho \leftarrow \{0, 1\}^{256}$.
  2. Public key $\mathbf{t} = \mathrm{Compress}_d(\mathbf{A} \mathbf{s} + \mathbf{e}, d=11) \in R_q^k$.
  3. Ephemeral encapsulation selects random message $m \leftarrow \{0, 1\}^{256}$, derives $(K, r) = \mathrm{G}(m \mathbin{\Vert} \mathrm{H}(pk))$.
  4. Ciphertext $\mathbf{u} = \mathrm{Compress}_{d_u}(\mathbf{A}^T \mathbf{r} + \mathbf{e}_1, d_u=11)$, $v = \mathrm{Compress}_{d_v}(\mathbf{t}^T \mathbf{r} + e_2 + \lceil \frac{q}{2} \rfloor m, d_v=5)$.
  5. The Fujisaki-Okamoto (FO) transform guarantees Indistinguishability under Adaptive Chosen-Ciphertext Attack (IND-CCA2).

- **Concrete Parameters & Sizes:**
  - Public Key ($pk$): $1568$ bytes ($384 \cdot k \cdot 12 / 8 + 32$).
  - Secret Key ($sk$): $3168$ bytes.
  - Ciphertext ($ct$): $1568$ bytes.
  - Shared Secret ($ss$): $32$ bytes ($256$ bits of quantum-resistant entropy).

- **Hardness Reduction & Core-SVP Security Floor:**
  Under the Primal Block-Korkine-Zolotarev (BKZ) lattice reduction algorithm, the cost to solve the underlying Shortest Vector Problem (SVP) in dimension $d = k \cdot n = 1024$ with block size $\beta$ is bounded asymptotically by:

$$
\mathcal{H}_{\text{SVP}}(\beta) \approx 2^{0.292 \beta - o(\beta)} \text{ classical operations}
$$

  Against quantum sieving algorithms, the security level exceeds $\beta \ge 850$, corresponding to $>2^{128}$ quantum gates and $>2^{256}$ classical gate operations, satisfying NIST Category 5 requirements.

---

### 3.2 Classical Hedge Primitive: NIST P-384 (`secp384r1`)

To hedge against mathematical vulnerabilities in emerging post-quantum lattice primitives, ST2027 binds an independent, classical elliptic curve Diffie-Hellman (ECDH) exchange into every session key agreement:

- **Standard:** NIST FIPS 186-5 and NIST SP 800-56A Rev 3.
- **Mathematical Specification:** Short Weierstrass elliptic curve over the prime Galois field $\mathbb{F}_p$:

$$
y^2 \equiv x^3 - 3x + b \pmod p
$$

  where the NIST prime modulus $p$ is defined as:

$$
p = 2^{384} - 2^{128} - 2^{96} + 2^{32} - 1
$$

- **Curve Constants:**
  - $p = \text{0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC}$
  - $b = \text{0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF}$
  - Base point order $n \approx 2^{384}$, cofactor $h = 1$.
- **Key Representation:**
  - Private scalar: $48$ bytes ($384$ bits).
  - Public key point: Uncompressed IEEE P1363 format ($0x04 \mathbin{\Vert} X \mathbin{\Vert} Y$, $97$ bytes) or compressed point ($0x02/0x03 \mathbin{\Vert} X$, $49$ bytes).
- **Security Floor:** Fulfills 192-bit classical cryptographic security ($\mathcal{O}(\sqrt{n}) \approx 2^{192}$ operations via Pollard's $\rho$). This satisfies the Category 5 floor of CNSA 2.0. (Legacy curves such as Curve25519 / X25519 yield only 128-bit security and are strictly quarantined from the production CNSA 2.0 wire path).

---

### 3.3 Hybrid Key Exchange Combiner (`SecP384r1MLKEM1024`)

Component pairing aligned with **CNSA 2.0 Level-5** (`SecP384r1MLKEM1024`; **IETF RFC 10024** applies to TLS 1.3 NamedGroup `0x11ED` via `tls_pq_policy.py`, whereas the custom UDP/stream handshake below reuses the component secrets with its own transcript binding):

```text
       Initiator (Alice)                                    Responder (Bob)
   =======================                               =======================
   Generate Ephemeral Keys:                              Generate Ephemeral Keys:
     (sk_ec, pk_ec)  <- P-384                              (sk_ec_b, pk_ec_b) <- P-384
     (sk_kem, pk_kem)<- ML-KEM-1024                       (sk_kem_b, pk_kem_b) <- ML-KEM-1024
               │                                                     │
               │─────── Ephemeral Bundle (pk_ec || pk_kem) ─────────>│
               │                                                     │
               │                                         Compute ECDH & KEM Encaps:
               │                                           ss_ecdh <- ECDH(sk_ec_b, pk_ec)
               │                                           (ct_kem, ss_kem) <- Encaps(pk_kem)
               │                                                     │
               │<────── Response Bundle (pk_ec_b || ct_kem) ────────│
               │
   Compute ECDH & KEM Decaps:
     ss_ecdh <- ECDH(sk_ec, pk_ec_b)
     ss_kem  <- Decaps(sk_kem, ct_kem)
               │
               ▼
   [DUAL-PRF HKDF-SHA384 COMBINER]
     ss_hybrid = ss_ecdh (48B) || ss_kem (32B)
     PRK       = HKDF-Extract(salt=TranscriptHash, IKM=ss_hybrid || PSK)
     K_session = HKDF-Expand(PRK, info="cnsa2-session-key-v1" || Context, L=32)
```

#### Dual-PRF Security Reduction Theorem

**Theorem (Hybrid Combiner IND-CCA2 Security):** Let $\mathcal{H} = \text{HKDF-Extract}$ be modeled as a dual pseudorandom function (dual-PRF). For any polynomial-time adversary $\mathcal{A}$ attacking the hybrid key exchange scheme:

$$
\mathbf{Adv}_{\text{Hybrid}}^{\text{IND-CCA2}}(\mathcal{A}) \le \min\left( \mathbf{Adv}_{\text{P384}}^{\text{CDH}}(\mathcal{A}_{\text{class}}), \mathbf{Adv}_{\text{ML-KEM-1024}}^{\text{IND-CCA2}}(\mathcal{A}_{\text{quant}}) \right) + \mathbf{Adv}_{\text{HKDF}}^{\text{dual-PRF}}(\mathcal{B})
$$

*Proof Outline:* If an adversary breaks the confidentiality of $K_{\text{session}}$, they must distinguish the output of $\text{HKDF-Extract}$ from uniform random. Since the input key material is $ss_{\text{ecdh}} \mathbin{\Vert} ss_{\text{kem}}$, by the dual-PRF property of HKDF, as long as *at least one* of $ss_{\text{ecdh}}$ or $ss_{\text{kem}}$ is computationally indistinguishable from uniform, the resulting pseudorandom key (PRK) remains statistically close to uniform, and all derived session keys maintain indistinguishability under chosen-ciphertext attack.

---

### 3.4 Post-Quantum Digital Signatures (NIST FIPS 204 ML-DSA-87)

- **Primary Authentication Mechanism:** NIST FIPS 204 **ML-DSA-87** (Module-Lattice-Based Digital Signature Standard, NIST Security Category 5).
- **Mathematical Specification:**
  Defined over ring $R_q = \mathbb{Z}_q[X]/(X^{256} + 1)$ with prime modulus $q = 8380417 = 2^{23} - 2^{13} + 1$. Matrix dimensions $(k, \ell) = (8, 7)$.
  Rejection sampling parameters: $\gamma_1 = 2^{19}$, $\gamma_2 = (q - 1)/32 = 261888$, $\beta = 120$, $\tau = 60$.
  Public matrix $\mathbf{A} \in R_q^{k \times \ell}$ is sampled from a 256-bit seed $\rho$.

- **Signing Logic with Abort (Fiat-Shamir with Aborts):**
  1. Sample masking polynomial vector $\mathbf{y} \leftarrow [-\gamma_1 + 1, \gamma_1]^\ell$.
  2. Compute $\mathbf{w} = \mathbf{A} \mathbf{y}$ and decompose high bits $\mathbf{w}_1 = \mathrm{HighBits}(\mathbf{w}, 2\gamma_2)$.
  3. Compute challenge hash polynomial $c = \mathrm{H}(\mu \mathbin{\Vert} \mathbf{w}_1) \in R_q$ where $\|c\|_\infty = 1$ and number of non-zero coefficients is $\tau = 60$.
  4. Compute candidate signature vector $\mathbf{z} = \mathbf{y} + c \mathbf{s}_1$.
  5. Check rejection conditions: if $\|\mathbf{z}\|_\infty \ge \gamma_1 - \beta$ or $\|\mathrm{LowBits}(\mathbf{A}\mathbf{y} - c\mathbf{s}_2, 2\gamma_2)\|_\infty \ge \gamma_2 - \beta$, reject and restart with fresh $\mathbf{y}$.
  6. Compute hint bitmask $\mathbf{h} = \mathrm{MakeHint}(-\mathbf{c}\mathbf{t}_0, \mathbf{w} - c\mathbf{s}_2 + c\mathbf{t}_0, 2\gamma_2)$.
  7. Return signature $\sigma = (\mathbf{z}, \mathbf{h}, c)$.

- **Parameters & Wire Format:**
  - Public Key: $2592$ bytes.
  - Secret Key: $4896$ bytes.
  - Signature: $4627$ bytes.

- **Mandatory In-Memory Verify-After-Sign (VAS):**
  Lattice signature schemes are vulnerable to laser, electromagnetic, and voltage fault injection attacks (e.g. CHES 2024 / IACR ePrint 2025/2009). If a single coefficient in $\mathbf{z}$ is faulted during computation, the signature leaks secret key coordinates. ST2027 implements strict in-memory Verify-After-Sign before emitting signatures to wire or disk:

$$
\text{If } \mathrm{Verify}(M, \sigma, pk) \ne \text{VALID} \implies \mathrm{ZeroizeMemory}(sk) \land \mathrm{Halt}(\text{FaultInjectionDetected})
$$

---

### 3.5 Quantum Threat Model & Asymptotic Complexity Comparison

ST2027 explicitly accounts for quantum adversaries equipped with Shor's and Grover's quantum algorithms operating against classical and post-quantum cryptosystems:

| Cryptographic Primitive | Classical Cryptanalysis Complexity | Quantum Cryptanalysis (Shor's Algorithm) | Quantum Cryptanalysis (Grover's Algorithm) | Post-Quantum Residual Security Margin |
| :--- | :---: | :---: | :---: | :---: |
| **RSA-4096** | $\mathcal{O}\left(e^{(1.92 + o(1))(\ln N)^{1/3}(\ln \ln N)^{2/3}}\right)$ (GNFS) | $\mathcal{O}((\log N)^3) \approx 6.8 \times 10^{10}$ ops | N/A | **0 bits (Completely Broken)** |
| **ECDH Curve25519** | $\mathcal{O}(2^{128})$ ops (Pollard's $\rho$) | $\mathcal{O}((\log p)^3) \approx 1.6 \times 10^7$ ops | N/A | **0 bits (Completely Broken)** |
| **ECDH NIST P-384** | $\mathcal{O}(2^{192})$ ops (Pollard's $\rho$) | $\mathcal{O}((\log p)^3) \approx 5.6 \times 10^7$ ops | N/A | **0 bits (Completely Broken)** |
| **AES-256-GCM** | $\mathcal{O}(2^{256})$ ops (Exhaustive Search) | Inapplicable | $\mathcal{O}(2^{128})$ oracle queries | **128 bits (Category 5 Hardened)** |
| **SHA-384 / SHA3-512** | $\mathcal{O}(2^{192}) / \mathcal{O}(2^{256})$ (Collision) | Inapplicable | $\mathcal{O}(2^{128}) / \mathcal{O}(2^{170})$ queries (BHT) | **128+ bits (Pre-image / Collision Safe)** |
| **ML-KEM-1024** | $\mathcal{O}(2^{292})$ operations (Core-SVP) | Polynomial-time Shor algorithm **fails** | $\mathcal{O}(2^{165})$ quantum sieving ops | **Category 5 (> 128 quantum bits)** |
| **ML-DSA-87** | $\mathcal{O}(2^{278})$ operations (Core-SVP) | Polynomial-time Shor algorithm **fails** | $\mathcal{O}(2^{155})$ quantum sieving ops | **Category 5 (> 128 quantum bits)** |
| **SLH-DSA-256f** | $\mathcal{O}(2^{256})$ operations (Hash Tree) | Polynomial-time Shor algorithm **fails** | $\mathcal{O}(2^{128})$ quantum oracle queries | **128 bits (Stateless Hash Proof)** |

---

### 3.6 Continuous Epoch Ratchet (CER / SPQR-Style Post-Compromise Security)

To guarantee immediate **Forward Secrecy (FS)** and **Post-Compromise Security (PCS)** in long-lived operational channels, ST2027 implements the Continuous Epoch Ratchet:

```text
    Root Key Chain (HKDF-SHA384)                     Message Key Chain (AES-256-GCM)
   ===============================                   ===============================
             RK_0
              │
              ├── [Rekey Trigger: 10k msgs / 10 MB / manual /rekey]
              │   Generate fresh (pk_kem, sk_kem)
              │   Emit Frame 0x07 (FTYPE_IN_BAND_EPOCH_REKEY)
              │   Encaps(pk_kem) -> (ct_kem, ss_kem)
              │
              ▼
   (RK_1, CK_1) = HKDF-Extract(RK_0, ss_kem) ────────>  CK_1 (Chain Key)
              │                                           │
              │                                           ├── MK_1,0 = HKDF-Expand(CK_1, "msg" || 0)
              │                                           ├── MK_1,1 = HKDF-Expand(CK_1, "msg" || 1)
              ▼                                           ▼
             RK_1                                        MK_1,n (Zeroized after use)
```

- **Mathematical Recurrence Relations:**
  For epoch index $e \ge 0$ and intra-epoch message index $j \ge 0$:

$$
\begin{aligned}
(\text{RK}_{e+1}, \text{CK}_{e+1}) &\leftarrow \text{HKDF-Extract}\left(\text{RK}_e, ss_{\text{kem}}^{(e+1)}\right) \\
\text{CK}_{e+1, j+1} &\leftarrow \text{HKDF-Expand}\left(\text{CK}_{e+1, j}, \text{"chain-advance"}, 32\right) \\
\text{MK}_{e+1, j} &\leftarrow \text{HKDF-Expand}\left(\text{CK}_{e+1, j}, \text{"msg-key"} \mathbin{\Vert} \mathrm{uint64}(j), 32\right)
\end{aligned}
$$

- **Healing Guarantee (Post-Compromise Security):**
  If an adversary compromises internal state $(\text{RK}_e, \text{CK}_e)$ at epoch $e$, upon the execution of an uncompromised asymmetric KEM encapsulation step at epoch $e+1$, the adversary's advantage to distinguish $\text{RK}_{e+1}$ or any future message keys $\text{MK}_{e+1, j}$ from random drops to negligibility:

$$
\mathbf{Adv}_{\text{PCS}}(\mathcal{A}) \le \mathbf{Adv}_{\text{ML-KEM-1024}}^{\text{IND-CCA2}}(\mathcal{A}) + \epsilon_{\text{HKDF}}
$$

---

### 3.7 Deterministic Composite Nonces & Nonce Collision Proof (NIST SP 800-38D §8.2.1)

AES-256-GCM fails catastrophically if a nonce is repeated under the same key: two distinct ciphertexts sharing a nonce allow an adversary to solve for the GHASH authenticator key $H = \mathrm{AES}_K(0^{128})$ via polynomial root-finding over $\mathrm{GF}(2^{128})$, enabling universal tag forgery.

- **Native Rust Data-Plane 96-Bit Nonce Layout ([`rust_data_plane/src/aead.rs`](rust_data_plane/src/aead.rs)):**

$$
IV_{96} = \mathrm{Uint64BE}(\mathrm{seq}) \mathbin{\Vert} \text{DirectionByte}_8 \mathbin{\Vert} 0x000000_{24}
$$

  where `DIR_SEND = 0x00` and `DIR_RECV = 0x01`, and `seq` is reserved strictly monotonically before encryption via HMAC-SHA384-authenticated state (`STSTATE3`, 328 bytes), append-only `.seqlog` journaling, and optional hardware TPM 2.0 NV counters (`P2P_TPM_NV_INDEX`).

- **Python Orchestration Durable Nonce Layout ([`cnsa_crypto_gateway.py`](cnsa_crypto_gateway.py)):**

$$
IV_{96} = \text{FixedKeyBoundContext}_{32} \mathbin{\Vert} \mathrm{Uint32BE}(\text{durable\_epoch}) \mathbin{\Vert} \mathrm{Uint32BE}(\text{seq})
$$

  backed by an `fsync`-persisted SQLite monotonic epoch ledger (`gcm_nonce_ledger.db`) across process restarts and forks (plus XAES-256-GCM domain separation).

- **Mathematical Nonce Collision Proof:**
  Let $N_{\max} = 2^{64} - 1$ (native) or $2^{32}$ invocations per persistent epoch (gateway). For any session key $K$ and direction $d \in \{0x00, 0x01\}$:

$$
\forall i, j \in \{0, 1, \dots, N_{\max}\}, \; i \ne j \implies \mathrm{Uint64BE}(i) \ne \mathrm{Uint64BE}(j) \implies IV_i \ne IV_j
$$

  Furthermore, across full-duplex communication channels:

$$
\text{DIR\_SEND} = 0x00 \ne 0x01 = \text{DIR\_RECV} \implies IV_{\text{send}} \cap IV_{\text{recv}} = \emptyset
$$

  Therefore, the collision probability under single-direction counter invariants is zero ($P(\text{Nonce Collision}) = 0$). This eliminates the birthday-bound vulnerability of purely random 96-bit nonces ($P(\text{Collision}) \approx m^2 / 2^{97}$). When sequence space exhausts or the monotonic ledger detects rollback, the gate latches closed fail-closed.

---

### 3.8 Systematic Cauchy-Reed-Solomon Forward Error Correction over $\mathrm{GF}(2^8)$

For unidirectional optical data diodes and simplex tactical channels where reverse ACKs are physically prohibited, ST2027 implements **Cauchy Reed-Solomon Maximum Distance Separable (MDS)** erasure coding:

- **Galois Field Definition:**
  $\mathrm{GF}(2^8)$ constructed modulo the primitive irreducible polynomial:

$$
p(X) = X^8 + X^4 + X^3 + X^2 + 1 \quad (\text{hex: } 0x11D)
$$

  Field multiplication $a \otimes b$ and inversion $a^{-1}$ are computed in constant time using log/antilog tables or branchless carry-less multiplication (`CLMUL` / `pmull`).

- **Cauchy Generator Matrix Construction:**
  Let $K = 8$ data symbols, $M = 4$ parity symbols, total codewords $N = K + M = 12$.
  Select two disjoint sets of distinct non-zero field elements $X = \{x_0, \dots, x_{M-1}\}$ and $Y = \{y_0, \dots, y_{K-1}\}$ such that $X \cap Y = \emptyset$.
  The Cauchy matrix $\mathbf{A} \in \mathrm{GF}(2^8)^{M \times K}$ is defined by:

$$
A_{i, j} = \frac{1}{x_i \oplus y_j}, \quad i \in \{0, \dots, M-1\}, \; j \in \{0, \dots, K-1\}
$$

  The systematic generator matrix $\mathbf{G} \in \mathrm{GF}(2^8)^{N \times K}$ is:

$$
\mathbf{G} = \begin{bmatrix} \mathbf{I}_K \\ \mathbf{A} \end{bmatrix}
$$

- **Cauchy Double Determinant Theorem & Non-Singularity Proof:**
  By Cauchy's theorem, every square submatrix $\mathbf{A}_{\text{sub}} \in \mathrm{GF}(2^8)^{m \times m}$ formed from rows $I \subseteq \{0, \dots, M-1\}$ and columns $J \subseteq \{0, \dots, K-1\}$ ($|I| = |J| = m$) has determinant:

$$
\det(\mathbf{A}_{\text{sub}}) = \frac{\prod_{i < i' \in I} (x_i \oplus x_{i'}) \prod_{j < j' \in J} (y_j \oplus y_{j'})}{\prod_{i \in I, j \in J} (x_i \oplus y_j)}
$$

  Because all $\{x_i\}$ are pairwise distinct, all $\{y_j\}$ are pairwise distinct, and $X \cap Y = \emptyset$, every factor in the numerator is non-zero, and every denominator term is non-zero and finite. Consequently:

$$
\det(\mathbf{A}_{\text{sub}}) \ne 0
$$

  **MDS Property:** Every $K \times K$ submatrix of $\mathbf{G}$ is non-singular. The receiver can reconstruct the complete original $K$ data blocks from *any* $K$ received blocks out of the $N = 12$ transmitted blocks via Gauss-Jordan matrix inversion over $\mathrm{GF}(2^8)$, tolerating up to $M = 4$ arbitrary dropped frames ($33.3\%$ packet erasure rate).

---

### 3.9 Nuclear Command & Control (NC3) Information-Theoretic $(2, 2)$ Secret Sharing

High-consequence nuclear directives (Emergency Action Messages `/eam`, emergency station purge) enforce hardware-anchored **Two-Person Integrity (TPI)**:

- **Mathematical Formulation:**
  Let master directive secret $S \in \mathbb{F}_2^{256}$.
  Officer 1 receives independent random share $S_1 \leftarrow_{\text{R}} \mathbb{F}_2^{256}$.
  Officer 2 receives share $S_2 = S \oplus S_1 \in \mathbb{F}_2^{256}$.
  Reconstruction requires bitwise addition over $\mathbb{F}_2$:

$$
S = S_1 \oplus S_2
$$

- **Shannon Perfect Secrecy Proof:**
  Let random variable $S$ have arbitrary prior distribution $P(S = s)$. For any candidate secret $s \in \mathbb{F}_2^{256}$ and observed individual share $s_1 \in \mathbb{F}_2^{256}$:

$$
P(S = s \mid S_1 = s_1) = \frac{P(S_1 = s_1 \mid S = s) \cdot P(S = s)}{P(S_1 = s_1)} = \frac{2^{-256} \cdot P(S = s)}{2^{-256}} = P(S = s)
$$

  Therefore, conditional entropy satisfies:

$$
H(S \mid S_1) = H(S) \iff I(S; S_1) = 0
$$

  An adversary possessing Officer 1's smartcard gains zero Shannon mutual information regarding $S$; secrecy is information-theoretic ($I(S; S_1) = 0$) against any adversary restricted to one share.

- **Temporal Hardware Window Verification:**
  Let $t_1$ and $t_2$ be monotonic hardware timestamps generated by Officer 1 and Officer 2 smartcard cryptographic tokens. The directive is executed if and only if:

$$
\Delta t = |t_1 - t_2| \le 2000 \text{ ms} \quad \land \quad \mathrm{OfficerRosterVerify}(\sigma_1, \sigma_2) = \text{TRUE}
$$

---

### 3.10 Side-Channel Timing Immunity & Welch's $t$-Test Formulation (DudeCT)

All secret-dependent comparisons (MAC tags, cryptographic keys, authentication tickets) are evaluated in constant time to prevent cache-timing and branch-predictor timing side-channel attacks.

- **Branchless Byte Equality Formulation:**
  For secret byte buffers $\mathbf{a}, \mathbf{b} \in \{0, 1\}^n$:

$$
\mathrm{ct\_eq}(\mathbf{a}, \mathbf{b}) = 1 - \left( \left( \bigvee_{i=0}^{n-1} (a_i \oplus b_i) \right) \gg 7 \right)
$$

  Executed with branchless SIMD or bitwise arithmetic; zero execution branches depend on secret operands.

- **DudeCT Welch's $t$-Test Hypothesis Formulation:**
  Timing distributions for fixed vs random secret inputs are measured over $N \ge 10^5$ iterations. Let $(\bar{X}_0, s_0^2, n_0)$ and $(\bar{X}_1, s_1^2, n_1)$ denote sample statistics for class 0 and class 1.
  The Welch's $t$-statistic is defined as:

$$
t = \frac{\bar{X}_0 - \bar{X}_1}{\sqrt{\frac{s_0^2}{n_0} + \frac{s_1^2}{n_1}}}
$$

  Degrees of freedom $\nu$ are estimated via the Welch-Satterthwaite equation:

$$
\nu \approx \frac{\left( \frac{s_0^2}{n_0} + \frac{s_1^2}{n_1} \right)^2}{\frac{(s_0^2 / n_0)^2}{n_0 - 1} + \frac{(s_1^2 / n_1)^2}{n_1 - 1}}
$$

  **Decision Rule:**

- If $|t| < 4.5$: No statistically significant timing difference was detected at the $4.5\sigma$ Welch threshold over $N$ samples (empirical leakage regression passes; failing to reject $H_0$ is a statistical screen, not a formal proof of zero hardware leakage).
- If $|t| \ge 4.5$: The null hypothesis is rejected; potential timing leakage detected.
  All production primitives in [`rust_data_plane/tests/dudect_ct.rs`](rust_data_plane/tests/dudect_ct.rs) verify $|t| < 4.5$.

---

### 3.11 Decoupled Sliding Anti-Replay Bitmask State Machine (RFC 6479)

To prevent replay Denial-of-Service and packet reinjection over untrusted networks, the native data plane ([`rust_data_plane/src/replay.rs`](rust_data_plane/src/replay.rs)) implements an RFC 6479 decoupled circular bitmap (`WINDOW_WORDS = 32`, `WINDOW_SIZE = 1024` packets):

```text
               RFC 6479 Decoupled Sliding Window (1024-Packet Circular Bitmap Ring)
   =================================================================================
     [ Expired Frame Zone ]  │        [ Active Sliding Window: 1024 Bits ]         │ [ Future Zone ]
     Seq <= H - 1024         │        H - 1023 <= Seq <= H                         │ Seq > H
   ──────────────────────────┼─────────────────────────────────────────────────────┼────────────────
     DROP IMMEDIATELY        │   Read-only check((seq/64)%32, seq%64):             │ Wait for AEAD:
     No state modification   │     Bit == 1 -> DROP (Duplicate Replay)             │   Verify AEAD tag
                             │     Bit == 0 -> Decrypt AEAD; if valid -> mark()    │   Advance H <- Seq
   =================================================================================
```

- **Algorithmic State Invariants:**
  1. Let $H$ (`last_seq`) be the highest valid sequence number decrypted so far (and `seq == 0` is unconditionally rejected).
  2. Let circular bitmap $\mathbf{W}$ consist of $32 \times 64$-bit words (`2048` physical bit slots covering a `1024`-packet window without trailing-edge aliasing).
  3. **Read-only pre-authentication check** (`check(S)`) before AEAD decryption, followed by **post-authentication state update** (`mark(S)`) only after the AES-256-GCM GHASH tag succeeds:

$$
\mathrm{Action}(S) = \begin{cases}
\text{Drop}, & \text{if } S = 0 \lor H - S \ge 1024 \quad \text{(Zero / Expired)} \\
\text{Drop}, & \text{if } S \le H \land \mathbf{W}[(S / 64) \bmod 32]_{S \bmod 64} = 1 \quad \text{(Duplicate)} \\
\text{Accept (post-AEAD) } \land \mathrm{mark}(S), & \text{otherwise (In-Window Valid or } S > H\text{)}
\end{cases}
$$

- **Persistent State Across Restarts:** All 32 bitmap words (`256` bytes) plus `last_seq` are serialized into the HMAC-SHA384-authenticated `STSTATE3` state file (`328` bytes total) so replay history is preserved across process restarts.

### 3.12 Keystroke Timing Decoupling, Isochronous Wire Pacing & Memoryless Poisson Camouflage

In 2001, Song, Wagner, and Tian demonstrated that interactive encrypted connections (such as SSH) leak sensitive typed contents through packet inter-arrival times analyzed via Hidden Markov Models (HMMs). Furthermore, fixed-rate isochronous traffic streams can exhibit statistical correlation signatures when tracked across multiple autonomous network fabrics by a Global Passive Adversary (GPA). To defeat this threat class:

- **FIFO Keystroke Decoupling:** Operator keystrokes in the native terminal (`secure-transmit terminal`) are ingested into an internal FIFO buffer without generating immediate outbound packets.
- **Isochronous Pacing Engine (20 Hz / 50ms):** Network wire frames are emitted strictly on tick boundaries generated by high-resolution monotonic clocks (`QueryPerformanceCounter` on Windows, `clock_gettime(CLOCK_MONOTONIC)` on Linux).
- **Memoryless Poisson Traffic Camouflage:** In addition to isochronous fixed ticks, the engine supports continuous memoryless Poisson cover pacing (`--poisson`, `P2P_POISSON_CHAFF=1`). Inter-transmission delays $T$ are sampled from a negative-exponential probability distribution:

$$
f(t) = \lambda e^{-\lambda t}, \quad t \ge 0
$$

where $\lambda = 1000 / \text{interval}$ (mean frequency $\lambda$ Hz). Because exponential inter-arrivals satisfy the strict memoryless property:

$$
P(T > t + s \mid T > s) = P(T > t)
$$

an external adversary observing packet departure events learns zero statistical information about when the next packet will be emitted or whether a packet contains encrypted payload data or CSPRNG chaff.

- **Chaff Injection (`FTYPE_CHAFF`):** If no operator keystrokes or data frames are queued when the tick fires, a fixed-quantum pseudorandom chaff frame (Type `0xFF`) is encrypted and transmitted (`1232B` UDP datagram / `496B` Tor-cell stream frame).
- **Constant-Quantum Paced Stream KEX (`PacedKexConfig`):** In `--transport stream` and `--tor` modes, `Noise_XXhfs` (`M1`/`M2`/`M3`) is segmented and Tamaraw-padded with CSPRNG cover cells strictly into fixed `quantum` (`496B`) cells from byte 0 (`in_stream_kex_paced_*`), eliminating the unshaped ~1.6 KB / ~8.9 KB / ~6.0 KB handshake burst fingerprint on the wire and inside the `secure-transmit-tor` IPC boundary (`--quantum` guard).
- **Session-Edge & Bandwidth Trade-Off Controls:** `--pre-cover-ticks` / `--post-cover-ticks` smear session start/stop transitions, and `--burst-only` switches `TamarawShaper` to finite `L`-cell burst-tail padding (omitting continuous idle ticks). Consistent with the Anonymity Trilemma (Das et al., CCS '18) and statistical disclosure / intersection limits, low-latency point-to-point transport (even over Tor v3 with `Vanguards::Full`) still cannot provide mathematical unlinkability against an omniscient Global Passive Adversary (GPA) observing both endpoints simultaneously.
- **Relay & Dead-Drop Sealed-Sender Metadata Privacy (`BP7AN1`, `BP7AN2` & `dtn-decoy`):** When latency tolerance allows asynchronous store-and-forward transfer, `dtn-seal --anonymous` wraps the `BP7PQC` 0-RTT bundle inside a `BP7AN1` outer container (`ML-KEM-1024` + `AES-256-GCM` padded to fixed power-of-2 buckets `>= 16 KiB`). For maximum 2027+ hedged assurance against lattice cryptanalysis, `dtn-seal --v2` seals bundles into an exact uniform `98,304 B` (`96 KiB`) `BP7AN2` envelope combining `ML-KEM-1024` + NIST Level-5 `HQC-256` + optional OOB PSK via NIST SP 800-227 `KeyCombine`, `AES-256-CTR + HMAC-SHA-384` (Encrypt-then-MAC), optional `--otp-pad-file` XOR masking, and inner `Sign-then-Encrypt` dual signatures (`ML-DSA-87` + FIPS 205 `SLH-DSA-SHA2-256s`). `dtn-decoy [--v2]` generates wire-indistinguishable cover envelopes, and `dtn-open` enforces pinned verification + constant-time decapsulation.
- **Post-Quantum Multi-Hop Outfox Mixnet (`STMIX1`/`STMIX2`), Byzantine $\mathrm{GF}(2^{16})$ IT-PIR (`PIRQ2`/`PIRR2`) & Strategic Mode:**
  - `--tor-circuits 2..4` ([`tor_transport/src/main.rs`](tor_transport/src/main.rs)) stripes quantum-enforced Tor cells across `N` independent `TorClient::isolated_client()` circuits in tactical mode; `--strategic-mode` / `P2P_STRATEGIC_MODE=1` locks `--tor-circuits 1` (preserving single-guard `Vanguards::Full` invariants), refuses clearnet `--transport udp|stream` and `--chameleon` mimicry, and mandates `--v2` 5-hop mixing and `--byzantine` PIR.
  - `mixnet.rs` implements both `STMIX1` (`32 KiB`, `1..4` hops, Stop-and-Go Poisson delays) and `STMIX2` (`128 KiB = 131,072 B`, up to 5 hops combining `ML-KEM-1024` + `Classic McEliece 8192128f` + `EtM AES-256-CTR+HMAC-SHA-384` + `SHA-384` `--replay-db`), plus `Stmix2EpochBatcher` (`--epoch-ms`) with CSPRNG differential-privacy cover injection (`--dp-dummies`), Fisher-Yates batch shuffling, and self-addressed loopback heartbeats that abort the epoch on `$n-1$` blending attacks.
  - `pir.rs` (`PIRQ1`/`PIRR1`) provides `2..=8`-server IT-XOR-PIR, while `pir_byzantine.rs` (`PIRQ2`/`PIRR2`: `--byzantine --threshold T --min-responses M`, `pir-pack --ring`) upgrades dead-drop retrieval to $\mathrm{GF}(2^{16})$ Shamir secret sharing using branchless constant-time arithmetic (`gf16_mul`, zero lookup tables) and Devet-Goldberg-Heninger coalition consensus, tolerating offline mirrors and active corruptors across all word offsets (`pir-query`/`pir-serve`/`pir-recover`/`pir-server`/`pir-fetch`).

#### Peer-Reviewed GPA & Traffic-Analysis Boundary (Solved vs. Out-of-Scope / Bounded)

| Threat / Problem Class | Research Status & Citation | ST2027 Status & Code/Spec Mapping |
| :--- | :--- | :--- |
| **Clear Handshake Burst & IPC Cell Leakage** | Solved via constant-quantum handshake framing (`Tamaraw`, Cai et al. CCS '14) | **Implemented:** `PacedKexConfig` / `in_stream_kex_paced_{initiator,responder}` (`496B` cells from byte 0 in `stream_transport.rs`) + MILS `--quantum` guard (`tor_transport/src/main.rs`). |
| **Session-Edge Timing, Session Size & Idle Bloat** | Solved via Poisson cover, edge smearing, fixed windows & burst tails (`Shmatikov`/`Tamaraw`) | **Implemented:** `--poisson`, `--pre-cover-ticks`, `--post-cover-ticks`, `--burst-only`, `--min-session-cells` (`shaper.rs`/`main.rs`), deferred `EMIT_MSG` logs, RAM-only UDP KEX. |
| **Single-Circuit Flow Correlation & Guard Narrowing** | Mitigated via Conflux multipath splitting (`Tor Prop 329`), Restricted Discovery & Layer 2/3 Vanguards | **Implemented:** `--tor-circuits 1..4` (`TorClient::isolated_client()` + `BTreeMap` reorder in `tor_transport/src/main.rs`), `ClientAuthV3`, `vanguards = Full`, `--tor-bridge-sha384`, `--pt-sha384`. |
| **Relay / Dead-Drop Metadata, Route Hop & Index Leakage** | Solved via `Outfox`/`Sphinx` (2024/2025), Key-Private `IK-CCA` Sealed Sender, and `k`-Server IT-XOR-PIR (`Chor et al.`) | **Implemented:** `BP7AN1` (`dtn_bundle.rs`), 4-hop `STMIX1` Stop-and-Go onion relays (`mixnet.rs`: `mix-seal`/`mix-relay`/`mix-decoy`), and `2..8`-mirror IT-XOR-PIR (`pir.rs`: `pir-query`/`pir-serve`/`pir-recover`). |
| **Independent Crowd Traffic & Non-Colluding Mirrors** | Operational prerequisite (`Loopix` USENIX '17, `Chor et al.` FOCS '95, `OMR` CRYPTO '22) | **Deployment Prerequisite:** Defeating an omniscient GPA mathematically requires active independent relays/peers supplying Stop-and-Go mix cover and `>= 2` non-colluding mirrors (or external FHE OMR servers for 1-server boards). |
| **Omniscient GPA on Low-Latency Flows & Long-Term Intersection (SDA)** | **Mathematically Bounded** by the Anonymity Trilemma ($2^{\ell}(\beta + p') \ge 1$, Das et al. IEEE S&P '18 / PETS '20) and Danezis Statistical Disclosure | **Explicitly Disclosed Non-Claim:** Low-latency point-to-point streams (even multipath Tor `--tor-circuits 4`) cannot defeat an omniscient GPA watching both ends simultaneously; long-term human uptime churn still leaks relationships unless endpoints stay active or use async `STMIX1` + `BP7AN1`. |

### 3.13 Stateless Anti-DoS Cookie Challenge Gate

To protect tactical radio endpoints against unauthenticated computational resource exhaustion (amplification flooding), ST2027 implements a stateless cryptographic cookie challenge mechanism modeled after WireGuard and DTLS 1.3 ([`rust_data_plane/src/cookie.rs`](rust_data_plane/src/cookie.rs)):

- Under high load, responder nodes do not allocate state or perform expensive ML-KEM decapsulation.
- Instead, the responder replies with a stateless HMAC cookie bound to the initiator's IP, port, and a local rotating secret key.
- The initiator must solve a proof-of-work puzzle and return the valid cookie before the handshake state is allocated in host memory.

### 3.14 Multi-Level Security (MLS) & Cryptographic Compartments

ST2027 enforces **Bell-LaPadula Multi-Level Security (MLS)** properties ("no read up", "no write down") at the cryptographic layer ([`cjadc2_cross_domain_guard.py`](cjadc2_cross_domain_guard.py), [`rust_data_plane/src/zero_trust.rs`](rust_data_plane/src/zero_trust.rs)):

- Cryptographic compartment keys are derived via standard HKDF-SHA3-512:

$$
K_{\text{compartment}} = \text{HKDF-SHA3-512}(K_{\text{master}}, \text{Label} \parallel \text{Classification} \parallel \text{Compartment})
$$

- Cryptographic keys for compartments cannot be computed from or downgraded to lower classification keys.

### 3.15 Active Cyber Defense (ACD Engine) & Continuous Zero Trust Evaluation

Operating under DoD Continuous Authority to Operate (cATO) principles, the native data plane includes an embedded Active Cyber Defense (ACD) state engine ([`rust_data_plane/src/acd.rs`](rust_data_plane/src/acd.rs)) and NIST SP 800-207 continuous zero trust evaluation ([`rust_data_plane/src/zero_trust.rs`](rust_data_plane/src/zero_trust.rs)):

- **Real-Time Threat Triggers:** Tracks anomalous telemetry including duplicate replay spikes, unauthenticated cookie floods, framing errors, and out-of-order bounds violations.
- **Graduated Defensive Playbooks:**
  - *Level 1 (Pacing Distortion):* Injects burst chaff to mask anomalous traffic signatures.
  - *Level 2 (Dynamic Throttle):* Enforces microsecond backoff on suspected probing vectors.
  - *Level 3 (Session Quarantine):* Severely restricts compartment clearances to unclassified metadata.
  - *Level 4 (Fail-Closed Ejection):* Drops session context, alerts local operator, and commits peer identifier to temporary hardware blacklists.
- **NIST SP 800-207 Dynamic Scoring:** Maintains an adaptive trust score ($0 \le S \le 100$) based on continuous behavioral verification. Transmissions are gated by clearance rules; any drop below policy threshold revokes critical command authorization.

### 3.16 Tactical Message Routing (MIL-STD-6040 MMHS) & NSA RTB Filter

- **Military Message Handling System (MMHS):** In [`rust_data_plane/src/mmhs.rs`](rust_data_plane/src/mmhs.rs), messages enforce strict precedence levels (`FLASH_OVERRIDE`, `FLASH`, `IMMEDIATE`, `PRIORITY`, `ROUTINE`).
- **NSA RTB Dirty-Word Filter:** Built-in deep content inspection screen blocking accidental spillage of unapproved classification strings across egress boundaries.

### 3.17 Hardware Two-Person Integrity (TPI / DoD 5210.41M)

High-consequence directives (e.g., Emergency Action Messages `/eam`, station purge) strictly require hardware-enforced concurrent two-person authorization aligned with DoD Directive 5210.41M and CJCSI 3260.01E ([`spo_dpo.py`](spo_dpo.py), [`rust_data_plane/src/nc3.rs`](rust_data_plane/src/nc3.rs), [`rust_data_plane/src/auth.rs`](rust_data_plane/src/auth.rs)):

- **Physical Dual-Smartcard Split Knowledge:** The workstation interfaces two independent USB CCID smartcard readers (Terminal A / Slot 0 and Terminal B / Slot 1). Officer 1 and Officer 2 insert distinct smartcards and input independent PINs.
- **Canonical Directive Hash:** Both smartcards compute independent ML-DSA-87 signatures over the FIPS 202 SHA3-512 canonical directive hash:

$$
\text{DirectiveHash} = \text{SHA3-512}(\text{BE64}(\text{Timestamp}) \parallel \text{Target} \parallel \text{ActionPayload})
$$

- **Temporal Concurrency Gate:** Signatures must be generated within a configurable project-defined concurrency threshold $\Delta t = |t_1 - t_2| \le 2.0\text{ s}$ (2000 ms), chosen to operationalize near-simultaneous presence under the DoD Directive 5210.41M Two-Person Concept (DoD S-5210.41M itself does not prescribe a numeric 2.0-second timer). Serial authorizations outside the window are rejected fail-closed.
- **Constant-Time Physical Separation:** Validates distinct slots (`slot_1 != slot_2`), distinct hardware token serials (`serial_1 != serial_2`), and distinct verifying public keys (`ct_eq(vk_1, vk_2) == 0`).
- **Zero-Disk Key Custody:** Signing keys remain non-exportable within smartcard cryptographic silicon (`CKA_SIGN`, `CKA_PRIVATE`). Synthetic JSON signature files are strictly blocked in production (`P2P_PRODUCTION=1`).

### 3.18 Tamper-Evident Keyed Audit Chaining

- **WORM Ledger Architecture:** Every cryptographic event, state transition, and authentication failure is recorded to an append-only Write-Once-Read-Many (WORM) audit ledger ([`audit_logging_system.py`](audit_logging_system.py)).
- **Cryptographic Hash Chaining:** Each record incorporates the SHA3-256 digest of the previous record:

$$
\text{RecordHash}_{i} = \text{SHA3-256}(\text{RecordHash}_{i-1} \parallel \text{Timestamp} \parallel \text{EventType} \parallel \text{Payload})
$$

- **HMAC-Authenticated Head Anchors:** The ledger head is authenticated using a keyed `.anchor` sidecar file (`<audit_name>.anchor`, persisted by [`audit_logging_system.py`](audit_logging_system.py)). Modification, deletion, or truncation of historical records breaks the hash chain and causes immediate detection during pre-flight checks.

### 3.19 Fail-Closed Policy Enforcement & Gatekeeper Table

Production operation (`P2P_PRODUCTION=1`, sticky at import) strictly enforces fail-closed gates. Weaker paths are rejected unless an explicit opt-in is configured:

| Security Gate | Default Setting | Production Behavior | Explicit Opt-In (Use = Downgrade) |
| --- | --- | --- | --- |
| Classical-only ratchet (`enable_pq=False`) | Refused in prod | `SecurityError` | none (refused fail-closed in prod; lab only) |
| Deniable sessions (no per-message signature) | Refused in strict mode | `SecurityError` | `P2P_ALLOW_DENIABLE=1` (non-strict only) |
| PQXDH v1 combiner | Refused in prod | `SecurityError`, min v2 required | none (lab interop only) |
| Unpinned peers (TOFU) | Refused in prod | `SecurityError`, pin required | none (lab only) |
| Missing `unified_secure_pipeline` | Refused in prod | `RuntimeError`, no legacy path | none (lab only) |
| Rust KEX without PSK | Refused in prod | Handshake fails, `--psk` required | none (lab: verify SAS out-of-band) |
| Rust KEX without mutual ML-DSA-87 | Refused outside `--lab` | Handshake fails, identity files required | `--lab` only (PSK-only, lower assurance) |
| Simulated dual-authorization EAM/PTT | Disabled in prod | Command refused | `--lab` only |
| TLS `verify_certs=False` / TLS < 1.3 | Refused in prod | `ValueError` / TLS 1.3 floor enforced | none (lab only) |
| Configuration without CNSA signature | Refused in prod | `ConfigurationError` | none (lab only) |
| Vulnerable HQC-256 algorithm | Refused everywhere | `RuntimeError` | `P2P_ENABLE_VULN_HQC=1` (reserve only) |
| Dual-person authorization for strict commands | Always required | `AuthorizationError` otherwise | none |

---

### 3.20 Complete Algorithmic Specifications

```text
+---------------------------------------------------------------------------------------------------------+
|                                  ST2027 FORMAL ALGORITHMIC SPECIFICATIONS                               |
+---------------------------------------------------------------------------------------------------------+
|  Algorithm 1: Custom Hybrid Authenticated Key Exchange (SecP384r1 + ML-KEM-1024 + ML-DSA-87)           |
|  Algorithm 2: Continuous Epoch Ratchet (CER / SPQR-Style Post-Compromise Security)                     |
|  Algorithm 3: NIST SP 800-38D AEAD Record Layer with Tag-Derived Whitening                              |
|  Algorithm 4: Decoupled Sliding-Window Anti-Replay Bitmask State Machine (RFC 6479)                    |
|  Algorithm 5: Systematic Cauchy-Reed-Solomon MDS Erasure Codec over GF(2^8) (K=8, M=4)                  |
|  Algorithm 6: Two-Person Integrity (TPI) Dual-Smartcard Split Knowledge & Temporal Authorization       |
+---------------------------------------------------------------------------------------------------------+
```

#### Algorithm 1: Standards-Track Hybrid Key Exchange (`SecP384r1MLKEM1024`, [`rust_data_plane/src/kex_auth.rs`](rust_data_plane/src/kex_auth.rs))

```text
Input:
  Responder Identity: sk_auth_R (ML-DSA-87 Secret Key), pk_auth_I (Pinned Initiator ML-DSA-87 PK)
  Initiator Identity: sk_auth_I (ML-DSA-87 Secret Key), pk_auth_R (Pinned Responder ML-DSA-87 PK)
  Pre-Shared Key    : PSK in {0, 1}^256 (32 bytes, mandatory outside non-production --lab)
Output:
  Session Key (32B), Key Confirmation Tags (32B each), 128-bit SAS (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX)

Stage 1: Ephemeral Bundle Generation (Responder B / Initiator A)
  1. Responder generates: (sk_ec_R, pk_ec_R) <- P-384, (dk_kem, ek_kem) <- ML-KEM-1024
       resp_bundle <- pk_ec_R (97B uncompressed SEC1) || ek_kem (1568B)   // 1665 bytes
  2. Initiator parses resp_bundle, generates ephemeral P-384 (sk_ec_I, pk_ec_I) and encapsulates:
       (ct_kem, ss_kem) <- MLKEM1024_Encaps(ek_kem)                        // 1568B ct, 32B ss
       init_bundle <- pk_ec_I (97B uncompressed SEC1) || ct_kem (1568B)    // 1665 bytes
  3. transcript <- SHA-384(resp_bundle || init_bundle)                     // 48 bytes

Stage 2: Mutual Verify-Before-Derive ML-DSA-87 Authentication
  1. Responder signs: sigma_R <- MLDSA87_Sign(sk_auth_R, "ST2027-KEX-v2::sig-responder" || transcript)
  2. Initiator verifies MLDSA87_Verify(pk_auth_R, "ST2027-KEX-v2::sig-responder" || transcript, sigma_R) BEFORE signing
  3. Initiator signs: sigma_I <- MLDSA87_Sign(sk_auth_I, "ST2027-KEX-v2::sig-initiator" || transcript)
  4. Responder verifies MLDSA87_Verify(pk_auth_I, "ST2027-KEX-v2::sig-initiator" || transcript, sigma_I) BEFORE key derivation

Stage 3: Dual-PRF Binding, Key Extraction & Mutual Confirmation
  1. ss_ecdh        <- P384_ECDH(sk_ec, pk_ec_peer)                        // 48 bytes
  2. hybrid_ss      <- ml_ss (32B) || ss_ecdh (48B)                        // 80 bytes
  3. auth_binding   <- SHA-384("ST2027-KEX-v2::auth-binding" || transcript || len(sigma_R) || sigma_R || len(sigma_I) || sigma_I)
  4. session_key    <- HKDF-SHA384(salt=PSK?, IKM=hybrid_ss, info="ST2027-KEX-v2::session" || auth_binding, L=32)
  5. Confirm tags   <- HMAC-SHA384(session_key, "ST2027-RESPONDER-CONFIRM" / "ST2027-INITIATOR-CONFIRM" || auth_binding)[..32]
  6. SAS            <- HexGroups_8x4(SHA-384(session_key || transcript_hash)[..16])
  7. Zeroize ephemeral P-384/ML-KEM secrets and intermediate hybrid_ss immediately on scope exit
```

#### Algorithm 2: Continuous Epoch Ratchet (CER, [`rust_data_plane/src/ratchet.rs`](rust_data_plane/src/ratchet.rs))

```text
State:
  RootKey RK_e, CurrentEpoch e, SendChainKey CK_s, RecvChainKey CK_r, BoundedSkippedKeys (MAX_SKIPPED_KEYS=1000)
Trigger:
  PacketCount >= 10,000 OR BytesTransmitted >= 10 MiB OR Operator /rekey command

Rekey Step (Sender -> Receiver via FTYPE_IN_BAND_EPOCH_REKEY = 0x07):
  1. Generate fresh P-384 keypair + fresh ML-KEM-1024 encapsulation against peer's advertised (next_p_pub, next_ek)
  2. Advertise fresh next-epoch bundle (next_p_pub 97B, next_ek 1568B) for following ratchet step
  3. Assemble InBandEpochRekeyPayload (3366B base, or 7993B with 4627B ML-DSA-87 signature):
       body <- Uint32BE(e+1) || eph_p_pub(97B) || ml_ct(1568B) || next_p_pub(97B) || next_ek(1568B)
       tag  <- HMAC-SHA384(K_auth, "ST2027-EPOCH-REKEY-AUTH::key" || body)[..32]
       (optional mldsa_sig 4627B binding long-term sender identity; verified BEFORE decapsulating)
  4. Fragment across fixed wire quanta and emit on paced ticks
  5. Both sides verify MAC tag (and ML-DSA-87 signature in identity mode), then mix fresh hybrid secret:
       RK_{e+1} <- HKDF-SHA384(salt=RK_e, IKM=hybrid_ss, info="ST2027-EPOCH-RATCHET::root" || Uint32BE(e+1))
       CK_{e+1} <- HKDF-SHA384(salt="ST2027-RATCHET-v2::chain", IKM=RK_{e+1}, info=Uint32BE(e+1))
  6. Old secrets zeroized via ZeroizeOnDrop
```

#### Algorithm 3: NIST SP 800-38D AEAD Record Layer & Tag-Derived Whitening ([`rust_data_plane/src/aead.rs`](rust_data_plane/src/aead.rs))

```text
Input:
  FrameKey K (32B) with hp_key <- HKDF-SHA384(None, K, "destroyer/header-protection/v2", L=32)
  Sequence S (u64 >= 1, reserved monotonically before seal), Direction d in {0x00 (DIR_SEND), 0x01 (DIR_RECV)}
  Payload P (0 <= len(P) <= 1205 bytes), FrameType T in {0x01, 0x02, 0x05, 0x06, 0x07, 0x08, 0xFF}
Output:
  WireCell C_wire quantized to {256, 512, 1232} bytes (FRAME_OVERHEAD = 27 bytes)

Processing:
  1. Check Sequence Bounds: Require S >= 1 and S < u64::MAX (strictly monotonic reservation pre-seal)
  2. Nonce Construction (NIST SP 800-38D):
       IV_96        <- Uint64BE(S) (8B) || d (1B) || 0x000000 (3B)
  3. Header & Quantum Padding:
       PlainHeader  <- Uint64BE(S) (8B) || Uint16BE(len(P)) (2B) || T (1B)   // 11 bytes (AAD)
       PaddedBody   <- P || PadToQuantum(len(P), [256, 512, 1232])
  4. AEAD Encryption:
       (Ciphertext, Tag) <- AES256_GCM_Encrypt(K, IV_96, PaddedBody, AAD=PlainHeader) // Tag is 16B GHASH
  5. Header Whitening:
       Mask         <- SHA384("ST2027-HEADER-MASK-v2" || hp_key || Tag)[..11]
       MaskedHeader <- PlainHeader XOR Mask
  6. Emit Quantized Cell:
       WireCell     <- MaskedHeader (11B) || Ciphertext || Tag (16B) in {256B, 512B, 1232B}
```

#### Algorithm 4: Decoupled Sliding Anti-Replay Bitmask State Machine ([`rust_data_plane/src/replay.rs`](rust_data_plane/src/replay.rs))

```text
State:
  HighestSequence last_seq (u64), Circular Bitmap W of 32 x u64 words (WINDOW_SIZE = 1024 packets)

Pre-Authentication Read-Only Check check(S):
  1. If S == 0 -> Return DROP (invalid zero sequence)
  2. If S > last_seq -> Return TENTATIVE_ACCEPT (await AEAD verification)
  3. If (last_seq - S) >= 1024 -> Return DROP_EXPIRED
  4. If (W[(S / 64) % 32] & (1 << (S % 64))) != 0 -> Return DROP_DUPLICATE_REPLAY
  5. Return TENTATIVE_ACCEPT (await AEAD verification)

Post-Authentication Commit mark(S) (called ONLY after AES-256-GCM GHASH tag succeeds):
  1. If S > last_seq:
       Clear crossed circular word slots in ((last_seq / 64) + 1)..=(S / 64) (or clear W if diff >= 1024)
       last_seq <- S
  2. Set W[(S / 64) % 32] |= (1 << (S % 64))
```

#### Algorithm 5: Systematic Cauchy-Reed-Solomon MDS Erasure Codec over $\mathrm{GF}(2^8)$

```text
Parameters:
  K = 8 (data blocks), M = 4 (parity blocks), N = K + M = 12 (total blocks)
  Galois Field: GF(2^8) modulo p(X) = X^8 + X^4 + X^3 + X^2 + 1 (0x11D)
  Disjoint Sets: X = {1, 2, 3, 4}, Y = {5, 6, 7, 8, 9, 10, 11, 12}

Encoding:
  1. Construct Cauchy Matrix A in GF(2^8)^{4 x 8}:
       A_{i, j} = (X[i] XOR Y[j])^{-1} in GF(2^8)
  2. Input: File fragmented into K equal chunks D_0, ..., D_{K-1} (size L bytes each)
  3. Systematic Codewords:
       For j in 0..K-1: Codeword[j] <- D_j
       For i in 0..M-1:
         Parity[i] <- sum_{j=0}^{K-1} A_{i, j} (x) D_j            // computed via SIMD CLMUL
         Codeword[K + i] <- Parity[i]
  4. Transmit all N = 12 blocks across simplex optical fiber

Decoding (Reconstruction from any K received blocks):
  1. Receiver collects K distinct blocks with row indices R = {r_0, ..., r_{K-1}} subset of {0..N-1}
  2. Construct submatrix G_sub in GF(2^8)^{K x K} from corresponding rows of G = [I_K; A]
  3. Invert G_sub over GF(2^8) via Gauss-Jordan elimination:
       Inv_G <- (G_sub)^{-1}
  4. Recover original data blocks:
       D_j = sum_{k=0}^{K-1} Inv_G_{j, k} (x) ReceivedBlock[k]
  5. Deterministic Non-Singularity Guarantee:
       By Cauchy double determinant theorem, det(G_sub) != 0 for ANY choice of K rows.
```

#### Algorithm 6: Two-Person Integrity Dual-Smartcard Split Knowledge Verification

```text
Input:
  Directive Payload D (ASCII command string)
  Smartcard Token 1: Slot 0, User PIN_1
  Smartcard Token 2: Slot 1, User PIN_2
  Pinned Officer Roster R = {(ID_k, pk_auth_k, Role_k)}
Output:
  Execution Authorization: TRUE / FALSE

Authorization Ceremony:
  1. Workstation establishes concurrent PKCS#11 sessions:
       h_session_1 <- C_OpenSession(Slot=0, CKF_SERIAL_SESSION)
       h_session_2 <- C_OpenSession(Slot=1, CKF_SERIAL_SESSION)
       C_Login(h_session_1, CKU_USER, PIN_1)
       C_Login(h_session_2, CKU_USER, PIN_2)
  2. Interrogate Hardware Separation:
       Require Slot_1 != Slot_2
       Require Serial_1 != Serial_2
  3. Read Hardware Monotonic Clocks:
       t_1 <- ReadSiliconTime(h_session_1)
       t_2 <- ReadSiliconTime(h_session_2)
       Delta_t <- abs(t_1 - t_2)
       Require Delta_t <= 2000 ms                                  // enforce temporal window gate
  4. Compute Canonical Directive Digest:
       TargetContext <- "NC3-STRATEGIC-COMMAND-NODE-ALPHA"
       DirectiveHash <- SHA3-512(Uint64BE(t_1) || TargetContext || D)
  5. In-Silicon Signing (Keys never leave hardware boundaries):
       sigma_1 <- C_Sign(h_session_1, CKM_ML_DSA_87, DirectiveHash)
       sigma_2 <- C_Sign(h_session_2, CKM_ML_DSA_87, DirectiveHash)
  6. Verification against Pinned Officer Roster:
       pk_1 <- QueryTokenCertPublicKey(h_session_1)
       pk_2 <- QueryTokenCertPublicKey(h_session_2)
       Require ct_eq(pk_1, pk_2) == 0                              // officers must be distinct
       Require pk_1 in R.keys() and pk_2 in R.keys()
       Require MLDSA87_Verify(pk_1, DirectiveHash, sigma_1) == VALID
       Require MLDSA87_Verify(pk_2, DirectiveHash, sigma_2) == VALID
  7. Return TRUE; trigger emergency action or zeroization pipeline
```

---

## 4. End-to-End Architectural Security Flow: From Silicon to Wire

The following diagram illustrates the complete chronological security pipeline across all system layers, tracing an operational payload from initial host boot measurement to physical network wire emission:

```text
+---------------------------------------------------------------------------------------------------------+
|                                END-TO-END SYSTEM SECURITY EXECUTION PIPELINE                            |
+---------------------------------------------------------------------------------------------------------+
|                                                                                                         |
|  [STAGE 1: HARDWARE SILICON ROOT-OF-TRUST & PRE-FLIGHT VERIFICATION]                                    |
|  * Host Interrogation: UEFI Secure Boot, Windows VBS/HVCI code integrity, Kernel DMA Protection.       |
|  * TPM 2.0 Attestation: Measured boot PCRs (0..7) verified; non-volatile monotonic anti-rollback check  |
|    against NVRAM Index 0x01800001 (halts execution on sequence replay).                                 |
|  * Key Custody Unlock: PKCS#11 v2.40 HSM / USB CCID smartcard PIN verification; zero-disk keys.         |
|                                       │                                                                 |
|                                       ▼                                                                 |
|  [STAGE 2: POST-QUANTUM MUTUAL HANDSHAKE & SAS VERIFICATION]                                            |
|  * Ephemeral Hybrid KEX: Dual exchange (SecP384r1 ECDH + NIST FIPS 203 ML-KEM-1024).                   |
|  * Identity Non-Repudiation: Ephemeral transcript signed with NIST FIPS 204 ML-DSA-87 identity keys.   |
|  * Transcript Binding: HKDF-SHA384 binds (ECDH_ss || MLKEM_ss || PSK || TranscriptHash).               |
|  * Anti-Man-in-the-Middle Gate: 128-bit Short Authentication String (SAS, 8x4 hex) for out-of-band check.|
|                                       │                                                                 |
|                                       ▼                                                                 |
|  [STAGE 3: SYMMETRIC EXPANSION & MLS COMPARTMENT DERIVATION]                                            |
|  * Master Derivation: HKDF-SHA384 derives session frame key; HKDF-SHA3-512 expands MLS compartment keys.|
|  * Compartment Gating: Bell-LaPadula MLS keys generated per classification domain (NO READ UP/DOWN).   |
|  * Nonce Derivation: Native 96-bit nonces (Uint64BE(seq) || DirectionByte || 0x000000); SQLite epoch IVs.|
|                                       │                                                                 |
|                                       ▼                                                                 |
|  [STAGE 4: CELL FRAMING, HEADER MASKING & TRAFFIC PACING]                                               |
|  * Data Quantization: Cleartext payload chunked to 1205 bytes max; padded to {256, 512, 1232}B quanta.  |
|  * AEAD Encryption: NIST SP 800-38D AES-256-GCM authenticated encryption; 16B GHASH tag appended.      |
|  * Header Masking: Wire header (seq, len, ftype) whitened via SHA-384 mask derived from Tag + hp_key.  |
|  * CBR Pacing Loop: Monotonic clock emits fixed-size cells every 50ms (20.0 Hz) or configured interval.  |
|  * Chaff Stream: Constant Poisson or CBR chaff cells (FTYPE_CHAFF 0xFF) sent during conversational gaps.|
|                                       │                                                                 |
|                                       ▼                                                                 |
|  [STAGE 5: WIRE INGESTION, ANTI-AMPLIFICATION & ANTI-REPLAY]                                            |
|  * Stateless Cookie Gate: Responder verifies micro-PoW puzzle before state allocation (Anti-DoS).      |
|  * Anti-Replay Ring: RFC 6479 decoupled 1024-packet sliding bitmask check() prior to AEAD decryption.   |
|  * Constant-Time AEAD: AES-NI constant-time hardware decrypt; invalid tags dropped silently.            |
|  * Stealth Net Discipline: Malformed datagrams dropped without emitting ICMP error or TCP RST response. |
|                                       │                                                                 |
|                                       ▼                                                                 |
|  [STAGE 6: IN-BAND CONTINUOUS REKEYING & POST-COMPROMISE SECURITY]                                      |
|  * Threshold Trigger: Every 10,000 packets or 10 MB transmitted data triggers Frame Type 0x07 (CER).   |
|  * Fresh KEM Exchange: Transmitter encapsulates fresh ML-KEM-1024 secret over encrypted wire.           |
|  * Ratchet Step: Root key advanced via HKDF-SHA384; prior session keys wiped immediately in RAM.        |
|                                       │                                                                 |
|                                       ▼                                                                 |
|  [STAGE 7: STRATEGIC DUAL-AUTHORIZATION TWO-PERSON INTEGRITY (TPI)]                                     |
|  * High-Consequence Directive Gate: Commands (/eam, purge) intercept automated network queues.          |
|  * Physical Split Knowledge: Simultaneous insertion of Officer 1 & Officer 2 smartcards (Slots 0 & 1).  |
|  * Directive Verification: Dual ML-DSA-87 signatures verified over SHA3-512 DirectiveHash.             |
|  * Temporal Window Gate: Hardware timestamp delta enforces |t1 - t2| <= 2000ms; serial replay rejected. |
|                                       │                                                                 |
|                                       ▼                                                                 |
|  [STAGE 8: SECURE TEARDOWN, VOLATILE SCRUBBING & MEDIA SANITIZATION]                                    |
|  * In-Band Purge: /zeroize command triggers immediate cryptographic teardown.                           |
|  * Persistent Sanitization: NIST SP 800-88 Rev 2 3-pass cryptographic wipe of key/state/NV files.      |
|  * Volatile Sanitization: DoD 5220.22-M multi-pass memory wipe with atomic compiler fence barriers.     |
|  * Anti-Forensics: ANSI terminal screen and scrollback history scrubbed (\x1b[2J\x1b[3J\x1b[H).        |
|                                                                                                         |
+---------------------------------------------------------------------------------------------------------+
```

---

## 5. Hardware Security Architecture: Prerequisites, Physical Interfaces & Exact Guarantees

Software cannot create physical tamper boundaries or measure physical emissions. To achieve high assurance, ST2027 defines explicit hardware security requirements, interrogates physical silicon interfaces, and delegates key custody to dedicated hardware cryptographic modules:

### 5.1 Discrete Trusted Platform Module 2.0 (TPM 2.0 / ISO/IEC 11889)

- **Hardware Interface:** Native Win32 TBS API (`tbs.dll`) on Windows; direct character device `/dev/tpmrm0` (TPM Resource Manager) on Linux ([`platform_hsm_interface.py`](platform_hsm_interface.py), [`ts_hw_layer.py`](ts_hw_layer.py)).
- **Prerequisite:** Discrete physical TPM 2.0 silicon (e.g., Infineon SLB 9670, STMicroelectronics ST33) or validated firmware TPM (AMD fTPM / Intel PTT) enabled in UEFI firmware.
- **Security Provided:**
  - *Measured Boot Posture:* Interrogates Platform Configuration Registers (PCRs 0 through 7). Verifies CRTM, UEFI firmware binaries (PCR 0), motherboard configuration (PCR 1), option ROM code (PCR 2), and Secure Boot policy variables (PCR 7).
  - *Remote Attestation Quotes:* Generates cryptographic quotes binding PCR measurement digests to an ephemeral nonce signed by an Attestation Identity Key (AIK), proving host firmware integrity to remote verifiers ([`ts_attest.py`](ts_attest.py)).
  - *Non-Exportable Key Containment:* Generates identity keys within the TPM silicon boundary; private keys cannot be read into general-purpose RAM or cloned to disk.
- **Quantitative Assurance:** 24 hardware PCR banks using SHA-256 / SHA-384 hash algorithms; silicon-enforced anti-hammering dictionary attack logic.

### 5.2 TPM 2.0 NVRAM Monotonic Anti-Rollback Counter

- **Hardware Interface:** TPM 2.0 Non-Volatile RAM index `0x01800001` (or `0x01800003`) read via `tpm2_nvread` and advanced via `tpm2_nvwrite` ([`rust_data_plane/src/tpm_nv.rs`](rust_data_plane/src/tpm_nv.rs)).
- **Prerequisite:** Configured TPM 2.0 NVRAM counter defined with the `TPMA_NV_MONOTONIC` attribute.
- **Security Provided:**
  - *Anti-Rollback Enforcement:* Enforces strictly increasing state counters across cold reboots, preventing an adversary with physical disk access from restoring old snapshots, expired peer authorizations, or revoked cryptographic credentials.
  - *Persistent State Anchor:* Sequence numbers and epoch identifiers are checked against the NVRAM counter; if host storage indicates a lower sequence number than the hardware NVRAM index, execution halts immediately with `SecurityError`.
- **Quantitative Assurance:** 64-bit non-resettable hardware integer counter rated for hardware non-volatility (`> 100,000` write cycles per TPM 2.0 NV endurance specs).

### 5.3 Cryptographic Coprocessor / Hardware Security Module (PKCS#11 v2.40 HSM & Native Rust Data Plane)

- **Hardware Interface:** Native Rust PKCS#11 v2.40 integration via the `cryptoki` crate ([`rust_data_plane/src/auth.rs`](rust_data_plane/src/auth.rs)) and Python master orchestrator provider ([`platform_hsm_interface.py`](platform_hsm_interface.py)). Designed to target vendor PKCS#11 v2.40 middleware (e.g., YubiHSM/YubiKey PIV, Thales Luna, Nitrokey HSM) via configurable `hsm_library_path` / `P2P_HSM_LIBRARY`; physical hardware HSM and external smartcard tokens have **not** yet been tested end-to-end in this repository's CI/host environment.
- **Prerequisite:** Dedicated USB CCID smartcard tokens or PCIe/network HSM modules with vendor PKCS#11 middleware drivers provisioned on target hosts (`config_production.json` ships with empty `hsm_library_path` / `hsm_pin` requiring site provisioning and offline ML-DSA-87 signing via `scripts/sign_boot_config.py`).
- **Security Provided:**
  - *Physical Key Custody & Zero-Disk Storage:* Root ML-DSA-87 identity private keys reside exclusively within the cryptographic silicon boundary; private keys cannot be exported to RAM or disk (`--auth-sk-file` eliminated in production).
  - *In-Silicon Signature Execution:* Cryptographic sign operations (`sign_with_hsm`) execute directly on-chip; private key bytes never enter host operating system memory.
  - *Hardware Access Control:* Requires User PIN authentication with hardware lockout after consecutive failed attempts, preventing offline brute-force extraction.
  - *TPM 2.0 Sealed Identity Storage:* In [`rust_data_plane/src/tpm_nv.rs`](rust_data_plane/src/tpm_nv.rs), ML-DSA-87 key seeds can be sealed to specific PCR measurements (PCR 0, 1, 2, 7) via `TPM2_Seal` / `TPM2_Unseal`. If firmware is tampered with or Secure Boot is disabled, the silicon refuses to unseal.
- **Quantitative Assurance:** FIPS 140-3 Level 3 or Level 4 physical tamper-envelope rating with active physical zeroization upon chassis intrusion.

### 5.4 Physical Memory Locking & Buffer Protection

- **Hardware / OS Interface:** Win32 `VirtualLock` / POSIX `mlock`, `PAGE_GUARD` memory attributes, and Windows DPAPI `CryptProtectMemory` ([`enhanced_secure_memory.py`](enhanced_secure_memory.py), [`ts_rt/src/lib.rs`](ts_rt/src/lib.rs)).
- **Prerequisite:** CPU Memory Management Unit (MMU) with page-table attribute enforcement; operating system privilege `SeLockMemoryPrivilege`.
- **Security Provided:**
  - *Swap Suppression:* Locks pages holding plaintext, ephemeral ratchet keys, and session contexts into physical RAM, preventing the OS kernel from paging secrets to non-volatile disk swap partitions or crash dump files.
  - *Canary Tripwires:* Guard pages (`PAGE_GUARD`) sandwich cryptographic buffers. Any out-of-bounds read or write by buffer overrun bugs triggers an immediate hardware exception and process termination.
  - *RAM Invariance:* Idle buffers in memory are encrypted with DPAPI `CryptProtectMemory` using process-bound ephemeral session keys, mitigating cold-boot DRAM remanence and unprivileged memory inspection.
- **Quantitative Assurance:** Zero plaintext exposure to non-volatile storage; immediate hardware trap upon memory bounds violation.

### 5.5 Multi-Pass Volatile Memory Sanitization & Destruction

- **Hardware / Compiler Interface:** Explicit volatile writes with compiler memory barriers (`core::sync::atomic::compiler_fence(SeqCst)`), DoD 5220.22-M 3-pass overwrite patterns, and Rust `ZeroizeOnDrop` ([`ts_rt/src/lib.rs`](ts_rt/src/lib.rs), [`enhanced_secure_memory.py`](enhanced_secure_memory.py)).
- **Prerequisite:** Standard volatile DRAM memory architecture.
- **Security Provided:**
  - *Deterministic Deallocation:* Overwrites allocated memory buffers with a multi-pass pattern (Pass 1: `0x00`, Pass 2: `0xFF`, Pass 3: CSPRNG pseudorandom bytes, Pass 4: `0x00`) before returning memory to the system allocator.
  - *Dead-Code Elimination Prevention:* Atomic compiler fences ensure the optimizing compiler does not strip write operations on memory buffers that are about to fall out of scope.
  - *Native Rust Invariant:* `ZeroizeOnDrop` guarantees automatic zeroization of cryptographic key structures upon scope termination.
- **Quantitative Assurance:** Zero residual plaintext in freed heap or stack frames (subject to the Python runtime memory boundary disclosed in Section 0).

### 5.6 Hardware CPU Vector & Cryptographic Instruction Sets

- **Hardware Interface:** x86-64 AES-NI, CLMUL, AVX2, and AVX-512 SIMD vector execution units ([`rust_data_plane/src/aead.rs`](rust_data_plane/src/aead.rs)).
- **Prerequisite:** Modern x86-64 processor supporting AES-NI (`/proc/cpuinfo` `aes` flag or Windows `IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)`).
- **Security Provided:**
  - *Timing Side-Channel Immunity:* AES round computations execute in dedicated single-cycle hardware execution units (`vaesenc`, `vaesenclast`), completely bypassing software S-box lookup tables and eliminating CPU cache-timing side channels (e.g., Bernstein cache attacks).
  - *High-Throughput Polynomial Arithmetic:* AVX2 and AVX-512 vector pipelines accelerate Number Theoretic Transform (NTT) operations for ML-KEM-1024 and ML-DSA-87, minimizing handshake latency.
- **Quantitative Assurance:** Constant CPU cycle execution time (`O(1)` cycle variance across secret operands); multi-gigabit wire processing capacity.

### 5.7 Cross-Domain Unidirectional Simplex Optical Data Diode

- **Hardware Interface:** Dedicated single-strand optical fiber link with transmit photodiode connected to RED host and receive photodiode connected to BLACK host, with physical return strand severed or absent. Software interface: write-only UDP socket (`SO_RCVBUF=0`) with Cauchy Reed-Solomon Forward Error Correction (`K=8, M=4`) ([`tactical_data_diode.py`](tactical_data_diode.py), [`rust_data_plane/src/fec.rs`](rust_data_plane/src/fec.rs)).
- **Prerequisite:** Physical optical data diode hardware unit or single-strand optical transceiver.
- **Security Provided:**
  - *Physical Unidirectionality:* Transmission across single-strand optical fiber physically prevents reverse signal propagation (zero optical return path). Egress channels cannot be established from the destination back to the source.
  - *Zero-Acknowledgment Reliability:* Cauchy Reed-Solomon MDS forward error correction over `GF(2^8)` reconstructs payloads without requiring reverse acknowledgment (ACK) packets. Any `K` distinct frames received out of `K + M` transmitted frames enable exact bit-accurate reconstruction.
- **Quantitative Assurance:** Infinite physical reverse optical attenuation; zero-return protocol execution.

### 5.8 Physical RED / BLACK Interface Separation

- **Hardware Interface:** Distinct physical Network Interface Cards (NICs) connected to isolated physical network segments ([`ts_hw_layer.py` `verify_red_black`](ts_hw_layer.py#L594-L631) / `enforce_bind`).
- **Prerequisite:** Multi-homed server host with at least two isolated physical PCIe network controllers.
- **Security Provided:**
  - *Domain Separation:* The RED interface is restricted exclusively to local, unencrypted plaintext processing (e.g., local enclaves, terminal I/O). The BLACK interface is restricted exclusively to encrypted ciphertext transmission over external untrusted networks.
  - *Anti-Wildcard Socket Binding:* The software verifies physical network adapter bindings via `psutil`. Binds to wildcard addresses (`0.0.0.0`, `::`) are rejected with `ConfigurationError`.
- **Quantitative Assurance:** Complete hardware network isolation; zero routable paths between plaintext and ciphertext domains.

### 5.9 Host Firmware & Hypervisor Security (UEFI Secure Boot, VBS, HVCI)

- **Hardware / OS Interface:** UEFI Secure Boot, Windows Virtualization-Based Security (VBS), Hypervisor-Protected Code Integrity (HVCI), and Kernel DMA Protection ([`ts_runtime.py`](ts_runtime.py), [`scripts/verify_host_hardening.py`](scripts/verify_host_hardening.py)).
- **Prerequisite:** x86-64 CPU virtualization extensions (Intel VT-x / AMD-V), Second Level Address Translation (SLAT), and IOMMU / DMA protection.
- **Security Provided:**
  - *Firmware Verification:* UEFI Secure Boot validates digital signatures on all bootloaders, kernels, and option ROMs prior to CPU handoff.
  - *Hypervisor Isolation:* VBS and HVCI execute code integrity verification within an isolated hypervisor enclave (VTL 1), preventing kernel rootkits or compromised kernel drivers from patching security gates or tampering with process memory.
  - *DMA Bus Attack Prevention:* Kernel DMA Protection enforces IOMMU isolation on peripheral buses (Thunderbolt, USB4, PCIe), blocking rogue peripheral devices from reading memory via direct memory access.
- **Quantitative Assurance:** Hardware-enforced kernel code integrity; blocking of unsigned driver insertion and external DMA probing.

---

## 6. Comparative Engineering Analysis: ST2027 vs. Contemporary Paradigms

To establish exact defense engineering positioning, ST2027 is compared with existing high-assurance government hardware encryptors, cross-domain diodes, and contemporary secure messaging systems:

| Architectural Dimension | HAIPE / Type 1 INE<br>(TACLANE KG-175 / KG-250) | Cross-Domain Diodes<br>(Owl / Fox DataDiode) | Signal Protocol<br>(PQXDH / SPQR Ratchet) | WireGuard VPN<br>(Noise_IK Protocol) | ST2027 Architecture<br>(This Reference Baseline) |
| --- | --- | --- | --- | --- | --- |
| **Cryptographic Posture** | NSA Type 1 Classical<br>(Suite A / Suite B ASIC) | Protocol-Agnostic Physical Optical Isolation | Hybrid PQXDH (Kyber-1024 + X25519) | Classical Curve25519 + ChaCha20-Poly1305 | **Strict NSA CNSA Suite 2.0**<br>(ML-KEM-1024 + ML-DSA-87 + AES-256 + P-384) |
| **Physical Tamper Boundary** | Dedicated ASIC/FPGA Hardware Enclosure | Dedicated Galvanic / Optical Diode Chassis | Zero (Commercial User-Space Mobile App) | Zero (Kernel Module on Host OS) | **Fail-Closed Software Gatekeeper**<br>+ TPM 2.0 Silicon + PKCS#11 HSM |
| **Traffic Flow Masking** | Constant-Rate Cell Pacing (Fixed IPsec Tunnels) | Push-Only Unidirectional (No Return Flow) | Variable-Rate Packet Emitted on Send (Leaks Timing) | Variable-Rate Wire Bursts (Silent when Idle) | **50ms Constant-Rate Cell Shaping**<br>+ 1232B Quantization + Poisson Chaff |
| **Anti-Replay Mechanism** | IPsec 64-Bit Monotonic Sequence Window | Not Applicable (Unidirectional Stream) | Asymmetric Ephemeral Ratchet Step Caches | Decoupled 2048-Packet Sliding Bitmask Window | **RFC 6479 Decoupled 1024-Packet Bitmask**<br>+ TPM NVRAM Monotonic State Anchor |
| **Multi-Level Security (MLS)** | Single Security Enclave (Red-in-Black Tunnel) | One-Way Boundary Transfer (Fixed Compartment) | Zero (Single-Domain Conversational Context) | Zero (Single Encrypted Network Overlay) | **Bell-LaPadula MLS Compartments**<br>derived via HKDF-SHA3-512 |
| **Two-Person Integrity (TPI)** | Physical Two-Key Locks on Hardware Chassis | Administrative Separation on Diode Controllers | Zero (Single Device Operator) | Zero (Single Endpoint Private Key) | **Cryptographic Dual-Person Authorization**<br>(Dual ML-DSA-87 Signed Tokens) |
| **Forward Error Correction** | Network Retransmissions (TCP or IPsec ARQ) | Cauchy / Reed-Solomon Erasure Coding | Retransmission via Untrusted Server Store | Network Retransmissions via Endpoint Apps | **Cauchy-Reed-Solomon MDS FEC**<br>over `GF(2^8)` (`K=8, M=4`) |
| **Formal Verification Scope** | Government Cryptographic Certification | Hardware Physics Verification | Academic Symbolic / Computational Proofs | Formal Verification of Noise Protocol Skeleton | **ProVerif 2.05 Symbolic Models**<br>+ Kani Bounded Model Checking |

---

## 7. Combined Defense-in-Depth Matrix: Software + Hardware Combined Security Posture

The following matrix defines the combined security posture achieved by pairing ST2027 software controls with supported hardware security roots across all primary threat vectors:

| Threat Vector / Adversary Capability | Software Security Control | Hardware Security Control | Combined Defense Level & Assurance Guarantee | Failure Behavior & Residual Risk |
| --- | --- | --- | --- | --- |
| **Quantum Cryptanalysis**<br>(Shor's algorithm on DH/RSA, Harvest-Now-Decrypt-Later) | NIST FIPS 203 ML-KEM-1024 + `SecP384r1MLKEM1024` hybrid KEX (RFC 10024 on TLS 1.3; custom transcript-bound combiner on UDP/stream); FIPS 204 ML-DSA-87 signatures. | CPU AVX2/AVX-512 SIMD vector acceleration for high-rate NTT polynomial operations. | **NIST Security Category 5**: 128-bit quantum security against CRQC; retrospective decryption rendered computationally infeasible. | Handshake aborts with `SecurityError` if classical-only downgrade is attempted. |
| **Active Network Adversary**<br>(Dolev-Yao: MitM, packet injection, bit manipulation) | NIST SP 800-38D AES-256-GCM AEAD on every cell; 16-byte GHASH tag authenticating unmasked AAD. | CPU AES-NI constant-time round instructions; zero S-box cache variation. | **Cryptographic Integrity & Authentication**: Any packet modification or injection detected; invalid GHASH tags dropped. | Corrupt packet dropped silently; receiver logs anomaly; zero plaintext released. |
| **Replay & Out-of-Order Injection**<br>(Network packet capture and delayed re-injection) | Strictly monotonic 64-bit sequence counters; RFC 6479 decoupled 1024-packet sliding window bitmap ring (32 x u64). | CPU 64-bit branchless bitwise operations ([`rust_data_plane/src/replay.rs`](rust_data_plane/src/replay.rs)). | **Anti-Replay Protection**: Duplicate packets rejected instantly; out-of-order packets accepted only within active window. | Duplicate sequence numbers dropped immediately prior to decryption; window state intact. |
| **Cold Reboot & State Rollback**<br>(Reverting disk images to replay stale sessions or revoked keys) | State sequence tracking and ephemeral session expiration timers. | **TPM 2.0 NVRAM Monotonic Counter** (Index `0x01800001`) advanced on state transitions. | **Hardware Anti-Rollback**: State progression anchored to physical silicon; restoring old disk images detected and rejected. | System detects counter discrepancy on startup; halts with `SecurityError`; requires re-enrollment. |
| **Traffic Analysis & SIGINT**<br>(Packet arrival timing, flow correlation, byte-count sniffing) | Constant-rate transmission clock (50ms interval); 1232B uniform cell quantization; Poisson chaff stream. | High-resolution hardware clock (`QueryPerformanceCounter` / POSIX `clock_gettime(CLOCK_MONOTONIC)`). | **Statistical Flow Masking**: Eliminates packet size and transmission rate signatures for localized observers. | Does not provide mathematical security against a global passive adversary with full network vantage points. |
| **Volatile Memory Scraping**<br>(Cold-boot DRAM remanence, crash dump extraction) | Multi-pass DoD 5220.22-M memory zeroization; Rust `ZeroizeOnDrop` on cryptographic structs. | OS page locking via Win32 `VirtualLock` / POSIX `mlock`; Windows DPAPI `CryptProtectMemory`. | **Zero Non-Volatile Secret Persistence**: Secrets never swapped to disk; memory sanitized immediately upon deallocation. | Subject to runtime limitation: Python immutable `bytes` cannot be wiped; native Rust binary required for full assurance. |
| **Peripheral Bus DMA Probing**<br>(Thunderbolt / PCIe / USB4 direct memory extraction) | Real-time PCI/PCIe bus scanner checking hardware device enumeration tables. | **Kernel DMA Protection / IOMMU** hardware page translation isolating peripheral DMA access. | **DMA Isolation**: External DMA access to process memory blocked at the hardware chipset level. | If Kernel DMA Protection is inactive or external DMA exposed, startup halts with `TSRequiredError`. |
| **Kernel Tampering & Rootkits**<br>(Compromised OS kernel patching security checks or keys) | Strict runtime integrity assertions; ProVerif-modeled state transitions; binary hash verification. | **UEFI Secure Boot + VBS / HVCI**: Code integrity enforced in hypervisor enclave (VTL 1). | **Hypervisor-Enforced Kernel Integrity**: Unauthorized kernel-mode code execution or runtime driver patching prevented. | Bootloader halts on invalid kernel signature; unverified drivers blocked by hypervisor. |
| **Key Extraction & Physical Theft**<br>(Physical host seizure, flash memory chip readout) | Zero-plaintext-disk policy; sensitive keys ephemeral; root identity keys hardware-anchored. | **PKCS#11 HSM / TPM 2.0 Silicon**: Private signing keys physically non-exportable from hardware. | **Hardware Key Confinement**: Root private keys physically cannot be extracted to host RAM or written to disk. | Stolen host does not yield private keys; token PIN lockout prevents offline brute forcing. |
| **Cross-Domain Data Exfiltration**<br>(Reverse command injection from untrusted BLACK to RED enclave) | Unidirectional write-only socket (`SO_RCVBUF=0`); Cauchy Reed-Solomon MDS FEC (`K=8, M=4`). | **Simplex Optical Fiber**: Physical single-strand optical tap with physically absent return channel. | **Physical Unidirectionality**: Physical reverse channel leakage prevented by severed return path. | Reverse traffic cannot traverse severed glass; transmission is strictly unidirectional. |
| **CPU Cache Timing Analysis**<br>(Cache-timing attacks on AES S-boxes or modular exponentiation) | Constant-time memory comparisons (`tsrt_ct_equal`); branchless algorithms. | **Hardware AES-NI & AVX Vector Units**: Executes cryptographic operations in dedicated silicon pipelines. | **Timing Side-Channel Immunity**: Execution time strictly independent of secret key bits or plaintext data values. | Constant-time execution prevents timing side-channel extraction via shared CPU cache lines. |
| **Buffer Overflow & Memory Corruption**<br>(Adversarial frame injection targeting parser vulnerabilities) | Standalone memory-safe Rust data plane; zero unsafe code in frame parsing pipelines; Kani bounded models. | Memory Management Unit (MMU) `PAGE_GUARD` memory canary tripwires around secret buffers. | **Memory Safety Assurance**: Buffer overruns prevented by Rust compile-time ownership; invalid frames caught before execution. | Parser panics or out-of-bounds access caught; process terminates fail-closed without memory corruption. |

---

## 8. Formal Protocol Specification & Wire Format Layout

The ST2027 native wire engine quantizes frames to fixed packet classes `FRAME_QUANTA = [256, 512, 1232]` bytes ([`rust_data_plane/src/frame.rs`](rust_data_plane/src/frame.rs)). The maximum quantum (`1232` bytes) fits inside the IPv6 minimum MTU (`1280` bytes) with UDP (`8` bytes) and IPv6 (`40` bytes) headers without path fragmentation (`1232 + 40 + 8 = 1280`). Every cell carries `FRAME_OVERHEAD = 27` bytes (`seq(8) + len(2) + type(1) + tag(16)`), yielding `MAX_PAYLOAD = 1205` user payload bytes per cell.

### Cell Structure (Maximum 1232-Byte Quantum)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Masked Sequence Number (u64 BE)             |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Masked Length (u16 BE)   | Masked Type   |               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+               |
|                                                               |
|          Encrypted Payload + Quantum Padding                  |
|            (Unpadded Payload: 0..1205 Bytes)                  |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     AES-256-GCM Tag (16 Bytes)                |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### Wire Field Definitions ([`rust_data_plane/src/frame.rs`](rust_data_plane/src/frame.rs) & [`rust_data_plane/src/aead.rs`](rust_data_plane/src/aead.rs))

- **Sequence Number (8 bytes, Big-Endian, masked on wire):** Strictly monotonic 64-bit integer reserved prior to encryption from the HMAC-SHA384-authenticated `STSTATE3` state file (`328` bytes) and validated read-only against the 1024-packet sliding window bitmap ([`rust_data_plane/src/replay.rs`](rust_data_plane/src/replay.rs)) before advancing on valid AEAD tag verification.
- **Length (2 bytes, Big-Endian, masked on wire):** Length of the unpadded cleartext payload ($0 \le \text{Length} \le 1205$).
- **Type (1 byte, masked on wire):** Protocol frame type discriminators defined in [`rust_data_plane/src/frame.rs`](rust_data_plane/src/frame.rs):
  - `0x01`: `FTYPE_MSG` — Authenticated application / fragmented payload data
  - `0x02`: `FTYPE_REKEY` — In-band Continuous Epoch Ratchet (CER) rekey envelope
  - `0x05`: `FTYPE_ATTESTATION_EVIDENCE` — Attestation evidence & RFC 9881 X.509 certificate chain envelope
  - `0x06`: `FTYPE_REVOCATION` — In-band threshold Certificate Revocation List (CRL) broadcast
  - `0x07`: `FTYPE_IN_BAND_EPOCH_REKEY` — Hybrid P-384 + ML-KEM-1024 CER payload (`3366B` base or `7993B` with `4627B` ML-DSA-87 signature)
  - `0x08`: `FTYPE_DOC` — Chunked authenticated document transfer frames
  - `0xFF`: `FTYPE_CHAFF` — Constant-rate cover traffic (discarded silently by recipient before surfacing)
- **Header Whitening:** The 11-byte plaintext header (`seq || len || ftype`) is XORed with `SHA384("ST2027-HEADER-MASK-v2" || hp_key || tag)[..11]` where `hp_key = HKDF-SHA384(None, frame_key, "destroyer/header-protection/v2")`.
- **Encrypted Payload + Padding:** Ciphertext produced strictly by AES-256-GCM (NIST SP 800-38D) with `IV = seq_BE(8) || dir(1) || 0x00(3)` (`DIR_SEND = 0x00`, `DIR_RECV = 0x01`), padded up to the selected `{256, 512, 1232}` quantum size.
- **Authentication Tag (16 bytes):** AES-256-GCM GHASH tag authenticating the **unmasked** 11-byte header as AAD alongside the ciphertext:

$$
\text{AAD} = \text{Sequence}_{\text{unmasked}} \parallel \text{Length}_{\text{unmasked}} \parallel \text{Type}_{\text{unmasked}}
$$

---

## 9. Machine-Checked Formal Analysis & Bounded Model Checking

Symbolic models check the MODEL, not the running system. `handshake_model.pv` is a structural skeleton (intended properties NOT CI-enforced via ProVerif). The ProVerif models executed by `docs/formal/check.sh` hold inside their symbolic Dolev-Yao abstractions (perfect cryptography assumed; AES-GCM nonce uniqueness and constant-time memory hygiene sit outside the symbolic proof) — they are not a proof of the compiled Rust/Python implementation. In local environments without the Kani/CBMC toolchain installed (e.g., Windows workstations), the 8 `#[kani::proof]` harnesses in `rust_data_plane/tests/kani_harness.rs` are DEFINED (requiring `cargo kani` + CBMC on Linux) while the 10 deterministic property doubles execute under `cargo test`; on Linux CI ([`.github/workflows/kani-proofs.yml`](.github/workflows/kani-proofs.yml)), `cargo kani` runs the Kani harnesses under CBMC.

```text
+---------------------------------------------------------------------------------------------------------+
|                              FORMAL ANALYSIS EVIDENCE SUMMARY (MODEL-SCOPED)                            |
+---------------------------------------------------------------------------------------------------------+
| ProVerif 2.05 Applied Pi-Calculus Analyses (model scope only; executed by docs/formal/check.sh --strict):|
|   ├── docs/formal/st2027_handshake.pv (Noise_XXhfs Python reference protocol)                           |
|   │   ├── Query not attacker(secret_payload)                      ==> HOLDS IN MODEL (Secrecy)           |
|   │   ├── Query inj-event(S_Accepts) ==> inj-event(C_Accepts)       ==> HOLDS IN MODEL (Mutual Auth)      |
|   │   ├── Query event(C_VerifiedM2) ==> event(S_SentM2)             ==> HOLDS IN MODEL (M2 authenticity)  |
|   │   ├── Query inj-event(R_Receives) ==> inj-event(C_Sends)        ==> HOLDS IN MODEL (No forgery/replay)|
|   │   └── Query not attacker(initiator static key)                 ==> HOLDS IN MODEL (M1 identity privacy)|
|   ├── docs/formal/st2027_kex_auth.pv (Wire-exact rust_data_plane/src/kex_auth.rs mutual ML-DSA-87 model)|
|   │   ├── Verifies P-384 + ML-KEM-1024 + PSK + auth_binding KDF, key confirmation & forward secrecy     |
|   │   └── Explicit Scope: plaintext identity signatures in kex_auth.rs do not hide peer ID vs passive tap|
|   ├── docs/formal/st2027_pcs.pv (Rehandshake / CER PCS healing)                                         |
|   │   └── Query not attacker(epoch-2 payload) under Epoch-1 total compromise ==> HOLDS IN MODEL (PCS heal) |
|   ├── docs/formal/st2027_ratchet_pcs.pv (rust_data_plane/src/ratchet.rs Epoch-0 -> Epoch-1 PCS model)    |
|   │   └── Verifies ML-DSA-87 + MAC verification before decaps/mutation under upfront Epoch-0 RAM reveal |
|   ├── docs/formal/st2027_tor_rendezvous.pv (ClientAuthV3 Restricted Discovery + in-stream Noise_XXhfs binding)|
|   │   └── Verifies payload secrecy & mutual agreement across compromised Tor HSDir/exit relays                |
|   └── docs/formal/nc3_dual_custody.pv (NC3 / PAL Two-Person Rule & dual hardware-token authorization)    |
|       └── Structurally audited by tests/test_formal_proverif_models.py                                   |
+---------------------------------------------------------------------------------------------------------+
| Kani Rust Bounded Model Checking: 8 CBMC-executed harnesses (Linux CI `cargo kani`) + 10 property doubles:|
|   ├── #[kani::proof] kani_nonce_domain_separation .................... CBMC VERIFIED (Linux Kani CI)   |
|   ├── #[kani::proof] kani_replay_window_monotonic .................... CBMC VERIFIED (Linux Kani CI)   |
|   ├── #[kani::proof] kani_max_stream_bytes_cap ....................... CBMC VERIFIED (Linux Kani CI)   |
|   ├── #[kani::proof] kani_nostd_frame_parse_never_panics ............. CBMC VERIFIED (Linux Kani CI)   |
|   ├── #[kani::proof] kani_stream_frame_len_decoder_bounds ............ CBMC VERIFIED (Linux Kani CI)   |
|   ├── #[kani::proof] kani_tamaraw_shaper_epoch_modulo_bounds ......... CBMC VERIFIED (Linux Kani CI)   |
|   ├── #[kani::proof] verify_tor_padding_never_overflows (src/shaper.rs) .............. CBMC VERIFIED     |
|   ├── #[kani::proof] verify_length_header_bounds (src/stream_transport.rs) ........... CBMC VERIFIED     |
|   ├── #[kani::proof] kani_cookie_gate_stateless_verification ......... DEFINED (property double passes) |
|   ├── #[kani::proof] kani_frame_split_reassemble_roundtrip ........... DEFINED (property double passes) |
|   ├── 10 deterministic property doubles + re-exported module unit tests execute green under `cargo test`  |
|   └── NOTE: "HOLDS IN MODEL" applies strictly to the symbolic model; `cargo kani` requires Linux CBMC.  |
+---------------------------------------------------------------------------------------------------------+
```

### 9.1 Three-Tiered Verification Hierarchy & Implementation Bridging

To bridge the gap between symbolic protocol logic (Dolev-Yao model in ProVerif 2.05) and physical machine execution, ST2027 establishes a three-tiered verification hierarchy:

1. **Tier 1 — Symbolic Protocol Logic (ProVerif 2.05 Applied Pi-Calculus)**:
   Verifies secrecy, mutual authentication (`S_Accepts ==> C_Accepts`), M2 authenticity (`C_VerifiedM2 ==> S_SentM2`), record layer integrity (`R_Receives ==> C_Sends`), and initiator identity privacy in [`docs/formal/st2027_handshake.pv`](docs/formal/st2027_handshake.pv); verifies the wire-level `kex_auth.rs` protocol in [`docs/formal/st2027_kex_auth.pv`](docs/formal/st2027_kex_auth.pv); and verifies Post-Compromise Security (PCS) healing under upfront epoch compromise in [`docs/formal/st2027_pcs.pv`](docs/formal/st2027_pcs.pv) and [`docs/formal/st2027_ratchet_pcs.pv`](docs/formal/st2027_ratchet_pcs.pv). Executed fail-closed in CI via [`docs/formal/check.sh`](docs/formal/check.sh) (`--strict`).
2. **Tier 2 — Bit-Precise Software Verification (Kani Rust Bounded Model Checker)**:
   The 8 `#[kani::proof]` harnesses in [`rust_data_plane/tests/kani_harness.rs`](rust_data_plane/tests/kani_harness.rs) (plus 2 library proofs in `src/shaper.rs` and `src/stream_transport.rs`) check buffer bounds, panic freedom on arbitrary wire frames, Tor-cell alignment math, stream frame length bounds, stateless cookie gates, and anti-replay sliding window monotonicity. Locally on hosts without Kani/CBMC, `cargo test --manifest-path rust_data_plane/Cargo.toml --no-default-features` executes the 10 deterministic property sweeps and re-exported unit checks (49 tests in `kani_harness`). In Linux CI ([`.github/workflows/kani-proofs.yml`](.github/workflows/kani-proofs.yml)), `cargo kani` executes 8 harnesses (2 library + 6 integration) via CBMC.
3. **Tier 3 — Side-Channel & Timing Attack Freedom (DudeCT Welch's t-test Statistical Leakage)**:
   Evaluates constant-time execution timing distributions under Welch's two-sample $t$-test (Reparaz et al. IEEE S&P / ePrint 2016/1123). Executed via `cargo test --manifest-path rust_data_plane/Cargo.toml --test dudect_ct` (12 tests) and `pytest tests/test_dudect_timing_analysis.py`. Requires $|t| < 4.5$ ($p > 99.999\%$ confidence) on production primitives (`ct::ct_eq`, `StackSecretBuffer::ct_eq`, and `hmac.compare_digest`), with positive-control leaky comparators triggering $|t| > 4.5$ to confirm detector sensitivity.

### 9.2 Machine-Checked Formal Verification Certificate

The verification pipeline generates signed, machine-checked verification manifests via [`tools/formal_verification_orchestrator.py`](tools/formal_verification_orchestrator.py):

```sh
python tools/formal_verification_orchestrator.py --strict
```

Outputs cryptographic SHA-512 sealed verification manifest at [`docs/formal/formal_verification_certificate.json`](docs/formal/formal_verification_certificate.json) and [`docs/formal/formal_verification_certificate.json.sha512`](docs/formal/formal_verification_certificate.json.sha512). Cross-platform gate execution is checked via [`docs/formal/check.py`](docs/formal/check.py).

---

## 10. Master Documentation Compendium & The 7 Research Tracks

The complete engineering, cryptographic, and operational documentation suite is structured into seven interconnected tracks:

```text
                                      ST2027 RESEARCH MONOGRAPH TAXONOMY
                                                       │
          ┌──────────────────────────────┬─────────────┴─────────────┬──────────────────────────────┐
          ▼                              ▼                           ▼                              ▼
    [RESEARCH TRACK 1]                        [RESEARCH TRACK 2]                       [RESEARCH TRACK 3]                        [RESEARCH TRACK 4]
  Architecture & Strategy                   Formal Verification & PQC                Dual-Authorization & CONOPS               Security Policies & CC
  - ARCHITECTURE.md                         - formal/README.md                       - MILITARY_NC3_DEPLOYMENT_GUIDE.md        - FIPS_140_3_SECURITY_POLICY.md
  - SOVEREIGN_MILITARY_TRANSIT_SPEC_AND_PLAN.md - formal/st2027_handshake.pv       - CONOPS_TACTICAL_DEPLOYMENT.md           - NIAP_COMMON_CRITERIA_SECURITY_TARGET.md
  - COMPETITOR_ANALYSIS (Arch. Matrix)      - formal/st2027_kex_auth.pv   - KEY_CEREMONY.md                         - EVALUATION_DOSSIER.md
  - ST2027_SPEC.md                          - formal/st2027_pcs.pv                 - KEY_MANAGEMENT_PLAN_KMP.md              - OSCAL SSP & SAR (compliance_reports/)
  - ST2027_RESEARCH_SOURCES_2026-09-30.md   - formal/st2027_ratchet_pcs.pv         - SOP.md                                  - Signed CBOM & SBOMs (compliance_reports/)
  - DEFENSE_HARDENING_MASTER_PLAN.md        - formal/st2027_tor_rendezvous.pv
  - OPEN_INTERNET_HARDENING_PLAN.md         - formal/nc3_dual_custody.pv
  - ST2027_IMPLEMENTATION_PLAN.md           - formal/handshake_model.pv (skeleton)
  - RESTRUCTURE_PLAN.md                     - rust_data_plane/tests/kani_harness.rs
          │                                          │                                        │                                         │
          └──────────────────────────────────────────┴────────────────────────────────────────┴─────────────────────────────────────────┘
                                                     │
          ┌──────────────────────────────────────────┴───────────────────────────────────────┐
          ▼                                                                                  ▼
    [RESEARCH TRACK 5]                                                         [RESEARCH TRACK 6]
  Hardware Security & Runbooks                                               27 Subsystem Deep-Dive Charters (docs/modules/)
  - hw_tpm_hsm_setup.md                                                      - 5 Strategic Defense Pillars (ts_hw, ts_rt, ...)
  - airgap_runbook.md                                                        - Native Transport & Framing (rust_dp, p2p_core, ...)
  - deployment_hardening_guide.md                                            - Cryptography & Key Ratchets (pqc, kex, ratchet, ...)
  - FIREWALL_IPV6.md                                                         - Security Gating & HSM (memory, hsm, release, ...)
  - incident_response.md                                                     - Node Orchestration & Policies (destroyer, policy, ...)
  - liboqs_pin.md
          │
          ▼
    [RESEARCH TRACK 7]
  Master Engineering Compendiums & Forensic Audits
  - docs/SYSTEM_SECURITY_DOCUMENTATION.md (Volume A — Tier 0-7 Architecture & Formal Wire Formats)
  - docs/SYSTEM_SECURITY_DOCUMENTATION_VOL_C.md (Volume C — AST Logic Flows & Function Catalog)
  - docs/security_audit_report.md & historical audits archived in docs/archive/
  - docs/README.md (Master Documentation Portal & Architectural Cross-Reference Index)
```

### Key Engineering References

1. **[`docs/TECHNICAL_MANUAL_ST2027_TACTICAL_COMMUNICATIONS.md`](docs/TECHNICAL_MANUAL_ST2027_TACTICAL_COMMUNICATIONS.md):** Authoritative Technical Manual (TM-ST2027-2027.1) detailing deployment topologies, subsystem component mapping to source code, wire quantization, and fail-closed state machines.
2. **[`docs/NSS_HIGH_ASSURANCE_ARCHITECTURE_ST2027.md`](docs/NSS_HIGH_ASSURANCE_ARCHITECTURE_ST2027.md):** National Security Systems High-Assurance Architecture and Forensic Security Specification covering CNSA Suite 2.0 primitives, in-RAM Verify-After-Sign (VAS), Bell-LaPadula MLS, and TPM 2.0 anti-rollback guards.
3. **[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md):** Foundational system thesis, threat models (Dolev-Yao, Global Passive SIGINT, Quantum Adversary, Physical Probes), architectural trust boundaries, and strict isolation between 2027 production target and legacy prototypes.
4. **[`docs/ST2027_SPEC.md`](docs/ST2027_SPEC.md):** Technical specification of the 1232-byte wire frame, constant-rate drift-compensated pacing clock, and Shannon entropy measurement (Shannon entropy H > 7.95 bits/byte — a measurement, NOT an indistinguishability proof).
5. **[`docs/FIPS_140_3_SECURITY_POLICY.md`](docs/FIPS_140_3_SECURITY_POLICY.md):** Cryptographic Module Security Policy (CMSP) defining physical boundaries, roles, approved algorithms, and Level 3/4 hardware requirements (design target, NOT lab-certified).
6. **[`docs/NIAP_COMMON_CRITERIA_SECURITY_TARGET.md`](docs/NIAP_COMMON_CRITERIA_SECURITY_TARGET.md):** NIAP Protection Profile for Network Devices (NDcPP v3.0) / Common Criteria EAL4+ Security Target (design target, NOT lab-certified).
7. **[`docs/hw_tpm_hsm_setup.md`](docs/hw_tpm_hsm_setup.md):** Hardware setup guide for TPM 2.0 PCR validation, Windows CNG Platform Crypto Provider, PKCS#11 HSMs, and physical RED/BLACK cabling.
8. **[`docs/airgap_runbook.md`](docs/airgap_runbook.md):** Offline station operations, manual cryptographic key-fill procedures, and simplex optical data diode setups.

### 10.1 Complete Crate, Module & Directory Inventory

For full architectural traceability across all tracked crates, Python subsystems, hardware/seL4 manifests, scripts, and policy artifacts, every module in the repository is cataloged below with its authoritative role and production/lab boundary.

#### Native Rust Crates & Embedded Modules (`rust_data_plane/`, `tor_transport/`, `ts_rt/`)

- **`rust_data_plane/src/` (56 source modules):**
  - *Core Runtime, CLI, Policy & Build Verification:* `main.rs` (50-subcommand standalone `secure-transmit` CLI dispatcher), `lib.rs` (crate root & core engine wiring), `policy.rs` (`P2P_PRODUCTION` fail-closed policy enforcement & pinned parameter sizes), `ffi.rs` (thin PyO3 `destroyer_core` control-plane bindings), `bin/verify_binaries.rs` (standalone out-of-process SHA-384/SHA3-512 native DLL digest verifier), `formal_proofs.rs` (machine-checkable arithmetic/replay/zero-panic contract helpers).
  - *Cryptography, Key Exchange & Ratchets:* `kem.rs` (`ML-KEM-1024` + `P-384`), `kex_auth.rs` (`SecP384r1MLKEM1024` + mutual `ML-DSA-87` + PSK), `kex_combiner.rs` (3-way `ML-KEM-1024` + `Classic McEliece 8192128f` + H-PSK combiner), `handshake.rs` (in-stream `Noise_XXhfs` handshake matching `noise_pq.py`), `ratchet.rs` (`FTYPE_IN_BAND_EPOCH_REKEY` CER ratchet), `group_ratchet.rs` (sender-key v2 MLS/TreeKEM-aligned group ratchet), `auth.rs` (`ML-DSA-87` + PKCS#11 `cryptoki` HSM signer), `pki.rs` & `x509.rs` (RFC 9881 PQ X.509 certificate chains & CRL).
  - *Wire Framing, AEAD, Anti-Replay & Anti-DoS:* `aead.rs` (`AES-256-GCM` + `STSTATE3` 328B monotonic state + tag-derived header whitening), `frame.rs` (`FRAME_QUANTA` `{256, 512, 1232}`B wire parser/encoder), `pad.rs` (quantum padding), `fragment.rs` (`ZGDP_FRAG` payload chunking/reassembly), `session.rs` (post-handshake record transport session), `pipeline.rs` (chained encryption/auth pipeline), `replay.rs` (RFC 6479 1024-packet circular bitmask), `cookie.rs` (stateless HMAC micro-PoW DoS gate), `ct.rs` (branchless constant-time equality/select), `nostd_microcore.rs` (`#![no_std]` zero-heap stack-allocated frame/secret primitives).
  - *Metadata Defense, Anonymity & Disrupted Links:* `pacing.rs` & `chaff.rs` (high-resolution tick pacing & `0xFF` chaff generation), `shaper.rs` (`TamarawShaper` fixed-cell padding & burst smoothing), `stream_transport.rs` (framed TCP/IPC transport with paced KEX from byte 0), `net.rs` (silent-drop UDP socket ingestion), `chameleon.rs` (WebRTC RTP/Opus & QUIC v2 traffic encapsulation), `dtn_bundle.rs` (RFC 9171 `BP7PQC` 0-RTT & `BP7AN1` Key-Private sealed-sender DTN), `mixnet.rs` (`STMIX1` 1..4-hop Sphinx/Outfox Poisson mixnet + SHA-384 replay DB), `pir.rs` (`PIRQ1`/`PIRR1` 2..8-mirror Information-Theoretic XOR-PIR), `diode.rs` & `fec.rs` (simplex UDP optical framing + Cauchy-Reed-Solomon MDS FEC over $GF(2^8)$).
  - *Hardware Custody, Memory Hardening & Attestation:* `tpm_nv.rs` (`TPM2_Seal`/PCR `[0,1,2,3,7]` + NV index monotonic counter + Win32 TBS probes), `hardware_enclave.rs` (hardware silicon trust-anchor abstractions), `keystore.rs` (at-rest key store + Win32 owner SID & DACL verification), `memlock.rs` (`VirtualLock`/`mlock` `LockedKey32` guards), `memory_guard.rs` (`ZeroizeOnDrop` & protected allocations), `os_hardening.rs` (crash-dump suppression + ACG/dynamic-code prohibition), `purge.rs` (NIST SP 800-88 Rev 2 3-pass overwrite + `sync_all` + unlink), `attest.rs` (RATS RFC 9334 enrollment-bound quote verifier).
  - *Command, Cross-Domain, Cyber Defense & Auxiliary Engines:* `nc3.rs` (dual-smartcard `ST-EAM-HW2` TPI authorization/verification), `nc3_mpc.rs` ($t$-of-$n$ `FROST_P384_V2` / Schnorr + `ML-DSA-87` threshold quorum), `pq_zkp.rs` (classical Ristretto255 `bLSAG` anonymous tier ring signatures; `IS_POST_QUANTUM == false`), `blinded_cds.rs` (Bell-LaPadula MLS dominance + keyed HMAC-SHA-384 trapdoor word filter), `cot.rs` (MIL-STD-6090 Cursor-on-Target / Blue Force Tracking), `mmhs.rs` (MIL-STD-6040 precedence & caveats), `ptt.rs` (quantized tactical voice burst framing), `doc_transfer.rs` (authenticated `FTYPE_DOC` transfer with SHA-384 verification), `acd.rs` (Active Cyber Defense triggers & graduated quarantine), `zero_trust.rs` (NIST SP 800-207 scoring + classification dominance), `sdr_dsss.rs` (software baseband `cf32`/`cs16` DSSS I/Q synthesis/despreading), `fso_transceiver.rs` (software Luby Transform visual framing + CRC-32 + LFSR `0x80000057`).
- **`tor_transport/src/main.rs`:** Embedded `arti-client 0.48.0` privilege-separated Tor v3 bridge over anonymous `stdin`/`stdout` IPC with `ArtiEphemeralKeystore`, `ClientAuthV3` Restricted Discovery, `vanguards = Full`, `--tor-circuits 1..4` Conflux multipath striping, and pluggable transport (`obfs4`/`webtunnel`) support.
- **`ts_rt/src/lib.rs`:** Native C-ABI volatile-memory security cdylib (`ts_rt.dll` / `libts_rt.so`) providing `VirtualLock`/`mlock`, DPAPI `CryptProtectMemory`, `PAGE_GUARD` allocations, multi-pass wipe with compiler fences, and branchless `tsrt_ct_equal`.

#### Microkernel Topologies (`sel4_*`) & Browser Lab Frontend (`tactical_web/`)

- **`sel4_mils_appliance/` (14 files) & `sel4_microkit/system.xml`:** Microkit MILS appliance topology specification (`system.xml`, `board.json`, `linker.lds`), schema/isolation validator (`validate_mils.py --strict`), and Red/Crypto/Black reference crates (`red_domain`, `crypto_domain`, `black_domain`) modeling hardware domain separation prior to physical seL4 Microkit kernel deployment.
- **`sel4_baremetal/` (8 files):** Bare-metal `no_std` workspace stubs (`red_domain`, `crypto_domain`, `black_domain`) targeting cross-compilation experiments on `aarch64-unknown-none`.
- **`tactical_web/` (`index.html`, `index.css`, `app.js`):** Static client UI assets for the lab-only web telemetry console (`tactical_web_console.py`); strictly gated off under `P2P_PRODUCTION=1`.

#### Python Control Plane, Pre-Flight, Reference & Lab Subsystems (Root & Packages)

*(Note: Under `P2P_PRODUCTION=1`, operational key/network transit runs strictly in native Rust `secure-transmit`; Python modules below serve pre-flight posture checks, hardware/CMVP gating, key/PKI provisioning, reference verification, or isolated `--lab` testbeds.)*

- **Entrypoints, Production Gates & Orchestration:** `secure_transmit_2027.py` (master pre-flight/check-hw/selftest CLI), `secure_p2p.py` (orchestrator/dispatch + quarantined legacy interactive node), `destroyer.py` & `destroyer_tactical_p2p.py` (operator/CLI shims), `destroyer_node.py` (node lifecycle helper), `rust_backend.py` (PyO3 `destroyer_core` bridge loader), `production_gate.py` (sticky `P2P_PRODUCTION=1` enforcer), `config.py`, `base.py`, `data_models.py`, `simple_chat_implementation.py` (minimal legacy demo), `test_real_uses_dual_terminal.py`, `test_real_uses_dual_terminal_ipv6.py`, `run_two_terminals_secure_p2_test.py`, `verify_intercontinental_udp_stream.py`.
- **Hardware Custody, Memory, TPM & Host Posture:** `ts_hw_layer.py`, `ts_runtime.py`, `ts_attest.py`, `cng_crypto.py` (Win32 CNG `bcrypt` P-384/ML-KEM/AES-GCM), `cng_platform.py` (Win32 CNG Microsoft Platform Crypto Provider TPM custody), `platform_hsm_interface.py`, `hsm_integration.py`, `hardware_enclave_manager.py`, `hw_readiness.py` (elevation & readiness probe), `enhanced_secure_memory.py`, `memory_manager.py` & `memory_protection_engine.py` & `secure_memory_wiper.py` (software memory helpers; CPython `bytes` limitation applies), `native_secure_buffer.py`, `anti_forensics.py`, `emergency_anti_tamper.py`, `tee_manager.py`, `maximum_security_hardening.py`.
- **PQC Primitives, Policies, Ratchets & TLS/PKI:** `pqc_algorithms.py`, `production_pqc_algorithms.py`, `liboqs_wrapper.py` (ctypes `oqs.dll` v0.16.0 binding), `libsodium_manager.py`, `cnsa_purity.py`, `cnsa2_policy_engine.py`, `cnsa_crypto_gateway.py` (durable SQLite nonce ledger), `military_security_enforcement.py`, `nist_level5_policy_engine.py`, `cryptographic_errors.py`, `crypto_agility_2027.py`, `cryptographic_agility.py`, `pqc_crypto_agility_engine.py`, `hybrid_kex.py`, `hybrid_kex_legacy.py` (`--lab` only), `triple_hybrid_kem.py`, `pqc_multi_assumption.py`, `noise_pq.py`, `double_ratchet.py`, `forward_secrecy_manager.py`, `group_key_manager.py`, `pq_treekem.py`, `treekem.py` (structural skeleton), `mls_framing.py` (group framing v2 skeleton), `sovereign_group_ratchet.py`, `tls_channel_manager.py`, `tls_pq_policy.py` (RFC 10024 ClientHello group probe), `ca_services.py`, `pq_certificate_authority.py`, `trust_anchor.py`, `protocol_manager.py`, `unified_secure_pipeline.py`, `secure_key_manager.py`, `secure_key_provider.py`, `secure_enclave_key_storage.py`, `storage.py`, `multi_device_manager.py`, `secure_message_serializer.py`, `entropy_manager.py`, `quantum_rng.py` (`QSP` CSPRNG conditioner wrapper; not physical QRNG), `ephemeral_messaging.py`.
- **NC3, Key Ceremony, Attestation & Formal/Supply-Chain Verification:** `spo_dpo.py`, `critical_release.py`, `nc3_nuclear_command.py`, `nc3_threshold_mpc.py`, `threshold_cryptography.py`, `tactical_key_provisioner.py`, `key_fill_import.py` (offline dual-officer KMI key-fill bundle import), `stateful_artifact_signing.py` (NIST SP 800-208 LMS/XMSS verification hook), `dependency_security_verifier.py`, `security_dependency_manager.py`, `dep_impl.py`, `supply_chain_security.py`, `ssdf_attestation.py`, `acvp_validation_harness.py`, `verify_deployment.py`, `security_diagnostics.py`, `security_validator.py`, `security_validation_orchestrator.py`, `security_tiers.py`, `side_channel_resistance.py`, `report_trust.py` (`certs/audit_signer.mldsa87.pub` signing/custody).
- **Network, Cross-Domain, DDIL Mesh, Monitoring & Lab Consoles:** `p2p_core.py`, `network_endpoint_discovery.py`, `transport_anonymity.py`, `metadata_resistance.py`, `network_adversary_resistance.py`, `covert_channel_defense.py`, `paced_socket_wrapper.py`, `resilient_communication.py`, `decentralized_architecture.py`, `byzantine_mesh_consensus.py`, `tactical_mesh_ddil.py`, `tactical_cloaking_router.py`, `air_gapped_operation.py`, `tactical_data_diode.py`, `optical_diode_controller.py`, `cjadc2_allied_gateway.py`, `cjadc2_cross_domain_guard.py`, `cjadc2_blinded_guard.py`, `cjadc2_tactical_cot.py`, `tactical_sdr_controller.py`, `sel4_microkit_manifest.py`, `sovereign_sel4_appliance.py` & `sovereign_red_domain.py` & `sovereign_crypto_domain.py` & `sovereign_black_domain.py` (seL4 domain state models), `enhanced_peer_manager.py`, `anonymous_identity_manager.py`, `zk_authenticator.py` & `enhanced_security_features.py` (legacy telemetry/commitment shells where ZKP proving is disabled), `file_transfer.py`, `secure_file_sharing.py`, `secure_file_transfer.py`, `active_cyber_defense.py`, `cato_continuous_monitoring_engine.py`, `continuous_security_monitor.py`, `csrmc_operations_monitor.py`, `threat_detection_engine.py`, `threat_detection_response_system.py`, `zero_trust_engine.py`, `zero_trust_assessment.py`, `operational_security.py`, `audit_logging_system.py`, `audit_logger.py`, `enhanced_audit_logging.py`, `remote_siem_forwarder.py`, `balanced_logging.py`, `logging_config.py`, `cross_platform_exception_handler.py`, `process_monitor_manager.py`, `security_hardening_manager.py`, `security_recovery_manager.py`, `security_status_monitor.py`, `tactical_operator_console.py`, `tactical_web_console.py` (lab-only), `red_team_adversarial_drill.py`, `military_base_alpha.py` & `military_base_bravo.py` (lab multi-terminal harness nodes).
- **Modular Helper Packages (62 modules):**
  - `core/`: orchestration (`__init__.py`, `config.py`, `orchestrator.py`).
  - `crypto/`: PQC/tag/padding wrappers (`kem.py`, `signatures.py`, `auth_tags.py`, `padding.py`, `operations.py`).
  - `data/`: transfer, peer & user managers (`file_transfer.py`, `peer_mgmt.py`, `user_mgmt.py`, `manager.py`).
  - `hardware/`: visual/FSO diode controller (`visual_airgap_diode.py`).
  - `identity/`: Ristretto255 `bLSAG` ring-signature verifier (`pq_zkp_verifier.py`).
  - `keys/`: key lifecycle helpers (`generation.py`, `hsm_integration.py`, `rotation.py`, `storage.py`).
  - `messaging/`: command parsing & AEAD framing (`commands.py`, `encryption.py`, `handler.py`).
  - `network/`: transport, Tor/onion, DTN, traffic morphing & session lifecycle (`connection.py`, `handshake.py`, `io.py`, `monitoring.py`, `session_manager.py`, `dtn_mesh_router.py`, `traffic_morpher.py`).
  - `security/`: runtime integrity, monitoring, input validation & degradation gates (`integrity.py`, `monitor.py`, `validation.py`, `graceful_degradation.py`).
  - `ui/`: interactive CLI utilities (`display.py`, `feedback.py`, `menus.py`, `prompts.py`, `safety_numbers.py` `TOFU` pin store, strictly lab-only).
  - `utils/`: shared runtime utilities (`helpers.py`, `message_caps.py` central frame limits, `error_handler.py` `ENC_QUEUE_V2`, `config_manager.py`, `cleanup.py`, `initialization.py`, `backward_compat.py`).

#### Configuration, PKI Assets, Automation & Legacy Archives

- **`config/` & `deploy/`:** `config/production.toml`, `config/tempest_accredited_registry.json`, `config/data_diode_certified_registry.json`, and `deploy/openssl_cnsa.cnf` (OpenSSL 3.x FIPS/CNSA policy profile).
- **`certs/`:** Site/lab trust anchors & fixtures (`audit_signer.mldsa87.pub`, `config_signer.pub`, `sbom_mldsa87_signer.pub`, `pki_manifest.json`, `sovereign_root_ca.json`, `sovereign_sub_ca.json`, `crl.json`, `node_alpha.json`, `node_bravo.json`, `key_ceremony_affidavit.json`, `ek_roots/`).
- **`scripts/` (48 automation & audit tools) & `tools/`:** Host hardening (`apply_host_hardening_linux.sh`, `apply_host_hardening_windows.ps1`, `verify_host_hardening.py`), reproducible build & SBOM/CBOM (`verify_reproducible_build.py`, `generate_production_cbom.py`, `generate_production_sbom.py`, `audit_pins.py`, `cve_scan.py`, `sign_dependencies.py`, `sign_boot_config.py`, `sign_waiver.py`), TPM/PKI/ceremony setup (`provision_tpm2_nv_counter.py`, `generate_pqc_pki.py`, `witnessed_key_ceremony.py`, `verify_hardware_security.py`, `verify_hardware_tokens.py`), OSCAL/CMT submittal (`generate_oscal_ssp.py`, `generate_oscal_sar.py`, `package_cmt_laboratory_submittal.py`, `acvp_pqc_validator.py`, `cavp_algorithm_validator.py`), formal & audit drivers (`run_defense_audit.py`, `run_formal_verification.py`, `verify_mathematical_contracts.py`, `tools/formal_verification_orchestrator.py`), and Tor/WireGuard templates (`scripts/tor/`, `scripts/wireguard/`).
- **`compliance_reports/`:** Generated SBOMs, CBOM, OSCAL SSP/SAR, signed audit receipts, draft/self-assessment prep artifacts (`self_redteam_drill_report.json`, `self_assessed_ato_readiness_pack.json`, `draft_cmvp_fips140_3_prep.json`), CMT submittal dossier (`cmt_laboratory_submission_manifest.json`, `cmt_lab_submission_packet.tar.gz`), and `bandit_low_triage.md`.
- **`archive/` & `secure_p2p_core/`:** Historical prototypes, archived implementation specs, and superseded Python prototype modules excluded from production `pytest` runs (`ARCHIVE_NOTICE.md`).

---

## 11. Implementation Engines, Toolchain Prerequisites & Operational Quick Start

### 11.1 Build & Toolchain Prerequisites

- **Python:** 3.11+ (`3.11` pinned in `.github/workflows/defense_ci.yml`; `>=3.10` in `rust_data_plane/pyproject.toml`; verified through `3.15.2`) with pinned dependencies in `requirements.txt` (`--require-hashes`).
- **Rust:** Stable toolchain (`cargo`, `rust_data_plane/Cargo.toml`, `tor_transport/Cargo.toml`, `ts_rt/Cargo.toml`, `sel4_mils_appliance/Cargo.toml`) + `maturin` (`maturin build` automatically enables `extension-module`/`python-ffi` for the PyO3 `destroyer_core` extension).
- **OpenSSL:** `3.1+` baseline or Windows OpenSSL `3.5.9` FIPS build (`fips.dll`, `fipsmodule.cnf`, `OPENSSL_CONF` pointing to `openssl_cnsa2_posture.cnf` / `deploy/openssl_cnsa.cnf`). Note: a local source-compiled `fips` provider without a platform-root-signed CMVP #4985 Level 1 validation record (`P2P_FIPS_RECORD`) fails strict TS authorization (`ts_hw_layer.require_fips_module()`).
- **LibOQS:** Pinned C library version `0.16.0` (`oqs.dll` on Windows with embedded Ed25519 + SHA-384/SHA3-512 pin verified by `verify-binaries`; built from pinned commit `5a1a854b` on Linux CI).

```bash
# 1. Build native security core cdylib (ts_rt)
cargo build --release --manifest-path ts_rt/Cargo.toml

# 2. Build production native binaries (--no-default-features strips simulated lab surfaces)
cargo build --release --no-default-features --manifest-path rust_data_plane/Cargo.toml --bin secure-transmit --bin verify-binaries

# 3. Build privilege-separated embedded Arti Tor v3 transport bridge (secure-transmit-tor)
cargo build --release --locked --manifest-path tor_transport/Cargo.toml

# 4. Build native Python data-plane extension (destroyer_core)
maturin build -r --no-default-features --manifest-path rust_data_plane/Cargo.toml

# 5. (Optional / non-production lab only) Build secure-transmit with --features lab-surfaces
cargo build --manifest-path rust_data_plane/Cargo.toml --features lab-surfaces --bin secure-transmit
```

### 11.2 Native Data-Plane Command Catalog (`secure-transmit`, `verify-binaries`, `secure-transmit-tor`, `secure_transmit_2027.py`)

In [`rust_data_plane/src/main.rs`](rust_data_plane/src/main.rs), `secure-transmit` dispatches **50 subcommands** (`zeroize` also aliases `purge`, plus `help`/`-h`/`--help`), while standalone binary `verify-binaries` ([`rust_data_plane/src/bin/verify_binaries.rs`](rust_data_plane/src/bin/verify_binaries.rs)) performs out-of-process SHA-384 and SHA3-512 verification of `oqs.dll` and `libsodium.dll`. Passing `--production` on any non-help subcommand promotes `P2P_PRODUCTION=1` and runs `reject_forbidden_cli` immediately at CLI dispatch, while `harden_process_checked` fails closed whenever `dumps_suppressed` is false under production posture and sensitive file I/O rejects symlinks/oversized inputs before reading. Only `cot-beacon`, `tactical-msg`, and `eam-auth` are marked `[lab-surfaces only]` (`#[cfg(feature = "lab-surfaces")]`) and compiled out in release `--no-default-features` builds; `threat-eval` and `zero-trust-eval` are diagnostic subcommands compiled into release binaries that **fail closed at runtime under `P2P_PRODUCTION=1`** (`main.rs`):

| Command | Category | Purpose & Security Enforcement |
| --- | --- | --- |
| `keygen` | Key Management | Generates fresh 32-byte symmetric frame key with OS entropy. |
| `auth-keygen` | Identity | Generates NIST FIPS 204 ML-DSA-87 identity keypair (`2592B` PK, `4896B` SK). |
| `auth-sign` | Signing | Signs arbitrary file or transcript with ML-DSA-87 and domain separation. |
| `auth-verify` | Verification | Verifies ML-DSA-87 signature against pinned public key. |
| `auth-tpm-seal` | Hardware Custody | Seals ML-DSA-87 signing seed to TPM 2.0 PCR measurements via `tpm2-tools`. |
| `auth-tpm-unseal` | Hardware Custody | Unseals TPM-bound signing seed in volatile locked memory (`LockedKey32`). |
| `hsm-probe` | Hardware Custody | Probes configured PKCS#11 v2.40 library/slot availability via `cryptoki`. |
| `kex-listen` | Handshake | Listens for inbound `SecP384r1MLKEM1024` KEX; enforces Verify-Before-Decapsulate (ML-DSA-87 / PKI / CRL auth before KEM decapsulation) outside `--lab`. |
| `kex-connect` | Handshake | Connects to remote peer; negotiates `SecP384r1MLKEM1024` hybrid session key. |
| `node` | Production Loop | Integrated native KEX + paced/headless operational node (`--psk-file` + mutual auth / PKCS#11 / TPM). |
| `send` | Transit | Transmits single authenticated datagram with monotonic sequence counter. |
| `recv` | Transit | Listens for inbound datagrams; drops replays via RFC 6479 1024-packet bitmask window. |
| `send-file` | Bulk Data | Chunks file into 1205B cells; emits sequence stream with SHA-384 manifest (`MAX_STREAM_BYTES = 16 MiB`). |
| `recv-file` | Bulk Data | Reassembles file from consecutive sequence cells; verifies SHA-384 digest. |
| `diode-send` | Cross-Domain | Simplex optical diode transfer with systematic Cauchy-RS FEC over `GF(2^8)`. |
| `diode-recv` | Cross-Domain | Reconstructs diode stream from any $K$ received packets without return ACKs. |
| `doc-seal` | Document Envelope | Seals + encrypts file (`DOCV2:` AES-256-GCM authenticated AEAD; `--key-file PATH|--key-stdin --in PATH [--out PATH]`). |
| `doc-open` | Document Envelope | Authenticates + decrypts `DOCV2:` document (`--key-file PATH|--key-stdin --in PATH [--out PATH]`). |
| `dtn-keygen` | DTN Dead-Drop | Generates 0-RTT ML-KEM-1024 recipient identity keypair (`0600` seed DK + EK). |
| `dtn-seal` | DTN Dead-Drop | Seals RFC 9171 0-RTT bundle (`ML-KEM-1024` + pinned `ML-DSA-87`); `--anonymous` emits `BP7AN1` Key-Private sealed-sender buckets (`>= 16 KiB`). |
| `dtn-open` | DTN Dead-Drop | Verifies pinned sender `ML-DSA-87` and lifetime, then opens `BP7AN1`/`BP7PQC` (`--anonymous` rejects unsealed `BP7PQC` downgrades). |
| `dtn-decoy` | DTN Dead-Drop | Generates wire-indistinguishable `BP7AN1` (`>= 16 KiB`) or `BP7AN2` (`98,304 B`) CSPRNG decoy envelopes (`--v2`). |
| `dtn-shard` | DTN Sharding | Splits large payloads into fixed `<= 32 KiB` authenticated `BP2SHARD` chunks with `SHA-384` root digest for multi-epoch `BP7AN2` transfer. |
| `dtn-reassemble` | DTN Sharding | Verifies `BP2SHARD` headers and constant-time `SHA-384` root digest, then reassembles opened shards into original file. |
| `epoch-manifest-sign` | Epoch Quorum | Creates or co-signs signed Quorum Epoch Manifests (`ST2027EP`, `ML-DSA-87`) replacing raw NTP wall-clock reliance (`--auth-sk-file` refused in prod). |
| `epoch-manifest-verify` | Epoch Quorum | Verifies signed Quorum Epoch Manifest freshness window and `>= threshold` distinct pinned `ML-DSA-87` quorum signatures. |
| `mix-keygen` | PQ Mixnet | Generates ML-KEM-1024 relay keypair (`0600` seed DK + `1568B` EK); pair with `mceliece-keygen` for `STMIX2`. |
| `mix-seal` | PQ Mixnet | Wraps payload (including `BP7AN1`/`BP7AN2` bundles) in a fixed `32 KiB` `1..4`-hop `STMIX1` or `128 KiB` `5`-hop `STMIX2` Outfox onion (`--v2 --epoch N`). |
| `mix-peel` | PQ Mixnet | Decapsulates one `STMIX1`/`STMIX2` onion layer with persistent **SHA-384** replay checks (`--replay-db`) and outputs next hop or plaintext. |
| `mix-decoy` | PQ Mixnet | Generates fixed `32 KiB` `STMIX1` or `128 KiB` `STMIX2` (`--v2`) cover decoy packet indistinguishable from live multi-hop traffic. |
| `mix-relay` | PQ Mixnet | Runs async mix relay daemon (`STMIX1` Stop-and-Go or `STMIX2` `--v2` epoch batching, DP dummies, `--loopback-route` / `--loopback-entry` `$n-1$` blending abort `exit(4)`; `--replay-db` required in prod). |
| `mix-send` | PQ Mixnet | One-shot onion sender over Tor/stream (`--v2 --dtn-v2 --strategic-mode`). |
| `mix-epoch-tx` | PQ Mixnet | Runs constant-rate `STMIX2` epoch scheduler (`--quota K --epochs N --epoch-ms MS`), draining `--outbox` and filling idle slots with CSPRNG-shuffled decoys. |
| `pir-query` | IT-PIR | Splits target record index into `2..=8` uniform CSPRNG XOR-PIR shares (`PIRQ1`) or `--byzantine` $\mathrm{GF}(2^{16})$ Shamir shares (`PIRQ2`). |
| `pir-serve` | IT-PIR | Evaluates `PIRQ1`/`PIRQ2` query across fixed-size store using constant-mask scans (`PIRR1`/`PIRR2`). |
| `pir-recover` | IT-PIR | Recovers target record via XOR (`PIRR1`) or DGH Byzantine $\mathrm{GF}(2^{16})$ coalition consensus (`PIRR2 --byzantine`). |
| `pir-pack` | IT-PIR | Packs uniform DTN/mixnet artifacts (`--in` or `--dir`) into flat or rolling `--ring --max-records K` PIR store (`<= 64 MiB`). |
| `pir-server` | IT-PIR | Runs live TCP/Tor IT-PIR mirror daemon serving constant-mask `PIRQ1`/`PIRQ2` (`--byzantine`, `--strategic-mode`) queries. |
| `pir-fetch` | IT-PIR | Queries `2..=8` distinct `pir-server` mirrors with `--byzantine`, `--mirror-bridges B1,B2,...`, and CSPRNG staggered jitter (`--stagger-max-ms MS`). |
| `stream-chaff` | Anti-SIGINT | Emits continuous CSPRNG chaff cells with CBR, Poisson pacing, or tactical profiles (`--poisson`, `--tactical-profile`). |
| `channel` | Enclave Link | Full-duplex paced link with directional nonces, in-band CER ratchets, and tactical profiles. |
| `terminal` | Tactical C2 | Interactive tactical operator terminal with FIFO keystroke decoupling and ANSI anti-forensic screen wipe. |
| `cookie-challenge` | Anti-DoS | Generates stateless anti-amplification micro-PoW challenge. |
| `cookie-solve` | Anti-DoS | Solves micro-PoW challenge to unlock responder handshake allocation. |
| `cookie-verify` | Anti-DoS | Validates micro-PoW puzzle response before allocating memory. |
| `threat-eval` | Cyber Defense | Evaluates Active Cyber Defense (ACD) triggers and mitigation playbooks. |
| `zero-trust-eval` | Zero Trust | Computes continuous NIST SP 800-207 trust score ($0 \le S \le 100$). |
| `cot-beacon` | `[lab-surfaces only]` | Simulated NATO MIL-STD-6090 Cursor-on-Target formatter (compiled out in production builds). |
| `tactical-msg` | `[lab-surfaces only]` | Simulated MMHS telegram / RTB filter demo formatter (compiled out in production builds). |
| `eam-auth` | `[lab-surfaces only]` | File-based dual-officer EAM lab verification helper (compiled out in production builds). |
| `eam-auth-hw` | NC3 / TPI | Authorizes NC3 EAM directive via concurrent dual-smartcard PKCS#11 hardware tokens. |
| `eam-verify-hw` | NC3 / TPI | Verifies EAM package against temporal window ($\Delta t \le 2.0\text{s}$) and pinned officer roster (`--officer-roster`). |
| `nc3-safety-gate` | NC3 / Safety | Evaluates outbound conversational text against the fail-closed NC3 single-officer safety gate. |
| `zeroize` (`purge`) | Sanitization | NIST SP 800-88 3-pass wipe + unlink of key, state, `.seqlog`, and `.nvck` files. |
| `production-check` | Readiness Gate | Audits release build flags (`!lab-surfaces`), POST self-tests, OS hardening, PKCS#11 HSM, TPM 2.0, and Tor bridge binary (`accredited_government_ato: false`). |
| `selftest` | Diagnostics | Executes deterministic in-memory native cryptographic + `BP7AN1`/`STMIX1`/`PIRQ1` self-tests. |

#### Embedded Tor Transport Bridge (`secure-transmit-tor`)
Dispatched by [`tor_transport/src/main.rs`](tor_transport/src/main.rs) over anonymous `stdin`/`stdout` pipes:

| Mode Flag | Arguments | Purpose |
| :--- | :--- | :--- |
| `--mode client-auth-keygen` | `[--out-pk PATH] [--out-sk PATH]` | Generates Curve25519 `ClientAuthV3` descriptor keypair. |
| `--mode responder` | `[--port 443] [--client-auth-pk KEY|PATH] [--require-restricted-discovery] [--quantum BYTES] [--tor-circuits 1..4] [--pt-binary PATH --pt-type webtunnel|obfs4 --pt-bridge LINE]` | Hosts ephemeral Arti onion service with `vanguards = Full` and MILS quantum/circuit guards. |
| `--mode initiator` | `--to <56-char>.onion:<port> [--auth-sk-file PATH | --auth-sk-stdin] [--quantum BYTES] [--tor-circuits 1..4] [--pt-binary PATH --pt-type webtunnel|obfs4 --pt-bridge LINE]` | Connects over isolated Arti circuits without exposing localhost SOCKS5 ports. |

#### Python Master Orchestrator (`secure_transmit_2027.py`)
Pre-flight control, hardware inspection, and lab orchestration subcommands (`--help` lists global flags):

| Subcommand | Role | Security Boundary |
| :--- | :--- | :--- |
| `check-hw` | Audits TPM 2.0, VBS/HVCI, Secure Boot, OpenSSL FIPS provider, and PKCS#11 HSM readiness (`--strict` enforces TS gates). | Fails closed if hardware/CMVP record missing in strict mode. |
| `selftest` | Executes deterministic NIST Known-Answer Tests and CNSA 2.0 suite checks. | Offline self-diagnostic only. |
| `keygen` | Provisions identity keys (PKCS#11 hardware custody preferred). | Refuses non-hardware shortcuts under `P2P_PRODUCTION=1`. |
| `send` / `recv` | Orchestrated file send/receive (delegates production transit or restricted lab testbeds). | Blocks direct Python transit when `P2P_PRODUCTION=1`. |

### 11.3 Host Hardware Inspection, FIPS/PKCS#11 & Pre-Flight Verification

Interrogate host hardware posture (Secure Boot, VBS, HVCI, TPM 2.0 silicon, OpenSSL FIPS provider, and PKCS#11 middleware) before station initialization:

```bash
# Execute pre-flight hardware inspection (--strict enforces TS physical hardware + CMVP gates):
python secure_transmit_2027.py check-hw

# Run host hardening audit script:
python scripts/verify_host_hardening.py

# Verify advisory deployment readiness gate:
python verify_deployment.py
```

- **Windows PKCS#11 Discovery Order:** `rust_data_plane/src/auth.rs` and Python hardware adapters resolve PKCS#11 middleware dynamically via `P2P_HSM_LIBRARY` / `config_production.json`, searching vendor install directories (`libykcs11.dll` primary under `%ProgramFiles%\Yubico\Yubico PIV Tool\bin\` with sibling DLL path resolution, `ykcs11.dll` fallback, `opensc-pkcs11.dll`, `cryptoki.dll`).
- **SoftHSM2 Testing Boundary:** `SoftHSM2` (`softhsm2-x64.dll` / `libsofthsm2.so`) is supported strictly for automated CI and non-production laboratory token testing; `P2P_PRODUCTION=1` refuses `SoftHSM2` fail-closed.

### 11.4 Generating Hardware-Backed Post-Quantum Credentials

Provision non-exportable hardware-bound ML-DSA-87 identity keypairs:

```bash
# Provision hardware identity via Python master orchestrator:
python secure_transmit_2027.py keygen --label station_command_alpha

# Or generate standalone keys via native Rust binary (or seal via auth-tpm-seal / PKCS#11 HSM):
./rust_data_plane/target/release/secure-transmit auth-keygen \
  --out-sk alpha.auth.sk --out-pk alpha.auth.pk
```

### 11.5 Production Node Deployment (Mutual ML-DSA-87 & Hybrid KEX)

Provision hardware key custody (`--auth-tpm-sealed` — accompanied by `<path>.pub` or explicit `--auth-tpm-pub` — or `--auth-pkcs11` + `--auth-pkcs11-label`/`--auth-pkcs11-id`; plaintext `--auth-sk-file` is refused in `P2P_PRODUCTION=1`), exchange 2592-byte ML-DSA-87 public keys over an authenticated out-of-band channel, and provision a 32-byte PSK on both endpoints:

```bash
# Native standalone Rust production node (Initiator, zero Python runtime; expects bravo.tpm.sealed.pub sidecar or --auth-tpm-pub):
./rust_data_plane/target/release/secure-transmit node --role initiator \
  --bind <LOCAL_IP>:9061 --to <RESPONDER_IP>:9060 \
  --psk-file shared.psk --auth-tpm-sealed bravo.tpm.sealed \
  --peer-auth-pk-file alpha.auth.pk --require-mutual-auth

# Or Python orchestration dispatcher (validates posture and delegates to native `secure-transmit node`):
python secure_p2p.py node --role responder --bind <LOCAL_IP> --peer <INITIATOR_IP> \
  --psk-file shared.psk --auth-tpm-sealed alpha.tpm.sealed \
  --peer-auth-pk-file bravo.auth.pk --require-mutual-auth
```

The session key is cryptographically bound to the `SecP384r1MLKEM1024` hybrid KEM transcript, both ML-DSA-87 signatures, and the PSK. Compare the printed 128-bit Short Authentication String (SAS, rendered as eight 4-hex-character groups `XXXX-XXXX-...`) out-of-band before transmitting sensitive payloads.

### 11.6 Standalone Zero-Python Lab Key-File & Production Key Custody Discipline

> **Security Gate Note on Key Provisioning:** Raw symmetric secrets on command-line arguments (`--key HEX` and `--psk HEX`) are **unconditionally rejected** across all commands so secrets never appear in `ps` process listings (`reject_forbidden_cli` in `rust_data_plane/src/main.rs`). Furthermore, raw symmetric key files (`--key-file` / `--key-stdin`) on `node`, `channel`, and `terminal` are restricted to **non-production `--lab` testing** and fail closed under `P2P_PRODUCTION=1`. Production deployments derive ephemeral keys via authenticated `SecP384r1MLKEM1024` KEX (`--psk-file`) bound to non-exportable `--auth-pkcs11` (`--auth-pkcs11-label` / `--auth-pkcs11-id`) HSM or `--auth-tpm-sealed` identities.

```bash
# Non-production / Lab File Transmission Example (--key-file):
./rust_data_plane/target/release/secure-transmit recv-file \
  --key-file keys/session.key \
  --state keys/recv.state \
  --bind [::1]:9999 \
  --out downloads/target_file.dat \
  --count 10

# Transmitting Station:
./rust_data_plane/target/release/secure-transmit send-file \
  --key-file keys/session.key \
  --state keys/send.state \
  --to [::1]:9999 \
  --file classified_manifest.bin
```

### 11.7 Unidirectional Simplex Optical Data Diode Transfer (Cauchy-Reed-Solomon FEC)

```bash
# Receiving Station (Zero return channel; zero ACKs required):
./rust_data_plane/target/release/secure-transmit diode-recv \
  --key-file keys/session.key \
  --state keys/diode_recv.state \
  --bind 0.0.0.0:9999 \
  --out downloads/enclave_payload.bin

# Transmitting Station (Systematic Cauchy-RS FEC over GF(2^8)):
./rust_data_plane/target/release/secure-transmit diode-send \
  --key-file keys/session.key \
  --state keys/diode_send.state \
  --to 192.168.10.2:9999 \
  --file enclave_payload.bin \
  --parity-ratio 0.3
```

### 11.8 Wire Pacing & Tactical Profiles (Isochronous, Poisson & SATCOM Throttling)

ST2027 provides mission-tailored operational profiles (`--tactical-profile`) to balance anti-SIGINT traffic masking against transmission line bandwidth constraints:

| Tactical Profile | Primary Use Case | Pacing Interval | Cell Size | Wire Overhead | GPA Traffic Masking Mode |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `high-throughput` | Inter-enclave optical lines / Gigabit dark fiber | 10 ms (100 Hz) | 1,232 B | ~985 kbps | Constant-rate isochronous wire invariant |
| `satellite` | Tactical SATCOM (MIL-STD-188-181) / CNR / battery nodes | 200 ms (5 Hz) | 256 B | ~10.24 kbps | Throttled isochronous bandwidth-conserving |
| `covert` | Public transit (Tor v3 onion) / hostile SIGINT intercept | 50 ms (20 Hz) | 1,232 B | ~197 kbps | Memoryless exponential Poisson chaff |

```bash
# High-Throughput Profile (Inter-Enclave Optical Lines / Topology 6):
./rust_data_plane/target/release/secure-transmit channel \
  --key-file keys/session.key --state keys/chaff.state \
  --bind 192.168.10.1:9999 --to 192.168.10.2:9999 \
  --tactical-profile high-throughput

# Bandwidth-Throttled Satellite Profile (~10.24 kbps wire budget):
./rust_data_plane/target/release/secure-transmit channel \
  --key-file keys/session.key --state keys/chaff.state \
  --bind 192.168.10.1:9999 --to 192.168.10.2:9999 \
  --tactical-profile satellite

# Covert Anti-SIGINT Profile (Memoryless Poisson Cover Pacing):
./rust_data_plane/target/release/secure-transmit channel \
  --key-file keys/session.key --state keys/chaff.state \
  --bind 192.168.10.1:9999 --to 192.168.10.2:9999 \
  --tactical-profile covert
```

### 11.9 Standalone Native Operational Loops (`secure-transmit node` / `terminal`) & Hardened Web Console

High-assurance tactical deployments operate exclusively via native Rust binaries (`secure-transmit node`, `secure-transmit terminal`, `secure-transmit channel`).

#### Native Rust Operational Node Loop (`secure-transmit node`)

To eliminate the CPython runtime memory boundary (immutable `bytes` retention in `obmalloc` arenas), operational node loops run entirely in compiled native Rust:

- Page-locked memory via `LockedKey32` (`VirtualLock` on Windows / `mlock` on POSIX), which zeros locked key material with `compiler_fence(Ordering::SeqCst)` **before** unlocking on drop; page locking is **enforced fail-closed by default** across all builds (refusing unlocked fallback unless `P2P_ALLOW_UNLOCKED_MEM=1` in non-production), alongside OS crash-dump suppression (`SetErrorMode` + `WerSetFlags` / `PR_SET_DUMPABLE=0`) and ACG/extension-point hardening (`os_hardening.rs`)
- Automated deterministic zeroization on drop (`ZeroizeOnDrop`), including interactive `/rekey` and `/doc <path>` SHA-384 transfers (`FTYPE_DOC = 0x08`, saved only when `--recv-dir <dir>` is supplied)
- Sequential consistency compiler memory barriers (`compiler_fence(Ordering::SeqCst)`)
- Continuous constant-rate pacing (`--quantum 1232` UDP or `--tor --quantum 496` Tamaraw fixed Tor relay cells, configurable cadence) with cancel-safe `tokio::io::split` stream frame reading
- Privilege-separated embedded Tor v3 onion helper (`tor_transport/target/release/secure-transmit-tor`) with `ArtiEphemeralKeystore`, `ClientAuthV3` Restricted Discovery, and mandatory production SHA-384 binary verification (`--tor-bridge-sha384` / `P2P_TOR_BRIDGE_SHA384` before hardware custody init)
- In production (`P2P_PRODUCTION=1`), the Python runtime strictly prohibits any network or cryptographic key transit (`ControlPlaneBoundaryViolation`).

```bash
# Standalone native Rust production node (Initiator — Ephemeral Tor v3 + ClientAuthV3 + 496B Tamaraw):
./rust_data_plane/target/release/secure-transmit node \
  --role initiator \
  --tor \
  --zero-footprint \
  --tor-bridge-sha384 <96_HEX_SHA384_OF_SECURE_TRANSMIT_TOR> \
  --to <ONION_ADDR>.onion:443 \
  --psk-file keys/psk.key \
  --auth-tpm-sealed keys/alpha.tpm.priv --auth-tpm-pub keys/alpha.tpm.pub \
  --peer-auth-pk-file keys/bravo_mldsa87.pk \
  --onion-auth-sk-file keys/client_auth.sk \
  --recv-dir received_docs \
  --quantum 496 \
  --interval-ms 20 \
  --tamaraw-l 16 \
  --headless
```

#### Browser Web Console Boundaries & Defense-in-Depth Hardening

The interactive browser console (`launch_tactical_web.bat`, HTTPS port 8443) runs an internal development/diagnostic UI that cannot match native Rust memory sanitization, exposing browser runtimes to DOM/GC retention if enabled outside lab testing.
**Production Safeguard & Hardening Implementation:**

1. **Quarantine Fail-Closed Gate:** Quarantined to `--lab` mode only (`https://127.0.0.1:8443`); strictly blocked fail-closed when `P2P_PRODUCTION=1`. High-assurance operational communications mandate native `secure-transmit`.
2. **Strict mTLS 1.3 Smartcard Listener:** The web console server binds strictly to a TLS 1.3 mutual authentication listener (`CERT_REQUIRED`) requiring DoD / NIST SP 800-217 / FIPS 201-3 CAC / PIV client certificates carrying PIV Authentication OID `2.16.840.1.101.3.6.7`, clientAuth extended key usage, and digital signatures.
3. **WebAuthn / FIDO2 Level 3 Hardware Security Key Verification:** All operator control actions (`/api/send`, `/api/eam`, `/api/zgdp`, `/api/cot`, `/api/diode/send`, `/api/zeroize`) require WebAuthn / FIDO2 Level 3 hardware security key presence verification (User Presence `UP=1`, User Verification `UV=1`, monotonic signature counter check, and cryptographic ECDSA P-256 signature verification over authenticator data and client data hash).
4. **Strict Content Security Policy Level 3:** Enforces `default-src 'self'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' wss: https:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` with zero external CDNs.

The native tactical terminal provides direct operator-to-operator text transit over constant-rate paced channels:

```bash
# Option A: Post-Quantum Ephemeral Dynamic KEX Pairing (Lab quick-start; outside --lab add --auth-tpm-sealed/--auth-pkcs11 + --peer-auth-pk-file + --require-mutual-auth):
# Receiving Station (Responder):
./rust_data_plane/target/release/secure-transmit terminal --lab \
  --psk-file keys/tactical_shared.psk \
  --state keys/term_resp.state \
  --bind 192.168.10.2:9999 \
  --to 192.168.10.1:9999 \
  --role responder \
  --interval-ms 50 \
  --quantum 1232 \
  --callsign BRAVO-NMCC

# Transmitting Station (Initiator):
./rust_data_plane/target/release/secure-transmit terminal --lab \
  --psk-file keys/tactical_shared.psk \
  --state keys/term_init.state \
  --bind 192.168.10.1:9999 \
  --to 192.168.10.2:9999 \
  --role initiator \
  --interval-ms 50 \
  --quantum 1232 \
  --callsign ALPHA-NORAD

# Automated Windows Tactical Station Launchers (Lab-mode scripts; pass --auth-sk-file so P2P_PRODUCTION=1 requires switching to --auth-tpm-sealed / --auth-pkcs11-label):
start_tactical_alpha.bat   # Launches Node Alpha (Responder, NORAD)
start_tactical_bravo.bat   # Launches Node Bravo (Initiator, Pentagon)
```

#### Terminal Defense Capabilities & Security Controls

1. **Keystroke Timing Decoupling (Song et al. Defense):**
   Interactive keystrokes are ingested into an internal FIFO queue and decoupled from network transmission. Wire cells are emitted strictly at the constant configured interval (e.g., 50ms / 20 Hz) with uniform 1232-byte quantization (`FTYPE_CHAFF` emitted continuously when no keystrokes are pending). This defeats statistical packet-interarrival and keystroke-timing cryptanalysis (Song, Wagner, Tian, USENIX Security 2001).
2. **ANSI Anti-Forensics Screen Scrubbing:**
   The terminal emits standard ANSI terminal erase sequence `\x1b[2J\x1b[3J\x1b[H` on `/clear`, `/quit`, and `/zeroize` commands, purging both the visible viewport and terminal scrollback history buffers to prevent shoulder surfing and screen recovery.
3. **In-Band Operator Control Commands:**
   - `/rekey`: Initiates an immediate post-quantum continuous epoch ratchet rollover, fragmenting a fresh ML-KEM-1024 encapsulation across wire quanta and deriving fresh epoch keys for Post-Compromise Security (PCS).
   - `/status`: Displays real-time link telemetry (send/recv sequence numbers, 512-packet reservation boundaries, emitted/received chaff and message counters, replay/auth drop metrics, and session uptime).
   - `/clear`: Executes immediate ANSI terminal viewport and scrollback buffer purge.
   - `/help`: Prints the tactical protocol command reference and security classifications.
   - `/zeroize`: Drops active state file descriptors, performs a 3-pass NIST SP 800-88 cryptographic wipe on session key and state files (including `.seqlog` and `.nvck` sidecars), wipes screen, and terminates immediately with exit code 0.
   - `/quit`: Flushes remaining queued outbound messages, wipes session memory, clears terminal display, and terminates cleanly.
4. **Nuclear Command & Control (NC3) Safety Gate:**
   Every outbound message is inspected by `check_nc3_safety_gate` prior to queueing. Unauthorized nuclear execution directives are blocked at the local interface.

#### Laboratory Diagnostic Utilities (Quarantined / Non-Production)

```bash
# Launch interactive C4ISR operator workstation (Lab / Simulation):
python tactical_operator_console.py

# Launch automated non-interactive pre-deployment verification drill:
python tactical_operator_console.py --drill

# Launch Web Operations Telemetry Console (Lab Only; HTTPS mTLS Port 8443; destroyer_tactical_p2p.py delegates as a shim to secure_p2p.py):
python destroyer_tactical_p2p.py web --host 127.0.0.1 --port 8443
```

### 11.10 Hardware-Enforced Two-Person Integrity Dual-Smartcard Operations (`secure-transmit eam-*`)

Deploying Emergency Action Messages (`/eam`) in production requires physical split-knowledge smartcard authorization (PIN arguments `--pin1`/`--pin2`/`--token*-pin` are rejected on the command line in production; supply PINs strictly via `--pin*-file` or `--pin*-stdin`):

```bash
# Authorize EAM directive using two physical USB CCID smartcards (PINs loaded via restricted files):
./rust_data_plane/target/release/secure-transmit eam-auth-hw \
  --directive "EXECUTE-ALPHA-RETALIATORY-VECTOR" \
  --target "NMCC-COMMAND-NODE" \
  --slot1 0 --pin1-file /run/secrets/officer1.pin \
  --slot2 1 --pin2-file /run/secrets/officer2.pin \
  --max-skew-ms 2000

# Verify inbound EAM package against Delta-t <= 2.0s temporal window, DirectiveHash, and site-provisioned officer roster:
./rust_data_plane/target/release/secure-transmit eam-verify-hw \
  --wire-hex <ST-EAM-HW2_PACKAGE_HEX> \
  --officer-roster <OPERATOR_PROVISIONED_ROSTER_JSON> \
  --max-skew-ms 2000
```

### 11.11 Anonymous DTN Sealed-Sender & Decoy Dead-Drops (`BP7AN1`)

For store-and-forward delivery over untrusted relays, shared buckets, or air-gapped couriers where sender and recipient cannot be online simultaneously (eliminating bidirectional timing correlation), seal payloads inside Key-Private `BP7AN1` envelopes (`>= 16 KiB` power-of-2 buckets) alongside indistinguishable `dtn-decoy` cover blobs:

```bash
# 1. Recipient generates 0-RTT ML-KEM-1024 decapsulation seed (0600 custody) & shareable EK:
./rust_data_plane/target/release/secure-transmit dtn-keygen \
  --out-dk keys/recip.dtn.dk --out-ek keys/recip.dtn.ek

# 2. Sender seals a 0-RTT authenticated message inside a fixed-bucket BP7AN1 envelope
#    (hiding source EID, destination EID, timestamp, sender ML-DSA-87 PK, and payload length):
./rust_data_plane/target/release/secure-transmit dtn-seal \
  --src-eid dtn://alpha.nc3 --dst-eid dtn://bravo.nc3 \
  --recipient-ek-file keys/recip.dtn.ek --out drop/msg_01.bp7 \
  --msg "OFFLINE-0RTT-PAYLOAD" --auth-tpm-sealed keys/alpha.tpm.priv --anonymous

# 3. Emit CSPRNG-indistinguishable BP7AN1 decoy cells matching the same bucket size:
./rust_data_plane/target/release/secure-transmit dtn-decoy \
  --out drop/decoy_01.bp7 --bucket-bytes 16384

# 4. Recipient verifies pinned sender ML-DSA-87 identity + lifetime and opens fail-closed
#    (--anonymous refuses unsealed BP7PQC downgrades, decoy cells, or wrong sender pins):
./rust_data_plane/target/release/secure-transmit dtn-open \
  --dk-file keys/recip.dtn.dk --sender-auth-pk-file keys/alpha.auth.pk \
  --in drop/msg_01.bp7 --out recovered.txt --anonymous
```

### 11.12 Multi-Hop PQ Mixnet Routing (`STMIX1`), Conflux Tor Multipath & `k`-Server IT-XOR-PIR

```bash
# Multi-circuit Tor v3 Conflux-style splitting (2 isolated Arti circuits) + fixed session window (128 cells; Restricted Discovery --onion-auth-sk-file required in prod):
./rust_data_plane/target/release/secure-transmit node --role initiator \
  --tor --zero-footprint --tor-circuits 2 --min-session-cells 128 \
  --tor-bridge-sha384 <BRIDGE_SHA384> --to <ONION_ADDR>.onion:443 \
  --psk-file keys/psk.key --auth-tpm-sealed keys/alpha.tpm.priv \
  --peer-auth-pk-file keys/bravo_mldsa87.pk --onion-auth-sk-file keys/client_auth.sk \
  --quantum 496 --poisson --headless

# 3-Hop Post-Quantum Outfox/Sphinx Stop-and-Go Mixnet carrying a sealed BP7AN1 bundle (32 KiB uniform wire):
./rust_data_plane/target/release/secure-transmit mix-seal \
  --route keys/r0.ek@relay1:9102,keys/r1.ek@relay2:9103,keys/r2.ek@drop.board \
  --in drop/msg_01.bp7 --out onion.stmix1 --delay-mean-ms 250

# Start a Stop-and-Go mix relay (decapsulates with persistent SHA-384 replay cache, sleeps Exp delay, forwards 32 KiB next hop; specify --allowed-next-hops if forwarding to private/RFC1918 addresses):
./rust_data_plane/target/release/secure-transmit mix-relay \
  --dk-file keys/r2.dk --bind 0.0.0.0:9103 --final-dir drop/delivered \
  --replay-db state/r2.replay --allowed-next-hops 10.0.1.0/24

# Multi-server live TCP Information-Theoretic XOR-PIR daemons + concurrent fetch from 2 mirrors (add --psk-file and mutual ML-DSA-87 flags when running with P2P_PRODUCTION=1):
./rust_data_plane/target/release/secure-transmit pir-server \
  --store mirror0_board.bin --record-bytes 16384 --bind 10.0.1.10:9201 \
  --psk-file keys/pir.psk --auth-tpm-sealed keys/m0.tpm.priv --peer-auth-pk-file keys/client.auth.pk
./rust_data_plane/target/release/secure-transmit pir-server \
  --store mirror1_board.bin --record-bytes 16384 --bind 10.0.1.11:9202 \
  --psk-file keys/pir.psk --auth-tpm-sealed keys/m1.tpm.priv --peer-auth-pk-file keys/client.auth.pk
./rust_data_plane/target/release/secure-transmit pir-fetch \
  --mirrors 10.0.1.10:9201,10.0.1.11:9202 --records 64 --index 5 --out recovered_slot5.bp7 \
  --psk-file keys/pir.psk --auth-tpm-sealed keys/client.tpm.priv --mirror-auth-pk-files keys/m0.auth.pk,keys/m1.auth.pk

# Run native release readiness gate (verifies !lab-surfaces, POST selftests, OS hardening, PKCS#11/TPM2, Tor bridge):
./rust_data_plane/target/release/secure-transmit production-check --strict-hardware
```

### 11.13 Complete Flag Reference, Worked Examples & Explorer/Two-PC Walkthroughs

This section documents **every executable mode, subcommand, interactive option, Python CLI entrypoint, and copy-paste example** verified against source handlers (`rust_data_plane/src/main.rs`, `tor_transport/src/main.rs`, `secure_transmit_2027.py`, `secure_p2p.py`, `destroyer.py`).

#### A. Windows Explorer Double-Click Launcher (`secure-transmit.exe`) & Batch Launchers

When `secure-transmit.exe` is launched directly from Windows File Explorer with **no arguments** (`launched_from_standalone_explorer() == true`), it enters an interactive menu instead of exiting immediately:

| Option | Behavior | Security / Production Rule |
| :---: | :--- | :--- |
| **`[1]` (Default / Enter)** | Runs `selftest` + `production-check` cleanly and prints hardware/build readiness JSON. | Safe read-only default in both workstation and `P2P_PRODUCTION=1` modes; opens zero sockets. |
| **`[2]`** | Auto-provisions dev keys in `keys\` (`tor_chat_psk.key`, `tor_alpha.sk/.pk`, `tor_bravo.pk`), starts embedded Tor v3 responder, and prints `<56-char>.onion:443`. | Non-production workstation/lab only; refuses fail-closed when `P2P_PRODUCTION=1`. |
| **`[3]`** | Prompts for target `<56-char>.onion[:443]` and connects over embedded Tor with `496B` cells and mutual `ML-DSA-87` auth. | Non-production workstation/lab only; refuses fail-closed when `P2P_PRODUCTION=1`. |
| **`[4]`** | Prompts for any raw CLI subcommand + flags (e.g., production `node`, `eam-auth-hw`, `dtn-seal`). | Enforces full `P2P_PRODUCTION=1` rules when armed. |
| **`[5]` / `[0]`** | `[5]` prints full CLI usage; `[0]` exits. | From PowerShell/CMD/CI with 0 args, `secure-transmit.exe` prints usage and exits `2` non-interactively. |

Pre-built Windows `.bat` scripts in repository root:
- `launch_native_terminals.bat` (spawns `start_native_terminal_alpha.bat` <-> `start_native_terminal_bravo.bat` native Rust `node` windows on `127.0.0.1:9060` / `9061`).
- `launch_tactical_web.bat` (starts lab-only local web telemetry console on `https://127.0.0.1:8443`; blocked in `P2P_PRODUCTION=1`).

#### B. All `secure-transmit` Subcommands — Exact Flags & Copy-Paste Examples

##### 1. Key Generation, Signing & Hardware Custody
```powershell
# keygen: Generate 32-byte OS-CSPRNG key (prints hex or writes 0600 file via --out)
.\rust_data_plane\target\release\secure-transmit.exe keygen --out keys\session.key

# auth-keygen: Generate FIPS 204 ML-DSA-87 keypair (32B hex seed SK + 2592B hex PK)
.\rust_data_plane\target\release\secure-transmit.exe auth-keygen --out-sk keys\alpha.sk --out-pk keys\alpha.pk

# auth-sign / auth-verify: Sign & verify any file with optional domain-separation string
.\rust_data_plane\target\release\secure-transmit.exe auth-sign --sk-file keys\alpha.sk --domain "ORDER-V1" --in payload.bin --out payload.sig
.\rust_data_plane\target\release\secure-transmit.exe auth-verify --pk-file keys\alpha.pk --domain "ORDER-V1" --in payload.bin --sig-file payload.sig

# auth-tpm-seal / auth-tpm-unseal: Bind 32B seed to TPM 2.0 PCR policy (requires tpm2-tools + physical TPM)
.\rust_data_plane\target\release\secure-transmit.exe auth-tpm-seal --in-seed-file keys\alpha.sk --out-priv keys\alpha.tpm.priv --out-pub keys\alpha.tpm.pub --pcrs 0,1,2,7 --owner o
.\rust_data_plane\target\release\secure-transmit.exe auth-tpm-unseal --in-priv keys\alpha.tpm.priv --in-pub keys\alpha.tpm.pub --pcrs 0,1,2,7 --owner o

# hsm-probe: Check configured PKCS#11 HSM driver (P2P_HSM_LIBRARY / P2P_PKCS11_MODULE) & slots
.\rust_data_plane\target\release\secure-transmit.exe hsm-probe
```

##### 2. Hybrid Post-Quantum Key Exchange (`kex-listen` / `kex-connect`)
Negotiates a shared `32B` session key via `SecP384r1MLKEM1024` + mandatory `--psk-file` + mutual `ML-DSA-87` verification:
```powershell
# Responder listens on UDP 127.0.0.1:9001:
.\rust_data_plane\target\release\secure-transmit.exe kex-listen `
  --bind 127.0.0.1:9001 --psk-file keys\psk.key `
  --auth-sk-file keys\alpha.sk --peer-auth-pk-file keys\bravo.pk `
  --out-key keys\neg_a.key --state keys\kex_a.state --timeout-ms 30000

# Initiator connects to 127.0.0.1:9001 (prints matching 128-bit SAS):
.\rust_data_plane\target\release\secure-transmit.exe kex-connect `
  --to 127.0.0.1:9001 --psk-file keys\psk.key `
  --auth-sk-file keys\bravo.sk --peer-auth-pk-file keys\alpha.pk `
  --out-key keys\neg_b.key --state keys\kex_b.state --timeout-ms 30000
```
*(In `P2P_PRODUCTION=1`, replace `--auth-sk-file` with `--auth-tpm-sealed PATH [--auth-tpm-pub PATH]` or `--auth-pkcs11-label LABEL`.)*

##### 3. Direct UDP Messaging, File Transfer & Document Integrity Envelopes
```powershell
# send / recv: Single quantized AES-256-GCM datagram with monotonic STSTATE3 state
.\rust_data_plane\target\release\secure-transmit.exe recv --key-file keys\session.key --state keys\r.state --bind 127.0.0.1:9002 --count 1 --timeout-ms 15000
.\rust_data_plane\target\release\secure-transmit.exe send --key-file keys\session.key --state keys\s.state --to 127.0.0.1:9002 --msg "TEST-DATAGRAM"

# send-file / recv-file: Chunked transfer (1205B payload/cell, SHA-384 manifest check, atomic final write)
.\rust_data_plane\target\release\secure-transmit.exe recv-file --key-file keys\session.key --state keys\rf.state --bind 127.0.0.1:9003 --out received.bin --count 10 --timeout-ms 15000
.\rust_data_plane\target\release\secure-transmit.exe send-file --key-file keys\session.key --state keys\sf.state --to 127.0.0.1:9003 --file input.bin

# doc-seal / doc-open: Authenticated AES-256-GCM sealing (DOCV2) & fail-closed open/verify
.\rust_data_plane\target\release\secure-transmit.exe doc-seal --key-file keys\session.key --in brief.txt --out brief.doc
.\rust_data_plane\target\release\secure-transmit.exe doc-open --key-file keys\session.key --in brief.doc --out brief_verified.txt
```

##### 4. Chaff, Paced Channel, Tactical Terminal & Operational Node (`stream-chaff`, `channel`, `terminal`, `node`)
```powershell
# stream-chaff: Emit standalone CBR or Poisson CSPRNG cover cells (Type 0xFF)
.\rust_data_plane\target\release\secure-transmit.exe stream-chaff --key-file keys\session.key --state keys\chaff.state --to 127.0.0.1:9004 --count 20 --tactical-profile covert --poisson

# channel: Full-duplex paced enclave link (supports --msg, --count, --recv-count, --rekey-interval, --tactical-profile)
.\rust_data_plane\target\release\secure-transmit.exe channel --role responder --key-file keys\session.key --state keys\c_r.state --bind 127.0.0.1:9010 --to 127.0.0.1:9011 --interval-ms 50 --quantum 1232 --recv-count 1 --msg "ACK" --count 1
.\rust_data_plane\target\release\secure-transmit.exe channel --role initiator --key-file keys\session.key --state keys\c_i.state --bind 127.0.0.1:9011 --to 127.0.0.1:9010 --interval-ms 50 --quantum 1232 --msg "HELLO" --count 1 --recv-count 1

# terminal: Interactive tactical console over static --key-file (non-prod) or --psk-file KEX
#   In-session commands: /rekey (manual CER ML-KEM ratchet), /doc <path> (FTYPE_DOC SHA-384 file send),
#   /status (counters/epoch telemetry), /clear (ANSI viewport+scrollback wipe), /help, /zeroize, /quit
.\rust_data_plane\target\release\secure-transmit.exe terminal --lab --psk-file keys\psk.key --state keys\t_r.state --bind 127.0.0.1:9020 --to 127.0.0.1:9021 --role responder --callsign ALPHA --quantum 1232 --interval-ms 50

# node: Authoritative integrated KEX + paced/Tor/stream operational daemon (supports --doc, --recv-dir, --tor-circuits, --tamaraw-l, --pre/post-cover-ticks, --min-session-cells)
.\rust_data_plane\target\release\secure-transmit.exe node --role responder --bind 127.0.0.1:9060 --to 127.0.0.1:9061 --psk-file keys\psk.key --auth-sk-file keys\alpha.sk --peer-auth-pk-file keys\bravo.pk --require-mutual-auth --recv-dir recv_alpha --quantum 1232 --interval-ms 50
```

##### 5. Simplex Optical Diode (`diode-send`, `diode-recv`) & Stateless Cookies (`cookie-*`)
```powershell
# diode-send / diode-recv: Zero-ACK Cauchy-RS FEC over GF(2^8)
.\rust_data_plane\target\release\secure-transmit.exe diode-recv --key-file keys\session.key --state keys\dr.state --bind 127.0.0.1:9030 --out recovered.bin --timeout-ms 15000
.\rust_data_plane\target\release\secure-transmit.exe diode-send --key-file keys\session.key --state keys\ds.state --to 127.0.0.1:9030 --file payload.bin --parity-ratio 0.5

# cookie-challenge / cookie-solve / cookie-verify: Anti-amplification micro-PoW puzzle
.\rust_data_plane\target\release\secure-transmit.exe cookie-challenge --ip 10.0.0.5 --port 9060 --payload "hello" --difficulty 12
.\rust_data_plane\target\release\secure-transmit.exe cookie-solve --challenge <HEX> --max-iters 5000000
.\rust_data_plane\target\release\secure-transmit.exe cookie-verify --solution <HEX> --ip 10.0.0.5 --port 9060 --payload "hello" --difficulty 12
```

##### 6. Anonymous DTN (`dtn-*`), PQ Mixnet (`mix-*`) & IT-XOR-PIR (`pir-*`)
```powershell
# dtn-*: 0-RTT sealed-sender encrypted bundle (>= 16 KiB BP7AN1) + indistinguishable cover blobs
.\rust_data_plane\target\release\secure-transmit.exe dtn-keygen --out-dk keys\r.dk --out-ek keys\r.ek
.\rust_data_plane\target\release\secure-transmit.exe dtn-seal --src-eid dtn://a --dst-eid dtn://b --recipient-ek-file keys\r.ek --out drop\msg.bp7 --msg "OFFLINE" --auth-sk-file keys\alpha.sk --anonymous --bucket-bytes 16384
.\rust_data_plane\target\release\secure-transmit.exe dtn-decoy --out drop\decoy.bp7 --bucket-bytes 16384
.\rust_data_plane\target\release\secure-transmit.exe dtn-open --dk-file keys\r.dk --sender-auth-pk-file keys\alpha.pk --in drop\msg.bp7 --out out.txt --replay-db keys\dtn.replay --anonymous

# mix-*: Fixed 32 KiB 1..4-hop Sphinx/Outfox Poisson onion packets & relay daemon
.\rust_data_plane\target\release\secure-transmit.exe mix-keygen --out-dk keys\m1.dk --out-ek keys\m1.ek
.\rust_data_plane\target\release\secure-transmit.exe mix-seal --route keys\m1.ek@final --msg "ONION" --out hop.stmix1 --delay-mean-ms 100
.\rust_data_plane\target\release\secure-transmit.exe mix-peel --dk-file keys\m1.dk --in hop.stmix1 --out plain.bin --replay-db keys\m1.replay
.\rust_data_plane\target\release\secure-transmit.exe mix-decoy --out decoy.stmix1
.\rust_data_plane\target\release\secure-transmit.exe mix-relay --dk-file keys\m1.dk --bind 127.0.0.1:9101 --replay-db keys\m1.replay --final-dir drop\delivered --min-delay-ms 50

# pir-*: k-server Information-Theoretic XOR-PIR offline share commands + live TCP mirrors
.\rust_data_plane\target\release\secure-transmit.exe pir-pack --dir drop --out board.bin --record-bytes 16384 --pad
.\rust_data_plane\target\release\secure-transmit.exe pir-query --records 4 --index 2 --servers 2 --out-prefix qshare
.\rust_data_plane\target\release\secure-transmit.exe pir-serve --store board.bin --record-bytes 16384 --query qshare_0.bin --out resp_0.bin
.\rust_data_plane\target\release\secure-transmit.exe pir-recover --in resp_0.bin,resp_1.bin --out rec2.bin
# Live TCP mirrors: `pir-server` (serve) + `pir-fetch` (concurrent fetch across >=2 mirrors; see Section 11.12)
```

##### 7. NC3 Two-Person Integrity (`eam-*`), Safety Gate (`nc3-safety-gate`), Readiness, Purge & Diagnostics
```powershell
# eam-auth-hw / eam-verify-hw: Concurrent hardware smartcard EAM co-signing (requires CCID hardware or --mock-dual-smartcard in debug lab build)
.\rust_data_plane\target\release\secure-transmit.exe eam-auth-hw --directive "EXEC-VECTOR" --target "NMCC" --slot1 0 --pin1-file off1.pin --slot2 1 --pin2-file off2.pin --max-skew-ms 2000
.\rust_data_plane\target\release\secure-transmit.exe eam-verify-hw --wire-hex <HEX> --officer-roster roster.json --max-skew-ms 2000

# nc3-safety-gate: Inspect outbound text before dispatch against single-officer NC3 safety blocklist
.\rust_data_plane\target\release\secure-transmit.exe nc3-safety-gate --msg "Routine weather status report"

# selftest / production-check / zeroize (alias: purge)
.\rust_data_plane\target\release\secure-transmit.exe selftest
.\rust_data_plane\target\release\secure-transmit.exe production-check
.\rust_data_plane\target\release\secure-transmit.exe zeroize --target keys\session.key --state keys\s.state

# Diagnostic-only (refused at runtime under P2P_PRODUCTION=1):
.\rust_data_plane\target\release\secure-transmit.exe threat-eval --peer PEER1 --trigger replay --count 5 --threshold 3
.\rust_data_plane\target\release\secure-transmit.exe zero-trust-eval --peer PEER1 --role operator --min-score 50

# [lab-surfaces only] (compiled out of release --no-default-features builds; run via debug lab build):
.\rust_data_plane\target\debug\secure-transmit.exe cot-beacon --callsign ALPHA-1 --lat 38.89 --lon -77.05 --type a-f-G-U-C
.\rust_data_plane\target\debug\secure-transmit.exe tactical-msg --precedence Z --clearance SECRET --msg "STATUS CHECK"
.\rust_data_plane\target\debug\secure-transmit.exe eam-auth --directive "DRILL" --officer1-pk o1.pk --officer1-sig o1.sig --officer2-pk o2.pk --officer2-sig o2.sig
```

##### 8. Companion Native & Python CLI Entrypoints
```powershell
# verify-binaries: Standalone out-of-process SHA-384/SHA3-512 check on oqs.dll & libsodium.dll
.\rust_data_plane\target\release\verify-binaries.exe

# secure-transmit-tor: Generate ClientAuthV3 Curve25519 Restricted Discovery keypair
.\tor_transport\target\release\secure-transmit-tor.exe --mode client-auth-keygen --out-pk keys\ca3.pk --out-sk keys\ca3.sk

# Python pre-flight & orchestrators:
python verify_deployment.py                                       # Advisory 103-check posture audit
python secure_transmit_2027.py check-hw --strict                  # Hardware + CMVP record check
python secure_p2p.py node --role responder --psk-file keys\psk.key --peer-auth-pk-file keys\b.pk --auth-tpm-sealed keys\a.tpm.priv --require-mutual-auth
python destroyer.py audit                                         # Full audit runner (modes: interactive, web, tactical, alpha, bravo, chat, audit, benchmark, drill, cjadc2, terminals, tpm, zeroize, sel4, cmt, pqc, kex, acvp, formal, ct, oscal, slsa, certify)
python tactical_operator_console.py --drill                       # Automated non-interactive C4ISR drill (add --lab outside prod)
```

#### C. Complete End-to-End Walkthrough: Two-PC Live Encrypted Chat Over Tor `.onion`

##### Option 1 — Quick Workstation Test (No Hardware HSM Required)
1. Compute the SHA-384 digest of your Tor bridge binary (Windows PowerShell):
   ```powershell
   (Get-FileHash .\tor_transport\target\release\secure-transmit-tor.exe -Algorithm SHA384).Hash.ToLower()
   ```
2. Generate shared PSK and both nodes' `ML-DSA-87` keypairs:
   ```powershell
   .\rust_data_plane\target\release\secure-transmit.exe keygen --out keys\tor.psk
   .\rust_data_plane\target\release\secure-transmit.exe auth-keygen --out-sk keys\node1.sk --out-pk keys\node1.pk
   .\rust_data_plane\target\release\secure-transmit.exe auth-keygen --out-sk keys\node2.sk --out-pk keys\node2.pk
   ```
3. **Node 1 (Responder):** Starts embedded Arti onion service and prints `<56-char>.onion:443`:
   ```powershell
   .\rust_data_plane\target\release\secure-transmit.exe node `
     --role responder --tor --zero-footprint --tor-bridge-sha384 <SHA384_HEX> `
     --psk-file keys\tor.psk --auth-sk-file keys\node1.sk --peer-auth-pk-file keys\node2.pk `
     --require-mutual-auth --quantum 496 --interval-ms 50 --poisson --callsign NODE-1
   ```
4. **Node 2 (Initiator):** Connects to Node 1's printed `.onion:443` address; compare the printed 128-bit SAS (`XXXX-XXXX-...`) out-of-band and type messages directly on both sides:
   ```powershell
   .\rust_data_plane\target\release\secure-transmit.exe node `
     --role initiator --tor --zero-footprint --tor-bridge-sha384 <SHA384_HEX> `
     --to <56-CHAR>.onion:443 --psk-file keys\tor.psk `
     --auth-sk-file keys\node2.sk --peer-auth-pk-file keys\node1.pk `
     --require-mutual-auth --quantum 496 --interval-ms 50 --poisson --callsign NODE-2
   ```

##### Option 2 — Strict Production Tor `.onion` Deployment (`P2P_PRODUCTION=1` + Hardware Custody + `ClientAuthV3`)
1. Generate `ClientAuthV3` descriptor keys so unauthorized Tor clients cannot even decrypt Node 1's hidden-service descriptor:
   ```powershell
   .\tor_transport\target\release\secure-transmit-tor.exe --mode client-auth-keygen --out-pk keys\ca3.pk --out-sk keys\ca3.sk
   ```
2. Seal identity seeds to physical TPM 2.0 (`auth-tpm-seal`) or configure PKCS#11 HSM (`--auth-pkcs11-label`), verify `(Get-FileHash ... -Algorithm SHA384)` on `secure-transmit-tor.exe`, and set `$env:P2P_PRODUCTION = "1"`.
3. Launch Node 1 with `--onion-client-auth-pk keys\ca3.pk` + `--auth-tpm-sealed` and Node 2 with `--onion-auth-sk-file keys\ca3.sk` + `--tor-circuits 2` + `--zero-footprint` + `--poisson` (full flag layout shown in [Section 11.12](#1112-multi-hop-pq-mixnet-routing-stmix1-conflux-tor-multipath--k-server-it-xor-pir)).

---

## 12. Standards & Authorizing Official (AO) Compliance Matrix

| Authority / Standard | Mandatory Requirement | ST2027 Architecture Mapping | Compliance Artifact |
| :--- | :--- | :--- | :--- |
| **NIST FIPS 203** | Primary Post-Quantum Key Encapsulation (ML-KEM-1024) | [`noise_pq.py`](noise_pq.py), [`rust_data_plane/src/kem.rs`](rust_data_plane/src/kem.rs) | [`compliance_reports/cbom.json`](compliance_reports/cbom.json) |
| **NIST FIPS 204** | Primary Post-Quantum Digital Signature (ML-DSA-87) | [`noise_pq.py`](noise_pq.py), [`trust_anchor.py`](trust_anchor.py) | [`compliance_reports/cbom.json`](compliance_reports/cbom.json) |
| **NIST FIPS 205** | Stateless Hash-Based Digital Signatures (SLH-DSA-256f) | [`pqc_algorithms.py`](pqc_algorithms.py) | [`compliance_reports/cbom.json`](compliance_reports/cbom.json) |
| **NIST FIPS 186-5** | Classical Elliptic Curve Cryptography (P-384 / secp384r1) | [`cnsa_purity.py`](cnsa_purity.py), [`rust_data_plane/src/kem.rs`](rust_data_plane/src/kem.rs) | [`compliance_reports/cbom.json`](compliance_reports/cbom.json) |
| **NSA CNSA Suite 2.0** | National Security Systems (NSS) 2027 Posture | [`cnsa_purity.py`](cnsa_purity.py) | [`compliance_reports/oscal_ssp_cnsa2.json`](compliance_reports/oscal_ssp_cnsa2.json) |
| **RFC 10024** | Hybrid Post-Quantum Key Exchange in TLS 1.3 (`SecP384r1MLKEM1024`; custom transcript KEX in `kex_auth.rs`) | [`tls_pq_policy.py`](tls_pq_policy.py), [`secure_transmit_2027.py`](secure_transmit_2027.py) | [`compliance_reports/cbom.json`](compliance_reports/cbom.json) |
| **RFC 9881** | Post-Quantum Signatures in Internet X.509 PKI | [`ca_services.py`](ca_services.py), [`rust_data_plane/src/x509.rs`](rust_data_plane/src/x509.rs) | [`compliance_reports/cbom.json`](compliance_reports/cbom.json) |
| **ISO/IEC 11889:2015** | TPM 2.0 Hardware Root of Trust & PCR Measurement | [`platform_hsm_interface.py`](platform_hsm_interface.py), [`tpm_quote.py`](tpm_quote.py) | [`docs/hw_tpm_hsm_setup.md`](docs/hw_tpm_hsm_setup.md) |
| **DoD 5220.22-M** | Multi-Pass Volatile Memory Sanitization Pattern | [`enhanced_secure_memory.py`](enhanced_secure_memory.py), [`ts_rt/src/lib.rs`](ts_rt/src/lib.rs) | [`docs/modules/memory_hsm.md`](docs/modules/memory_hsm.md) |
| **FIPS 140-3 (design target, NOT lab-certified)** | Hardware Security, Self-Tests, Volatile Wiping | [`ts_hw_layer.py`](ts_hw_layer.py), [`crypto_selftest.py`](crypto_selftest.py) | [`docs/FIPS_140_3_SECURITY_POLICY.md`](docs/FIPS_140_3_SECURITY_POLICY.md) |
| **FIPS 140-3 Submittal Dossier (pre-evaluation)** | 14-Artifact CMT Laboratory & AO Submittal Packet | [`scripts/package_cmt_laboratory_submittal.py`](scripts/package_cmt_laboratory_submittal.py) | [`compliance_reports/cmt_laboratory_submission_manifest.json`](compliance_reports/cmt_laboratory_submission_manifest.json) |
| **NATO SDIP-27/28/29** | Emissions-Security Records & Zoning Registry | [`ts_hw_layer.py:TEMPESTRegistry`](ts_hw_layer.py) | [`docs/hw_tpm_hsm_setup.md`](docs/hw_tpm_hsm_setup.md) |
| **Two-Person Rule (TPA)** | Cryptographic Dual-Person Authorization co-signing | [`spo_dpo.py`](spo_dpo.py), [`rust_data_plane/src/nc3.rs`](rust_data_plane/src/nc3.rs) | [`compliance_reports/oscal_ssp_cnsa2.json`](compliance_reports/oscal_ssp_cnsa2.json) |
| **IETF RATS (RFC 9334)** | Platform Attestation & Evidence Architecture | [`ts_attest.py`](ts_attest.py) | [`compliance_reports/oscal_sar_cato.json`](compliance_reports/oscal_sar_cato.json) |
| **Common Criteria EAL4+ (design target, NOT lab-certified)** | Network Device Protection Profile (NDcPP) | [`cnsa_purity.py`](cnsa_purity.py), [`ts_runtime.py`](ts_runtime.py) | [`docs/NIAP_COMMON_CRITERIA_SECURITY_TARGET.md`](docs/NIAP_COMMON_CRITERIA_SECURITY_TARGET.md) |
| **DoD / CISA Zero Trust (design target, NOT maturity-certified)** | Zero Trust Architecture Version 2.0 principles | System-wide fail-closed enforcement | Design target only: no level rating claimed, no ATO implied |

### 12.1 Empirical Assurance & Evidence Boundary Matrix

The Destroyer-ST2027 engineering baseline separates **software/CI verification executed in-repo** from **host hardware probes** and **external hardware/laboratory accreditation prerequisites**. Self-tests demonstrate code consistency against repository specifications; they do not substitute for independent third-party laboratory evaluation:

| Evidence Scope | What Is Verified in Repository / CI | Explicit Evidence Boundary & External Prerequisites |
| --- | --- | --- |
| **Cryptographic & Protocol Paths** | `HybridKeyExchange2027` (`SecP384r1MLKEM1024` + ML-DSA-87), Rust data plane (`SecP384r1MLKEM1024`, AES-256-GCM, SHA-384), NIST SP 800-38D composite + durable monotonic nonces, ProVerif 2.05 symbolic models, and DudeCT statistical timing tests | Quarantined Python `--lab` `SecureP2PChat` / `hybrid_kex_legacy` path retains X25519 legacy compatibility bindings (`P2P_PRODUCTION=1` prohibits `--lab`). Prebuilt `oqs.dll` / `libsodium.dll` carry Ed25519 + SHA3-512 integrity pins, **not** FIPS 140-3 CMVP certificates. |
| **Fail-Closed Gate & Rust TCB** | `P2P_PRODUCTION=1` sticky latching (`production_gate.py`, Rust `policy.rs`), `--no-default-features` release builds stripping lab surfaces, TPM NVRAM dual-monotonic anti-rollback + `P2P_TPM_EMULATION` rejection, mandatory mutual authentication (including `--key-file`/`--key-stdin` `node` rejection without peer auth + pin in production), and PKCS#11 hardware-only `--auth-sk-file` exclusion in production | Target production hosts must provision `config_production.json` (`hsm_library_path`, OS-specific `tpm_device`/TBS, offline `.mldsa87.sig` via `scripts/sign_boot_config.py`), dedicated hardware TPM 2.0 NV indices, and physical PKCS#11 HSM/smartcards. |
| **Supply Chain & Static Assurance** | `scripts/verify_reproducible_build.py` (SHA3-512 `critical_modules.hashes` pinning), `scripts/audit_pins.py` (fail-closed OSV/signed-mirror CVE gate), `scripts/generate_production_sbom.py` (CycloneDX/SPDX across Python + Rust `Cargo.lock`s + `cbom.json`), `pip-audit`, `cargo-audit` / `cargo-deny`, TruffleHog secret scanning, and Bandit SAST (**0 HIGH / 0 MEDIUM**, triaged in [`compliance_reports/bandit_low_triage.md`](compliance_reports/bandit_low_triage.md)) | SLSA-aligned target design and ML-DSA-87 build receipts (`certs/audit_signer.mldsa87.pub`) require external air-gapped hardware signing ceremonies for operational deployment. |
| **Host Hardware vs. Accredited Lab** | Software-driven host TPM 2.0 TBS tests (`tests/test_tpm_hardware_phase2.py`, `@pytest.mark.live`) when run on a TPM-equipped workstation | Physical smartcards (YubiKey/Luna/Nitrokey), hardware TEMPEST zoning, physical optical diodes, independent CAVP/CMVP FIPS 140-3 validation, Common Criteria EAL4+ evaluation, and Authorizing Official **ATO** are **not** claimed and remain mandatory prerequisites. |

### 12.2 Historical Forensic Remediation Ledger (November 2026)

In-repo audit reviews ([`docs/archive/AUDIT_REPORT_ST2027.md`](docs/archive/AUDIT_REPORT_ST2027.md) and [`docs/archive/ST2027_FORENSIC_AUDIT_2026-11-26.md`](docs/archive/ST2027_FORENSIC_AUDIT_2026-11-26.md)) documented critical and high-severity gaps prior to November 2026 software remediation. The table below summarizes concrete software/CI remediations implemented across those baselines; all external hardware, CMVP module, and ATO gates remain pending:

| Remediation Wave / Area | Addressed Vulnerability / Gap | Concrete Defense Remediation Implemented in Code | Verification Basis |
| --- | --- | --- | --- |
| **Key Custody & Mutual Auth** | Rust `node --key-file`/`--key-stdin` and `--auth-sk-file` bypassed mutual auth / hardware custody in production; PKCS#11 HSM `sign_with_hsm` permitted classical fallback | `rust_data_plane/src/main.rs` refuses `--auth-sk-file` and raw `--key-file`/`--key-stdin` in production unless PKCS#11/hardware custody and `--require-mutual-auth` + peer pin are satisfied; `rust_data_plane/src/auth.rs` refuses `EC`/`EC_EDWARDS`/`RSA` and classical fallback cascades in `sign_with_hsm` under `is_production_env()`; `PcsRatchet` re-encapsulation integrated across epoch rotation | `cargo test --no-default-features`, `tests/test_rust_standalone_binary.py` |
| **Durable Nonce & AEAD Hygiene** | Python AES-GCM random-prefix IV risked cross-restart nonce reuse under persistent keys | Added durable SQLite/atomic monotonic counter ledger (`gcm_nonce_ledger.db`), process restart enforcement (`tests/test_gcm_nonce_durability.py`), and domain-separated XAES-256-GCM support | `tests/test_gcm_nonce_durability.py` |
| **TPM Quote, TLS & PKI Binding** | Simulated TPM quotes, unpinned peer identities, and CLI secret exposure in flags | Required `hardware_mode` validation & AK trust-anchor verification (`ts_attest.py`), strict TLS hostname verification & fail-closed TOFU blocking in prod (`tls_channel_manager.py`), unified PKI trust validation, and `P2P_AUTH_TOKEN_FD` / `stdin` secret ingestion | `tests/test_2027_defense_hardening.py`, `tests/test_tpm_hardware_phase2.py` |
| **Host Key Custody, ACLs & At-Rest Storage** | Bare PKCS#11 DLL paths / software fallback (`windows_cng_file_fallback`) risked false hardware custody reports; Windows DACL checks needed explicit owner-SID verification; sealed device/error queues used static salts | Hardened `ts_hw_layer.probe_hardware_custody()` to require an active hardware provider; added Win32 `GetFileSecurityW`/`GetSecurityDescriptorOwner`/`LookupAccountSidW` checks (`keystore.rs`); upgraded at-rest envelopes to per-file 32B salted `DEVENC_V2:` & `ENC_QUEUE_V2` (`0600`); hardened Tor bridge ACL/reachability/ACG controls and NC3 `FROST_P384_V2` / V3 roster pins (`nc3_mpc.rs`, `nc3_nuclear_command.py`) | `tests/test_ts_hw_layer.py`, `tests/test_production_tier4_device_memory_audit.py`, `tests/test_tor_and_stream_plane.py` |
| **Supply Chain, CLI & SAST** | `scripts/audit_pins.py` unimportable / tolerant of `skipped_offline`; unpinned pip/cargo CI checks; `destroyer.py` import-time arming | Fixed module-scope imports & fail-closed mirror checks (`scripts/audit_pins.py`), enforced `pip-audit`/`cargo-audit`/`cargo-deny` in `defense_ci.yml`, deferred `destroyer.py` production arming past `argparse`, removed unsafe `B311`/`B101` patterns, and triaged Bandit LOW findings | `tests/test_2027_defense_hardening.py`, `compliance_reports/bandit_low_triage.md` |
| **Truth-in-Claims & Doc Sync** | Overclaimed baseline badges, inaccurate legacy Falcon comments, unclarified provisioning | Removed unearned readiness/hardware claims, clarified legacy `FALCON` identifier vs. ML-DSA-87/SLH-DSA-256f execution, separated Rust vs. Python `--lab` algorithm paths, and added automated doc-truth tests | `tests/test_docs_truth_in_claims.py` |

#### Automated Defense Gate Runner (`scripts/run_defense_audit.py`)

`python scripts/run_defense_audit.py` runs an internal 10-check developer self-test covering Rust Clippy/tests, `ts_rt` memory checks, CNSA 2.0 KATs, ProVerif invocation (failing closed if `proverif` is absent), replay/nonce defense tests, waiver verification, Merkle hash verification, truth-in-claims checks, CLI self-test, and signed local receipts (`compliance_reports/defense_master_audit_receipt.json`). Passing this internal developer script validates software invariants only and does **not** constitute an external accreditation or production readiness certification.

---

## 13. Automated Verification Test Suite & Quality Gates

The platform includes automated verification suites across Python, native Rust (`--no-default-features` and `--features lab-surfaces`), `tor_transport`, `ts_rt`, `sel4_mils_appliance`, DudeCT statistical timing tests, ProVerif symbolic models, and Linux Kani CBMC CI gates. Verified baseline targets (subject to local host hardware availability for `@live` tests):

```bash
# 1. Full Non-Live Python Verification Suite & @live Hardware Probe Suite (`2,098 passed, 28 skipped, 0 failed` = `2,072` non-live + `26` live across `2,126` tests):
python -m pytest tests/ -q -m "not live"
python -m pytest tests/ -q -m live

# 2. Native Rust Data-Plane & Tor Transport Bridge Suites (379 pure-Rust --no-default-features tests in --lib --tests: 310 lib + 16 dudect_ct + 51 kani_harness + 2 MTU, plus 7 serial-diode feature tests; 11 tor_transport tests; plus cargo-deny advisory/license gates; see test-results/TEST_AND_BUILD_REPORT.md):
cargo clippy --all-targets --manifest-path rust_data_plane/Cargo.toml -- -D warnings
cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features
cargo test --manifest-path rust_data_plane/Cargo.toml --locked --features serial-diode --lib -- diode::tests
cargo clippy --all-targets --manifest-path tor_transport/Cargo.toml -- -D warnings
cargo test --manifest-path tor_transport/Cargo.toml --locked
cargo deny --manifest-path rust_data_plane/Cargo.toml check
cargo deny --manifest-path tor_transport/Cargo.toml check
cargo deny --manifest-path ts_rt/Cargo.toml check
cargo deny --manifest-path sel4_mils_appliance/Cargo.toml check

# 3. Stream, Embedded Tor Bridge Gates & Encrypted /doc Delivery Suite (plus 6-file tactical suite = 83 tests):
pytest tests/test_tor_and_stream_plane.py -v

# 4. Volatile-Memory Security Core & seL4 MILS Spec Verification (ts_rt: 3 tests; seL4: 29 unit tests + AArch64 bare-metal ELF compilation + --strict checks):
cargo test --manifest-path ts_rt/Cargo.toml
cargo test --manifest-path sel4_mils_appliance/Cargo.toml
python sel4_mils_appliance/validate_mils.py --strict

# 5. Standalone Native Executable Integration Battery:
pytest tests/test_rust_standalone_binary.py -v

# 6. DudeCT Constant-Time Side-Channel Timing Verification (Rust: 16 tests including gf16_mul, HQC-256, ML-KEM-1024, Classic McEliece, BP7AN2/STMIX2 rejection invariance, ct_is_all_zeros; |t| < 4.5):
cargo test --manifest-path rust_data_plane/Cargo.toml --test dudect_ct
pytest tests/test_dudect_timing_analysis.py -v

# 7. Transport Anonymity, Dual-Smartcard TPI, Runtime Boundaries & Host Posture Suites:
pytest tests/test_transport_anonymity.py \
       tests/test_hardware_tpi_dual_smartcard.py \
       tests/test_runtime_memory_and_web_console.py \
       tests/test_hardware_dependencies_and_isolation.py \
       tests/test_production_tier5_session_config_audit.py -v

# 8. Truth-in-Claims & Regulatory Honest Disclosures Gate:
pytest tests/test_docs_truth_in_claims.py -v

# 9. Master Defense Self-Test Runner & Hardware Assessment (local developer gate; requires ProVerif >= 2.05):
python scripts/run_defense_audit.py
python scripts/verify_hardware_security.py

# 10. Reproducible Build & Supply-Chain Audit (63 audited source modules, OSV/signed-mirror packages, 0 HIGH/MEDIUM Bandit):
python scripts/verify_reproducible_build.py
python scripts/audit_pins.py --offline --require-signature

# 11. Pre-Flight Deployment Advisory Gate (and strict production posture check):
python verify_deployment.py
P2P_PRODUCTION=1 python verify_deployment.py --production   # Expect FAIL on absent CCID smartcards / TEMPEST & Diode registries / tpm2-tools on dev workstations

# 12. FIPS 140-3 CMT Laboratory & AO Submittal Packet Verification (14/14 Artifacts):
python scripts/package_cmt_laboratory_submittal.py --verify

# 13. Advanced Tactical Defense Batteries (Phases A through L) & SMT Contracts:
pytest tests/test_sel4_mils_spec.py \
       tests/test_hardware_enclave_custody.py \
       tests/test_pqc_multi_assumption_combiner.py \
       tests/test_nc3_threshold_mpc.py \
       tests/test_optical_diode_fec.py \
       tests/test_chameleon_traffic_morphing.py \
       tests/test_dtn_zero_rtt_mesh.py \
       tests/test_pq_zkp_identity.py \
       tests/test_sdr_dsss_waveforms.py \
       tests/test_blinded_cross_domain_guard.py \
       tests/test_formal_code_contracts.py \
       tests/test_visual_airgap_transceiver.py -v
python scripts/verify_mathematical_contracts.py --export-smt
```

### 13.1 Verification Cross-Reference Matrix (VCRM, MIL-STD-961E)

| Requirement / Control Family | Specification Reference | Verification Method | Primary Test / Audit Target |
| :--- | :--- | :--- | :--- |
| CNSA 2.0 Primitives (`ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM`, `SHA-384`) | Sections 3, 12 | Analysis + Test | `test_noise_pq_purity.py`, `cargo test --no-default-features` |
| Constant-Time Execution & Memory Zeroization | Sections 3.10, 5.4, 5.5 | Inspection + Test | `cargo test --test dudect_ct`, `cargo test --manifest-path ts_rt/Cargo.toml` |
| Replay Protection & Nonce Domain Separation | Sections 3.11, 8 | Formal Proof + Test | `kani-proofs.yml`, `tests/test_gcm_nonce_durability.py` |
| Symbolic Handshake Secrecy & PCS Recovery | Section 9 | Formal Model (`ProVerif`) | `docs/formal/check.sh --strict`, `tests/test_proverif_st2027.py` |
| Hardware Custody, FIPS/CMVP & Production Gates | Sections 0, 5.1-5.9, 11.3 | Test + Demonstration | `tests/test_fips_and_pkcs11_readiness.py`, `secure_transmit_2027.py check-hw --strict` |
| Supply-Chain Pinning & Truth-in-Claims | Sections 0, 12.1, 14 | Inspection + Test | `scripts/verify_reproducible_build.py`, `tests/test_docs_truth_in_claims.py` |

---

## 14. Residual Risk Register & Evaluator Non-Claims

In compliance with defense engineering ethics, the following boundaries are explicitly disclosed:

1. **Physical Hardware Independence:** The software platform cannot certify physical tamper-resistance or RF attenuation. Physical FIPS 140-3 Level 3/4 enclosures, TEMPEST SDIP-28 facilities, and physical optical data diodes must be procured from accredited hardware vendors.
2. **Authorizing Official (AO) Accreditation & CMT Laboratory Evaluation:** Execution of automated tests and generation of OSCAL artifacts does not constitute a formal government Authority to Operate (ATO). Formal accreditation requires evaluation by an accredited testing laboratory and approval by the designated Authorizing Official. To operationalize this transition, the repository provides `scripts/package_cmt_laboratory_submittal.py` which compiles the 12-section Cryptographic Module Security Policy (`docs/FIPS_140_3_SECURITY_POLICY.md`), machine-readable OSCAL SSP/SAR, ACVP test evidence, and signed CBOM/SBOMs into a sealed, ML-DSA-87 signed submittal packet (`compliance_reports/cmt_lab_submission_packet.tar.gz`) for laboratory ingestion.
3. **Draft Standards & Custom Handshake Governance:** Algorithm bindings strictly follow NIST FIPS 203, FIPS 204, and FIPS 205 final standards (August 2024). Emerging draft standards are intentionally excluded until finalization and inclusion in NSA CNSA guidance. **Custom protocol disclosure:** the Python `Noise_XXhfs_P384_MLKEM1024_MLDSA87_AES256GCM_SHA384` handshake substitutes FIPS 204 ML-DSA-87 signatures for classical Noise static-key DH (`es`/`se`); it has **no formal cryptographic reduction** to the Noise `hfs` draft or Signal PQNoise and has **not undergone independent third-party cryptanalytic review**. Operators requiring strict exclusion of unreviewed custom handshakes can enforce `P2P_STANDARDS_TRACK_ONLY=1` (`--standards-track-only`), which refuses `Noise_XXhfs` fail-closed and restricts transport to **PQ-hybrid TLS 1.3 (`RFC 10024`)** or native Rust **`kex_auth`**.
4. **Proof Scope Boundary (ProVerif & Kani vs. Runtime Code):** Symbolic ProVerif 2.05 models in [`docs/formal/`](docs/formal/) verify Dolev-Yao properties of the **abstract protocol models** — not the concrete Python or Rust code paths. Similarly, `rust_data_plane` Kani harnesses verify targeted Rust functions within bounded CBMC unwinding limits; neither constitutes a whole-program equivalence proof.
5. **Global Passive Adversary (GPA) & Long-Term Intersection Boundary:** While `PacedKexConfig` (`496B` cells from byte 0), `--poisson` cover pacing, `--tor-circuits 2..4` Conflux multipath isolation, `--min-session-cells`, `BP7AN1` Key-Private sealed-sender `>= 16 KiB` dead-drops, `STMIX1` 4-hop Stop-and-Go PQ onion relays, and `k`-server IT-XOR-PIR (`pir-query`/`pir-serve`/`pir-recover`/`pir-server`/`pir-fetch`) resolve handshake bursts, single-circuit guard correlation, relay routing leaks, and dead-drop access metadata against non-colluding mirrors, low-latency point-to-point streams remain bound by the Anonymity Trilemma ($2^{\ell}(\beta + p') \ge 1$) against an omniscient GPA watching both ends simultaneously, and mathematical GPA unlinkability in `STMIX1`/IT-PIR still requires active independent mix cover relays and `>= 2` non-colluding mirrors.

---

## 15. Primary References & Standard Specifications

### 15.1 Order of Precedence

In the event of any conflict between documents or artifacts in this repository baseline:

1. Enforced production software gates and compile-time policies (`rust_data_plane/src/main.rs`, `rust_data_plane/src/policy.rs`, `production_gate.py`, `ts_hw_layer.py`, `cnsa_purity.py`) supersede documentation prose.
2. Section 0 Evaluator Disclosures & Section 14 Residual Risk Register in `README.md` supersede higher-level architectural summaries.
3. Authoritative module specifications (`docs/FIPS_140_3_SECURITY_POLICY.md`, `docs/ST2027_SPECIFICATION.md`, `docs/formal/`) govern component behavior ahead of operational quick-start checklists (`docs/SOP.md`, `docs/CONOPS_TACTICAL_DEPLOYMENT.md`).
4. Normative external standards (NSA CNSA 2.0, NIST FIPS 203/204/205/140-3, IETF RFCs) govern target compliance definitions.

1. **National Security Agency (NSA):** *Announcing the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)*, Cybersecurity Advisory, Sept 2022.
2. **National Institute of Standards and Technology (NIST):**
   - *FIPS PUB 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*, Aug 2024.
   - *FIPS PUB 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)*, Aug 2024.
   - *FIPS PUB 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)*, Aug 2024.
   - *FIPS PUB 186-5: Digital Signature Standard (DSS) -- Elliptic Curve P-384*, Feb 2023.
   - *NIST SP 800-56A Rev. 3: Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography*, April 2018.
   - *FIPS PUB 140-3: Security Requirements for Cryptographic Modules*, March 2019.
   - *NIST SP 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM)*, Nov 2007.
   - *NIST SP 800-88 Rev. 2: Guidelines for Media Sanitization*, Sept 2025.
   - *NIST SP 800-90B: Recommendation for the Entropy Sources Used for Random Bit Generation*, Jan 2018.
3. **Internet Engineering Task Force (IETF):**
   - *RFC 10024: Post-Quantum and Hybrid Key Exchange in the Transport Layer Security (TLS) Protocol*, Aug 2026.
   - *RFC 9881: Internet X.509 Public Key Infrastructure -- Algorithm Identifiers for the Module-Lattice-Based Digital Signature Algorithm (ML-DSA)*, Oct 2025.
   - *RFC 9882: Use of the Module-Lattice-Based Digital Signature Algorithm (ML-DSA) in Cryptographic Message Syntax (CMS)*, Oct 2025.
   - *RFC 9334: Remote ATtestation ProcedureS (RATS) Architecture*, Jan 2023.
   - *RFC 6479: Decoupled IPsec Anti-Replay Sliding Window*, Jan 2012.
   - *RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, May 2010.
4. **International Organization for Standardization (ISO):**
   - *ISO/IEC 11889:2015: Information technology — Trusted Platform Module Library (TPM 2.0)*, 2015.
5. **Department of Defense (DoD):**
   - *MIL-STD-961E: Defense and Program-Unique Specifications Format and Content*, Aug 2003.
   - *DoD Directive S-5210.41M: Nuclear Weapon Security Manual: The Two-Person Rule*, Dec 2020.
   - *Chairman of the Joint Chiefs of Staff Instruction (CJCSI) 3260.01E: Joint Policy Governing Positive Control Material and Devices*, 2021.
   - *DoD 5220.22-M: National Industrial Security Program Operating Manual (NISPOM)*, Feb 2006.
   - *DoD Zero Trust Reference Architecture Version 2.0*, July 2022.
6. **North Atlantic Treaty Organization (NATO):**
   - *SDIP-27/3: NATO TEMPEST Requirements for Equipment*, 2020.
   - *SDIP-28/3: NATO TEMPEST Installation Zoning Scheme*, 2020.
   - *STANAG 4591: The 2400 bps and 1200 bps Variable Data Rate Mixed Excitation Linear Predictive Enhanced (MELPe) Speech Compression Algorithm*, 2010.
7. **Academic & Formal Verification Literature:**
   - Bellare, M., Boldyreva, A., Desai, A., Pointcheval, D.: *Key-Privacy in Public-Key Encryption*, ASIACRYPT 2001 (IK-CCA security formalized for sealed-sender KEM/PKE routing).
   - Blanchet, B.: *Modeling and Verifying Security Protocols with the Applied Pi-Calculus and ProVerif*, Foundations and Trends in Privacy and Security, 2016.
   - Chor, B., Goldreich, O., Kushilevitz, E., Sudan, M.: *Private Information Retrieval*, IEEE FOCS 1995 / JACM 1998 (`k`-server information-theoretic XOR-PIR).
   - Danezis, G., Goldberg, I.: *Sphinx: A Compact and Provably Secure Mix Format*, IEEE S&P 2009; Rial, A., Piotrowska, A. M., Halpin, H.: *Outfox: A Post-Quantum Packet Format for Layered Mixnets*, 2024/2025.
   - Das, D., Meiser, S., Mohammadi, E., Kate, A.: *Anonymity Trilemma: Strong Anonymity, Low Bandwidth Overhead, Low Latency — Choose Two*, IEEE S&P 2018 / PoPETS 2020.
   - Klein, G. et al.: *seL4: Formal Verification of an OS Kernel*, Communications of the ACM, 2010.
   - Liu, Z., Tromer, E.: *Oblivious Message Retrieval*, CRYPTO 2022.
   - Perrin, T.: *The Noise Protocol Framework Specification*, Revision 34, 2018.
   - Piotrowska, A. M., Hayes, J., Elahi, T., Meiser, S., Danezis, G.: *The Loopix Anonymity System*, 26th USENIX Security Symposium, 2017.
   - Song, D. X., Wagner, D., Tian, X.: *Timing Analysis of Keystrokes and Timing Attacks on SSH*, 10th USENIX Security Symposium, 2001.

---

## 16. License & Attribution

- **License:** MIT License — Authorized for defense, national security research, and governmental evaluation.
- **Attribution:** Developed for high-assurance communications under the Secure Transmit 2027 research program.

---

## 17. Acronyms & Definitions

| Acronym | Expanded Term |
| :--- | :--- |
| **AO** | Authorizing Official |
| **ATO** | Authority to Operate |
| **CBR** | Constant Bit Rate |
| **CMVP** | Cryptographic Module Validation Program (NIST) |
| **CNSA 2.0** | Commercial National Security Algorithm Suite 2.0 (NSA) |
| **CoT** | Cursor-on-Target (MIL-STD-6090) |
| **DDIL** | Denied, Degraded, Intermittent, and Limited |
| **DTN** | Delay-Tolerant Networking (RFC 9171 Bundle Protocol v7) |
| **EAM** | Emergency Action Message |
| **FEC** | Forward Error Correction |
| **FIPS** | Federal Information Processing Standard |
| **GPA** | Global Passive Adversary |
| **HVCI** | Hypervisor-Protected Code Integrity |
| **KEX** | Key Exchange |
| **MILS** | Multiple Independent Levels of Security |
| **MLS** | Multi-Level Security |
| **NC3** | Nuclear Command, Control, and Communications |
| **NSS** | National Security Systems |
| **PCS** | Post-Compromise Security |
| **PKCS#11** | Public-Key Cryptography Standard #11 (Cryptoki) |
| **SCIF** | Sensitive Compartmented Information Facility |
| **TPI** | Two-Person Integrity (DoD Directive S-5210.41M) |
| **VBS** | Virtualization-Based Security |
| **VCRM** | Verification Cross-Reference Matrix |
