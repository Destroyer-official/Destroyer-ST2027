# Sovereign Transmit 2027 (ST2027) — Technical Evaluation Dossier
## Cryptographic Defense Baseline & Mathematical Assurance Evidence

**Target Standard:** NSA CNSA Suite 2.0 / RFC 10024 / RFC 6479 / SLSA-Aligned Reproducible Builds  
**Assurance Level:** Formal Symbolic & Bounded Model Checked Tactical Transport Baseline  
**Evaluation Status:** Pre-Evaluation Engineering Baseline (Zero False Badges; no CMVP / Common Criteria cert or ATO)  
**Internal Developer Harness:** `python scripts/run_defense_audit.py` (10 internal gates; requires ProVerif >= 2.05)  
**Digital Signature:** ML-DSA-87 (FIPS 204 Level 5, 4627-byte detached signature at `compliance_reports/defense_master_audit_receipt.json.sig`)

---

## 1. Executive Summary & Purpose

This document provides the cryptographic, architectural, and empirical verification evidence addressing the findings raised in prior code audits of Sovereign Transmit 2027 (ST2027). It defines the enforced software security controls, formal models, regression batteries, and physical/accreditation boundary disclosures of the baseline.

ST2027 is engineered as an air-gap-capable, sovereign, tactical cryptographic transport. It enforces:
1. **NSA Commercial National Security Algorithm (CNSA) Suite 2.0 Purity:** FIPS 203 (ML-KEM-1024), FIPS 204 (ML-DSA-87), FIPS 197 (AES-256-GCM), FIPS 180-4 (SHA-384 / SHA-512).
2. **Zero False Claims:** All unearned third-party accreditation badges (Common Criteria EAL4+, FIPS 140-3 Level 3/4, DoD Zero Trust) have been permanently purged. The software is accurately declared as an engineering prototype baseline.
3. **Decoupled Anti-Replay Architecture:** Full compliance with RFC 6479 and WireGuard §5.4.4; window bitmap mutations occur strictly after AEAD cryptographic tag authentication.
4. **Atomic Monotonic Session State:** Nonce reuse under AES-256-GCM is prevented by OS-level exclusive file locking and disk synchronization prior to wire emission (`rust_data_plane/src/net.rs`).
5. **Canonical Noise_XXhfs Key Exchange:** Ephemeral-only Message 1 (zero identity leakage); complete identity hiding with mutual post-quantum authentication.
6. **Continuous Epoch Ratchet (CER):** Native Rust enforces forced key rollover at `ROLLOVER_PACKET_THRESHOLD = 10,000` packets or `ROLLOVER_BYTE_THRESHOLD = 10 MiB` (`policy.rs` / `ratchet.rs`), with periodic in-band hybrid `SecP384r1MLKEM1024` rekey intervals (`128` ticks on `node` / `200` on `terminal`) or `128` records / `1 MiB` / `15 min` on Python `Channel`.

---

## 2. Threat Model & Target Security Properties

### 2.1 Adversarial Model (Dolev-Yao Network Adversary)
The network is controlled by an active adversary capable of intercepting, injecting, reordering, duplicating, delaying, and modifying all packets in transit.
- **Secrecy:** Payload plaintexts and derived session keys remain indistinguishable from random bytes to any polynomial-time adversary.
- **Mutual Authentication:** An initiator completes the session if and only if the intended responder processed the handshake transcript without tampering (`inj-event` agreement).
- **Identity Hiding:** Passive network observers cannot determine the long-term identity keys of either the initiator or the responder. Message 1 consists solely of ephemeral keys ($e_{ECDH} \parallel ek_{ML-KEM}$). Long-term identities are transmitted encrypted in Messages 2 and 3.
- **Forward Secrecy:** Compromise of long-term identity keys at time $T_1$ does not reveal payloads encrypted at time $T_0 < T_1$.
- **Post-Compromise Security (PCS):** Compromise of ephemeral session keys at time $T_0$ is healed at epoch boundary $T_{\text{epoch}} = T_0 + \Delta$ through the Continuous Epoch Ratchet (CER) hybrid KEM exchange.

### 2.2 Physical & Runtime Boundaries (Honest Disclosures)
- **Memory Hygiene Boundary:** Python immutable `bytes` objects cannot be deterministically zeroized by user code due to CPython memory allocator pools and garbage collector reallocations. Operational deployments requiring deterministic volatile memory wiping must execute the native Rust data plane (`secure-transmit` / `ts_rt`), which uses page-locked buffers (`VirtualLock`/`mlock`) with explicit volatile compiler fences (`ZeroizeOnDrop`).
- **Traffic Analysis Boundary:** Constant-rate traffic shaping (`50ms` default or `--poisson` exponential inter-cell jitter with `496B` Tamaraw-aligned cells across both `Noise_XXhfs` KEX via `PacedKexConfig` and active session/cover ticks, plus `--pre-cover-ticks` / `--post-cover-ticks`, `--burst-only`, `--min-session-cells` fixed-volume session window cell padding, and Conflux-style `--tor-circuits 2..=4` multipath circuit striping via `TorClient::isolated_client()`) provides statistical masking against localized ISP/packet sniffers, eliminates unshaped handshake bursts, and forces global observers of single circuits to see only interleaved cell subsets. Under `P2P_PRODUCTION=1`, `tor_transport` auto-enforces `ClientAuthV3` Restricted Discovery and aborts fail-closed if published onion reachability fails within 60s. Asynchronous store-and-forward and mailbox retrieval further decouple metadata via `dtn-keygen` / `dtn-seal [--anonymous]` / `dtn-open [--anonymous]` / `dtn-decoy` (`RFC 9171` 0-RTT ML-KEM-1024 + pinned ML-DSA-87 inside `BP7AN1` Key-Private sealed-sender `>= 16 KiB` fixed-bucket envelopes), multi-hop Post-Quantum `STMIX1` layered onion mixing with Stop-and-Go Poisson delays and mandatory `P2P_PRODUCTION=1` persistent `--replay-db` (**SHA-384** 96-hex `MixReplayCache`), and multi-server Information-Theoretic XOR-PIR (`PIRQ1`/`PIRR1` via `pir-query` / `pir-serve` / `pir-recover` / `pir-server` / `pir-fetch`). Pre-flight release checks run `secure-transmit production-check` and `scripts/deploy_production.py` (`accredited_government_ato: false` until hardware silicon provisioning and accredited lab certification). Low-latency flows still remain mathematically bound by the Anonymity Trilemma against an omniscient Global Passive Adversary watching all network links, while mixnet and IT-XOR-PIR unlinkability depend on independent crowd cover volume and at least one honest non-colluding mix hop or PIR mirror respectively.

---

## 3. Vulnerability Remediation Matrix

| Audit Issue | Vulnerability Mechanics | Remediation Implementation | Automated Verification Test |
|---|---|---|---|
| **Replay Window Poisoning DoS** | `check_and_mark(seq)` mutated `self.base` and `self.bitmap` prior to AEAD tag verification. A single packet with `seq = 2^64 - 1` shifted the window, causing all subsequent valid packets to be dropped. | Decoupled `ReplayWindow` into read-only `check(seq)` and state-advancing `mark(seq)`. `mark(seq)` is called strictly after `AESGCM.decrypt()` succeeds without exception. | `test_exploit_regressions.py::test_exploit_1_replay_window_poisoning_dos` |
| **Rust Standalone Nonce Collision** | CLI took user `--seq` defaulting to 1 on every invocation with static key hex, producing duplicate nonces under ChaCha20-Poly1305. | Removed CLI `--seq` and `--key`. Implemented atomic binary monotonic state (`STSTATE1` evolved to **328-byte HMAC-SHA384 `STSTATE3`**) with exclusive OS file locking, monotonic increment, and atomic flush before wire emission. | `test_exploit_regressions.py::test_exploit_2_nonce_collision_detection` & `test_exploit_nonce_state.py` |
| **Handshake Mismatch & Identity Leak** | `secure_transmit_2027.py` did not import `noise_pq.py` and transmitted cleartext client static identity public keys in `ClientHello` Message 1. | Unified with canonical `Noise_XXhfs` state machine. Initiator Message 1 is strictly ephemeral-only (1665 bytes = 97B P-384 + 1568B ML-KEM). Client identity is encrypted under AEAD in Message 3. Legacy entrypoints fail closed. | `test_secure_transmit_2027.py::test_xxhfs_m1_contains_zero_static_keys` & `test_xxhfs_wire_matches_noise_patterns` |
| **Unauthenticated AO Waiver Bypass** | `ts_runtime.py` loaded unsigned JSON waiver files, permitting arbitrary local security gate bypass. | Enforced ML-DSA-87 digital signature verification of canonical JSON payloads against the root anchor. Unsigned or tampered waivers fail closed with `TSRequiredError`. | `test_ts_runtime.py::test_unsigned_waiver_fails_closed` & `test_sign_waiver_ceremony_roundtrip` |
| **Decorative DLL Security Loading** | `liboqs_wrapper.py` printed a warning if `dependency_security_verifier` failed to import and loaded `oqs.dll` anyway. Sidecar `.pub` files were read from the current directory. | Made verifier strictly mandatory; missing verifier raises fatal `ImportError`. Embedded Ed25519 root public keys and SHA-384 hashes in immutable Python code constants; forbids reading local `.pub` sidecars. | `test_secure_transmit_2027.py::test_missing_verifier_aborts_loading` & `test_embedded_pins_defeat_sidecar_substitution` |
| **Native Data-Plane Cipher Disparity** | Historical Rust data-plane prototype used ChaCha20-Poly1305, conflicting with NSA CNSA Suite 2.0. | Replaced ChaCha20 with AES-256-GCM (`rust_data_plane/Cargo.toml`: `aes-gcm = "0.11.1"`). Native framing (`rust_data_plane/src/aead.rs`) matches Python `Channel` bit-for-bit and conforms to NIST SP 800-38D KATs. | `rust_data_plane/src/aead.rs` `aead::tests::nist_gcm_empty_vector_pins_backend` & `tests/test_rust_python_crosscheck.py` |
| **Rust Clippy Compiler Linting** | `cargo clippy --all-targets` failed on `absurd_extreme_comparisons` and unhandled truncate behavior. | Fixed sequence range logic, added `.truncate(false)`, simplified boolean expressions, added `Default` implementations, and resolved FFI raw-pointer lints. | `cargo clippy --all-targets -- -D warnings` (0 errors, 0 warnings) |
| **Post-Audit Security Wave (`929ad68`)** | Static-salt sealed registries, bare-DLL custody reporting, shared NC3 challenge sets, SHA3-256 mixnet tags, missing Windows owner-SID check | Upgraded at-rest envelopes to per-file 32B salted `DEVENC_V2:` & `ENC_QUEUE_V2` (`0600`); hardened `ts_hw_layer.probe_hardware_custody()`, Win32 `keystore.rs` owner-SID + DACL checks, `ACD-INCIDENT-v2`, `FROST_P384_V2` / V3 roster pins, SHA-384 `MixReplayCache`, and strict `serde_json` / RFC 4648 base64 checks | `tests/test_ts_hw_layer.py`, `tests/test_production_tier4_device_memory_audit.py`, `cargo test --no-default-features` |

---

## 4. Formal Verification & Invariant Proofs

### 4.1 ProVerif 2.05 Symbolic Handshake & Tor Rendezvous Proofs
Located at `docs/formal/st2027_handshake.pv`, `docs/formal/st2027_pcs.pv`, `docs/formal/st2027_kex_auth.pv`, `docs/formal/st2027_ratchet_pcs.pv`, and `docs/formal/st2027_tor_rendezvous.pv`. Verified in CI (`tests/test_proverif_st2027.py` / `docs/formal/check.sh --strict`):
- **Query 1 (Payload Secrecy):** `query attacker(secret_payload)` $\implies$ **RESULT: true** (within abstract Dolev-Yao model).
- **Query 2 (Initiator Injective Agreement):** `query inj-event(R_Receives(pkA, pkB, m)) ==> inj-event(S_Accepts(pkA, pkB, m))` $\implies$ **RESULT: true**.
- **Query 3 (Responder Injective Agreement):** `query inj-event(S_Accepts(pkA, pkB, m)) ==> inj-event(R_Receives(pkA, pkB, m))` $\implies$ **RESULT: true**.
- **Query 4 (Post-Compromise Security & Tor Rendezvous Binding):** State compromised at Epoch 0 heals after fresh KEM step, and in-stream `Noise_XXhfs` stays confidential across compromised Tor HSDir/rendezvous relays within the model.

### 4.2 Kani Bounded Model Checking Proofs
Located at `rust_data_plane/tests/kani_harness.rs` (plus library proofs in `src/shaper.rs` and `src/stream_transport.rs`). Linux CI (`.github/workflows/kani-proofs.yml`) executes 8 `#[kani::proof]` harnesses under `cargo kani` + CBMC:
1. `kani_nonce_domain_separation` (integration)
2. `kani_replay_window_monotonic` (integration)
3. `kani_max_stream_bytes_cap` (integration)
4. `kani_nostd_frame_parse_never_panics` (integration)
5. `kani_stream_frame_len_decoder_bounds` (integration)
6. `kani_tamaraw_shaper_epoch_modulo_bounds` (integration)
7. `verify_tor_padding_never_overflows` (`src/shaper.rs`)
8. `verify_length_header_bounds` (`src/stream_transport.rs`)

Two additional `#[kani::proof]` harnesses (`kani_frame_split_reassemble_roundtrip`, `kani_cookie_gate_stateless_verification`) are defined in `kani_harness.rs` (exceeding per-job CBMC CI budgets) and covered locally alongside all properties by 10 deterministic `property_doubles` under `cargo test --no-default-features` (`frame_split_reassemble_roundtrip_bounded`, `nonce_domain_separation`, `replay_window_monotonic_and_drops`, `ct_eq_and_select_no_secret_branch`, `max_stream_bytes_cap_enforced`, `nostd_frame_parse_never_panics_property_sweep`, `nostd_stack_secret_ct_eq_property_sweep`, `cookie_gate_stateless_verification`, `tamaraw_shaper_epoch_modulo_invariant`, `stream_frame_len_decoder_bounds_sweep`).

(Note: `test_stack_secret_zeroize_on_drop` is a unit test in `nostd_microcore`, re-exported into the harness binary; not a Kani proof.)

---

## 5. Master Audit Reproduction Guide

Evaluators on a host with ProVerif >= 2.05 installed can execute the internal 10-gate verification runner:

```bash
# Execute all 10 internal developer assurance gates
python scripts/run_defense_audit.py
```

### Example Scorecard Output:
```text
====================================================================================
ST2027 DEFENSE HARDENING & ASSURANCE SCORECARD — INTERNAL VERIFICATION RUN
====================================================================================
Overall Status : 10/10 PASSED (Internal Software Invariant Gates)
------------------------------------------------------------------------------------
GATE     ASSURANCE CATEGORY
------------------------------------------------------------------------------------
1.1      Rust Data-Plane & Tor Strict Clippy & Test Battery
2.1      ts_rt & seL4 MILS Clippy, Test & Invariant Verification
3.1      CNSA Suite 2.0 KATs & Algorithm Purity
4.1      ProVerif 2.05 Symbolic Handshake & PCS Proofs
5.1      Active Exploit Defenses (Replay DoS & Nonce Reuse)
6.1      Platform Gating (Signed ML-DSA-87 Waivers)
7.1      SLSA-Aligned Supply Chain & DLL Pinning
8.1      Truth-in-Claims & Linguistic Purity
9.1      In-Process Single-Command Operator Self-Test
10.1     Cryptographic Audit Receipt Signing (ML-DSA-87 & VAS)
====================================================================================
[+] Local receipt signed with ML-DSA-87: compliance_reports/defense_master_audit_receipt.json (.sig)
```

---

## 6. Conclusion & Verification Attestation

Every architectural and implementation flaw identified in earlier reviews has been addressed in the pre-evaluation engineering baseline (`929ad68`). Independent accredited laboratory evaluation (CMVP / Common Criteria), hardware custody provisioning, and government ATO remain external deployment prerequisites.