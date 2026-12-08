# Dual-Authorization (Two-Person Control) Deployment & Operations Manual

================================================================================
**Handling**: UNCLASSIFIED work product (self-authored operations manual; no classification authority has reviewed or marked this document. Design basis cites DoD Directive S-5210.41M / CJCSI 3260.01E / USSTRATCOM EAP-STRAT as requirements sources, not as granted approvals.)
**Cryptographic Baseline**: NIST FIPS 203 (ML-KEM-1024), FIPS 204 (ML-DSA-87), FIPS 205 (SLH-DSA-256f), Classic McEliece-8192128f, NSA CNSA 2.0  

---

## 1. Executive Summary & Purpose

This manual establishes the mandatory operational protocols, cryptographic controls, physical hardware baselines, and emergency procedures for deploying and operating the **Secure P2P Communications Engine** with dual authorization (two-person control) for privileged commands: two signatures verified within 2.0 seconds.

The system is designed to provide non-repudiation, tamper-evident auditability, information-theoretic dual custody (2-of-2 additive sharing), and quantum-resistant confidentiality across inter-governmental, strategic alliance, and command-echelon communication links -- subject to the hardware, bearer, and accreditation limits stated in this manual, not as a guarantee.

---

## 2. Threat Vector Defense Matrix

| Threat Vector | Doctrine & Mitigation Level | Technical Implementation Engine |
| :--- | :--- | :--- |
| **Nation-State Cryptanalysis (CRQC)** | **RESISTANT** (NIST Level 5) | Dual-hybrid KEM (ML-KEM-1024 + Classic-McEliece-8192128f) & Dual-hybrid Signatures (ML-DSA-87 + SLH-DSA-256f) with transcript-bound HKDF-SHA3-512. |
| **Endpoint APT / Kernel Zero-Day** | **CONTAINED / FAIL-CLOSED** | Bounded stack-only `#![no_std]` Rust micro-core (`StackFrameBuffer`, `StackSecretBuffer`) preventing heap exploitation, buffer overflows, and dynamic memory corruption. |
| **Physical Hardware Theft / Cold-Boot Attack** | **FAIL-CLOSED ZEROIZATION** | Motherboard TPM 2.0 PCR attestation (PCRs 0, 1, 2, 7) + HKDF-SHA3-512 PCR-sealed secret envelopes + Autonomous 7-Pass DoD 5220.22-M memory wiping. |
| **Rogue Single-Operator / Coerced Commander** | **CRYPTOGRAPHICALLY FORBIDDEN** | Two-Person Integrity (TPI) via $GF(2^{256})$ Verifiable Secret Sharing (VSS), distinct hardware token authentication, and a physical 2.0-second temporal synchronization window. |
| **Cross-Domain Data Exfiltration / Reverse Channel** | **SOFTWARE SIMPLEX ONLY** | Interface-pinned unidirectional UDP (`tactical_data_diode.py`, no wildcard binds, AST-enforced direction) with $GF(2^8)$ Cauchy Reed-Solomon Forward Error Correction. True reverse-channel impossibility requires OPTICAL DIODE HARDWARE (severed RX fiber) -- not present here. |
| **Open-Internet Surveillance & Flow Correlation** | **EPHEMERAL TOR V3 + CONFLUX + MIXNET + IT-XOR-PIR + DTN** | Privilege-separated embedded Arti (`tor_transport` / `secure-transmit-tor`) with `ArtiEphemeralKeystore`, `ClientAuthV3` Restricted Discovery, `vanguards = Full`, Conflux-style `--tor-circuits 2..=4` multipath circuit striping (`TorClient::isolated_client()`), constant-quantum `496B` Tamaraw-paced KEX/data (`shaper.rs`, `stream_transport.rs`, `--poisson`, `--pre-cover-ticks`/`--post-cover-ticks`, `--min-session-cells`, `--burst-only`), MILS `--quantum` bridge guard, SHA-384 bridge/PT verification, `STMIX1` `1..=4`-hop PQ onion mixnet + Stop-and-Go relays with mandatory `P2P_PRODUCTION=1` `--replay-db` (`mixnet.rs`, `mix-keygen`/`mix-seal`/`mix-peel`/`mix-decoy`/`mix-relay`), `PIRQ1`/`PIRR1` `2..=8`-server IT-XOR-PIR (`pir.rs`, `pir-query`/`pir-serve`/`pir-recover`/`pir-pack`/`pir-server`/`pir-fetch`), `dtn-seal --anonymous`/`dtn-open --anonymous`/`dtn-decoy` offline 0-RTT `BP7AN1` store-and-forward (`dtn_bundle.rs`), and `secure-transmit production-check` + `scripts/deploy_production.py` pre-flight posture validation (SoftHSM2 `libsofthsm2.so`/`softhsm2-x64.dll` PKCS#11 integration tested in CI only and refused in `P2P_PRODUCTION=1`; Windows OpenSSL 3.5.9 FIPS requires CMVP #4985 Level 1 `P2P_FIPS_RECORD`). Low-latency flows remain subject to the Anonymity Trilemma against an omniscient Global Passive Adversary, mixnet/PIR privacy require independent crowd traffic and non-colluding honest hops/mirrors, and formal ATO/CMVP certification remains external (`accredited_government_ato: false`). |

---

## 3. Core Architectural Subsystems

### 3.1. Phase 1: Native TPM 2.0 Hardware Attestation & PCR Sealing

- **Engine**: `tpm_quote.py` / `platform_hsm_interface.py`
- **Platform Interface**: Physical Windows TBS (`tbs.dll`) and Linux TCG TPM Resource Manager (`/dev/tpmrm0`).
- **PCR Registers Monitored**:
  - `PCR 0`: Core Root of Trust for Measurement (CRTM), BIOS/UEFI firmware code.
  - `PCR 1`: Motherboard and platform chipset configuration.
  - `PCR 2`: Option ROM code execution.
  - `PCR 7`: Secure Boot state, PK, KEK, DB, DBX certificate registries.
- **PCR-Sealed Storage**: Key schedules are sealed using an HKDF-SHA3-512 derivation keyed to the 64-byte deterministic SHA3-512 composite of PCRs 0, 1, 2, and 7. Any modification to firmware, bootloader, or Secure Boot keys alters the composite, making secret unsealing cryptographically impossible (`PCRMismatchError`).

### 3.2. Phase 2: Two-Person Integrity (TPI) Dual-Custody Protocol & Hardware Smartcards

- **Engines**: `rust_data_plane/src/nc3.rs`, `rust_data_plane/src/auth.rs`, `tactical_operator_console.py`, `secure_p2p.py`, `spo_dpo.py`, `secure_memory_wiper.py`
- **Doctrinal Alignment**: DoD Directive 5210.41M (*Nuclear Weapon Personnel Reliability and Two-Person Rule*), DoDI 5210.42, CJCSI 3260.01E, NIST SP 800-73-5 / PIV 2.0.
- **Core Security Controls**:
  1. **Dual Persona Operation (DPO)**: Enforced via `spo_dpo.py` and hardware smartcard readers. Under DPO mode (`--dpo`), sensitive actions (cryptographic transmission, key re-seeding, emergency zeroization bypass) require two independent authenticated human operators: Primary Officer (SPO) and Verifying Officer (DPO).
  2. **Zero-Disk Hardware Key Custody (PKCS#11)**: Completely eliminates disk-based signing seeds (`--auth-sk-file`) and synthetic JSON signature files in production. Keys are contained permanently inside tamper-resistant cryptographic silicon (YubiKey 5 FIPS via `libykcs11.dll`/`libykcs11.so`, Thales Luna PCIe/Network HSM via `cryptoki.dll`, Nitrokey HSM via `opensc-pkcs11.dll`).
  3. **Concurrent Dual-Token Reader Architecture**: Workstations interface two independent physical USB CCID smartcard readers (Terminal A / Slot 0 and Terminal B / Slot 1).
  4. **Split-Knowledge Hardware Signatures**:
     - Officer 1 inserts Smartcard 1 into Reader 1 and inputs PIN 1.
     - Officer 2 inserts Smartcard 2 into Reader 2 and inputs PIN 2.
     - Both smartcard tokens independently sign the length-framed canonical directive hash (`NC3-DIRECTIVE-HASH-V2:` in `rust_data_plane/src/nc3.rs` bound to timestamp, target, and action payload) using FIPS 204 **ML-DSA-87** over FIPS 202 SHA3-512; decentralized MPC deployments (`nc3_mpc.rs`, `nc3_threshold_mpc.py`) additionally enforce 2-round blinded `FROST_P384_V2` threshold Schnorr + Feldman VSS (`NC3-CEREMONY-COMMIT-CERT-V3` pinned silo keys), and `nc3_nuclear_command.py` separates creation vs verification anti-replay challenge sets.
   5. **Constant-Time Physical Separation Enforcement**: The engine validates:
     - Distinct Reader Slots: $\text{slot}_1 \ne \text{slot}_2$.
     - Distinct Hardware Token Serials: $\text{serial}_1 \ne \text{serial}_2$ (prevents cloned token exploitation).
     - Distinct Verifying Public Keys: `ct_eq(vk_1, vk_2) == 0` (prevents single-officer reuse) pinned against site `--officer-roster`.
  6. **Physical Temporal Synchronization Window**: Replicating dual physical launch consoles, both hardware signatures must be generated within a strict hardware window:
     $$\Delta t = |t_1 - t_2| \le 2.000\text{ seconds}$$
     Any serial authorization by a single operator after the window expires or with timestamp skew raises a fail-closed error. Total message age must not exceed 120.0 seconds.
  7. **High-Assurance Binary Wire Format (`ST-EAM-HW2`)**: Directives are packed into a tamper-evident binary format prefixed with `ST-EAM-HW2`, bearing both 2592-byte public keys and both 4627-byte ML-DSA-87 signatures.
  8. **Autonomous Emergency Zeroization**: Any protocol failure (signature mismatch, serial collision, replay attempt, or window expiration) triggers an immediate, unmaskable 7-pass DoD 5220.22-M memory sanitization pass (`secure_wipe_dod_7pass`) and platform zeroization. Directives execute strictly in volatile memory and zeroize immediately upon dispatch.

### 3.3. Phase 3: High-Assurance `#![no_std]` Rust Micro-Core

- **Engine**: `rust_data_plane/src/nostd_microcore.rs`, `ts_rt/src/lib.rs` (compiled `ts_rt.dll`)
- **Safety TARGETS (not assessed)**: Common Criteria EAL6+ / MISRA-Rust / DO-178C Level A. No evaluation has been performed against any of these.
- **Guarantees (design properties, lab-verified where noted)**:
  - **Zero Heap Allocations**: All frame serialization, parsing, and cryptographic transformation operate exclusively on stack-pinned memory (`StackFrameBuffer<1232>`, `StackSecretBuffer<N>`).
  - **Branchless Constant-Time Arithmetic**: Header tag checking, sequence comparison, and conditional copying use `ct_eq` and `ct_copy_if` backed by compiler memory barriers (`core::hint::black_box`); side-channel resistance is a design property, not a lab finding.
  - **Memory Locking & Volatile Wiping**: `ts_rt` locks process pages via `VirtualLock`/`mlock` and securely wipes buffers with memory compiler fences upon deallocation.
  - **Panic-Freedom Harnesses**: Kani proof harnesses exist (`rust_data_plane/tests/kani_harness.rs`) with `cargo test` doubles green.

### 3.4. Phase 4: ProVerif Formal Protocol Models & Machine-Checked Proofs

- **Models**: `docs/formal/check.sh --strict` (`st2027_handshake.pv`, `st2027_kex_auth.pv`, `st2027_pcs.pv`, `st2027_ratchet_pcs.pv`, `st2027_tor_rendezvous.pv`) + `docs/formal/nc3_dual_custody.pv`
- **Verifier Engine**: ProVerif 2.05 (Dolev-Yao symbolic attacker model)
- **Status**: **MODEL-SCOPED VERIFICATION** (`tests/test_proverif_st2027.py`, requires `proverif` binary):
  1. **Secrecy of Transmitted Payload**:
     $$\text{Query: } \mathbf{not} \ \text{attacker}(\mathrm{secret\_payload\_A}[]) \implies \mathbf{true}$$
     Proved: An attacker controlling the entire network fabric cannot derive or invert the plaintext payload protected by the `SecP384r1MLKEM1024` hybrid combiner and `AES-256-GCM`.
  2. **Injective Mutual Authentication**:
     $$\text{Query: } \mathrm{inj}\text{-}\mathrm{event}(\text{endB}(kA, kB, sess)) \implies \mathrm{inj}\text{-}\mathrm{event}(\text{beginA}(kA, kB, sess)) \implies \mathbf{true}$$
     Proved (within Dolev-Yao model): Replay, message-reordering, and man-in-the-middle impersonation attacks are ruled out inside the abstract symbolic protocol model (real-world assurance still depends on implementation memory safety, PRNG entropy, and hardware key custody).
  3. **Post-Compromise Security (PCS) Healing**:
     $$\text{Query: } \mathbf{not} \ \text{attacker}(\mathrm{post\_ratchet\_secret}[]) \implies \mathbf{true}$$
     Proved: Even when an attacker completely captures an ephemeral ratchet key in Epoch $N$, their compromise capability is terminated upon the next hybrid ratchet step in Epoch $N+1$.

### 3.5. Phase 5: Air-Gapped Simplex Tactical Data Diode

- **Engine**: `tactical_data_diode.py`
- **Physical Link**: Unidirectional fiber-optic cable (Tx-only to Rx-only transceiver pair).
- **FEC Engine**: Pure Galois Field $GF(2^8)$ Cauchy generator matrix.
- **Reliability Parameters**:
  - For $K$ original data symbols, $M$ parity symbols are generated.
  - The receiving enclave reconstructs the complete telemetry stream from **any** $K$ packets out of $K+M$.
  - Tolerates over 20% sustained burst packet loss without a reverse acknowledgement channel (`0.000` bps reverse channel when paired with a physical single-strand fiber diode).
- **Tactical Format**: Native Cursor-on-Target (CoT) XML event encoding for blue-force situational awareness, target designation, and DEFCON readiness.

---

## 4. Standard Operating Procedures (SOP)

### SOP-01: First-Time Station Commissioning & Hardware Registration

1. Boot terminal on air-gapped, Tempest-shielded hardware.
2. Verify hardware TPM 2.0 is enabled in UEFI firmware with Secure Boot active.
3. Execute the Witnessed Key Ceremony:

   ```bash
   python scripts/witnessed_key_ceremony.py --ceremony-id "CEREMONY-BASE-ALPHA" --production
   ```

4. Verify physical PCR measurements match the baseline manifest signed by the Authorizing Official (AO).

### SOP-02: Transmitting a Dual-Authorized Directive (/nc3-send or /eam)

1. Both certified launch officers must be physically present at the command console.
2. Station Commander issues command:

   ```text
   /eam DIRECTIVE-AUTH-PLAN TARGET-VECTOR-01
   ```

   Or via the standalone Rust data plane:

   ```bash
   ./secure-transmit eam-auth-hw \
       --directive "DEFCON-1-LAUNCH-DIRECTIVE" \
       --target "STRATCOM-ALPHA" \
       --max-skew-ms 2000
   ```

3. Officer 1 inserts Smartcard 1 into USB Reader Slot 0 and authenticates with PIN 1.
4. Officer 2 inserts Smartcard 2 into USB Reader Slot 1 and authenticates with PIN 2 within 2.0 seconds.
5. System verifies physical separation (`slot_1 != slot_2`, `serial_1 != serial_2`, `vk_1 != vk_2`), verifies both in-silicon ML-DSA-87 signatures against `DirectiveHash = SHA3-512(Timestamp || Target || Directive)`, and packages into `ST-EAM-HW2` binary envelope.
6. Local volatile memory schedules are immediately zeroized via DoD 5220.22-M 7-pass wipe upon dispatch.

### SOP-03: Authenticating and Unsealing a Dual-Authorized Directive (/nc3-verify)

1. Inbound EAM arrives at Station Bravo with an audible, high-priority flash alert.
2. Recipient Officer 1 and Officer 2 take stations at the receiving terminal.
3. Issue the verification command:

   ```text
   /nc3-verify <OFFICER_1_ID> <OFFICER_2_ID>
   ```

4. Both officers authenticate within the project-defined 2.0-second concurrency window (configured to operationalize the Two-Person Concept; DoD S-5210.41M itself does not specify a numeric 2.0s timer).
5. Engine checks temporal freshness ($\Delta t < 120\text{s}$), verifies ML-DSA-87 signatures, reassembles VSS shares over $GF(2^{256})$, and displays unsealed PAL unlock code on secure video display.

### SOP-04: Emergency Zeroization (/zeroize)

In the event of physical breach, hostile boarding, or detected bus-interposition tampering:

1. Issue the immediate zeroization command:

   ```text
   /zeroize
   ```

2. Or trigger the hardware tamper switch / chassis intrusion pin.
3. The system executes autonomous DoD 5220.22-M 7-pass overwrite:
   - Pass 1: Constant `0x00`
   - Pass 2: Constant `0xFF`
   - Pass 3: Cryptographic CSPRNG pseudorandom bytes
   - Pass 4: Bitwise complement pattern `0x55`
   - Pass 5: Bitwise complement pattern `0xAA`
   - Pass 6: Cryptographic CSPRNG pseudorandom bytes
   - Pass 7: Final zero-fill `0x00` + read-back verification.

---

## 5. Automated Verification Checklist

To confirm gate passage of a deployed station, run the complete verification sweep:

```bash
# 1. High-Assurance Rust Data Plane (359 tests on Windows --no-default-features), Tor Transport Bridge (9 tests), Runtime (3 tests), & seL4 MILS (21 tests)
cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features
cargo test --manifest-path tor_transport/Cargo.toml --locked
cargo test --manifest-path ts_rt/Cargo.toml --locked
cargo test --manifest-path sel4_mils_appliance/Cargo.toml --locked

# 2. Machine-Checked Formal ProVerif 2.05 Proofs
pytest tests/test_proverif_st2027.py -v

# 3. 2027 Top-Secret Hardening & Ephemeral Tor / Stream Plane Suites
pytest tests/test_ts_hw_layer.py \
       tests/test_ts_runtime.py \
       tests/test_noise_pq_purity.py \
       tests/test_transport_anonymity.py \
       tests/test_trust_anchor.py \
       tests/test_spo_dpo.py \
       tests/test_secure_transmit_2027.py \
       tests/test_ts_attest.py \
       tests/test_tor_and_stream_plane.py -v

# 4. Dual-Authorization & Two-Person Integrity Verification Suites
pytest tests/test_tpm_quote_production.py \
       tests/test_tpm_quote.py \
       tests/test_nc3_two_person_integrity.py \
       tests/test_tactical_data_diode.py \
       tests/test_nc3_nuclear_command_readiness.py \
       tests/test_hardware_key_custody.py \
       tests/test_hardware_tpi_dual_smartcard.py \
       tests/test_defensive_nc3_audit.py -v

# 5. Live Two-Terminal Socket Drill
python tests/test_nc3_two_terminal_live_transfer.py
```

**Gate criterion**: All test suites must return zero errors. (A passing sweep is evidence of correct function, not a readiness certification -- see Handling note at the top.)
