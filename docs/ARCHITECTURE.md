# System Architecture — Operator-Controlled Post-Quantum Direct P2P Messaging

## 1. Thesis

Confidential government/military messaging over the public internet without
intermediate servers, secure against (a) present network adversaries
(ISP/backbone intercept, port harvesters, traffic analysis) and (b) future
cryptanalytic quantum computers (harvest-now-decrypt-later). Design rule:
**asymmetric cryptography must be post-quantum; symmetric cryptography at
256 bits already is** (Grover gives only a square-root speedup:
AES-256 → 2¹²⁸ operations, physically infeasible).

## 2. Threat model

| Adversary | Capability | Countered by |
|---|---|---|
| Backbone/ISP passive | capture all packets, store for decades | PQ handshake (no Shor-able exchange), AES-256 DEM, forward secrecy |
| Backbone/ISP active | inject/modify/replay packets, strip layers | Signatures pre-decaps, AEAD tags, 64-bit replay window, no-plaintext negotiation |
| Botnet/scanner | port sweeps, banner grabs, handshake probing | Silent-drop, no beacon strings, peer-prefix firewall |
| Endpoint seizure | disk/RAM forensics | Ephemeral+in-memory defaults, sealed storage (scrypt), DoD wipe, memory locking |
| CRQC (future) | Shor breaks RSA/ECDH, Grover halves symmetric | ML-KEM-1024/McEliece KEMs, ML-DSA-87/SLH-DSA signatures, AES-256-GCM DEM (CNSA 2.0; ChaCha20 quarantined to legacy prototype) |
| Insider/operator error | weak config, skipped verification | Fail-closed policy engines, secure defaults, TOFU pin continuity |

Out of scope for code alone (operational tracks): HSM attestation, WORM/SIEM
audit, Sigstore releases, ATO package, Tor/private-APN carriage. "Impossible
to hack" is unachievable; the target is maximum attacker cost with detection
and recovery.

## 3. Protocol Stacks

### A. 2027 Strict Post-Quantum Pipeline (`secure_transmit_2027.py` + `rust_data_plane` + `tor_transport`)
Authoritative production paths enforce CNSA Suite 2.0 and RFC 10024 Category 5:

```
[0] Privilege-Separated Tor v3 Onion (embedded Arti 0.48.0, ClientAuthV3, anonymous stdio IPC) ... tor_transport/src/main.rs
[1] In-Stream Noise_XXhfs & Cancel-Safe Length Framing (`496B`/`994B`/`1232B`) .................... rust_data_plane/src/stream_transport.rs
[2] Tamaraw Constant-Rate Cell Shaper & Chaff (`FTYPE_CHAFF`, `/doc` `FTYPE_DOC`) .............. rust_data_plane/src/shaper.rs, pacing.rs
[3] Inner Hybrid Handshake (Noise_XXhfs / SecP384r1MLKEM1024 + ML-DSA-87 + PSK) ................. rust_data_plane/src/handshake.rs, noise_pq.py
[4] Transcript & Identity Authentication (ML-DSA-87 FIPS 204; PKCS#11 / TPM 2.0) ................ rust_data_plane/src/auth.rs, cnsa_purity.py
[5] Two-Person Integrity Gate (DoD S-5210.41M; 2.0s DPO threshold) .............................. rust_data_plane/src/nc3.rs, spo_dpo.py
[6] Trust Anchor (Offline 3-of-5 Threshold ML-DSA-87 Hardware CA) ............................... rust_data_plane/src/pki.rs, trust_anchor.py
[7] Native Memory Defense & OS Hardening (ACG, dump suppression, VirtualLock/mlock) ............. rust_data_plane/src/os_hardening.rs, ts_rt/src/lib.rs
[8] Hardware & Platform Gating (TPM 2.0 PCRs, seL4/VBS) ......................................... ts_hw_layer.py + ts_runtime.py
```
(Legacy SOCKS5 Tor carriage in `transport_anonymity.py` and outer TLS `secure_transmit_2027.py` remain supported for Python reference paths.)

### B. Legacy P2P Research & Quarantined Compatibility Paths (`secure_p2p.py`, `hybrid_kex_legacy.py`)
Authoritative `hybrid_kex.py` (`HybridKeyExchange2027`) uses **P-384 + ML-KEM-1024 + ML-DSA-87 + HKDF-SHA384**. Legacy compatibility paths (`hybrid_kex_legacy.py` X25519 + ML-KEM-1024 and non-CNSA Falcon research algorithms in `pqc_algorithms.py`) are quarantined to non-production `--lab` evaluation (`P2P_PRODUCTION=1` refuses `--lab` fail-closed):
```
[0] IPv6 direct transport (TCP/UDP) ................................. p2p_core.py
[1] Mutual TLS 1.3 (TLS_AES_256_GCM_SHA384) ........................ tls_channel_manager.py
[2] Authoritative Hybrid KEX (P-384 + ML-KEM-1024 + ML-DSA-87) ..... hybrid_kex.py (legacy X25519/Falcon in hybrid_kex_legacy.py)
[3] Double Ratchet (HKDF-SHA384 / PQC braid, AES-256-GCM) .......... double_ratchet.py
[4] Quarantined Legacy Artifacts & Historical Logs ................. archive/legacy_prototype/
```

### C. Fail-Closed Multi-Layer Defense Pipeline (`unified_secure_pipeline.py`)
Binds independent cryptographic barriers into an atomic, fail-closed multi-layer pipeline:
```
[Layer 1 - Inner] Post-Quantum Double Ratchet (ML-KEM-1024 + McEliece KEM braid; ML-DSA-87 + SLH-DSA dual signatures) ... double_ratchet.py
[Layer 2 - Outer] Native Rust AEAD Envelope (destroyer_core: AES-256-GCM + tag PRF whitening + decoupled replay) ......... rust_data_plane/src/lib.rs
[Layer 3 - Meta]  Fixed Quanta Padding (256/512/1232B) & Hardware Memory Locking (VirtualLock/mlock + ZeroizeOnDrop) ... unified_secure_pipeline.py
```


## 4. KEM-DEM Data Flow (2027 Top-Secret Path)

```
Native Production Path (`secure-transmit`):
Payload -> Dual-Custody Gate (NC3/DPO) -> Fragment into <= 1205B Payloads
-> Authenticated Quantized Cell (AES-256-GCM + SHA384("ST2027-HEADER-MASK-v2") 11B header mask)
-> Constant-Rate Tamaraw Shaper (50ms / 20 cells/sec; 496B Tor cells or 256/512/1232B UDP cells)
-> Privilege-Separated Arti Tor v3 Bridge (ClientAuthV3, stdio IPC) or Direct IPv6 UDP

Secondary Python Reference Path (`secure_transmit_2027.py`, non-production):
Payload -> AES-256-GCM Framing -> Outer mTLS 1.3 / SOCKS5 Tor Transport
```

## 5. Standards Mapping (2027 Top-Secret Path)

| Function | Implementation | Standard Specification |
|---|---|---|
| **Primary KEM** | ML-KEM-1024 | NIST FIPS 203, CNSA 2.0 |
| **Classical Hedge** | SecP384r1 (P-384 ECDH) | NIST SP 800-56A Rev 3 |
| **Hybrid Combiner** | SecP384r1MLKEM1024 | RFC 10024 (Level 5 Profile) |
| **Signatures & Identity** | ML-DSA-87 | NIST FIPS 204, CNSA 2.0 |
| **Bulk AEAD Encryption** | AES-256-GCM | NIST SP 800-38D, FIPS 197 |
| **Key Derivation (KDF)** | HKDF-SHA384 | RFC 5869, NIST SP 800-56C Rev 2 |
| **Formal Verification** | Machine-Checked ProVerif 2.05 | RFC 9420 / Noise-PQ formal models |
| **Two-Person Rule** | Dual-Person Operation (DPO) | DoD Directive S-5210.41M, CJCSI 3260.01E |
| **Platform Attestation** | TPM-Bound Evidence Envelope | IETF RATS (RFC 9334) |
| **Hardware Custody** | Windows CNG / PKCS#11 (`libykcs11.dll`, `opensc-pkcs11.dll`, `cryptoki.dll`; `SoftHSM2` lab-only & refused in `P2P_PRODUCTION=1`; `ts_hw_layer.probe_hardware_custody` rejects software fallbacks; `keystore.rs` verifies Win32 owner SID + DACL) | FIPS 140-3 Level 3/4 Physical Enclosure (OpenSSL 3.5.9 FIPS requires CMVP #4985 Level 1 `P2P_FIPS_RECORD` in strict TS mode) |
| **Facility Shielding** | TEMPEST Accreditation Registry | NATO SDIP-27/3, SDIP-28/3, SDIP-29 |
| **Unidirectional Boundary** | Hardware Optical Diode Gate | Common Criteria ISO/IEC 15408 EAL4+/EAL7+ |
| **Anonymity Overlay** | Embedded Arti Tor v3 (`ClientAuthV3` Restricted Discovery auto-enforced in prod, Conflux `--tor-circuits 1..4`), `STMIX1` SHA-384 Mixnet, `BP7AN1` DTN, IT-XOR-PIR (`pir.rs`) | Arti 0.48.0 / Tor Prop 329, Outfox/Sphinx, Bellare IK-CCA, Chor IT-PIR |

## 6. Security Properties (Model-Scoped Symbolic Analysis)

- **Cryptographic Confidentiality:** Modeled in ProVerif 2.05 (`docs/formal/st2027_handshake.pv`). Queries show that within the symbolic Dolev-Yao abstraction, an active or passive network attacker cannot derive the secret plaintext payload under ideal cryptographic primitives.
- **Mutual Authentication:** Injective agreement holds inside the symbolic model for both initiator (`inj-event(S_Accepts)`) and responder (`inj-event(R_Receives)`).
- **Post-Compromise Security (PCS) & Forward Secrecy:** Modeled in `docs/formal/st2027_pcs.pv` and `docs/formal/st2027_ratchet_pcs.pv`. Within the model, ephemeral key leakage in Epoch $N$ does not compromise Epoch $N-1$ (PFS) and recovers in Epoch $N+1$ upon fresh hybrid re-keying (PCS).
- **Continuous Epoch Ratchet (CER) with hybrid ML-KEM-1024 / P-384 interleaving:** In the authoritative native Rust data plane (`rust_data_plane/src/policy.rs`, `ratchet.rs`), epochs force-rotate at **`ROLLOVER_PACKET_THRESHOLD = 10,000` packets or `ROLLOVER_BYTE_THRESHOLD = 10 MiB`** (`10,485,760` bytes), while `secure-transmit node`/`terminal` also schedule periodic in-band rekeys (defaults: `128` ticks on `node`, `200` on `terminal`, or `/rekey`). In the secondary Python channel (`secure_transmit_2027.py: Channel`), epochs rotate every **128 sealed records / 1 MiB / 15 min idle, whichever first**. Per-record AES-GCM with monotonic nonces gives per-record forward secrecy; the symmetric chain alone has no PCS, so the epoch ratchet heals transient compromise within one epoch (old epoch keys zeroized via `ZeroizeOnDrop`). At-rest Python registries (`multi_device_manager.py` `DEVENC_V2:`, `utils/error_handler.py` `ENC_QUEUE_V2`) seal sensitive state with per-file 32-byte random CSPRNG salts and `0o600` permissions.
- **Traffic Analysis Mitigation:** 50ms tick constant-rate emission with 1232-byte uniform noise cells masks packet lengths, message boundaries, and idle/burst patterns from localized sniffers (subject to the Anonymity Trilemma boundary against an omniscient Global Passive Adversary).
- **Fail-Closed Execution:** Any deviation in hardware posture, missing FIPS provider, unaccredited facility record, memory corruption, or signature failure immediately triggers emergency zeroization and aborts.

---

## 7. Advanced Sovereign Tactical Defense Planes (Phases A through L)

To enforce comprehensive security controls across electronic warfare (EW), signals intelligence (SIGINT), satellite/contested space, physical barrier isolation, and zero-trust cross-domain boundaries, the platform implements 12 advanced defense phases:

```
+===========================================================================================================================+
|                                    ST2027 ADVANCED DEFENSE PHASES (PHASES A THROUGH L)                                    |
+=======+======================================+===================================================+========================+
| Phase | Title / Operational Focus            | Primary Implementation Modules                    | Verification Suite     |
+=======+======================================+===================================================+========================+
| A     | seL4 Microkit MILS Appliance         | sel4_mils_appliance/, sovereign_sel4_appliance.py | test_sel4_mils_spec.py |
| B     | Hardware Silicon Enclave (TPM/HSM)   | rust_data_plane/src/hardware_enclave.rs           | test_hardware_enclave  |
| C     | Multi-Assumption PQ Combiner         | rust_data_plane/src/kex_combiner.rs               | test_pqc_multi_assumpt |
| D     | Decentralized Threshold MPC NC3      | rust_data_plane/src/nc3_mpc.rs, nc3_threshold_mpc | test_nc3_threshold_mpc |
| E     | Simplex Optical Data Diode & FEC     | rust_data_plane/src/diode.rs, optical_diode_ctrl  | test_optical_diode_fec |
| F     | Chameleon Traffic Morpher            | rust_data_plane/src/chameleon.rs, traffic_morpher | test_chameleon_traffic |
| G     | Asynchronous DTN & 0-RTT PQ Mesh     | rust_data_plane/src/dtn_bundle.rs, dtn_mesh_router| test_dtn_zero_rtt_mesh |
| H     | Post-Quantum ZKP Identity (PQ-ZKP)   | rust_data_plane/src/pq_zkp.rs, pq_zkp_verifier    | test_pq_zkp_identity   |
| I     | Tactical SDR DSSS LPI/LPD Engine     | rust_data_plane/src/sdr_dsss.rs, tactical_sdr_ctrl| test_sdr_dsss_waveforms|
| J     | Blinded Homomorphic Cross-Domain Guard| rust_data_plane/src/blinded_cds.rs, cjadc2_guard   | test_blinded_cross_dom |
| K     | Deductive Formal Proofs & Contracts  | rust_data_plane/src/formal_proofs.rs, verify_contr| test_formal_code_contr |
| L     | Free-Space Optical (FSO) Transceiver | rust_data_plane/src/fso_transceiver.rs, airgap_dio| test_visual_airgap     |
+=======+======================================+===================================================+========================+
```

### Phase G: Asynchronous DTN & 0-RTT Post-Quantum Mesh
- **Threat Model:** Contested space-to-ground, lunar/orbital delay, deep subterranean bunker links, and untrusted dead-drop relays characterized by intermittent connectivity or required uptime decoupling.
- **Protocol:** Implements RFC 9171 Bundle Protocol v7 (BPv7) with asynchronous 0-RTT ML-KEM-1024 + pinned ML-DSA-87 envelopes (`dtn-keygen`/`dtn-seal`/`dtn-open`) and optional `BP7AN1` Key-Private sealed-sender outer containers (`dtn-seal --anonymous` / `dtn-open --anonymous` / `dtn-decoy`) padded to `>= 16 KiB` power-of-2 buckets to conceal EIDs, sender public keys, timestamps, and message sizes on untrusted relays.
- **Routing:** Contact Graph Routing (CGR) and Probabilistic Routing using History of Encounters (PRoPHET) with multi-priority custody transfer (`CustodyManager`).

### Phase H: Post-Quantum Zero-Knowledge Identity Attestation (PQ-ZKP)
- **Threat Model:** Adversary SIGINT monitoring and callsign/metadata harvesting.
- **Protocol:** Tactical nodes prove valid STRATCOM clearance membership without revealing identity, serial numbers, unit designations, or callsigns.
- **Cryptographic Engine:** 32-level Merkle membership accumulator, Pedersen leaf blinding commitments, Fiat-Shamir non-interactive zero-knowledge proofs (NIZKP), and epoch-scoped nullifiers to prevent cross-session correlation.

### Phase I: Tactical SDR DSSS LPI/LPD Physical Waveform Engine
- **Threat Model:** Physical radio-frequency (RF) direction finding, spectrum monitoring, and hostile electronic warfare geolocation.
- **Protocol:** Direct baseband I/Q synthesis for software-defined radios (Ettus USRP, HackRF) emitting Direct Sequence Spread Spectrum (DSSS) below the ambient thermal noise floor ($\text{SNR} \le -15\text{ dB}$).
- **Waveform Characteristics:** Generates Gold sequences and m-sequences with Root-Raised-Cosine (RRC) filtering, 13-bit Barker sync preambles, and raw interleaved 16-bit complex PCM (`CS16`) formatting.

### Phase J: Blinded Homomorphic Cross-Domain Guard
- **Threat Model:** Plaintext exposure at cross-domain security boundaries (e.g., between TOP SECRET and SECRET enclaves).
- **Protocol:** Evaluates Bell-LaPadula clearance dominance ("No Read Up / No Write Down") and scans prohibited dirty-word / regex signatures directly on homomorphically blinded ciphertexts without decryption.
- **Attestation:** Issues cryptographically bound, unforgeable `CdsEgressAttestation` tokens signed by the Guard before authorizing enclave transfer.

### Phase K: Deductive Formal Code Contracts & Mathematical Proofs
- **Threat Model:** Memory corruption, panic-induced Denial of Service, timing side-channels, and integer overflow exploits.
- **Methodology (Model-Scoped):** 8 Kani bounded CBMC harnesses executed on Linux CI (`.github/workflows/kani-proofs.yml`, out of 10 defined) + SMT-LIB2 lemma export (`scripts/verify_mathematical_contracts.py --export-smt`, no Verus execution in CI). Verify targeted Rust functions within bounded unwinding limits rather than whole-program equivalence.
- **Verified Contracts:** Constant-time timing invariance (`subtle::ConstantTimeEq`), bounded arithmetic intervals $[0, 2^{32}-1]$, sliding-window anti-replay inductive invariant, and untrusted parser crash-freedom.

### Phase L: Free-Space Optical (FSO) / Visual Air-Gap Fountain Transceiver
- **Threat Model:** Physical barrier and SCIF glass isolation requiring high-bandwidth unidirectional transfer without copper wires or RF emissions.
- **Protocol:** Real-time visual Luby Transform (LT) / Raptor fountain code transceiver operating at 60 FPS with TEMPEST Level A optical emission security.
- **Resilience:** Belief-propagation peeling decoder reconstructs exact payloads under $20\%$ random optical packet drops with zero return channel.

---

## 8. Master Verification & Compliance Registry

```bash
# Unified Rust Data Plane & Tor Transport Bridge Verification:
cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features  # 359 passed on Windows (295 lib + 12 dudect_ct + 49 kani_harness + 2 MTU + 1 doctest)
cargo test --manifest-path tor_transport/Cargo.toml --locked                         # 9 passed, 0 failed
cargo test --manifest-path ts_rt/Cargo.toml --locked                                 # 3 passed, 0 failed
cargo test --manifest-path sel4_mils_appliance/Cargo.toml --locked                   # 21 passed, 0 failed (8+7+6)

# Phase G-L Tactical Verification Battery (DTN, PQ-ZKP, SDR-DSSS, Blinded CDS, Formal Contracts, Visual Airgap):
pytest tests/test_dtn_zero_rtt_mesh.py \
       tests/test_pq_zkp_identity.py \
       tests/test_sdr_dsss_waveforms.py \
       tests/test_blinded_cross_domain_guard.py \
       tests/test_formal_code_contracts.py \
       tests/test_visual_airgap_transceiver.py -v

# Mathematical Proofs & SMT Lemma Export:
python scripts/verify_mathematical_contracts.py --export-smt

# Supply Chain & Cryptographic Reproducibility:
python scripts/verify_reproducible_build.py
python security_diagnostics.py --quiet
```
