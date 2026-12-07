# Secure Transmit 2027 (ST2027) — High-Assurance Specification & Implementation Plan
## High-Assurance Information Exchange Architecture for Isolated & Tactical Operations

**Author:** ST2027 Research & Engineering Working Group  
**Target Standard:** NSA CNSA Suite 2.0 (January 1, 2027 NSS Procurement Gate)  
**Security Baseline:** NIST FIPS 203 (ML-KEM-1024), NIST FIPS 204 (ML-DSA-87), IETF RFC 10024, seL4 Microkernel Gating (hardware where deployed, signed waiver otherwise)  
**Document Revision:** 2.1 (As-Built Reconciled Baseline — Pre-Evaluation, Not Lab-Certified / No ATO)

---

## 1. Executive Defense Summary: Why Consumer Messengers Fail in Military Theaters

Consumer end-to-end encrypted (E2EE) messaging systems such as **Signal** and **WhatsApp** were engineered for commercial smartphones, consumer battery life, and public cellular networks. In a state-level electronic warfare (EW) and signals intelligence (SIGINT) combat theater, commercial design trade-offs introduce existential failure modes:

```
+========================================================================================================+
|                       COMMERCIAL MESSAGING COMPARISON vs. ST2027 HIGH-ASSURANCE PROTOCOL                              |
+========================================================================================================+
| 1. Centralized Cloud Infrastructure:                                                                  |
|    - Civilian: Relies on Amazon AWS, Microsoft Azure, or Meta servers. Single point of kinetic/cyber   |
|      failure; vulnerable to national-level IP blocking, server seizures, and lawful intercept.        |
|    - ST2027: Zero central servers. Pure point-to-point (P2P), tactical radio links, dark     |
|      fiber, or decentralized Tor v3 onion services.                                                   |
+--------------------------------------------------------------------------------------------------------+
| 2. Identity & Subscriber Metadata (E.164 Phone Numbers):                                              |
|    - Civilian: Mandatory phone numbers / SMS activation. Vulnerable to SS7 telecom interception,       |
|      IMSI catchers, base station spoofing, and carrier subscriber records.                            |
|    - ST2027: Zero phone numbers, zero user accounts. Identities are non-exportable hardware-  |
|      bound ML-DSA-87 cryptographic tokens sealed in TPM 2.0 silicon.                                  |
+--------------------------------------------------------------------------------------------------------+
| 3. Traffic Analysis & Flow Correlation (The SIGINT Threat):                                           |
|    - Civilian: Variable packet sizes and transmission bursts correlate directly with human typing and  |
|      message timing. A Global Passive Adversary (GPA) watching internet exchanges identifies who is    |
|      communicating with whom without breaking encryption.                                             |
|    - ST2027: Constant-rate 50.0 ms (20 Hz) clock emitting uniform 1232-byte UDP / 496-byte Tor cells.    |
|      Statistical masking against local observers (GPA anonymity bounds disclosed).                       |
+--------------------------------------------------------------------------------------------------------+
| 4. Endpoint Platform Seizure & Mobile OS Forensics:                                                   |
|    - Civilian: Keys stored in iOS/Android software keystores; vulnerable to forensic kits (Cellebrite,  |
|      GrayKey, Pegasus) and cold-boot physical RAM dumps.                                              |
|    - ST2027: OS-level non-pageable memory locking (VirtualLock/mlock), TPM PCR state drift   |
|      sealing, active anti-DMA bus scanning, and multi-trigger volatile zeroization.                   |
+--------------------------------------------------------------------------------------------------------+
| 5. Single-Operator Coercion:                                                                          |
|    - Civilian: Any individual who unlocks the handset can transmit unauthorized messages.             |
|    - ST2027: Dual-Person Authorization (DPA / Two-Person Rule) requiring cryptographic      |
|      co-signing with two independent physical ML-DSA-87 tokens before transmission.                   |
+--------------------------------------------------------------------------------------------------------+
| 6. Bi-Directional Network Infiltration:                                                               |
|    - Civilian: Bi-directional TCP/IP requiring the receiver to acknowledge packets, allowing reverse   |
|      penetration into secure enclaves.                                                                |
|    - ST2027: Hardware Simplex Optical Data Diode support. Photons physically travel in only  |
|      one direction; Forward Error Correction (FEC) allows reliable transfer with zero return signal.  |
+========================================================================================================+
```

---

## 2. Theoretical Grounding & Academic Citations (2024–2026 Research)

The ST2027 architecture is directly derived from peer-reviewed cryptographic and systems research:

1. **NIST FIPS 203 (August 2024):** *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*. Mandates ML-KEM-1024 for NIST Category 5 security (~256-bit classical equivalent / AES-256 post-Grover security floor).
2. **NIST FIPS 204 (August 2024):** *Module-Lattice-Based Digital Signature Standard (ML-DSA)*. Mandates ML-DSA-87 for Category 5 digital signatures.
3. **IETF RFC 10024 (August 2026, Standards Track):** *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*. Standardizes the `SecP384r1MLKEM1024` hybrid group (codepoint `0x11ED`), providing dual-PRF security where the session key is secure if *either* the elliptic-curve discrete logarithm or the Module-LWE lattice problem remains unbroken.
4. **Signal SPQR / Sparse Post-Quantum Ratchet (October 2025):** Introduces the triple ratchet with ML-KEM braid and Reed-Solomon erasure coding. ST2027 incorporates SPQR principles into the Continuous Epoch Ratchet (CER) for long-duration bulk transfers.
5. **KEM-Based Noise / PQNoise (Angel et al., ACM CCS 2022):** Formalizes KEM-based Noise handshakes. ST2027 implements `Noise_XXhfs_P384_MLKEM1024_MLDSA87_AES256GCM_SHA384` with verify-before-decaps ordering.
6. **IETF RFC 6479 & WireGuard §5.4.4:** Strict decoupling of read-only sequence window checks from post-authentication state updates, neutralizing high-sequence replay denial-of-service exploits.
7. **Simplex Optical Data Diodes & NORM (IETF RFC 5740):** Negative-acknowledgement oriented reliable multicast and forward error correction (FEC) over unidirectional physical links.

---

## 3. The 5 Strategic Defense Pillars: Architectural Specification

```
+========================================================================================================+
|                             SECURE TRANSMIT 2027 ARCHITECTURE                               |
+========================================================================================================+
|  [PILLAR 5] TRUST INFRASTRUCTURE & DUAL-PERSON AUTHORIZATION                                          |
|    - ML-DSA-87 3-of-5 Threshold PKI (`pki.rs`, `trust_anchor.py`) + Lab Ceremony Harness             |
|    - Cryptographic Dual-Person Authorization (DPA co-signing, `nc3.rs`/`nc3_mpc.rs` `FROST_P384_V2`)  |
|    - Fail-Closed Certificate Revocation Lists (CRL) with monotonic epoch stamps                        |
+--------------------------------------------------------------------------------------------------------+
|  [PILLAR 4] ZERO-METADATA TRAFFIC INVARIANCE & TACTICAL TRANSPORT                                      |
|    - 50.0 ms (20 Hz) Paced Transmission Clock & Memoryless Poisson Camouflage (`pacing.rs`, `shaper.rs`)|
|    - Uniform 1232B UDP / 496B Tor Quantized Cells (1280B IPv6 MTU / 498B Tor Cell Alignment)           |
|    - Continuous Indistinguishable Synthetic Cover/Chaff Cells (`0xFF` Type)                            |
|    - Tag-Derived Header Masking (`SHA384("ST2027-HEADER-MASK-v2")`, zero cleartext magic headers)     |
|    - Dual Transport: Direct Tactical UDP/IPv6 | Privilege-Separated Arti Tor v3 (`ClientAuthV3`)     |
+--------------------------------------------------------------------------------------------------------+
|  [PILLAR 3] CNSA SUITE 2.0 CRYPTOGRAPHIC CORE & HANDSHAKE                                              |
|    - `Noise_XXhfs_P384_MLKEM1024_MLDSA87_AES256GCM_SHA384` (P-384 + ML-KEM-1024 + ML-DSA-87)           |
|    - Message 1 Wire Privacy: 1665B Ephemeral-Only (Zero Client Identity Material Exposed)              |
|    - Verify-Before-Decaps: Digital Signatures Authenticated PRIOR to KEM Decapsulation                 |
|    - RFC 10024 Dual-PRF Combiner: `HKDF-SHA384(PSK?, hybrid_ss, auth_binding)`                         |
|    - Continuous Epoch Ratchet (CER): Native Rollover at `10,000` packets or `10 MiB`                   |
+--------------------------------------------------------------------------------------------------------+
|  [PILLAR 2] STANDALONE NATIVE DATA PLANE ("THE IRON CORE")                                             |
|    - Pure Rust Binary (`rust_data_plane/src/main.rs` + `tor_transport`, zero Python in data path)      |
|    - Atomic 328-byte HMAC-SHA384 Monotonic State (`STSTATE3`) with OS File Locking                     |
|    - Zeroized Memory Pages (`VirtualLock` / `mlock` + `ZeroizeOnDrop` with compiler fences)            |
|    - Branchless Constant-Time Primitives (`subtle`, `ct_eq_slice`, Win32 Owner SID + DACL `keystore.rs`)|
|    - RFC 6479 Decoupled 1024-Packet Anti-Replay Sliding Window Bitmap                                  |
+--------------------------------------------------------------------------------------------------------+
|  [PILLAR 1] HARDWARE CUSTODY & PHYSICAL AIR-GAP ISOLATION                                              |
|    - Hardware TPM 2.0 PCR Sealing + NV Counter `0x01800001` via Win32 CNG / `tpm2-tools` & PKCS#11 HSM |
|    - Physical Simplex Optical Data Diode Support (Cauchy-RS FEC, Zero Return Wire)                     |
|    - Anti-DMA Bus Scan & `ts_hw_layer.probe_hardware_custody()` software-fallback rejection            |
|    - FIPS 140-3 Module Enforcement: OpenSSL C API Verification (`OSSL_PROVIDER_available` + CMVP doc)  |
+========================================================================================================+
```

---

## 4. As-Built Implementation Architecture (Phases 1–5 Completed)

All five engineering phases are implemented in the native Rust data plane (`rust_data_plane/`) and privilege-separated Tor bridge (`tor_transport/`):

### Phase 1: Native "Iron Core" Consolidation (Python Removed from Transit Path)
* **Pure-Rust Production Binaries:** `rust_data_plane` compiles `--no-default-features` with pure-Rust `ml-kem`, `ml-dsa`, `p384`, and `aes-gcm` crates (never linking `liboqs` in Rust), alongside OS dump/ACG/`PR_SET_NO_NEW_PRIVS` hardening and Win32 owner-SID ACL verification (`keystore.rs`).
* **Embedded Handshake & Tor Bridge:** `Noise_XXhfs` (`handshake.rs`), threshold PKI (`pki.rs`), and embedded Arti Tor v3 (`tor_transport/src/main.rs` with `ClientAuthV3` Restricted Discovery auto-enforced in production) run entirely outside Python.
* **Verified Execution:** `cargo clippy -- -D warnings`, `cargo test --locked --no-default-features` (**358** Windows / **357** Linux tests), and `cargo test --manifest-path tor_transport/Cargo.toml` (**9** tests).

### Phase 2: Unidirectional Simplex Optical Diode Engine
* Implemented Cauchy-Reed-Solomon Forward Error Correction over `GF(2^8)` (`K=8, M=4`) in `rust_data_plane/src/fec.rs` and `diode.rs` with `diode-send` / `diode-recv` CLI subcommands, SHA-384 manifests, pre-signature sender pinning, and ML-DSA-87 signatures.

### Phase 3: Traffic Analysis Mitigation (Constant-Rate & Tamaraw Shaper)
* Implemented monotonic-clock cell emitters (`pacing.rs`, `shaper.rs`) enforcing `1232B` UDP / `496B` Tor cells, `FTYPE_CHAFF` cover cells, tag-derived header masking (`SHA384("ST2027-HEADER-MASK-v2")`), `--poisson` pacing, `--tor-circuits 1..=4`, `STMIX1` (`MixReplayCache` SHA-384), and IT-XOR-PIR (`pir.rs`).

### Phase 4: Hardware Custody & Platform Attestation
* Implemented TPM 2.0 sealing (`hardware_enclave.rs`, `tpm_nv.rs` counter `0x01800001`), RATS-aligned attestation (`ts_attest.py`, `attest.rs` without TOFU), IOMMU/DMA protection probes (`ts_hw_layer.py`), and rejection of bare DLL / software-fallback custody markers.

### Phase 5: Dual-Person Authorization & Threshold MPC NC3
* Implemented split-knowledge smartcard authorization (`eam-auth-hw`, `eam-verify-hw`), `spo_dpo.py`, `nc3_mpc.rs` / `nc3_threshold_mpc.py` (`FROST_P384_V2` & `NC3-CEREMONY-COMMIT-CERT-V3` pinned silo keys), and isolated NC3 creation/verification challenge replay sets (`nc3_nuclear_command.py`).

---

## 5. Machine-Checked Assurance Matrix

| Assurance Gate | Governing Tool | Verification Standard | Automated Test Target |
| :--- | :--- | :--- | :--- |
| **Protocol Logic Secrecy** | ProVerif 2.05 | Dolev-Yao Active Network Attacker (model-scoped) | `tests/test_proverif_st2027.py`, `docs/formal/check.sh --strict` |
| **Injective Mutual Agreement** | ProVerif 2.05 | Replay, MITM, Impersonation Proofs | `tests/test_proverif_st2027.py` |
| **Memory & Slice Safety** | Kani / CBMC | Bounded Model Checking (`8` CI harnesses + `10` defined; `10` property doubles) | `.github/workflows/kani-proofs.yml` |
| **Anti-Replay Invariance** | Rust `AntiReplayWindow` | RFC 6479 Decoupled Read-Only 1024-Packet Window | `tests/test_exploit_regressions.py` |
| **Nonce Uniqueness** | `STSTATE3` Atomic State | NIST SP 800-38D Exclusive OS Lock (328B) | `tests/test_rust_standalone_binary.py` |
| **Cryptographic Purity** | CNSA 2.0 Scanner | NIST FIPS 203 / 204 Only | `crypto_selftest.py`, `cnsa_purity.py` |
| **Supply Chain Integrity** | SLSA-Aligned Manifest | SHA-512 & SHA3-512 Merkle Roots + ML-DSA-87 Receipts + Ed25519 DLL Pins | `scripts/verify_reproducible_build.py` |

---

## 6. Conclusion: Commercial Messaging vs. High-Assurance Protocol

Consumer chat applications are fundamentally optimized for ease of use, app store distribution, and smartphone battery efficiency. 

**ST2027 is engineered for a completely different mission:** protecting extra-confidential national security communications across hostile, contested, and signals-intelligence-dense battlefields. By executing this plan, ST2027 establishes a mathematically verifiable, hardware-anchored, zero-metadata transmission standard that no commercial consumer messenger can match.