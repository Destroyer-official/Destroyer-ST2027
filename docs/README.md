# Sovereign Secure Communications Architecture — Documentation Index

```text
Document Identifier   : DOC-ST2027-INDEX-2027.2
Standard Practice     : Aligned with MIL-STD-961E Content Architecture & Format
Classification Marking: UNCLASSIFIED // DEFENSE TECHNICAL RECORD
Operational Baseline  : Baseline 2027.2 (Controlled Pre-Evaluation Baseline)
```

This directory contains the engineering specifications, operational doctrine, compliance targets, and formal verification proofs for the **2027 Sovereign Post-Quantum Defense Communications Engine**.

Every behavior stated in this documentation tree maps to verified source code (`file:line`). All claims maintain strict fidelity to engineering reality: **software gating logic is clearly delineated from physical hardware and facility accreditation requirements**.

---

## 1. Master Documentation Map

```
docs/
├── TECHNICAL_MANUAL_ST2027_TACTICAL_COMMUNICATIONS.md # Tactical Communications Technical Manual (TM-ST2027-2027.1)
├── NSS_HIGH_ASSURANCE_ARCHITECTURE_ST2027.md # National Security Systems Architecture Specification
├── ARCHITECTURE.md                          # Master system thesis, threat models, 2027 vs legacy stacks
├── RUST_CORE.md                             # Native Rust Core Architecture & Migration Specification
├── README.md                                # This document index & cross-reference guide
├── SYSTEM_SECURITY_DOCUMENTATION.md         # Master Engineering Record & Tier 0-7 Architecture (Vol A)
├── SYSTEM_SECURITY_DOCUMENTATION_VOL_C.md   # AST Mechanical Logic Flows & Parameter Catalog (Vol C)
├── security_audit_report.md                 # Defensive Security Audit & 63-Finding Remediation Matrix
├── SOVEREIGN_MILITARY_TRANSIT_SPEC_AND_PLAN.md # Master engineering specification & state machines
├── COMPETITOR_ANALYSIS_AND_SOVEREIGN_SUPERIORITY.md # Defense architecture comparative analysis vs Signal/CDS
├── PHASES_G_THROUGH_L_TACTICAL_DATA_PLANE_SPEC.md # Tactical Data Plane Technical Specification (Phases G–L)
├── SEL4_EAL6_PLUS_SOVEREIGN_APPLIANCE_SPEC.md # seL4 Microkit / MILS Sovereign Appliance Target Specification
├── ST2027_SPEC.md                           # Wire frame formats, drift-compensated pacing, Shannon entropy spec
├── ST2027_SPECIFICATION.md                  # Consolidated protocol baseline & cryptographic control specification
├── ST2027_HARDENING_ROADMAP.md              # Phased defensive hardening roadmap & control milestones
├── ST2027_MUTUAL_AUTH_HARDENING.md          # Mutual ML-DSA-87 / PKCS#11 / TPM identity binding specification
├── ST2027_RESEARCH_SOURCES_2026-09-30.md    # Academic research citations, RFCs, and literature survey
├── DEFENSE_HARDENING_MASTER_PLAN.md         # Strategic defense hardening roadmap & verification criteria
├── OPEN_INTERNET_HARDENING_PLAN.md          # Sovereign Direct IPv6 P2P Transport & Hardening Blueprint
├── ST2027_IMPLEMENTATION_PLAN.md            # Multi-phase engineering implementation & migration plan
├── RESTRUCTURE_PLAN.md                      # Codebase restructuring & legacy testbed quarantine plan
├── EVALUATION_DOSSIER.md                    # Formal defense evaluation dossier for accredited lab testing
├── CONOPS_TACTICAL_DEPLOYMENT.md            # Tactical concept of operations in DDIL environments
├── archive/                                 # Historical forensic audit reports & remediation records
├── audit/                                   # Machine-readable audit triage & finding closure ledgers
├── architecture/
│   └── TOR_EPHEMERAL_2027_PLAN.md           # As-built architecture: embedded Arti Tor v3 + Tamaraw 496B/994B shaper
├── FIPS_140_3_SECURITY_POLICY.md            # FIPS 140-3 Cryptographic Module Security Policy (CMSP target)
├── NIAP_COMMON_CRITERIA_SECURITY_TARGET.md  # NIAP NDcPP / Common Criteria EAL4+ Security Target (target)
├── KEY_CEREMONY.md                          # Offline 3-of-5 threshold ML-DSA-87 Hardware Root CA SOP
├── KEY_MANAGEMENT_PLAN_KMP.md               # End-to-end cryptographic key lifecycle plan
├── MILITARY_NC3_DEPLOYMENT_GUIDE.md         # Nuclear command & dual-custody (DoD S-5210.41M) manual
├── SOP.md                                   # Standard operating procedures, roles, checklists
├── deployment_hardening_guide.md            # Production host & operating system hardening guide
├── hw_tpm_hsm_setup.md                      # Hardware setup guide: TPM 2.0, CNG, PKCS#11 tokens
├── airgap_runbook.md                        # Air-gapped installation and zero-network operational manual
├── FIREWALL_IPV6.md                         # Kernel firewall and interface-binding runbook
├── incident_response.md                     # Post-compromise recovery and incident handling runbook
├── liboqs_pin.md                            # Native LibOQS DLL build hashes and pin provenance
├── formal/                                  # Machine-checked formal verification models
│   ├── README.md                            # Formal verification architecture & proof index
│   ├── HAKE_SECURITY_PROOF.md               # Computational reduction & security proof notes
│   ├── check.py / check.sh                  # ProVerif verification harness runners
│   ├── formal_verification_certificate.json # Signed formal verification attestation manifest
│   ├── formal_verification_certificate.json.sha512 # SHA-512 detached digest for formal manifest
│   ├── st2027_handshake.pv                  # ProVerif model: hybrid secrecy & mutual auth proof
│   ├── st2027_kex_auth.pv                   # ProVerif model: ML-DSA-87 + transcript binding
│   ├── st2027_pcs.pv                        # ProVerif model: post-compromise security (PCS) healing
│   ├── st2027_ratchet_pcs.pv                # ProVerif model: ratchet rekey & epoch isolation
│   ├── st2027_tor_rendezvous.pv             # ProVerif model: ClientAuthV3 Tor rendezvous + in-stream Noise_XXhfs
│   ├── nc3_dual_custody.pv                  # ProVerif model: DoD S-5210.41M dual custody TPI
│   └── handshake_model.pv                   # Structural baseline handshake model
└── modules/                                 # Per-module technical charters and line audits (27 modules)
    ├── ts_hw_layer.md                       # Pillar 1: Hardware & Physical Security (FIPS/TEMPEST/CNG)
    ├── ts_runtime.md                        # Pillar 2: OS & Execution Runtime (seL4/VBS/VirtualLock)
    ├── noise_pq.md                          # Pillar 3: Protocol & Post-Quantum Cryptography (CNSA 2.0)
    ├── transport_anonymity.md               # Pillar 4: Transport Anonymity & Cell Shaping (Tor/DPO)
    ├── trust_anchor.md                      # Pillar 5: Trust Anchor & Post-Quantum PKI (3-of-5 Root)
    ├── rust_data_plane.md                   # Native Rust standalone binary & Kani verification
    ├── p2p_core.md                          # Networking core: STUN, framing, sockets, IPv6
    ├── hybrid_kex.md                        # Hybrid key exchange mechanisms (SecP384r1MLKEM1024)
    ├── double_ratchet.md                    # Double Ratchet state machine and replay caches
    ├── pqc_algorithms.md                    # Post-quantum cryptographic primitives (FIPS 203/204/205)
    ├── tls_channel_manager.md               # TLS 1.3 mTLS channel management and hybrid ciphers
    ├── ca_services.md                       # Private CA services and certificate issuance
    ├── file_transfer.md                     # Encrypted chunked file transfer pipeline
    ├── audit_threat_supply.md               # Audit logging, threat detection, and SBOM tracking
    ├── memory_hsm.md                        # Secure memory management and HSM interfaces
    ├── entropy_sidechannel.md               # Hardware RNG, side-channel resistance, serialization
    ├── opsec_persistence.md                 # Anti-forensics, zeroization, and amnesia profiles
    ├── anonymity_decentral.md               # Decentralized anonymity overlays and cover traffic
    ├── critical_release.md                  # Dual-person integrity and critical command release
    ├── destroyer_node.md                    # High-level peer node orchestration and session lifecycle
    ├── hardware_trust.md                    # Hardware root of trust and TPM 2.0 PCR validation
    ├── root_files.md                        # Root directory utilities, CLI orchestrators, diagnostic tools
    ├── safety_numbers.md                    # Out-of-band identity verification and SHA3-512 fingerprints
    ├── secure_p2p.md                        # Secure P2P communication orchestration and negotiation
    ├── subsystems_core.md                   # Core cryptographic subsystems and serialization
    ├── subsystems_support.md                # Support subsystems, remote SIEM forwarders, health telemetry
    └── trust_policy.md                      # Zero-trust policy evaluation and attestation claims
```

---

## 2. Core 2027 Architecture: The 5 Strategic Pillars

The modern 2027 production target is orchestrated by [`secure_transmit_2027.py`](../secure_transmit_2027.py) across 5 fail-closed pillars:

| Pillar | Focus Area | Primary Source Files | Primary Specifications & Module Docs |
| --- | --- | --- | --- |
| **Pillar 1** | **Hardware & Physical Security** | [`ts_hw_layer.py`](../ts_hw_layer.py)<br>[`hw_readiness.py`](../hw_readiness.py)<br>[`cng_platform.py`](../cng_platform.py)<br>[`rust_data_plane/src/keystore.rs`](../rust_data_plane/src/keystore.rs)<br>[`rust_data_plane/src/tpm_nv.rs`](../rust_data_plane/src/tpm_nv.rs) | [modules/ts_hw_layer.md](modules/ts_hw_layer.md)<br>[FIPS_140_3_SECURITY_POLICY.md](FIPS_140_3_SECURITY_POLICY.md)<br>[hw_tpm_hsm_setup.md](hw_tpm_hsm_setup.md) |
| **Pillar 2** | **OS & Execution Runtime** | [`ts_runtime.py`](../ts_runtime.py)<br>[`ts_rt/src/lib.rs`](../ts_rt/src/lib.rs)<br>[`ts_attest.py`](../ts_attest.py)<br>[`rust_data_plane/src/os_hardening.rs`](../rust_data_plane/src/os_hardening.rs)<br>[`rust_data_plane/src/memory_guard.rs`](../rust_data_plane/src/memory_guard.rs) | [modules/ts_runtime.md](modules/ts_runtime.md)<br>[deployment_hardening_guide.md](deployment_hardening_guide.md)<br>[ARCHITECTURE.md §3-§6](ARCHITECTURE.md) |
| **Pillar 3** | **Cryptography & Protocol** | [`noise_pq.py`](../noise_pq.py)<br>[`cnsa_purity.py`](../cnsa_purity.py)<br>[`crypto_selftest.py`](../crypto_selftest.py)<br>[`rust_data_plane/src/handshake.rs`](../rust_data_plane/src/handshake.rs)<br>[`rust_data_plane/src/kex_auth.rs`](../rust_data_plane/src/kex_auth.rs)<br>[`rust_data_plane/src/ratchet.rs`](../rust_data_plane/src/ratchet.rs) | [modules/noise_pq.md](modules/noise_pq.md)<br>[formal/st2027_handshake.pv](formal/st2027_handshake.pv)<br>[formal/st2027_pcs.pv](formal/st2027_pcs.pv) |
| **Pillar 4** | **Network Anonymity & Shaping** | [`transport_anonymity.py`](../transport_anonymity.py)<br>[`spo_dpo.py`](../spo_dpo.py)<br>[`tor_transport/src/main.rs`](../tor_transport/src/main.rs)<br>[`rust_data_plane/src/shaper.rs`](../rust_data_plane/src/shaper.rs)<br>[`rust_data_plane/src/mixnet.rs`](../rust_data_plane/src/mixnet.rs)<br>[`rust_data_plane/src/pir.rs`](../rust_data_plane/src/pir.rs)<br>[`rust_data_plane/src/nc3.rs`](../rust_data_plane/src/nc3.rs)<br>[`rust_data_plane/src/nc3_mpc.rs`](../rust_data_plane/src/nc3_mpc.rs) | [modules/transport_anonymity.md](modules/transport_anonymity.md)<br>[MILITARY_NC3_DEPLOYMENT_GUIDE.md](MILITARY_NC3_DEPLOYMENT_GUIDE.md)<br>[CONOPS_TACTICAL_DEPLOYMENT.md](CONOPS_TACTICAL_DEPLOYMENT.md) |
| **Pillar 5** | **Trust Infrastructure & PKI** | [`trust_anchor.py`](../trust_anchor.py)<br>[`rust_data_plane/src/pki.rs`](../rust_data_plane/src/pki.rs) | [modules/trust_anchor.md](modules/trust_anchor.md)<br>[KEY_CEREMONY.md](KEY_CEREMONY.md)<br>[KEY_MANAGEMENT_PLAN_KMP.md](KEY_MANAGEMENT_PLAN_KMP.md) |

---

## 3. Operational Standards & Verification Traceability

### A. Automated Verification Gates

The codebase is validated by the automated verification battery: Python suites plus **359** pure-Rust `--no-default-features` tests on Windows (`295` lib + `12` `dudect_ct` + `49` `kani_harness` + `2` MTU + `1` doctest), **9** tests in `tor_transport`, **3** tests in `ts_rt`, and **21** tests in `sel4_mils_appliance`, plus `cargo deny check` across all 4 crates; 8 `#[kani::proof]` harnesses execute under CBMC in Linux CI via `kani-proofs.yml` (out of 10 `#[kani::proof]` functions defined across crate + tests):

```bash
# Execute the unified 2027 Top-Secret + Tor/stream test battery
pytest tests/test_ts_hw_layer.py tests/test_ts_runtime.py tests/test_secure_transmit_2027.py \
       tests/test_noise_pq_purity.py tests/test_proverif_st2027.py tests/test_spo_dpo.py \
       tests/test_transport_anonymity.py tests/test_trust_anchor.py tests/test_ts_attest.py \
       tests/test_tor_and_stream_plane.py tests/test_hw_readiness.py tests/test_runbooks_ps.py \
       tests/test_rust_standalone_binary.py tests/test_no_marketing_buzzwords_property.py \
       tests/test_no_emoji_property.py -v

# Execute the native Rust data-plane & Tor transport bridge test batteries
cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features
cargo test --manifest-path tor_transport/Cargo.toml --locked
```

### B. Machine-Checked Formal Proofs

Five protocol models executed by `docs/formal/check.sh --strict` / `check.py` (`st2027_handshake.pv`, `st2027_kex_auth.pv`, `st2027_pcs.pv`, `st2027_ratchet_pcs.pv`, `st2027_tor_rendezvous.pv`) plus `nc3_dual_custody.pv` cover Dolev-Yao secrecy, injective mutual authentication, Tor rendezvous identity binding, dual-custody authorization invariants, and Post-Compromise Security (PCS) healing across epoch ratchets (`tests/test_proverif_st2027.py`). Structural skeleton `handshake_model.pv` (3 queries) is kept for structural modeling only and is not CI-enforced via ProVerif.

---

## 4. Documentation Quality & Integrity Rules

All documentation in this repository complies with strict defense documentation standards:

1. **No Marketing Buzzwords:** Terms such as "military-grade" or "quantum-proof" must be accompanied by exact cryptographic specifications (e.g. NIST Level 5, 256-bit post-Grover security margin, FIPS 203 ML-KEM-1024).
2. **Honest Evaluation Boundary:** Target evaluation levels (such as FIPS 140-3 Level 4 or Common Criteria EAL4+) must explicitly disclose whether they are *design targets* or *lab-certified ratings*.
3. **Traceability:** Technical descriptions must cite exact source code files and functions.
