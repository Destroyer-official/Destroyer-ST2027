# Test and Build Verification Report

**Baseline Commit:** `main` (`Baseline 2027.3`, 2027–2030+ Maximum-Assurance Upgrade: `BP7AN2`, `STMIX2`, `pir_byzantine`, `--strategic-mode`)  
**Date:** 2026-12-09  
**Branch:** `main`  
**Host Environment:** Windows 11 AMD64, Python 3.15.2, Rust/Cargo toolchain

---

## 1. Test & Live Verification Summary (`Baseline 2027.3`)

| Test Suite / Command | Scope / Category | Exit Code | Result | Status |
|---|---|---|---|---|
| `cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features --lib --tests` | Pure-Rust Air-Gapped Data Plane (`307` lib + `15` `dudect_ct` + `51` `kani_harness` + `2` MTU) | `0` | **375 passed**, 0 failed (`gf16_mul`, `HQC-256`, `ML-KEM-1024`, `ct_is_all_zeros`, `BP7AN2`, `STMIX2`, `pir_byzantine`) | PASS |
| `cargo test --manifest-path tor_transport/Cargo.toml --locked` | Privilege-Separated Embedded Arti Tor Bridge (incl. `--strategic-mode` single-circuit lock) | `0` | **11 passed**, 0 failed | PASS |
| `cargo clippy --locked --all-targets -- -D warnings` (all crates & feature sets) | `tor_transport`, `rust_data_plane` (`--no-default-features`, `--features python-ffi`, `--features lab-surfaces`), `ts_rt`, `sel4_mils_appliance` | `0` | **0 warnings, 0 errors** | PASS |
| Targeted Pytest Integration, ProVerif, Binary & Truth Suites (`tests/test_tor_and_stream_plane.py`, `tests/test_proverif_st2027.py`, `tests/test_rust_standalone_binary.py`, `tests/test_docs_truth_in_claims.py`) | Stream/Tor/DTN/Mixnet/PIR (incl. `BP7AN2` + OTP, 2-hop `STMIX2` DP epoch relay, 5-mirror Byzantine PIR with 1 corrupt + 1 offline, `--strategic-mode`), 3 ProVerif 2.05 proofs (`st2027_handshake.pv`, `st2027_pcs.pv`, `st2027_bp7an2_stmix2.pv`), standalone CLI & KaTeX/truth gates | `0` | **74 passed**, 0 failed (`140.11s`) | PASS |
| `cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features --test dudect_ct` | Statistical Side-Channel Timing (Welch's `t`-test, `|t| < 4.5`) | `0` | **15 passed**, 0 failed (`gf16_mul`: `\|t\|=1.6455`, `HQC-256`: `\|t\|=0.3492`, `ML-KEM-1024`: `\|t\|=0.7890`, `ct_is_all_zeros`: `\|t\|=0.8421`, leaky control: `\|t\|=7113.28`) | PASS |
| `python scripts/verify_reproducible_build.py` | Signed Supply-Chain / Merkle / SBOM Manifest Gate (`critical_modules.hashes` synced) | `0` | All 64 audited modules & CycloneDX/SPDX ML-DSA-87 SBOMs valid | PASS |
| Master Defense Assurance Audit (`python scripts/run_defense_audit.py`) | 10-Gate Suite (`cargo clippy`/`test`, `ts_rt`/MILS, CNSA 2.0 KATs, ProVerif 2.05 3/3 models, Replay/Nonce DoS, Signed Waivers, Reproducible Build/SBOM, Truth-in-Claims, CLI Self-Test, ML-DSA-87 Receipt) | `0` | **10/10 gates passed** (`81.45s`) | PASS |
| `cargo build --release` (`tor_transport` & `rust_data_plane --no-default-features`) | LTO Production Release Executables (`secure-transmit-tor.exe`, `secure-transmit.exe`) | `0` | Clean release build | PASS |

### Earlier Baseline Checkpoints Preserved (`Baseline 2027.2+`, `2026-12-08`)

| Test Suite / Command | Scope / Category | Exit Code | Result | Status |
|---|---|---|---|---|
| `cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features --lib --tests` | Pure-Rust Air-Gapped Data Plane (`295` lib + `12` `dudect_ct` + `49` `kani_harness` + `2` MTU) | `0` | **358 passed**, 0 failed | PASS |
| `cargo test --manifest-path tor_transport/Cargo.toml --locked` | Privilege-Separated Embedded Arti Tor Bridge | `0` | **9 passed**, 0 failed | PASS |
| `cargo test --manifest-path ts_rt/Cargo.toml --locked` | Locked Volatile-Memory Runtime Core | `0` | **3 passed**, 0 failed | PASS |
| `cargo test --manifest-path sel4_mils_appliance/Cargo.toml --locked` | seL4 MILS Domains (`black` `8` + `crypto` `7` + `red` `6`) & `validate_mils.py --strict` | `0` | **21 passed**, 0 failed (`5/5` MILS checks PASS) | PASS |
| `python scripts/verify_reproducible_build.py` | Signed Supply-Chain / Merkle / SBOM Manifest Gate (`critical_modules.hashes` synced) | `0` | All 63 modules & SBOMs valid | PASS |
| `.\rust_data_plane\target\release\secure-transmit.exe production-check` | Release Binary (`--no-default-features`) POST, OS Hardening (`kernel32!WerSetFlags` + mitigations), HSM/TPM/Tor Readiness | `0` | `21/21` selftests, `no_lab_surfaces: true`, `os_hardening_dumps_suppressed: true`, `tpm2_present: true`, `tor_bridge_present: true`, `accredited_government_ato: false` | PASS |
| `.\rust_data_plane\target\release\secure-transmit.exe production-check --production --strict-hardware` | Strict Hardware Custody Preflight | `1` | Refused fail-closed: `pkcs11_token_present=false` (0 CCID tokens on workstation) | FAIL-CLOSED AS DESIGNED |
| `python verify_deployment.py` | Pre-Flight Deployment Advisory Gate (default host posture) | `0` | **101 PASS, 0 FAIL, 2 WARN**, 0 SKIP | PASS (2 absent HW warnings: 0 CCID readers, no `tpm2_nvread`) |
| `P2P_PRODUCTION=1 python verify_deployment.py --production` | Strict Production Deployment Gate | `1` | **101 PASS, 3 FAIL, 0 WARN**, 0 SKIP | FAIL-CLOSED AS DESIGNED (absent CCID smartcards, `P2P_TEMPEST_REGISTRY`/`P2P_DIODE_REGISTRY`/HW-signed diode loop, `tpm2-tools`) |
| Targeted Pytest Security & Stream Suites (`4` suites: `test_tor_and_stream_plane.py`, `test_rust_standalone_binary.py`, `test_pq_zkp_identity.py`, `test_hardware_tpi_dual_smartcard.py`) | Stream Tamaraw-L=8, Embedded Tor Bridge & `/doc`, Standalone Native CLI, `CorePqZkp` Ristretto255 FFI & Dual-Smartcard TPI + CNSA 2.0 Regressions | `0` | **99 passed**, 0 failed (`105.36s`) | PASS |
| Master Defense Assurance Audit (`python scripts/run_defense_audit.py`) | 10-Gate Suite (`cargo clippy`/`test`, `ts_rt`/MILS, CNSA 2.0 KATs, ProVerif 2.05, Replay/Nonce DoS, Signed Waivers, Reproducible Build/SBOM, Truth-in-Claims, CLI Self-Test, ML-DSA-87 Receipt) | `0` | **10/10 gates passed** (`76.79s`) | PASS |
| Live Two-Terminal Stream (`192.168.31.182`) & Live Public Tor v3 Onion Service (`--tor`) Verification | `Noise_XXhfs` + `ML-DSA-87`, `Tamaraw-L=8` + `--poisson` pacing, signed `/rekey` Epoch `0->1`, SHA-384 `/doc` + NSA RTB dirty-word ingress block, NC3 gate, live Tor v3 `ClientAuthV3` rendezvous chat | `0` | **STREAM_TAMARAW=PASS \| PUBLIC_TOR_ONION=PASS** | PASS |
| Earlier `8`-Suite Pytest Regression Battery (`test_hardware_tpi_dual_smartcard.py`, `test_phase5_csrmc_ddil_operations.py`, `test_audit_confirmed_regressions.py`, `test_audit_forensic_remediations.py`, `test_remediated_63_findings.py`, `test_security_hardening_and_memory.py`, `test_production_readiness_hardening.py`, `test_docs_truth_in_claims.py`) | Dual-Smartcard TPI, DDIL decay prod gate, `secure_p2p_core` fail-closed degradation & hardening, TLS strict PQ groups, CNSA 2.0, Production Gates, Docs Truth-in-Claims | `0` | **116 passed**, 1 skipped (`legacy prototype twins not present in archive`), 0 failed (`29.04s`) | PASS |
| Live Release Binary Production Verification (`real_prod_test.py`) | `keygen --production`, `F-01` plaintext `--auth-sk-file` refusal, compiled-out lab refusals, `DOCV2:` `doc-seal`/`doc-open`, live `kex-listen`/`kex-connect` + rogue peer refusal, `send-file --production` `P2P_TPM_NV_INDEX` gate, live `send-file`/`recv-file`, `node --transport stream --zero-footprint`, `dtn-open --production` & `mix-peel --production` + replay refusals | `0` | All software/network/cryptographic checks passed (`auth-tpm-seal` purged seed and exited `1`: `tpm2_createprimary: program not found`) | PASS |

---

## 2. Highlights & Honest Environment Caveats

- **Physical Hardware & Facility Gates (`verify_deployment.py --production`):** This development workstation has UEFI Secure Boot and Windows TBS TPM 2.0 present, but lacks physical USB CCID smartcard readers (`Found 0 CCID reader(s)`), `tpm2-tools` (`tpm2_createprimary`/`tpm2_nvread`), and operator-provisioned facility accreditation registries (`P2P_TEMPEST_REGISTRY`, `P2P_DIODE_REGISTRY`). Under default advisory mode `verify_deployment.py` reports **101 PASS, 0 FAIL, 2 WARN**; under `P2P_PRODUCTION=1` it intentionally reports **101 PASS, 3 FAIL** rather than bypassing physical hardware boundaries.
- **Earlier Baseline (`929ad68`, `2026-12-07`):** Included full 63-file sweep (`1008 passed, 6 skipped, 0 failed`) and live two-terminal `.onion` Tor drill (`tor_live_two_terminal_test.py`, `drops=0`). After `929ad68`, commits `366ed7b`, `c2a028b`, `37fd8a7`, and `607b792` added CNSA 2.0 2027–2031 phase enforcement, AES-256-GCM/SHA-384 upgrades, `cargo deny` gates, and Rust CLI/KEX Verify-Before-Decapsulate hardening verified in Section 1 above.
