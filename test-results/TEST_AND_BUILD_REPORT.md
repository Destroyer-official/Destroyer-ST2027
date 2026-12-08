# Test and Build Verification Report

**Baseline Commit:** Current HEAD (`main` post-`2690597`, anti-simulation / fail-closed hardening pass)  
**Date:** 2026-12-08  
**Branch:** `main`  
**Host Environment:** Windows 11 AMD64, Python 3.15.2, Rust/Cargo toolchain

---

## 1. Test & Live Verification Summary (Post-Remediation)

| Test Suite / Command | Scope / Category | Exit Code | Result | Status |
|---|---|---|---|---|
| `cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features` | Pure-Rust Air-Gapped Data Plane (`295` lib + `12` `dudect_ct` + `49` `kani_harness` + `2` MTU + `1` doctest) | `0` | **359 passed**, 0 failed | PASS |
| `cargo test --manifest-path tor_transport/Cargo.toml --locked` | Privilege-Separated Embedded Arti Tor Bridge | `0` | **9 passed**, 0 failed | PASS |
| `cargo test --manifest-path ts_rt/Cargo.toml --locked` | Locked Volatile-Memory Runtime Core | `0` | **3 passed**, 0 failed | PASS |
| `cargo test --manifest-path sel4_mils_appliance/Cargo.toml --locked` | seL4 MILS Domains (`black` `8` + `crypto` `7` + `red` `6`) & `validate_mils.py --strict` | `0` | **21 passed**, 0 failed (`5/5` MILS checks PASS) | PASS |
| `python scripts/verify_reproducible_build.py` | Signed Supply-Chain / Merkle / SBOM Manifest Gate (`critical_modules.hashes` synced) | `0` | All 63 modules & SBOMs valid | PASS |
| `.\rust_data_plane\target\release\secure-transmit.exe production-check` | Release Binary (`--no-default-features`) POST, OS Hardening (`kernel32!WerSetFlags` + mitigations), HSM/TPM/Tor Readiness | `0` | `21/21` selftests, `no_lab_surfaces: true`, `os_hardening_dumps_suppressed: true`, `tpm2_present: true`, `tor_bridge_present: true`, `accredited_government_ato: false` | PASS |
| `.\rust_data_plane\target\release\secure-transmit.exe production-check --production --strict-hardware` | Strict Hardware Custody Preflight | `1` | Refused fail-closed: `pkcs11_token_present=false` (0 CCID tokens on workstation) | FAIL-CLOSED AS DESIGNED |
| `python verify_deployment.py` | Pre-Flight Deployment Advisory Gate (default host posture) | `0` | **101 PASS, 0 FAIL, 2 WARN**, 0 SKIP | PASS (2 absent HW warnings: 0 CCID readers, no `tpm2_nvread`) |
| `P2P_PRODUCTION=1 python verify_deployment.py --production` | Strict Production Deployment Gate | `1` | **101 PASS, 3 FAIL, 0 WARN**, 0 SKIP | FAIL-CLOSED AS DESIGNED (verified at `607b792`; absent CCID smartcards, `P2P_TEMPEST_REGISTRY`/`P2P_DIODE_REGISTRY`/HW-signed diode loop, `tpm2-tools`) |
| Targeted Pytest Regression Battery (`8` suites: `test_hardware_tpi_dual_smartcard.py`, `test_formal_code_contracts.py`, `test_pqc_multi_assumption_combiner.py`, `test_tor_and_stream_plane.py`, `test_cnsa2030_hardening.py`, `test_production_readiness_hardening.py`, `test_docs_truth_in_claims.py`, `test_tpm_quote_production.py`) | Dual-Smartcard TPI, `--pcrs` validation, `TripleSessionKeys.wipe()`, pure-Python `CoreNc3` safety gate, Formal Contracts, Multi-Assumption PQC, Tor/Tamaraw Stream, CNSA 2.0 phases, Production Gates, Docs Truth-in-Claims, TPM Quote | `0` | **132 passed**, 0 failed (`65.12s`) | PASS |
| Live Release Binary Production Verification (`real_prod_test.py`) | `keygen --production`, `F-01` plaintext `--auth-sk-file` refusal, compiled-out lab refusals, `DOCV2:` `doc-seal`/`doc-open`, live `kex-listen`/`kex-connect` + rogue peer refusal, `send-file --production` `P2P_TPM_NV_INDEX` gate, live `send-file`/`recv-file`, `node --transport stream --zero-footprint`, `dtn-open --production` & `mix-peel --production` + replay refusals | `0` | All software/network/cryptographic checks passed (`auth-tpm-seal` purged seed and exited `1`: `tpm2_createprimary: program not found`) | PASS |

---

## 2. Highlights & Honest Environment Caveats

- **Physical Hardware & Facility Gates (`verify_deployment.py --production`):** This development workstation has UEFI Secure Boot and Windows TBS TPM 2.0 present, but lacks physical USB CCID smartcard readers (`Found 0 CCID reader(s)`), `tpm2-tools` (`tpm2_createprimary`/`tpm2_nvread`), and operator-provisioned facility accreditation registries (`P2P_TEMPEST_REGISTRY`, `P2P_DIODE_REGISTRY`). Under default advisory mode `verify_deployment.py` reports **101 PASS, 0 FAIL, 2 WARN**; under `P2P_PRODUCTION=1` it intentionally reports **101 PASS, 3 FAIL** rather than bypassing physical hardware boundaries.
- **Earlier Baseline (`929ad68`, `2026-12-07`):** Included full 63-file sweep (`1008 passed, 6 skipped, 0 failed`) and live two-terminal `.onion` Tor drill (`tor_live_two_terminal_test.py`, `drops=0`). After `929ad68`, commits `366ed7b`, `c2a028b`, `37fd8a7`, and `607b792` added CNSA 2.0 2027–2031 phase enforcement, AES-256-GCM/SHA-384 upgrades, `cargo deny` gates, and Rust CLI/KEX Verify-Before-Decapsulate hardening verified in Section 1 above.
