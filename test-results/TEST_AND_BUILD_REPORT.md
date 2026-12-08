# Test and Build Verification Report

**Baseline Commit:** `607b792` (CNSA 2.0 2027–2031+ Hardening, Universal `--production` Dispatch & Verify-Before-Decapsulate Verification)  
**Date:** 2026-12-08  
**Branch:** `main`  
**Host Environment:** Windows 11 AMD64, Python 3.15.2, Rust/Cargo toolchain

---

## 1. Test & Live Verification Summary (Verified at `607b792`)

| Test Suite / Command | Scope / Category | Exit Code | Result | Status |
|---|---|---|---|---|
| `cargo test --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features` | Pure-Rust Air-Gapped Data Plane (`295` lib + `12` `dudect_ct` + `49` `kani_harness` + `2` MTU + `1` doctest) | `0` | **359 passed**, 0 failed | PASS |
| `cargo test --manifest-path tor_transport/Cargo.toml --locked` | Privilege-Separated Embedded Arti Tor Bridge | `0` | **9 passed**, 0 failed | PASS |
| `cargo test --manifest-path ts_rt/Cargo.toml --locked` | Locked Volatile-Memory Runtime Core | `0` | **3 passed**, 0 failed | PASS |
| `cargo test --manifest-path sel4_mils_appliance/Cargo.toml --locked` | seL4 MILS Domains (`black` `8` + `crypto` `7` + `red` `6`) | `0` | **21 passed**, 0 failed | PASS |
| `python scripts/verify_reproducible_build.py` | Signed Supply-Chain / Merkle / SBOM Manifest Gate (`critical_modules.hashes` synced) | `0` | All 63 modules & SBOMs valid | PASS |
| `.\rust_data_plane\target\release\secure-transmit.exe production-check` | Release Binary (`--no-default-features`) POST, OS Hardening, HSM/TPM/Tor Readiness | `0` | `21/21` selftests, `no_lab_surfaces: true`, `dumps_suppressed: true`, `tpm2_present: true`, `pkcs11_token_present: false`, `accredited_government_ato: false` | PASS (Advises SoftHSM2 refused in prod) |
| `.\rust_data_plane\target\release\secure-transmit.exe production-check --production --strict-hardware` | Strict Hardware Custody Preflight | `1` | Refused fail-closed: `pkcs11_token_present=false` (0 CCID tokens on workstation) | FAIL-CLOSED AS DESIGNED |
| `python verify_deployment.py` | Pre-Flight Deployment Advisory Gate (default host posture) | `0` | **101 PASS, 0 FAIL, 2 WARN**, 0 SKIP | PASS (2 absent HW warnings: 0 CCID readers, no `tpm2_nvread`) |
| `P2P_PRODUCTION=1 python verify_deployment.py --production` | Strict Production Deployment Gate | `1` | **101 PASS, 3 FAIL, 0 WARN**, 0 SKIP | FAIL-CLOSED AS DESIGNED (absent CCID smartcards, absent `P2P_TEMPEST_REGISTRY`/`P2P_DIODE_REGISTRY`/HW-signed diode loop, absent `tpm2-tools`) |
| Targeted Pytest Regression Battery (`test_cnsa2030_hardening.py`, `test_hardware_tpi_dual_smartcard.py`, `test_tor_and_stream_plane.py`, `test_production_readiness_hardening.py`) | CNSA 2.0 2027–2031 phases, Dual-Smartcard TPI & `--production` CLI dispatch, Tor/Tamaraw Stream, Production Gates | `0` | **78 passed**, 0 failed (`56.39s`) | PASS |
| Live Release Binary Production Verification (`real_prod_test.py`) | `keygen --production`, `F-01` plaintext `--auth-sk-file` refusal, compiled-out lab refusals, `DOCV2:` `doc-seal`/`doc-open`, live `kex-listen`/`kex-connect` + rogue peer refusal, `send-file --production` `P2P_TPM_NV_INDEX` gate, live `send-file`/`recv-file`, `node --transport stream --zero-footprint`, `dtn-open --production` & `mix-peel --production` + replay refusals | `0` | All software/network/cryptographic checks passed (`auth-tpm-seal` purged seed and exited `1`: `tpm2_createprimary: program not found`) | PASS |

---

## 2. Highlights & Honest Environment Caveats

- **Physical Hardware & Facility Gates (`verify_deployment.py --production`):** This development workstation has UEFI Secure Boot and Windows TBS TPM 2.0 present, but lacks physical USB CCID smartcard readers (`Found 0 CCID reader(s)`), `tpm2-tools` (`tpm2_createprimary`/`tpm2_nvread`), and operator-provisioned facility accreditation registries (`P2P_TEMPEST_REGISTRY`, `P2P_DIODE_REGISTRY`). Under default advisory mode `verify_deployment.py` reports **101 PASS, 0 FAIL, 2 WARN**; under `P2P_PRODUCTION=1` it intentionally reports **101 PASS, 3 FAIL** rather than bypassing physical hardware boundaries.
- **Earlier Baseline (`929ad68`, `2026-12-07`):** Included full 63-file sweep (`1008 passed, 6 skipped, 0 failed`) and live two-terminal `.onion` Tor drill (`tor_live_two_terminal_test.py`, `drops=0`). After `929ad68`, commits `366ed7b`, `c2a028b`, `37fd8a7`, and `607b792` added CNSA 2.0 2027–2031 phase enforcement, AES-256-GCM/SHA-384 upgrades, `cargo deny` gates, and Rust CLI/KEX Verify-Before-Decapsulate hardening verified in Section 1 above.
