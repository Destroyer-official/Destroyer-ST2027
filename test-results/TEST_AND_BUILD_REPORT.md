# Test and Build Verification Report

**Baseline Commit:** `929ad68` (Post-Hardening Release Verification)  
**Date:** 2026-12-07  
**Branch:** `main`  
**Host Environment:** Windows 11 AMD64, Python 3.15.2, Rust/Cargo toolchain

---

## 1. Test & Live Verification Summary (Verified at `929ad68`)

| Test Suite / Command | Scope / Category | Exit Code | Result | Status |
|---|---|---|---|---|
| `cargo test --manifest-path rust_data_plane/Cargo.toml --lib --tests --quiet` | Native Rust Data Plane (default features: 293 + 12 + 49 + 2) | `0` | 356 passed, 0 failed | PASS |
| `cargo test --manifest-path rust_data_plane/Cargo.toml --no-default-features --quiet` | Pure-Rust Air-Gapped Data Plane (+1 doctest) | `0` | 357 passed, 0 failed (`293+12+49+2+1`) | PASS |
| `cargo test --manifest-path tor_transport/Cargo.toml --quiet` | Privilege-Separated Embedded Arti Tor Bridge | `0` | 9 passed, 0 failed | PASS |
| `.\rust_data_plane\target\release\secure-transmit.exe production-check` | Release Binary POST, OS Hardening, HSM/TPM/Tor Readiness | `0` | `crypto_selftest: true`, `no_lab_surfaces: true`, `accredited_government_ato: false` | PASS |
| `python verify_deployment.py` | Pre-Flight Deployment Advisory Gate | `0` | 101 PASS, 0 FAIL, 2 WARN | PASS (2 absent HW warnings: 0 CCID readers, no `tpm2_nvread`) |
| `pytest` (63-file security sweep, `--basetemp=D:\tmp\pytest_final`) | Python Crypto, NC3, TS Layer, DTN, Tor, Reproducible Build & Doc Gates (`tests/test_ts_attest.py` excluded: host has UEFI Secure Boot on) | `0` | 1008 passed, 6 skipped, 0 failed (`402.21s`) | PASS |
| `tor_live_two_terminal_test.py` | Live Two-Terminal Tor `.onion` (`ClientAuthV3`, impostor refusal, chat, `/doc` + `/rekey`, RTB spillage, NC3 safety gate, 10 misconfig checks) | `0` | All phases passed (`drops=0` across `/doc` + `/rekey` epochs 0->2) | PASS |

---

## 2. Highlights & Honest Environment Caveats

- **Physical Hardware Warnings (`verify_deployment.py`):** This development workstation has UEFI Secure Boot and TBS TPM 2.0 present, but lacks physical USB CCID smartcard readers (`Found 0 CCID reader(s)`) and `tpm2_nvread` (`tpm2-tools`). Consequently, `verify_deployment.py` reports **101 PASS, 0 FAIL, 2 WARN** rather than claiming full physical hardware accreditation.
- **Test Skips (`6` across 63 files):** `2` in `tests/test_fullreview_critical_remediations.py:563` (symlink creation privilege on Windows) and `4` in legacy prototype checks (`test_nc3_cnsa_cipher.py:72`, `test_pasted_audit_p0_remediations.py:172`, `test_phase5_csrmc_ddil_operations.py:435`, `test_production_tier6_csprng_and_storage_audit.py:150` — optional historical twin files not present in archive).

---

## 3. Historical Baseline Note (`RUN-20261104-01`)

An earlier `2026-11-04` snapshot (`audit/2026-11-04`: `186` Rust tests, `92 PASS` in `verify_deployment.py`, pre-refresh Gate 7.1 `main.rs` drift) was superseded by the hardened `929ad68` baseline documented above.
