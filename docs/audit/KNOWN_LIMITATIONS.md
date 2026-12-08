# Known Technical Limitations & Operational Boundaries

**Audit Run ID:** `RUN-20261025-01`
**Date:** 2026-10-25
**Protocol:** Production Engineering and Forensic Verification v4.0
**Project:** Destroyer-ST2027

---

## 1. Cryptographic & Physical Boundaries

1. **Physical Side-Channel Resistance:**
   Software constant-time routines and randomized timing jitter contexts provide remote network timing mitigation. They cannot prevent physical side-channel leakage (power analysis, electromagnetic emanations, acoustic analysis, cache-timing attacks) without certified physical hardware boundaries (FIPS 140-3 Level 3/4 enclosures, TEMPEST SDIP-27 shielding).

2. **Statutory Authority to Operate (ATO):**
   Technical evaluation receipts (`compliance_reports/defense_master_audit_receipt.json`) and OSCAL documentation are technical compliance evidence, not statutory government accreditations. Live defense deployment requires formal laboratory evaluation (NIST CMVP FIPS 140-3, NIAP NDcPP) and a signed ATO from a designated Authorizing Official.

---

## 2. Infrastructure & Deployment Dependencies

1. **Air-Gapped Hardware Attestation Provisioning:**
   TPM 2.0 quote verification in air-gapped networks requires that vendor intermediate and root CA certificates be pre-provisioned into `certs/ek_roots/` or pointed to via `P2P_TPM_EK_DIR`. Similarly, AMD SEV-SNP and ARM TrustZone require local VCEK / device key certificates. Unprovisioned field nodes will fail closed.

2. **Quarantine of Non-Standardized KEM Candidates (HQC-256):**
   Primary operations strictly mandate pure ML-KEM-1024 conforming to CNSA Suite 2.0 and NIST FIPS 203. Non-standardized Round-4 candidate algorithms (such as HQC-256, historically associated with CVE-2024-54137 decapsulation timing variations) are permanently quarantined and disabled by default. Production deployments rely solely on FIPS 203 ML-KEM-1024 and FIPS 204 ML-DSA-87, eliminating reliance on candidate-round decapsulation paths.

3. **Media Sanitization Standard:**
   Media and volatile memory zeroization protocols conform to NIST SP 800-88 Revision 2 (September 2025: Guidelines for Media Sanitization) and DoD 5220.22-M multi-pass overwrite sequences. Fixed-pass cryptographic overwrites apply to unmanaged magnetic and volatile structures; flash and wear-leveled SSD media require cryptographic erase (CE) via drive firmware or physical destruction per SP 800-88 Rev 2 Section 4.

4. **Stateful Hash-Based Signatures (XMSS/LMS):**
   Custom Python state-advancement implementations of XMSS and LMS are quarantined as unaudited for runtime messaging/key-exchange operations (which restrict to FIPS 204 `ML-DSA-87` and FIPS 205 `SLH-DSA-256f`). Separately, `cnsa2_policy_engine.py` (`validate_firmware_signing_algorithm`) enforces NSA CNSA 2.0 / NIST SP 800-208 firmware-signing policy rules permitting `LMS-SHA256` and `XMSS-SHA256` while rejecting `SLH-DSA-256f`, `HSS`, and `XMSS-MT` for firmware images.

5. **Workstation Fail-Closed Gates in `P2P_PRODUCTION=1` (`verify_deployment.py --production`):**
   On a developer workstation without attached physical hardware, `P2P_PRODUCTION=1` deployment checks intentionally fail closed on **3** physical/facility requirements while all **101** software/policy checks pass:
   - Missing physical USB CCID smartcard readers (`Found 0 CCID reader(s)`; 2 distinct tokens required for DoD 5210.41M TPI and non-SoftHSM2 PKCS#11 custody).
   - Missing operator-provisioned facility/device registries (`P2P_TEMPEST_REGISTRY`, `P2P_DIODE_REGISTRY`, and hardware-custody diode manifest signing).
   - Missing `tpm2-tools` (`tpm2_nvread`, `tpm2_createprimary`) and unprovisioned hardware NV monotonic counter `0x01800001`.

---

## 3. Architecture & Dual-Stack Maintenance

1. **Orchestration Monolith Co-Existence:**
   `secure_p2p.py` (~17,870 lines) co-exists with modular `core/orchestrator.py` (`1,714` lines) while authoritative production transit executes in native Rust (`rust_data_plane` + `tor_transport`). Changes to session orchestration should stay aligned across modules.

2. **Platform Memory Locking Specificity:**
   Python-side `entropy_manager.py` and Windows Win32 APIs (`VirtualAlloc`, `VirtualLock`) target Windows hosts, while the native Rust data plane (`rust_data_plane/src/memlock.rs`) and `ts_rt` support both Windows `VirtualLock` and Linux/POSIX `mlock` (`setrlimit`/`CAP_IPC_LOCK` required for locked buffers).

