# Security Policy & Vulnerability Disclosure

```text
Document Identifier   : SEC-ST2027-POLICY-2027.2
Standard Practice     : Aligned with MIL-STD-961E Content Architecture & Format
Classification Marking: UNCLASSIFIED // DEFENSE TECHNICAL RECORD
Operational Baseline  : Baseline 2027.2 (0.2.x Pre-Evaluation Engineering Baseline)
```

## Current deployment decision

Deployment remains blocked. Treat the version labels, historical test counts and device examples below as background. See [native production signing](docs/hw_tpm_hsm_setup.md#native-production-signing) for the current checks and required physical evidence. The production switches and `P2P_TS_MODE` enable strict policy. Setting them cannot grant release authorization.

## 1. Research & Evaluation Scope

**Secure Transmit 2027 (ST2027)** is an open reference implementation, mathematical specification, and automated verification testbed for post-quantum defense communication protocols.

### Evaluation Boundaries & Non-Claims
- **No Third-Party Government Accreditation:** Automated tests, OSCAL documents, and SSDF attestations are self-attestations and reference testbeds. They do **not** constitute an official government Authority to Operate (ATO), Common Criteria EAL4+ certificate, or NIST CMVP FIPS 140-3 laboratory validation.
- **Physical vs. Software Gatekeeper:** User-space software acts as an algorithmic enforcement engine and fail-closed gatekeeper. Physical FIPS 140-3 Level 3/4 enclosures, TEMPEST SDIP-27/28 attenuation, and physical optical data diodes require certified hardware.
- **OpenSSL FIPS & Hardware HSM Boundary:** A local OpenSSL 3.5.9 `fips` provider binary without a platform-root-signed CMVP #4985 Level 1 validation record (`P2P_FIPS_RECORD`) fails strict TS authorization (`ts_hw_layer.require_fips_module()`). Similarly, `ts_hw_layer.probe_hardware_custody()` enforces an explicit hardware provider allowlist so software file fallbacks (`windows_cng_file_fallback`) or idle PKCS#11 DLL files cannot report false hardware custody, and `SoftHSM2` (`softhsm2-x64.dll` / `libsofthsm2.so`) is strictly limited to non-production laboratory tests and is refused fail-closed when `P2P_PRODUCTION=1`; production PKCS#11 messaging requires a pinned module with hardware ML-DSA-87 capability and an independently enrolled public key.
- **Synthetic Test Fixtures:** All cryptographic keys, certificates, nodes, and operational message schemas (e.g., Cursor-on-Target XML, dual authorization, emergency action directives) in this repository are **entirely synthetic, unclassified, and executed in local test harnesses**.

---

## 2. Supported Versions

| Version | Supported | Security Maintenance |
| :--- | :--- | :--- |
| `Baseline 2027.2` / `0.2.x` | Yes | Active cryptographic hardening & CNSA 2.0 alignment |
| `< 0.2.0` (Legacy prototypes) | No | Historical notes/db artifacts quarantined in `archive/` (`archive/experimental/README.md`, `archive/legacy_prototype/`); deprecated |

---

## 3. Reporting a Vulnerability

We welcome coordinated vulnerability disclosures, cryptographic cryptanalysis, and code review from independent researchers and government evaluators.

### How to Report:
1. **Confidential Reporting:** Do **not** open a public GitHub issue for suspected cryptographic flaws, memory corruption vulnerabilities, or authentication bypasses.
2. **Submit Details via GitHub Security Advisories:** Use the [GitHub Security Advisory Reporting Tool](https://github.com/Destroyer-official/Destroyer-ST2027/security/advisories/new) to submit your findings privately.
3. **Information to Include:**
   - Detailed description of the vulnerability or cryptographic weakness.
   - Proof-of-concept (PoC) code or reproducible test script.
   - Impact assessment (e.g., key compromise, replay attack, side-channel leakage, denial-of-service).
   - Any suggested mitigations.

### Response Timelines:
- **Initial Response:** Within 48 hours.
- **Triage & Reproduction:** Within 5 business days.
- **Remediation & Patch Release:** Priority based on CVSS / severity rating, coordinated prior to public disclosure.

---

## 4. Cryptographic Posture & Policy

- **Primary Baseline:** Strict NSA CNSA Suite 2.0 algorithms with explicit 2027–2031 phase milestones (`cnsa2_policy_engine.py`, `2027_ACQUISITION` / `2030_COMPLIANCE` / `2031_FULL_MANDATE`, plus SP 800-208 firmware signing rules allowing `LMS-SHA256` / `XMSS-SHA256` only):
  - FIPS 203 ML-KEM-1024
  - FIPS 204 ML-DSA-87
  - AES-256-GCM (NIST SP 800-38D — unified across `rust_data_plane`, `crypto_agility_2027.py`, `cjadc2_cross_domain_guard.py`, `OnionEncryption`, `multi_device_manager.py`, and strict TLS 1.3 profiles)
  - SHA-384 / SHA-512 (FIPS 180-4 — including `HMAC-SHA384` audit log anchors, `ENC_SHARE\x03` `SHA-384` threshold share salts, and `Hkdf::<Sha384>` enclave wrap) and SHA-3 / SHA3-512 (FIPS 202 for integrity Merkle pins & compartment KDFs)
- **Classical Hybrid Leg:** NIST P-384 ECDH strictly as an auxiliary defense-in-depth hedge per IETF RFC 10024 (`kex-listen` enforces Verify-Before-Decapsulate prior to hybrid KEM decapsulation).
- **Memory, Process & CLI Safety:** Key custody, handshake, and framing logic run in native Rust (`rust_data_plane` and the privilege-separated embedded Arti bridge `tor_transport`) using `zeroize`/`ZeroizeOnDrop`/`Zeroizing`, `mlock`/`VirtualLock`, `subtle` / `ct::ct_eq` constant-time verification, owner-SID + DACL custody verification (`keystore.rs`), bounded non-symlink regular file I/O (`read_bounded_regular_input`/`write_non_symlink_output`), universal `--production` -> `P2P_PRODUCTION=1` promotion + `reject_forbidden_cli` at CLI dispatch, fail-closed OS crash-dump suppression (`harden_process_checked`), and per-file 32-byte salted sealed envelopes (`DEVENC_V2`, `ENC_QUEUE_V2`) plus mTLS `do_GET()` enforcement in Python orchestration/lab web surfaces.
- **Supply-Chain Assurance:** `cargo deny check` across all 4 Rust workspaces (`rust_data_plane`, `tor_transport`, `ts_rt`, `sel4_mils_appliance`), signed `oqs.dll`/`libsodium.dll` pins, and `scripts/verify_reproducible_build.py` manifest verification (`critical_modules.hashes`). Under `P2P_PRODUCTION=1` on a development workstation without physical CCID tokens, hardware facility TEMPEST/Diode registries, or `tpm2-tools`, deployment checks intentionally fail closed (`verify_deployment.py --production` reports `101 PASS, 3 FAIL`).