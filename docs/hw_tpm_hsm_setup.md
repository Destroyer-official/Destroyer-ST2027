# TPM / HSM hardware setup (Linux + Windows)

## Native production signing

**Release status remains blocked.** This procedure applies to the standalone Rust messaging binary. The Python provider probes below cover a different interface. A driver discovery result cannot establish a working signer.

### Provisioning for an isolated target evaluation

Use an approved evaluation station, a separate test identity, and an administrator-controlled installation directory. Keep the binary, driver, dependencies, public key, configuration, and launch environment outside the operator's write access. Pinning assumes that these settings come from an independently authenticated release or enrollment record. A hash calculated from the received file alone cannot authenticate that file.

| Setting | Required input |
| --- | --- |
| `P2P_PRODUCTION=1` | Enables production enforcement. `SECURE_P2P_PRODUCTION` and `P2P_TS_MODE` also enable it. Only empty values, `0`, `false`, `no` or `off` disable an individual switch. Python latches strict mode until process exit. |
| `P2P_PKCS11_MODULE`, `P2P_PKCS11_SHA384` | Absolute path to the protected vendor module and its approved SHA-384 digest in 96 hex characters. All production sessions use the same digest. Two different driver builds cannot share it. |
| `P2P_HSM_SLOT`, `P2P_HSM_TOKEN_LABEL` | Optional zero-based index among token-bearing slots and optional token label. Both constraints apply when set. Exactly one token must match. |
| `P2P_HSM_KEY_LABEL`, `P2P_HSM_KEY_ID` | Use the intended private key label or even-length hex ID. A search must identify exactly one private key. CLI selectors are `--auth-pkcs11-label` and `--auth-pkcs11-id`. |
| `P2P_HSM_PIN_FILE` | If a PIN is required, supply an access-controlled owner-only file up to 256 bytes. The reader trims surrounding whitespace. Provision it through the site's credential manager. Production rejects `P2P_HSM_PIN`. |
| `P2P_HSM_PUBLIC_KEY_FILE` | Absolute path to independently enrolled local ML-DSA-87 public key, 2592 bytes encoded in hex. Native commands also accept `--auth-pk-file`. This is separate from the remote peer pin. |
| `P2P_NATIVE_SHA384`, `P2P_TOR_BRIDGE_SHA384` | Approved SHA-384 values for the exact release executables. The deployer checks both before launching the native checker. |
| `P2P_DLL_SIGNER_SHA384`, `P2P_CONFIG_SIGNER_SHA384` | The Python deployer uses the existing **SHA3-384** fingerprints of the trusted Ed25519 public PEM files for these two legacy variable names. Do not substitute SHA-384. |

The production PKCS#11 path uses [OASIS PKCS #11 v3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.pdf#page=449) through [cryptoki 0.12.1](https://docs.rs/cryptoki/0.12.1/cryptoki/object/enum.Attribute.html). It requires a hardware slot, an initialized token with serial number, and hardware signing support for `CKM_ML_DSA`. The private key must report ML-DSA-87, token residency, private visibility, signing permission, local generation, current and historical sensitivity, and current and historical non-extractability. Devices that omit these properties or expose only a prehash mechanism will be refused. Validate the exact model, firmware, driver, and configuration on the intended host.

### Acceptance procedure

1. Use the locked release build with default features disabled. Run `secure-transmit hsm-probe --production` to check the module path and pin. It does not test the token. Keep the PIN out of command arguments, logs and reports.
2. Only on the designated test station, run `secure-transmit production-check --production --strict-hardware --tor-bridge-bin PATH` with the settings above. This can consume a PIN attempt and perform a real signature. Require exit zero and JSON with `pkcs11_signing_verified` and `tor_bridge_verified` both true. The checker verifies a fresh challenge using the enrolled public key. The default diagnostic can open a session but does not sign a challenge.
3. On the same isolated target, repeat with the test token absent, a mismatched public key, and an incorrect driver pin, one change at a time. Each must fail. An incorrect driver pin must stop module loading. A mismatched key must prevent release of a signature. Confirm no protected message or session output and no software fallback. Do not deliberately submit incorrect PINs.
4. Complete two-station authenticated messaging and verify restart, checkpoint loss and recovery on the designated TPM. The native checker tests TPM availability only. It cannot distinguish discrete TPM hardware from firmware or prove that a checkpoint survives reboot.
5. Run `python -B -m scripts.verify_stage9_current --require-all` and `python -B scripts/deploy_production.py --check-only`. The latter stops before hardware probes if acceptance evidence is missing. When eligible, it invokes the strict signing check. It never grants deployment authority.

The [retained register](stage9/current.csv) leaves V04 and V05 open for provider behavior, V08 for two provisioned stations, V11 for a signed and independently verified delivery, and V13 and V15 for interrupted operation and physical restart. Recollect evidence against the current build. Preserve historical receipts separately. Review applicable module certificates and operating environments through the [NIST CMVP](https://csrc.nist.gov/projects/cryptographic-module-validation-program/validated-modules) and obtain the responsible authority's approval before operational use.

## Environment matrix (both OSes)

| Variable | Value | Effect |
|---|---|---|
| `P2P_ALLOW_TPM_NATIVE=1` | opt-in | Enables ALL native TPM/CNG/WMI probes. Default `0` = degraded software path, crash-free. Production TPM hosts MUST set this. |
| `P2P_FAIL_ON_SOFTWARE_FALLBACK=1` | prod | Any hardware-backend failure raises instead of falling back to software. |
| `P2P_ENABLE_TEMP_MONITOR=1` | opt-in | Enables the WMI/COM cold-boot temperature thread. Default off (native COM faults are uncatchable). |
| `P2P_REQUIRE_PINNED_KEYS=1` | prod | `NativeSecureBuffer.require_pinned()` fail-closes when `mlock`/`VirtualLock` unavailable. |
| `P2P_TPM_QUOTE=1` | opt-in | `tpm_quote.attach_quote_to_handshake()` emits quotes (needs native + AK). Peers treat missing/degraded quotes as unauthenticated unless whitelisted. |

## Linux

1. Kernel/device: need `/dev/tpmrm0` (preferred, resource manager) or
   `/dev/tpm0`. Check: `ls -l /dev/tpm*`. Add user to `tpm` group if
   permission denied (never run as root to fix perms).
2. Tooling (only if you want CLI attestation/PCR paths):
   `apt install tpm2-tools` (provides `tpm2_pcrread`, `tpm2_quote`,
   `tpm2_createprimary`). The code requests the `sha256` PCR bank
   (universally implemented); `sha3_512` banks do not exist on real TPMs.
   Set `TPM2TOOLS_TCTI=device:/dev/tpmrm0`.
3. Python bindings (only if you want FAPI paths):
   `pip install tpm2-pytss`. First use on a fresh TPM requires a ONE-TIME
   `Fapi_Provision()` (needs root, destroys existing hierarchies — never
   run per-call; the code never provisions automatically).
4. PKCS#11 tokens (YubiKey/Nitrokey/TPM2-PKCS#11): install vendor module
   (`opensc`, `tpm2-pkcs11`), point config at the `.so`
   (`/usr/lib/x86_64-linux-gnu/pkcs11/...`). Default PIN `1234` MUST be
   changed; SoftHSM entries in the search list are lab-only.
5. Verify: `P2P_ALLOW_TPM_NATIVE=1 python -c
   "from platform_hsm_interface import is_tpm_available;
   print(is_tpm_available())"` must print `True`. Then run
   `pytest tests/test_hsm_platform.py` (mocked, no hardware needed).

What Linux actually uses when enabled: `LinuxTPMBackend` (FAPI keys under
`/HS/SRK`, quote over PCR 0,1,2,3,7), ESAPI RNG via `tpmrm0` (libsodium
stays primary RNG — TPM RNG is opportunistic), `tpm2_pcrread`/`tpm2_quote`
CLIs. No sealed-to-PCR storage yet (documented gap); file fallback stays
AES-GCM + 0600.

## Windows

1. Firmware: enable TPM 2.0 (or Intel PTT / AMD fTPM) in UEFI; confirm
   with `tpm.msc` or `Get-Tpm`. The code uses the MS Platform Crypto
   Provider via CNG — no extra driver install needed.
2. DPAPI sealing is USER scope (`CRYPTPROTECT_UI_FORBIDDEN`, no prompt);
   it does NOT roam and does NOT cover services running as another user.
   Machine-scope sealing is reserved for enterprise multi-user service deployment.
3. WMI/COM probes (`Win32_ComputerSystemProduct` UUID, `Win32_Tpm`) are
   skipped unless native is allowed; `Get-WmiObject` is gone on
   PowerShell 7 / Win11 default — UUID falls back to registry/file ID.
4. Verify: with `P2P_ALLOW_TPM_NATIVE=1`, `init_hsm()` should report
   provider `windows_cng` (not `windows_cng_file_fallback`); RSA keygen
   persists via Platform KSP (AES keys are NOT persistable there —
   routed to logged software fallback by design).
5. **Windows PKCS#11 Middleware & SoftHSM2 Boundary:**
   - Primary hardware PIV token DLL: `libykcs11.dll` (resolved dynamically under
     `%ProgramFiles%\Yubico\Yubico PIV Tool\bin\` with sibling DLL path resolution),
     with `ykcs11.dll` fallback, `opensc-pkcs11.dll`, and `cryptoki.dll`.
   - `SoftHSM2` (`softhsm2-x64.dll` via `P2P_HSM_LIBRARY`) is supported strictly for
     automated CI and non-production laboratory token testing; setting `P2P_PRODUCTION=1`
     refuses `SoftHSM2` fail-closed.
6. **Windows OpenSSL 3.5.9 FIPS Module & CMVP #4985 Boundary:**
   - Local OpenSSL 3.5.9 FIPS builds deploy `fips.dll`, `fipsmodule.cnf`, and
     `OPENSSL_CONF` (`openssl_cnsa2_posture.cnf` / `deploy/openssl_cnsa.cnf`).
   - Although the `fips` provider activates on host probes, local builds without a
     platform-root-signed CMVP #4985 Level 1 validation record (`P2P_FIPS_RECORD`)
     are refused fail-closed by `ts_hw_layer.require_fips_module()` under strict
     Top-Secret authorization (`secure_transmit_2027.py check-hw --strict`).

## Precedence (both OSes)

`SecureEnclaveKeyStorage`: TPM backend → PKCS#11 → software fallback
(silent unless `fail_on_software_fallback` / `P2P_FAIL_ON_SOFTWARE_FALLBACK=1`,
which raises). `get_secure_random`: libsodium → CNG/BCrypt (Windows) →
TBS TPM2_GetRandom → TPM ESAPI (Linux, `tpmrm0` first) → PKCS#11 → `secrets.token_bytes`.
Provider labels never claim hardware on fallback paths
(`*_file_fallback`, `DEGRADED_SECONDARY_SIMULATION`).

## Direct Provider APIs

- Windows: `_windows_tbs_get_random(n)` (TPM2_GetRandom via TBS;
  the old `Tbsi_GetRandom` alias never existed and disabled TBS
  everywhere — fixed), `_windows_tbs_read_pcrs` (TPM2_PCR_Read),
  `read_ek_evidence_windows` (`Get-TpmEndorsementKeyInfo`, evidence only).
- Linux: `_read_linux_pcr_sysfs` (no exec; before `tpm2_pcrread`),
  `read_ek_certificate_linux` (`tpm2_nvread 0x01c00002`, offline only),
  and a diagnostic keyring probe. The plaintext trusted-key helpers refuse
  storage and retrieval. [Linux trusted keys](https://docs.kernel.org/security/keys/trusted-encrypted.html)
  expose sealed blobs to applications. A session keyring listing alone cannot
  establish TPM custody.
- Sealing honesty: `seal_secret_to_pcrs` = `software-pcr-bound`
  envelope; `seal_secret_tpm2_tools` = `tpm2-tools-sealed` (real PCR
  policy object; secret ≤128 bytes, i.e. seal DEKs).
- DPAPI: user scope default; `P2P_DPAPI_MACHINE_SCOPE=1` for service
  accounts only (any local process can unseal — disk-theft protection).
- Posture: `get_host_security_posture()` (SecureBoot, TPM, VBS/HVCI,
  lockdown) + `verify_host_posture` deployment gate (WARN lab,
  FAIL prod).

## Troubleshooting

## Unified Hardware Credential Policy (P2-09)

To ensure cryptographic compliance under DoD 5210.41M and NIST SP 800-161:
1. **Operator PIN Precedence:**
   - Production CLI rejects plaintext PIN flags (`--pin1`, `--pin2`, `--token1-pin`, `--token2-pin`) to prevent process-listing exposure; supply PINs strictly via `--pin1-file`/`--pin2-file` or `--pin1-stdin`/`--pin2-stdin` (or environment variables `P2P_HSM_PIN`, `P2P_PKCS11_PIN`, `P2P_TOKEN1_PIN` in non-production harnesses).
   - In production mode (`P2P_PRODUCTION=1`), default or hardcoded PINs (`1234`, `123456`) are strictly rejected fail-closed.
2. **Lockout Policy & Retries:**
   - Cryptographic smartcards enforce hardware retry caps (typically 3 attempts). Exceeding this limit returns `CKR_PIN_LOCKED`, locking the cryptographic silicon until physical security officer unblocking.
3. **Zero-Disk Secret Custody:**
   - Authentication PINs and private keys are held in volatile memory locked with `mlock` (Linux) or `VirtualLock` (Windows) via `StackSecretBuffer` / `LockedKey32`. Secrets are zeroized immediately upon drop (`ZeroizeOnDrop`) and are never written to disk or audit logs.

- `ImportError: DLL load failed ... digital signature` for
  `destroyer_core._native`: stale maturin install in site-packages;
  rebuild with `maturin develop -r -m rust_data_plane/Cargo.toml`.
- `Win32 exception ... IUnknown` in old runs: fixed by gating
  (2026-09-19); never re-enable unguarded COM in threads/`__del__`.
- `tpm2_pcrread` empty output: incompatible PCR bank selector — implementation now queries `sha256`.
- Slow first key ops on Windows: McEliece-8192128f keygen is seconds;
  deferred to first use by design.

---

## Hardware Dependencies & Physical Isolation (2026/2027 Production Baseline)

### 1. Host Hardening & Hypervisor Isolation (UEFI Secure Boot, VBS, HVCI, DMA)
To eliminate pre-flight warnings (`SecureBoot DISABLED`, `VBS=False`, `HVCI=False`) and satisfy fail-closed production gates:
- **Windows Deployment Hosts**:
  1. Enable UEFI Secure Boot and IOMMU (Intel VT-d / AMD-Vi) in the motherboard firmware.
  2. Run the automated DISA STIG / Device Guard configuration script:
     ```powershell
     powershell -ExecutionPolicy Bypass -File scripts/apply_host_hardening_windows.ps1
     ```
  3. Verify with `python scripts/verify_host_hardening.py --strict`.
- **Linux Deployment Hosts**:
  1. Enable IOMMU and Kernel Lockdown via GRUB:
     ```bash
     sudo bash scripts/apply_host_hardening_linux.sh
     ```
  2. Verify with `python scripts/verify_host_hardening.py --strict`.

### 2. TPM 2.0 Monotonic Counter (Index `0x01800001`) Provisioning
TCG standard handle `0x01800001` provides a hardware-enforced rollback barrier in discrete TPM 2.0 silicon (`nt=counter`), permanently eliminating file-based `.nvck` state sidecars:
- **Provision the Counter**:
  ```bash
  python scripts/provision_tpm2_nv_counter.py --provision --index 0x01800001
  ```
  Or via `tpm2-tools`:
  ```bash
  tpm2_nvdefine -C o -s 8 -a "ownerread|ownerwrite|authread|authwrite|nt=counter" 0x01800001
  ```
- **Verify Monotonic Increment**:
  ```bash
  python scripts/provision_tpm2_nv_counter.py --verify --index 0x01800001
  ```
- **Bind Data Plane**:
  Set environment variable `P2P_TPM_NV_INDEX=0x01800001`.

### 3. DoD 5210.41M Two-Person Integrity (TPI) Hardware Tokens
In production (`P2P_PRODUCTION=1`), software simulation is refused fail-closed (`AuthorizationError`). Operations require two physical cryptographic tokens (YubiKey 5 FIPS / Nitrokey HSM) across distinct USB CCID slots:
- **Attach Physical Tokens**: Connect Officer 1 and Officer 2 hardware smartcards to distinct USB ports.
- **Verify Dual-Token Posture**:
  ```bash
  python scripts/verify_hardware_tokens.py --strict
  ```

### 4. Physical TEMPEST & Optical Data Diode Boundaries
- **TEMPEST SDIP-28/29 Accreditation**: Stations processing TOP SECRET data in NATO Zone 0/1 must be housed in accredited Level A/B enclosures. Certification records are managed in `config/tempest_accredited_registry.json`.
- **Certified Simplex Optical Data Diodes**: Cross-domain transfers must traverse Common Criteria EAL4+ / EAL7+ certified hardware simplex diodes (Owl Cyber Defense / Fox-IT) using Cauchy Reed-Solomon (K=8, M=4) forward error correction. Device records are managed in `config/data_diode_certified_registry.json`.
- **Run Master Isolation Verification**:
  ```bash
  python scripts/verify_physical_isolation.py
  ```

## Native TPM seed import for laboratory use

Keep this separate from non-exportable PKCS#11 signing. For `auth-tpm-seal`, supply exactly one source. Prefer `--seed-stdin` from a protected pipe containing 64 hexadecimal digits and an optional newline. Never put the seed on the command line. The native process passes the decoded seed to [tpm2_create](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_create.1/) through standard input.

Use two new paths in a protected directory. Require a successful locked-memory readback before relying on the output. Quarantine any partial or failed outputs. A non-strict laboratory import from `--seed-file` preserves the source even after success. Secure it according to the credential retention policy. File import is blocked in strict mode. These checks were exercised with simulated tools only.
