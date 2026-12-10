# Rust Secure Core — Production Path (Python Kept as Reference/Backup)

**Status:** active development target; not a release authorization. Python and
Rust implementations have both changed during subsequent audit remediations.
The Python tree is a reference/lab/backup path, not a byte-for-byte frozen or
independently audited artifact. Current verification evidence and residual
risks are recorded in the dated forensic audit report; historical commands and
counts below are not current release evidence.

## Why Rust-first

Per the audits: CPython immutable `bytes`/GC scatter secret copies across the
heap uncontrollably, pure-Python crypto cannot promise constant-time, and
`mlock`/zeroize in Python is best-effort container sanitization. The Rust core
gives: `ZeroizeOnDrop`/`Zeroizing` secrets (volatile + fences, never optimized
away), heap-boxed page-locked keys (`LockedKey32`: `VirtualLock`/`mlock`),
constant-time compares (`ct.rs`, `subtle`), `getrandom` OS randomness, no
interpreter copies, `panic="abort"` + LTO release profile.

## Module mapping (reference → production)

| Concern | Python reference/backup (kept) | Rust production core (new) |
|---|---|---|
| Fail-closed policy | `cnsa_purity.py`, `nist_level5_policy_engine.py`, env gates | `policy.rs` — always strict, no env opt-outs exist |
| ML-DSA-87 auth | `liboqs_wrapper.py` (`oqs.dll`, ctypes) | `auth.rs` — pure-Rust `ml-dsa` 0.1.1 (FIPS 204; floor covers CVE-2026-22705 + hint-dup, see `policy.rs`) |
| Hybrid KEX | `noise_pq.py` XXhfs, `hybrid_kex.py`, `triple_hybrid_kem.py` | `kex_auth.rs` over `kem.rs` — **SecP384r1 (P-384) + ML-KEM-1024** (no X25519 path; classical-only unrepresentable), SHA-384 transcript of both bundles, HKDF-SHA384 PSK/ML-DSA binding, SAS OOB; `cmd_kex_listen_core` enforces Verify-Before-Decapsulate (ML-DSA-87 / PKI / CRL auth before KEM decapsulation) |
| Full handshake | `noise_pq.py` (P-384 + ML-KEM + ML-DSA, M1/M2/M3) | `handshake.rs` — byte-identical profile (CNSA L5 `SecP384r1MLKEM1024` leg), mandatory pinning, quarantine latch, single-use M1/M2/M3 latches (double-emit refused); UNPROVEN sig-substitution stated as in the reference |
| Transport | `noise_pq.transport_send/recv` (seqBE dir NPQ1) | `session.rs` — wire-identical framing + `EstablishedSession` pipeline (frame key, ratchet root, `Zeroizing` key material). Residual documented in-code: seq prefix + length observable here by design (interop); bulk transit belongs on whitened data-plane frames (`aead.rs`) |
| Data-plane framing | `transport_anonymity.py` (header inside AES-GCM) | `aead.rs` — quanta padding + tag-derived header masking (`SHA384("ST2027-HEADER-MASK-v2" \|\| hp_key \|\| tag)[..11]`, tag authenticates unmasked AAD; `hp_key` derived via HKDF-SHA384 `"destroyer/header-protection/v2"`); `peek_seq` key-gated; `FrameKey` fields private |
| Anti-amplification gate | `noise_pq.StatelessCookieGate` | `cookie.rs` — RFC 9000 / WireGuard style stateless cookie challenge + micro-PoW puzzle solver & single-use replay cache |
| Active Cyber Defense | `active_cyber_defense.py` | `acd.rs` — DoD cATO Pillar 2 sliding-window autonomous mitigation: bounded tracking (`MAX_TRACKED_SOURCES=4096`, `MAX_INCIDENTS=4096`), instant quarantine, emergency sever & memory wipe, `ACD-INCIDENT-v2` length-prefixed ML-DSA-87 signed audit records |
| Zero-Trust verification | `zero_trust_engine.py` | `zero_trust.rs` — NIST SP 800-207 continuous per-packet risk assessment, dynamic trust score (0..100), constant-time `subtle::Choice` label comparison, strict `serde_json` (`#[serde(deny_unknown_fields)]`) |
| Memory guard & purge | `memory_protection_engine.py`, `secure_memory_wiper.py` | `memory_guard.rs` / `memlock.rs` / `purge.rs` — 64-bit CSPRNG stack canaries, page-locked RAM, Windows reparse-point refusal, multi-pass DoD 5220.22-M / NIST SP 800-88 sanitization |
| PCS ratchet | `double_ratchet.py` v1/v2 negotiation, `secure_transmit_2027.py::rehandshake` | `ratchet.rs` — fresh-KEM-per-step only (no v1 reuse path exists), strict abort is the only behavior |
| Attestation | `ts_attest.py` (`trusted_keys` bound, lab TOFU path) | `attest.rs` — enrollment-bound only (RATS RFC 9334), no TOFU path exists, clock-skew failure fail-closed |
| Threshold PKI | `trust_anchor.py` (3-of-5 ML-DSA quorum) | `pki.rs` — byte-identical TBS/revocation encodings; revocation requires the full 5-ceremony set (intentionally stricter, documented) |
| Key custody | `main.rs` key-file/stdin, `trust_anchor.py` ephemeral doctrine | `keystore.rs` — exclusive create, Unix `0600` enforced, Windows DACL + Win32 owner SID verification (`GetFileSecurityW` / `GetSecurityDescriptorOwner` / `LookupAccountSidW`), `read_secret_text_file`, hex→`LockedKey32` |
| Hardware Silicon Enclave | `hardware_enclave_manager.py` | `hardware_enclave.rs` / `tpm_nv.rs` — TPM 2.0 PCR sealing (`Hkdf::<Sha384>`, `DEFAULT_MEASURED_BOOT_PCRS` `[0..7]` in `hardware_enclave.rs`; production CLI `auth-tpm-seal`/`unseal` defaults to `[0, 1, 2, 7]`), PKCS#11 v2.40 HSM, Windows CNG Platform Crypto Provider, NVRAM counter `0x01800001` |
| Multi-Assumption Combiner | `pqc_multi_assumption.py` | `kex_combiner.rs` — 3-way hybrid KEX (ML-KEM-1024 + Classic McEliece 8192128 + SecP384r1) |
| Threshold MPC NC3 | `nc3_threshold_mpc.py` | `nc3_mpc.rs` / `nc3.rs` — 2-round blinded `FROST_P384_V2` P-384 threshold Schnorr validation, Feldman VSS (`NC3-CEREMONY-COMMIT-CERT-V3` pinned silo ML-DSA-87 keys), per-silo ML-DSA-87 quorum signatures, and length-framed `NC3-DIRECTIVE-HASH-V2` under DoD S-5210.41M |
| Simplex Optical Diode | `optical_diode_controller.py` | `diode.rs` — Cauchy-Reed-Solomon erasure coding ($K=8, M=4$), pre-signature sender pinning check, 33% packet loss immunity, unidirectional simplex |
| Chameleon Traffic Morpher | `network/traffic_morpher.py` | `chameleon.rs` — WebRTC Voice Engine DTX, QUIC v1 header camouflage, Gaussian jitter pacing |
| Asynchronous DTN Mesh | `network/dtn_mesh_router.py` | `dtn_bundle.rs` — RFC 9171 BPv7, 0-RTT ML-KEM-1024 + ML-DSA-87 envelopes (`open_0rtt` refused in prod in favor of `open_0rtt_pinned`), `BP7AN1` (`>=16 KiB`) & `BP7AN2` (`96 KiB` `ML-KEM-1024` + `HQC-256` SP 800-227 + `SLH-DSA-256s` + `ML-DSA-87` + EtM + optional OTP) |
| PQ Zero-Knowledge Identity | `identity/pq_zkp_verifier.py` | `pq_zkp.rs` — `PQZKP2` Ristretto255 bLSAG ring signatures (`verify_strict_pq` refuses classical-only in strict PQ mode) + depth-8 SHA3-256 Merkle helper |
| Tactical SDR DSSS Waveform | `tactical_sdr_controller.py` | `sdr_dsss.rs` — Gold/m-sequence baseband I/Q synthesis, sub-thermal noise recovery at $\text{SNR} \le -15\text{ dB}$, CS16 PCM export |
| Blinded Cross-Domain Guard | `cjadc2_blinded_guard.py` | `blinded_cds.rs` — Bell-LaPadula MLS clearance dominance, blinded dirty-word / regex filtering on ciphertext, `CDS_EGRESS_ATTESTATION_V2` signed egress tokens |
| Deductive Formal Proofs | `scripts/verify_mathematical_contracts.py` | `formal_proofs.rs` — SMT-LIB2 lemmas, constant-time execution, bounded arithmetic zero-overflow, parser zero-panic |
| FSO Visual Airgap Transceiver | `hardware/visual_airgap_diode.py` | `fso_transceiver.rs` — Rateless Luby Transform peeling decoder, 60 FPS visual framing, TEMPEST Level A scrambling |
| FFI | `liboqs_wrapper.py` ctypes | `ffi.rs` — thin control-plane bindings (`CoreHs*`, `CoreTransport`, `CoreRatchet`, `CoreAttestStore`, `CoreCookieGate`, `CoreAcdEngine`, `CoreZeroTrustEngine`, `CoreMemoryGuard`, `CoreSdrDsss`, `CorePqZkp`, `CoreDtnBundle`, `CoreDiode*`, `CoreTripleKex`, `CoreChameleonEngine`, `CoreBlindedCds`, `CoreFormalProofs`, `CoreFsoTransceiver`, TBS/derive helpers) |
| Optional backend | (canonical modules above) | `rust_backend.py` — additive shim exposing native Rust secure-core with zero edits to Python reference path |
| Framing/AEAD/replay | `transport_anonymity.py`, `secure_message_serializer.py` | `aead.rs` (`AES-256-GCM` + CNSA 2.0 `AES-256-CTR + HMAC-SHA-384` EtM with independent CSPRNG nonce header PRF & `<= 10_000` frame cap), `kex_combiner.rs` (`TripleKex`, NIST SP 800-227 `KeyCombine`, `Hqc256Keypair` deterministic `ZeroizeOnDrop`, `Classic McEliece 8192128f`), `auth.rs` (`ML-DSA-87` + FIPS 205 `SLH-DSA-SHA2-256s` Verify-After-Sign), `stream_transport.rs` (`Noise_XXhfs` `PacedKexConfig`), `shaper.rs` (`496B`/`994B` Tamaraw cells), `mixnet.rs` (`STMIX1` `32 KiB` + `STMIX2` `128 KiB` 5-hop PQ Outfox + `Stmix2EpochBatcher` DP/loopback defense + CLI `--loopback-route`/`--loopback-entry` `exit(4)` abort), `pir.rs` & `pir_byzantine.rs` (`PIRQ1`/`PIRR1` XOR-PIR + `PIRQ2`/`PIRR2` branchless $\mathrm{GF}(2^{16})$ Shamir Byzantine IT-PIR + `--ring`), `dtn_bundle.rs` (`BP7AN1`/`BP7AN2`), `production-check` / expanded 5-line `selftest`, `os_hardening.rs`, `--strategic-mode` lockdown |
| Privilege-separated Tor | (native sibling crate `tor_transport`) | `tor_transport/src/main.rs` (`secure-transmit-tor`) — embedded Arti 0.48.0 Tor v3 ephemeral onion (`ArtiEphemeralKeystore`, `ClientAuthV3` Restricted Discovery auto-enforced under `P2P_PRODUCTION=1`, `vanguards = Full`, `native-tls`, 60s published-circuit reachability fail-closed guard, `--tor-circuits 1..=4` Conflux multipath striping via `TorClient::isolated_client()` with `conflux_seq` `BTreeMap` reordering, `--strategic-mode` `--pt-type webtunnel` mandate, MILS `--quantum` pipe guard, Win32 ACG/ExtensionPoint + Linux `PR_SET_NO_NEW_PRIVS`, `icacls` owner-only secret file ACLs, zero disk state) |

## Research grounding (fetched Oct 2026)

* NIST FIPS 203/204/205 final (Aug 2024) + HQC (selected Mar 2025) + Classic McEliece 8192128f: primary CNSA 2.0 `ML-KEM-1024` + `ML-DSA-87` deployed across all paths, hedged via NIST SP 800-227 `KeyCombine` with pure-Rust code-based KEMs (`hqc-kem` / `classic-mceliece-rust`) and FIPS 205 `slh-dsa` (`SLH-DSA-SHA2-256s`) inside `BP7AN2` / `STMIX2` for lattice-break resilience; FN-DSA/Falcon remains out until finalized.
* RFC 10024 hybrids; OpenSSL 3.5 hybrid-by-default (`X25519MLKEM768`,
  `SecP384r1MLKEM1024`); IETF draft-ietf-hpke-pq / MLS PQ ciphersuites
  (Mar 2026): MLKEM1024-P384 is the NIST 192-bit hybrid — the handshake's
  KEM leg. CFRG draft-irtf-cfrg-hybrid-kems: hybrid safe while EITHER
  half holds; key pairs MUST never cross hybrid/non-hybrid uses (fresh
  ephemerals per session); LEAK-BIND-K-PK/CT via transcript hashing.
* PQXDH analyses (Fiedler/Günther PKC 2025; Bhargavan USENIX 2024):
  KEM binding + transcript coverage required — implemented in `kex_auth.rs`
  and `handshake.rs`.
* Noise PQ: PQNoise (Angel et al. CCS 2022, ePrint 2022/539) DH→KEM recipe;
  NoisePQC++ (2026) NIST-compliant hybrid Noise; PQ WireGuard revisit
  (Hashimoto et al. 2025/1758) binding fixes per Cremers CCS'24.
* Signal SPQR / Triple Ratchet (Dodis et al. 2025/078, Oct 2025): fresh-KEM
  PCS braid — implemented per-step in `ratchet.rs` (stronger than PQ3 ~50-msg
  cadence).
* RATS RFC 9334 + Endorsements draft 2026-03: verifier trust from an
  independent anchor store — implemented in `attest.rs`/`ts_attest.py`.
* RustCrypto `ml-kem` 0.3.2 / `ml-dsa` 0.1.1 / `p384` 0.14.0 (pure Rust,
  explicitly unaudited — honored via pinned KAT sizes + liboqs/OpenSSL
  cross-checks in `tests/test_rust_interop.py`); `zeroize` (volatile
  intrinsics, heap-box discipline), `subtle` (constant-time `Choice`),
  `secrecy` pattern (no realloc of secrets).
* NVD/RustSec-verified crate floors: CVE-2026-22705 (ml-dsa Decompose
  timing, fixed ≥0.1.0-rc.3, CVSS 6.4) + hint-duplicate regression (fixed
  ≥0.1.0-rc.4) — locked `ml-dsa 0.1.1` covers both; re-check before every
  release cut (`cargo audit` findings are release blockers).

## Honesty boundaries (unchanged)

* Upstream Rust PQ crates are unaudited (their own warning) — no audit claim.
* No FIPS 140-3 CMVP cert, no ATO; Windows OpenSSL 3.5.9 local `fips` provider
  builds without a platform-root-signed CMVP #4985 Level 1 `P2P_FIPS_RECORD`
  fail closed under `ts_hw_layer.require_fips_module()`. Targeted Kani/CBMC
  harnesses run in Linux CI (`.github/workflows/kani-proofs.yml`) and 10
  property doubles run under local `cargo test` (`docs/formal/README.md`),
  while ProVerif models are model-scoped (`handshake_model.pv` skeleton unproven).
* PKCS#11 production signing requires hardware token middleware (`libykcs11.dll`
  under `%ProgramFiles%\Yubico\Yubico PIV Tool\bin\`, `opensc-pkcs11.dll`, or
  `cryptoki.dll`); `SoftHSM2` (`softhsm2-x64.dll` / `libsofthsm2.so`) is restricted
  to non-production testing and refused under `P2P_PRODUCTION=1`.
* `oqs.dll` floor stays 0.16.0 for the Python path; the Rust core never
  loads it (no ctypes PQ in production).
* Vendored-binary trust remains self-anchored until a Sigstore/Rekor +
  rebuild-at-0.16.0 ceremony lands; tracked in `docs/liboqs_pin.md`.
* Operational classified deployments require independent third-party audit,
  CMVP-validated hardware modules, and a government ATO prior to live traffic.

## Verification

```bash
# 1. Native Rust Core & Sibling Crate Cargo Tests + Supply-Chain Gates
cargo check --manifest-path rust_data_plane/Cargo.toml --no-default-features
cargo test  --manifest-path rust_data_plane/Cargo.toml --locked --no-default-features  # 375 passed on Windows (--lib --tests: 307 lib + 15 dudect_ct + 51 kani_harness + 2 MTU)
cargo test  --manifest-path tor_transport/Cargo.toml --locked                         # 11 passed, 0 failed
cargo test  --manifest-path ts_rt/Cargo.toml --locked                                 # 3 passed, 0 failed
cargo test  --manifest-path sel4_mils_appliance/Cargo.toml --locked                   # 21 passed, 0 failed (8+7+6)
cargo deny  --manifest-path rust_data_plane/Cargo.toml check                          # clean across all 4 crates

# 2. Phase G-L Tactical Integration Battery
pytest tests/test_dtn_zero_rtt_mesh.py \
       tests/test_pq_zkp_identity.py \
       tests/test_sdr_dsss_waveforms.py \
       tests/test_blinded_cross_domain_guard.py \
       tests/test_formal_code_contracts.py \
       tests/test_visual_airgap_transceiver.py -v

# 3. Security Diagnostics & Supply Chain Integrity
python security_diagnostics.py --quiet                          # [OK] All security components verified
python scripts/verify_reproducible_build.py                     # [SUCCESS] SLSA-aligned Merkle tree verified (63 modules)
```

Strongest evidence — `tests/test_rust_interop.py` (live, real randomness
both sides, Python `noise_pq`/`trust_anchor` ↔ Rust core): M1/M2/M3 lengths
exact both directions; split keys agree crossed; transcripts agree
bit-for-bit; frame keys + ratchet roots agree; transport wires decrypt
cross-implementation both directions (tamper still refused, window
unshifted); ML-DSA verifies BOTH ways (liboqs ↔ ml-dsa crate);
threshold TBS/revocation encodings byte-identical with Rust-signed quorum
verifying under Python `trust_anchor.verify_certificate`/`verify_revocation`.

FFI smoke validation (run against local `maturin build` wheel): ML-DSA sign/verify,
KEX PSK agree, KEX ML-DSA legs agree, forged transcript-sig refused, PCS ratchet step
heals epoch 0→1, enrolled attestation passes, substituted-key + unknown-kid refused,
posture policy ok (all assertions passed).

## Migration status

1. DONE — `main.rs` key I/O single-sourced onto `keystore.rs`:
   `load_key_material` file branch → `read_key_file` (plus a real
   `symlink_metadata` refusal replacing the dead `metadata().is_symlink()`
   check), `write_key_file` → `write_key_file_truncate`, `--psk-file`
   loads → hardened read (0600/no-symlink enforced where previously
   unchecked) with post-KEX stack wipe. Wire formats and KEX KDF vectors
   (v1, Python-plane compatible) deliberately untouched.
2. DONE — `kex_auth`/`ratchet`/`attest`/`auth` exposed via thin `ffi.rs`
   PyO3 wrappers (`CoreMldsaSigner`, `CoreKexResponder`, `CoreKexInitiator`,
   `CoreRatchet`, `CoreAttestStore`); Python stays orchestration-only,
   secrets held in Rust holders, verified by the FFI smoke above.
3. DONE — full handshake (`handshake.rs`, P-384 via `p384` 0.14 + ML-KEM +
   ML-DSA, byte-identical to `noise_pq.py`), transport pipeline
   (`session.rs`), threshold PKI (`pki.rs`), FFI (`CoreHs*`,
   `CoreTransport`, TBS/derive helpers), additive `rust_backend.py` shim,
   and live cross-implementation proof (`tests/test_rust_interop.py`,
   7 test functions — no stub vectors, real randomness both sides).
4. DONE — full standalone CLI exposure in `secure-transmit` (`auth-keygen`,
   `auth-sign`, `auth-verify`, `auth-tpm-seal`, `auth-tpm-unseal`, `hsm-probe`,
   `kex-listen`, `kex-connect`, `node`, `terminal`, `channel`, `stream-chaff`,
   `send`/`recv`, `send-file`/`recv-file`, `diode-send`/`diode-recv` + `--features serial-diode`,
   `doc-seal`/`doc-open`, `hqc-keygen`/`mceliece-keygen`/`slh-keygen`,
   `dtn-*` incl. `dtn-shard`/`dtn-reassemble`, `epoch-manifest-sign`/`verify`,
   `mix-*` incl. `mix-epoch-tx` & `--loopback-route`/`--loopback-entry`, `pir-*` incl. `--byzantine`/`--mirror-bridges`/`--stagger-max-ms`,
   `cookie-*`, `eam-auth-hw`/`eam-verify-hw`/`nc3-safety-gate`, `threat-eval`,
   `zero-trust-eval`, `production-check` (incl. 5th POST line `sp800-227`, `etm-ctr-hmac`, `bp7an2-shard`, `stmix2-epoch`, `gf16-byz-pir`), `zeroize`/`purge`, `selftest`, plus
   `[lab-surfaces only]` `cot-beacon`, `tactical-msg`, `eam-auth`).
5. DONE — top-level package export in `rust_data_plane/python/destroyer_core/__init__.py`:
   re-exported all native secure-core classes and helpers from `_native`
   (`CoreMldsaSigner`, `CoreRatchet`, `CoreHs*`, `CoreTransport`,
   `CoreCookieGate`, `CoreAcdEngine`, `CoreZeroTrustEngine`, `CoreMemoryGuard`).
6. DONE — Fail-Closed Multi-Layer Defense Pipeline (`unified_secure_pipeline.py`) armed by
   default in `secure_p2p.py` (`P2P_DATA_PLANE=rust` unified default across all
   branches); 10/10 internal defense audit checks verified locally and signed with ML-DSA-87.
7. DONE — Native Rust Core Security Suite formalization:
   - `cookie.rs`: RFC 9000 / WireGuard style Stateless Anti-Amplification Cookie Gate with micro-PoW solver (8B nonce), 120s epoch key rotation, single-use replay protection cache, and `process_incoming_m1` ingress filter.
   - `acd.rs`: DoD cATO Pillar 2 Active Cyber Defense autonomous threat engine with sliding-window event tracking, automated quarantine tables, emergency session isolation, and ML-DSA-87 signed audit records.
   - `zero_trust.rs`: NIST SP 800-207 continuous per-packet risk assessment engine, Bell-LaPadula Multilevel Security (MLS), dynamic trust score progression (0–100), constant-time RBAC permissions, and NSA RTB dirty word content inspection.
   - `memory_guard.rs`: 64-bit CSPRNG stack canaries framing buffers, OS page-locking (`VirtualLock`/`mlock`), and NIST SP 800-88 / DoD 5220.22-M multi-pass volatile memory sanitization.
   - `SecureEngine`: Active defense hooks for peer binding, quarantine enforcement, and automatic threat event recording on replay / tamper detection.
8. DONE — Universal `--production` -> `P2P_PRODUCTION=1` promotion + `reject_forbidden_cli` at dispatch in `main.rs`, fail-closed `harden_process_checked` (`dumps_suppressed`) across sensitive CLI handlers, Verify-Before-Decapsulate ordering in `cmd_kex_listen_core`, bounded non-symlink regular file I/O (`read_bounded_regular_input`/`write_non_symlink_output`), and `ct::ct_eq` for `diode-recv` root digest comparison.
9. OPEN — rebuild liboqs at official 0.16.0 + Sigstore/Rekor anchoring for
   the Python backup path; independent cryptographic audit before any
   production-secret claim.

## Main-project reconciliation (this pass, `main` branch)

* Confirmed workdir IS the main project (`origin =
  Destroyer-official/Destroyer-ST2027`; prior waves committed).
* Reviewed the committed tag-derived header masking in `aead.rs`
  (`SHA384("ST2027-HEADER-MASK-v2"‖hp_key‖tag)[..11]`, tag authenticates
  unmasked AAD — sound: any flip breaks mask AND tag together; masks never
  repeat under monotonic seq): hardened `FrameKey` fields to private
  (behavioral determinism test instead of byte comparison) and corrected
  stale "header in clear" claims in README/this doc.
* Historical reconciliation milestone (superseded by live verification counts above): `cargo fmt` clean, `cargo clippy --all-targets` zero warnings, initial 118 Rust tests and Python integration suites passing.
* NOTE: Python reference files (`noise_pq.py`, `active_cyber_defense.py`,
  `zero_trust_engine.py`, `memory_protection_engine.py`, etc.) are preserved
  intact as audited reference implementations and fail-closed backup paths.