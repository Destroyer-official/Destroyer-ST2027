# `rust_data_plane/` — native data plane (all code read + tested)

## Layout

`Cargo.toml` (deps resolved live, frozen in `Cargo.lock`), `pyproject.toml`
(maturin backend), `python/destroyer_core/__init__.py` (re-export),
`src/lib.rs` (`SecureEngine`: session API — `establish_session(key, seq,
is_initiator)`, `seal_msg`, `open_msg`, `check_seq`, `drop_count`).

## Modules (**359** Windows `--no-default-features` tests: `295` unit + `12` DudeCT + `49` Kani/property harness tests + `2` MTU + `1` doctest; plus **9** tests in `tor_transport`, **3** in `ts_rt`, and **21** in `sel4_mils_appliance`)

- `frame.rs` — `[seq:u64‖len:u16‖type:u8‖ct‖tag:16B]`, quanta 256/512/1232 (`MAX_PAYLOAD = 1205`) plus Tor-aligned `496B`/`994B` (`FTYPE_MSG = 0x01`, `FTYPE_REKEY = 0x02`, `FTYPE_DOC = 0x08`, `FTYPE_CHAFF = 0xFF`).
- `replay.rs` — u64 seq + 1024-bit bitmap (`[u64; 32]`, RFC 6479 decoupled `check`/`mark`).
- `aead.rs` — AES-256-GCM (CNSA 2.0 suite), header-AAD, `seq‖dir` nonces (`DIR_SEND=0x00`/`DIR_RECV=0x01`), HKDF-SHA384 header protection key, `ZeroizeOnDrop` keys; tag-derived header whitening `ST2027-HEADER-MASK-v2`.
- `stream_transport.rs` & `shaper.rs` — Cancel-safe split-reader 2-byte big-endian length framing, in-stream `Noise_XXhfs` (`M1 -> M2 -> M3`) in page-locked RAM without temporary `.key` files, and pure-Rust `TamarawShaper` (`496B`/`994B` Tor relay cell alignment + batch-tail `L`).
- `os_hardening.rs` — OS crash-dump suppression (`WerSetFlags`/`SetErrorMode` on Windows, `PR_SET_DUMPABLE=0`/`RLIMIT_CORE=0` on Linux) and process mitigation flags (`ProcessDynamicCodePolicy` / `ProcessExtensionPointDisablePolicy`).
- `doc_transfer.rs` — `DOCV2:` AES-256-GCM authenticated sealing/opening (`doc-seal` / `doc-open`, bounded non-symlink regular file I/O) and SHA-384 verified `DOC:<filename>:<sha384>:<base64>` transport framing inside already encrypted streams (`--doc`, `--recv-dir`, `/doc <path>` in `cmd_stream_node`).
- `tor_transport/` (`secure-transmit-tor`) — Privilege-separated sibling binary embedding `arti-client 0.48.0` (`ArtiEphemeralKeystore`, `ClientAuthV3` Restricted Discovery auto-enforced under `P2P_PRODUCTION=1`, `vanguards = Full`, `native-tls`, `static-sqlite`, 60s published-circuit readiness abort, `icacls` owner-only ACLs) connected over anonymous stdin/stdout pipes with mandatory `--tor-bridge-sha384` verification in production.
- `kem.rs` / `kex_auth.rs` / `handshake.rs` — **`SecP384r1` (`p384` 0.14.0, 97B SEC1) + `ml-kem` 0.3.2** hybrid KEX (no X25519 path; classical-only unrepresentable), RFC 10024 / HKDF-SHA384 dual-PRF binding, Verify-Before-Decapsulate in `cmd_kex_listen_core` (peer ML-DSA-87 / PKI / CRL auth prior to `decapsulate`), FIPS sizes pinned, implicit-rejection verified live, fail-closed lengths.
- `keystore.rs` — Exclusive `0600` key custody, Win32 owner-SID + DACL ACL checks (`GetFileSecurityW` / `GetSecurityDescriptorOwner` / `LookupAccountSidW`), symlink/reparse-point refusal, `LockedKey32` (`memlock.rs`).
- `mixnet.rs` / `pir.rs` / `dtn_bundle.rs` — `STMIX1` (`32 KiB` fixed PQ onion + Stop-and-Go Poisson relays + persistent **SHA-384** 96-hex `MixReplayCache`), `PIRQ1`/`PIRR1` (`2..=8`-server IT-XOR-PIR + live TCP `pir-server`/`pir-fetch`), `BP7PQC`/`BP7AN1` (0-RTT DTN + `>= 16 KiB` Key-Private buckets; `open_0rtt` refused in prod in favor of `open_0rtt_pinned`).
- `nc3.rs` / `nc3_mpc.rs` — Dual-smartcard TPI (`NC3-DIRECTIVE-HASH-V2:`), 2-round blinded `FROST_P384_V2` P-384 threshold Schnorr + Feldman VSS (`NC3-CEREMONY-COMMIT-CERT-V3` pinned silo ML-DSA-87 keys).
- `net.rs` — dual-stack UDP, black-hole discipline, per-source token bucket
  (64/16-per-s), 1280 MTU cap (both OS-error and truncate paths tested),
  IPv6 loopback proof, 50-msg pipeline, refill proof, 200-msg battle under
  4x scanner fire (zero loss, zero replies).
- `cookie.rs` — Stateless Anti-Amplification Cookie Gate with micro-PoW puzzle solver.
- `acd.rs` — Active Cyber Defense autonomous threat mitigation engine (`MAX_TRACKED_SOURCES=4096`, `MAX_INCIDENTS=4096`), quarantine, and length-prefixed `ACD-INCIDENT-v2` ML-DSA-87 signed audit records.
- `zero_trust.rs` — Bell-LaPadula Multilevel Security (MLS), dynamic trust scoring, constant-time `subtle::Choice` label comparisons, strict `serde_json` (`#[serde(deny_unknown_fields)]`), and RTB content inspection.
- `memory_guard.rs` — CSPRNG stack canaries, page-locked RAM, and volatile memory sanitization.
- `fec.rs` — Cauchy-Reed-Solomon GF(2^8) forward error correction for simplex optical diodes.
- `pacing.rs` — Constant-rate 50ms wire scheduler and Shannon entropy verification.
- `purge.rs` — Multi-pass NIST SP 800-88 cryptographic media sanitization and unlinking.
- `pad.rs` / `chaff.rs` — budgets + `0xFF` chaff typing.

## Standalone Zero-Python Binary (`secure-transmit`)

Compiled from `src/main.rs` (`cargo build --bin secure-transmit --no-default-features`), dispatching **50 subcommands**:
- Commands: `keygen`, `auth-keygen`, `auth-sign`, `auth-verify`, `auth-tpm-seal`, `auth-tpm-unseal`, `hsm-probe`, `kex-listen`, `kex-connect`, `node`, `terminal`, `channel`, `stream-chaff`, `send`, `recv`, `send-file`, `recv-file`, `diode-send`, `diode-recv`, `doc-seal`, `doc-open`, `dtn-keygen`, `dtn-seal`, `dtn-open`, `dtn-decoy`, `mix-keygen`, `mix-seal`, `mix-peel`, `mix-decoy`, `mix-relay`, `pir-query`, `pir-serve`, `pir-recover`, `pir-pack`, `pir-server`, `pir-fetch`, `cookie-challenge`, `cookie-solve`, `cookie-verify`, `eam-auth-hw`, `eam-verify-hw`, `nc3-safety-gate`, `threat-eval`, `zero-trust-eval`, `production-check`, `zeroize` (`purge`), `selftest`, plus `[lab-surfaces only]` `cot-beacon`, `tactical-msg`, `eam-auth` (stripped in `--no-default-features` release builds; `threat-eval` & `zero-trust-eval` fail closed under `P2P_PRODUCTION=1`).
- Chunking: 1205-byte quantum split, sequential `u64` counter (`STSTATE3` 328-byte HMAC-SHA384 state), **SHA-384** stream digests (`send-file`/`recv-file` and `doc_transfer` strict RFC 4648 base64).
- Fail-closed CLI hardening (`main.rs`): Universal `--production` -> `P2P_PRODUCTION=1` promotion and `reject_forbidden_cli` before subcommand dispatch; `harden_process_checked` aborting whenever `!dumps_suppressed` in production; `read_bounded_regular_input` / `write_non_symlink_output` symlink refusal and `Zeroizing` wrapping across `send-file`, `recv-file`, `diode-send`, `diode-recv` (with `ct::ct_eq` digest check), `doc-seal`, and `doc-open`; exit code 4 on sequence gaps, corrupt datagrams, wrong keys, or timeouts without writing partial files to disk.
- Zero-python boundary: Keys are provisioned externally from the post-quantum handshake plane or offline ceremony and zeroized on process exit.

## Packaging truth (learned live)

The repo source dir once shadowed the installed wheel (`destroyer_core/` →
renamed `rust_data_plane/`), and the app's own MicrosoftSignedOnly policy
rejects late-loading the self-built `.pyd` (fixed by startup pre-import;
production MUST Authenticode-sign). Both recorded so they are never
regressed; `test_native_data_plane_loads_and_separates_directions` guards
the first in CI.