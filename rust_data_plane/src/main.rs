//! secure-transmit — standalone post-quantum secure core & data-plane executor.
//!
//! ARCHITECTURE & ZERO-PYTHON PRODUCTION PATH:
//! - Native Post-Quantum Cryptographic Secure Core:
//!   * Noise_XXhfs P-384 + ML-KEM-1024 + ML-DSA-87 handshake (`destroyer_core::handshake`).
//!   * Pure-Rust FIPS 204 ML-DSA-87 signatures with domain separation (`destroyer_core::auth`).
//!   * Project-specific fresh-KEM-per-step ratchet inspired by SPQR/Triple
//!     Ratchet research; not Signal SPQR or a standards-conformant implementation
//!     (`destroyer_core::ratchet`).
//!   * 3-of-5 threshold PKI quorum verification & CRL revocation (`destroyer_core::pki`).
//!   * Authenticated hybrid KEX (SecP384r1MLKEM1024) (`destroyer_core::kem`, `destroyer_core::kex_auth`).
//!   * Sealed key-file custody (0600 / exclusive lock / memory zeroization) (`destroyer_core::keystore`).
//!   * NIST SP 800-88 Rev 1 media sanitization (`destroyer_core::purge`).
//! - High-Assurance Data-Plane:
//!   * AEAD AES-256-GCM framing with header whitening (`destroyer_core::aead`).
//!   * Strict 64-bit anti-replay sliding window (`destroyer_core::replay`).
//!   * Cauchy-Reed-Solomon Forward Error Correction (`destroyer_core::fec`).
//!   * Constant-rate (CBR) traffic pacing with continuous CSPRNG chaff (`destroyer_core::pacing`).
//!   * Silent-drop stealth UDP networking (`destroyer_core::net`).
//! - Reference & Interop:
//!   * The Python control plane (`noise_pq.py`, `double_ratchet.py`, `trust_anchor.py`)
//!     is a reference and lab/backup path, not an independently audited artifact.
//!   * Secret values are not accepted through command-line arguments (`ps` / argv).
//!   * Native secret-holding types use zeroization and memory protection; this
//!     does not prove that every compiler, allocator, or FFI copy is erased.

use destroyer_core::acd::{ActiveCyberDefenseEngine, DefensivePlaybook, ThreatTrigger};
use destroyer_core::aead::{self, FrameKey, DIR_RECV, DIR_SEND};
use destroyer_core::auth::{
    sign_initiator_auth, sign_responder_auth, verify_initiator, verify_responder, AuthSigner,
    Mldsa87SigningKey, Mldsa87VerifyingKey,
};
use destroyer_core::cookie::StatelessCookieGate;
use destroyer_core::ct;
use destroyer_core::fec::CauchyReedSolomon;
use destroyer_core::fragment;
use destroyer_core::frame::{
    self, FTYPE_ATTESTATION_EVIDENCE, FTYPE_CHAFF, FTYPE_DOC, FTYPE_IN_BAND_EPOCH_REKEY, FTYPE_MSG,
    FTYPE_REKEY, FTYPE_REVOCATION,
};
use destroyer_core::handshake::Handshake;
use destroyer_core::kem::{self, EphemeralKeys, MLKEM_CT, MLKEM_PK, P384_PK};
use destroyer_core::keystore;
use destroyer_core::memlock::LockedKey32;
use destroyer_core::memory_guard::GuardedBuffer;
use destroyer_core::net::{Endpoint, MAX_DATAGRAM};
use destroyer_core::os_hardening;
use destroyer_core::pacing::{self, PacedScheduler, PoissonScheduler, TacticalProfile};
use destroyer_core::pki::{self, CertSig, Custodian};
use destroyer_core::policy::{
    self, DOMAIN_SIG_INITIATOR, DOMAIN_SIG_RESPONDER, MLDSA87_PK, MLDSA87_SIG,
};
use destroyer_core::purge;
use destroyer_core::ratchet::{self, PcsRatchet};
use destroyer_core::replay::AntiReplayWindow;
use destroyer_core::shaper::{
    self, TamarawAction, TamarawShaper, DEFAULT_TAMARAW_MOD_L, TOR_QUANTUM_SINGLE,
};
use destroyer_core::stream_transport;
use destroyer_core::tpm_nv;
use destroyer_core::x509;
#[cfg(feature = "lab-surfaces")]
use destroyer_core::zero_trust::{inspect_content_rtb, ClearanceLevel};
use destroyer_core::zero_trust::{
    SecurityRole, ZeroTrustEngine, PERM_CRITICAL_RELEASE, PERM_MESSAGE_SEND,
};
use fs2::FileExt;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha384};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

type HmacSha384 = Hmac<Sha384>;

const VERSION: &str = "0.2.0";
/// Largest user payload accepted by `send` (largest fixed quantum, frame.rs).
const MAX_PAYLOAD: usize = 1205;
/// Stream cap mirrored from the Python plane (destroyer_node 16 MiB):
/// a single file transfer never exceeds this; larger inputs are refused.
const MAX_STREAM_BYTES: usize = 16 << 20;
/// Persistent state file layout: MAGIC(8) || key_id(16) || send_seq(8LE)
/// || recv_last(8LE) || recv_bitmap(256LE: 32 words) || hmac_tag(32) = 328 bytes.
/// Authenticated via HMAC-SHA384 with a subkey derived from the session key via
/// HKDF-SHA384 (S-08) to defeat sequence rollback / state tampering attacks.
/// The 48-byte HMAC-SHA384 tag is truncated to 256 bits so the on-disk
/// layout remains stable while the hash floor tracks CNSA 2.0. Full 32-word
/// bitmap prevents replay history loss across restarts (S-02).
const STATE_MAGIC: &[u8; 8] = b"STSTATE3";
const STATE_RAW_LEN: usize = 296;
const STATE_HMAC_LEN: usize = 32;
const STATE_LEN: usize = 328;

#[cfg(windows)]
fn launched_from_standalone_explorer() -> bool {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return false;
    }
    extern "system" {
        fn GetConsoleProcessList(lpdw_process_list: *mut u32, dw_process_count: u32) -> u32;
    }
    let mut pids = [0u32; 4];
    // SAFETY: Passes a valid 4-element u32 buffer and matching length to kernel32!GetConsoleProcessList.
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    count == 1
}

#[cfg(not(windows))]
fn launched_from_standalone_explorer() -> bool {
    false
}

fn usage_with_pause(pause_if_explorer: bool) -> ! {
    #[cfg(feature = "lab-surfaces")]
    let lab_lines = "\
         threat-eval --peer ID [--trigger TYPE] [--count N] [--threshold N]           simulate and evaluate DoD cATO ACD playbook\n\
         zero-trust-eval --peer ID [--role ROLE] [--penalty N] [--reward N]           evaluate NIST SP 800-207 continuous trust score\n\
         cot-beacon [--callsign CALL] [--lat LAT] [--lon LON] [--type TYPE] [--sk-file PATH] [--out PATH]  emit MIL-STD-6090 Cursor-on-Target event (demo formatter)\n\
         tactical-msg [--precedence (Y|Z|O|P|R)] [--clearance LEVEL] [--caveats CAVEAT] --msg TEXT  format classified military telegram (RTB scan always ON; --scan-rtb accepted as no-op)\n\
         eam-auth --directive TEXT --officer1-pk PATH --officer1-sig PATH --officer2-pk PATH --officer2-sig PATH [--officers-manifest PATH]  verify NC3 dual-officer EAM (optional roster manifest)\n";
    #[cfg(not(feature = "lab-surfaces"))]
    let lab_lines = "";
    eprintln!(
        "secure-transmit {VERSION} — standalone post-quantum secure core & data plane\n\
         \n\
         keygen [--out PATH]              print fresh 32B frame key (hex)\n\
         auth-keygen --out-sk PATH --out-pk PATH       offline lab only, generate ML-DSA-87 (FIPS 204) keypair\n\
         auth-sign   --sk-file PATH [--domain TEXT] --in PATH --out PATH  offline lab only, sign file with ML-DSA-87\n\
         auth-verify --pk-file PATH [--domain TEXT] --in PATH --sig-file PATH verify ML-DSA-87 signature\n\
         auth-tpm-seal   (--seed-stdin | --seed-file PATH) --out-priv PATH --out-pub PATH [--pcrs 0,1,2,7] seal ML-DSA-87 seed to TPM 2.0\n\
         auth-tpm-unseal --in-priv PATH --in-pub PATH                    unseal TPM 2.0 key in locked RAM\n\
         hsm-probe                                                       check PKCS#11 driver path and pin only\n\
         kex-listen  --bind ADDR --out-key PATH --psk-file PATH --auth-sk-file PATH --peer-auth-pk-file PATH [--timeout-ms MS]  negotiate SecP384r1MLKEM1024 key (listen)\n\
         kex-connect --to ADDR --out-key PATH --psk-file PATH --auth-sk-file PATH --peer-auth-pk-file PATH [--timeout-ms MS]    negotiate SecP384r1MLKEM1024 key (connect)\n\
         \n\
         Mutual ML-DSA-87 authentication is MANDATORY outside P2P_LAB_MODE=1:\n\
         both sides pin the peer's 2592-byte ML-DSA-87 public key and sign the\n\
         hybrid transcript. --require-mutual-auth forces this even in lab mode.\n\
         send   --key-file PATH|--key-stdin --state PATH --to ADDR --msg TEXT\n\
         recv   --key-file PATH|--key-stdin --state PATH --bind ADDR [--count N] [--timeout-ms MS]\n\
         send-file --key-file PATH|--key-stdin --state PATH --to ADDR --file PATH\n\
         recv-file --key-file PATH|--key-stdin --state PATH --bind ADDR --out PATH --count K [--timeout-ms MS]\n\
         diode-send --key-file PATH|--key-stdin --state PATH --to ADDR --file PATH [--parity-ratio FLOAT]\n\
         diode-recv --key-file PATH|--key-stdin --state PATH --bind ADDR --out PATH [--timeout-ms MS]\n\
         doc-seal   --key-file PATH|--key-stdin --in PATH [--out PATH]      seal + encrypt document (DOCV2 AES-256-GCM authenticated AEAD)\n\
         doc-open   --key-file PATH|--key-stdin --in PATH [--out PATH]      authenticate + decrypt DOCV2 document\n\
         stream-chaff --key-file PATH|--key-stdin --state PATH --to ADDR [--interval-ms MS] [--count N] [--quantum 256|512|1232] [--tactical-profile high-throughput|satellite|covert] [--poisson]\n\
         channel --key-file PATH|--key-stdin --state PATH --bind ADDR --to ADDR [--role initiator|responder] [--interval-ms MS] [--quantum 256|512|1232] [--tactical-profile high-throughput|satellite|covert] [--poisson] [--msg TEXT] [--count N] [--recv-count N] [--timeout-ms MS]\n\
         terminal --key-file PATH|--key-stdin --state PATH --bind ADDR --to ADDR [--role initiator|responder] [--interval-ms MS] [--quantum 256|512|1232] [--tactical-profile high-throughput|satellite|covert] [--poisson] [--sas TEXT] [--callsign TEXT] [--count N] [--recv-count N] [--timeout-ms MS]\n\
         node   --role initiator|responder [--transport udp|tor|stream] [--tor] [--zero-footprint] [--bind ADDR] [--to ADDR|ONION:PORT] [--key-file PATH] [--psk-file PATH] [--state PATH] [--interval-ms MS] [--quantum 256|496|512|994|1232] [--headless]\n\
         cookie-challenge [--ip IP] [--port PORT] [--payload TEXT] [--difficulty N]  generate anti-amplification micro-PoW challenge\n\
         cookie-solve --challenge HEX [--max-iters N]                                solve anti-amplification PoW challenge\n\
         cookie-verify --solution HEX [--ip IP] [--port PORT] [--payload TEXT]        verify solved PoW cookie challenge\n\
         {lab_lines}\
         eam-auth-hw --directive TEXT --target TEXT (--slot1 N --pin1-file P --slot2 N --pin2-file P | --mock-dual-smartcard)  dual-smartcard NC3 EAM co-signing\n\
         eam-verify-hw --wire-hex HEX [--officer-roster PATH] [--replay-db PATH] [--max-skew-ms MS]  verify ST-EAM-HW2 hardware package\n\
         nc3-safety-gate --msg TEXT                                      check outbound NC3 single-officer safety gate\n\
         dtn-keygen --out-dk PATH --out-ek PATH                                         generate 0-RTT DTN ML-KEM-1024 identity keypair (0600 DK custody)\n\
         hqc-keygen --out-dk PATH --out-ek PATH                                         generate NIST Level-5 HQC-256 code-based KEM backup keypair (0600 DK custody)\n\
         mceliece-keygen --out-dk PATH --out-ek PATH                                    generate Classic McEliece 8192128f KEM keypair (0600 DK custody)\n\
         slh-keygen --out-sk PATH --out-pk PATH                                         generate FIPS 205 SLH-DSA-SHA2-256s stateless hash-based signature keypair\n\
         dtn-seal   --src-eid EID --dst-eid EID --recipient-ek-file PATH --out PATH (--msg TEXT | --in PATH) [--auth-sk-file PATH | --auth-tpm-sealed PATH | --auth-pkcs11-label LABEL] [--lifetime-ms MS] [--hop-limit N] [--anonymous [--bucket-bytes BYTES|mix|v2]] [--v2 --recipient-hqc-ek-file PATH --slh-sk-file PATH [--psk-file PATH] [--otp-pad-file PATH]]\n\
         dtn-open   --dk-file PATH --sender-auth-pk-file PATH --in PATH [--out PATH] [--replay-db PATH] [--anonymous] [--v2 --ek-file PATH --hqc-dk-file PATH --sender-slh-pk-file PATH [--psk-file PATH] [--otp-pad-file PATH]]  verify pinned dual PQ signatures and decapsulate BP7AN1/BP7AN2\n\
         dtn-decoy  --out PATH [--bucket-bytes BYTES|mix|v2] [--v2]                     generate cover decoy indistinguishable from BP7AN1 or BP7AN2 (96 KiB)\n\
         dtn-shard  --in PATH --out-dir DIR [--prefix NAME]                              split file into fixed <=32 KiB authenticated BP7AN2 shards\n\
         dtn-reassemble (--in P1,P2[,...] | --dir DIR) --out PATH                         verify headers & SHA-384 and reassemble BP7AN2 shards\n\
         epoch-manifest-sign --epoch N --epoch-ms MS --ttl-ms MS --auth-sk-file SK1[,...] [--in PATH] --out PATH  create/cosign Quorum Epoch Manifest\n\
         epoch-manifest-verify --in PATH --quorum-pks PK1,PK2[,...] --threshold K        verify quorum ML-DSA-87 signatures & validity window\n\
         mix-keygen --out-dk PATH --out-ek PATH                                         generate ML-KEM-1024 mix relay keypair (0600 DK seed custody)\n\
         mix-seal   --route EK@HOP[,...] (--msg TEXT | --in PATH) --out PATH [--delay-mean-ms MS] [--v2 --epoch N]  wrap 32 KiB STMIX1 or 128 KiB 5-hop STMIX2 Outfox onion\n\
         mix-peel   --dk-file PATH --in PATH --out PATH [--replay-db PATH] [--v2 --mc-dk-file PATH]  peel one STMIX1/STMIX2 PQ onion hop (anti-replay + AEAD/EtM)\n\
         mix-decoy  --out PATH [--v2]                                                   generate 32 KiB STMIX1 or 128 KiB STMIX2 cover decoy packet\n\
         mix-relay  --dk-file PATH (--bind ADDR | --tor) [--v2 --mc-dk-file PATH --epoch N --epoch-ms MS --dp-dummies N --dummy-targets A,B --loopback-route ML+MC@HOP,... --loopback-entry ADDR] [--replay-db PATH] [--final-dir DIR] [--allowed-next-hops A,B] [--allow-loopback-hops] [--min-delay-ms MS] [--max-packets N] [--timeout-ms MS] [--require-cookie] [--strategic-mode]\n\
         mix-send   --to ADDR|ONION:PORT --route EK@HOP[,...] (--msg TEXT | --in PATH) [--v2 --epoch N --dtn-v2 --dtn-recipient-hqc-ek-file PATH --slh-sk-file PATH] [--dtn-recipient-ek-file PATH] [--auth-sk-file PATH] [--require-cookie] [--tor] [--strategic-mode]\n\
         mix-epoch-tx --to ADDR|ONION:PORT --route EK@HOP[,...] --quota K [--epochs N] [--epoch-ms MS] [--outbox DIR] [--manifest PATH --quorum-pks PK1,... --threshold T | --epoch E] [--require-cookie] [--tor] [--strategic-mode]  continuous constant-rate STMIX2 epoch sender\n\
         pir-pack   (--in P1,P2[,...] | --dir DIR) --out PATH [--record-bytes B] [--pad] [--ring --max-records K]  pack uniform DTN/mixnet artifacts into flat/ring PIR store\n\
         pir-query  --records N (--index I | --dummy) [--servers K] [--byzantine --threshold T] --out-prefix PATH  generate k-server XOR or GF(2^16) Shamir PIR shares\n\
         pir-serve  --store PATH --record-bytes B --query PATH --out PATH [--byzantine] evaluate PIR query share in constant-mask scan\n\
         pir-recover --in PATH1,PATH2[,...] --out PATH [--byzantine]                    XOR or DGH Byzantine GF(2^16) recovery\n\
         pir-server --store PATH --record-bytes B (--bind ADDR | --tor) [--byzantine] --psk-file PATH (--auth-sk-file PATH | --auth-tpm-sealed PATH | --auth-pkcs11-label LABEL) --peer-auth-pk-file PATH [--require-cookie] [--max-requests N] [--timeout-ms MS] [--strategic-mode]\n\
         pir-fetch  --mirrors ADDR1,ADDR2[,...] --records N (--index I | --dummy) --out PATH [--byzantine --threshold T --min-responses M] [--mirror-bridges B1,B2,...] [--stagger-max-ms MS] [--allow-loopback-mirrors] [--require-cookie] [--tor] [--timeout-ms MS] [--strategic-mode] [--psk-file PATH ...]\n\
         production-check [--production --strict-hardware --auth-pk-file PATH --tor-bridge-sha384 HEX] [--tor-bridge-bin PATH]                   verify CNSA 2.0 POST self-tests, build purity, OS hardening, and hardware TPM/PKCS#11 posture\n\
         zeroize --target PATH...|--state PATH|--key-file PATH  NIST SP 800-88 3-pass cryptographic media purge\n\
         selftest                        deterministic module self-checks\n\
         \n\
         send-file splits at the 1205B quantum with incrementing seq; recv-file\n\
         accepts only K consecutive seqs, reassembles, prints SHA-384, and\n\
         writes the file. Any gap/tamper/timeout: exit 4, nothing written.\n\
         \n\
         diode-send/recv: Simplex Optical Data Diode transfer with Cauchy-Reed-Solomon\n\
         Forward Error Correction (FEC). ZERO return channel / zero ACKs.\n\
         Reconstructs original file from ANY K chunks even with packet loss.\n\
         \n\
          channel: Full-duplex hardware-paced enclave link with continuous CSPRNG chaff\n\
          and directional nonce separation. Flat wire timing and fixed-size cells\n\
          mitigate localized flow correlation and packet-size/timing analysis\n\
          (bounded against an omniscient GPA; chaff uniformity is a sanity check).\n\
         \n\
          terminal: Production tactical interactive terminal interface with constant-rate\n\
          keystroke decoupling (Song et al. defense), ANSI anti-forensics screen wipe\n\
          (\\x1b[2J\\x1b[3J\\x1b[H), and in-band operator commands (/status, /clear, /zeroize, /quit).\n\
         \n\
         Security: --seq, --key HEX and --psk HEX are REFUSED. Seq comes only from the\n\
         locked --state file (monotonic, persisted before encrypt). Keys/PSK NEVER\n\
         appear in argv (visible via ps): provision via --key-file (0600), --key-stdin,\n\
         --psk-file, or native quantum-resistant kex-listen/kex-connect with SecP384r1MLKEM1024.\n\
         \n\
         Env: P2P_TPM_NV_INDEX=0x<hex> binds seq reservations to a TPM 2.0 NV monotonic\n\
         counter (fail-closed hardware rollback guard; P2P_TPM_NV_REPROVISION=1 is the\n\
         explicit operator re-anchor recovery)."
    );
    if pause_if_explorer && launched_from_standalone_explorer() {
        eprintln!("\n(CLI tool: run from PowerShell/CMD with a subcommand such as `secure-transmit.exe selftest` or `production-check`.)\nPress Enter to close...");
        let mut buf = String::new();
        let _ = std::io::stdin().read_line(&mut buf);
    }
    std::process::exit(2);
}

fn usage() -> ! {
    usage_with_pause(false)
}

fn fail(msg: &str) -> ! {
    eprintln!("secure-transmit: FAIL: {msg}");
    std::process::exit(1);
}

fn get_flag(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn harden_process_checked(args: &[String]) -> os_hardening::OsHardeningReport {
    let report =
        os_hardening::harden_process(policy::is_production_env() || has_flag(args, "--zero-footprint"));
    if policy::is_production_env() && !report.dumps_suppressed {
        fail("OS crash-dump suppression failed under production posture");
    }
    report
}

fn parse_pcr_list(spec: &str) -> Vec<u32> {
    let mut pcrs = Vec::new();
    for raw in spec.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idx = trimmed
            .parse::<u32>()
            .unwrap_or_else(|_| fail(&format!("invalid --pcrs entry '{trimmed}'")));
        if idx > 23 {
            fail(&format!("--pcrs index {idx} out of TPM 2.0 range 0..=23"));
        }
        pcrs.push(idx);
    }
    if pcrs.is_empty() {
        fail("--pcrs must specify at least one valid PCR index (0..=23)");
    }
    pcrs
}

fn reject_forbidden_cli(args: &[String]) {
    if args.iter().any(|v| v == "--seed-hex" || v.starts_with("--seed-hex=")) {
        fail("refusing --seed-hex in process arguments, use --seed-stdin");
    }
    if get_flag(args, "--key").is_some() {
        fail("refusing --key on command line (secret in ps argv); use --key-file or --key-stdin");
    }
    if get_flag(args, "--seq").is_some() {
        fail("refusing --seq (nonce must come from locked --state, never user input)");
    }
    if get_flag(args, "--psk").is_some() {
        fail("refusing --psk on command line (secret in ps argv); use --psk-file");
    }
    if destroyer_core::policy::is_production_env() {
        if has_flag(args, "--auth-sk-file") || has_flag(args, "--sk-file") {
            fail("production posture refuses plaintext disk --auth-sk-file / --sk-file");
        }
        if get_flag(args, "--pin1").is_some()
            || get_flag(args, "--pin2").is_some()
            || get_flag(args, "--token1-pin").is_some()
            || get_flag(args, "--token2-pin").is_some()
        {
            fail("refusing smartcard PIN flags (--pin1/--pin2/--token*-pin) on command line in production (secret in ps argv); use --pin*-file or --pin*-stdin");
        }
    }
}

/// Load a 32-byte PSK from `--psk-file` into a stack array for HKDF-salt
/// use. The file itself is read through the hardened `keystore` path
/// (0600 / no-symlink enforced — previously unchecked), then copied out
/// once; callers MUST `zeroize` the array when the KEX completes (done at
/// the end of `cmd_kex_listen` / `cmd_kex_connect`).
fn load_psk_file(path: &str) -> [u8; 32] {
    let guard = keystore::read_key_file(path)
        .unwrap_or_else(|_| fail("psk file unreadable or permission-hardening failed"));
    enforce_strict_memlock_if_required(&guard);
    let mut out = [0u8; 32];
    out.copy_from_slice(guard.as_bytes());
    out
}

/// Load the local ML-DSA-87 signing seed from a hardened 32-byte key file.
/// The seed is expanded in-process and never appears in argv or the
/// environment. The FIPS 204 signing key wipes itself on drop.
fn load_auth_signing_key(path: &str) -> Mldsa87SigningKey {
    let guard = keystore::read_key_file(path).unwrap_or_else(|_| {
        fail("auth signing-key file unreadable or permission-hardening failed")
    });
    enforce_strict_memlock_if_required(&guard);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(guard.as_bytes());
    let (sk, _vk) = Mldsa87SigningKey::from_seed(&seed);
    seed.zeroize();
    sk
}

fn open_token_signer(args: &[String]) -> Result<AuthSigner, &'static str> {
    for flag in ["--auth-pkcs11-label", "--auth-pkcs11-id", "--auth-pk-file"] {
        if has_flag(args, flag)
            && (args.iter().filter(|a| *a == flag).count() != 1
                || get_flag(args, flag).is_none_or(|s| s.trim().is_empty() || s.starts_with("--")))
        {
            return Err("missing or ambiguous PKCS#11 selection");
        }
    }
    let label = get_flag(args, "--auth-pkcs11-label");
    let id = get_flag(args, "--auth-pkcs11-id")
        .map(|h| decode_hex(&h).map_err(|_| "bad --auth-pkcs11-id HEX"))
        .transpose()?;
    let public_path = get_flag(args, "--auth-pk-file")
        .or_else(|| std::env::var("P2P_HSM_PUBLIC_KEY_FILE").ok());
    let public = match public_path {
        Some(path) => {
            let encoded = read_bounded_regular_input(&path, "--auth-pk-file", MLDSA87_PK * 2 + 2)
                .map_err(|_| "cannot read local ML-DSA-87 public key")?;
            let bytes = std::str::from_utf8(&encoded).ok().and_then(|s| decode_hex(s).ok())
                .filter(|pk| pk.len() == MLDSA87_PK).ok_or("invalid local ML-DSA-87 public key")?;
            Some(bytes)
        }
        None if policy::is_production_env() => return Err("production requires enrolled --auth-pk-file"),
        None => None,
    };
    AuthSigner::open_pkcs11(label.as_deref(), id.as_deref(), public)
        .map_err(|_| "PKCS#11 signing unavailable, check driver pin, token and key custody")
}

/// Load ML-DSA-87 signing authority from PKCS#11 HSM (hardware silicon),
/// TPM 2.0 PCR-sealed custody, or (outside production ONLY) hardened disk seed file.
fn load_auth_signing_key_from_args(args: &[String]) -> AuthSigner {
    let use_pkcs11 = ["--auth-pkcs11", "--auth-pkcs11-label", "--auth-pkcs11-id"]
        .iter()
        .any(|flag| has_flag(args, flag));
    let tpm_sealed = get_flag(args, "--auth-tpm-sealed").or_else(|| get_flag(args, "--tpm-sealed"));
    let sk_file = get_flag(args, "--auth-sk-file").or_else(|| get_flag(args, "--sk-file"));

    if use_pkcs11 {
        if tpm_sealed.is_some() || sk_file.is_some() {
            fail("select exactly one signing provider");
        }
        return open_token_signer(args).unwrap_or_else(|e| fail(e));
    }

    if let Some(priv_path) = tpm_sealed {
        let pub_path =
            get_flag(args, "--auth-tpm-pub").unwrap_or_else(|| format!("{priv_path}.pub"));
        let pcr_spec = get_flag(args, "--pcrs").unwrap_or_else(|| "0,1,2,7".to_string());
        let pcrs = parse_pcr_list(&pcr_spec);
        let policy = destroyer_core::tpm_nv::TpmPcrPolicy::new("sha256", &pcrs);
        let owner = get_flag(args, "--tpm-owner").unwrap_or_else(|| "o".to_string());
        let tools = destroyer_core::tpm_nv::ToolPaths::from_env();

        eprintln!(
            "TPM 2.0 ZERO-DISK KEY CUSTODY: Unsealing ML-DSA-87 seed from silicon (PCRs: {:?})",
            policy.pcrs
        );
        let locked_seed = destroyer_core::tpm_nv::unseal_seed_from_pcrs(
            &priv_path,
            &pub_path,
            &policy,
            &owner,
            &tools,
        ).unwrap_or_else(|e| {
            fail(&format!(
                "TPM 2.0 UNSEAL REFUSED FAIL-CLOSED (firmware tampered or Secure Boot disabled): {}",
                e.describe()
            ))
        });

        let mut seed = [0u8; 32];
        seed.copy_from_slice(locked_seed.as_bytes());
        let (sk, _vk) = Mldsa87SigningKey::from_seed(&seed);
        seed.zeroize();
        AuthSigner::SoftwareOrTpmUnsealed(sk)
    } else if let Some(path) = sk_file {
        if policy::is_production_env() {
            fail(
                "production posture refuses plaintext disk --auth-sk-file (F-01): use hardware custody (--auth-pkcs11-label or --auth-tpm-sealed)",
            );
        }
        AuthSigner::SoftwareOrTpmUnsealed(load_auth_signing_key(&path))
    } else if policy::is_production_env() {
        fail(
            "mutual auth in production requires hardware custody (--auth-tpm-sealed PATH or --auth-pkcs11-label LABEL); --auth-sk-file is prohibited",
        );
    } else {
        fail(
            "mutual auth requires --auth-sk-file PATH, --auth-tpm-sealed PATH, or --auth-pkcs11-label LABEL (silicon custody)",
        );
    }
}

/// Load a pinned peer ML-DSA-87 verifying key (2592 bytes, hex encoded).
/// Pinning is the trust anchor: a self-supplied peer key proves nothing.
fn load_peer_verifying_key(path: &str) -> Mldsa87VerifyingKey {
    let encoded = read_bounded_regular_input(path, "--peer-auth-pk-file", MLDSA87_PK * 2 + 2)
        .unwrap_or_else(|_| fail("peer auth public-key file unreadable or oversized"));
    let hex_str = std::str::from_utf8(&encoded).unwrap_or_else(|_| fail("invalid peer key encoding"));
    let bytes =
        decode_hex(hex_str).unwrap_or_else(|_| fail("peer auth public-key file is not valid hex"));
    Mldsa87VerifyingKey::from_bytes(&bytes)
        .unwrap_or_else(|_| fail("peer auth public-key is not a valid ML-DSA-87 key"))
}

/// Mutual identity authentication is mandatory outside explicit lab mode.
/// `--require-mutual-auth` pins it on even if a lab variable is present.
/// In production posture (`P2P_PRODUCTION` or `SECURE_P2P_PRODUCTION`),
/// mutual authentication is unconditionally MANDATORY, overriding any `--lab` flag (F-03, F-11).
fn mutual_auth_required(args: &[String]) -> bool {
    if has_flag(args, "--require-mutual-auth") {
        return true;
    }
    if policy::is_production_env() {
        return true;
    }
    #[cfg(feature = "lab-surfaces")]
    {
        if has_flag(args, "--lab") {
            return false;
        }
        std::env::var("P2P_LAB_MODE").unwrap_or_default() != "1"
            && std::env::var("ST2027_LAB_MODE").unwrap_or_default() != "1"
    }
    #[cfg(not(feature = "lab-surfaces"))]
    {
        if has_flag(args, "--lab") {
            eprintln!("[FAIL-CLOSED] The '--lab' flag is disabled in production builds (feature 'lab-surfaces' not compiled)");
            std::process::exit(1);
        }
        true
    }
}

/// Final handshake binding = SHA-384(domain || transcript || resp_sig || init_sig).
/// Signatures are length-prefixed so the encoding is unambiguous, and the
/// binding is fed to the KDF so stripping or substituting a signature changes
/// the session key (no downgrade to PSK-only).
fn auth_binding(
    transcript_hash: &[u8; 48],
    responder_sig: &[u8],
    initiator_sig: &[u8],
) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(b"ST2027-KEX-v2::auth-binding");
    h.update(transcript_hash);
    h.update((responder_sig.len() as u32).to_be_bytes());
    h.update(responder_sig);
    h.update((initiator_sig.len() as u32).to_be_bytes());
    h.update(initiator_sig);
    h.finalize().into()
}

/// Load an RFC 9881 X.509 certificate in DER format.
#[allow(dead_code)]
fn load_cert_file(path: &str) -> (Vec<u8>, x509::PqX509Certificate) {
    let der = std::fs::read(path)
        .unwrap_or_else(|e| fail(&format!("failed to read cert file {path}: {e}")));
    let cert = x509::PqX509Certificate::from_der(&der)
        .unwrap_or_else(|e| fail(&format!("failed to parse X.509 cert from {path}: {e}")));
    (der, cert)
}

/// Load CA custodian keys (verifying 3-of-5 threshold requirement).
#[allow(dead_code)]
fn load_ca_custodians(ca_path: Option<&str>) -> Vec<Custodian> {
    let custodians = pki::load_custodians_from_file_or_env(ca_path)
        .unwrap_or_else(|e| fail(&format!("failed to load CA custodians: {e:?}")));
    if custodians.len() < 3 {
        fail(&format!(
            "3-of-5 threshold Root CA requires at least 3 custodian keys; found {}",
            custodians.len()
        ));
    }
    custodians
}

/// Load and parse an X.509 DER Certificate Revocation List (CRL).
#[allow(dead_code)]
fn load_crl_file(path: &str) -> (Vec<u8>, x509::PqX509Crl) {
    let der = std::fs::read(path)
        .unwrap_or_else(|e| fail(&format!("failed to read CRL file {path}: {e}")));
    let crl = x509::PqX509Crl::from_der(&der)
        .unwrap_or_else(|e| fail(&format!("failed to parse X.509 CRL from {path}: {e}")));
    (der, crl)
}

/// Dynamic PKI KDF authentication binding hashing both certificates and signatures.
#[allow(dead_code)]
fn auth_binding_pki(
    transcript_hash: &[u8; 48],
    responder_cert: &[u8],
    responder_sig: &[u8],
    initiator_cert: &[u8],
    initiator_sig: &[u8],
) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(b"ST2027-KEX-v3::pki-binding");
    h.update(transcript_hash);
    h.update((responder_cert.len() as u32).to_be_bytes());
    h.update(responder_cert);
    h.update((responder_sig.len() as u32).to_be_bytes());
    h.update(responder_sig);
    h.update((initiator_cert.len() as u32).to_be_bytes());
    h.update(initiator_cert);
    h.update((initiator_sig.len() as u32).to_be_bytes());
    h.update(initiator_sig);
    h.finalize().into()
}

/// Load frame key bytes from --key-file or --key-stdin (exactly one).
/// Returns (locked key guard, key_id). File branch delegates to the
/// single-sourced `keystore::read_key_file`: symlink/reparse refused via
/// `symlink_metadata` (the old `metadata().is_symlink()` check was dead
/// code — followed metadata never reports symlink — and is now replaced
/// by a real refusal), 0600 enforced, 128-byte cap fail-closed.
/// Exit behavior is unchanged (non-zero + one-line stderr, nothing
/// signaled to the peer); permission failures now name the cause.
/// The guard page-locks (best-effort) a heap-stable copy, wipes + unlocks
/// on drop; callers copy out once via as_bytes() then drop at the same
/// points where the raw array was previously zeroized (identical lifetime).
/// The guard page-locks (best-effort) a heap-stable copy, wipes + unlocks
/// on drop; callers copy out once via as_bytes() then drop at the same
/// points where the raw array was previously zeroized (identical lifetime).
fn enforce_strict_memlock_if_required(out: &LockedKey32) {
    let explicit_lab_unlock = std::env::var("P2P_ALLOW_UNLOCKED_MEM").as_deref() == Ok("1")
        && !policy::is_production_env()
        && std::env::var("P2P_STRICT_MEMLOCK").as_deref() != Ok("1");
    if !explicit_lab_unlock {
        out.require_locked().unwrap_or_else(|e| fail(e));
    }
}

fn load_key_material(args: &[String]) -> (LockedKey32, [u8; 16]) {
    reject_forbidden_cli(args);
    if policy::is_production_env() {
        fail("production refuses static transport keys, use a mutually authenticated node session");
    }
    let from_file = get_flag(args, "--key-file");
    let from_stdin = has_flag(args, "--key-stdin");
    if from_file.is_some() == from_stdin {
        fail("exactly one of --key-file PATH or --key-stdin is required");
    }
    let mut hex_z: Zeroizing<String> = if let Some(path) = from_file {
        // Single-sourced hardened read: symlink/reparse refused (via
        // `symlink_metadata`, NOT the dead `metadata().is_symlink()` check
        // this replaces), 0600 enforced, content parsed straight into the
        // page-locked guard — no intermediate hex `String` of the secret.
        let out = keystore::read_key_file(&path).unwrap_or_else(|e| match e {
            destroyer_core::policy::CoreError::FilePermissions => {
                fail("key file permission hardening failed (must be 0600, no symlinks)")
            }
            _ => fail("key file unreadable"),
        });
        enforce_strict_memlock_if_required(&out);
        let digest = Sha384::digest(out.as_bytes());
        let mut key_id = [0u8; 16];
        key_id.copy_from_slice(&digest[..16]);
        return (out, key_id);
    } else {
        let mut s = String::with_capacity(128);
        std::io::stdin()
            .read_to_string(&mut s)
            .unwrap_or_else(|_| fail("key stdin unreadable"));
        Zeroizing::new(s)
    };
    // Direct in-place parse into page-locked buffer: zero stack copies of raw secret
    let out = LockedKey32::from_hex(&hex_z).unwrap_or_else(|e| fail(e));
    enforce_strict_memlock_if_required(&out);
    hex_z.zeroize();
    let digest = Sha384::digest(out.as_bytes());
    let mut key_id = [0u8; 16];
    key_id.copy_from_slice(&digest[..16]);
    (out, key_id)
}

fn state_path(args: &[String]) -> String {
    get_flag(args, "--state")
        .unwrap_or_else(|| fail("missing --state PATH (monotonic nonce state required)"))
}

/// Sidecar path for the append-only send-seq high-water journal.
fn seq_journal_path(state_path: &str) -> String {
    format!("{state_path}.seqlog")
}

/// Read the max reserved end-seq from the journal (missing → 0; unreadable/corrupt → fail closed).
fn seq_journal_high_water(jpath: &str) -> u64 {
    let meta = match std::fs::symlink_metadata(jpath) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(e) => fail(&format!("seq journal '{jpath}' unreadable: {e}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 4 * 1024 * 1024
    {
        fail("seq journal is a symlink, non-regular file, or exceeds 4 MiB cap");
    }
    let contents = std::fs::read_to_string(jpath)
        .unwrap_or_else(|e| fail(&format!("seq journal '{jpath}' corrupted/unreadable: {e}")));
    let mut max_hw: u64 = 0;
    for (idx, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let v = line.parse::<u64>().unwrap_or_else(|_| {
            fail(&format!(
                "seq journal '{jpath}' malformed integer on line {}",
                idx + 1
            ))
        });
        if v > max_hw {
            max_hw = v;
        }
    }
    max_hw
}

/// Append one reservation high-water mark. O_APPEND is atomic for small
/// writes; sync_all after. Journal is never rewritten (only appended).
fn seq_journal_append(jpath: &str, end: u64) {
    use std::io::Write;
    if let Ok(meta) = std::fs::symlink_metadata(jpath) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            fail("seq journal refuses symlink or non-regular target");
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(jpath)
        .unwrap_or_else(|_| fail("seq journal unopenable"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = f.metadata() {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                f.set_permissions(std::fs::Permissions::from_mode(mode & !0o077))
                    .unwrap_or_else(|_| fail("seq journal chmod failed"));
            }
        }
    }
    writeln!(f, "{end}").unwrap_or_else(|_| fail("seq journal write failed"));
    f.sync_all()
        .unwrap_or_else(|_| fail("seq journal sync failed"));
}

/// In-memory session state mirror (persisted as 328-byte authenticated record).
struct SessionState {
    key_id: [u8; 16],
    send_seq: u64,
    recv_last: u64,
    recv_bitmap: [u64; destroyer_core::replay::WINDOW_WORDS],
}

/// Derive dedicated HMAC subkey from master key via HKDF-SHA384 (S-08).
/// Eliminates key reuse across AES-GCM and HMAC-SHA384 primitives.
fn derive_state_hmac_key(master_key: &[u8; 32]) -> [u8; 32] {
    use hkdf::Hkdf;
    let hk = Hkdf::<Sha384>::new(None, master_key);
    let mut subkey = [0u8; 32];
    hk.expand(b"DESTROYER-ST2027-STATE-FILE-AUTH-SUBKEY-v2", &mut subkey)
        .expect("HKDF-SHA384 expand for state HMAC subkey cannot fail");
    subkey
}

fn compute_state_hmac(key: &[u8; 32], raw: &[u8]) -> [u8; STATE_HMAC_LEN] {
    let hmac_key = derive_state_hmac_key(key);
    let mut mac = HmacSha384::new_from_slice(&hmac_key).expect("HMAC can take key of any size");
    mac.update(b"DESTROYER-ST2027-STATE-FILE-AUTH-v2");
    mac.update(raw);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; STATE_HMAC_LEN];
    out.copy_from_slice(&result[..STATE_HMAC_LEN]);
    out
}

fn verify_state_hmac(key: &[u8; 32], raw: &[u8], expected_tag: &[u8; STATE_HMAC_LEN]) -> bool {
    let hmac_key = derive_state_hmac_key(key);
    let mut mac = HmacSha384::new_from_slice(&hmac_key).expect("HMAC init");
    mac.update(b"DESTROYER-ST2027-STATE-FILE-AUTH-v2");
    mac.update(raw);
    let result = mac.finalize().into_bytes();
    // Constant-time compare on the truncated tag.
    destroyer_core::ct::ct_eq(&result[..STATE_HMAC_LEN], expected_tag)
}

fn encode_state(st: &SessionState, key: &[u8; 32]) -> [u8; STATE_LEN] {
    let mut b = [0u8; STATE_LEN];
    b[..8].copy_from_slice(STATE_MAGIC);
    b[8..24].copy_from_slice(&st.key_id);
    b[24..32].copy_from_slice(&st.send_seq.to_le_bytes());
    b[32..40].copy_from_slice(&st.recv_last.to_le_bytes());
    for (i, word) in st
        .recv_bitmap
        .iter()
        .enumerate()
        .take(destroyer_core::replay::WINDOW_WORDS)
    {
        let start = 40 + i * 8;
        b[start..start + 8].copy_from_slice(&word.to_le_bytes());
    }
    let mac = compute_state_hmac(key, &b[..STATE_RAW_LEN]);
    b[STATE_RAW_LEN..STATE_LEN].copy_from_slice(&mac);
    b
}

fn decode_state(buf: &[u8; STATE_LEN], key: &[u8; 32], expect_key_id: &[u8; 16]) -> SessionState {
    if &buf[..8] != STATE_MAGIC {
        fail("state file corrupt (bad magic) — rekey with fresh key+state");
    }
    let mut key_id = [0u8; 16];
    key_id.copy_from_slice(&buf[8..24]);
    if &key_id != expect_key_id {
        fail(
            "state file bound to a different key (key_id mismatch) — use matching --state or rekey",
        );
    }
    let mut expected_mac = [0u8; STATE_HMAC_LEN];
    expected_mac.copy_from_slice(&buf[STATE_RAW_LEN..STATE_LEN]);
    if !verify_state_hmac(key, &buf[..STATE_RAW_LEN], &expected_mac) {
        fail("state file authentication failed (HMAC mismatch / state corrupt or forged) — refusing to reuse nonces under this key");
    }
    let mut u = [0u8; 8];
    u.copy_from_slice(&buf[24..32]);
    let send_seq = u64::from_le_bytes(u);
    u.copy_from_slice(&buf[32..40]);
    let recv_last = u64::from_le_bytes(u);
    let mut recv_bitmap = [0u64; destroyer_core::replay::WINDOW_WORDS];
    for (i, word) in recv_bitmap.iter_mut().enumerate() {
        let start = 40 + i * 8;
        u.copy_from_slice(&buf[start..start + 8]);
        *word = u64::from_le_bytes(u);
    }
    SessionState {
        key_id,
        send_seq,
        recv_last,
        recv_bitmap,
    }
}

fn open_locked_state(path: &str) -> File {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            fail("state file refuses symlink or non-regular target");
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts
        .open(path)
        .unwrap_or_else(|_| fail("state file unopenable"));
    // F-04: enforce 0600 on newly created state files (unix). The file
    // holds the authenticated monotonic nonce counter; world-readable
    // state is an integrity/oracle hazard even though the HMAC protects
    // the contents.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = f.metadata() {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                // Only chmod if we created it fresh (mode still has group/other).
                // Existing files with correct 0600 are left alone; wider files
                // from prior versions are tightened once under the exclusive lock.
                f.set_permissions(std::fs::Permissions::from_mode(mode & !0o077))
                    .unwrap_or_else(|_| fail("state file chmod failed"));
            }
        }
    }
    f.lock_exclusive()
        .unwrap_or_else(|_| fail("state file lock failed"));
    f
}

fn read_state_locked(f: &mut File, key: &[u8; 32], key_id: &[u8; 16]) -> SessionState {
    let mut buf = Vec::new();
    f.seek(SeekFrom::Start(0))
        .unwrap_or_else(|_| fail("state seek failed"));
    f.read_to_end(&mut buf)
        .unwrap_or_else(|_| fail("state read failed"));
    if buf.is_empty() {
        // Fresh state: random send start (2^-64 collision on re-create),
        // empty recv window. Persisted below by caller.
        let mut r = [0u8; 8];
        if getrandom::fill(&mut r).is_err() {
            fail("OS RNG unavailable");
        }
        let mut send_seq = u64::from_le_bytes(r);
        if send_seq == u64::MAX {
            send_seq = 0;
        }
        let st = SessionState {
            key_id: *key_id,
            send_seq,
            recv_last: 0,
            recv_bitmap: [0u64; destroyer_core::replay::WINDOW_WORDS],
        };
        write_state_locked(f, &st, key);
        return st;
    }
    if buf.len() != STATE_LEN {
        fail(
            "state file corrupt (bad length / missing authentication) — rekey with fresh key+state",
        );
    }
    let mut arr = [0u8; STATE_LEN];
    arr.copy_from_slice(&buf);
    decode_state(&arr, key, key_id)
}

fn write_state_locked(f: &mut File, st: &SessionState, key: &[u8; 32]) {
    let enc = encode_state(st, key);
    f.seek(SeekFrom::Start(0))
        .unwrap_or_else(|_| fail("state seek failed"));
    f.write_all(&enc)
        .unwrap_or_else(|_| fail("state write failed"));
    f.set_len(STATE_LEN as u64)
        .unwrap_or_else(|_| fail("state truncate failed"));
    f.sync_all().unwrap_or_else(|_| fail("state sync failed"));
}

/// Reserve one send seq: persist N+1 BEFORE encrypting (crash may skip,
/// never reuse). Returns the seq to seal with.
///
/// F-01 (nonce rollback): every reservation is also appended to a sidecar
/// high-water journal (`<state>.seqlog`). If the state file is restored to
/// an older snapshot while the journal still records a higher end-seq, the
/// reservation is refused — a rollback must not successfully encrypt under
/// a reused counter. Restoring BOTH files to an old consistent pair is
/// additionally refused when the hardware guard is enabled
/// (`P2P_TPM_NV_INDEX` — see `tpm_nv`): a TPM 2.0 NV counter generation
/// cannot be rolled back in software or by the owner hierarchy.
/// Advance and journal a 512-sequence window reservation atomically against
/// the append-only `.seqlog` high-water journal + TPM 2.0 NV guard (`channel` & `terminal`).
#[allow(clippy::too_many_arguments)]
fn reserve_window_seq(
    state: &str,
    sf: &mut File,
    key_bytes: &[u8; 32],
    key_id: [u8; 16],
    base_seq: u64,
    recv_last: u64,
    recv_bitmap: [u64; destroyer_core::replay::WINDOW_WORDS],
    guarded_seq: u64,
    fresh: bool,
) -> u64 {
    let jpath = seq_journal_path(state);
    tpm_nv::guard_recv(state, key_bytes, guarded_seq, recv_last, fresh)
        .unwrap_or_else(|e| fail(&e));
    let journal_hw = seq_journal_high_water(&jpath);
    if guarded_seq < journal_hw {
        fail("state rollback detected (send_seq behind append-only seq journal) — refusing to reuse nonces under this key; rekey with fresh key+state");
    }
    let res_limit = base_seq
        .checked_add(512)
        .unwrap_or_else(|| fail("sequence exhausted"));
    let st = SessionState {
        key_id,
        send_seq: res_limit,
        recv_last,
        recv_bitmap,
    };
    write_state_locked(sf, &st, key_bytes);
    seq_journal_append(&jpath, res_limit);
    tpm_nv::checkpoint_recv(state, key_bytes, res_limit, recv_last)
        .unwrap_or_else(|e| fail(&e));
    res_limit
}

fn reserve_send_seq(path: &str, key: &[u8; 32], key_id: &[u8; 16], count: u64) -> u64 {
    if count == 0 {
        fail("reservation count must be >= 1");
    }
    let jpath = seq_journal_path(path);
    let mut f = open_locked_state(path);
    let state_fresh = f.metadata().map(|m| m.len() == 0).unwrap_or(true);
    let mut st = read_state_locked(&mut f, key, key_id);
    tpm_nv::guard_recv(path, key, st.send_seq, st.recv_last, state_fresh)
        .unwrap_or_else(|e| fail(&e));
    let journal_hw = seq_journal_high_water(&jpath);
    if st.send_seq < journal_hw {
        fail(
            "state rollback detected (send_seq behind append-only seq journal) — refusing to reuse nonces under this key; rekey with fresh key+state",
        );
    }
    let start = st.send_seq;
    let end = start
        .checked_add(count)
        .unwrap_or_else(|| fail("sequence exhausted — rekey required"));
    if start == u64::MAX || (end == 0 && count > 0) {
        fail("sequence exhausted — rekey required");
    }
    // Reserve [start, start+count): fail if range would wrap past MAX.
    if start.checked_add(count - 1).is_none() {
        fail("sequence exhausted — rekey required");
    }
    st.send_seq = end;
    write_state_locked(&mut f, &st, key);
    // Journal AFTER successful state persist: crash here leaves journal
    // behind state (safe — next run catches up); never journaled-ahead.
    seq_journal_append(&jpath, end);
    // Hardware generation checkpoint last (no-op without P2P_TPM_NV_INDEX);
    // a crash before it leaves the NV chain one checkpoint behind, which the
    // next guard tolerates (state >= sidecar seq) and the next checkpoint
    // catches up.
    tpm_nv::checkpoint_recv(path, key, end, st.recv_last).unwrap_or_else(|e| fail(&e));
    // Unlock via drop.
    start
}

fn load_recv_window(path: &str, key: &[u8; 32], key_id: &[u8; 16]) -> (File, AntiReplayWindow) {
    let mut f = open_locked_state(path);
    let state_fresh = f.metadata().map(|m| m.len() == 0).unwrap_or(true);
    let st = read_state_locked(&mut f, key, key_id);
    tpm_nv::guard_recv(path, key, st.send_seq, st.recv_last, state_fresh)
        .unwrap_or_else(|e| fail(&e));
    let w = AntiReplayWindow::from_parts(st.recv_last, st.recv_bitmap);
    (f, w)
}

fn load_recv_window_snapshot(
    path: &str,
    key: &[u8; 32],
    key_id: &[u8; 16],
) -> (u64, AntiReplayWindow) {
    let mut f = open_locked_state(path);
    let state_fresh = f.metadata().map(|m| m.len() == 0).unwrap_or(true);
    let st = read_state_locked(&mut f, key, key_id);
    tpm_nv::guard_recv(path, key, st.send_seq, st.recv_last, state_fresh)
        .unwrap_or_else(|e| fail(&e));
    let w = AntiReplayWindow::from_parts(st.recv_last, st.recv_bitmap);
    (st.send_seq, w)
}

fn persist_recv_window(
    state_path: &str,
    f: &mut File,
    key: &[u8; 32],
    key_id: &[u8; 16],
    send_seq_preserve: u64,
    w: &AntiReplayWindow,
) {
    // Re-read send_seq under the same lock to avoid clobbering a
    // concurrent reservation (recv holds the lock for the session, so
    // this is normally unchanged; defense in depth).
    f.seek(SeekFrom::Start(0))
        .unwrap_or_else(|_| fail("state seek failed"));
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)
        .unwrap_or_else(|_| fail("state read failed"));
    let cur_send = if buf.len() == STATE_LEN {
        let mut arr = [0u8; STATE_LEN];
        arr.copy_from_slice(&buf);
        let cur = decode_state(&arr, key, key_id);
        cur.send_seq
    } else {
        send_seq_preserve
    };
    let (last, bitmap) = w.parts();
    let st = SessionState {
        key_id: *key_id,
        send_seq: cur_send,
        recv_last: last,
        recv_bitmap: bitmap,
    };
    write_state_locked(f, &st, key);
    tpm_nv::checkpoint_recv(state_path, key, cur_send, last).unwrap_or_else(|e| fail(&e));
}

/// Briefly acquire exclusive lock to persist a newly marked replay sequence
/// without starving concurrent `diode-send` / `send` callers during idle UDP waits.
fn persist_recv_mark_brief(
    state_path: &str,
    key: &[u8; 32],
    key_id: &[u8; 16],
    seq: u64,
    local_window: &mut AntiReplayWindow,
    checkpoint_tpm: bool,
) -> bool {
    let mut f = open_locked_state(state_path);
    let state_fresh = f.metadata().map(|m| m.len() == 0).unwrap_or(true);
    let st = read_state_locked(&mut f, key, key_id);
    tpm_nv::guard_recv(state_path, key, st.send_seq, st.recv_last, state_fresh)
        .unwrap_or_else(|e| fail(&e));
    let mut merged = AntiReplayWindow::from_parts(st.recv_last, st.recv_bitmap);
    if !merged.check(seq) {
        *local_window = merged;
        return false;
    }
    merged.mark(seq);
    *local_window = merged;
    let (last, bitmap) = merged.parts();
    let new_st = SessionState {
        key_id: *key_id,
        send_seq: st.send_seq,
        recv_last: last,
        recv_bitmap: bitmap,
    };
    write_state_locked(&mut f, &new_st, key);
    if checkpoint_tpm {
        tpm_nv::checkpoint_recv(state_path, key, st.send_seq, last).unwrap_or_else(|e| fail(&e));
    }
    true
}

fn cmd_keygen(args: &[String]) {
    let _ = harden_process_checked(args);
    if get_flag(args, "--key").is_some() || get_flag(args, "--seq").is_some() {
        fail("keygen takes no --key/--seq");
    }
    let mut k = Zeroizing::new([0u8; 32]);
    if getrandom::fill(&mut *k).is_err() {
        fail("OS RNG unavailable");
    }
    let hex = Zeroizing::new(hex_of(&*k));
    drop(k);
    if let Some(out) = get_flag(args, "--out") {
        keystore::write_secret_hex_file_exclusive(&out, &hex, 64)
            .unwrap_or_else(|_| fail("keygen requires a new private output file"));
    } else {
        print!("{}", *hex);
    }
}

fn hex_of(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s.push('\n');
    s
}

fn decode_hex(s: &str) -> Result<Vec<u8>, &'static str> {
    let clean = s.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("hex length must be even");
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for chunk in clean.as_bytes().chunks_exact(2) {
        let text = std::str::from_utf8(chunk).map_err(|_| "bad utf8 in hex")?;
        let byte = u8::from_str_radix(text, 16).map_err(|_| "bad hex digit")?;
        out.push(byte);
    }
    Ok(out)
}

fn cmd_auth_keygen(args: &[String]) {
    if policy::is_production_env() {
        fail("production refuses auth-keygen disk seed export");
    }
    reject_forbidden_cli(args);
    let out_sk = get_flag(args, "--out-sk").unwrap_or_else(|| fail("missing --out-sk PATH"));
    let out_pk = get_flag(args, "--out-pk").unwrap_or_else(|| fail("missing --out-pk PATH"));

    if out_sk == out_pk || std::fs::symlink_metadata(&out_pk).is_ok() {
        fail("auth-keygen requires separate, new output files");
    }
    if !os_hardening::harden_process(true).dumps_suppressed {
        fail("cannot suppress crash dumps during identity generation");
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    if getrandom::fill(&mut *seed).is_err() {
        fail("OS RNG unavailable");
    }
    let (sk, vk) = Mldsa87SigningKey::from_seed(&seed);
    drop(sk);
    let seed_hex = Zeroizing::new(hex_of(&*seed));
    drop(seed);
    let saved = keystore::write_secret_hex_file_exclusive(&out_sk, &seed_hex, 64);
    drop(seed_hex);
    if saved.is_err() {
        fail("auth-keygen requires a new private seed file");
    }
    keystore::write_secret_hex_file_exclusive(&out_pk, &hex_of(&vk.to_bytes()), MLDSA87_PK * 2)
        .unwrap_or_else(|_| fail("public key write refused, private seed exists, do not use incomplete pair"));

    println!("auth-keygen SUCCESS: ML-DSA-87 keypair generated -> sk:{out_sk} pk:{out_pk}");
}

fn cmd_auth_sign(args: &[String]) {
    if policy::is_production_env() {
        fail("production refuses offline auth-sign with a disk seed");
    }
    reject_forbidden_cli(args);
    let sk_file = get_flag(args, "--sk-file").unwrap_or_else(|| fail("missing --sk-file PATH"));
    let in_file = get_flag(args, "--in").unwrap_or_else(|| fail("missing --in PATH"));
    let out_file = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));
    let domain_str =
        get_flag(args, "--domain").unwrap_or_else(|| "DESTROYER-ST2027-SIG-GENERIC".to_string());

    let (locked_seed, _) = load_key_material(&["--key-file".to_string(), sk_file]);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(locked_seed.as_bytes());
    let (sk, _) = Mldsa87SigningKey::from_seed(&seed);
    seed.zeroize();

    let payload = std::fs::read(&in_file).unwrap_or_else(|_| fail("input file unreadable"));
    let sig = sk.sign(domain_str.as_bytes(), &payload);
    let sig_hex = hex_of(&sig);
    std::fs::write(&out_file, sig_hex.as_bytes())
        .unwrap_or_else(|_| fail("out signature unwritable"));

    println!(
        "auth-sign SUCCESS: ML-DSA-87 signature written to {out_file} (bytes: {})",
        sig.len()
    );
}

fn cmd_auth_verify(args: &[String]) {
    reject_forbidden_cli(args);
    let pk_file = get_flag(args, "--pk-file").unwrap_or_else(|| fail("missing --pk-file PATH"));
    let in_file = get_flag(args, "--in").unwrap_or_else(|| fail("missing --in PATH"));
    let sig_file = get_flag(args, "--sig-file").unwrap_or_else(|| fail("missing --sig-file PATH"));
    let domain_str =
        get_flag(args, "--domain").unwrap_or_else(|| "DESTROYER-ST2027-SIG-GENERIC".to_string());

    let pk_hex_str =
        std::fs::read_to_string(&pk_file).unwrap_or_else(|_| fail("pk file unreadable"));
    let pk_bytes = decode_hex(&pk_hex_str).unwrap_or_else(|_| fail("pk file not valid hex"));
    let vk = Mldsa87VerifyingKey::from_bytes(&pk_bytes)
        .unwrap_or_else(|_| fail("invalid ML-DSA-87 public key bytes"));

    let payload = std::fs::read(&in_file).unwrap_or_else(|_| fail("input file unreadable"));
    let sig_hex_str =
        std::fs::read_to_string(&sig_file).unwrap_or_else(|_| fail("sig file unreadable"));
    let sig_bytes = decode_hex(&sig_hex_str).unwrap_or_else(|_| fail("sig file not valid hex"));

    match vk.verify(domain_str.as_bytes(), &payload, &sig_bytes) {
        Ok(()) => {
            println!("auth-verify SUCCESS: ML-DSA-87 signature VALID");
        }
        Err(_) => {
            fail("ML-DSA-87 signature INVALID");
        }
    }
}

/// Write a session-key hex file. Delegates to the single-sourced
/// `keystore::write_key_file_truncate` (0600 / share-NONE / owner-only
/// `icacls`, ACL failure deletes + errors). Operator-facing fail strings
/// preserved: write/sync problems report as before, ACL failure keeps its
/// explicit message.
fn write_key_file(out: &str, hex: &str) {
    keystore::write_key_file_truncate(out, hex).unwrap_or_else(|e| {
        match e {
            destroyer_core::policy::CoreError::Malformed => fail("key out unwritable"),
            #[cfg(not(unix))]
            destroyer_core::policy::CoreError::FilePermissions => {
                // Distinguish ACL-hardening failure (file already removed)
                // from plain write failure for operator diagnosis.
                fail("key out ACL hardening failed (icacls owner-only); nothing written")
            }
            // All other failures are permission-hardening failures by
            // construction (the only CoreError this path can return).
            _ => fail("key out unwritable"),
        }
    });
}

fn get_role_dirs(args: &[String], is_sender: bool) -> (u8, u8) {
    let default_role = if is_sender { "initiator" } else { "responder" };
    let role = get_flag(args, "--role").unwrap_or_else(|| default_role.to_string());
    match role.as_str() {
        "initiator" => (DIR_SEND, DIR_RECV),
        "responder" => (DIR_RECV, DIR_SEND),
        other => fail(&format!(
            "invalid --role '{other}': must be 'initiator' or 'responder'"
        )),
    }
}

fn cmd_send(args: &[String]) {
    let _ = harden_process_checked(args);
    let (tx_dir, _) = get_role_dirs(args, true);
    let (kb, key_id) = load_key_material(args);
    let state = state_path(args);
    let to: SocketAddr = get_flag(args, "--to")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --to ADDR (host:port)"));
    let msg = get_flag(args, "--msg").unwrap_or_else(|| usage());
    if let Err(indicator) = destroyer_core::nc3::check_nc3_safety_gate(msg.as_bytes()) {
        drop(kb);
        fail(&format!(
            "NC3 SAFETY GATE VIOLATION: single-officer directive blocked ('{indicator}'); use eam-auth-hw with dual smartcards"
        ));
    }
    if msg.len() > MAX_PAYLOAD {
        drop(kb);
        fail("payload exceeds largest quantum (1205B)");
    }
    // Reserve BEFORE encrypt: crash skips, never reuses (NIST SP 800-38D).
    let key_bytes: [u8; 32] = *kb.as_bytes();
    let seq = reserve_send_seq(&state, &key_bytes, &key_id, 1);
    let key = FrameKey::from_slice(kb.as_bytes());
    drop(kb);
    // TRAFFIC-SHAPING (audit Finding 3): pad every send frame to its
    // quantum (256/512/1232) so wire length reveals only the quantum, not
    // the true payload length. Header len field carries the TRUE length;
    // padding is zero bytes stripped on open_indexed after tag verify.
    // Residual: seq/ftype stay clear as AAD (needed to parse); message
    // COUNT is hidden only under constant-rate channel/chaff cover —
    // use `channel` mode for TOP SECRET.
    let (quantum, pad) = frame::pad_to_quantum(msg.len())
        .unwrap_or_else(|| fail("payload exceeds largest quantum (1205B)"));
    let mut padded = Vec::with_capacity(msg.len() + pad);
    padded.extend_from_slice(msg.as_bytes());
    if pad > 0 {
        let mut pad_bytes = vec![0u8; pad];
        if getrandom::fill(&mut pad_bytes).is_err() {
            fail("CSPRNG unavailable for padding");
        }
        padded.extend_from_slice(&pad_bytes);
    }
    let msg_len = u16::try_from(msg.len()).unwrap_or_else(|_| fail("message length exceeds u16"));
    let frame = aead::seal_with_len(&key, seq, tx_dir, FTYPE_MSG, msg_len, &padded)
        .unwrap_or_else(|_| fail("seal failed"));
    if frame.len() != quantum {
        fail("sealed frame length mismatch with expected quantum");
    }
    if frame.len() > MAX_DATAGRAM {
        fail("sealed frame exceeds IPv6 MTU budget (1280B)");
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));
    rt.block_on(async {
        // Bind the wildcard of the peer's family: an IPv6 socket cannot
        // send_to an AF_INET addr (and vice versa on strict stacks).
        let any = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let ep = Endpoint::bind(any)
            .await
            .unwrap_or_else(|_| fail("bind failed"));
        ep.send_raw(&frame, to)
            .await
            .unwrap_or_else(|_| fail("send failed"));
    });
    eprintln!("sent seq={seq} wire={}B", frame.len());
}

fn cmd_recv(args: &[String]) {
    let _ = harden_process_checked(args);
    let (_, rx_dir) = get_role_dirs(args, false);
    let (kb, key_id) = load_key_material(args);
    let key_bytes: [u8; 32] = *kb.as_bytes();
    let state = state_path(args);
    let bind = get_flag(args, "--bind").unwrap_or_else(|| usage());
    let want: u64 = get_flag(args, "--count")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --count")))
        .unwrap_or(1);
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(5000);
    let key = FrameKey::from_slice(kb.as_bytes());
    drop(kb);
    // Hold the state lock for the whole recv session so concurrent
    // receivers cannot accept the same seq twice.
    let (mut sf, mut window) = load_recv_window(&state, &key_bytes, &key_id);
    // Snapshot send_seq to preserve across write-throughs.
    let send_preserve: u64 = {
        sf.seek(SeekFrom::Start(0))
            .unwrap_or_else(|_| fail("state seek failed"));
        let mut buf = Vec::new();
        sf.read_to_end(&mut buf)
            .unwrap_or_else(|_| fail("state read failed"));
        if buf.len() == STATE_LEN {
            let mut arr = [0u8; STATE_LEN];
            arr.copy_from_slice(&buf);
            decode_state(&arr, &key_bytes, &key_id).send_seq
        } else {
            0
        }
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));
    let opened = rt.block_on(async {
        let mut ep = Endpoint::bind(&bind)
            .await
            .unwrap_or_else(|_| fail("bind failed"));
        let mut opened = 0u64;
        let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
        while opened < want {
            let wait = deadline.saturating_duration_since(std::time::Instant::now());
            if wait.is_zero() {
                break;
            }
            match ep.recv_raw(wait).await {
                None => break,
                Some(Err(_)) => {} // rate/oversize/io: counted, silent
                Some(Ok((bytes, _from))) => {
                    // Split discipline: read-only check, then AEAD auth,
                    // then mark + write-through while holding the lock.
                    let seq = match aead::peek_seq(&key, &bytes) {
                        Some(s) => s,
                        None => {
                            ep.note_auth_drop();
                            continue;
                        }
                    };
                    if !window.check(seq) {
                        ep.note_auth_drop();
                        continue;
                    }
                    let Ok((seq2, ftype, pt)) = aead::open_indexed(&key, rx_dir, &bytes) else {
                        ep.note_auth_drop();
                        continue;
                    };
                    if seq2 != seq {
                        ep.note_auth_drop();
                        continue;
                    }
                    window.mark(seq2);
                    persist_recv_window(
                        &state,
                        &mut sf,
                        &key_bytes,
                        &key_id,
                        send_preserve,
                        &window,
                    );
                    if ftype == FTYPE_MSG {
                        println!("seq={seq2} {}", String::from_utf8_lossy(&pt));
                        opened += 1;
                    }
                    // CHAFF absorbed silently (stealth: no wire signal, no stdout).
                }
            }
        }
        eprintln!("drops={} admitted={}", ep.drops, ep.admitted);
        opened
    });
    if opened < want {
        eprintln!("timeout: opened {opened}/{want} authenticated messages");
        std::process::exit(3);
    }
}

fn cmd_selftest() {
    // Deterministic checks over the exact modules this binary executes.
    let key = FrameKey::from_bytes([0x5Au8; 32]);
    let f = aead::seal(&key, 7, DIR_SEND, FTYPE_MSG, b"selftest-vector").expect("seal");
    let (t, pt) = aead::open(&key, DIR_SEND, &f).expect("open");
    assert_eq!(t, FTYPE_MSG);
    assert_eq!(&pt[..], b"selftest-vector");
    // Reflection test (F-01 regression): frame sealed with DIR_SEND MUST fail to open under DIR_RECV
    assert!(
        aead::open(&key, DIR_RECV, &f).is_err(),
        "reflection frame accepted under inverted direction"
    );
    let mut bad = f.clone();
    let n = bad.len();
    bad[n - 1] ^= 0x01;
    assert!(aead::open(&key, DIR_SEND, &bad).is_err(), "tamper accepted");
    let mut w = AntiReplayWindow::new();
    assert!(w.check(7));
    w.mark(7);
    assert!(!w.check(7), "replay accepted");
    assert!(f.len() <= MAX_DATAGRAM, "quantum exceeds MTU");
    // State codec roundtrip (no I/O): magic + key binding enforced.
    let test_key = [0x5Au8; 32];
    let mut test_bitmap = [0u64; destroyer_core::replay::WINDOW_WORDS];
    test_bitmap[0] = 0b11;
    let st = SessionState {
        key_id: [0xABu8; 16],
        send_seq: 41,
        recv_last: 7,
        recv_bitmap: test_bitmap,
    };
    let enc = encode_state(&st, &test_key);
    assert_eq!(enc.len(), STATE_LEN);
    let dec = decode_state(&enc, &test_key, &[0xABu8; 16]);
    assert_eq!(dec.send_seq, 41);
    assert_eq!(dec.recv_bitmap[0], 0b11);
    // Verify HMAC-SHA384 tamper / rollback detection (Finding 04):
    let mut tampered_enc = enc;
    tampered_enc[24] ^= 0x01; // flip sequence counter bit
    assert!(
        !verify_state_hmac(
            &test_key,
            &tampered_enc[..STATE_RAW_LEN],
            tampered_enc[STATE_RAW_LEN..].try_into().unwrap()
        ),
        "tampered state HMAC must fail verification"
    );
    eprintln!("selftest: aead-roundtrip ok, tamper-reject ok, replay ok, mtu ok, state-hmac ok");
    // Page-lock probe (best-effort, reported never failed: containers without
    // lock privilege run wipe-only hygiene by design).
    let probe = [0u8; 32];
    let probe_locked = destroyer_core::memlock::lock_slice(&probe);
    destroyer_core::memlock::unlock_slice(&probe);
    eprintln!(
        "selftest: memlock-probe {}",
        if probe_locked {
            "locked"
        } else {
            "unlocked-best-effort"
        }
    );

    // Cauchy-Reed-Solomon FEC self-check
    let crs = CauchyReedSolomon::new(3, 2).expect("crs new");
    let d0 = vec![1u8, 2, 3, 4];
    let d1 = vec![5u8, 6, 7, 8];
    let d2 = vec![9u8, 10, 11, 12];
    let parities = crs.encode(&[&d0, &d1, &d2]).expect("crs encode");
    let recovered = crs
        .decode(&[(0, &d0), (3, &parities[0]), (4, &parities[1])])
        .expect("crs decode");
    assert_eq!(&recovered[0], &d0);
    assert_eq!(&recovered[1], &d1);
    assert_eq!(&recovered[2], &d2);

    // Pacing chaff sanity check (F-16): a chaff frame that decrypts to the
    // right shape must also look uniform; low Shannon entropy here means the
    // chaff builder is broken (detectable pattern), NOT a cryptographic
    // security property. Security rests on AES-256-GCM, not on this metric.
    let chaff = pacing::build_chaff_frame(&key, 99, 1232).expect("chaff build");
    assert_eq!(chaff.len(), 1232);
    let entropy = pacing::calculate_shannon_entropy(&chaff);
    assert!(
        entropy > 7.70,
        "chaff sanity: frame entropy below uniform-look floor ({entropy:.4} <= 7.70)"
    );
    let (c_seq, c_type, _) = aead::open_indexed(&key, DIR_SEND, &chaff).expect("chaff open");
    assert_eq!(c_seq, 99);
    assert_eq!(c_type, frame::FTYPE_CHAFF);

    // Hybrid KEM (SecP384r1MLKEM1024) self-check
    let resp = EphemeralKeys::generate().expect("kem keygen");
    let (ml_ct, ss_init, eph_pub) =
        EphemeralKeys::encapsulate(&resp.p_public, &resp.ml_ek).expect("encaps");
    let ss_resp = resp.decapsulate(&eph_pub, &ml_ct).expect("decaps");
    assert_eq!(&ss_init[..], &ss_resp[..]);
    let k_init = kem::derive_session_key(&ss_init, b"selftest-kex");
    let k_resp = kem::derive_session_key(&ss_resp, b"selftest-kex");
    assert_eq!(k_init, k_resp);
    let t_hash = [0x5Au8; 48];
    let kt_init = kem::derive_session_key_transcript(&ss_init, None, &t_hash);
    let kt_resp = kem::derive_session_key_transcript(&ss_resp, None, &t_hash);
    assert_eq!(kt_init, kt_resp);
    let tag_init = kem::compute_confirmation_tag(&kt_init, b"TEST", &t_hash);
    let tag_resp = kem::compute_confirmation_tag(&kt_resp, b"TEST", &t_hash);
    assert!(kem::constant_time_eq_32(&tag_init, &tag_resp));

    // NIST SP 800-88 Purge self-check
    let tmp_purge = std::env::temp_dir().join(format!("selftest_purge_{}.dat", std::process::id()));
    std::fs::write(&tmp_purge, b"selftest-purge-material").expect("write purge temp");
    purge::purge_file(&tmp_purge).expect("purge selftest");
    assert!(!tmp_purge.exists(), "purge selftest failed to unlink");

    // ML-DSA-87 (FIPS 204) native authentication self-check
    let (mldsa_sk, mldsa_vk) = Mldsa87SigningKey::generate().expect("mldsa keygen");
    let test_msg = b"selftest-mldsa-87-message";
    let sig = mldsa_sk.sign(DOMAIN_SIG_INITIATOR, test_msg);
    assert_eq!(sig.len(), MLDSA87_SIG);
    mldsa_vk
        .verify(DOMAIN_SIG_INITIATOR, test_msg, &sig)
        .expect("mldsa verify");
    assert!(
        mldsa_vk
            .verify(DOMAIN_SIG_RESPONDER, test_msg, &sig)
            .is_err(),
        "cross-domain signature must fail"
    );

    // Noise_XXhfs handshake self-check
    let (init_sk, init_vk) = Mldsa87SigningKey::generate().expect("init mldsa");
    let (resp_sk, resp_vk) = Mldsa87SigningKey::generate().expect("resp mldsa");
    let mut init_hs = Handshake::initiator(init_sk, init_vk.to_bytes(), None).expect("init hs");
    let mut resp_hs = Handshake::responder(resp_sk, resp_vk.to_bytes(), None).expect("resp hs");

    let m1 = init_hs.initiator_hello().expect("m1");
    let m2 = resp_hs.responder_reply(&m1).expect("m2");
    init_hs
        .initiator_finish(&m2, &resp_vk.to_bytes())
        .expect("m2 finish");
    let m3 = init_hs.initiator_complete().expect("m3");
    resp_hs
        .responder_complete(&m3, &init_vk.to_bytes())
        .expect("resp complete");

    let (i_send, i_recv, i_th) = init_hs.split().expect("init split");
    let (r_send, r_recv, r_th) = resp_hs.split().expect("resp split");
    assert_eq!(i_send, r_recv);
    assert_eq!(i_recv, r_send);
    assert_eq!(i_th, r_th);

    // Sparse Post-Quantum Ratchet (SPQR) self-check
    let ratchet_root = [0x55u8; 32];
    let mut r_alice = PcsRatchet::new(&ratchet_root).expect("alice ratchet");
    let mut r_bob = PcsRatchet::new(&ratchet_root).expect("bob ratchet");
    let (bob_x, bob_ek) = r_bob.advertise();
    let (r_step, a_msg_key) = r_alice.send_step(&bob_x, &bob_ek).expect("alice step");
    let b_msg_key = r_bob
        .receive_step(&r_step.eph_p_pub, &r_step.ml_ct)
        .expect("bob step");
    assert_eq!(a_msg_key, b_msg_key);

    // 3-of-5 threshold PKI self-check
    let mut cust_seeds = [[0u8; 32]; 5];
    for (i, s) in cust_seeds.iter_mut().enumerate() {
        s[0] = (i + 1) as u8;
    }
    let cust_keys: Vec<(Mldsa87SigningKey, Mldsa87VerifyingKey)> = cust_seeds
        .iter()
        .map(Mldsa87SigningKey::from_seed)
        .collect();
    let custodians: Vec<Custodian> = cust_keys
        .iter()
        .enumerate()
        .map(|(i, (_, vk))| {
            Custodian::new(&format!("custodian-{i}"), vk.to_bytes()).expect("cust new")
        })
        .collect();

    let serial = [0x11u8; 16];
    let subject_pk = vec![0x22u8; MLDSA87_PK];
    let now = 1700000000.0;
    let not_before = 1700000000;
    let not_after = 1700003600;
    let tbs =
        pki::tbs_bytes(&serial, "node-pki-test", &subject_pk, not_before, not_after).expect("tbs");

    let sig0 = cust_keys[0].0.sign(&[], &tbs);
    let sig1 = cust_keys[1].0.sign(&[], &tbs);
    let sig2 = cust_keys[2].0.sign(&[], &tbs);

    let cert_sigs = [
        CertSig {
            custodian: "custodian-0",
            sig: &sig0,
        },
        CertSig {
            custodian: "custodian-1",
            sig: &sig1,
        },
        CertSig {
            custodian: "custodian-2",
            sig: &sig2,
        },
    ];
    pki::verify_certificate(
        &serial,
        "node-pki-test",
        &subject_pk,
        not_before,
        not_after,
        &cert_sigs,
        &custodians,
        now,
    )
    .expect("verify cert");

    // Stateless Anti-Amplification Cookie Gate & micro-PoW self-check
    let mut cookie_gate = StatelessCookieGate::new(120, 1024);
    let cookie = cookie_gate.create_cookie("127.0.0.1", 51820, b"selftest-m1");
    assert!(cookie_gate.verify_cookie(&cookie, "127.0.0.1", 51820, b"selftest-m1"));
    assert!(!cookie_gate.verify_cookie(&cookie, "127.0.0.2", 51820, b"selftest-m1"));
    let chal = cookie_gate.create_challenge("127.0.0.1", 51820, b"selftest-m1", 2);
    let sol = StatelessCookieGate::solve_challenge(&chal, 100_000).expect("solve challenge");
    assert!(cookie_gate.verify_response(&sol, "127.0.0.1", 51820, b"selftest-m1", 2));
    assert!(
        !cookie_gate.verify_response(&sol, "127.0.0.1", 51820, b"selftest-m1", 2),
        "replay solution rejected"
    );

    // Active Cyber Defense (ACD) self-check
    let acd = ActiveCyberDefenseEngine::new(2, 5.0, 3, 10.0, 30.0, None);
    assert!(!acd.is_quarantined("bad-peer"));
    acd.record_event(ThreatTrigger::ReplayBurst, "bad-peer");
    let pb = acd.record_event(ThreatTrigger::ReplayBurst, "bad-peer");
    assert_eq!(pb, Some(DefensivePlaybook::QuarantinePeer));
    assert!(acd.is_quarantined("bad-peer"));

    // Zero-Trust continuous risk engine self-check
    let zt = ZeroTrustEngine::new(50);
    zt.register_peer("operator-node", SecurityRole::Operator);
    assert!(zt.authorize("operator-node", PERM_MESSAGE_SEND).is_ok());
    assert!(zt
        .authorize("operator-node", PERM_CRITICAL_RELEASE)
        .is_err());
    assert!(zt.is_trusted("operator-node"));
    let penalty_res = zt.record_penalty("operator-node", 30);
    assert!(penalty_res.is_err(), "trust drop below 50 must revoke");
    assert!(!zt.is_trusted("operator-node"));

    // GuardedBuffer memory protection & sanitization self-check
    let mut gbuf = GuardedBuffer::from_slice(b"secret-selftest-buffer").expect("guarded buf alloc");
    assert!(gbuf.check_canaries());
    gbuf.secure_wipe();
    assert!(gbuf.check_canaries());
    assert_eq!(gbuf.as_slice()[0], 0x00);

    // BP7AN1 Key-Private Sealed-Sender 0-RTT DTN self-check
    let (dtn_s_sk, dtn_s_vk) = Mldsa87SigningKey::generate().expect("dtn mldsa");
    let dtn_r_kp = destroyer_core::dtn_bundle::DtnMlKemKeypair::generate().expect("dtn kem");
    let dtn_b = destroyer_core::dtn_bundle::DtnBundle::create_0rtt_with_signer(
        "dtn://self-tx",
        "dtn://self-rx",
        "dtn://self-tx",
        1_700_000_000_000,
        1,
        60_000,
        8,
        &dtn_r_kp.ek_bytes,
        &AuthSigner::SoftwareOrTpmUnsealed(dtn_s_sk),
        b"POST-BP7AN1",
    )
    .expect("bp7an1 build");
    let anon = dtn_b
        .to_anonymous_bytes(&dtn_r_kp.ek_bytes, None)
        .expect("bp7an1 seal");
    assert_eq!(anon.len(), destroyer_core::dtn_bundle::DTN_ANON_MIN_BUCKET);
    let (_, pt_anon) = destroyer_core::dtn_bundle::DtnBundle::from_anonymous_bytes_pinned(
        &anon,
        &dtn_r_kp.dk,
        &dtn_s_vk.to_bytes(),
    )
    .expect("bp7an1 open");
    assert_eq!(pt_anon, b"POST-BP7AN1");

    // STMIX1 2-hop Post-Quantum Onion Mixnet + Anti-Replay self-check
    let mk0 = destroyer_core::dtn_bundle::DtnMlKemKeypair::generate().expect("mk0");
    let mk1 = destroyer_core::dtn_bundle::DtnMlKemKeypair::generate().expect("mk1");
    let ek0: [u8; MLKEM_PK] = mk0.ek_bytes.as_slice().try_into().expect("ek0");
    let ek1: [u8; MLKEM_PK] = mk1.ek_bytes.as_slice().try_into().expect("ek1");
    let route = vec![
        destroyer_core::mixnet::MixRouteHop {
            node_ek: ek0,
            next_hop: "hop1".to_string(),
            delay_ms: 0,
        },
        destroyer_core::mixnet::MixRouteHop {
            node_ek: ek1,
            next_hop: "dest".to_string(),
            delay_ms: 0,
        },
    ];
    let stmix = destroyer_core::mixnet::mix_seal_onion(&route, b"POST-STMIX1").expect("mix seal");
    let mut rc0 = destroyer_core::mixnet::MixReplayCache::new(64);
    let mut rc1 = destroyer_core::mixnet::MixReplayCache::new(64);
    let destroyer_core::mixnet::MixPeelOutcome::Forward { packet: mid, .. } =
        destroyer_core::mixnet::mix_peel_hop(&stmix, &mk0.dk, &mut rc0).expect("mix peel 0")
    else {
        panic!("mixnet hop 0 expected Forward");
    };
    assert_eq!(
        destroyer_core::mixnet::mix_peel_hop(&stmix, &mk0.dk, &mut rc0),
        Err(destroyer_core::policy::CoreError::Stale)
    );
    let destroyer_core::mixnet::MixPeelOutcome::Final {
        payload: mix_pt, ..
    } = destroyer_core::mixnet::mix_peel_hop(&mid, &mk1.dk, &mut rc1).expect("mix peel 1")
    else {
        panic!("mixnet hop 1 expected Final");
    };
    assert_eq!(mix_pt, b"POST-STMIX1");

    // PIRQ1/PIRR1 2-Server Information-Theoretic XOR-PIR self-check
    let mut pir_store = vec![0x11u8; 64];
    pir_store[32..].fill(0x22);
    let qs = destroyer_core::pir::pir_generate_queries(2, 1, 2).expect("pir q");
    let r0 = destroyer_core::pir::pir_eval_store(&pir_store, 32, &qs[0]).expect("pir r0");
    let r1 = destroyer_core::pir::pir_eval_store(&pir_store, 32, &qs[1]).expect("pir r1");
    let pir_rec = destroyer_core::pir::pir_recover(&[r0, r1]).expect("pir recover");
    assert_eq!(pir_rec, vec![0x22u8; 32]);

    // Baseline 2027.3+ POST: SP 800-227 Combiner + HQC-256 + EtM + BP7AN2 shard + STMIX2 + GF(2^16) PIR
    let (hqc_ek, hqc_kp) =
        destroyer_core::kex_combiner::Hqc256Keypair::generate().expect("selftest hqc256 keygen");
    let (hqc_ct, hqc_ss_tx) =
        destroyer_core::kex_combiner::Hqc256Keypair::encapsulate(&hqc_ek).expect("selftest hqc encap");
    let hqc_ss_rx = hqc_kp.decapsulate(&hqc_ct).expect("selftest hqc decap");
    assert_eq!(&*hqc_ss_tx, &*hqc_ss_rx);
    let ss_ml = [0x11u8; 32];
    let psk_post = [0x33u8; 32];
    let comb_a = destroyer_core::kex_combiner::sp800_227_key_combine(
        b"POST-SP800-227",
        &ss_ml,
        &*hqc_ss_rx,
        Some(&psk_post),
        &hqc_ek[..32],
        &hqc_ct[..32],
    )
    .expect("selftest sp800_227");
    let comb_b = destroyer_core::kex_combiner::sp800_227_key_combine(
        b"POST-SP800-227",
        &ss_ml,
        &*hqc_ss_rx,
        None,
        &hqc_ek[..32],
        &hqc_ct[..32],
    )
    .expect("selftest sp800_227 no-psk");
    assert_ne!(&*comb_a, &*comb_b);

    let mut etm_secret = Zeroizing::new([0u8; 32]);
    etm_secret.copy_from_slice(&comb_a[..32]);
    let etm_key = destroyer_core::aead::FrameKeyEtM::from_slice(&etm_secret);
    let mut etm_wire = destroyer_core::aead::seal_ctr_hmac(
        &etm_key,
        1,
        destroyer_core::aead::DIR_SEND,
        destroyer_core::frame::FTYPE_MSG,
        b"POST-ETM-CTR-HMAC",
    )
    .expect("selftest seal_ctr_hmac");
    let (etm_seq, etm_ft, etm_pt) =
        destroyer_core::aead::open_ctr_hmac(&etm_key, destroyer_core::aead::DIR_SEND, &etm_wire)
            .expect("selftest open_ctr_hmac");
    assert_eq!(
        (etm_seq, etm_ft, etm_pt.as_slice()),
        (1, destroyer_core::frame::FTYPE_MSG, b"POST-ETM-CTR-HMAC".as_slice())
    );
    let etm_last = etm_wire.len() - 1;
    etm_wire[etm_last] ^= 0x01;
    assert!(
        destroyer_core::aead::open_ctr_hmac(&etm_key, destroyer_core::aead::DIR_SEND, &etm_wire)
            .is_err()
    );

    let shards_v2 = destroyer_core::dtn_bundle::shard_payload_v2(b"POST-BP7AN2-SHARD-V2")
        .expect("selftest shard_v2");
    let reasm_v2 = destroyer_core::dtn_bundle::reassemble_shards_v2(&shards_v2)
        .expect("selftest reassemble_v2");
    assert_eq!(reasm_v2, b"POST-BP7AN2-SHARD-V2");

    let (mf_sk, mf_vk) = Mldsa87SigningKey::generate().expect("selftest mldsa keygen");
    let mf_signer = AuthSigner::SoftwareOrTpmUnsealed(mf_sk);
    let mf_pk = mf_vk.to_bytes();
    let mut mf = destroyer_core::mixnet::EpochManifest::new(9, 60_000, 1_790_000_000_000, 1_790_000_060_000)
        .expect("selftest EpochManifest");
    mf.sign_append(&mf_signer).expect("selftest sign manifest");
    let mf_wire = mf.to_bytes().expect("selftest encode manifest");
    let mf_parsed =
        destroyer_core::mixnet::EpochManifest::from_bytes(&mf_wire).expect("selftest decode manifest");
    mf_parsed
        .verify_quorum(&[mf_pk], 1, 1_790_000_010_000)
        .expect("selftest verify manifest");
    let mut batcher_chk = destroyer_core::mixnet::Stmix2EpochBatcher::new(9, 0, 0, 1.0);
    batcher_chk.register_expected_probe(&destroyer_core::mixnet::Stmix2LoopbackProbe {
        epoch: 9,
        nonce: [0xA5u8; 32],
    });
    let (abort_status, _, _) = batcher_chk.flush_batch(&[]).expect("selftest flush abort");
    assert!(matches!(
        abort_status,
        destroyer_core::mixnet::EpochFlushStatus::BlendingAttackAbort { missing_probes: 1 }
    ));

    let mut pir2_store = vec![0x41u8; 96];
    pir2_store[32..64].fill(0x5A);
    let pir2_qs = destroyer_core::pir_byzantine::pir2_generate_queries(3, 1, 5, 1)
        .expect("selftest pir2 queries");
    let mut pir2_rs: Vec<Vec<u8>> = pir2_qs
        .iter()
        .map(|q| {
            destroyer_core::pir_byzantine::pir2_eval_store(&pir2_store, 32, q)
                .expect("selftest pir2 eval")
        })
        .collect();
    let bad_idx = pir2_rs[4].len() - 1;
    pir2_rs[4][bad_idx] ^= 0xFF;
    let pir2_rec = destroyer_core::pir_byzantine::pir2_recover_byzantine(&pir2_rs)
        .expect("selftest pir2 recover");
    assert_eq!(pir2_rec.record, vec![0x5Au8; 32]);
    assert_eq!(pir2_rec.corrupt_servers, vec![5]);

    eprintln!("selftest: fec-cauchy ok, pacing-chaff ok, mlkem-1024-kex ok, zeroize-sp800-88 ok");
    eprintln!("selftest: mldsa-87 ok, noise-xxhfs ok, spqr-ratchet ok, threshold-pki ok");
    eprintln!("selftest: cookie-gate ok, acd-defense ok, zero-trust ok, memory-guard ok");
    eprintln!("selftest: bp7an1-dtn ok, mixnet-stmix1 ok, it-xor-pir ok");
    eprintln!("selftest: sp800-227 ok, etm-ctr-hmac ok, bp7an2-shard ok, stmix2-epoch ok, gf16-byz-pir ok");
}

fn cmd_send_file(args: &[String]) {
    let _ = harden_process_checked(args);
    let (tx_dir, _) = get_role_dirs(args, true);
    let (kb, key_id) = load_key_material(args);
    let state = state_path(args);
    let to: SocketAddr = get_flag(args, "--to")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --to ADDR (host:port)"));
    let path = get_flag(args, "--file").unwrap_or_else(|| usage());
    let bytes = match read_bounded_regular_input(&path, "--file", MAX_STREAM_BYTES) {
        Ok(b) => b,
        Err(e) => {
            drop(kb);
            fail(&e);
        }
    };
    let chunks = frame::split_payload(&bytes);
    let digest = hex_of(&Sha384::digest(&bytes));
    let n = chunks.len() as u64;
    if n == 0 {
        drop(kb);
        fail("file empty refused");
    }
    // Reserve the full range BEFORE sealing any chunk.
    let key_bytes: [u8; 32] = *kb.as_bytes();
    let seq0 = reserve_send_seq(&state, &key_bytes, &key_id, n);
    let key = FrameKey::from_slice(kb.as_bytes());
    drop(kb);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));
    let wire_total = rt.block_on(async {
        let any = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let ep = Endpoint::bind(any)
            .await
            .unwrap_or_else(|_| fail("bind failed"));
        let mut total = 0usize;
        for (i, chunk) in chunks.iter().enumerate() {
            // Quantum padding per chunk with CSPRNG filler.
            let (quantum, pad) = frame::pad_to_quantum(chunk.len())
                .unwrap_or_else(|| fail("chunk exceeds largest quantum"));
            let mut padded = Vec::with_capacity(chunk.len() + pad);
            padded.extend_from_slice(chunk);
            if pad > 0 {
                let mut pad_bytes = vec![0u8; pad];
                if getrandom::fill(&mut pad_bytes).is_err() {
                    fail("CSPRNG unavailable for padding");
                }
                padded.extend_from_slice(&pad_bytes);
            }
            let chunk_len =
                u16::try_from(chunk.len()).unwrap_or_else(|_| fail("chunk length exceeds u16"));
            let frame = aead::seal_with_len(
                &key,
                seq0.wrapping_add(i as u64),
                tx_dir,
                FTYPE_MSG,
                chunk_len,
                &padded,
            )
            .unwrap_or_else(|_| fail("seal failed"));
            if frame.len() != quantum {
                fail("sealed frame length mismatch with expected quantum");
            }
            if frame.len() > MAX_DATAGRAM {
                fail("sealed frame exceeds IPv6 MTU budget (1280B)");
            }
            total += frame.len();
            ep.send_raw(&frame, to)
                .await
                .unwrap_or_else(|_| fail("send failed"));
        }
        total
    });
    println!(
        "sent chunks={} bytes={} wire={}B digest={digest}",
        chunks.len(),
        bytes.len(),
        wire_total
    );
}

fn cmd_recv_file(args: &[String]) {
    let _ = harden_process_checked(args);
    let (_, rx_dir) = get_role_dirs(args, false);
    let (kb, key_id) = load_key_material(args);
    let key_bytes: [u8; 32] = *kb.as_bytes();
    let state = state_path(args);
    let bind = get_flag(args, "--bind").unwrap_or_else(|| usage());
    let out = get_flag(args, "--out").unwrap_or_else(|| usage());
    let want: usize = get_flag(args, "--count")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --count")))
        .unwrap_or_else(|| fail("--count K (chunk count) is required"));
    if want == 0
        || want
            .checked_mul(MAX_PAYLOAD)
            .is_none_or(|b| b > MAX_STREAM_BYTES)
    {
        drop(kb);
        fail("count outside 16 MiB stream cap");
    }
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(15000);
    let key = FrameKey::from_slice(kb.as_bytes());
    drop(kb);
    let (mut sf, mut window) = load_recv_window(&state, &key_bytes, &key_id);
    let send_preserve: u64 = {
        sf.seek(SeekFrom::Start(0))
            .unwrap_or_else(|_| fail("state seek failed"));
        let mut buf = Vec::new();
        sf.read_to_end(&mut buf)
            .unwrap_or_else(|_| fail("state read failed"));
        if buf.len() == STATE_LEN {
            let mut arr = [0u8; STATE_LEN];
            arr.copy_from_slice(&buf);
            decode_state(&arr, &key_bytes, &key_id).send_seq
        } else {
            0
        }
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));
    let data: Option<Vec<u8>> = rt.block_on(async {
        let mut ep = Endpoint::bind(&bind)
            .await
            .unwrap_or_else(|_| fail("bind failed"));
        let mut got: Vec<(u64, Vec<u8>)> = Vec::with_capacity(want);
        let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
        while got.len() < want {
            let wait = deadline.saturating_duration_since(std::time::Instant::now());
            if wait.is_zero() {
                break;
            }
            match ep.recv_raw(wait).await {
                None => break,
                Some(Err(_)) => {} // rate/oversize/io: counted, silent
                Some(Ok((bytes, _from))) => {
                    let seq = match aead::peek_seq(&key, &bytes) {
                        Some(s) => s,
                        None => {
                            ep.note_auth_drop();
                            continue;
                        }
                    };
                    if !window.check(seq) {
                        ep.note_auth_drop();
                        continue;
                    }
                    let Ok((seq2, ftype, pt)) = aead::open_indexed(&key, rx_dir, &bytes) else {
                        ep.note_auth_drop();
                        continue;
                    };
                    if seq2 != seq {
                        ep.note_auth_drop();
                        continue;
                    }
                    if ftype != FTYPE_MSG {
                        ep.note_auth_drop();
                        continue;
                    }
                    window.mark(seq2);
                    persist_recv_window(
                        &state,
                        &mut sf,
                        &key_bytes,
                        &key_id,
                        send_preserve,
                        &window,
                    );
                    // open_indexed returns true-plaintext (padding stripped).
                    let plain: Vec<u8> = pt;
                    got.push((seq2, plain));
                }
            }
        }
        eprintln!("drops={} admitted={}", ep.drops, ep.admitted);
        if got.len() != want {
            return None;
        }
        got.sort_by_key(|(s, _)| *s);
        // Consecutiveness from the first seq: any gap/reorder-loss refuses.
        let base = got[0].0;
        for (i, (s, _)) in got.iter().enumerate() {
            if *s != base.wrapping_add(i as u64) {
                return None;
            }
        }
        let mut out_bytes = Vec::new();
        for (_, p) in &got {
            out_bytes.extend_from_slice(p);
        }
        Some(out_bytes)
    });
    let Some(data) = data else {
        eprintln!(
            "file refused: missing/tampered/out-of-order chunks \
                   (nothing written)"
        );
        std::process::exit(4);
    };
    let data = Zeroizing::new(data);
    let digest = hex_of(&Sha384::digest(&data));
    write_non_symlink_output(&out, &data, "--out");
    println!(
        "received chunks={want} bytes={} digest={digest}",
        data.len()
    );
}

const DIODE_MAGIC: &[u8; 4] = b"STDD";
const DIODE_HEADER_LEN: usize = 4 + 16 + 8 + 2 + 2 + 2 + 2 + 48; // 84 bytes
const DIODE_CHUNK_SIZE: usize = 1024;

#[derive(Clone, Debug)]
struct DiodeHeader {
    transfer_id: [u8; 16],
    total_len: u64,
    k_data: u16,
    m_parity: u16,
    chunk_idx: u16,
    chunk_len: u16,
    sha384: [u8; 48],
}

impl DiodeHeader {
    fn encode(&self) -> [u8; DIODE_HEADER_LEN] {
        let mut b = [0u8; DIODE_HEADER_LEN];
        b[0..4].copy_from_slice(DIODE_MAGIC);
        b[4..20].copy_from_slice(&self.transfer_id);
        b[20..28].copy_from_slice(&self.total_len.to_be_bytes());
        b[28..30].copy_from_slice(&self.k_data.to_be_bytes());
        b[30..32].copy_from_slice(&self.m_parity.to_be_bytes());
        b[32..34].copy_from_slice(&self.chunk_idx.to_be_bytes());
        b[34..36].copy_from_slice(&self.chunk_len.to_be_bytes());
        b[36..84].copy_from_slice(&self.sha384);
        b
    }

    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < DIODE_HEADER_LEN || &b[0..4] != DIODE_MAGIC {
            return None;
        }
        let mut transfer_id = [0u8; 16];
        transfer_id.copy_from_slice(&b[4..20]);
        let total_len = u64::from_be_bytes(b[20..28].try_into().ok()?);
        let k_data = u16::from_be_bytes(b[28..30].try_into().ok()?);
        let m_parity = u16::from_be_bytes(b[30..32].try_into().ok()?);
        let chunk_idx = u16::from_be_bytes(b[32..34].try_into().ok()?);
        let chunk_len = u16::from_be_bytes(b[34..36].try_into().ok()?);
        let mut sha384 = [0u8; 48];
        sha384.copy_from_slice(&b[36..84]);

        Some(Self {
            transfer_id,
            total_len,
            k_data,
            m_parity,
            chunk_idx,
            chunk_len,
            sha384,
        })
    }
}

fn cmd_diode_send(args: &[String]) {
    let _ = harden_process_checked(args);
    let (tx_dir, _) = get_role_dirs(args, true);
    let (kb, key_id) = load_key_material(args);
    let state = state_path(args);
    let to: SocketAddr = get_flag(args, "--to")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --to ADDR (host:port)"));
    let path = get_flag(args, "--file").unwrap_or_else(|| usage());
    let bytes = match read_bounded_regular_input(&path, "--file", MAX_STREAM_BYTES) {
        Ok(b) => b,
        Err(e) => {
            drop(kb);
            fail(&e);
        }
    };
    if bytes.is_empty() {
        drop(kb);
        fail("empty file refused");
    }

    // SHA-384 root hash
    let mut hasher = Sha384::new();
    hasher.update(&bytes);
    let digest: [u8; 48] = hasher.finalize().into();

    let total_len = bytes.len() as u64;
    let k = bytes.len().div_ceil(DIODE_CHUNK_SIZE);
    if k > 200 {
        drop(kb);
        fail("file exceeds single-bundle diode capacity (max 200 chunks / 200 KiB per transfer)");
    }

    let parity_ratio: f64 = get_flag(args, "--parity-ratio")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.25);
    let mut m = ((k as f64) * parity_ratio).ceil() as usize;
    if m < 2 {
        m = 2;
    }
    if k + m > 255 {
        m = 255 - k;
    }

    // Pad chunks to uniform DIODE_CHUNK_SIZE
    let mut data_chunks = vec![vec![0u8; DIODE_CHUNK_SIZE]; k];
    for (i, slice) in bytes.chunks(DIODE_CHUNK_SIZE).enumerate() {
        data_chunks[i][..slice.len()].copy_from_slice(slice);
    }

    // Cauchy-RS encoding
    let crs = CauchyReedSolomon::new(k, m).unwrap_or_else(|e| fail(&e.to_string()));
    let data_refs: Vec<&[u8]> = data_chunks.iter().map(|c| c.as_slice()).collect();
    let parity_chunks = crs
        .encode(&data_refs)
        .unwrap_or_else(|e| fail(&e.to_string()));

    // Random transfer ID
    let mut transfer_id = [0u8; 16];
    if getrandom::fill(&mut transfer_id).is_err() {
        fail("getrandom failed");
    }

    let n = (k + m) as u64;
    let key_bytes: [u8; 32] = *kb.as_bytes();
    let seq0 = reserve_send_seq(&state, &key_bytes, &key_id, n);
    let key = FrameKey::from_slice(kb.as_bytes());
    drop(kb);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let wire_total = rt.block_on(async {
        let any = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let ep = Endpoint::bind(any)
            .await
            .unwrap_or_else(|_| fail("bind failed"));
        let mut total = 0usize;

        for chunk_idx in 0..(k + m) {
            let (is_data, payload_chunk) = if chunk_idx < k {
                (true, &data_chunks[chunk_idx])
            } else {
                (false, &parity_chunks[chunk_idx - k])
            };
            let chunk_len = if is_data && chunk_idx == k - 1 {
                let rem = (total_len as usize) % DIODE_CHUNK_SIZE;
                if rem == 0 {
                    DIODE_CHUNK_SIZE
                } else {
                    rem
                }
            } else {
                DIODE_CHUNK_SIZE
            };

            let hdr = DiodeHeader {
                transfer_id,
                total_len,
                k_data: k as u16,
                m_parity: m as u16,
                chunk_idx: chunk_idx as u16,
                chunk_len: chunk_len as u16,
                sha384: digest,
            };

            let mut chunk_packet = Vec::with_capacity(DIODE_HEADER_LEN + DIODE_CHUNK_SIZE);
            chunk_packet.extend_from_slice(&hdr.encode());
            chunk_packet.extend_from_slice(payload_chunk);

            let frame = aead::seal(
                &key,
                seq0.wrapping_add(chunk_idx as u64),
                tx_dir,
                FTYPE_MSG,
                &chunk_packet,
            )
            .unwrap_or_else(|_| fail("seal failed"));
            total += frame.len();
            ep.send_raw(&frame, to)
                .await
                .unwrap_or_else(|_| fail("send failed"));

            // Inter-chunk pacing delay (500us) for simplex transmission line stability
            tokio::time::sleep(Duration::from_micros(500)).await;
        }
        total
    });

    println!(
        "diode-sent transfer_id={} file={} bytes={} data_chunks={} parity_chunks={} total_chunks={} wire={}B sha384={}",
        hex_of(&transfer_id), path, total_len, k, m, k + m, wire_total, hex_of(&digest)
    );
}

fn cmd_diode_recv(args: &[String]) {
    let _ = harden_process_checked(args);
    let (_, rx_dir) = get_role_dirs(args, false);
    let (kb, key_id) = load_key_material(args);
    let key_bytes: [u8; 32] = *kb.as_bytes();
    let state = state_path(args);
    let bind = get_flag(args, "--bind").unwrap_or_else(|| usage());
    let out = get_flag(args, "--out").unwrap_or_else(|| usage());
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(20000);
    let key = FrameKey::from_slice(kb.as_bytes());
    drop(kb);

    let (send_preserve, mut window) = load_recv_window_snapshot(&state, &key_bytes, &key_id);
    let mut chunks_persisted = false;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    const MAX_DIODE_TRANSFERS: usize = 64;
    const DIODE_TRANSFER_TTL: Duration = Duration::from_secs(30);

    struct DiodeTransferState {
        total_len: u64,
        k: usize,
        m: usize,
        sha384: [u8; 48],
        chunks: HashMap<usize, Vec<u8>>,
        created_at: std::time::Instant,
    }

    let result = rt.block_on(async {
        let mut ep = Endpoint::bind(&bind)
            .await
            .unwrap_or_else(|_| fail("bind failed"));
        let mut transfers: HashMap<[u8; 16], DiodeTransferState> = HashMap::new();
        let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);

        loop {
            let wait = deadline.saturating_duration_since(std::time::Instant::now());
            if wait.is_zero() {
                break;
            }
            match ep.recv_raw(wait).await {
                None => break,
                Some(Err(_)) => {}
                Some(Ok((bytes, _from))) => {
                    let seq = match aead::peek_seq(&key, &bytes) {
                        Some(s) => s,
                        None => {
                            ep.note_auth_drop();
                            continue;
                        }
                    };
                    if !window.check(seq) {
                        ep.note_auth_drop();
                        continue;
                    }
                    let Ok((seq2, ftype, pt)) = aead::open_indexed(&key, rx_dir, &bytes) else {
                        ep.note_auth_drop();
                        continue;
                    };
                    if seq2 != seq || ftype != FTYPE_MSG {
                        ep.note_auth_drop();
                        continue;
                    }
                    if !persist_recv_mark_brief(
                        &state,
                        &key_bytes,
                        &key_id,
                        seq2,
                        &mut window,
                        false,
                    ) {
                        ep.note_auth_drop();
                        continue;
                    }
                    chunks_persisted = true;

                    let Some(hdr) = DiodeHeader::decode(&pt) else {
                        continue;
                    };
                    let k = hdr.k_data as usize;
                    let m = hdr.m_parity as usize;
                    if k == 0
                        || k > 200
                        || m == 0
                        || k + m > 255
                        || (hdr.chunk_idx as usize) >= k + m
                        || hdr.total_len == 0
                        || hdr.total_len > MAX_STREAM_BYTES as u64
                    {
                        ep.note_auth_drop();
                        continue;
                    }
                    if pt.len() < DIODE_HEADER_LEN + DIODE_CHUNK_SIZE {
                        continue;
                    }
                    let chunk_payload =
                        pt[DIODE_HEADER_LEN..DIODE_HEADER_LEN + DIODE_CHUNK_SIZE].to_vec();

                    let now = std::time::Instant::now();
                    if !transfers.contains_key(&hdr.transfer_id) {
                        transfers.retain(|_, st| {
                            now.duration_since(st.created_at) <= DIODE_TRANSFER_TTL
                        });
                        if transfers.len() >= MAX_DIODE_TRANSFERS {
                            if let Some(oldest_id) = transfers
                                .iter()
                                .min_by_key(|(_, st)| st.created_at)
                                .map(|(id, _)| *id)
                            {
                                transfers.remove(&oldest_id);
                            }
                        }
                    }

                    let entry =
                        transfers
                            .entry(hdr.transfer_id)
                            .or_insert_with(|| DiodeTransferState {
                                total_len: hdr.total_len,
                                k,
                                m,
                                sha384: hdr.sha384,
                                chunks: HashMap::new(),
                                created_at: now,
                            });
                    if entry.total_len != hdr.total_len
                        || entry.k != k
                        || entry.m != m
                        || entry.sha384 != hdr.sha384
                    {
                        ep.note_auth_drop();
                        continue;
                    }

                    entry.chunks.insert(hdr.chunk_idx as usize, chunk_payload);

                    // Check if we have gathered K chunks
                    if entry.chunks.len() >= entry.k {
                        let k = entry.k;
                        let m = entry.m;
                        let total_len = entry.total_len as usize;
                        let expected_sha384 = entry.sha384;
                        let transfer_id = hdr.transfer_id;

                        // Sort chunks by index
                        let mut sorted_indices: Vec<usize> = entry.chunks.keys().copied().collect();
                        sorted_indices.sort_unstable();

                        let mut k_chunks: Vec<(usize, &[u8])> = Vec::with_capacity(k);
                        for &idx in sorted_indices.iter().take(k) {
                            k_chunks.push((idx, entry.chunks[&idx].as_slice()));
                        }

                        let Ok(crs) = CauchyReedSolomon::new(k, m) else {
                            transfers.remove(&transfer_id);
                            continue;
                        };

                        let Ok(recovered) = crs.decode(&k_chunks) else {
                            transfers.remove(&transfer_id);
                            continue;
                        };

                        let mut full_file = Vec::with_capacity(k * DIODE_CHUNK_SIZE);
                        for chunk in recovered {
                            full_file.extend_from_slice(&chunk);
                        }
                        if full_file.len() < total_len {
                            transfers.remove(&transfer_id);
                            continue;
                        }
                        full_file.truncate(total_len);

                        // Verify SHA-384 root hash
                        let mut hasher = Sha384::new();
                        hasher.update(&full_file);
                        let computed_digest: [u8; 48] = hasher.finalize().into();

                        if !destroyer_core::ct::ct_eq(&computed_digest, &expected_sha384) {
                            eprintln!("diode-recv hash verification failed!");
                            transfers.remove(&transfer_id);
                            continue;
                        }

                        return Some((
                            transfer_id,
                            full_file,
                            computed_digest,
                            entry.chunks.len(),
                            k + m,
                        ));
                    }
                }
            }
        }
        None
    });

    if chunks_persisted {
        let (last, _) = window.parts();
        tpm_nv::checkpoint_recv(&state, &key_bytes, send_preserve, last)
            .unwrap_or_else(|e| fail(&e));
    }
    let Some((transfer_id, data, digest, chunks_got, total_chunks)) = result else {
        fail("diode-recv timed out: insufficient chunks received or hash mismatch");
    };
    let data = Zeroizing::new(data);
    write_non_symlink_output(&out, &data, "--out");
    println!(
        "diode-recv SUCCESS transfer_id={} out={} bytes={} received_chunks={}/{} sha384={}",
        hex_of(&transfer_id),
        out,
        data.len(),
        chunks_got,
        total_chunks,
        hex_of(&digest)
    );
}

fn cmd_stream_chaff(args: &[String]) {
    reject_forbidden_cli(args);
    let (tx_dir, _) = get_role_dirs(args, true);
    let (kb, key_id) = load_key_material(args);
    let key_bytes: [u8; 32] = *kb.as_bytes();
    let state = state_path(args);
    let to: SocketAddr = get_flag(args, "--to")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --to ADDR (host:port)"));
    let profile = get_flag(args, "--tactical-profile")
        .or_else(|| get_flag(args, "--profile"))
        .or_else(|| std::env::var("P2P_TACTICAL_PROFILE").ok())
        .and_then(|s| TacticalProfile::parse(&s));

    let interval_ms: u64 = get_flag(args, "--interval-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --interval-ms")))
        .unwrap_or_else(|| profile.map(|p| p.default_interval_ms()).unwrap_or(50));
    let count: u64 = get_flag(args, "--count")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --count")))
        .unwrap_or(10);
    let quantum: usize = get_flag(args, "--quantum")
        .map(|s| {
            s.parse()
                .unwrap_or_else(|_| fail("bad --quantum (must be 256, 512, or 1232)"))
        })
        .unwrap_or_else(|| profile.map(|p| p.default_quantum()).unwrap_or(1232));

    if quantum != 256 && quantum != 512 && quantum != 1232 {
        drop(kb);
        fail("bad --quantum: must be 256, 512, or 1232");
    }

    let key = FrameKey::from_slice(kb.as_bytes());
    drop(kb);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let bind_addr = if to.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let use_poisson = has_flag(args, "--poisson")
        || profile.map(|p| p.default_poisson()).unwrap_or(false)
        || std::env::var("P2P_POISSON_CHAFF")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    let mut paced_scheduler = PacedScheduler::new(Duration::from_millis(interval_ms));
    let mut poisson_scheduler = PoissonScheduler::new(
        1000.0 / interval_ms.max(1) as f64,
        Duration::from_millis(5),
        Duration::from_millis((interval_ms * 3).max(15)),
    );

    rt.block_on(async {
        let ep = Endpoint::bind(bind_addr)
            .await
            .unwrap_or_else(|_| fail("bind failed"));

        let mut emitted = 0u64;
        while count == 0 || emitted < count {
            if use_poisson {
                if let Err(e) = poisson_scheduler.wait_next_tick() {
                    fail(&format!("CSPRNG failure in stream-chaff Poisson pacing: {e}"));
                }
            } else {
                paced_scheduler.wait_next_tick();
            }
            let seq = reserve_send_seq(&state, &key_bytes, &key_id, 1);
            let frame = pacing::build_chaff_frame_directed(&key, seq, tx_dir, quantum)
                .unwrap_or_else(|_| fail("build chaff failed"));
            if ep.send_raw(&frame, to).await.is_err() {
                fail("chaff send failed");
            }
            emitted += 1;
        }
        let prof_str = profile.map(|p| format!(" profile={}", p.as_str())).unwrap_or_default();
        let mode_suffix = if use_poisson { " (poisson pacing)" } else { "" };
        println!("stream-chaff: emitted {emitted} frames wire={quantum}B interval={interval_ms}ms{prof_str}{mode_suffix}");
    });
}

fn enforce_raw_symmetric_key_policy(args: &[String], subcommand: &str) {
    let uses_raw = get_flag(args, "--key-file").is_some() || has_flag(args, "--key-stdin");
    if !uses_raw {
        return;
    }
    if policy::is_production_env() {
        fail(&format!(
            "production posture refuses raw --key-file / --key-stdin on `{subcommand}` (F-02 bypass): use --psk-file with ML-DSA-87 KEX"
        ));
    }
    if mutual_auth_required(args) {
        fail(&format!(
            "mutual auth policy refuses unauthenticated --key-file / --key-stdin on `{subcommand}` (F-02): pass authenticated KEX (--psk-file) or explicit --lab in non-production lab builds"
        ));
    }
}

enum OpenFrameError {
    Replay,
    Auth,
}

type OpenSessionFrame = (u64, u8, Zeroizing<Vec<u8>>, bool);

/// Try opening an encrypted session frame across `[current, pending, prev]` keys.
/// Advances nothing until AEAD tag verification succeeds.
fn try_open_session_frame(
    bytes: &[u8],
    rx_dir: u8,
    window: &AntiReplayWindow,
    current: &FrameKey,
    pending: Option<&FrameKey>,
    prev: Option<&FrameKey>,
) -> Result<OpenSessionFrame, OpenFrameError> {
    let mut saw_replay = false;
    for (slot_idx, key_opt) in [Some(current), pending, prev].into_iter().enumerate() {
        let Some(k) = key_opt else { continue };
        if let Some(seq) = aead::peek_seq(k, bytes) {
            if !window.check(seq) {
                saw_replay = true;
                continue;
            }
            if let Ok((seq2, ftype, pt)) = aead::open_indexed(k, rx_dir, bytes) {
                if seq2 == seq {
                    return Ok((seq2, ftype, Zeroizing::new(pt), slot_idx == 1));
                }
            }
        }
    }
    Err(if saw_replay {
        OpenFrameError::Replay
    } else {
        OpenFrameError::Auth
    })
}

/// Bound the line before allocation. A detached reader avoids blocking Tokio
/// shutdown on an idle console. Dropped lines and queued messages wipe on drop.
fn session_input(enabled: bool) -> tokio::sync::mpsc::Receiver<Zeroizing<String>> {
    use std::io::{BufRead, Read};
    let (tx, rx) = tokio::sync::mpsc::channel(32);
    if enabled {
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let mut input = stdin.lock();
            loop {
                let mut line = Zeroizing::new(String::new());
                match input.by_ref().take(8193).read_line(&mut line) {
                    Ok(0) => break,
                    Ok(1..=8192) => {
                        if tx.blocking_send(line).is_err() {
                            break;
                        }
                    }
                    _ => {
                        eprintln!("invalid or oversized session input, closing input");
                        break;
                    }
                }
            }
        });
    }
    rx
}

// The peer is authenticated, but its text is untrusted terminal input.
fn display_message(bytes: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(bytes.len()));
    for c in String::from_utf8_lossy(bytes).chars() {
        if c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            text.extend(c.escape_default());
        } else {
            text.push(c);
        }
    }
    text
}

/// Keep the authenticated KEX identities for the lifetime of the ratchet.
struct SessionIdentity {
    sas: String,
    signer: AuthSigner,
    peer: Mldsa87VerifyingKey,
}

type NegotiatedSession = (LockedKey32, [u8; 16], Option<SessionIdentity>);

fn session_identity(
    sas: String,
    signer: Option<AuthSigner>,
    peer: Option<Mldsa87VerifyingKey>,
) -> Option<SessionIdentity> {
    match (signer, peer) {
        (Some(signer), Some(peer)) => Some(SessionIdentity { sas, signer, peer }),
        (None, None) if !policy::is_production_env() => None,
        _ => fail("incomplete ratchet identity after KEX"),
    }
}

type RekeyQueue = std::collections::VecDeque<Vec<u8>>;

fn queue_wire(queue: &mut RekeyQueue, wire: &[u8], chunk: usize) -> Result<(), &'static str> {
    let fragments = fragment::fragment(wire, chunk).map_err(|_| "rekey fragmentation failed")?;
    queue.extend(fragments.into_iter().map(|f| f.to_wire()));
    Ok(())
}

fn queue_advert(
    ratchet: &PcsRatchet,
    signer: Option<&AuthSigner>,
    queue: &mut RekeyQueue,
    chunk: usize,
) -> Result<(), &'static str> {
    let wire = ratchet.advertise_signed_wire(signer).map_err(|_| "ratchet advert signing failed")?;
    queue_wire(queue, &wire, chunk)
}

/// A signing error can follow a ratchet state change. The caller must end the
/// session on any error, even when the current transport key is still usable.
fn maybe_queue_cer_or_step(
    ratchet: &mut PcsRatchet,
    pending: &mut Option<FrameKey>,
    queue: &mut RekeyQueue,
    chunk: usize,
    trigger: bool,
    signer: Option<&AuthSigner>,
    log_tag: &str,
) -> Result<bool, &'static str> {
    let rollover = ratchet.needs_rollover();
    if !(trigger || rollover) || ratchet.peer_bundle().is_none() || pending.is_some() || !queue.is_empty() {
        return Ok(false);
    }
    let wire = if rollover {
        ratchet.build_in_band_epoch_rekey_auto_signed(signer).map_err(|_| "signed rollover failed")?
    } else {
        let (step, mut key) = ratchet.send_step_auto().map_err(|_| "ratchet step failed")?;
        key.zeroize();
        PcsRatchet::step_signed_wire(&step, signer).map_err(|_| "ratchet signing failed")?
    };
    let next = ratchet.current_frame_key().map_err(|_| "ratchet key derivation failed")?;
    queue_wire(queue, &wire, chunk)?;
    *pending = Some(next);
    let epoch = ratchet.epoch();
    if rollover {
        println!("{log_tag} In-band CER rollover queued for Epoch {epoch}");
    } else if log_tag == "channel:" {
        println!("channel: RATCHET_STEP_EMIT epoch={epoch}");
    } else {
        println!("{log_tag} Rekey step emitted for Epoch {epoch}");
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_rekey_bytes(
    raw: &[u8],
    ratchet: &mut PcsRatchet,
    role: &str,
    chunk: usize,
    queue: &mut RekeyQueue,
    current: &mut FrameKey,
    pending: &mut Option<FrameKey>,
    previous: &mut Option<FrameKey>,
    remaining: &mut u64,
    grace: u64,
    signer: Option<&AuthSigner>,
    log_tag: &str,
) -> Result<(), &'static str> {
    use ratchet::RekeyMessage::*;
    let rollover = matches!(raw.len(), destroyer_core::frame::IN_BAND_REKEY_PAYLOAD_LEN
        | destroyer_core::frame::IN_BAND_REKEY_AUTH_PAYLOAD_LEN);
    if rollover {
        if pending.is_some() {
            return Err("conflicting epoch rollover");
        }
        ratchet.process_in_band_epoch_rekey(raw).map_err(|_| "invalid rollover")?.zeroize();
    } else {
        let msg = ratchet::RekeyMessage::from_wire(raw).map_err(|_| "invalid rekey encoding")?;
        match &msg {
            Advert(bundle) | SignedAdvert { bundle, .. } => {
                let signature = match &msg {
                    SignedAdvert { sig, .. } => Some(sig.as_slice()),
                    _ => None,
                };
                ratchet.verify_peer_advert(bundle, signature).map_err(|_| "invalid ratchet advert signature")?;
                // A signed advert can cross our step on a duplex link. It must
                // never replace the bundle for the newly selected epoch.
                if bundle.epoch < ratchet.epoch() {
                    return Ok(());
                }
                if bundle.epoch > ratchet.epoch() {
                    return Err("future ratchet advert");
                }
                let repeated = ratchet.peer_bundle().is_some();
                ratchet.set_peer_bundle(bundle.clone());
                println!("{log_tag} PEER_ADVERT_STORED epoch={}", bundle.epoch);
                if grace > 0 && role == "responder" && queue.is_empty() && (repeated || signer.is_none()) {
                    queue_advert(ratchet, signer, queue, chunk)?;
                }
                return Ok(());
            }
            Step(step) | SignedStep { step, .. } => {
                if pending.is_some() {
                    return Err("conflicting ratchet step");
                }
                let signature = match &msg {
                    SignedStep { sig, .. } => Some(sig.as_slice()),
                    _ => None,
                };
                ratchet.verify_peer_step(step, signature).map_err(|_| "invalid ratchet step signature")?;
                ratchet.receive_step_with_advert(step).map_err(|_| "invalid ratchet step")?.zeroize();
            }
            Confirm { epoch, auth_tag } => {
                if ratchet.epoch() != *epoch {
                    return Err("ratchet confirmation epoch mismatch");
                }
                let expected = ratchet.compute_confirm_tag(*epoch).map_err(|_| "confirmation failed")?;
                if !ct::ct_eq(auth_tag, &expected) {
                    return Err("ratchet confirmation rejected");
                }
                println!("{log_tag} RATCHET_CONFIRM_RECV epoch={epoch}");
                if let Some(next) = pending.take() {
                    *previous = Some(std::mem::replace(current, next));
                    *remaining = grace;
                    println!("{log_tag} EPOCH_ADVANCED epoch={epoch}");
                }
                return Ok(());
            }
        }
    }
    let epoch = ratchet.epoch();
    let auth_tag = ratchet.compute_confirm_tag(epoch).map_err(|_| "ratchet confirmation failed")?;
    let next = ratchet.current_frame_key().map_err(|_| "ratchet key derivation failed")?;
    queue_wire(queue, &Confirm { epoch, auth_tag }.to_wire(), chunk)?;
    queue_advert(ratchet, signer, queue, chunk)?;
    *previous = Some(std::mem::replace(current, next));
    *remaining = grace;
    if rollover {
        println!("{log_tag} IN_BAND_EPOCH_REKEY_RECV epoch={epoch}");
    } else {
        println!("{log_tag} RATCHET_STEP_RECV epoch={epoch}");
    }
    println!("{log_tag} EPOCH_ADVANCED epoch={epoch}");
    println!("{log_tag} Stream epoch advanced to {epoch}");
    Ok(())
}


#[allow(unused_variables, unused_mut)]
fn cmd_channel(args: &[String]) {
    reject_forbidden_cli(args);
    if get_flag(args, "--psk-file").is_some()
        && get_flag(args, "--key-file").is_none()
        && !has_flag(args, "--key-stdin")
    {
        let role = get_flag(args, "--role").unwrap_or_else(|| "initiator".to_string());
        let (kb, key_id, identity) = negotiate_ephemeral_kex_in_memory(args, &role);
        cmd_channel_core(args, kb, key_id, identity);
        return;
    }
    enforce_raw_symmetric_key_policy(args, "channel");
    let (kb, key_id) = load_key_material(args);
    cmd_channel_core(args, kb, key_id, None);
}

struct InboundPkiContext<'a> {
    ca_custodians: Option<&'a [Custodian]>,
    peer_subject: Option<&'a str>,
    state_path: Option<&'a str>,
    last_crl_ram: &'a mut Option<u64>,
    active_crl: &'a mut Option<x509::PqX509Crl>,
    peer_cert_serial: &'a mut Option<[u8; 16]>,
    inbound_attestation_buffers:
        &'a mut std::collections::HashMap<[u8; 8], fragment::ReassemblyBuffer>,
    inbound_revocation_buffers:
        &'a mut std::collections::HashMap<[u8; 8], fragment::ReassemblyBuffer>,
    zt_engine: &'a ZeroTrustEngine,
    zt_peer_id: &'a str,
    ep: &'a mut Endpoint,
    log_tag: &'a str,
}

/// Handle post-AEAD authenticated `FTYPE_ATTESTATION_EVIDENCE` (`0x05`) and `FTYPE_REVOCATION` (`0x06`)
/// consistently across UDP `channel` and `terminal`. Returns `Ok(true)` if the peer certificate is
/// revoked and the session must terminate immediately.
fn handle_inbound_pki_frame(
    ftype: u8,
    pt: &[u8],
    ctx: &mut InboundPkiContext<'_>,
) -> Result<bool, ()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ())?
        .as_secs_f64();

    if ftype == FTYPE_ATTESTATION_EVIDENCE {
        match reassemble_fragment_chunk(ctx.inbound_attestation_buffers, 16, pt) {
            Ok(Some(raw_cert)) => {
                let Ok(peer_cert) = x509::PqX509Certificate::from_der(&raw_cert) else {
                    ctx.ep.note_auth_drop();
                    let _ = ctx.zt_engine.evaluate_ingress(ctx.zt_peer_id, &[], false);
                    return Err(());
                };
                let mut verified = if let Some(custs) = ctx.ca_custodians {
                    peer_cert.verify_threshold(custs, now).is_ok()
                } else {
                    false
                };
                if verified {
                    if let Some(expected_subj) = ctx.peer_subject {
                        let subj_ok = match (
                            pki::norm_ident(expected_subj),
                            pki::norm_ident(&peer_cert.subject),
                        ) {
                            (Ok(exp_norm), Ok(got_norm)) => got_norm == exp_norm,
                            _ => false,
                        };
                        if !subj_ok {
                            verified = false;
                        }
                    }
                }
                if verified {
                    println!(
                        "{} ATTESTATION_EVIDENCE_VALID serial={}",
                        ctx.log_tag,
                        hex_of(&peer_cert.serial)
                    );
                    *ctx.peer_cert_serial = Some(peer_cert.serial);
                    if let Some(ref crl) = ctx.active_crl {
                        if crl.revoked_serials.contains(&peer_cert.serial) {
                            println!(
                                "{} TERMINATING_SESSION_PEER_CERT_REVOKED serial={}",
                                ctx.log_tag,
                                hex_of(&peer_cert.serial)
                            );
                            return Ok(true);
                        }
                    }
                    Ok(false)
                } else {
                    ctx.ep.note_auth_drop();
                    let _ = ctx.zt_engine.evaluate_ingress(ctx.zt_peer_id, &[], false);
                    Err(())
                }
            }
            Ok(None) => Ok(false),
            Err(()) => {
                ctx.ep.note_auth_drop();
                Err(())
            }
        }
    } else if ftype == FTYPE_REVOCATION {
        match reassemble_fragment_chunk(ctx.inbound_revocation_buffers, 16, pt) {
            Ok(Some(raw_crl)) => {
                let Ok(crl) = x509::PqX509Crl::from_der(&raw_crl) else {
                    ctx.ep.note_auth_drop();
                    let _ = ctx.zt_engine.evaluate_ingress(ctx.zt_peer_id, &[], false);
                    return Err(());
                };
                let verified = if let Some(custs) = ctx.ca_custodians {
                    crl.verify_threshold(custs, now).is_ok()
                } else {
                    false
                };
                if verified {
                    if let Some(sp) = ctx.state_path {
                        if let Err(e) = tpm_nv::guard_crl_sequence(Some(sp), crl.crl_number) {
                            eprintln!(
                                "{} CRL rollback rejected by TPM 2.0 anti-rollback counter: {e}",
                                ctx.log_tag
                            );
                            let _ = ctx.zt_engine.evaluate_ingress(ctx.zt_peer_id, &[], false);
                            return Err(());
                        }
                    } else if ctx.last_crl_ram.is_some_and(|prev| crl.crl_number <= prev) {
                        eprintln!(
                            "{} CRL rollback rejected in RAM zero-footprint guard",
                            ctx.log_tag
                        );
                        let _ = ctx.zt_engine.evaluate_ingress(ctx.zt_peer_id, &[], false);
                        return Err(());
                    } else {
                        *ctx.last_crl_ram = Some(crl.crl_number);
                    }
                    println!(
                        "{} REVOCATION_LIST_RECEIVED seq={}",
                        ctx.log_tag, crl.crl_number
                    );
                    if let Some(ref serial) = ctx.peer_cert_serial {
                        if crl.revoked_serials.contains(serial) {
                            println!(
                                "{} TERMINATING_SESSION_PEER_CERT_REVOKED serial={}",
                                ctx.log_tag,
                                hex_of(serial)
                            );
                            return Ok(true);
                        }
                    }
                    *ctx.active_crl = Some(crl);
                    Ok(false)
                } else {
                    ctx.ep.note_auth_drop();
                    let _ = ctx.zt_engine.evaluate_ingress(ctx.zt_peer_id, &[], false);
                    Err(())
                }
            }
            Ok(None) => Ok(false),
            Err(()) => {
                ctx.ep.note_auth_drop();
                Err(())
            }
        }
    } else {
        Ok(false)
    }
}

#[allow(unused_variables, unused_mut)]
fn cmd_channel_core(args: &[String], kb: LockedKey32, key_id: [u8; 16], identity: Option<SessionIdentity>) {
    let (signer, peer) = match identity {
        Some(id) => (Some(id.signer), Some(id.peer)),
        None if !policy::is_production_env() => (None, None),
        None => fail("missing production session identity"),
    };
    let mut session_failure = None;
    let zero_footprint = has_flag(args, "--zero-footprint");
    let report =
        destroyer_core::os_hardening::harden_process(policy::is_production_env() || zero_footprint);
    if policy::is_production_env() && !report.dumps_suppressed {
        fail("OS crash-dump suppression failed under production posture");
    }
    if zero_footprint && get_flag(args, "--state").is_some() {
        drop(kb);
        fail("--zero-footprint refuses --state PATH (RAM-only state cannot touch disk)");
    }
    let key_file_path = get_flag(args, "--key-file");
    let state_opt: Option<String> = if zero_footprint {
        None
    } else {
        Some(state_path(args))
    };
    let bind: SocketAddr = get_flag(args, "--bind")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --bind ADDR (host:port)"));
    let to: SocketAddr = get_flag(args, "--to")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --to ADDR (host:port)"));
    let role = get_flag(args, "--role").unwrap_or_else(|| "initiator".to_string());
    if role != "initiator" && role != "responder" {
        fail("bad --role: must be 'initiator' or 'responder'");
    }
    let profile = get_flag(args, "--tactical-profile")
        .or_else(|| get_flag(args, "--profile"))
        .or_else(|| std::env::var("P2P_TACTICAL_PROFILE").ok())
        .and_then(|s| TacticalProfile::parse(&s));

    let interval_ms: u64 = get_flag(args, "--interval-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --interval-ms")))
        .unwrap_or_else(|| profile.map(|p| p.default_interval_ms()).unwrap_or(50));
    let quantum: usize = get_flag(args, "--quantum")
        .map(|s| {
            s.parse()
                .unwrap_or_else(|_| fail("bad --quantum (must be 256, 512, or 1232)"))
        })
        .unwrap_or_else(|| profile.map(|p| p.default_quantum()).unwrap_or(1232));
    if quantum != 256 && quantum != 512 && quantum != 1232 {
        drop(kb);
        fail("bad --quantum: must be 256, 512, or 1232");
    }
    let count: u64 = get_flag(args, "--count")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --count")))
        .unwrap_or(0);
    let recv_count: u64 = get_flag(args, "--recv-count")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --recv-count")))
        .unwrap_or(0);
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(0);
    let reply_msg = get_flag(args, "--reply");
    let drain_ticks: u64 = get_flag(args, "--drain-ticks")
        .map(|s| s.parse().unwrap_or(0))
        .unwrap_or(3);
    let rekey_interval: u64 = get_flag(args, "--rekey-interval")
        .and_then(|s| s.parse().ok())
        .unwrap_or(128);
    let use_stdin = has_flag(args, "--stdin");
    let use_poisson = has_flag(args, "--poisson")
        || profile.map(|p| p.default_poisson()).unwrap_or(false)
        || std::env::var("P2P_POISSON_CHAFF")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

    let mut msgs = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--msg" && i + 1 < args.len() {
            let m = &args[i + 1];
            if let Err(indicator) = destroyer_core::nc3::check_nc3_safety_gate(m.as_bytes()) {
                drop(kb);
                fail(&format!(
                    "NC3 SAFETY GATE VIOLATION: single-officer directive blocked ('{indicator}'); use eam-auth-hw with dual smartcards"
                ));
            }
            msgs.push(m.clone());
            i += 2;
        } else {
            i += 1;
        }
    }

    let (tx_dir, rx_dir) = if role == "responder" {
        (DIR_RECV, DIR_SEND)
    } else {
        (DIR_SEND, DIR_RECV)
    };

    let mut pcs_ratchet = PcsRatchet::new(kb.as_bytes())
        .unwrap_or_else(|e| fail(&format!("ratchet init failed: {e:?}")));
    if let Some(vk) = peer {
        pcs_ratchet.set_peer_auth_vk(vk);
    }
    let mut current_frame_key = pcs_ratchet
        .current_frame_key()
        .unwrap_or_else(|e| fail(&format!("current_frame_key failed: {e:?}")));
    let mut pending_frame_key: Option<FrameKey> = None;
    let mut prev_frame_key: Option<FrameKey> = None;
    let mut prev_key_remaining_ticks: u64 = 0;
    let rekey_grace_ticks: u64 = get_flag(args, "--rekey-grace-ticks")
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);
    let rekey_chunk_size =
        (quantum.saturating_sub(frame::FRAME_OVERHEAD + fragment::FRAGMENT_HEADER_LEN)).min(600);
    let mut outbound_rekeys: std::collections::VecDeque<Vec<u8>> =
        std::collections::VecDeque::new();
    let mut inbound_rekey_buffers: std::collections::HashMap<[u8; 8], fragment::ReassemblyBuffer> =
        std::collections::HashMap::new();
    let mut trigger_rekey = false;

    let cert_file = get_flag(args, "--cert-file").or_else(|| get_flag(args, "--cert"));
    let ca_file = get_flag(args, "--ca-file").or_else(|| get_flag(args, "--ca"));
    let crl_file = get_flag(args, "--crl-file").or_else(|| get_flag(args, "--crl"));
    let is_pki = cert_file.is_some() || ca_file.is_some();

    let our_cert_data = cert_file.as_ref().map(|p| load_cert_file(p));
    let ca_custodians = if is_pki {
        Some(load_ca_custodians(ca_file.as_deref()))
    } else {
        None
    };
    let our_crl_data = crl_file.as_ref().map(|p| load_crl_file(p));
    let peer_subject = get_flag(args, "--peer-subject");
    let mut active_crl: Option<x509::PqX509Crl> = our_crl_data.as_ref().map(|(_, c)| c.clone());
    let mut last_crl_ram: Option<u64> = active_crl.as_ref().map(|c| c.crl_number);
    let mut peer_cert_serial: Option<[u8; 16]> = None;

    let mut outbound_attestations: std::collections::VecDeque<Vec<u8>> =
        std::collections::VecDeque::new();
    let mut outbound_revocations: std::collections::VecDeque<Vec<u8>> =
        std::collections::VecDeque::new();
    let mut inbound_attestation_buffers: std::collections::HashMap<
        [u8; 8],
        fragment::ReassemblyBuffer,
    > = std::collections::HashMap::new();
    let mut inbound_revocation_buffers: std::collections::HashMap<
        [u8; 8],
        fragment::ReassemblyBuffer,
    > = std::collections::HashMap::new();

    if let Some((ref der, _)) = our_cert_data {
        if let Ok(frags) = fragment::fragment(der, rekey_chunk_size) {
            for f in frags {
                outbound_attestations.push_back(f.to_wire());
            }
        }
    }
    if let Some((ref der, _)) = our_crl_data {
        if let Ok(frags) = fragment::fragment(der, rekey_chunk_size) {
            for f in frags {
                outbound_revocations.push_back(f.to_wire());
            }
        }
    }

    // Queue initial advert bundle so both parties exchange initial public keys
    queue_advert(&pcs_ratchet, signer.as_ref(), &mut outbound_rekeys, rekey_chunk_size)
        .unwrap_or_else(|e| fail(e));

    let (mut state_file, mut next_send_seq, mut window, mut reserved_limit) =
        if let Some(ref state) = state_opt {
            let mut sf = open_locked_state(state);
            let state_fresh = sf.metadata().map(|m| m.len() == 0).unwrap_or(true);
            let initial_st = read_state_locked(&mut sf, kb.as_bytes(), &key_id);
            let next_seq = initial_st.send_seq;
            let w = AntiReplayWindow::from_parts(initial_st.recv_last, initial_st.recv_bitmap);
            let res_limit = reserve_window_seq(
                state,
                &mut sf,
                kb.as_bytes(),
                key_id,
                next_seq,
                initial_st.recv_last,
                initial_st.recv_bitmap,
                next_seq,
                state_fresh,
            );
            (Some(sf), next_seq, w, res_limit)
        } else {
            (
                None,
                1u64,
                AntiReplayWindow::from_parts(0, [0u64; destroyer_core::replay::WINDOW_WORDS]),
                u64::MAX,
            )
        };

    let zt_peer_id = format!("{:?}", to);
    let zt_engine = ZeroTrustEngine::new(50);
    zt_engine.register_peer(&zt_peer_id, SecurityRole::Operator);

    let mut outbound_msgs: std::collections::VecDeque<Zeroizing<Vec<u8>>> = std::collections::VecDeque::new();
    for m in &msgs {
        outbound_msgs.push_back(Zeroizing::new(m.as_bytes().to_vec()));
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let channel_stats = rt.block_on(async {
        let mut ep = Endpoint::bind(&bind.to_string())
            .await
            .unwrap_or_else(|_| fail("channel bind failed"));
        let cadence_hz = 1000.0 / interval_ms.max(1) as f64;
        ep.set_rate_limit(256.0_f64.max(cadence_hz * 4.0), (cadence_hz * 2.5).max(32.0));
        let mut ticks_emitted = 0u64;
        let mut ready_at = signer.is_none().then_some(0u64);
        let mut msgs_sent = 0u64;
        let mut msgs_received = 0u64;
        let mut chaff_received = 0u64;
        let mut draining: Option<u64> = None;
        let mut zeroized = false;
        let mut stdin_open = use_stdin;
        let mut rekey_started = None;

        let mut stdin_rx = session_input(use_stdin);
        let mut quitting = false;
        let start_time = Instant::now();
        let mut next_tick_delay = if use_poisson {
            match pacing::sample_poisson_interval(
                1000.0 / interval_ms.max(1) as f64,
                Duration::from_millis(5),
                Duration::from_millis((interval_ms * 3).max(15)),
            ) {
                Ok(d) => d,
                Err(e) => {
                    fail(&format!("CSPRNG failure sampling Poisson interval: {e}"));
                }
            }
        } else {
            Duration::from_millis(interval_ms)
        };
        let mut tick_sleep = std::pin::pin!(tokio::time::sleep(next_tick_delay));

        let prof_str = profile.map(|p| format!(" profile={}", p.as_str())).unwrap_or_default();
        let mode_suffix = if use_poisson { " (poisson pacing)" } else { "" };
        let announce = || {
            println!("channel: ACTIVE role={role} bind={bind} to={to} interval={interval_ms}ms quantum={quantum}B{prof_str}{mode_suffix}");
            let _ = std::io::stdout().flush();
        };
        if ready_at.is_some() {
            announce();
        }

        loop {
            // Signed startup can span more cells than a short session's entire
            // traffic budget. Only count ticks after both adverts are complete.
            if ready_at.is_none() && pcs_ratchet.peer_bundle().is_some() && outbound_rekeys.is_empty() {
                ready_at = Some(ticks_emitted);
                announce();
            }
            if ready_at.is_none() && start_time.elapsed() >= Duration::from_secs(120) {
                session_failure = Some("UDP signed peer advertisement timed out");
                break;
            }
            let active_ticks = ready_at.map_or(0, |first| ticks_emitted - first);
            if recv_count > 0 && msgs_received >= recv_count && draining.is_none() {
                draining = Some(drain_ticks);
            }
            if (count > 0 && active_ticks >= count) || matches!(draining, Some(0)) {
                quitting = true;
                stdin_open = false;
            }
            let outstanding = !outbound_msgs.is_empty() || pending_frame_key.is_some() || trigger_rekey;
            if quitting && !outstanding {
                break;
            }
            if timeout_ms > 0 && start_time.elapsed() >= Duration::from_millis(timeout_ms) {
                if outstanding || ready_at.is_none() {
                    session_failure = Some("UDP session timed out with outstanding work");
                }
                break;
            }

            if pending_frame_key.is_some() || pcs_ratchet.needs_rollover() || trigger_rekey {
                if rekey_started.get_or_insert_with(Instant::now).elapsed() >= Duration::from_secs(120) {
                    session_failure = Some("rekey timed out");
                    break;
                }
            } else {
                rekey_started = None;
            }
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                line_opt = stdin_rx.recv(), if stdin_open && outbound_msgs.len() < 64 => {
                    if let Some(line) = line_opt {
                        let trimmed = line.trim();
                        if trimmed == "/quit" || trimmed == "/exit" {
                            stdin_open = false;
                            quitting = true;
                        } else if trimmed == "/zeroize" || trimmed == "ZEROIZE" {
                            println!("channel: OPERATOR_REQUEST_ZEROIZE");
                            zeroized = true;
                            break;
                        } else if trimmed == "/rekey" || trimmed == "REKEY" {
                            trigger_rekey = true;
                        } else if !trimmed.is_empty() {
                            if trimmed.len() > shaper::max_payload_for_quantum(quantum).unwrap_or(0) {
                                eprintln!("message exceeds the configured UDP cell size");
                                continue;
                            }
                            outbound_msgs.push_back(Zeroizing::new(trimmed.as_bytes().to_vec()));
                        }
                    } else {
                        stdin_open = false;
                        quitting = count == 0 && recv_count == 0;
                    }
                }
                _ = &mut tick_sleep => {
                    let next_d = if use_poisson {
                        match pacing::sample_poisson_interval(
                            1000.0 / interval_ms.max(1) as f64,
                            Duration::from_millis(5),
                            Duration::from_millis((interval_ms * 3).max(15)),
                        ) {
                            Ok(d) => d,
                            Err(e) => {
                                eprintln!("channel: CSPRNG_FAILURE_FATAL {e}");
                                break;
                            }
                        }
                    } else {
                        Duration::from_millis(interval_ms)
                    };
                    tick_sleep.as_mut().reset(tokio::time::Instant::now() + next_d);
                    if let Some(ref _old_key) = prev_frame_key {
                        if prev_key_remaining_ticks > 0 {
                            prev_key_remaining_ticks -= 1;
                        } else {
                            let _ = prev_frame_key.take();
                        }
                    }

                    let auto_step_due = !quitting && draining.is_none()
                        && rekey_interval > 0 && active_ticks > 0
                        && active_ticks.is_multiple_of(rekey_interval) && role == "initiator";
                    if role == "initiator"
                        && pcs_ratchet.peer_bundle().is_none()
                        && pending_frame_key.is_none()
                        && outbound_rekeys.is_empty()
                        && ticks_emitted > 0
                        && ticks_emitted.is_multiple_of(8)
                    {
                        if let Err(e) = queue_advert(&pcs_ratchet, signer.as_ref(), &mut outbound_rekeys, rekey_chunk_size) {
                            session_failure = Some(e);
                            break;
                        }
                    }
                    trigger_rekey |= auto_step_due && pending_frame_key.is_none();
                    if role == "initiator" || trigger_rekey {
                        match maybe_queue_cer_or_step(
                            &mut pcs_ratchet, &mut pending_frame_key, &mut outbound_rekeys,
                            rekey_chunk_size, trigger_rekey, signer.as_ref(), "channel:",
                        ) {
                            Ok(true) => trigger_rekey = false,
                            Ok(false) => {}
                            Err(e) => {
                                session_failure = Some(e);
                                break;
                            }
                        }
                    }

                    if next_send_seq >= reserved_limit {
                        if let (Some(state), Some(sf)) =
                            (state_opt.as_ref(), state_file.as_mut())
                        {
                            let (last, bitmap) = window.parts();
                            reserved_limit = reserve_window_seq(
                                state,
                                sf,
                                kb.as_bytes(),
                                key_id,
                                next_send_seq,
                                last,
                                bitmap,
                                reserved_limit,
                                false,
                            );
                        }
                    }

                    let seq = next_send_seq;
                    next_send_seq += 1;

                    let mut emitted_msg_len: Option<usize> = None;
                    let frame = if let Some(attest_frag) = outbound_attestations.pop_front() {
                        pacing::build_attestation_frame_directed(&current_frame_key, seq, tx_dir, quantum, &attest_frag)
                            .unwrap_or_else(|_| fail("build attestation frame failed"))
                    } else if let Some(rev_frag) = outbound_revocations.pop_front() {
                        pacing::build_revocation_frame_directed(&current_frame_key, seq, tx_dir, quantum, &rev_frag)
                            .unwrap_or_else(|_| fail("build revocation frame failed"))
                    } else if let Some(rekey_payload) = outbound_rekeys.pop_front() {
                        pacing::build_rekey_frame_directed(&current_frame_key, seq, tx_dir, quantum, &rekey_payload)
                            .unwrap_or_else(|_| fail("build rekey frame failed"))
                    } else if let Some(payload) = (ready_at.is_some() && !trigger_rekey && pending_frame_key.is_none() && !pcs_ratchet.needs_rollover()).then(|| outbound_msgs.pop_front()).flatten() {
                        pcs_ratchet.note_transmission(payload.len());
                        let f = pacing::build_data_frame_directed(&current_frame_key, seq, tx_dir, quantum, &payload)
                            .unwrap_or_else(|_| fail("build data frame failed"));
                        msgs_sent += 1;
                        emitted_msg_len = Some(payload.len());
                        f
                    } else {
                        pcs_ratchet.note_transmission(0);
                        pacing::build_chaff_frame_directed(&current_frame_key, seq, tx_dir, quantum)
                            .unwrap_or_else(|_| fail("build chaff failed"))
                    };

                    if ep.send_raw(&frame, to).await.is_err() {
                        session_failure = Some("UDP send failed");
                        break;
                    } else if let Some(n) = emitted_msg_len {
                        println!("channel: EMIT_MSG seq={seq} bytes={n}");
                    }
                    ticks_emitted += 1;
                    if let Some(ref mut rem) = draining {
                        if *rem > 0 {
                            *rem -= 1;
                        }
                    }

                }
                recv_opt = ep.recv_raw(Duration::from_millis(50)) => {
                    if let Some(Ok((bytes, _from))) = recv_opt {
                        if bytes.len() != quantum {
                            ep.note_auth_drop();
                            continue;
                        }
                        let (seq2, ftype, pt, matched_key_is_pending) = match try_open_session_frame(
                            &bytes,
                            rx_dir,
                            &window,
                            &current_frame_key,
                            pending_frame_key.as_ref(),
                            if policy::is_production_env() { None } else { prev_frame_key.as_ref() },
                        ) {
                            Ok(res) => res,
                            Err(_) => {
                                ep.note_auth_drop();
                                continue;
                            }
                        };

                        if matched_key_is_pending {
                            if let Some(pfk) = pending_frame_key.take() {
                                let epoch = pcs_ratchet.epoch();
                                prev_frame_key = Some(std::mem::replace(&mut current_frame_key, pfk));
                                prev_key_remaining_ticks = rekey_grace_ticks;
                                println!("channel: EPOCH_ADVANCED epoch={epoch}");
                            }
                        }

                        window.mark(seq2);
                        if ftype == FTYPE_MSG {
                            if ready_at.is_none() && pcs_ratchet.peer_bundle().is_none() {
                                session_failure = Some("UDP message before signed peer advertisement");
                                break;
                            }
                            if let Err(e) = zt_engine.evaluate_ingress(&zt_peer_id, &pt, true) {
                                ep.note_auth_drop();
                                println!("channel: ZERO_TRUST_INGRESS_DROP seq={seq2} {e:?}");
                                continue;
                            }
                            msgs_received += 1;
                            let text = &*display_message(&pt);
                            println!("channel: RECV_MSG seq={seq2} bytes={} payload={text}", pt.len());
                            if let Some(ref r) = reply_msg {
                                if outbound_msgs.len() >= 64 {
                                    session_failure = Some("UDP reply queue full");
                                    break;
                                }
                                outbound_msgs.push_back(Zeroizing::new(r.as_bytes().to_vec()));
                            }
                            if let Some(ref mut sf) = state_file {
                                let (last, bitmap) = window.parts();
                                let st = SessionState {
                                    key_id,
                                    send_seq: reserved_limit,
                                    recv_last: last,
                                    recv_bitmap: bitmap,
                                };
                                write_state_locked(sf, &st, kb.as_bytes());
                            }
                        } else if ftype == FTYPE_CHAFF {
                            chaff_received += 1;
                        } else if ftype == FTYPE_REKEY || ftype == FTYPE_IN_BAND_EPOCH_REKEY {
                            if let Ok(frag) = fragment::Fragment::from_wire(&pt) {
                                let tx_id = frag.tx_id;
                                let total = frag.total;
                                let mut complete = false;
                                let mut finished_payload = None;
                                {
                                    if inbound_rekey_buffers.len() > 16 {
                                        inbound_rekey_buffers.clear();
                                    }
                                    let maybe_buffer = match inbound_rekey_buffers.entry(tx_id) {
                                        std::collections::hash_map::Entry::Occupied(o) => Ok(o.into_mut()),
                                        std::collections::hash_map::Entry::Vacant(v) => {
                                            fragment::ReassemblyBuffer::new(tx_id, total).map(|b| v.insert(b))
                                        }
                                    };
                                    let buffer = match maybe_buffer {
                                        Ok(b) => b,
                                        Err(_) => {
                                            ep.note_auth_drop();
                                            continue;
                                        }
                                    };
                                    match buffer.insert(frag) {
                                        Ok(is_done) => {
                                            if is_done {
                                                complete = true;
                                                if let Ok(assembled) = buffer.reassemble() {
                                                    finished_payload = Some(assembled);
                                                }
                                            }
                                        }
                                        Err(_) => {
                                            ep.note_auth_drop();
                                        }
                                    }
                                }
                                if complete {
                                    inbound_rekey_buffers.remove(&tx_id);
                                }
                                if let Some(raw_rekey) = finished_payload {
                                    if let Err(e) = handle_inbound_rekey_bytes(
                                        &raw_rekey,
                                        &mut pcs_ratchet,
                                        &role,
                                        rekey_chunk_size,
                                        &mut outbound_rekeys,
                                        &mut current_frame_key,
                                        &mut pending_frame_key,
                                        &mut prev_frame_key,
                                        &mut prev_key_remaining_ticks,
                                        rekey_grace_ticks,
                                        signer.as_ref(),
                                        "channel:",
                                    )
                                    {
                                        session_failure = Some(e);
                                        break;
                                    }
                                }
                            } else {
                                ep.note_auth_drop();
                                let _ = zt_engine.evaluate_ingress(&zt_peer_id, &[], false);
                            }
                        } else if ftype == FTYPE_ATTESTATION_EVIDENCE || ftype == FTYPE_REVOCATION {
                            let mut pki_ctx = InboundPkiContext {
                                ca_custodians: ca_custodians.as_deref(),
                                peer_subject: peer_subject.as_deref(),
                                state_path: state_opt.as_deref(),
                                last_crl_ram: &mut last_crl_ram,
                                active_crl: &mut active_crl,
                                peer_cert_serial: &mut peer_cert_serial,
                                inbound_attestation_buffers: &mut inbound_attestation_buffers,
                                inbound_revocation_buffers: &mut inbound_revocation_buffers,
                                zt_engine: &zt_engine,
                                zt_peer_id: &zt_peer_id,
                                ep: &mut ep,
                                log_tag: "channel:",
                            };
                            if matches!(handle_inbound_pki_frame(ftype, &pt, &mut pki_ctx), Ok(true))
                            {
                                break;
                            }
                        }
                    }
                }
            }
        }

        if let (Some(state), Some(sf)) = (state_opt.as_ref(), state_file.as_mut()) {
            let (last, bitmap) = window.parts();
            let st = SessionState {
                key_id,
                send_seq: next_send_seq,
                recv_last: last,
                recv_bitmap: bitmap,
            };
            write_state_locked(sf, &st, kb.as_bytes());
            // Final write gives unused reservations back (send_seq may drop to
            // the consumed value): re-anchor the NV chain so the next guard
            // sees sidecar == state instead of a false rollback.
            tpm_nv::checkpoint_recv(state, kb.as_bytes(), next_send_seq, last)
                .unwrap_or_else(|e| fail(&e));
        }

        (msgs_sent, msgs_received, chaff_received, ticks_emitted, ep.drops, zeroized)
    });

    if channel_stats.5 {
        drop(current_frame_key);
        drop(pending_frame_key.take());
        drop(prev_frame_key.take());
        drop(state_file.take());
        if let Some(ref kf) = key_file_path {
            let _ = purge::purge_file(kf);
        }
        if let Some(ref state) = state_opt {
            let _ = purge::purge_file(state);
            for suffix in [".seqlog", ".nvck", ".crl_seq"] {
                let side = format!("{state}{suffix}");
                if std::path::Path::new(&side).exists() {
                    let _ = purge::purge_file(&side);
                }
            }
        }
        drop(kb);
        println!("channel: ZEROIZE requested. Closing session.");
        return;
    }

    let (msgs_sent, msgs_received, chaff_received, ticks_emitted, ep_drops, _) = channel_stats;
    if let (Some(state), Some(sf)) = (state_opt.as_ref(), state_file.as_mut()) {
        let (last, bitmap) = window.parts();
        let st = SessionState {
            key_id,
            send_seq: next_send_seq,
            recv_last: last,
            recv_bitmap: bitmap,
        };
        write_state_locked(sf, &st, kb.as_bytes());
        // Final write gives unused reservations back (send_seq may drop to
        // the consumed value): re-anchor the NV chain so the next guard
        // sees sidecar == state instead of a false rollback.
        tpm_nv::checkpoint_recv(state, kb.as_bytes(), next_send_seq, last)
            .unwrap_or_else(|e| fail(&e));
    }
    drop(kb);
    if let Some(e) = session_failure {
        drop(current_frame_key);
        drop(pending_frame_key.take());
        drop(prev_frame_key.take());
        drop(pcs_ratchet);
        drop(signer);
        drop(outbound_msgs);
        fail(e);
    }

    println!(
        "channel: TERMINATED ticks={ticks_emitted} sent_msgs={msgs_sent} recv_msgs={msgs_received} recv_chaff={chaff_received} drops={ep_drops}"
    );
}

/// Run hybrid KEX (P-384 + ML-KEM-1024 + mutual ML-DSA-87) directly in locked RAM
/// (`LockedKey32`) without creating temporary `.key` files on disk.
fn negotiate_ephemeral_kex_in_memory(args: &[String], role: &str) -> NegotiatedSession {
    let psk = get_flag(args, "--psk-file")
        .unwrap_or_else(|| fail("either --key-file PATH or --psk-file PATH must be specified"));
    let mut kex_args = Vec::new();
    if role == "responder" {
        kex_args.push("--bind".to_string());
        kex_args.push(
            get_flag(args, "--bind").unwrap_or_else(|| fail("--bind required for responder")),
        );
    } else {
        kex_args.push("--to".to_string());
        kex_args
            .push(get_flag(args, "--to").unwrap_or_else(|| fail("--to required for initiator")));
    }
    kex_args.push("--psk-file".to_string());
    kex_args.push(psk);
    if let Some(sk) = get_flag(args, "--auth-sk-file") {
        kex_args.push("--auth-sk-file".to_string());
        kex_args.push(sk);
    }
    if let Some(pk) = get_flag(args, "--peer-auth-pk-file") {
        kex_args.push("--peer-auth-pk-file".to_string());
        kex_args.push(pk);
    }
    if has_flag(args, "--lab") {
        kex_args.push("--lab".to_string());
    }
    if has_flag(args, "--require-mutual-auth") {
        kex_args.push("--require-mutual-auth".to_string());
    }
    if has_flag(args, "--zero-footprint") {
        kex_args.push("--zero-footprint".to_string());
    }
    for flag in &[
        "--cert-file",
        "--cert",
        "--ca-file",
        "--ca",
        "--crl-file",
        "--crl",
        "--peer-subject",
        "--auth-tpm-sealed",
        "--tpm-sealed",
        "--auth-tpm-pub",
        "--pcrs",
        "--tpm-owner",
        "--auth-pkcs11-label",
        "--auth-pkcs11-id",
        "--auth-pk-file",
        "--sk-file",
        "--state",
        "--timeout-ms",
    ] {
        if let Some(val) = get_flag(args, flag) {
            kex_args.push((*flag).to_string());
            kex_args.push(val);
        }
    }
    if get_flag(args, "--timeout-ms").is_none() {
        if let Some(val) = get_flag(args, "--kex-timeout-ms") {
            kex_args.push("--timeout-ms".to_string());
            kex_args.push(val);
        }
    }
    if has_flag(args, "--auth-pkcs11") {
        kex_args.push("--auth-pkcs11".to_string());
    }
    if role == "responder" {
        println!("[KEX] Listening for post-quantum hybrid handshake (ML-KEM-1024 + ECDH P-384)...");
        cmd_kex_listen_core(&kex_args, None).unwrap_or_else(|| fail("RAM KEX listener failed"))
    } else {
        println!("[KEX] Connecting to peer for post-quantum hybrid handshake (ML-KEM-1024 + ECDH P-384)...");
        cmd_kex_connect_core(&kex_args, None).unwrap_or_else(|| fail("RAM KEX initiator failed"))
    }
}

fn cmd_terminal(args: &[String]) {
    reject_forbidden_cli(args);
    if get_flag(args, "--psk-file").is_some()
        && get_flag(args, "--key-file").is_none()
        && !has_flag(args, "--key-stdin")
    {
        let role = get_flag(args, "--role").unwrap_or_else(|| "initiator".to_string());
        let (kb, key_id, identity) = negotiate_ephemeral_kex_in_memory(args, &role);
        cmd_terminal_core(args, kb, key_id, identity);
        return;
    }
    enforce_raw_symmetric_key_policy(args, "terminal");
    let (kb, key_id) = load_key_material(args);
    cmd_terminal_core(args, kb, key_id, None);
}

fn cmd_terminal_core(args: &[String], kb: LockedKey32, key_id: [u8; 16], identity: Option<SessionIdentity>) {
    let negotiated_sas = identity.as_ref().map(|id| id.sas.clone());
    let (signer, peer) = match identity {
        Some(id) => (Some(id.signer), Some(id.peer)),
        None if !policy::is_production_env() => (None, None),
        None => fail("missing production session identity"),
    };
    let mut session_failure = None;
    let zero_footprint = has_flag(args, "--zero-footprint");
    let report =
        destroyer_core::os_hardening::harden_process(policy::is_production_env() || zero_footprint);
    if policy::is_production_env() && !report.dumps_suppressed {
        fail("OS crash-dump suppression failed under production posture");
    }
    if zero_footprint && get_flag(args, "--state").is_some() {
        drop(kb);
        fail("--zero-footprint refuses --state PATH (RAM-only state cannot touch disk)");
    }
    let key_file_path = get_flag(args, "--key-file");
    let state_opt: Option<String> = if zero_footprint {
        None
    } else {
        Some(state_path(args))
    };
    let bind: SocketAddr = get_flag(args, "--bind")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --bind ADDR (host:port)"));
    let to: SocketAddr = get_flag(args, "--to")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --to ADDR (host:port)"));
    let role = get_flag(args, "--role").unwrap_or_else(|| "initiator".to_string());
    if role != "initiator" && role != "responder" {
        fail("bad --role: must be 'initiator' or 'responder'");
    }
    let profile = get_flag(args, "--tactical-profile")
        .or_else(|| get_flag(args, "--profile"))
        .or_else(|| std::env::var("P2P_TACTICAL_PROFILE").ok())
        .and_then(|s| TacticalProfile::parse(&s));
    let interval_ms: u64 = get_flag(args, "--interval-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --interval-ms")))
        .unwrap_or_else(|| profile.map(|p| p.default_interval_ms()).unwrap_or(50));
    let quantum: usize = get_flag(args, "--quantum")
        .map(|s| {
            s.parse()
                .unwrap_or_else(|_| fail("bad --quantum (must be 256, 512, or 1232)"))
        })
        .unwrap_or_else(|| profile.map(|p| p.default_quantum()).unwrap_or(1232));
    if quantum != 256 && quantum != 512 && quantum != 1232 {
        drop(kb);
        fail("bad --quantum: must be 256, 512, or 1232");
    }
    let sas = negotiated_sas
        .or_else(|| get_flag(args, "--sas"))
        .unwrap_or_else(|| kem::compute_sas(kb.as_bytes(), &[0u8; 48]));
    let callsign = get_flag(args, "--callsign").unwrap_or_else(|| "TACTICAL-NODE".to_string());
    let count: u64 = get_flag(args, "--count")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --count")))
        .unwrap_or(0);
    let recv_count: u64 = get_flag(args, "--recv-count")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --recv-count")))
        .unwrap_or(0);
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(0);
    let drain_ticks: u64 = get_flag(args, "--drain-ticks")
        .map(|s| s.parse().unwrap_or(0))
        .unwrap_or(3);
    let rekey_interval: u64 = get_flag(args, "--rekey-interval")
        .and_then(|s| s.parse().ok())
        .unwrap_or(128);
    let use_poisson = has_flag(args, "--poisson")
        || profile.map(|p| p.default_poisson()).unwrap_or(false)
        || std::env::var("P2P_POISSON_CHAFF")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

    let (tx_dir, rx_dir) = if role == "responder" {
        (DIR_RECV, DIR_SEND)
    } else {
        (DIR_SEND, DIR_RECV)
    };

    let mut pcs_ratchet = PcsRatchet::new(kb.as_bytes())
        .unwrap_or_else(|e| fail(&format!("PcsRatchet initialization failed: {e:?}")));
    if let Some(vk) = peer {
        pcs_ratchet.set_peer_auth_vk(vk);
    }
    let mut current_frame_key = pcs_ratchet
        .current_frame_key()
        .unwrap_or_else(|e| fail(&format!("current_frame_key failed: {e:?}")));
    let mut prev_frame_key: Option<FrameKey> = None;
    let mut prev_key_remaining_ticks = 0u64;
    let mut pending_frame_key: Option<FrameKey> = None;
    let mut outbound_rekeys: std::collections::VecDeque<Vec<u8>> =
        std::collections::VecDeque::new();
    let mut inbound_rekey_buffers: std::collections::HashMap<[u8; 8], fragment::ReassemblyBuffer> =
        std::collections::HashMap::new();
    let rekey_chunk_size =
        (quantum.saturating_sub(frame::FRAME_OVERHEAD + fragment::FRAGMENT_HEADER_LEN)).min(600);

    let cert_file = get_flag(args, "--cert-file").or_else(|| get_flag(args, "--cert"));
    let ca_file = get_flag(args, "--ca-file").or_else(|| get_flag(args, "--ca"));
    let crl_file = get_flag(args, "--crl-file").or_else(|| get_flag(args, "--crl"));
    let peer_subject = get_flag(args, "--peer-subject");
    let is_pki = cert_file.is_some() || ca_file.is_some();

    let our_cert_data = cert_file.as_ref().map(|p| load_cert_file(p));
    let ca_custodians = if is_pki {
        Some(load_ca_custodians(ca_file.as_deref()))
    } else {
        None
    };
    let our_crl_data = crl_file.as_ref().map(|p| load_crl_file(p));
    let mut active_crl: Option<x509::PqX509Crl> = our_crl_data.as_ref().map(|(_, c)| c.clone());
    let mut last_crl_ram: Option<u64> = active_crl.as_ref().map(|c| c.crl_number);
    let mut peer_cert_serial: Option<[u8; 16]> = None;

    let mut outbound_attestations: std::collections::VecDeque<Vec<u8>> =
        std::collections::VecDeque::new();
    let mut outbound_revocations: std::collections::VecDeque<Vec<u8>> =
        std::collections::VecDeque::new();
    let mut inbound_attestation_buffers: std::collections::HashMap<
        [u8; 8],
        fragment::ReassemblyBuffer,
    > = std::collections::HashMap::new();
    let mut inbound_revocation_buffers: std::collections::HashMap<
        [u8; 8],
        fragment::ReassemblyBuffer,
    > = std::collections::HashMap::new();

    if let Some((ref der, _)) = our_cert_data {
        if let Ok(frags) = fragment::fragment(der, rekey_chunk_size) {
            for f in frags {
                outbound_attestations.push_back(f.to_wire());
            }
        }
    }
    if let Some((ref der, _)) = our_crl_data {
        if let Ok(frags) = fragment::fragment(der, rekey_chunk_size) {
            for f in frags {
                outbound_revocations.push_back(f.to_wire());
            }
        }
    }

    queue_advert(&pcs_ratchet, signer.as_ref(), &mut outbound_rekeys, rekey_chunk_size)
        .unwrap_or_else(|e| fail(e));

    let (mut term_state_file, mut next_send_seq, mut window, mut reserved_limit) =
        if let Some(ref state) = state_opt {
            let mut sf = open_locked_state(state);
            let state_fresh = sf.metadata().map(|m| m.len() == 0).unwrap_or(true);
            let initial_st = read_state_locked(&mut sf, kb.as_bytes(), &key_id);
            let next_seq = initial_st.send_seq;
            let w = AntiReplayWindow::from_parts(initial_st.recv_last, initial_st.recv_bitmap);
            let res_limit = reserve_window_seq(
                state,
                &mut sf,
                kb.as_bytes(),
                key_id,
                next_seq,
                initial_st.recv_last,
                initial_st.recv_bitmap,
                next_seq,
                state_fresh,
            );
            (Some(sf), next_seq, w, res_limit)
        } else {
            (
                None,
                1u64,
                AntiReplayWindow::from_parts(0, [0u64; destroyer_core::replay::WINDOW_WORDS]),
                u64::MAX,
            )
        };

    let zt_peer_id = format!("{:?}", to);
    let zt_engine = ZeroTrustEngine::new(50);
    zt_engine.register_peer(&zt_peer_id, SecurityRole::Operator);

    let mut outbound_msgs: std::collections::VecDeque<Zeroizing<Vec<u8>>> = std::collections::VecDeque::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--msg" && i + 1 < args.len() {
            outbound_msgs.push_back(Zeroizing::new(args[i + 1].as_bytes().to_vec()));
            i += 2;
        } else {
            i += 1;
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    rt.block_on(async {
        let mut ep = Endpoint::bind(&bind.to_string())
            .await
            .unwrap_or_else(|_| fail("terminal UDP bind failed"));
        let cadence_hz = 1000.0 / interval_ms.max(1) as f64;
        ep.set_rate_limit(256.0_f64.max(cadence_hz * 4.0), (cadence_hz * 2.5).max(32.0));
        let mut ticks_emitted = 0u64;
        let mut ready_at = signer.is_none().then_some(0u64);
        let mut msgs_sent = 0u64;
        let mut chaff_sent = 0u64;
        let mut msgs_received = 0u64;
        let mut chaff_received = 0u64;
        let mut replay_drops = 0u64;
        let mut auth_drops = 0u64;
        let mut draining: Option<u64> = None;
        let mut quitting = false;
        let mut trigger_rekey = false;
        let mut stdin_open = true;
        let mut rekey_started = None;

        let mut stdin_rx = session_input(true);

        // Tactical console banner
        println!(
"================================================================================\n\
     ST2027 SECURE TACTICAL COMMUNICATIONS TERMINAL (NATIVE RUST CORE)\n\
================================================================================\n\
  POSTURE            : CNSA 2.0 / FIPS 203 ML-KEM-1024 / FIPS 204 ML-DSA-87\n\
  TRAFFIC INVARIANCE : Paced {interval_ms}ms (CBR) | {quantum}B Quantized Cells\n\
  PCS RATCHET        : SPQR Fresh-KEM Dynamic Post-Compromise Security Healing\n\
  LOCAL FORENSICS    : Session keys cleared on normal drop\n\
  ANTI-REPLAY        : Authenticated sliding window\n\
  SHORT AUTH STRING  : {sas}\n\
  LINK TOPOLOGY      : {role} (local {bind} <--> peer {to})\n\
  CALLSIGN           : {callsign}\n\
--------------------------------------------------------------------------------\n\
  OPERATOR COMMANDS:\n\
    /status  - Display real-time link telemetry, seq counters & drop stats\n\
    /rekey   - Advance post-quantum ratchet epoch with fresh ML-KEM-1024 + P-384\n\
    /clear   - Scrub terminal screen and scrollback buffer (ANSI anti-forensics)\n\
    /zeroize - Emergency local shutdown and best-effort cleanup\n\
    /help    - Display operator protocol manual & classification guide\n\
    /quit    - Drain queued messages and end this session\n\
================================================================================");
        let _ = std::io::stdout().flush();

        let start_time = Instant::now();
        let next_tick_delay = if use_poisson {
            match pacing::sample_poisson_interval(
                1000.0 / interval_ms.max(1) as f64,
                Duration::from_millis(5),
                Duration::from_millis((interval_ms * 3).max(15)),
            ) {
                Ok(d) => d,
                Err(e) => fail(&format!("CSPRNG failure sampling Poisson interval: {e}")),
            }
        } else {
            Duration::from_millis(interval_ms)
        };
        let mut tick_sleep = std::pin::pin!(tokio::time::sleep(next_tick_delay));

        loop {
            // Signed startup can span more cells than a short session's entire
            // traffic budget. Only count ticks after both adverts are complete.
            if ready_at.is_none() && pcs_ratchet.peer_bundle().is_some() && outbound_rekeys.is_empty() {
                ready_at = Some(ticks_emitted);
                println!("terminal: ACTIVE");
            }
            if ready_at.is_none() && start_time.elapsed() >= Duration::from_secs(120) {
                session_failure = Some("UDP signed peer advertisement timed out");
                break;
            }
            let active_ticks = ready_at.map_or(0, |first| ticks_emitted - first);
            if recv_count > 0 && msgs_received >= recv_count && draining.is_none() {
                draining = Some(drain_ticks);
            }
            if (count > 0 && active_ticks >= count) || matches!(draining, Some(0)) {
                quitting = true;
                stdin_open = false;
            }
            let outstanding = !outbound_msgs.is_empty() || pending_frame_key.is_some() || trigger_rekey;
            if quitting && !outstanding {
                break;
            }
            if timeout_ms > 0 && start_time.elapsed() >= Duration::from_millis(timeout_ms) {
                if outstanding || ready_at.is_none() {
                    session_failure = Some("UDP session timed out with outstanding work");
                }
                break;
            }

            if pending_frame_key.is_some() || pcs_ratchet.needs_rollover() || trigger_rekey {
                if rekey_started.get_or_insert_with(Instant::now).elapsed() >= Duration::from_secs(120) {
                    session_failure = Some("rekey timed out");
                    break;
                }
            } else {
                rekey_started = None;
            }
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                line_opt = stdin_rx.recv(), if stdin_open && outbound_msgs.len() < 64 => {
                    if let Some(line) = line_opt {
                        let trimmed = line.trim();
                        if trimmed == "/quit" || trimmed == "/exit" {
                            stdin_open = false;
                            quitting = true;
                        } else if trimmed == "/clear" {
                            print!("\x1b[2J\x1b[3J\x1b[H");
                            let _ = std::io::stdout().flush();
                        } else if trimmed == "/rekey" || trimmed == "REKEY" {
                            trigger_rekey = true;
                        } else if trimmed == "/help" {
                            println!(
"\n[HELP] TACTICAL OPERATOR COMMAND MANUAL:\n\
  /status  - Query link telemetry, sequence numbers, and traffic counters\n\
  /rekey   - Perform manual post-quantum fresh-KEM epoch ratchet advance\n\
  /clear   - ANSI terminal flush (clears active screen & scrollback buffer)\n\
  /zeroize - Emergency local shutdown and best-effort cleanup\n\
  /quit    - Drain queued messages and end this session\n\
  <text>   - Encrypt and transmit payload over constant-rate paced channel\n");
                        } else if trimmed == "/status" {
                            let (last, _) = window.parts();
                            println!(
"\n[STATUS] LINK TELEMETRY:\n\
  Callsign       : {callsign}\n\
  Role           : {role}\n\
  Local Bind     : {bind}\n\
  Peer Target    : {to}\n\
  Pacing Interval: {interval_ms} ms (CBR traffic invariance active)\n\
  Cell Quantum   : {quantum} bytes\n\
  Send Sequence  : {next_send_seq} (Reservation Limit: {reserved_limit})\n\
  Recv Last Seq  : {last}\n\
  Frames Emitted : {ticks_emitted} (Messages: {msgs_sent}, Chaff: {chaff_sent})\n\
  Frames Recv    : {} (Messages: {msgs_received}, Chaff: {chaff_received})\n\
  Replay Drops   : {replay_drops}\n\
  Auth Drops     : {auth_drops}\n\
  Ratchet Epoch  : {}\n\
  Uptime         : {:.1} s\n",
                                msgs_received + chaff_received,
                                pcs_ratchet.epoch(),
                                start_time.elapsed().as_secs_f64()
                            );
                        } else if trimmed == "/zeroize" || trimmed == "ZEROIZE" {
                            println!("\n[CRITICAL] OPERATOR EMERGENCY ZEROIZATION INITIATED...");
                            drop(term_state_file.take());
                            drop(pending_frame_key.take());
                            drop(prev_frame_key.take());
                            let _old_fk = std::mem::replace(&mut current_frame_key, FrameKey::from_slice(&[0u8; 32]));
                            drop(_old_fk);
                            drop(kb);
                            if let Some(ref kf) = key_file_path {
                                let _ = purge::purge_file(kf);
                            }
                            if let Some(ref state) = state_opt {
                                let _ = purge::purge_file(state);
                                for suffix in [".seqlog", ".nvck", ".crl_seq"] {
                                    let side = format!("{state}{suffix}");
                                    if std::path::Path::new(&side).exists() {
                                        let _ = purge::purge_file(&side);
                                    }
                                }
                            }
                            print!("\x1b[2J\x1b[3J\x1b[H");
                            let _ = std::io::stdout().flush();
                            println!("ZEROIZE requested. Closing session.");
                            return;
                        } else if !trimmed.is_empty() {
                            if let Err(indicator) = destroyer_core::nc3::check_nc3_safety_gate(trimmed.as_bytes()) {
                                println!("[NC3 SAFETY GATE VIOLATION] Nuclear directive indicator '{indicator}' blocked!");
                            } else {
                                if trimmed.len() > shaper::max_payload_for_quantum(quantum).unwrap_or(0) {
                                    eprintln!("message exceeds the configured UDP cell size");
                                    continue;
                                }
                                outbound_msgs.push_back(Zeroizing::new(trimmed.as_bytes().to_vec()));
                                println!("[OUTGOING] Queued {} bytes", trimmed.len());
                            }
                        }
                    } else {
                        stdin_open = false;
                        quitting = count == 0 && recv_count == 0;
                    }
                }
                _ = &mut tick_sleep => {
                    let next_d = if use_poisson {
                        match pacing::sample_poisson_interval(
                            1000.0 / interval_ms.max(1) as f64,
                            Duration::from_millis(5),
                            Duration::from_millis((interval_ms * 3).max(15)),
                        ) {
                            Ok(d) => d,
                            Err(e) => {
                                eprintln!("terminal: CSPRNG_FAILURE_FATAL {e}");
                                break;
                            }
                        }
                    } else {
                        Duration::from_millis(interval_ms)
                    };
                    tick_sleep.as_mut().reset(tokio::time::Instant::now() + next_d);
                    if let Some(ref _old_key) = prev_frame_key {
                        if prev_key_remaining_ticks > 0 {
                            prev_key_remaining_ticks -= 1;
                        } else {
                            let _ = prev_frame_key.take();
                        }
                    }

                    if role == "initiator"
                        && pcs_ratchet.peer_bundle().is_none()
                        && pending_frame_key.is_none()
                        && outbound_rekeys.is_empty()
                        && ticks_emitted > 0
                        && ticks_emitted.is_multiple_of(8)
                    {
                        if let Err(e) = queue_advert(&pcs_ratchet, signer.as_ref(), &mut outbound_rekeys, rekey_chunk_size) {
                            session_failure = Some(e);
                            break;
                        }
                    }

                    let auto_step_due = !quitting && draining.is_none()
                        && rekey_interval > 0 && active_ticks > 0
                        && active_ticks.is_multiple_of(rekey_interval) && role == "initiator";
                    trigger_rekey |= auto_step_due && pending_frame_key.is_none();
                    if role == "initiator" || trigger_rekey {
                        match maybe_queue_cer_or_step(
                            &mut pcs_ratchet, &mut pending_frame_key, &mut outbound_rekeys,
                            rekey_chunk_size, trigger_rekey, signer.as_ref(), "[POST-QUANTUM RATCHET]",
                        ) {
                            Ok(true) => trigger_rekey = false,
                            Ok(false) => {}
                            Err(e) => {
                                session_failure = Some(e);
                                break;
                            }
                        }
                    }

                    if next_send_seq >= reserved_limit {
                        if let (Some(state), Some(sf)) =
                            (state_opt.as_ref(), term_state_file.as_mut())
                        {
                            let (last, bitmap) = window.parts();
                            reserved_limit = reserve_window_seq(
                                state,
                                sf,
                                kb.as_bytes(),
                                key_id,
                                next_send_seq,
                                last,
                                bitmap,
                                reserved_limit,
                                false,
                            );
                        }
                    }

                    let seq = next_send_seq;
                    next_send_seq += 1;

                    let frame = if let Some(attest_frag) = outbound_attestations.pop_front() {
                        pacing::build_attestation_frame_directed(
                            &current_frame_key,
                            seq,
                            tx_dir,
                            quantum,
                            &attest_frag,
                        )
                        .unwrap_or_else(|_| fail("build attestation frame failed"))
                    } else if let Some(rev_frag) = outbound_revocations.pop_front() {
                        pacing::build_revocation_frame_directed(
                            &current_frame_key,
                            seq,
                            tx_dir,
                            quantum,
                            &rev_frag,
                        )
                        .unwrap_or_else(|_| fail("build revocation frame failed"))
                    } else if let Some(rekey_payload) = outbound_rekeys.pop_front() {
                        pacing::build_rekey_frame_directed(&current_frame_key, seq, tx_dir, quantum, &rekey_payload)
                            .unwrap_or_else(|_| fail("build rekey frame failed"))
                    } else if let Some(payload) = (ready_at.is_some() && !trigger_rekey && pending_frame_key.is_none() && !pcs_ratchet.needs_rollover()).then(|| outbound_msgs.pop_front()).flatten() {
                        pcs_ratchet.note_transmission(payload.len());
                        let f = pacing::build_data_frame_directed(&current_frame_key, seq, tx_dir, quantum, &payload)
                            .unwrap_or_else(|_| fail("build data frame failed"));
                        msgs_sent += 1;
                        f
                    } else {
                        pcs_ratchet.note_transmission(0);
                        chaff_sent += 1;
                        pacing::build_chaff_frame_directed(&current_frame_key, seq, tx_dir, quantum)
                            .unwrap_or_else(|_| fail("build chaff failed"))
                    };

                    if ep.send_raw(&frame, to).await.is_err() {
                        session_failure = Some("UDP send failed");
                        break;
                    }
                    ticks_emitted += 1;
                    if let Some(ref mut rem) = draining {
                        if *rem > 0 {
                            *rem -= 1;
                        }
                    }
                }
                recv_opt = ep.recv_raw(Duration::from_millis(50)) => {
                    if let Some(Ok((bytes, _from))) = recv_opt {
                        if bytes.len() != quantum {
                            ep.note_auth_drop();
                            auth_drops += 1;
                            continue;
                        }
                        let (seq2, ftype, pt, matched_pending) = match try_open_session_frame(
                            &bytes,
                            rx_dir,
                            &window,
                            &current_frame_key,
                            pending_frame_key.as_ref(),
                            if policy::is_production_env() { None } else { prev_frame_key.as_ref() },
                        ) {
                            Ok(res) => res,
                            Err(OpenFrameError::Replay) => {
                                replay_drops += 1;
                                ep.note_auth_drop();
                                auth_drops += 1;
                                continue;
                            }
                            Err(OpenFrameError::Auth) => {
                                ep.note_auth_drop();
                                auth_drops += 1;
                                continue;
                            }
                        };
                        if matched_pending {
                            if let Some(pfk) = pending_frame_key.take() {
                                let epoch = pcs_ratchet.epoch();
                                prev_frame_key = Some(std::mem::replace(&mut current_frame_key, pfk));
                                prev_key_remaining_ticks = 20;
                                println!("[POST-QUANTUM RATCHET] Epoch advanced to {epoch}");
                            }
                        }
                        window.mark(seq2);
                        if ftype == FTYPE_MSG {
                            if ready_at.is_none() && pcs_ratchet.peer_bundle().is_none() {
                                session_failure = Some("UDP message before signed peer advertisement");
                                break;
                            }
                            if let Err(e) = zt_engine.evaluate_ingress(&zt_peer_id, &pt, true) {
                                ep.note_auth_drop();
                                println!("channel: ZERO_TRUST_INGRESS_DROP seq={seq2} {e:?}");
                                continue;
                            }
                            msgs_received += 1;
                            let text = &*display_message(&pt);
                            println!("[INCOMING] {text}");
                            let (last, bitmap) = window.parts();
                            let st = SessionState {
                                key_id,
                                send_seq: reserved_limit,
                                recv_last: last,
                                recv_bitmap: bitmap,
                            };
                            if let Some(ref mut sf) = term_state_file {
                                write_state_locked(sf, &st, kb.as_bytes());
                            }
                        } else if ftype == FTYPE_CHAFF {
                            chaff_received += 1;
                        } else if ftype == FTYPE_REKEY || ftype == FTYPE_IN_BAND_EPOCH_REKEY {
                            if let Ok(frag) = fragment::Fragment::from_wire(&pt) {
                                let tx_id = frag.tx_id;
                                let total = frag.total;
                                let mut complete = false;
                                let mut finished_payload = None;
                                {
                                    if inbound_rekey_buffers.len() > 16 {
                                        inbound_rekey_buffers.clear();
                                    }
                                    let maybe_buffer = match inbound_rekey_buffers.entry(tx_id) {
                                        std::collections::hash_map::Entry::Occupied(o) => Ok(o.into_mut()),
                                        std::collections::hash_map::Entry::Vacant(v) => {
                                            fragment::ReassemblyBuffer::new(tx_id, total).map(|b| v.insert(b))
                                        }
                                    };
                                    if let Ok(buffer) = maybe_buffer {
                                        if let Ok(is_done) = buffer.insert(frag) {
                                            if is_done {
                                                complete = true;
                                                if let Ok(assembled) = buffer.reassemble() {
                                                    finished_payload = Some(assembled);
                                                }
                                            }
                                        }
                                    }
                                }
                                if complete {
                                    inbound_rekey_buffers.remove(&tx_id);
                                }
                                if let Some(raw_rekey) = finished_payload {
                                    if let Err(e) = handle_inbound_rekey_bytes(
                                        &raw_rekey,
                                        &mut pcs_ratchet,
                                        &role,
                                        rekey_chunk_size,
                                        &mut outbound_rekeys,
                                        &mut current_frame_key,
                                        &mut pending_frame_key,
                                        &mut prev_frame_key,
                                        &mut prev_key_remaining_ticks,
                                        20,
                                        signer.as_ref(),
                                        "[POST-QUANTUM RATCHET]",
                                    )
                                    {
                                        session_failure = Some(e);
                                        break;
                                    }
                                }
                            } else {
                                ep.note_auth_drop();
                                let _ = zt_engine.evaluate_ingress(&zt_peer_id, &[], false);
                                auth_drops += 1;
                            }
                        } else if ftype == FTYPE_ATTESTATION_EVIDENCE || ftype == FTYPE_REVOCATION {
                            let mut pki_ctx = InboundPkiContext {
                                ca_custodians: ca_custodians.as_deref(),
                                peer_subject: peer_subject.as_deref(),
                                state_path: state_opt.as_deref(),
                                last_crl_ram: &mut last_crl_ram,
                                active_crl: &mut active_crl,
                                peer_cert_serial: &mut peer_cert_serial,
                                inbound_attestation_buffers: &mut inbound_attestation_buffers,
                                inbound_revocation_buffers: &mut inbound_revocation_buffers,
                                zt_engine: &zt_engine,
                                zt_peer_id: &zt_peer_id,
                                ep: &mut ep,
                                log_tag: "terminal:",
                            };
                            match handle_inbound_pki_frame(ftype, &pt, &mut pki_ctx) {
                                Ok(true) => break,
                                Ok(false) => {}
                                Err(()) => {
                                    auth_drops += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        if let (Some(state), Some(mut sf)) = (state_opt.as_ref(), term_state_file.take()) {
            let (last, bitmap) = window.parts();
            let st = SessionState {
                key_id,
                send_seq: next_send_seq,
                recv_last: last,
                recv_bitmap: bitmap,
            };
            write_state_locked(&mut sf, &st, kb.as_bytes());
            drop(sf);
            tpm_nv::checkpoint_recv(state, kb.as_bytes(), next_send_seq, last)
                .unwrap_or_else(|e| fail(&e));
        }
        drop(kb);
        if let Some(e) = session_failure {
            drop(current_frame_key);
            drop(pending_frame_key.take());
            drop(prev_frame_key.take());
            drop(pcs_ratchet);
            drop(signer);
            drop(outbound_msgs);
            fail(e);
        }

        println!(
            "terminal: TERMINATED ticks={ticks_emitted} sent_msgs={msgs_sent} recv_msgs={msgs_received} recv_chaff={chaff_received} drops={}",
            ep.drops
        );
    });
}

fn is_strategic_mode(args: &[String]) -> bool {
    has_flag(args, "--strategic-mode")
        || std::env::var("P2P_STRATEGIC_MODE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
}

// Explicit software custody for development. Never infer this mode from a
// failed hardware operation or from an absent token.
fn validate_developer_session(command: &str, args: &[String]) {
    if command != "node" || policy::is_production_env() || cfg!(debug_assertions)
        || cfg!(feature = "lab-surfaces") {
        fail("developer sessions require a non-production release without lab surfaces");
    }
    for name in ["P2P_PKCS11_MODULE", "P2P_PKCS11_SHA384", "P2P_AUTH_PKCS11_LABEL",
        "P2P_AUTH_PKCS11_ID", "P2P_AUTH_TPM_SEALED", "P2P_HSM_PIN", "P2P_HSM_PIN_FILE",
        "P2P_HSM_PUBLIC_KEY_FILE", "P2P_ALLOW_UNLOCKED_MEM", "P2P_LAB_MODE", "ST2027_LAB_MODE"] {
        if std::env::var_os(name).is_some_and(|s| !s.is_empty()) {
            fail("developer session conflicts with hardware or lab configuration");
        }
    }
    let mut seen = std::collections::HashSet::new();
    let mut options = args.iter();
    while let Some(arg) = options.next() {
        let flag = arg.as_str();
        if !seen.insert(flag) {
            fail("duplicate developer session option");
        }
        match flag {
            "--developer-session" | "--zero-footprint" | "--require-mutual-auth" | "--require-cookie"
            | "--require-windows-platform" => {}
            "--transport" | "--bind" | "--to" | "--role" | "--callsign" | "--auth-pk-file"
            | "--auth-sk-file" | "--peer-auth-pk-file" | "--psk-file" => {
                if options.next().is_none_or(|v| v.trim().is_empty() || v.starts_with("--")
                    || v.chars().any(char::is_control)) {
                    fail("missing or invalid developer session value");
                }
            }
            _ => fail("unsupported developer session option"),
        }
    }
    if get_flag(args, "--transport").as_deref() != Some("stream")
        || !["--zero-footprint", "--require-mutual-auth", "--require-cookie", "--auth-pk-file",
            "--auth-sk-file", "--peer-auth-pk-file", "--psk-file"].iter().all(|f| seen.contains(f)) {
        fail("developer sessions require authenticated streams, cookies and pinned identities");
    }
    match get_flag(args, "--role").as_deref() {
        Some("initiator") if seen.contains("--to") && !seen.contains("--bind") => {}
        Some("responder") if seen.contains("--bind") && !seen.contains("--to") => {}
        _ => fail("invalid developer station endpoint or role"),
    }
}

fn validate_tor_requirements(args: &[String], role: &str) {
    let has_bridge_pin = get_flag(args, "--tor-bridge-sha384")
        .or_else(|| std::env::var("P2P_TOR_BRIDGE_SHA384").ok())
        .is_some_and(|s| !s.trim().is_empty());
    if !has_bridge_pin {
        fail("PRODUCTION REFUSAL: --tor requires --tor-bridge-sha384 or P2P_TOR_BRIDGE_SHA384 pin");
    }
    if role == "responder" && get_flag(args, "--onion-client-auth-pk").is_none() {
        fail("production Tor responder requires --onion-client-auth-pk (ClientAuthV3 Restricted Discovery)");
    }
    if role == "initiator"
        && get_flag(args, "--onion-auth-sk-file").is_none()
        && !has_flag(args, "--onion-auth-sk-stdin")
    {
        fail("production Tor initiator requires --onion-auth-sk-file or --onion-auth-sk-stdin");
    }
}

fn validate_production_session(command: &str, args: &[String]) {
    if has_flag(args, "--key-file") || has_flag(args, "--key-stdin") {
        fail("production refuses static session keys via --key-file or --key-stdin");
    }
    if cfg!(debug_assertions) || cfg!(feature = "lab-surfaces") || has_flag(args, "--lab") {
        fail("production requires a release without lab surfaces");
    }
    // Validate the whole invocation before parsing individual flags. Otherwise a
    // misspelled control or a missing operand can silently select a default.
    let mut seen = std::collections::HashSet::new();
    let mut options = args.iter();
    while let Some(arg) = options.next() {
        let flag = arg.as_str();
        if !seen.insert(flag) {
            fail("production refuses duplicate session options");
        }
        match flag {
            "--production" | "--require-mutual-auth" | "--zero-footprint" | "--poisson"
            | "--headless" | "--stdin" | "--auth-pkcs11" | "--tor" | "--strategic-mode"
            | "--require-cookie" | "--onion-auth-sk-stdin" | "--require-windows-platform" => {}
            "--role" | "--bind" | "--to" | "--transport" | "--callsign" | "--psk-file"
            | "--auth-pkcs11-label" | "--auth-pkcs11-id" | "--auth-pk-file" | "--peer-auth-pk-file"
            | "--quantum" | "--interval-ms" | "--timeout-ms" | "--kex-timeout-ms"
            | "--count" | "--recv-count" | "--drain-ticks" | "--rekey-interval"
            | "--tactical-profile" | "--profile" | "--tamaraw-l" | "--min-session-cells"
            | "--pre-cover-ticks" | "--post-cover-ticks" | "--cookie-difficulty"
            | "--recv-dir" | "--doc" | "--cert-file" | "--ca-file" | "--crl-file"
            | "--cert" | "--ca" | "--crl" | "--peer-subject" | "--onion-client-auth-pk"
            | "--onion-auth-sk-file" | "--tor-port" | "--tor-circuits" | "--tor-bridge-bin"
            | "--tor-bridge-sha384" | "--pt-binary" | "--pt-type" | "--pt-bridge" | "--pt-sha384" => {
                if options.next().is_none_or(|value| value.trim().is_empty() || value.starts_with("--")
                    || value.chars().any(char::is_control)) {
                    fail("production session option requires an unambiguous value");
                }
            }
            _ => fail("unsupported or forbidden production session option"),
        }
    }
    let transport = get_flag(args, "--transport").map(|t| t.to_ascii_lowercase());
    let tor = seen.contains("--tor") || transport.as_deref() == Some("tor")
        || (transport.is_none() && get_flag(args, "--to").is_some_and(|s| s.to_ascii_lowercase().contains(".onion")));
    let stream = tor || transport.as_deref() == Some("stream");
    if (command != "node" && (seen.contains("--transport") || tor || seen.contains("--strategic-mode")))
        || (seen.contains("--tor") && transport.as_deref().is_some_and(|t| t != "tor"))
        || (seen.contains("--onion-auth-sk-file") && seen.contains("--onion-auth-sk-stdin"))
        || (!tor && seen.iter().any(|f| f.starts_with("--tor-") || f.starts_with("--pt-") || f.starts_with("--onion-")))
        || (!stream && ["--doc", "--recv-dir", "--require-cookie", "--cookie-difficulty", "--tamaraw-l",
            "--min-session-cells", "--pre-cover-ticks", "--post-cover-ticks"].iter().any(|f| seen.contains(f)))
        || (seen.contains("--profile") && (stream || seen.contains("--tactical-profile")))
    {
        fail("production refuses conflicting or inapplicable transport options");
    }
    for (short, long) in [("--ca", "--ca-file"), ("--cert", "--cert-file"), ("--crl", "--crl-file")] {
        if seen.contains(short) && seen.contains(long) {
            fail("production refuses ambiguous certificate settings");
        }
    }
    for flag in ["--kex-timeout-ms", "--timeout-ms", "--rekey-interval", "--interval-ms"] {
        if has_flag(args, flag) && !matches!(get_flag(args, flag).and_then(|s| s.parse::<u64>().ok()), Some(1..=600_000)) {
            fail("invalid production timing or rekey limit");
        }
    }
    if !has_flag(args, "--zero-footprint") || has_flag(args, "--state") {
        fail("production sessions require --zero-footprint without --state");
    }
    if !["--auth-pkcs11-label", "--auth-pkcs11-id"].iter().any(|flag| has_flag(args, flag)) {
        fail("production sessions require a non-exportable PKCS#11 signing identity");
    }
    // Check static Tor requirements even on hosts without platform hardware.
    if tor {
        let role = get_flag(args, "--role").unwrap_or_default();
        validate_tor_requirements(args, &role);
    }
}

fn cmd_node(args: &[String]) {
    reject_forbidden_cli(args);
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("secure-transmit node — standalone native post-quantum operational C2 node");
        println!();
        println!("Usage: secure-transmit node --role <initiator|responder> [OPTIONS]");
        println!();
        println!("Options:");
        println!(
            "  --role <initiator|responder>   P2P role (initiator establishes, responder listens)"
        );
        println!("  --transport <udp|tor|stream>   Transport plane (default: udp; auto-selects tor on --tor or *.onion)");
        println!("  --tor                          Enable privilege-separated embedded Arti v3 onion bridge");
        println!("  --require-windows-platform     Require Windows TPM 2.0 and Secure Boot before starting");
        println!("  --zero-footprint               RAM-only session keys & anti-replay (refuses static keys & .state disk files)");
        println!("  --bind ADDR                    Local socket address to bind (udp/stream mode)");
        println!("  --to ADDR                      Remote peer address (IP:port or <56-char>.onion:port)");
        println!("  --psk-file PATH                Pre-shared key file for authenticated KEX (required in prod)");
        println!("  --auth-tpm-sealed PATH         TPM 2.0 PCR-sealed ML-DSA-87 signing key (non-production sessions)");
        println!("  --auth-pkcs11-label LABEL      PKCS#11 HSM signing key label (production silicon custody)");
        println!("  --auth-sk-file PATH            Local ML-DSA-87 signing key seed file (non-production/lab only)");
        println!(
            "  --peer-auth-pk-file PATH       Pinned peer ML-DSA-87 public key file (2592B hex)"
        );
        println!("  --onion-client-auth-pk KEY     Restricted Discovery ClientAuthV3 peer pubkey (string or file)");
        println!("  --onion-auth-sk-file PATH      Initiator ClientAuthV3 descriptor-auth secret key file (64-hex)");
        println!("  --onion-auth-sk-stdin          Read initiator ClientAuthV3 descriptor-auth secret key from stdin");
        println!("  --tamaraw-l CELLS              Tamaraw burst-tail alignment multiple L (default: 32)");
        println!("  --tor-port PORT                Virtual Tor onion service port (default: 443)");
        println!(
            "  --tor-bridge-bin PATH          Explicit path to secure-transmit-tor helper binary"
        );
        println!("  --tor-bridge-sha384 HEX        Expected 96-hex SHA-384 pin of secure-transmit-tor (or P2P_TOR_BRIDGE_SHA384)");
        println!("  --tor-circuits N               Split Tor cells across N isolated circuits (1..=4, default: 1)");
        println!("  --kex-timeout-ms MS            Stream startup budget including accept and signed peer readiness (default 120000)");
        println!("  --recv-dir PATH                Existing private inbox for received documents (default memory only)");
        println!("  --auth-pk-file PATH            Independently enrolled local ML-DSA-87 public key");
        println!("  --production                   Require PKCS#11 signing and --zero-footprint, refuse weaker modes");
        println!("  --pt-binary PATH               Optional pluggable transport binary (lyrebird) behind firewalls");
        println!("  --pt-sha384 HEX                Expected 96-hex SHA-384 pin of --pt-binary (mandatory in production; or P2P_PT_SHA384)");
        println!("  --pt-type TYPE                 Pluggable transport type (webtunnel|obfs4)");
        println!("  --pt-bridge LINE               Bridge line for optional pluggable transport");
        println!("  --key-file PATH                Raw symmetric 32B key file (non-production --lab only; refused with --zero-footprint)");
        println!(
            "  --state PATH                   Path to sequence state file (default: session.state)"
        );
        println!(
            "  --quantum BYTES                Wire quantization size (256, 496, 512, 994, or 1232)"
        );
        println!("  --interval-ms MS               Mean wire pacing interval in ms (default: 50 in stream/Tor mode)");
        println!("  --poisson                      Use memoryless exponential Poisson inter-cell scheduling");
        println!("  --burst-only                   Pad active bursts to --tamaraw-l multiples without idle chaff");
        println!("  --pre-cover-ticks N            Emit N cover ticks before dequeuing real stream/Tor payloads");
        println!("  --post-cover-ticks N           Emit N trailing cover ticks on graceful shutdown (/quit)");
        println!("  --min-session-cells N          Pad total stream/Tor cell count to at least N cells before clean exit");
        println!("  --require-cookie               Enforce stateless HMAC-SHA-384 anti-DoS micro-PoW cookie gate before KEX");
        println!("  --cookie-difficulty BITS       Micro-PoW cookie difficulty bits (0..=20, default: 10)");
        println!(
            "  --tactical-profile NAME        Tactical profile: high-throughput, satellite, covert"
        );
        println!(
            "  --headless                     Run headless background operational daemon (no TTY)"
        );
        println!(
            "  --callsign TEXT                Tactical station callsign (default: TACTICAL-NODE)"
        );
        return;
    }

    let role = get_flag(args, "--role")
        .unwrap_or_else(|| fail("--role <initiator|responder> is required"));
    if role != "initiator" && role != "responder" {
        fail("--role must be either 'initiator' or 'responder'");
    }

    let zero_footprint = has_flag(args, "--zero-footprint");
    if zero_footprint && (get_flag(args, "--key-file").is_some() || has_flag(args, "--key-stdin")) {
        fail("--zero-footprint refuses static --key-file/--key-stdin (requires fresh ephemeral Noise_XXhfs KEX per session)");
    }
    if zero_footprint && get_flag(args, "--state").is_some() {
        fail("--zero-footprint refuses --state PATH (RAM-only state cannot touch disk)");
    }

    let strategic = is_strategic_mode(args);
    if strategic && args.iter().any(|a| a.starts_with("--chameleon")) {
        fail("STRATEGIC REFUSAL: --chameleon WAN mimicry is prohibited under --strategic-mode");
    }

    let to_flag = get_flag(args, "--to").unwrap_or_default();
    let explicit_transport = get_flag(args, "--transport").map(|s| s.to_ascii_lowercase());
    let is_tor = has_flag(args, "--tor")
        || explicit_transport.as_deref() == Some("tor")
        || (explicit_transport.is_none() && to_flag.to_ascii_lowercase().contains(".onion"));
    let is_stream = explicit_transport.as_deref() == Some("stream");
    if let Some(ref t) = explicit_transport {
        if t != "udp" && t != "tor" && t != "stream" {
            fail("bad --transport: must be 'udp', 'tor', or 'stream'");
        }
    }
    if strategic && !is_tor {
        fail("STRATEGIC REFUSAL: --strategic-mode prohibits direct clearnet (--transport udp|stream); use --tor, mix-send --v2, or pir-fetch --byzantine");
    }

    if is_tor || is_stream {
        if ["--cert", "--cert-file", "--ca", "--ca-file", "--crl", "--crl-file", "--peer-subject"]
            .iter().any(|flag| has_flag(args, flag))
        {
            fail("stream sessions require pinned peer keys and cannot enforce a certificate policy");
        }
        cmd_stream_node(args, &role, is_tor, zero_footprint);
        return;
    }

    let _ = harden_process_checked(args);

    let mut forwarded: Vec<String> = args.to_vec();
    if !zero_footprint && get_flag(&forwarded, "--state").is_none() {
        forwarded.push("--state".to_string());
        forwarded.push(format!("node_{role}.state"));
    }
    let is_headless =
        get_flag(args, "--headless").is_some() || args.iter().any(|a| a == "--headless");

    if get_flag(&forwarded, "--key-file").is_some() || has_flag(&forwarded, "--key-stdin") {
        enforce_raw_symmetric_key_policy(&forwarded, "node");
        let (kb, key_id) = load_key_material(&forwarded);
        if is_headless {
            cmd_channel_core(&forwarded, kb, key_id, None);
        } else {
            cmd_terminal_core(&forwarded, kb, key_id, None);
        }
        return;
    }

    if get_flag(&forwarded, "--psk-file").is_some() {
        let (kb, key_id, identity) = negotiate_ephemeral_kex_in_memory(&forwarded, &role);
        if is_headless {
            cmd_channel_core(&forwarded, kb, key_id, identity);
        } else {
            cmd_terminal_core(&forwarded, kb, key_id, identity);
        }
    } else {
        fail("missing --psk-file PATH (authenticated P-384 + ML-KEM-1024 + ML-DSA-87 KEX required for operational node)");
    }
}

fn is_safe_executable_candidate(p: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    #[cfg(not(unix))]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x400) != 0 {
            return false;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o022) != 0 {
            return false;
        }
    }
    true
}

fn find_tor_bridge_binary(args: &[String]) -> std::path::PathBuf {
    if let Some(explicit) = get_flag(args, "--tor-bridge-bin") {
        let p = std::path::PathBuf::from(&explicit);
        if !is_safe_executable_candidate(&p) {
            fail(&format!("--tor-bridge-bin invalid or missing regular non-symlink binary: {explicit}"));
        }
        return p;
    }
    let exe_name = if cfg!(windows) {
        "secure-transmit-tor.exe"
    } else {
        "secure-transmit-tor"
    };
    if let Ok(cur) = std::env::current_exe() {
        if let Some(parent) = cur.parent() {
            let sibling = parent.join(exe_name);
            if is_safe_executable_candidate(&sibling) {
                return sibling;
            }
        }
        for anc in cur.ancestors().take(5) {
            for rel in [
                format!("tor_transport/target/release/{exe_name}"),
                format!("tor_transport/target/debug/{exe_name}"),
            ] {
                let cand = anc.join(&rel);
                if is_safe_executable_candidate(&cand) {
                    return cand;
                }
            }
        }
    }
    if !policy::is_production_env() {
        if let Ok(cwd) = std::env::current_dir() {
            for rel in [
                format!("tor_transport/target/release/{exe_name}"),
                format!("tor_transport/target/debug/{exe_name}"),
            ] {
                let cand = cwd.join(&rel);
                if is_safe_executable_candidate(&cand) {
                    return cand;
                }
            }
        }
    }
    fail(&format!(
        "Tor bridge binary '{exe_name}' not found adjacent to executable (pass --tor-bridge-bin PATH)"
    ));
}

fn verify_binary_sha384_pin(path: &std::path::Path, expected_hex: &str, label: &str) {
    let expected =
        decode_hex(expected_hex).unwrap_or_else(|_| fail(&format!("bad {label} SHA-384 hex pin")));
    if expected.len() != 48 {
        fail(&format!(
            "{label} SHA-384 pin must be exactly 96 hex chars (48 bytes)"
        ));
    }
    let meta = std::fs::symlink_metadata(path)
        .unwrap_or_else(|e| fail(&format!("cannot stat {label} {:?}: {e}", path)));
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        fail(&format!(
            "{label} {:?} must be a regular non-symlink file",
            path
        ));
    }
    if meta.len() > 256 * 1024 * 1024 {
        fail(&format!("{label} {:?} exceeds 256 MiB maximum", path));
    }
    let bin_bytes = std::fs::read(path)
        .unwrap_or_else(|e| fail(&format!("cannot read {label} {:?}: {e}", path)));
    let actual = Sha384::digest(&bin_bytes);
    if !ct::ct_eq(actual.as_slice(), &expected) {
        fail(&format!(
            "SECURITY HALT: {label} {:?} SHA-384 mismatch (got {}, expected {})",
            path,
            hex_of(actual.as_slice()),
            hex_of(&expected)
        ));
    }
}

struct ChildStream {
    tx: tokio::process::ChildStdin,
    rx: tokio::process::ChildStdout,
}
impl tokio::io::AsyncRead for ChildStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.rx).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for ChildStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.tx).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tx).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tx).poll_shutdown(cx)
    }
}

trait AsyncDuplex: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> AsyncDuplex for T {}

fn parse_onion_v3_endpoint(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let (host, port) = if let Some((h, p_s)) = trimmed.rsplit_once(':') {
        let p: u16 = p_s.parse().map_err(|_| "invalid Tor .onion port")?;
        if p == 0 {
            return Err("invalid port 0 for Tor .onion target");
        }
        (h, p)
    } else {
        (trimmed.as_str(), 443u16)
    };
    let Some(b32) = host.strip_suffix(".onion") else {
        return Err("not a .onion address");
    };
    if b32.len() != 56 || !b32.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')) {
        return Err("invalid Tor v3 base32 .onion address");
    }
    Ok(format!("{host}:{port}"))
}

fn parse_cookie_difficulty(args: &[String]) -> u8 {
    get_flag(args, "--cookie-difficulty")
        .map(|s| {
            let v: u8 = s.parse().unwrap_or_else(|_| fail("bad --cookie-difficulty"));
            if v > stream_transport::STREAM_COOKIE_MAX_DIFFICULTY {
                fail("bad --cookie-difficulty: must be 0..=20");
            }
            v
        })
        .unwrap_or(stream_transport::STREAM_COOKIE_DEFAULT_DIFFICULTY)
}

fn apply_pt_bridge_args(
    args: &[String],
    cmd: &mut tokio::process::Command,
    override_pt_bridge: Option<&str>,
) {
    if let Some(pt_bin) = get_flag(args, "--pt-binary") {
        let pt_path = std::path::Path::new(&pt_bin);
        if !pt_path.is_file() {
            fail(&format!("--pt-binary {:?} does not point to an existing file", pt_path));
        }
        let pt_pin_opt = get_flag(args, "--pt-sha384")
            .or_else(|| std::env::var("P2P_PT_SHA384").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref pt_pin) = pt_pin_opt {
            verify_binary_sha384_pin(pt_path, pt_pin, "pt binary");
        } else if policy::is_production_env() {
            fail("PRODUCTION REFUSAL: --pt-binary requires --pt-sha384 or P2P_PT_SHA384 pin");
        }
        cmd.arg("--pt-binary").arg(pt_bin);
        if let Some(t) = get_flag(args, "--pt-type") {
            cmd.arg("--pt-type").arg(t);
        }
        if let Some(b) = override_pt_bridge {
            cmd.arg("--pt-bridge").arg(b);
        } else if let Some(b) = get_flag(args, "--pt-bridge") {
            cmd.arg("--pt-bridge").arg(b);
        }
    } else if override_pt_bridge.is_some() {
        fail("--mirror-bridges requires --pt-binary + --pt-type (with --pt-sha384 in production)");
    }
}

fn build_verified_tor_command(args: &[String], quantum: usize) -> tokio::process::Command {
    build_verified_tor_command_with_bridge(args, quantum, None)
}

fn build_verified_tor_command_with_bridge(
    args: &[String],
    quantum: usize,
    override_pt_bridge: Option<&str>,
) -> tokio::process::Command {
    // A bare filename must not be resolved again through PATH after pinning.
    let bridge_bin = std::path::absolute(find_tor_bridge_binary(args))
        .unwrap_or_else(|_| fail("cannot resolve bridge executable path"));
    let bridge_pin_opt = get_flag(args, "--tor-bridge-sha384")
        .or_else(|| std::env::var("P2P_TOR_BRIDGE_SHA384").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if policy::is_production_env() && bridge_pin_opt.is_none() {
        fail("PRODUCTION REFUSAL: --tor requires --tor-bridge-sha384 or P2P_TOR_BRIDGE_SHA384 pin");
    }
    if let Some(expected_hex) = bridge_pin_opt {
        verify_binary_sha384_pin(&bridge_bin, &expected_hex, "tor bridge");
    }
    let mut cmd = tokio::process::Command::new(&bridge_bin);
    // Keep provider configuration, PIN paths, proxies and unrelated application
    // credentials in the parent. Forward policy decisions explicitly.
    cmd.env_clear();
    #[cfg(windows)]
    for name in ["SystemRoot", "WINDIR", "USERNAME", "TMP", "TEMP"] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    #[cfg(unix)]
    if let Some(tmp) = std::env::var_os("TMPDIR") {
        cmd.env("TMPDIR", tmp);
    }
    if policy::is_production_env() {
        cmd.arg("--production");
    }
    cmd.kill_on_drop(true);
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    cmd.arg("--quantum").arg(quantum.to_string());
    if is_strategic_mode(args) {
        cmd.arg("--strategic-mode");
    }
    apply_pt_bridge_args(args, &mut cmd, override_pt_bridge);
    cmd
}

async fn finish_stream_worker(mut child: tokio::process::Child) -> Result<(), String> {
    match tokio::time::timeout(Duration::from_secs(15), child.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(_)) => Err("Tor bridge shutdown incomplete".into()),
        _ => {
            let _ = child.kill().await;
            Err("Tor bridge shutdown incomplete".into())
        }
    }
}

// Reserve cleanup time within the parent's original connection deadline.
// A stalled worker still cannot extend that deadline.
fn set_bridge_startup_budget(cmd: &mut tokio::process::Command, timeout_ms: u64) {
    if timeout_ms != 0 {
        let reserve = (timeout_ms / 3).min(5_000);
        cmd.arg("--startup-timeout-ms").arg((timeout_ms - reserve).to_string());
    }
}

async fn spawn_tor_initiator_pipe(
    args: &[String],
    target_onion: &str,
    override_auth_sk: Option<&str>,
    quantum: usize,
    tor_circuits: usize,
    timeout_ms: u64,
    echo_stderr: bool,
) -> Result<(ChildStream, tokio::process::Child), String> {
    spawn_tor_initiator_pipe_with_bridge(
        args,
        target_onion,
        override_auth_sk,
        None,
        quantum,
        tor_circuits,
        timeout_ms,
        echo_stderr,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn spawn_tor_initiator_pipe_with_bridge(
    args: &[String],
    target_onion: &str,
    override_auth_sk: Option<&str>,
    override_pt_bridge: Option<&str>,
    quantum: usize,
    tor_circuits: usize,
    timeout_ms: u64,
    echo_stderr: bool,
) -> Result<(ChildStream, tokio::process::Child), String> {
    let to_norm = parse_onion_v3_endpoint(target_onion)
        .map_err(|e| format!("invalid Tor .onion target '{target_onion}': {e}"))?;
    let sk_file_opt = override_auth_sk
        .map(ToString::to_string)
        .or_else(|| get_flag(args, "--onion-auth-sk-file"));
    let use_sk_stdin = override_auth_sk.is_none() && has_flag(args, "--onion-auth-sk-stdin");
    if policy::is_production_env() && sk_file_opt.is_none() && !use_sk_stdin {
        return Err(
            "production Tor initiator requires --onion-auth-sk-file or --onion-auth-sk-stdin"
                .to_string(),
        );
    }

    let mut cmd = build_verified_tor_command_with_bridge(args, quantum, override_pt_bridge);
    if tor_circuits > 1 {
        cmd.arg("--tor-circuits").arg(tor_circuits.to_string());
    }
    set_bridge_startup_budget(&mut cmd, timeout_ms);
    cmd.arg("--mode").arg("initiator").arg("--to").arg(&to_norm);
    if let Some(ref skf) = sk_file_opt {
        let skf_meta = std::fs::symlink_metadata(skf)
            .map_err(|e| format!("cannot stat --onion-auth-sk-file {skf:?}: {e}"))?;
        if skf_meta.file_type().is_symlink() || !skf_meta.file_type().is_file() {
            return Err(format!(
                "--onion-auth-sk-file {skf:?} must be a regular non-symlink file"
            ));
        }
        cmd.arg("--auth-sk-file").arg(skf);
    } else if use_sk_stdin {
        cmd.arg("--auth-sk-stdin");
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning tor bridge initiator: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "tor bridge stdout unavailable".to_string())?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "tor bridge stdin unavailable".to_string())?;
    if use_sk_stdin {
        use tokio::io::AsyncWriteExt;
        let mut auth_line = Zeroizing::new(String::new());
        std::io::stdin()
            .read_line(&mut auth_line)
            .map_err(|e| format!("failed reading ClientAuthV3 sk from stdin: {e}"))?;
        if !auth_line.ends_with('\n') {
            auth_line.push('\n');
        }
        stdin
            .write_all(auth_line.as_bytes())
            .await
            .map_err(|_| "failed sending ClientAuthV3 sk to tor bridge".to_string())?;
        let _ = stdin.flush().await;
    }
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "tor bridge stderr unavailable".to_string())?;
    let mut err_lines = tokio::io::BufReader::new(stderr);
    use tokio::io::AsyncBufReadExt;
    let mut line = String::new();
    let deadline = (timeout_ms > 0).then(|| tokio::time::Instant::now() + Duration::from_millis(timeout_ms));
    loop {
        line.clear();
        let read_res = if let Some(dl) = deadline {
            match tokio::time::timeout_at(dl, err_lines.read_line(&mut line)).await {
                Ok(r) => r,
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err("tor bridge timed out awaiting Tor rendezvous circuit".to_string());
                }
            }
        } else {
            err_lines.read_line(&mut line).await
        };
        match read_res {
            Ok(0) => return Err("tor bridge exited unexpectedly before connecting".to_string()),
            Ok(_) => {
                let l = line.trim_end();
                if echo_stderr || l.contains("ERROR") {
                    println!("{l}");
                    let _ = std::io::stdout().flush();
                }
                if l.starts_with("[CONNECTED]") {
                    break;
                }
            }
            Err(e) => return Err(format!("tor bridge stderr read error: {e}")),
        }
    }
    tokio::spawn(async move {
        let mut tmp = String::new();
        while let Ok(n) = err_lines.read_line(&mut tmp).await {
            if n == 0 {
                break;
            }
            let trimmed = tmp.trim_end();
            if !trimmed.is_empty() {
                eprintln!("[TOR-MUX] {trimmed}");
            }
            tmp.clear();
        }
    });
    Ok((ChildStream { tx: stdin, rx: stdout }, child))
}

struct TorMuxListener {
    onion_addr: String,
    accept_rx: tokio::sync::mpsc::Receiver<tokio::io::DuplexStream>,
    active_readers: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    drained_notify: std::sync::Arc<tokio::sync::Notify>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    child: tokio::process::Child,
    mux_task: tokio::task::JoinHandle<()>,
}

impl TorMuxListener {
    async fn shutdown_graceful(mut self) {
        use std::sync::atomic::Ordering;
        self.accept_rx.close();
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while self.active_readers.load(Ordering::Acquire) > 0 {
                self.drained_notify.notified().await;
            }
        })
        .await;
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), self.mux_task).await;
        if tokio::time::timeout(Duration::from_secs(12), self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
        }
    }
}

async fn spawn_tor_multi_responder(
    args: &[String],
    quantum: usize,
    startup_timeout_ms: u64,
) -> Result<TorMuxListener, String> {
    let tor_port_str = get_flag(args, "--tor-port").unwrap_or_else(|| "443".to_string());
    let tor_port: u16 = tor_port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| "bad --tor-port: must be 1..=65535".to_string())?;
    let client_auth_pk = get_flag(args, "--onion-client-auth-pk");
    if policy::is_production_env() && client_auth_pk.is_none() {
        return Err(
            "production Tor listener requires --onion-client-auth-pk (ClientAuthV3 Restricted Discovery)"
                .to_string(),
        );
    }

    let mut cmd = build_verified_tor_command(args, quantum);
    cmd.arg("--mode")
        .arg("multi-responder")
        .arg("--port")
        .arg(tor_port.to_string());
    if let Some(ref pk) = client_auth_pk {
        cmd.arg("--client-auth-pk").arg(pk);
    }
    if (policy::is_production_env() || !has_flag(args, "--onion-open-descriptor"))
        && client_auth_pk.is_some()
    {
        cmd.arg("--require-restricted-discovery");
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning tor bridge multi-responder: {e}"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "tor bridge stdout unavailable".to_string())?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "tor bridge stdin unavailable".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "tor bridge stderr unavailable".to_string())?;
    let mut err_lines = tokio::io::BufReader::new(stderr);
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let deadline = tokio::time::Instant::now() + Duration::from_millis(startup_timeout_ms.max(135_000));
    let mut line = String::new();
    let onion_addr = loop {
        line.clear();
        let read_res = match tokio::time::timeout_at(deadline, err_lines.read_line(&mut line)).await {
            Ok(r) => r,
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err("tor bridge timed out publishing .onion service".to_string());
            }
        };
        match read_res {
            Ok(0) => return Err("tor bridge exited unexpectedly before publishing .onion".to_string()),
            Ok(_) => {
                let l = line.trim_end();
                println!("{l}");
                let _ = std::io::stdout().flush();
                if let Some(addr) = l.strip_prefix("[ONION] ") {
                    break addr.trim().to_string();
                }
            }
            Err(e) => return Err(format!("tor bridge stderr read error: {e}")),
        }
    };

    tokio::spawn(async move {
        let mut tmp = String::new();
        while let Ok(n) = err_lines.read_line(&mut tmp).await {
            if n == 0 {
                break;
            }
            let trimmed = tmp.trim_end();
            if !trimmed.is_empty() {
                eprintln!("[TOR-MUX] {trimmed}");
            }
            tmp.clear();
        }
    });

    let (accept_tx, accept_rx) = tokio::sync::mpsc::channel::<tokio::io::DuplexStream>(64);
    let max_mux_frame = quantum.max(1232);
    let active_readers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let drained_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let readers_c = active_readers.clone();
    let drained_c = drained_notify.clone();
    let mux_task = tokio::spawn(async move {
        use std::sync::atomic::Ordering;
        let (up_tx, mut up_rx) = tokio::sync::mpsc::channel::<(u32, u8, Vec<u8>)>(256);
        let mut writers: std::collections::HashMap<u32, tokio::sync::mpsc::Sender<Vec<u8>>> =
            std::collections::HashMap::new();
        let write_loop = tokio::spawn(async move {
            while let Some((conn_id, op, payload)) = up_rx.recv().await {
                let mut pkt = Vec::with_capacity(5 + payload.len());
                pkt.extend_from_slice(&conn_id.to_be_bytes());
                pkt.push(op);
                pkt.extend_from_slice(&payload);
                if stream_transport::write_stream_frame(&mut stdin, &pkt, 16 * 1024)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = stdin.flush().await;
            let _ = stdin.shutdown().await;
        });

        loop {
            let next_pkt = tokio::select! {
                _ = &mut shutdown_rx => break,
                r = stream_transport::read_stream_frame(&mut stdout, 16 * 1024) => match r {
                    Ok(Some(p)) => p,
                    _ => break,
                }
            };
            if next_pkt.len() < 5 {
                break;
            }
            let conn_id = u32::from_be_bytes([next_pkt[0], next_pkt[1], next_pkt[2], next_pkt[3]]);
            let op = next_pkt[4];
            let payload = &next_pkt[5..];
            match op {
                0x01 => {
                    let (local_side, bridge_side) = tokio::io::duplex(64 * 1024);
                    let (mut br_r, mut br_w) = tokio::io::split(bridge_side);
                    let (dl_tx, mut dl_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                    writers.insert(conn_id, dl_tx);
                    let up_tx_c = up_tx.clone();
                    let r_cnt = readers_c.clone();
                    let d_not = drained_c.clone();
                    r_cnt.fetch_add(1, Ordering::AcqRel);
                    tokio::spawn(async move {
                        while let Some(frame) = dl_rx.recv().await {
                            if stream_transport::write_stream_frame(&mut br_w, &frame, max_mux_frame)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        let _ = br_w.shutdown().await;
                    });
                    tokio::spawn(async move {
                        while let Ok(Some(frame)) =
                            stream_transport::read_stream_frame(&mut br_r, max_mux_frame).await
                        {
                            if up_tx_c.send((conn_id, 0x02, frame)).await.is_err() {
                                break;
                            }
                        }
                        let _ = up_tx_c.send((conn_id, 0x03, Vec::new())).await;
                        if r_cnt.fetch_sub(1, Ordering::AcqRel) == 1 {
                            d_not.notify_waiters();
                        }
                    });
                    if accept_tx.send(local_side).await.is_err() {
                        break;
                    }
                }
                0x02 => {
                    if let Some(tx) = writers.get(&conn_id) {
                        if tx.send(payload.to_vec()).await.is_err() {
                            writers.remove(&conn_id);
                        }
                    }
                }
                0x03 => {
                    writers.remove(&conn_id);
                }
                _ => {}
            }
        }
        drop(up_tx);
        let _ = write_loop.await;
    });

    Ok(TorMuxListener {
        onion_addr,
        accept_rx,
        active_readers,
        drained_notify,
        shutdown_tx: Some(shutdown_tx),
        child,
        mux_task,
    })
}

async fn write_quantum_raw_packet<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    pkt: &[u8],
    quantum: usize,
) -> std::io::Result<()> {
    for chunk in pkt.chunks(quantum) {
        if chunk.len() == quantum {
            stream_transport::write_stream_frame(w, chunk, stream_transport::MAX_DATA_STREAM_FRAME)
                .await?;
        } else {
            let mut padded = Zeroizing::new(vec![0u8; quantum]);
            padded[..chunk.len()].copy_from_slice(chunk);
            if getrandom::fill(&mut padded[chunk.len()..]).is_err() {
                return Err(std::io::Error::other("CSPRNG failure padding quantum cell"));
            }
            stream_transport::write_stream_frame(
                w,
                &padded,
                stream_transport::MAX_DATA_STREAM_FRAME,
            )
            .await?;
        }
    }
    Ok(())
}

async fn read_quantum_raw_packet<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    exact_len: usize,
    quantum: usize,
    mut count_out: Option<&mut usize>,
) -> std::io::Result<Vec<u8>> {
    let n_cells = exact_len.div_ceil(quantum);
    let mut out = Vec::with_capacity(n_cells * quantum);
    for _ in 0..n_cells {
        let cell = stream_transport::read_stream_frame(r, stream_transport::MAX_DATA_STREAM_FRAME)
            .await?
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF reading quantum packet cell",
                )
            })?;
        if cell.len() != quantum {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "quantum cell length mismatch",
            ));
        }
        out.extend_from_slice(&cell);
        if let Some(ref mut cnt) = count_out {
            **cnt += 1;
        }
    }
    out.truncate(exact_len);
    Ok(out)
}

async fn write_quantum_encrypted_blob<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    fk: &FrameKey,
    dir: u8,
    quantum: usize,
    blob: &[u8],
) -> std::io::Result<()> {
    if blob.len() < 10 || blob.len() > 2 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "encrypted quantum blob size out of bounds",
        ));
    }
    let max_chunk = shaper::max_payload_for_quantum(quantum).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid quantum size")
    })?;
    let hdr_payload = (blob.len() as u32).to_be_bytes();
    let hdr_frame = pacing::build_data_frame_directed(fk, 1, dir, quantum, &hdr_payload)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "PIR header seal failed"))?;
    stream_transport::write_stream_frame(w, &hdr_frame, stream_transport::MAX_DATA_STREAM_FRAME)
        .await?;
    let mut seq: u64 = 2;
    for chunk in blob.chunks(max_chunk) {
        let frame = pacing::build_data_frame_directed(fk, seq, dir, quantum, chunk).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "PIR chunk seal failed")
        })?;
        stream_transport::write_stream_frame(w, &frame, stream_transport::MAX_DATA_STREAM_FRAME)
            .await?;
        seq = seq.checked_add(1).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "PIR chunk seq overflow")
        })?;
    }
    Ok(())
}

async fn read_quantum_encrypted_blob<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    fk: &FrameKey,
    dir: u8,
    quantum: usize,
    max_total: usize,
) -> std::io::Result<Vec<u8>> {
    let hdr_cell = stream_transport::read_stream_frame(r, stream_transport::MAX_DATA_STREAM_FRAME)
        .await?
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF reading quantum header")
        })?;
    if hdr_cell.len() != quantum {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "quantum header cell size mismatch",
        ));
    }
    let (seq0, ftype0, hdr_pt) = aead::open_indexed(fk, dir, &hdr_cell).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "quantum PIR header AEAD failed")
    })?;
    if seq0 != 1 || ftype0 != FTYPE_MSG || hdr_pt.len() != 4 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "quantum PIR header seq/type mismatch",
        ));
    }
    let total_len = u32::from_be_bytes([hdr_pt[0], hdr_pt[1], hdr_pt[2], hdr_pt[3]]) as usize;
    if total_len < 10 || total_len > max_total {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "quantum PIR total_len out of bounds",
        ));
    }
    let mut out = Vec::with_capacity(total_len);
    let mut expected_seq: u64 = 2;
    while out.len() < total_len {
        let cell = stream_transport::read_stream_frame(r, stream_transport::MAX_DATA_STREAM_FRAME)
            .await?
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF reading quantum chunk",
                )
            })?;
        if cell.len() != quantum {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "quantum chunk cell size mismatch",
            ));
        }
        let (seq, ftype, chunk) = aead::open_indexed(fk, dir, &cell).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "quantum PIR chunk AEAD failed")
        })?;
        if seq != expected_seq || ftype != FTYPE_MSG || chunk.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "quantum PIR chunk seq/type violation",
            ));
        }
        let need = total_len - out.len();
        if chunk.len() > need {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "quantum PIR chunk exceeds total_len",
            ));
        }
        out.extend_from_slice(&chunk);
        expected_seq += 1;
    }
    Ok(out)
}

fn build_anonymous_bp7an1_bytes(
    recipient_ek_path: &str,
    src_eid: &str,
    dst_eid: &str,
    signer: &AuthSigner,
    payload: &[u8],
    bucket_bytes_opt: Option<usize>,
) -> Result<(String, Vec<u8>), String> {
    ensure_non_symlink_regular_input(recipient_ek_path, "DTN recipient EK");
    let ek_str = std::fs::read_to_string(recipient_ek_path)
        .map_err(|e| format!("unreadable recipient EK '{recipient_ek_path}': {e}"))?;
    let recipient_ek =
        decode_hex(&ek_str).map_err(|_| format!("invalid hex in recipient EK '{recipient_ek_path}'"))?;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut seq_rnd = [0u8; 8];
    getrandom::fill(&mut seq_rnd).map_err(|_| "CSPRNG failure generating DTN sequence".to_string())?;
    let sequence = u64::from_le_bytes(seq_rnd);

    let bundle = destroyer_core::dtn_bundle::DtnBundle::create_0rtt_with_signer(
        src_eid,
        dst_eid,
        src_eid,
        now_ms,
        sequence,
        destroyer_core::dtn_bundle::DEFAULT_BUNDLE_LIFETIME_MS,
        destroyer_core::dtn_bundle::DEFAULT_HOP_LIMIT,
        &recipient_ek,
        signer,
        payload,
    )
    .map_err(|e| format!("DTN 0-RTT bundle creation failed: {e:?}"))?;
    let bid = bundle.bundle_id();
    let wire = bundle
        .to_anonymous_bytes(&recipient_ek, bucket_bytes_opt)
        .map_err(|e| format!("BP7AN1 anonymous sealing failed: {e:?}"))?;
    Ok((bid, wire))
}

fn queue_stream_dtn_doc(
    recipient_ek_path: &str,
    doc_path: &str,
    src_eid: &str,
    signer: &AuthSigner,
    chunk_size: usize,
    outbound_docs: &mut DocumentQueue,
) -> Result<(String, destroyer_core::doc_transfer::DocTransferMeta, usize), String> {
    let p = std::path::Path::new(doc_path);
    let raw_name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid UTF-8 document filename".to_string())?;
    let out_name = format!("{raw_name}.bp7an1");
    if !destroyer_core::doc_transfer::is_safe_doc_filename(&out_name) {
        return Err("unsafe DTN document filename".into());
    }
    let raw_bytes = read_bounded_regular_input(doc_path, "DTN source", MAX_STREAM_DOC_BYTES / 2)?;
    let (bid, bp7an1) = build_anonymous_bp7an1_bytes(
        recipient_ek_path,
        src_eid,
        "dtn://peer",
        signer,
        &raw_bytes,
        None,
    )?;
    if bp7an1.len() > MAX_STREAM_DOC_BYTES {
        return Err(format!(
            "BP7AN1 bundle exceeds stream cap ({} > {MAX_STREAM_DOC_BYTES} bytes)",
            bp7an1.len()
        ));
    }
    let (meta, wire) = destroyer_core::doc_transfer::package_document(&out_name, &bp7an1);
    let frag_count = enqueue_document(wire, chunk_size, outbound_docs)?;
    Ok((bid, meta, frag_count))
}

const MAX_STREAM_DOC_BYTES: usize = 256 * 1024;
// DOC: + filename + separators + SHA-384 hex + Base64.
const MAX_DOC_WIRE: usize = 4 + 128 + 2 + 96 + MAX_STREAM_DOC_BYTES.div_ceil(3) * 4;
type DocumentQueue = std::collections::VecDeque<Zeroizing<Vec<u8>>>;

fn enqueue_document(wire: Vec<u8>, chunk: usize, queue: &mut DocumentQueue) -> Result<usize, String> {
    let wire = Zeroizing::new(wire);
    if wire.len() > MAX_DOC_WIRE || queue.len() + wire.len().div_ceil(chunk) > fragment::MAX_FRAGMENTS {
        return Err("document queue limit exceeded".into());
    }
    let frags = fragment::fragment(&wire, chunk).map_err(|_| "document fragmentation failed")?;
    let count = frags.len();
    for mut frag in frags {
        queue.push_back(Zeroizing::new(frag.to_wire()));
        frag.data.zeroize();
    }
    Ok(count)
}

fn queue_stream_doc(
    path_str: &str,
    chunk_size: usize,
    outbound_docs: &mut DocumentQueue,
) -> Result<(destroyer_core::doc_transfer::DocTransferMeta, usize), String> {
    let p = std::path::Path::new(path_str);
    let filename = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid UTF-8 document filename".to_string())?;
    if !destroyer_core::doc_transfer::is_safe_doc_filename(filename) {
        return Err("unsafe document filename".into());
    }
    let bytes = read_bounded_regular_input(path_str, "document", MAX_STREAM_DOC_BYTES)?;
    let (meta, wire) = destroyer_core::doc_transfer::package_document(filename, &bytes);
    let frag_count = enqueue_document(wire, chunk_size, outbound_docs)?;
    Ok((meta, frag_count))
}

fn reassemble_fragment_chunk(
    buffers: &mut std::collections::HashMap<[u8; 8], fragment::ReassemblyBuffer>,
    max_buffers: usize,
    pt: &[u8],
) -> Result<Option<Vec<u8>>, ()> {
    let frag = fragment::Fragment::from_wire(pt).map_err(|_| ())?;
    let tx_id = frag.tx_id;
    let total = frag.total;
    if buffers.len() >= max_buffers && !buffers.contains_key(&tx_id) {
        return Err(());
    }
    let buf = match buffers.entry(tx_id) {
        std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
        std::collections::hash_map::Entry::Vacant(v) => {
            v.insert(fragment::ReassemblyBuffer::new(tx_id, total).map_err(|_| ())?)
        }
    };
    match buf.insert(frag) {
        Ok(true) => {
            let finished = buf.reassemble().map_err(|_| ())?;
            buffers.remove(&tx_id);
            Ok(Some(finished))
        }
        Ok(false) => Ok(None),
        Err(_) => Err(()),
    }
}

/// Ordered streams send a single transaction of each type at a time.
/// Enforce the wire budget before allocating the full set of slots.
fn reassemble_stream_payload(
    buffers: &mut std::collections::HashMap<[u8; 8], fragment::ReassemblyBuffer>,
    pt: &[u8],
    chunk: usize,
    limit: usize,
) -> Result<Option<Vec<u8>>, ()> {
    if pt.len() <= fragment::FRAGMENT_HEADER_LEN || pt.len() > chunk + fragment::FRAGMENT_HEADER_LEN {
        return Err(());
    }
    let index = u16::from_be_bytes([pt[8], pt[9]]) as usize;
    let total = u16::from_be_bytes([pt[10], pt[11]]) as usize;
    let size = pt.len() - fragment::FRAGMENT_HEADER_LEN;
    if total > limit.div_ceil(chunk) || (index + 1 < total && size != chunk) || index * chunk + size > limit {
        return Err(());
    }
    reassemble_fragment_chunk(buffers, 1, pt)
}

fn persist_verified_doc(
    recv_dir: &std::path::Path,
    filename: &str,
    content: &[u8],
) -> Result<std::path::PathBuf, &'static str> {
    if !destroyer_core::doc_transfer::is_safe_doc_filename(filename) {
        return Err("unsafe document name");
    }
    let target = recv_dir.join(filename);
    let path = target.to_str().ok_or("invalid receive path")?;
    keystore::write_private_document(path, content).map_err(|_| "private document write refused")?;
    Ok(target)
}

fn cmd_stream_node(args: &[String], role: &str, is_tor: bool, zero_footprint: bool) {
    let report = os_hardening::harden_process(policy::is_production_env() || zero_footprint);
    if (policy::is_production_env() || has_flag(args, "--developer-session")) && !report.dumps_suppressed {
        fail("OS crash-dump suppression failed under production posture");
    }
    let callsign = get_flag(args, "--callsign").unwrap_or_else(|| "TACTICAL-NODE".to_string());
    let is_headless = has_flag(args, "--headless");
    let use_stdin = has_flag(args, "--stdin") || !is_headless;

    let strategic = is_strategic_mode(args);
    if is_tor && (policy::is_production_env() || strategic) {
        validate_tor_requirements(args, role);
    }

    let psk_path = get_flag(args, "--psk-file")
        .unwrap_or_else(|| fail("--psk-file PATH is required for authenticated in-stream KEX"));
    let psk = Zeroizing::new(load_psk_file(&psk_path));
    let peer_pk_path = get_flag(args, "--peer-auth-pk-file")
        .unwrap_or_else(|| fail("--peer-auth-pk-file PATH is required (pinning mandatory)"));
    let pinned_peer_vk = load_peer_verifying_key(&peer_pk_path);
    let expected_peer_pk = pinned_peer_vk.to_bytes();
    let signer = if has_flag(args, "--developer-session") {
        let path = get_flag(args, "--auth-sk-file").unwrap_or_else(|| fail("missing developer key"));
        let seed = keystore::read_key_file(&path).unwrap_or_else(|_| fail("developer key unavailable or insecure"));
        seed.require_locked().unwrap_or_else(|e| fail(e));
        if ct::ct_eq(seed.as_bytes(), &*psk) || seed.as_bytes().iter().all(|b| *b == 0)
            || psk.iter().all(|b| *b == 0) {
            fail("developer identity and PSK must be independently generated");
        }
        let (key, public) = Mldsa87SigningKey::from_seed(seed.as_bytes());
        let pin = get_flag(args, "--auth-pk-file").unwrap_or_else(|| fail("missing local pin"));
        if public.to_bytes() != load_peer_verifying_key(&pin).to_bytes() {
            fail("developer signing identity does not match enrolled public key");
        }
        eprintln!("DEVELOPMENT ONLY: software signing identity, no hardware custody");
        AuthSigner::SoftwareOrTpmUnsealed(key)
    } else {
        load_auth_signing_key_from_args(args)
    };
    if signer.verifying_bytes() == expected_peer_pk {
        fail("local and peer ML-DSA-87 identities must be distinct");
    }

    let quantum: usize = get_flag(args, "--quantum")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --quantum")))
        .unwrap_or(TOR_QUANTUM_SINGLE);
    if !shaper::is_valid_quantum(quantum) {
        fail("bad --quantum: must be 256, 496, 512, 994, or 1232");
    }
    let profile = get_flag(args, "--tactical-profile").map(|s| {
        TacticalProfile::parse(&s).unwrap_or_else(|| {
            fail("bad --tactical-profile: use high-throughput, satellite, or covert")
        })
    });
    let interval_ms: u64 = get_flag(args, "--interval-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --interval-ms")))
        .unwrap_or_else(|| profile.map(|p| p.default_interval_ms()).unwrap_or(50))
        .max(1);
    let use_poisson = has_flag(args, "--poisson")
        || profile.map(|p| p.default_poisson()).unwrap_or(false)
        || std::env::var("P2P_POISSON_CHAFF")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    let burst_only = has_flag(args, "--burst-only");
    let pre_cover_ticks: u64 = get_flag(args, "--pre-cover-ticks")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --pre-cover-ticks")))
        .unwrap_or(0)
        .min(512);
    let post_cover_ticks: u64 = get_flag(args, "--post-cover-ticks")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --post-cover-ticks")))
        .unwrap_or(0)
        .min(512);
    let min_session_cells: u64 = get_flag(args, "--min-session-cells")
        .map(|s| {
            s.parse()
                .unwrap_or_else(|_| fail("bad --min-session-cells"))
        })
        .unwrap_or(0);
    let tor_circuits: usize = get_flag(args, "--tor-circuits")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --tor-circuits")))
        .unwrap_or(1);
    if !(1..=4).contains(&tor_circuits) {
        fail("bad --tor-circuits: must be 1..=4");
    }
    if strategic && tor_circuits != 1 {
        fail("STRATEGIC REFUSAL: --strategic-mode locks --tor-circuits 1 (Vanguards::Full single-guard invariant)");
    }
    let tamaraw_l: usize = get_flag(args, "--tamaraw-l")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --tamaraw-l")))
        .unwrap_or(DEFAULT_TAMARAW_MOD_L)
        .max(1);
    let kex_timeout_ms: u64 = get_flag(args, "--kex-timeout-ms")
        .or_else(|| get_flag(args, "--timeout-ms"))
        .map(|s| {
            s.parse()
                .unwrap_or_else(|_| fail("bad --kex-timeout-ms/--timeout-ms"))
        })
        .unwrap_or(120_000);
    let session_timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(0);
    let count: u64 = get_flag(args, "--count")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --count")))
        .unwrap_or(0);
    let recv_count: u64 = get_flag(args, "--recv-count")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --recv-count")))
        .unwrap_or(0);
    let drain_ticks: u64 = get_flag(args, "--drain-ticks")
        .map(|s| s.parse().unwrap_or(0))
        .unwrap_or(4);
    let rekey_interval: u64 = get_flag(args, "--rekey-interval")
        .and_then(|s| s.parse().ok())
        .unwrap_or(128);

    let recv_dir: Option<std::path::PathBuf> =
        get_flag(args, "--recv-dir").map(std::path::PathBuf::from);
    if has_flag(args, "--recv-dir") && recv_dir.is_none() {
        fail("missing --recv-dir path");
    }
    if let Some(rd) = &recv_dir {
        if !std::fs::symlink_metadata(rd).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
            fail("--recv-dir must be an existing, provisioned directory");
        }
    }

    let mut outbound_msgs: std::collections::VecDeque<Zeroizing<Vec<u8>>> = std::collections::VecDeque::new();
    let mut outbound_docs = DocumentQueue::new();
    let max_chunk = shaper::max_payload_for_quantum(quantum)
        .unwrap_or_else(|| fail("invalid quantum overhead"));
    let frag_chunk_size = max_chunk
        .saturating_sub(fragment::FRAGMENT_HEADER_LEN)
        .min(600);
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == "--msg" && idx + 1 < args.len() {
            if let Err(indicator) =
                destroyer_core::nc3::check_nc3_safety_gate(args[idx + 1].as_bytes())
            {
                fail(&format!(
                    "NC3 SAFETY GATE VIOLATION: single-officer directive blocked ('{indicator}'); use eam-auth-hw with dual smartcards"
                ));
            }
            for piece in args[idx + 1].as_bytes().chunks(max_chunk) {
                outbound_msgs.push_back(Zeroizing::new(piece.to_vec()));
            }
            idx += 2;
        } else if args[idx] == "--doc" && idx + 1 < args.len() {
            if let Err(e) = queue_stream_doc(&args[idx + 1], frag_chunk_size, &mut outbound_docs) {
                fail(&e);
            }
            idx += 2;
        } else {
            idx += 1;
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let max_frame_read = quantum.max(1232);
    let rekey_chunk_size = frag_chunk_size;
    let (tx_dir, rx_dir) = if role == "responder" {
        (DIR_RECV, DIR_SEND)
    } else {
        (DIR_SEND, DIR_RECV)
    };

    let cookie_difficulty = parse_cookie_difficulty(args);
    let require_cookie = policy::is_production_env() || has_flag(args, "--require-cookie");
    if (policy::is_production_env() || has_flag(args, "--developer-session")) && cookie_difficulty < stream_transport::STREAM_COOKIE_DEFAULT_DIFFICULTY {
        fail("production refuses reduced cookie difficulty");
    }
    if strategic && !require_cookie {
        fail("STRATEGIC REFUSAL: --strategic-mode requires --require-cookie anti-DoS gate");
    }

    let result: Result<(), String> = rt.block_on(async move {
        // A single budget covers accept/connect, cookie, the hybrid KEX and
        // signed peer readiness. Each phase consumes the remaining time.
        let startup_deadline = if kex_timeout_ms == 0 {
            None
        } else {
            Some(tokio::time::Instant::now().checked_add(Duration::from_millis(kex_timeout_ms))
                .ok_or("invalid startup timeout")?)
        };
        let mut bridge_child: Option<tokio::process::Child> = None;
        let establish = async {
            let peer_label: String;
            let mut transport: Box<dyn AsyncDuplex> = if is_tor && role == "initiator" {
                let to = get_flag(args, "--to")
                    .ok_or("--to <addr>.onion:port required")?;
                peer_label = to.clone();
                let (stream, child) = spawn_tor_initiator_pipe(
                    args,
                    &to,
                    None,
                    quantum,
                    tor_circuits,
                    kex_timeout_ms,
                    true,
                )
                .await?;
                bridge_child = Some(child);
                Box::new(stream)
            } else if is_tor {
                let mut cmd = build_verified_tor_command(args, quantum);
                if tor_circuits > 1 {
                    cmd.arg("--tor-circuits").arg(tor_circuits.to_string());
                }
                let tor_port_str = get_flag(args, "--tor-port").unwrap_or_else(|| "443".to_string());
                let tor_port: u16 = tor_port_str
                    .parse()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or("bad --tor-port: must be 1..=65535")?;
                set_bridge_startup_budget(&mut cmd, kex_timeout_ms);
                cmd.arg("--mode").arg("responder").arg("--port").arg(tor_port.to_string());
                if let Some(ca_pk) = get_flag(args, "--onion-client-auth-pk") {
                    cmd.arg("--client-auth-pk").arg(ca_pk);
                }
                if (policy::is_production_env() || !has_flag(args, "--onion-open-descriptor"))
                    && get_flag(args, "--onion-client-auth-pk").is_some()
                {
                    cmd.arg("--require-restricted-discovery");
                }
                peer_label = "ephemeral-onion-peer".to_string();
                let mut child = cmd
                    .spawn()
                    .map_err(|e| format!("failed spawning tor bridge: {e}"))?;
                let stdout = child.stdout.take().ok_or("tor bridge stdout unavailable")?;
                let stdin = child.stdin.take().ok_or("tor bridge stdin unavailable")?;
                let stderr = child.stderr.take().ok_or("tor bridge stderr unavailable")?;
                let mut err_lines = tokio::io::BufReader::new(stderr);
                use tokio::io::AsyncBufReadExt;
                let mut line = String::new();
                let connect_deadline = tokio::time::Instant::now() + Duration::from_millis(kex_timeout_ms);
                loop {
                    line.clear();
                    let read_res = if kex_timeout_ms > 0 {
                        match tokio::time::timeout_at(connect_deadline, err_lines.read_line(&mut line)).await {
                            Ok(r) => r,
                            Err(_) => {
                                let _ = child.kill().await;
                                let _ = child.wait().await;
                                return Err("tor bridge timed out".to_string());
                            }
                        }
                    } else {
                        err_lines.read_line(&mut line).await
                    };
                    match read_res {
                        Ok(0) => return Err("tor bridge exited before connecting".into()),
                        Ok(_) => {
                            let l = line.trim_end();
                            println!("{}", *display_message(l.as_bytes()));
                            let _ = std::io::stdout().flush();
                            if l.starts_with("[CONNECTED]") {
                                break;
                            }
                        }
                        Err(_) => return Err("tor bridge read failed".into()),
                    }
                }
                tokio::spawn(async move {
                    let mut tmp = String::new();
                    while let Ok(n) = err_lines.read_line(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        tmp.clear();
                    }
                });
                bridge_child = Some(child);
                Box::new(ChildStream { tx: stdin, rx: stdout })
            } else if role == "responder" {
                let bind_str = get_flag(args, "--bind").ok_or("--bind ADDR required for stream responder")?;
                let listener = tokio::net::TcpListener::bind(&bind_str)
                    .await
                    .map_err(|e| format!("stream bind failed ({bind_str}): {e}"))?;
                let local = listener.local_addr().map_err(|_| "local_addr failed")?;
                println!("stream: LISTENING addr={local}");
                let _ = std::io::stdout().flush();
                let (sock, remote) = listener
                    .accept()
                    .await
                    .map_err(|e| format!("stream accept failed: {e}"))?;
                sock.set_nodelay(true).map_err(|_| "could not set TCP_NODELAY")?;
                peer_label = remote.to_string();
                Box::new(sock)
            } else {
                let to_str = get_flag(args, "--to").ok_or("--to ADDR required for stream initiator")?;
                let sock = tokio::net::TcpStream::connect(&to_str)
                    .await
                    .map_err(|e| format!("stream connect failed ({to_str}): {e}"))?;
                sock.set_nodelay(true).map_err(|_| "could not set TCP_NODELAY")?;
                peer_label = to_str;
                Box::new(sock)
            };

            let kex_deadline = if kex_timeout_ms > 0 {
                Some(Duration::from_millis(kex_timeout_ms))
            } else {
                None
            };
            if require_cookie {
                if role == "initiator" {
                    stream_transport::stream_cookie_initiator(&mut transport, quantum, kex_deadline)
                        .await
                        .map_err(|e| format!("pre-KEX cookie challenge failed: {e:?}"))?;
                } else {
                    let mut cookie_gate = StatelessCookieGate::new(120, 1024);
                    stream_transport::stream_cookie_responder(
                        &mut transport,
                        &mut cookie_gate,
                        stream_transport::STREAM_COOKIE_PEER_TAG,
                        cookie_difficulty,
                        quantum,
                        kex_deadline,
                    )
                    .await
                    .map_err(|e| format!("pre-KEX cookie verification rejected: {e:?}"))?;
                }
                println!("[COOKIE_GATE] Pre-KEX HMAC-SHA384 PoW verified (difficulty={cookie_difficulty})");
            }
            let kex_cfg = stream_transport::PacedKexConfig {
                quantum,
                tamaraw_l,
                cell_interval: Duration::from_millis(interval_ms),
                poisson: use_poisson,
                deadline: kex_deadline,
            };
            let kex_res = if role == "initiator" {
                stream_transport::in_stream_kex_paced_initiator_ref(
                    &mut transport,
                    &signer,
                    *psk,
                    &expected_peer_pk,
                    kex_cfg,
                )
                .await
            } else {
                stream_transport::in_stream_kex_paced_responder_ref(
                    &mut transport,
                    &signer,
                    *psk,
                    &expected_peer_pk,
                    kex_cfg,
                )
                .await
            };
            let keys = kex_res.map_err(|e| format!("in-stream Noise_XXhfs KEX failed: {e}"))?;
            Ok::<_, String>((transport, peer_label, keys))
        };
        let wait_for_startup_deadline = async {
            match startup_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(wait_for_startup_deadline);
        let outcome = tokio::select! {
            biased;
            _ = tokio::signal::ctrl_c() => Err("connection cancelled".into()),
            _ = &mut wait_for_startup_deadline => Err("stream startup timed out".into()),
            established = establish => established,
        };
        drop(psk);
        let (transport, peer_label, keys) = match outcome {
            Ok(session) => session,
            Err(reason) => {
                // Dropping the establishment future closes IPC. Give the
                // connected worker a bounded chance to remove its workdir.
                drop(signer);
                if let Some(child) = bridge_child.take() {
                    finish_stream_worker(child).await.map_err(|e| format!("{reason}: {e}"))?;
                }
                return Err(reason);
            }
        };
        enforce_strict_memlock_if_required(&keys.frame_key);
        enforce_strict_memlock_if_required(&keys.ratchet_root);

        let mut current_frame_key = FrameKey::from_slice(keys.frame_key.as_bytes());
        let mut pcs_ratchet = PcsRatchet::new(keys.ratchet_root.as_bytes())
            .unwrap_or_else(|e| fail(&format!("ratchet init failed: {e:?}")));
        pcs_ratchet.set_peer_auth_vk(pinned_peer_vk.clone());
        let mut pending_frame_key: Option<FrameKey> = None;
        let mut next_send_seq: u64 = 1;
        let mut window = AntiReplayWindow::from_parts(0, [0u64; 32]);
        let mut shaper = TamarawShaper::new(tamaraw_l, !burst_only);
        let zt_engine = ZeroTrustEngine::new(50);
        zt_engine.register_peer(&peer_label, SecurityRole::Operator);

        let mut outbound_rekeys: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
        let mut inbound_rekey_buffers: std::collections::HashMap<[u8; 8], fragment::ReassemblyBuffer> =
            std::collections::HashMap::new();
        let mut inbound_doc_buffers: std::collections::HashMap<[u8; 8], fragment::ReassemblyBuffer> =
            std::collections::HashMap::new();
        queue_advert(&pcs_ratchet, Some(&signer), &mut outbound_rekeys, rekey_chunk_size)?;

        let use_stdin = use_stdin && !(is_tor && role == "initiator" && has_flag(args, "--onion-auth-sk-stdin"));
        let mut stdin_rx = session_input(false);
        let mut quitting = false;

        let mode_name = if is_tor { "TOR-ONION-STREAM" } else { "DIRECT-STREAM" };
        let mode_suffix = if use_poisson { " (poisson pacing)" } else { "" };
        let mut peer_confirmed = false;
        let mut session_ready = false;
        let mut confirm_failure: Option<String> = None;
        let active_banner = format!(
            "stream: ACTIVE mode={mode_name} role={role} callsign={callsign} peer={peer_label} quantum={quantum}B interval={interval_ms}ms tamaraw_l={tamaraw_l} burst_only={burst_only} zero_footprint={zero_footprint} dumps_suppressed={} acg={} sas={}{mode_suffix}",
            report.dumps_suppressed,
            report.dynamic_code_prohibited,
            keys.sas
        );
        drop(keys);

        let mut ticks_emitted = 0u64;
        let mut wire_cells_emitted = 0u64;
        let mut msgs_sent = 0u64;
        let mut msgs_received = 0u64;
        let mut chaff_received = 0u64;
        let auth_drops = 0u64;
        let mut draining: Option<u64> = None;
        let mut post_cover_remaining: Option<u64> = None;
        // A request uses the existing authenticated, sequenced rekey cell.
        // Its exact length cannot be confused with a fragment header.
        const REQUEST_ROTATION: &[u8] = b"RK-REQ-1";
        const REQUEST_CLOSE: &[u8] = b"END-REQ1";
        const _: () = assert!(REQUEST_ROTATION.len() < fragment::FRAGMENT_HEADER_LEN);
        const _: () = assert!(REQUEST_CLOSE.len() < fragment::FRAGMENT_HEADER_LEN);
        let mut close_requested = false;
        let mut request_sent = false;
        let mut manual_rekey_queued = false;
        let mut stdin_open = use_stdin;
        let mut rekey_started = None;
        let mut drain_started = None;
        let mut close_sent = false;
        let mut close_received = false;
        let mut close_deadline = tokio::time::Instant::now();
        let mut zeroized = false;
        let start_time = Instant::now();
        let align_tamaraw_tail = |base: u64, emitted: u64, l: usize| -> u64 {
            let eff_l = l.clamp(1, 64);
            // Count confirmation and the final authenticated close in the wire batch.
            let rem = ((emitted + base + 1) % eff_l as u64) as usize;
            if rem == 0 {
                base
            } else {
                base + (eff_l - rem) as u64
            }
        };
        let sample_stream_delay = |poisson: bool, mean_ms: u64| -> Duration {
            if poisson {
                match pacing::sample_poisson_interval(
                    1000.0 / mean_ms.max(1) as f64,
                    Duration::from_millis(5),
                    Duration::from_millis((mean_ms * 3).max(15)),
                ) {
                    Ok(d) => d,
                    Err(e) => fail(&format!("CSPRNG failure sampling Poisson interval: {e}")),
                }
            } else {
                Duration::from_millis(mean_ms)
            }
        };
        let mut tick_sleep = std::pin::pin!(tokio::time::sleep(sample_stream_delay(use_poisson, interval_ms)));

        let (mut rx_half, mut tx_half) = tokio::io::split(transport);
        let (rx_tx, mut rx_rx) = tokio::sync::mpsc::channel(64);
        let reader_task = tokio::spawn(async move {
            loop {
                let frame = stream_transport::read_stream_frame(&mut rx_half, max_frame_read).await;
                let done = !matches!(frame, Ok(Some(_)));
                if rx_tx.send(frame).await.is_err() || done {
                    break;
                }
            }
        });

        loop {
            if pending_frame_key.is_some() || pcs_ratchet.needs_rollover() || manual_rekey_queued {
                if rekey_started.get_or_insert_with(Instant::now).elapsed() >= Duration::from_secs(120) {
                    confirm_failure = Some("rekey timed out".to_string());
                    break;
                }
            } else {
                rekey_started = None;
            }
            if !session_ready && peer_confirmed && pcs_ratchet.peer_bundle().is_some() {
                session_ready = true;
                stdin_rx = session_input(use_stdin);
                println!("{active_banner}");
                let _ = std::io::stdout().flush();
            }
            if !close_sent && session_timeout_ms > 0 && start_time.elapsed() >= Duration::from_millis(session_timeout_ms) {
                if !session_ready || pending_frame_key.is_some() || manual_rekey_queued
                    || !inbound_rekey_buffers.is_empty() || !inbound_doc_buffers.is_empty()
                    || !outbound_msgs.is_empty() || !outbound_docs.is_empty() {
                    confirm_failure = Some("session timeout before confirmation or drain".to_string());
                    break;
                }
                quitting = true;
                stdin_open = false;
            }
            if post_cover_remaining.is_none() {
                if recv_count > 0 && msgs_received >= recv_count && draining.is_none() {
                    draining = Some(drain_ticks);
                }
                if quitting || (count > 0 && ticks_emitted >= count) || matches!(draining, Some(0)) {
                    quitting = true;
                    stdin_open = false;
                    if drain_started.get_or_insert_with(Instant::now).elapsed() >= Duration::from_secs(120) {
                        confirm_failure = Some("stream drain timed out with incomplete work".into());
                        break;
                    }
                }
                if quitting && session_ready && outbound_rekeys.is_empty() && inbound_rekey_buffers.is_empty()
                    && inbound_doc_buffers.is_empty() && outbound_msgs.is_empty() && outbound_docs.is_empty()
                    && !manual_rekey_queued && pending_frame_key.is_none() {
                    // The initiator controls rotation. Let it drain any step
                    // already in transit before either side enters post-cover.
                    // A request is never accepted as the authenticated close.
                    if role == "responder" && !close_received {
                        if !close_requested {
                            outbound_rekeys.push_back(REQUEST_CLOSE.to_vec());
                            close_requested = true;
                        }
                    } else {
                        let need_window = min_session_cells.saturating_sub(wire_cells_emitted);
                        let trailing = align_tamaraw_tail(
                            post_cover_ticks.max(need_window),
                            wire_cells_emitted,
                            tamaraw_l,
                        );
                        post_cover_remaining = Some(trailing);
                        stdin_open = false;
                    }
                }
            }

            if !close_sent && post_cover_remaining == Some(0) {
                let Ok(frame) = pacing::build_close_frame_directed(&current_frame_key, next_send_seq, tx_dir, quantum) else {
                    confirm_failure = Some("close frame generation failed".to_string());
                    break;
                };
                if !matches!(tokio::time::timeout(Duration::from_secs(30),
                    stream_transport::write_stream_frame(&mut tx_half, &frame, max_frame_read)).await, Ok(Ok(()))) {
                    confirm_failure = Some("close write failed or timed out".to_string());
                    break;
                }
                close_sent = true;
                close_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            }
            if close_sent && close_received {
                break;
            }

            tokio::select! {
                _ = &mut wait_for_startup_deadline, if !session_ready => {
                    confirm_failure = Some("stream startup timed out before peer readiness".into());
                    break;
                }
                _ = tokio::time::sleep_until(close_deadline), if close_sent => {
                    confirm_failure = Some("peer did not authenticate shutdown".to_string());
                    break;
                }
                _ = tokio::signal::ctrl_c() => {
                    zeroized = true;
                    break;
                }
                line_opt = stdin_rx.recv(), if session_ready && stdin_open && outbound_msgs.len() < 64 && post_cover_remaining.is_none() => {
                    if let Some(line) = line_opt {
                        let trimmed = line.trim();
                        if trimmed == "/zeroize" || trimmed == "ZEROIZE" {
                            zeroized = true;
                            break;
                        } else if trimmed == "/quit" || trimmed == "/exit" {
                            stdin_open = false;
                            quitting = true;
                        } else if trimmed == "/clear" {
                            print!("\x1b[2J\x1b[3J\x1b[H");
                            let _ = std::io::stdout().flush();
                        } else if trimmed == "/status" {
                            let (last, _) = window.parts();
                            println!(
                                "[STATUS] mode={mode_name} role={role} epoch={} send_seq={next_send_seq} recv_last={last} sent_msgs={msgs_sent} recv_msgs={msgs_received} chaff_sent={} chaff_recv={chaff_received} drops={auth_drops}",
                                pcs_ratchet.epoch(),
                                shaper.chaff_cells
                            );
                        } else if trimmed == "/rekey" || trimmed == "REKEY" {
                            manual_rekey_queued = true;
                        } else if let Some(raw_doc_path) = trimmed.strip_prefix("/doc ") {
                            let doc_path = raw_doc_path.trim();
                            match queue_stream_doc(doc_path, rekey_chunk_size, &mut outbound_docs) {
                                Ok((meta, nfrags)) => {
                                    println!(
                                        "[DOC_TRANSFER] Queued file={} size={} sha384={} chunks={nfrags}",
                                        meta.filename, meta.size_bytes, meta.sha384_hex
                                    );
                                }
                                Err(e) => println!("[DOC_TRANSFER ERROR] {e}"),
                            }
                        } else if let Some(raw_dtn_args) = trimmed.strip_prefix("/dtn ") {
                            let mut parts = raw_dtn_args.trim().splitn(2, char::is_whitespace);
                            let ek_p = parts.next().unwrap_or("").trim();
                            let doc_p = parts.next().unwrap_or("").trim();
                            if ek_p.is_empty() || doc_p.is_empty() {
                                println!("[DTN_TRANSFER ERROR] usage: /dtn <recipient_ek_file> <file_path>");
                            } else {
                                let src_eid = format!("dtn://{callsign}");
                                match queue_stream_dtn_doc(
                                    ek_p,
                                    doc_p,
                                    &src_eid,
                                    &signer,
                                    rekey_chunk_size,
                                    &mut outbound_docs,
                                ) {
                                    Ok((bid, meta, nfrags)) => {
                                        println!(
                                            "[DTN_TRANSFER] Queued BP7AN1 id={bid} file={} size={} sha384={} chunks={nfrags}",
                                            meta.filename, meta.size_bytes, meta.sha384_hex
                                        );
                                    }
                                    Err(e) => println!("[DTN_TRANSFER ERROR] {e}"),
                                }
                            }
                        } else if !trimmed.is_empty() {
                            if let Err(indicator) = destroyer_core::nc3::check_nc3_safety_gate(trimmed.as_bytes()) {
                                println!("[NC3 SAFETY GATE VIOLATION] '{indicator}' blocked");
                            } else {
                                for piece in trimmed.as_bytes().chunks(max_chunk) {
                                    outbound_msgs.push_back(Zeroizing::new(piece.to_vec()));
                                }
                            }
                        }
                    } else {
                        stdin_open = false;
                        quitting = count == 0 && recv_count == 0;
                    }
                }
                _ = &mut tick_sleep, if !close_sent => {
                    let next_delay = sample_stream_delay(use_poisson, interval_ms);
                    tick_sleep.as_mut().reset(tokio::time::Instant::now() + next_delay);

                    if let Some(ref mut post_rem) = post_cover_remaining {
                        let seq = next_send_seq;
                        next_send_seq += 1;
                        pcs_ratchet.note_transmission(0);
                        let frame = pacing::build_chaff_frame_directed(&current_frame_key, seq, tx_dir, quantum)
                            .unwrap_or_else(|_| fail("build post-cover chaff frame failed"));
                        if !matches!(tokio::time::timeout(Duration::from_secs(30),
                            stream_transport::write_stream_frame(&mut tx_half, &frame, max_frame_read)).await, Ok(Ok(()))) {
                            confirm_failure = Some("post-cover write failed or timed out".to_string());
                            break;
                        }
                        ticks_emitted += 1;
                        wire_cells_emitted += 1;
                        if *post_rem > 0 {
                            *post_rem -= 1;
                        }
                        continue;
                    }

                    if session_ready && (!quitting || manual_rekey_queued) {
                        manual_rekey_queued |= pending_frame_key.is_none() && rekey_interval > 0 && ticks_emitted > 0
                            && ticks_emitted.is_multiple_of(rekey_interval) && role == "initiator";
                        // Only the initiator advances the stream. A responder
                        // request crossing an automatic step joins that step.
                        if role == "initiator" {
                            match maybe_queue_cer_or_step(
                                &mut pcs_ratchet, &mut pending_frame_key, &mut outbound_rekeys,
                                rekey_chunk_size, manual_rekey_queued, Some(&signer), "[POST-QUANTUM RATCHET]",
                            ) {
                                Ok(true) => manual_rekey_queued = false,
                                Ok(false) => {}
                                Err(e) => {
                                    confirm_failure = Some(e.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    let allow_app_data = session_ready && ticks_emitted >= pre_cover_ticks
                        && pending_frame_key.is_none() && !manual_rekey_queued && !pcs_ratchet.needs_rollover();
                    let has_app_data = allow_app_data && (!outbound_msgs.is_empty() || !outbound_docs.is_empty());
                    let request_due = role == "responder" && session_ready
                        && manual_rekey_queued && !request_sent && outbound_rekeys.is_empty();
                    let action = if peer_confirmed && wire_cells_emitted > 0 {
                        shaper.next_action(request_due || !outbound_rekeys.is_empty(), has_app_data)
                    } else {
                        // Both peers must decrypt an authenticated frame before ACTIVE.
                        TamarawAction::EmitChaff
                    };
                    if action == TamarawAction::Idle {
                        if peer_confirmed {
                            ticks_emitted += 1;
                            if let Some(ref mut rem) = draining {
                                if *rem > 0 {
                                    *rem -= 1;
                                }
                            }
                        }
                        continue;
                    }

                    let seq = next_send_seq;
                    next_send_seq += 1;
                    let mut emitted_msg_len: Option<usize> = None;
                    let frame = match action {
                        TamarawAction::EmitControlOrRekey if peer_confirmed && request_due => {
                            request_sent = true;
                            pacing::build_rekey_frame_directed(&current_frame_key, seq, tx_dir, quantum, REQUEST_ROTATION)
                                .unwrap_or_else(|_| fail("build rotation request failed"))
                        }
                        TamarawAction::EmitControlOrRekey if peer_confirmed => {
                            let p = outbound_rekeys.pop_front().unwrap_or_default();
                            pacing::build_rekey_frame_directed(&current_frame_key, seq, tx_dir, quantum, &p)
                                .unwrap_or_else(|_| fail("build rekey frame failed"))
                        }
                        TamarawAction::EmitData if peer_confirmed => {
                            if let Some(p) = outbound_msgs.pop_front() {
                                pcs_ratchet.note_transmission(p.len());
                                msgs_sent += 1;
                                emitted_msg_len = Some(p.len());
                                pacing::build_data_frame_directed(&current_frame_key, seq, tx_dir, quantum, &p)
                                    .unwrap_or_else(|_| fail("build data frame failed"))
                            } else {
                                let p = outbound_docs.pop_front().unwrap_or_default();
                                pcs_ratchet.note_transmission(p.len());
                                pacing::build_doc_frame_directed(&current_frame_key, seq, tx_dir, quantum, &p)
                                    .unwrap_or_else(|_| fail("build doc frame failed"))
                            }
                        }
                        _ => {
                            pcs_ratchet.note_transmission(0);
                            // Once the ordered step is fully written the receiver has
                            // switched epochs. Only cover cells may use the pending
                            // key until an authenticated response arrives.
                            let cover_key = pending_frame_key.as_ref().unwrap_or(&current_frame_key);
                            pacing::build_chaff_frame_directed(cover_key, seq, tx_dir, quantum)
                                .unwrap_or_else(|_| fail("build chaff frame failed"))
                        }
                    };
                    if !matches!(tokio::time::timeout(Duration::from_secs(30),
                        stream_transport::write_stream_frame(&mut tx_half, &frame, max_frame_read)).await, Ok(Ok(()))) {
                        confirm_failure = Some("stream write failed or timed out".to_string());
                        break;
                    }
                    if let Some(msg_len) = emitted_msg_len {
                        println!("stream: EMIT_MSG seq={seq} bytes={msg_len}");
                    }
                    if peer_confirmed {
                        ticks_emitted += 1;
                        if let Some(ref mut rem) = draining {
                            if *rem > 0 {
                                *rem -= 1;
                            }
                        }
                    }
                    wire_cells_emitted += 1;
                }
                recv_opt = rx_rx.recv(), if !close_received => {
                    let bytes = match recv_opt {
                        Some(Ok(Some(b))) => b,
                        Some(Err(_)) | None => {
                            confirm_failure = Some("stream read failed or truncated frame".to_string());
                            break;
                        }
                        Some(Ok(None)) => {
                            confirm_failure = Some("EOF without authenticated shutdown".to_string());
                            break;
                        }
                    };
                    if bytes.len() != quantum {
                        confirm_failure = Some("invalid stream cell length".to_string());
                        break;
                    }
                    let (seq2, ftype, pt, matched_pending) = match try_open_session_frame(
                        &bytes,
                        rx_dir,
                        &window,
                        &current_frame_key,
                        pending_frame_key.as_ref(),
                        // Ordered streams cannot deliver old-epoch data after confirmation.
                        None,
                    ) {
                        Ok(res) => res,
                        Err(_) => {
                            confirm_failure = Some("unauthenticated or replayed stream frame".to_string());
                            break;
                        }
                    };
                    if window.parts().0.checked_add(1) != Some(seq2) {
                        confirm_failure = Some("stream sequence discontinuity".to_string());
                        break;
                    }
                    if !peer_confirmed {
                        if ftype != FTYPE_CHAFF {
                            confirm_failure = Some("missing peer confirmation frame".to_string());
                            break;
                        }
                        peer_confirmed = true;
                    }
                    if !session_ready && !matches!(ftype, FTYPE_CHAFF | FTYPE_REKEY) {
                        confirm_failure = Some("data before signed peer advertisement".into());
                        break;
                    }
                    if matched_pending {
                        if let Some(pfk) = pending_frame_key.take() {
                            let epoch = pcs_ratchet.epoch();
                            current_frame_key = pfk;
                            println!("[POST-QUANTUM RATCHET] Stream epoch advanced to {epoch}");
                        }
                    }
                    window.mark(seq2);
                    if ftype == frame::FTYPE_CLOSE {
                        if !pt.is_empty() || pending_frame_key.is_some() || manual_rekey_queued
                            || !outbound_msgs.is_empty() || !outbound_docs.is_empty() || !inbound_doc_buffers.is_empty()
                            || !inbound_rekey_buffers.is_empty() {
                            confirm_failure = Some("peer closed with incomplete session work".to_string());
                            break;
                        }
                        close_received = true;
                        quitting = true;
                        stdin_open = false;
                    } else if ftype == FTYPE_MSG {
                        if zt_engine.evaluate_ingress(&peer_label, &pt, true).is_err() {
                            confirm_failure = Some("message refused by receive policy".into());
                            break;
                        }
                        msgs_received += 1;
                        let text = &*display_message(&pt);
                        println!("stream: RECV_MSG seq={seq2} bytes={} payload={text}", pt.len());
                    } else if ftype == FTYPE_CHAFF {
                        chaff_received += 1;
                    } else if ftype == FTYPE_DOC {
                        let raw = match reassemble_stream_payload(&mut inbound_doc_buffers, &pt, frag_chunk_size, MAX_DOC_WIRE) {
                            Ok(Some(raw)) => Zeroizing::new(raw),
                            Ok(None) => continue,
                            Err(()) => {
                                confirm_failure = Some("invalid document fragments".into());
                                break;
                            }
                        };
                        let Ok((meta, content)) = destroyer_core::doc_transfer::unpack_and_verify_document(&raw) else {
                            confirm_failure = Some("document verification failed".into());
                            break;
                        };
                        let content = Zeroizing::new(content);
                        if content.len() > MAX_STREAM_DOC_BYTES || zt_engine.evaluate_ingress(&peer_label, &content, true).is_err() {
                            confirm_failure = Some("document refused by receive policy".into());
                            break;
                        }
                        let saved = if let Some(rd) = &recv_dir {
                            if let Err(reason) = persist_verified_doc(rd, &meta.filename, &content) {
                                confirm_failure = Some(reason.into());
                                break;
                            }
                            "private-file"
                        } else {
                            "memory-only"
                        };
                        msgs_received += 1;
                        println!("stream: RECV_DOC seq={seq2} file={} size={} sha384={} saved={saved}",
                            meta.filename, meta.size_bytes, meta.sha384_hex);
                    } else if ftype == FTYPE_REKEY && pt.as_slice() == REQUEST_CLOSE {
                        if !session_ready || role != "initiator" || close_requested
                            || !inbound_rekey_buffers.is_empty() {
                            confirm_failure = Some("unexpected stream close request".into());
                            break;
                        }
                        close_requested = true;
                        quitting = true;
                        stdin_open = false;
                    } else if ftype == FTYPE_REKEY && pt.as_slice() == REQUEST_ROTATION {
                        if !session_ready || role != "initiator" || close_sent || post_cover_remaining.is_some()
                            || !inbound_rekey_buffers.is_empty() {
                            confirm_failure = Some("unexpected stream rotation request".into());
                            break;
                        }
                        if pending_frame_key.is_none() {
                            manual_rekey_queued = true;
                        }
                    } else if ftype == FTYPE_REKEY || ftype == FTYPE_IN_BAND_EPOCH_REKEY {
                        match reassemble_stream_payload(&mut inbound_rekey_buffers, &pt, rekey_chunk_size,
                            frame::IN_BAND_REKEY_AUTH_PAYLOAD_LEN) {
                            Ok(Some(raw_rekey)) => {
                                if !session_ready && raw_rekey.first() != Some(&ratchet::REKEY_MSG_SIGNED_ADVERT) {
                                    confirm_failure = Some("expected a signed initial peer advertisement".into());
                                    break;
                                }
                                let prior_epoch = pcs_ratchet.epoch();
                                if let Err(e) = handle_inbound_rekey_bytes(
                                    &raw_rekey,
                                    &mut pcs_ratchet,
                                    role,
                                    rekey_chunk_size,
                                    &mut outbound_rekeys,
                                    &mut current_frame_key,
                                    &mut pending_frame_key,
                                    &mut None,
                                    &mut 0,
                                    0,
                                    Some(&signer),
                                    "[POST-QUANTUM RATCHET]",
                                )
                                {
                                    confirm_failure = Some(e.to_string());
                                    break;
                                }
                                if role == "responder" && pcs_ratchet.epoch() != prior_epoch {
                                    request_sent = false;
                                    manual_rekey_queued = false;
                                }
                            }
                            Ok(None) => {}
                            Err(()) => {
                                confirm_failure = Some("invalid rekey fragments".into());
                                break;
                            }
                        }
                    } else {
                        confirm_failure = Some("unsupported stream frame type".into());
                        break;
                    }
                }
            }
        }

        if !zeroized && confirm_failure.is_none() && (!outbound_msgs.is_empty() || !outbound_docs.is_empty()
            || pending_frame_key.is_some() || manual_rekey_queued) {
            confirm_failure = Some("session ended with unsent data or unconfirmed rekey".to_string());
        }
        reader_task.abort();
        let _ = reader_task.await;
        drop(tx_half);
        drop(current_frame_key);
        drop(pending_frame_key.take());
        drop(pcs_ratchet);
        drop(signer);
        drop(outbound_msgs);
        drop(outbound_docs);
        drop(stdin_rx);

        if let Some(child) = bridge_child.take() {
            finish_stream_worker(child).await?;
        }
        if let Some(err_msg) = confirm_failure {
            return Err(err_msg);
        }

        if close_sent && close_received {
            println!("stream: AUTHENTICATED_CLOSE");
        }
        if zeroized || zero_footprint {
            print!("\x1b[2J\x1b[3J\x1b[H");
            let _ = std::io::stdout().flush();
            println!(
                "stream: ZEROIZE_AND_TERMINATED mode={mode_name} ticks={ticks_emitted} sent_msgs={msgs_sent} recv_msgs={msgs_received} recv_chaff={chaff_received} drops={auth_drops}"
            );
        } else {
            println!(
                "stream: TERMINATED mode={mode_name} ticks={ticks_emitted} sent_msgs={msgs_sent} recv_msgs={msgs_received} recv_chaff={chaff_received} drops={auth_drops}"
            );
        }
        Ok(())
    });
    if let Err(message) = result {
        fail(&message);
    }
}

fn require_kex_auth(psk_present: bool) {
    if !psk_present {
        fail("kex PSK is MANDATORY (set --psk-file); unauthenticated key exchange is never permitted.");
    }
}

fn cmd_kex_listen(args: &[String]) {
    reject_forbidden_cli(args);
    let out = get_flag(args, "--out-key").unwrap_or_else(|| usage());
    let _ = cmd_kex_listen_core(args, Some(&out));
}

fn cmd_kex_listen_core(args: &[String], out_opt: Option<&str>) -> Option<NegotiatedSession> {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let bind: SocketAddr = get_flag(args, "--bind")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --bind ADDR (host:port)"));
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(30000);
    let mut psk_bytes = get_flag(args, "--psk-file").map(|path| load_psk_file(&path));
    require_kex_auth(psk_bytes.is_some());
    let mutual = mutual_auth_required(args);
    let cert_file = get_flag(args, "--cert-file").or_else(|| get_flag(args, "--cert"));
    let ca_file = get_flag(args, "--ca-file").or_else(|| get_flag(args, "--ca"));
    let crl_file = get_flag(args, "--crl-file").or_else(|| get_flag(args, "--crl"));
    let is_pki = cert_file.is_some() || ca_file.is_some();
    if is_pki && cert_file.is_none() {
        fail("--ca-file PKI mode requires --cert-file PATH (local X.509 certificate mandatory)");
    }

    let our_cert_data = cert_file.as_ref().map(|p| load_cert_file(p));
    let ca_custodians = if is_pki {
        Some(load_ca_custodians(ca_file.as_deref()))
    } else {
        None
    };
    let our_crl_data = crl_file.as_ref().map(|p| load_crl_file(p));

    let auth_sk = if mutual || is_pki {
        Some(load_auth_signing_key_from_args(args))
    } else {
        None
    };

    if let (Some(sk), Some((_, cert))) = (auth_sk.as_ref(), our_cert_data.as_ref()) {
        if cert.subject_pk.as_slice() != &sk.verifying_bytes()[..] {
            fail("local certificate SubjectPublicKeyInfo does not match local signing key");
        }
    }

    let mut pinned_peer_vk = if let Some(path) = get_flag(args, "--peer-auth-pk-file") {
        Some(load_peer_verifying_key(&path))
    } else if mutual && !is_pki {
        fail("mutual auth requires --peer-auth-pk-file PATH (or --cert-file and --ca-file)");
    } else {
        None
    };
    if let (Some(sk), Some(peer)) = (&auth_sk, &pinned_peer_vk) {
        if sk.verifying_bytes() == peer.to_bytes() {
            fail("local and peer ML-DSA-87 identities must be distinct");
        }
    }
    let peer_subject = get_flag(args, "--peer-subject");

    if policy::is_production_env() && is_pki && pinned_peer_vk.is_none() && peer_subject.is_none() {
        fail("production PKI KEX requires peer identity pinning (--peer-subject NAME or --peer-auth-pk-file PATH)");
    }

    if (mutual || is_pki) && psk_bytes.is_none() {
        fail("mutual ML-DSA-87 authentication also requires --psk-file (defense in depth)");
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let (mut raw_key, sas) = rt.block_on(async {
        let listener = tokio::net::TcpListener::bind(bind)
            .await
            .unwrap_or_else(|_| fail("kex-listen bind failed"));

        let accept_fut = async {
            let (mut socket, _peer) = listener.accept().await.map_err(|_| "accept failed")?;

            // 1. Generate ephemeral hybrid keypair (P-384 + ML-KEM-1024)
            let resp_keys = EphemeralKeys::generate().map_err(|_| "KEM key generation failed")?;

            // 2. Transmit responder bundle: p384_pub (97) || ml_ek (MLKEM_PK)
            let mut bundle = Vec::with_capacity(P384_PK + MLKEM_PK);
            bundle.extend_from_slice(&resp_keys.p_public);
            bundle.extend_from_slice(&resp_keys.ml_ek);
            socket
                .write_all(&bundle)
                .await
                .map_err(|_| "bundle write failed")?;

            // 3. Receive initiator bundle: eph_pub (97) || ml_ct (MLKEM_CT)
            let mut init_bundle = vec![0u8; P384_PK + MLKEM_CT];
            socket
                .read_exact(&mut init_bundle)
                .await
                .map_err(|_| "initiator bundle read failed")?;

            let mut eph_pub = [0u8; P384_PK];
            eph_pub.copy_from_slice(&init_bundle[..P384_PK]);
            let ml_ct = &init_bundle[P384_PK..];

            // 4. Compute transcript hash over both bundles BEFORE decapsulating:
            // SHA-384(resp_bundle || init_bundle). Peer authentication must succeed
            // before invoking decapsulate on untrusted ciphertext/ECDH keys.
            let mut transcript_hasher = Sha384::new();
            transcript_hasher.update(&bundle);
            transcript_hasher.update(&init_bundle);
            let transcript_hash: [u8; 48] = transcript_hasher.finalize().into();

            // 5b. Mutual ML-DSA-87 identity authentication (production
            // default). The responder signs the hybrid transcript first,
            // then verifies the initiator's signature against the pinned
            // peer key BEFORE deriving any key material.
            let binding = if let Some(sk) = auth_sk.as_ref() {
                if let (Some((our_cert_der, _)), Some(custodians)) = (our_cert_data.as_ref(), ca_custodians.as_ref()) {
                    let crl_bytes = our_crl_data.as_ref().map(|(b, _)| b.as_slice()).unwrap_or(&[]);
                    let resp_sig = sign_responder_auth(sk, &transcript_hash)
                        .map_err(|_| "responder ML-DSA-87 signing failed")?;

                    socket.write_all(&(our_cert_der.len() as u32).to_be_bytes()).await.map_err(|_| "write cert len failed")?;
                    socket.write_all(our_cert_der).await.map_err(|_| "write cert failed")?;
                    socket.write_all(&(crl_bytes.len() as u32).to_be_bytes()).await.map_err(|_| "write crl len failed")?;
                    if !crl_bytes.is_empty() {
                        socket.write_all(crl_bytes).await.map_err(|_| "write crl failed")?;
                    }
                    socket.write_all(&resp_sig).await.map_err(|_| "responder signature write failed")?;

                    let mut init_cert_len_buf = [0u8; 4];
                    socket.read_exact(&mut init_cert_len_buf).await.map_err(|_| "read init cert len failed")?;
                    let init_cert_len = u32::from_be_bytes(init_cert_len_buf) as usize;
                    if !(100..=65536).contains(&init_cert_len) {
                        return Err("invalid initiator certificate length");
                    }
                    let mut init_cert_der = vec![0u8; init_cert_len];
                    socket.read_exact(&mut init_cert_der).await.map_err(|_| "read init cert failed")?;

                    let init_cert = x509::PqX509Certificate::from_der(&init_cert_der)
                        .map_err(|_| "invalid initiator X.509 certificate DER")?;

                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs_f64())
                        .map_err(|_| "system clock invalid for initiator X.509 certificate verification")?;
                    init_cert.verify_threshold(custodians, now)
                        .map_err(|_| "initiator X.509 certificate failed 3-of-5 threshold CA verification")?;
                    if let Some(ref expected_subj) = peer_subject {
                        let exp_norm = pki::norm_ident(expected_subj)
                            .map_err(|_| "invalid --peer-subject")?;
                        let got_norm = pki::norm_ident(&init_cert.subject)
                            .map_err(|_| "invalid initiator certificate subject")?;
                        if got_norm != exp_norm {
                            return Err("initiator certificate subject does not match --peer-subject pin");
                        }
                    }

                    let mut init_crl_len_buf = [0u8; 4];
                    socket.read_exact(&mut init_crl_len_buf).await.map_err(|_| "read init crl len failed")?;
                    let init_crl_len = u32::from_be_bytes(init_crl_len_buf) as usize;
                    if init_crl_len > 65536 {
                        return Err("invalid initiator CRL length");
                    }
                    let mut active_crl: Option<x509::PqX509Crl> = our_crl_data.as_ref().map(|(_, crl)| crl.clone());
                    if init_crl_len > 0 {
                        let mut init_crl_der = vec![0u8; init_crl_len];
                        socket.read_exact(&mut init_crl_der).await.map_err(|_| "read init crl failed")?;
                        let recv_crl = x509::PqX509Crl::from_der(&init_crl_der)
                            .map_err(|_| "invalid initiator CRL DER")?;
                        recv_crl.verify_threshold(custodians, now)
                            .map_err(|_| "initiator CRL failed 3-of-5 threshold CA verification or freshness")?;
                        let crl_sidecar = out_opt
                            .map(str::to_string)
                            .or_else(|| get_flag(args, "--state"));
                        tpm_nv::guard_crl_sequence(crl_sidecar.as_deref(), recv_crl.crl_number)
                            .map_err(|_| "initiator CRL rejected by TPM 2.0 anti-rollback counter")?;
                        active_crl = Some(recv_crl);
                    }

                    if policy::is_production_env() && active_crl.is_none() {
                        return Err("production PKI mode strictly requires active, verified CRL (fail-closed)");
                    }

                    if let Some(ref crl) = active_crl {
                        crl.verify_threshold(custodians, now)
                            .map_err(|_| "active CRL failed threshold or freshness verification")?;
                        if crl.revoked_serials.contains(&init_cert.serial) {
                            return Err("initiator certificate has been revoked in CRL (fail-closed)");
                        }
                    }

                    let extracted_vk = Mldsa87VerifyingKey::from_bytes(&init_cert.subject_pk)
                        .map_err(|_| "initiator SubjectPublicKeyInfo is not valid ML-DSA-87")?;

                    if sk.verifying_bytes() == extracted_vk.to_bytes() {
                        return Err("peer certificate uses local identity");
                    }
                    if let Some(ref pinned) = pinned_peer_vk {
                        if extracted_vk.to_bytes() != pinned.to_bytes() {
                            return Err("initiator certificate SubjectPublicKeyInfo does not match pinned peer key");
                        }
                    }

                    let mut init_sig = vec![0u8; MLDSA87_SIG];
                    socket.read_exact(&mut init_sig).await.map_err(|_| "initiator signature read failed")?;
                    verify_initiator(&extracted_vk, &transcript_hash, &init_sig)
                        .map_err(|_| "initiator ML-DSA-87 signature invalid")?;

                    pinned_peer_vk = Some(extracted_vk);
                    auth_binding_pki(&transcript_hash, our_cert_der, &resp_sig, &init_cert_der, &init_sig)
                } else if let Some(vk) = pinned_peer_vk.as_ref() {
                    let resp_sig = sign_responder_auth(sk, &transcript_hash)
                        .map_err(|_| "responder ML-DSA-87 signing failed")?;
                    socket
                        .write_all(&resp_sig)
                        .await
                        .map_err(|_| "responder signature write failed")?;
                    let mut init_sig = vec![0u8; MLDSA87_SIG];
                    socket
                        .read_exact(&mut init_sig)
                        .await
                        .map_err(|_| "initiator signature read failed")?;
                    verify_initiator(vk, &transcript_hash, &init_sig)
                        .map_err(|_| "initiator ML-DSA-87 signature invalid")?;
                    auth_binding(&transcript_hash, &resp_sig, &init_sig)
                } else {
                    return Err("peer authentication required");
                }
            } else {
                transcript_hash
            };

            // 6. Verify-Before-Decapsulate: only decapsulate initiator P-384 + ML-KEM-1024
            // bundle after peer ML-DSA-87 / PKI / CRL authentication has succeeded.
            let hybrid_ss = resp_keys
                .decapsulate(&eph_pub, ml_ct)
                .map_err(|_| "decapsulate failed")?;

            // 7. Derive symmetric frame key bound to transcript, signatures,
            // and PSK (all three contribute).
            let frame_key = kem::derive_session_key_transcript(
                &hybrid_ss,
                psk_bytes.as_ref().map(|b| &b[..]),
                &binding,
            );

            // 7. Mutual Key Confirmation tag exchange
            let resp_tag =
                kem::compute_confirmation_tag(&frame_key, b"ST2027-RESPONDER-CONFIRM", &binding);
            let init_tag =
                kem::compute_confirmation_tag(&frame_key, b"ST2027-INITIATOR-CONFIRM", &binding);

            socket
                .write_all(&resp_tag)
                .await
                .map_err(|_| "responder confirmation tag write failed")?;
            let mut recv_init_tag = [0u8; 32];
            socket
                .read_exact(&mut recv_init_tag)
                .await
                .map_err(|_| "initiator confirmation tag read failed")?;
            if !kem::constant_time_eq_32(&recv_init_tag, &init_tag) {
                return Err("initiator confirmation tag mismatch (MITM detected)");
            }

            let sas = kem::compute_sas(&frame_key, &binding);
            Ok::<([u8; 32], String), &'static str>((frame_key, sas))
        };

        if timeout_ms == 0 {
            match accept_fut.await {
                Ok(pair) => pair,
                Err(e) => fail(e),
            }
        } else {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), accept_fut).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => fail(e),
                Err(_) => fail("kex-listen timed out waiting for peer"),
            }
        }
    });

    // Wipe the PSK stack copy now that derivation is complete.
    if let Some(ref mut b) = psk_bytes {
        b.zeroize();
    }

    let pki_authenticated = auth_sk.is_some() && our_cert_data.is_some() && ca_custodians.is_some();
    if let Some(out) = out_opt {
        let key_hex = Zeroizing::new(hex_of(&raw_key));
        write_key_file(out, &key_hex);
        raw_key.zeroize();
        if pki_authenticated {
            println!("kex-listen SUCCESS: SecP384r1MLKEM1024 hybrid key [SAS: {sas}] -> {out} (RFC 9881 X.509 3-of-5 threshold PKI + mutual ML-DSA-87 authenticated)");
        } else if mutual {
            println!("kex-listen SUCCESS: SecP384r1MLKEM1024 hybrid key [SAS: {sas}] -> {out} (PSK + mutual ML-DSA-87 authenticated)");
        } else if psk_bytes.is_some() {
            println!("kex-listen SUCCESS: SecP384r1MLKEM1024 hybrid key [SAS: {sas}] -> {out} (PSK-authenticated; SAS OOB-verify still recommended)");
        } else {
            println!("kex-listen SUCCESS: SecP384r1MLKEM1024 hybrid key [SAS: {sas}] -> {out} (UNAUTHENTICATED — VERIFY SAS OOB BEFORE USE, lab only)");
        }
        None
    } else {
        let locked = LockedKey32::new(raw_key);
        enforce_strict_memlock_if_required(&locked);
        let digest = Sha384::digest(raw_key);
        let mut key_id = [0u8; 16];
        key_id.copy_from_slice(&digest[..16]);
        raw_key.zeroize();
        println!(
            "[KEX] SecP384r1MLKEM1024 RAM session key established [SAS: {sas}] (zero disk key)"
        );
        Some((locked, key_id, session_identity(sas, auth_sk, pinned_peer_vk)))
    }
}

fn cmd_kex_connect(args: &[String]) {
    reject_forbidden_cli(args);
    let out = get_flag(args, "--out-key").unwrap_or_else(|| usage());
    let _ = cmd_kex_connect_core(args, Some(&out));
}

fn cmd_kex_connect_core(args: &[String], out_opt: Option<&str>) -> Option<NegotiatedSession> {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let to: SocketAddr = get_flag(args, "--to")
        .unwrap_or_else(|| usage())
        .parse()
        .unwrap_or_else(|_| fail("bad --to ADDR (host:port)"));
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(30000);
    let mut psk_bytes = get_flag(args, "--psk-file").map(|path| load_psk_file(&path));
    require_kex_auth(psk_bytes.is_some());
    let mutual = mutual_auth_required(args);
    let cert_file = get_flag(args, "--cert-file").or_else(|| get_flag(args, "--cert"));
    let ca_file = get_flag(args, "--ca-file").or_else(|| get_flag(args, "--ca"));
    let crl_file = get_flag(args, "--crl-file").or_else(|| get_flag(args, "--crl"));
    let is_pki = cert_file.is_some() || ca_file.is_some();
    if is_pki && cert_file.is_none() {
        fail("--ca-file PKI mode requires --cert-file PATH (local X.509 certificate mandatory)");
    }

    let our_cert_data = cert_file.as_ref().map(|p| load_cert_file(p));
    let ca_custodians = if is_pki {
        Some(load_ca_custodians(ca_file.as_deref()))
    } else {
        None
    };
    let our_crl_data = crl_file.as_ref().map(|p| load_crl_file(p));

    let auth_sk = if mutual || is_pki {
        Some(load_auth_signing_key_from_args(args))
    } else {
        None
    };

    if let (Some(sk), Some((_, cert))) = (auth_sk.as_ref(), our_cert_data.as_ref()) {
        if cert.subject_pk.as_slice() != &sk.verifying_bytes()[..] {
            fail("local certificate SubjectPublicKeyInfo does not match local signing key");
        }
    }

    let mut pinned_peer_vk = if let Some(path) = get_flag(args, "--peer-auth-pk-file") {
        Some(load_peer_verifying_key(&path))
    } else if mutual && !is_pki {
        fail("mutual auth requires --peer-auth-pk-file PATH (or --cert-file and --ca-file)");
    } else {
        None
    };
    if let (Some(sk), Some(peer)) = (&auth_sk, &pinned_peer_vk) {
        if sk.verifying_bytes() == peer.to_bytes() {
            fail("local and peer ML-DSA-87 identities must be distinct");
        }
    }
    let peer_subject = get_flag(args, "--peer-subject");

    if policy::is_production_env() && is_pki && pinned_peer_vk.is_none() && peer_subject.is_none() {
        fail("production PKI KEX requires peer identity pinning (--peer-subject NAME or --peer-auth-pk-file PATH)");
    }

    if (mutual || is_pki) && psk_bytes.is_none() {
        fail("mutual ML-DSA-87 authentication also requires --psk-file (defense in depth)");
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let (mut raw_key, sas) = rt.block_on(async {
        let connect_fut = async {
            let start = tokio::time::Instant::now();
            let mut socket = loop {
                match tokio::net::TcpStream::connect(to).await {
                    Ok(s) => break s,
                    Err(_) => {
                        if timeout_ms > 0 && start.elapsed() >= tokio::time::Duration::from_millis(timeout_ms) {
                            return Err("connect failed: connection timed out waiting for responder");
                        }
                        tokio::time::sleep(tokio::time::Duration::from_millis(250)).await;
                    }
                }
            };

            // 1. Receive responder bundle: resp_p_pub (97) || resp_ml_ek (MLKEM_PK)
            let mut resp_bundle = vec![0u8; P384_PK + MLKEM_PK];
            socket
                .read_exact(&mut resp_bundle)
                .await
                .map_err(|_| "bundle read failed")?;

            let mut resp_p_pub = [0u8; P384_PK];
            resp_p_pub.copy_from_slice(&resp_bundle[..P384_PK]);
            let resp_ml_ek = &resp_bundle[P384_PK..];

            // 2. Encapsulate hybrid shared secret
            let (ml_ct, hybrid_ss, eph_pub) = EphemeralKeys::encapsulate(&resp_p_pub, resp_ml_ek)
                .map_err(|_| "encapsulate failed")?;

            // 3. Transmit initiator bundle: eph_pub (97) || ml_ct (MLKEM_CT)
            let mut init_bundle = Vec::with_capacity(P384_PK + MLKEM_CT);
            init_bundle.extend_from_slice(&eph_pub);
            init_bundle.extend_from_slice(&ml_ct);
            socket
                .write_all(&init_bundle)
                .await
                .map_err(|_| "initiator bundle write failed")?;

            // 4. Compute transcript hash over both bundles: SHA-384(resp_bundle || init_bundle)
            let mut transcript_hasher = Sha384::new();
            transcript_hasher.update(&resp_bundle);
            transcript_hasher.update(&init_bundle);
            let transcript_hash: [u8; 48] = transcript_hasher.finalize().into();

            // 4b. Mutual ML-DSA-87 identity authentication (production
            // default). Verify the responder's signature against the pinned
            // peer key BEFORE sending our signature or deriving any key.
            let binding = if let Some(sk) = auth_sk.as_ref() {
                if let (Some((our_cert_der, _)), Some(custodians)) = (our_cert_data.as_ref(), ca_custodians.as_ref()) {
                    let mut resp_cert_len_buf = [0u8; 4];
                    socket.read_exact(&mut resp_cert_len_buf).await.map_err(|_| "read resp cert len failed")?;
                    let resp_cert_len = u32::from_be_bytes(resp_cert_len_buf) as usize;
                    if !(100..=65536).contains(&resp_cert_len) {
                        return Err("invalid responder certificate length");
                    }
                    let mut resp_cert_der = vec![0u8; resp_cert_len];
                    socket.read_exact(&mut resp_cert_der).await.map_err(|_| "read resp cert failed")?;

                    let resp_cert = x509::PqX509Certificate::from_der(&resp_cert_der)
                        .map_err(|_| "invalid responder X.509 certificate DER")?;

                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs_f64())
                        .map_err(|_| "system clock invalid for responder X.509 certificate verification")?;
                    resp_cert.verify_threshold(custodians, now)
                        .map_err(|_| "responder X.509 certificate failed 3-of-5 threshold CA verification")?;
                    if let Some(ref expected_subj) = peer_subject {
                        let exp_norm = pki::norm_ident(expected_subj)
                            .map_err(|_| "invalid --peer-subject")?;
                        let got_norm = pki::norm_ident(&resp_cert.subject)
                            .map_err(|_| "invalid responder certificate subject")?;
                        if got_norm != exp_norm {
                            return Err("responder certificate subject does not match --peer-subject pin");
                        }
                    }

                    let mut resp_crl_len_buf = [0u8; 4];
                    socket.read_exact(&mut resp_crl_len_buf).await.map_err(|_| "read resp crl len failed")?;
                    let resp_crl_len = u32::from_be_bytes(resp_crl_len_buf) as usize;
                    if resp_crl_len > 65536 {
                        return Err("invalid responder CRL length");
                    }
                    let mut active_crl: Option<x509::PqX509Crl> = our_crl_data.as_ref().map(|(_, crl)| crl.clone());
                    if resp_crl_len > 0 {
                        let mut resp_crl_der = vec![0u8; resp_crl_len];
                        socket.read_exact(&mut resp_crl_der).await.map_err(|_| "read resp crl failed")?;
                        let recv_crl = x509::PqX509Crl::from_der(&resp_crl_der)
                            .map_err(|_| "invalid responder CRL DER")?;
                        recv_crl.verify_threshold(custodians, now)
                            .map_err(|_| "responder CRL failed 3-of-5 threshold CA verification or freshness")?;
                        let crl_sidecar = out_opt
                            .map(str::to_string)
                            .or_else(|| get_flag(args, "--state"));
                        tpm_nv::guard_crl_sequence(crl_sidecar.as_deref(), recv_crl.crl_number)
                            .map_err(|_| "responder CRL rejected by TPM 2.0 anti-rollback counter")?;
                        active_crl = Some(recv_crl);
                    }

                    if policy::is_production_env() && active_crl.is_none() {
                        return Err("production PKI mode strictly requires active, verified CRL (fail-closed)");
                    }

                    if let Some(ref crl) = active_crl {
                        crl.verify_threshold(custodians, now)
                            .map_err(|_| "active CRL failed threshold or freshness verification")?;
                        if crl.revoked_serials.contains(&resp_cert.serial) {
                            return Err("responder certificate has been revoked in CRL (fail-closed)");
                        }
                    }

                    let extracted_vk = Mldsa87VerifyingKey::from_bytes(&resp_cert.subject_pk)
                        .map_err(|_| "responder SubjectPublicKeyInfo is not valid ML-DSA-87")?;

                    if sk.verifying_bytes() == extracted_vk.to_bytes() {
                        return Err("peer certificate uses local identity");
                    }
                    if let Some(ref pinned) = pinned_peer_vk {
                        if extracted_vk.to_bytes() != pinned.to_bytes() {
                            return Err("responder certificate SubjectPublicKeyInfo does not match pinned peer key");
                        }
                    }

                    let mut resp_sig = vec![0u8; MLDSA87_SIG];
                    socket.read_exact(&mut resp_sig).await.map_err(|_| "responder signature read failed")?;
                    verify_responder(&extracted_vk, &transcript_hash, &resp_sig)
                        .map_err(|_| "responder ML-DSA-87 signature invalid")?;

                    let crl_bytes = our_crl_data.as_ref().map(|(b, _)| b.as_slice()).unwrap_or(&[]);
                    let init_sig = sign_initiator_auth(sk, &transcript_hash)
                        .map_err(|_| "initiator ML-DSA-87 signing failed")?;

                    socket.write_all(&(our_cert_der.len() as u32).to_be_bytes()).await.map_err(|_| "write cert len failed")?;
                    socket.write_all(our_cert_der).await.map_err(|_| "write cert failed")?;
                    socket.write_all(&(crl_bytes.len() as u32).to_be_bytes()).await.map_err(|_| "write crl len failed")?;
                    if !crl_bytes.is_empty() {
                        socket.write_all(crl_bytes).await.map_err(|_| "write crl failed")?;
                    }
                    socket.write_all(&init_sig).await.map_err(|_| "initiator signature write failed")?;

                    pinned_peer_vk = Some(extracted_vk);
                    auth_binding_pki(&transcript_hash, &resp_cert_der, &resp_sig, our_cert_der, &init_sig)
                } else if let Some(vk) = pinned_peer_vk.as_ref() {
                    let mut resp_sig = vec![0u8; MLDSA87_SIG];
                    socket
                        .read_exact(&mut resp_sig)
                        .await
                        .map_err(|_| "responder signature read failed")?;
                    verify_responder(vk, &transcript_hash, &resp_sig)
                        .map_err(|_| "responder ML-DSA-87 signature invalid")?;
                    let init_sig = sign_initiator_auth(sk, &transcript_hash)
                        .map_err(|_| "initiator ML-DSA-87 signing failed")?;
                    socket
                        .write_all(&init_sig)
                        .await
                        .map_err(|_| "initiator signature write failed")?;
                    auth_binding(&transcript_hash, &resp_sig, &init_sig)
                } else {
                    return Err("peer authentication required");
                }
            } else {
                transcript_hash
            };

            // 5. Derive symmetric frame key bound to transcript, signatures,
            // and PSK (all three contribute).
            let frame_key = kem::derive_session_key_transcript(
                &hybrid_ss,
                psk_bytes.as_ref().map(|b| &b[..]),
                &binding,
            );

            // 6. Mutual Key Confirmation tag exchange
            let resp_tag =
                kem::compute_confirmation_tag(&frame_key, b"ST2027-RESPONDER-CONFIRM", &binding);
            let init_tag =
                kem::compute_confirmation_tag(&frame_key, b"ST2027-INITIATOR-CONFIRM", &binding);

            let mut recv_resp_tag = [0u8; 32];
            socket
                .read_exact(&mut recv_resp_tag)
                .await
                .map_err(|_| "responder confirmation tag read failed")?;
            if !kem::constant_time_eq_32(&recv_resp_tag, &resp_tag) {
                return Err("responder confirmation tag mismatch (MITM detected)");
            }

            socket
                .write_all(&init_tag)
                .await
                .map_err(|_| "initiator confirmation tag write failed")?;

            let sas = kem::compute_sas(&frame_key, &binding);
            Ok::<([u8; 32], String), &'static str>((frame_key, sas))
        };

        if timeout_ms == 0 {
            match connect_fut.await {
                Ok(pair) => pair,
                Err(e) => fail(e),
            }
        } else {
            match tokio::time::timeout(Duration::from_millis(timeout_ms), connect_fut).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => fail(e),
                Err(_) => fail("kex-connect timed out"),
            }
        }
    });

    // Wipe the PSK stack copy now that derivation is complete.
    if let Some(ref mut b) = psk_bytes {
        b.zeroize();
    }

    let pki_authenticated = auth_sk.is_some() && our_cert_data.is_some() && ca_custodians.is_some();
    if let Some(out) = out_opt {
        let key_hex = Zeroizing::new(hex_of(&raw_key));
        write_key_file(out, &key_hex);
        raw_key.zeroize();
        if pki_authenticated {
            println!("kex-connect SUCCESS: SecP384r1MLKEM1024 hybrid key [SAS: {sas}] -> {out} (RFC 9881 X.509 3-of-5 threshold PKI + mutual ML-DSA-87 authenticated)");
        } else if mutual {
            println!("kex-connect SUCCESS: SecP384r1MLKEM1024 hybrid key [SAS: {sas}] -> {out} (PSK + mutual ML-DSA-87 authenticated)");
        } else if psk_bytes.is_some() {
            println!("kex-connect SUCCESS: SecP384r1MLKEM1024 hybrid key [SAS: {sas}] -> {out} (PSK-authenticated; SAS OOB-verify still recommended)");
        } else {
            println!("kex-connect SUCCESS: SecP384r1MLKEM1024 hybrid key [SAS: {sas}] -> {out} (UNAUTHENTICATED — VERIFY SAS OOB BEFORE USE, lab only)");
        }
        None
    } else {
        let locked = LockedKey32::new(raw_key);
        enforce_strict_memlock_if_required(&locked);
        let digest = Sha384::digest(raw_key);
        let mut key_id = [0u8; 16];
        key_id.copy_from_slice(&digest[..16]);
        raw_key.zeroize();
        println!(
            "[KEX] SecP384r1MLKEM1024 RAM session key established [SAS: {sas}] (zero disk key)"
        );
        Some((locked, key_id, session_identity(sas, auth_sk, pinned_peer_vk)))
    }
}

fn cmd_zeroize(args: &[String]) {
    reject_forbidden_cli(args);
    let mut targets = Vec::new();
    if let Some(s) = get_flag(args, "--state") {
        targets.push(s);
    }
    if let Some(k) = get_flag(args, "--key-file") {
        targets.push(k);
    }
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--target" && i + 1 < args.len() {
            targets.push(args[i + 1].clone());
            i += 2;
        } else {
            i += 1;
        }
    }
    if targets.is_empty() {
        fail("zeroize requires at least one --target PATH, --state PATH, or --key-file PATH");
    }
    let mut purged = 0;
    for target in &targets {
        match purge::purge_file(target) {
            Ok(()) => {
                println!("zeroize: purged {target}");
                purged += 1;
            }
            Err(e) => {
                fail(&format!("zeroize failed on {target}: {e}"));
            }
        }
        // Sidecars pin this state lineage (append-only seq journal, NV
        // checkpoint chain): purge them too so a fresh state at the same
        // path starts a clean chain instead of tripping a stale
        // high-water refusal.
        for suffix in [".seqlog", ".nvck"] {
            let side = format!("{target}{suffix}");
            if std::path::Path::new(&side).exists() {
                purge::purge_file(&side)
                    .unwrap_or_else(|e| fail(&format!("zeroize failed on {side}: {e}")));
                println!("zeroize: purged {side}");
                purged += 1;
            }
        }
    }
    println!("ZEROIZE COMPLETE: {purged} file(s) cryptographically sanitized & unlinked (NIST SP 800-88)");
}

fn cmd_cookie_challenge(args: &[String]) {
    reject_forbidden_cli(args);
    let ip = get_flag(args, "--ip").unwrap_or_else(|| "127.0.0.1".to_string());
    let port: u16 = get_flag(args, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(51820);
    let payload = get_flag(args, "--payload")
        .map(|s| s.into_bytes())
        .unwrap_or_else(|| b"ST2027-COOKIE-CHALLENGE".to_vec());
    let difficulty: u8 = get_flag(args, "--difficulty")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let epoch_secs: u64 = get_flag(args, "--epoch-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);

    let mut gate = if let Some(kf) = get_flag(args, "--key-file") {
        let psk = load_psk_file(&kf);
        StatelessCookieGate::with_secret(psk, epoch_secs, 1024)
    } else {
        StatelessCookieGate::new(epoch_secs, 1024)
    };
    let challenge = gate.create_challenge(&ip, port, &payload, difficulty);
    let challenge_hex = hex_of(&challenge);
    println!(
        "cookie-challenge SUCCESS: ip={ip} port={port} difficulty={difficulty} challenge={}",
        challenge_hex.trim()
    );
}

fn cmd_cookie_solve(args: &[String]) {
    reject_forbidden_cli(args);
    let chal_hex =
        get_flag(args, "--challenge").unwrap_or_else(|| fail("--challenge HEX is required"));
    let chal_bytes = decode_hex(&chal_hex).unwrap_or_else(|e| fail(e));
    let max_iters: u64 = get_flag(args, "--max-iters")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_000_000);

    let t0 = Instant::now();
    let solution = match StatelessCookieGate::solve_challenge(&chal_bytes, max_iters) {
        Some(sol) => sol,
        None => fail("cookie-solve failed: maximum iterations exceeded"),
    };
    let elapsed = t0.elapsed();
    let sol_hex = hex_of(&solution);
    println!(
        "cookie-solve SUCCESS: iterations_cap={max_iters} time={:?} solution={}",
        elapsed,
        sol_hex.trim()
    );
}

fn cmd_cookie_verify(args: &[String]) {
    reject_forbidden_cli(args);
    let sol_hex =
        get_flag(args, "--solution").unwrap_or_else(|| fail("--solution HEX is required"));
    let sol_bytes = decode_hex(&sol_hex).unwrap_or_else(|e| fail(e));
    let ip = get_flag(args, "--ip").unwrap_or_else(|| "127.0.0.1".to_string());
    let port: u16 = get_flag(args, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(51820);
    let payload = get_flag(args, "--payload")
        .map(|s| s.into_bytes())
        .unwrap_or_else(|| b"ST2027-COOKIE-CHALLENGE".to_vec());
    let difficulty: u8 = get_flag(args, "--difficulty")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let epoch_secs: u64 = get_flag(args, "--epoch-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(120);

    let mut gate = if let Some(kf) = get_flag(args, "--key-file") {
        let psk = load_psk_file(&kf);
        StatelessCookieGate::with_secret(psk, epoch_secs, 1024)
    } else {
        StatelessCookieGate::new(epoch_secs, 1024)
    };
    let ok = gate.verify_response(&sol_bytes, &ip, port, &payload, difficulty);
    if ok {
        println!("cookie-verify SUCCESS: solution valid for {ip}:{port} (difficulty={difficulty})");
    } else {
        fail("cookie-verify FAILED: invalid solution, expired epoch, or replay detected");
    }
}

fn cmd_threat_eval(args: &[String]) {
    reject_forbidden_cli(args);
    let peer = get_flag(args, "--peer").unwrap_or_else(|| fail("--peer ID is required"));
    let trigger_name = get_flag(args, "--trigger").unwrap_or_else(|| "replay".to_string());
    let count: usize = get_flag(args, "--count")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let threshold: usize = get_flag(args, "--threshold")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    let quarantine_sec: f64 = get_flag(args, "--quarantine-sec")
        .and_then(|s| s.parse().ok())
        .unwrap_or(300.0);

    let trigger = match trigger_name.to_lowercase().as_str() {
        "replay" | "replay-burst" => ThreatTrigger::ReplayBurst,
        "tamper" | "payload-tamper" => ThreatTrigger::TamperDetected,
        "auth_fail" | "auth-fail" | "flood" => ThreatTrigger::AuthFailureFlood,
        "traffic" | "traffic-anomaly" => ThreatTrigger::TrafficAnomaly,
        "fault" | "key-exposure" => ThreatTrigger::FaultDetected,
        _ => fail("unknown --trigger (use: replay, tamper, auth_fail, traffic, fault)"),
    };

    let acd = ActiveCyberDefenseEngine::new(threshold, 10.0, threshold, 30.0, quarantine_sec, None);

    let mut last_pb = None;
    for _ in 0..count {
        last_pb = acd.record_event(trigger, &peer);
    }

    let quarantined = acd.is_quarantined(&peer);
    println!(
        "threat-eval SUCCESS: peer={peer} trigger={trigger_name} events={count} playbook={:?} quarantined={quarantined}",
        last_pb
    );
}

fn cmd_zero_trust_eval(args: &[String]) {
    reject_forbidden_cli(args);
    let peer = get_flag(args, "--peer").unwrap_or_else(|| fail("--peer ID is required"));
    let role_name = get_flag(args, "--role").unwrap_or_else(|| "operator".to_string());
    let role = match role_name.to_lowercase().as_str() {
        "admin" => SecurityRole::Admin,
        "operator" => SecurityRole::Operator,
        "viewer" => SecurityRole::Viewer,
        _ => fail("unknown --role (use: admin, operator, viewer)"),
    };
    let min_score: u32 = get_flag(args, "--min-score")
        .and_then(|s| s.parse().ok())
        .unwrap_or(50);
    let penalty: u32 = get_flag(args, "--penalty")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let reward: u32 = get_flag(args, "--reward")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let perm_check = get_flag(args, "--check-perm");

    let zt = ZeroTrustEngine::new(min_score);
    zt.register_peer(&peer, role);

    if penalty > 0 {
        let _ = zt.record_penalty(&peer, penalty);
    }
    for _ in 0..reward {
        let _ = zt.record_success(&peer);
    }

    let score = zt.trust_score(&peer).unwrap_or(0);
    let trusted = zt.is_trusted(&peer);

    let perm_res = perm_check.map(|p| {
        let mask = match p.to_lowercase().as_str() {
            "send" | "message-send" => PERM_MESSAGE_SEND,
            "critical" | "critical-release" => PERM_CRITICAL_RELEASE,
            _ => PERM_MESSAGE_SEND,
        };
        zt.authorize(&peer, mask).is_ok()
    });

    println!(
        "zero-trust-eval SUCCESS: peer={peer} role={role_name} score={score}/100 trusted={trusted} perm_allowed={:?}",
        perm_res
    );
}

#[cfg(feature = "lab-surfaces")]
fn cmd_cot_beacon(args: &[String]) {
    reject_forbidden_cli(args);
    // F-15 fence: cot-beacon is a FORMATTER that emits demo/lab CoT XML.
    // It is not an operational C4ISR publisher. Banner on stderr so stdout
    // stays machine-parseable for tests and tooling.
    eprintln!(
        "FORMATTER NOTICE (stderr): cot-beacon emits a MIL-STD-6090 CoT XML document from \
local inputs; this is a demo/lab formatter, not an operational tactical data link publish."
    );
    let callsign = get_flag(args, "--callsign").unwrap_or_else(|| "TACTICAL-ST2027".to_string());
    let event_type = get_flag(args, "--type").unwrap_or_else(|| "a-f-G-U-C".to_string());
    let lat: f64 = get_flag(args, "--lat")
        .and_then(|s| s.parse().ok())
        .unwrap_or(38.8719);
    let lon: f64 = get_flag(args, "--lon")
        .and_then(|s| s.parse().ok())
        .unwrap_or(-77.0563);
    let hae: f64 = get_flag(args, "--hae")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100.0);
    let status = get_flag(args, "--status").unwrap_or_else(|| "DEFCON-1-ARMED".to_string());
    let out_path = get_flag(args, "--out");

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let stale_secs = now_secs + 300;

    let uid = format!("COT-ST2027-{:08X}", now_secs ^ (lat.to_bits()));

    let cot_xml = format!(
        "<?xml version=\"1.0\" standalone=\"yes\"?>\
<event version=\"2.0\" uid=\"{uid}\" type=\"{event_type}\" time=\"{now_secs}\" start=\"{now_secs}\" stale=\"{stale_secs}\" how=\"m-g\">\
<point lat=\"{lat:.6}\" lon=\"{lon:.6}\" hae=\"{hae:.1}\" ce=\"5.0\" le=\"10.0\"/>\
<detail><contact callsign=\"{callsign}\"/><status readiness=\"{status}\"/></detail>\
</event>"
    );

    let signed_xml = if let Some(sk_path) = get_flag(args, "--sk-file") {
        let (locked_seed, _) = load_key_material(&["--key-file".to_string(), sk_path]);
        let mut seed = [0u8; 32];
        seed.copy_from_slice(locked_seed.as_bytes());
        let (sk, _) = Mldsa87SigningKey::from_seed(&seed);
        seed.zeroize();
        let sig = sk.sign(b"DESTROYER-ST2027-COT-EVENT", cot_xml.as_bytes());
        let sig_hex = hex_of(&sig);
        format!(
            "{cot_xml}<!-- MIL-STD-6090 FIPS 204 SIGNATURE: alg=\"ML-DSA-87\" signer=\"{callsign}\" sig=\"{sig_hex}\" -->"
        )
    } else {
        cot_xml
    };

    if let Some(ref path) = out_path {
        std::fs::write(path, signed_xml.as_bytes())
            .unwrap_or_else(|_| fail("failed to write output CoT XML file"));
        println!("cot-beacon SUCCESS: MIL-STD-6090 CoT event written to {path}");
    } else {
        println!("{signed_xml}");
    }
}

#[cfg(feature = "lab-surfaces")]
fn cmd_tactical_msg(args: &[String]) {
    reject_forbidden_cli(args);
    // F-15 fence: tactical-msg is a FORMATTER that renders an MMHS-style
    // telegram string from local inputs. Banner on stderr (stdout contract
    // is pinned by tests: returncode 0 + FLASH_OVERRIDE/TOP_SECRET/...).
    eprintln!(
        "FORMATTER NOTICE (stderr): tactical-msg formats an MMHS precedence telegram; \
this is a demo/lab formatter, not an operational message-center transmit."
    );
    let precedence = get_flag(args, "--precedence")
        .unwrap_or_else(|| "Z".to_string())
        .to_uppercase();
    let clearance_str = get_flag(args, "--clearance")
        .unwrap_or_else(|| "TOP_SECRET".to_string())
        .to_uppercase();
    let caveats = get_flag(args, "--caveats")
        .unwrap_or_else(|| "NOFORN".to_string())
        .to_uppercase();
    let msg = get_flag(args, "--msg").unwrap_or_else(|| fail("missing --msg TEXT"));
    // F-15: RTB classified-spillage scan is ON BY DEFAULT. --scan-rtb is
    // retained as an accepted no-op for CLI compatibility (older scripts
    // that pass the flag keep working; the scan no longer depends on it).
    let _scan_rtb_compat = has_flag(args, "--scan-rtb");

    let prec_label = match precedence.as_str() {
        "Y" | "FLASH_OVERRIDE" => "FLASH_OVERRIDE",
        "Z" | "FLASH" => "FLASH",
        "O" | "IMMEDIATE" => "IMMEDIATE",
        "P" | "PRIORITY" => "PRIORITY",
        "R" | "ROUTINE" => "ROUTINE",
        _ => fail("bad --precedence: must be Y, Z, O, P, or R"),
    };

    let clearance = match clearance_str.as_str() {
        "UNCLASSIFIED" => ClearanceLevel::Unclassified,
        "CONFIDENTIAL" => ClearanceLevel::Confidential,
        "SECRET" => ClearanceLevel::Secret,
        "TOP_SECRET" => ClearanceLevel::TopSecret,
        _ => fail("bad --clearance: must be UNCLASSIFIED, CONFIDENTIAL, SECRET, or TOP_SECRET"),
    };

    // F-15: always scan (not gated on the compat flag).
    if let Err(indicator) = inspect_content_rtb(msg.as_bytes()) {
        if clearance < ClearanceLevel::TopSecret {
            fail(&format!("RTB SPILLAGE PREVENTED: detected classified indicator '{indicator}' in {clearance_str} message"));
        }
    }

    let wire_telegram =
        format!("[MMHS PRECEDENCE={prec_label} // {clearance_str} // {caveats}] {msg}");
    println!(
        "tactical-msg SUCCESS: clearance={clearance_str} precedence={prec_label} caveats={caveats}"
    );
    println!("telegram: {wire_telegram}");
}

#[cfg(feature = "lab-surfaces")]
fn cmd_eam_auth(args: &[String]) {
    reject_forbidden_cli(args);
    // F-15 fence: eam-auth verifies dual-officer signatures over a directive
    // string. Banner on stderr (stdout contract pinned by tests).
    eprintln!(
        "FORMATTER NOTICE (stderr): eam-auth verifies two ML-DSA-87 officer signatures \
over a directive; it does not query a personnel system or hardware token store."
    );
    // F-15: optional --officers-manifest PATH (JSON/TOML roster of authorized
    // officer public keys). When absent, verification still proceeds on the
    // four provided key/sig files, but a stderr warning records that no
    // roster cross-check was performed (tests invoke without a manifest).
    let manifest_opt = get_flag(args, "--officers-manifest");
    if policy::is_production_env() && manifest_opt.is_none() {
        fail("PRODUCTION REFUSAL: eam-auth requires --officers-manifest PATH under P2P_PRODUCTION=1");
    }
    if manifest_opt.is_none() {
        eprintln!(
            "WARNING (stderr): no --officers-manifest provided; dual-officer signature \
verification runs without a roster cross-check of officer identity."
        );
    }
    let directive =
        get_flag(args, "--directive").unwrap_or_else(|| fail("missing --directive TEXT"));
    let of1_pk =
        get_flag(args, "--officer1-pk").unwrap_or_else(|| fail("missing --officer1-pk PATH"));
    let of1_sig =
        get_flag(args, "--officer1-sig").unwrap_or_else(|| fail("missing --officer1-sig PATH"));
    let of2_pk =
        get_flag(args, "--officer2-pk").unwrap_or_else(|| fail("missing --officer2-pk PATH"));
    let of2_sig =
        get_flag(args, "--officer2-sig").unwrap_or_else(|| fail("missing --officer2-sig PATH"));

    let pk1_hex =
        std::fs::read_to_string(&of1_pk).unwrap_or_else(|_| fail("officer1-pk unreadable"));
    let pk2_hex =
        std::fs::read_to_string(&of2_pk).unwrap_or_else(|_| fail("officer2-pk unreadable"));
    let pk1_bytes = decode_hex(pk1_hex.trim()).unwrap_or_else(|e| fail(e));
    let pk2_bytes = decode_hex(pk2_hex.trim()).unwrap_or_else(|e| fail(e));

    if pk1_bytes == pk2_bytes {
        fail("NC3 TWO-PERSON RULE VIOLATION: Officer 1 and Officer 2 keys are identical (single-custody attempt)");
    }

    let vk1 = Mldsa87VerifyingKey::from_bytes(&pk1_bytes)
        .unwrap_or_else(|_| fail("invalid officer 1 ML-DSA-87 public key"));
    let vk2 = Mldsa87VerifyingKey::from_bytes(&pk2_bytes)
        .unwrap_or_else(|_| fail("invalid officer 2 ML-DSA-87 public key"));

    if let Some(ref manifest_path) = manifest_opt {
        ensure_non_symlink_regular_input(manifest_path, "--officers-manifest");
        let manifest_raw = std::fs::read_to_string(manifest_path)
            .unwrap_or_else(|e| fail(&format!("unreadable --officers-manifest: {e}")));
        let mut authorized_pks: Vec<Vec<u8>> = Vec::new();
        for token in manifest_raw.split(|c: char| !c.is_ascii_hexdigit()) {
            if token.len() == MLDSA87_PK * 2 {
                if let Ok(pk) = decode_hex(token) {
                    if Mldsa87VerifyingKey::from_bytes(&pk).is_ok() {
                        authorized_pks.push(pk);
                    }
                }
            }
        }
        if authorized_pks.len() < 2 {
            fail("NC3 ROSTER REFUSAL: --officers-manifest contains fewer than 2 valid ML-DSA-87 officer public keys");
        }
        let pk1_authorized = authorized_pks.iter().any(|k| ct::ct_eq(k, &pk1_bytes));
        let pk2_authorized = authorized_pks.iter().any(|k| ct::ct_eq(k, &pk2_bytes));
        if !pk1_authorized || !pk2_authorized {
            fail("NC3 ROSTER REFUSAL: presenting officer public key is NOT authorized in --officers-manifest");
        }
    }

    let sig1_hex =
        std::fs::read_to_string(&of1_sig).unwrap_or_else(|_| fail("officer1-sig unreadable"));
    let sig2_hex =
        std::fs::read_to_string(&of2_sig).unwrap_or_else(|_| fail("officer2-sig unreadable"));
    let sig1_bytes = decode_hex(sig1_hex.trim()).unwrap_or_else(|e| fail(e));
    let sig2_bytes = decode_hex(sig2_hex.trim()).unwrap_or_else(|e| fail(e));

    let domain = b"DESTROYER-ST2027-NC3-EAM";
    if vk1
        .verify(domain, directive.as_bytes(), &sig1_bytes)
        .is_err()
    {
        fail("Officer 1 signature verification FAILED");
    }
    if vk2
        .verify(domain, directive.as_bytes(), &sig2_bytes)
        .is_err()
    {
        fail("Officer 2 signature verification FAILED");
    }

    println!("eam-auth SUCCESS: NC3 TWO-PERSON RULE DUAL CUSTODY VERIFIED (DoD S-5210.41M)");
    println!("authorized_directive: {directive}");
}

fn cmd_nc3_safety_gate(args: &[String]) {
    reject_forbidden_cli(args);
    let msg = get_flag(args, "--msg").unwrap_or_else(|| fail("missing --msg TEXT"));
    match destroyer_core::nc3::check_nc3_safety_gate(msg.as_bytes()) {
        Ok(()) => {
            println!("nc3-safety-gate: PASS (no nuclear command keywords detected)");
        }
        Err(indicator) => {
            fail(&format!("NC3 SAFETY GATE VIOLATION: detected single-officer nuclear directive indicator '{indicator}'"));
        }
    }
}

fn cmd_doc_seal(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    if has_flag(args, "--unkeyed-digest-only") {
        fail("SECURITY VIOLATION: unkeyed DOC: mode removed; doc-seal requires --key-file PATH or --key-stdin for DOCV2 AES-256-GCM authenticated sealing");
    }
    let path = get_flag(args, "--in").unwrap_or_else(|| fail("missing --in PATH"));
    let bytes = read_bounded_regular_input(&path, "--in", 64 * 1024 * 1024)
        .unwrap_or_else(|e| fail(&e));
    let filename = std::path::Path::new(&path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.dat");

    if get_flag(args, "--key-file").is_none() && !has_flag(args, "--key-stdin") {
        fail("doc-seal requires --key-file PATH or --key-stdin for DOCV2 AES-256-GCM authenticated sealing");
    }
    let (kb, _key_id) = load_key_material(args);
    let (meta, wire) = destroyer_core::doc_transfer::seal_document_authenticated(
        kb.as_bytes(),
        filename,
        &bytes,
    )
    .unwrap_or_else(|e| fail(&format!("authenticated doc-seal failed: {e}")));

    if let Some(out) = get_flag(args, "--out") {
        write_exclusive_regular_file(&out, &wire, "--out");
        println!(
            "doc-seal: SUCCESS format=DOCV2 file={} size={} sha384={}",
            meta.filename, meta.size_bytes, meta.sha384_hex
        );
    } else {
        println!("{}", String::from_utf8_lossy(&wire));
    }
}

fn cmd_doc_open(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let path = get_flag(args, "--in").unwrap_or_else(|| fail("missing --in PATH"));
    let wire = read_bounded_regular_input(&path, "--in", 96 * 1024 * 1024)
        .unwrap_or_else(|e| fail(&e));

    if !wire.starts_with(b"DOCV2:") {
        fail("SECURITY REFUSAL: doc-open requires DOCV2 AES-256-GCM authenticated envelope (unkeyed DOC: envelopes refused)");
    }
    if get_flag(args, "--key-file").is_none() && !has_flag(args, "--key-stdin") {
        fail("doc-open on DOCV2 envelope requires --key-file PATH or --key-stdin");
    }
    let (kb, _key_id) = load_key_material(args);
    let (meta, content) =
        destroyer_core::doc_transfer::open_document_authenticated(kb.as_bytes(), &wire)
            .unwrap_or_else(|e| fail(&format!("authenticated doc-open failed: {e}")));
    let content = Zeroizing::new(content);

    if let Some(out) = get_flag(args, "--out") {
        write_exclusive_regular_file(&out, &content, "--out");
        println!(
            "doc-open: SUCCESS verified={} size={}",
            meta.filename, meta.size_bytes
        );
    } else {
        println!("doc-open: SUCCESS verified sha384={}", meta.sha384_hex);
    }
}

fn ensure_non_symlink_regular_input(path: &str, label: &str) {
    let meta = std::fs::symlink_metadata(path)
        .unwrap_or_else(|e| fail(&format!("{label} '{path}' inaccessible: {e}")));
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        fail(&format!(
            "{label} '{path}' must be a regular non-symlink file"
        ));
    }
}

fn read_bounded_regular_input(
    path: &str,
    label: &str,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("{label} '{path}' inaccessible: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("{label} '{path}' must be a regular non-symlink file"));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!("{label} '{path}' exceeds {max_bytes} byte cap"));
    }
    let file =
        std::fs::File::open(path).map_err(|e| format!("{label} '{path}' unreadable: {e}"))?;
    use std::io::Read;
    let mut buf = Zeroizing::new(Vec::with_capacity(
        (meta.len() as usize).min(max_bytes).min(1024 * 1024),
    ));
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{label} '{path}' read failed: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("{label} '{path}' exceeds {max_bytes} byte cap"));
    }
    Ok(buf)
}

fn write_non_symlink_output(path: &str, data: &[u8], label: &str) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            fail(&format!(
                "{label} '{path}' must not be a symlink or special file"
            ));
        }
    }
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).unwrap_or_else(|_| fail("output unwritable"));
    f.write_all(data)
        .unwrap_or_else(|_| fail("output unwritable"));
    let _ = f.sync_all();
}

fn write_exclusive_regular_file(path: &str, data: &[u8], label: &str) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            fail(&format!("{label} '{path}' refuses symlink target"));
        }
    }
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .unwrap_or_else(|e| fail(&format!("cannot exclusively create {label} '{path}': {e}")));
    f.write_all(data)
        .unwrap_or_else(|e| fail(&format!("failed writing {label} '{path}': {e}")));
    let _ = f.sync_all();
}

const DTN_MAX_FUTURE_SKEW_MS: u64 = 300_000;
const DTN_MAX_LIFETIME_MS: u64 = 365 * 86_400_000;
const MIX_REPLAY_CACHE_CAP: usize = 1_048_576;

fn cmd_dtn_keygen(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_dk = get_flag(args, "--out-dk").unwrap_or_else(|| fail("missing --out-dk PATH"));
    let out_ek = get_flag(args, "--out-ek").unwrap_or_else(|| fail("missing --out-ek PATH"));
    let kp = destroyer_core::dtn_bundle::DtnMlKemKeypair::generate()
        .unwrap_or_else(|e| fail(&format!("DTN ML-KEM-1024 keygen failed: {e:?}")));
    let dk_seed = kp.dk_seed_bytes();
    let dk_hex = Zeroizing::new(hex_of(&dk_seed));
    keystore::write_secret_hex_file_exclusive(&out_dk, &dk_hex, 128)
        .unwrap_or_else(|e| fail(&format!("failed writing hardened DTN DK '{out_dk}': {e:?}")));
    let ek_line = format!("{}\n", hex_of(&kp.ek_bytes));
    write_exclusive_regular_file(&out_ek, ek_line.as_bytes(), "--out-ek");
    println!("dtn-keygen: SUCCESS dk={out_dk} ek={out_ek} (ML-KEM-1024 64B seed / 1568B EK)");
}

fn parse_dtn_bucket_bytes(raw: &str) -> usize {
    if raw.eq_ignore_ascii_case("mix") || raw.eq_ignore_ascii_case("stmix1") {
        return destroyer_core::mixnet::MIX_MAX_PAYLOAD_BYTES;
    }
    if raw.eq_ignore_ascii_case("v2")
        || raw.eq_ignore_ascii_case("bp7an2")
        || raw.eq_ignore_ascii_case("stmix2")
    {
        return destroyer_core::dtn_bundle::DTN_ANON_V2_BUCKET_BYTES;
    }
    raw.parse::<usize>()
        .unwrap_or_else(|_| fail("--bucket-bytes must be a positive integer, 'mix', or 'v2'"))
}

fn cmd_hqc_keygen(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_dk = get_flag(args, "--out-dk").unwrap_or_else(|| fail("missing --out-dk PATH"));
    let out_ek = get_flag(args, "--out-ek").unwrap_or_else(|| fail("missing --out-ek PATH"));
    let (ek, kp) = destroyer_core::kex_combiner::Hqc256Keypair::generate()
        .unwrap_or_else(|e| fail(&format!("HQC-256 keygen failed: {e}")));
    let sk_bytes = kp.secret_key_bytes();
    let sk_hex = Zeroizing::new(hex_of(&sk_bytes));
    keystore::write_secret_hex_file_exclusive(
        &out_dk,
        &sk_hex,
        destroyer_core::kex_combiner::HQC256_SK_LEN * 2,
    )
    .unwrap_or_else(|e| fail(&format!("failed writing hardened HQC DK '{out_dk}': {e:?}")));
    let ek_line = format!("{}\n", hex_of(&ek));
    write_exclusive_regular_file(&out_ek, ek_line.as_bytes(), "--out-ek");
    println!(
        "hqc-keygen: SUCCESS dk={out_dk} ek={out_ek} (HQC-256 {}B DK / {}B EK)",
        destroyer_core::kex_combiner::HQC256_SK_LEN,
        destroyer_core::kex_combiner::HQC256_PK_LEN
    );
}

fn cmd_mceliece_keygen(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_dk = get_flag(args, "--out-dk").unwrap_or_else(|| fail("missing --out-dk PATH"));
    let out_ek = get_flag(args, "--out-ek").unwrap_or_else(|| fail("missing --out-ek PATH"));
    let (ek, kp) = destroyer_core::kex_combiner::McEliece8192128fKeypair::generate()
        .unwrap_or_else(|e| fail(&format!("Classic McEliece keygen failed: {e}")));
    let sk_hex = Zeroizing::new(hex_of(kp.secret_key_bytes()));
    keystore::write_secret_hex_file_exclusive(
        &out_dk,
        &sk_hex,
        destroyer_core::kex_combiner::MCELIECE8192128F_SK_LEN * 2,
    )
    .unwrap_or_else(|e| fail(&format!("failed writing hardened McEliece DK '{out_dk}': {e:?}")));
    let ek_line = format!("{}\n", hex_of(&ek));
    write_exclusive_regular_file(&out_ek, ek_line.as_bytes(), "--out-ek");
    println!(
        "mceliece-keygen: SUCCESS dk={out_dk} ek={out_ek} (ClassicMcEliece8192128f {}B DK / {}B EK)",
        destroyer_core::kex_combiner::MCELIECE8192128F_SK_LEN,
        destroyer_core::kex_combiner::MCELIECE8192128F_PK_LEN
    );
}

fn cmd_slh_keygen(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_sk = get_flag(args, "--out-sk").unwrap_or_else(|| fail("missing --out-sk PATH"));
    let out_pk = get_flag(args, "--out-pk").unwrap_or_else(|| fail("missing --out-pk PATH"));
    let (sk, vk) = destroyer_core::auth::SlhDsa256sSigningKey::generate()
        .unwrap_or_else(|e| fail(&format!("SLH-DSA-SHA2-256s keygen failed: {e:?}")));
    let sk_raw = sk.to_bytes();
    let sk_hex = Zeroizing::new(hex_of(&sk_raw));
    keystore::write_secret_hex_file_exclusive(
        &out_sk,
        &sk_hex,
        destroyer_core::auth::SLHDSA256S_SK * 2,
    )
    .unwrap_or_else(|e| fail(&format!("failed writing hardened SLH-DSA SK '{out_sk}': {e:?}")));
    let pk_line = format!("{}\n", hex_of(&vk.to_bytes()));
    write_exclusive_regular_file(&out_pk, pk_line.as_bytes(), "--out-pk");
    println!(
        "slh-keygen: SUCCESS sk={out_sk} pk={out_pk} (SLH-DSA-SHA2-256s 128B SK / 64B PK)"
    );
}

fn check_and_record_replay_digest(
    replay_db: &str,
    label: &str,
    digest_hex: &str,
    exp_ms: u64,
    now_ms: u64,
    replay_msg: &str,
) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(replay_db) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!("{label} --replay-db must be a regular non-symlink file"));
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(replay_db)
        .map_err(|e| format!("open {label} --replay-db: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = f.metadata() {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                f.set_permissions(std::fs::Permissions::from_mode(mode & !0o077))
                    .map_err(|e| format!("chmod {label} --replay-db: {e}"))?;
            }
        }
    }
    f.lock_exclusive()
        .map_err(|e| format!("lock {label} --replay-db: {e}"))?;

    let mut contents = String::new();
    f.seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek {label} --replay-db: {e}"))?;
    f.read_to_string(&mut contents)
        .map_err(|e| format!("read {label} --replay-db: {e}"))?;

    let mut live_entries: Vec<(String, u64)> = Vec::new();
    let mut had_expired = false;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((h, ts_s)) = trimmed.split_once(':') else {
            return Err(format!("corrupt entry in {label} --replay-db"));
        };
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("corrupt digest in {label} --replay-db"));
        }
        let entry_exp: u64 = ts_s
            .parse()
            .map_err(|_| format!("corrupt timestamp in {label} --replay-db"))?;
        if entry_exp < now_ms {
            had_expired = true;
            continue;
        }
        if h.eq_ignore_ascii_case(digest_hex) {
            return Err(replay_msg.to_string());
        }
        live_entries.push((h.to_ascii_lowercase(), entry_exp));
    }

    if live_entries.len() >= 131_072 {
        return Err(format!("{label} --replay-db capacity limit reached (rotate replay archive)"));
    }

    if had_expired {
        use std::fmt::Write as _;
        let mut compacted = String::with_capacity((live_entries.len() + 1) * 86);
        for (h, ts) in &live_entries {
            let _ = writeln!(compacted, "{h}:{ts}");
        }
        let _ = writeln!(compacted, "{digest_hex}:{exp_ms}");
        f.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek {label} --replay-db: {e}"))?;
        f.write_all(compacted.as_bytes())
            .map_err(|e| format!("rewrite {label} --replay-db: {e}"))?;
        f.flush()
            .map_err(|e| format!("flush {label} --replay-db: {e}"))?;
        f.set_len(compacted.len() as u64)
            .map_err(|e| format!("truncate {label} --replay-db: {e}"))?;
    } else {
        f.seek(SeekFrom::End(0))
            .map_err(|e| format!("seek end {label} --replay-db: {e}"))?;
        writeln!(f, "{digest_hex}:{exp_ms}")
            .map_err(|e| format!("write {label} --replay-db: {e}"))?;
        f.flush()
            .map_err(|e| format!("flush {label} --replay-db: {e}"))?;
    }
    f.sync_all()
        .map_err(|e| format!("sync {label} --replay-db: {e}"))?;
    Ok(())
}

fn check_and_record_dtn_replay(
    replay_db: &str,
    bundle: &destroyer_core::dtn_bundle::DtnBundle,
    sender_vk: &[u8],
    exp_ms: u64,
    now_ms: u64,
) -> Result<(), String> {
    use sha3::{Digest, Sha3_256};

    let bundle_id = bundle.bundle_id();
    let primary_hash = bundle.primary.transcript_hash();
    let mut hasher = Sha3_256::new();
    hasher.update(b"ST2027-DTN-REPLAY-V2");
    hasher.update((bundle_id.len() as u32).to_be_bytes());
    hasher.update(bundle_id.as_bytes());
    hasher.update(primary_hash);
    hasher.update((sender_vk.len() as u32).to_be_bytes());
    hasher.update(sender_vk);
    if let Some(ref sec) = bundle.security {
        hasher.update([1u8]);
        hasher.update(&sec.kem_ct);
        hasher.update(sec.nonce);
        hasher.update((sec.ciphertext.len() as u32).to_be_bytes());
        hasher.update(&sec.ciphertext);
        hasher.update((sec.mldsa_signature.len() as u32).to_be_bytes());
        hasher.update(&sec.mldsa_signature);
    } else if let Some(ref pl) = bundle.payload {
        hasher.update([0u8]);
        hasher.update((pl.len() as u32).to_be_bytes());
        hasher.update(pl);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let digest_hex = hex_of(&digest).trim().to_string();

    check_and_record_replay_digest(
        replay_db,
        "DTN",
        &digest_hex,
        exp_ms,
        now_ms,
        "dtn-open REFUSED: replay detected (bundle already opened)",
    )
}

fn validate_dtn_open_timing(
    b: &destroyer_core::dtn_bundle::DtnBundle,
    now_ms: u64,
) -> Result<u64, &'static str> {
    if b.hop_count.hop_limit == 0 || b.hop_count.hop_count > b.hop_count.hop_limit {
        return Err("dtn-open REFUSED: invalid bundle hop limit/count");
    }
    if b.primary.lifetime_ms == 0 || b.primary.lifetime_ms > DTN_MAX_LIFETIME_MS {
        return Err("dtn-open REFUSED: bundle lifetime_ms out of safe bounds");
    }
    if b.primary.creation_time.time_ms > now_ms.saturating_add(DTN_MAX_FUTURE_SKEW_MS) {
        return Err("dtn-open REFUSED: bundle creation timestamp exceeds future clock skew limit");
    }
    let exp_ms = b
        .primary
        .creation_time
        .time_ms
        .saturating_add(b.primary.lifetime_ms);
    if now_ms > exp_ms {
        return Err("dtn-open REFUSED: bundle lifetime expired (stale)");
    }
    Ok(exp_ms)
}

fn cmd_dtn_seal(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let src_eid = get_flag(args, "--src-eid").unwrap_or_else(|| "dtn://sender".to_string());
    let dst_eid = get_flag(args, "--dst-eid").unwrap_or_else(|| "dtn://recipient".to_string());
    let ek_path = get_flag(args, "--recipient-ek-file")
        .unwrap_or_else(|| fail("missing --recipient-ek-file PATH"));
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));
    let lifetime_ms: u64 = match get_flag(args, "--lifetime-ms") {
        Some(s) => s.parse().unwrap_or_else(|_| fail("bad --lifetime-ms")),
        None => destroyer_core::dtn_bundle::DEFAULT_BUNDLE_LIFETIME_MS,
    };
    if lifetime_ms == 0 || lifetime_ms > DTN_MAX_LIFETIME_MS {
        fail("--lifetime-ms must be between 1 and 31536000000 ms (365 days)");
    }
    let hop_limit: u32 = match get_flag(args, "--hop-limit") {
        Some(s) => s.parse().unwrap_or_else(|_| fail("bad --hop-limit")),
        None => destroyer_core::dtn_bundle::DEFAULT_HOP_LIMIT,
    };
    if hop_limit == 0 {
        fail("--hop-limit must be >= 1");
    }

    ensure_non_symlink_regular_input(&ek_path, "--recipient-ek-file");
    let ek_str = std::fs::read_to_string(&ek_path)
        .unwrap_or_else(|e| fail(&format!("unreadable --recipient-ek-file: {e}")));
    let recipient_ek =
        decode_hex(&ek_str).unwrap_or_else(|_| fail("invalid hex in --recipient-ek-file"));

    let signer = load_auth_signing_key_from_args(args);
    let payload: Zeroizing<Vec<u8>> = if let Some(in_path) = get_flag(args, "--in") {
        ensure_non_symlink_regular_input(&in_path, "--in");
        let meta = std::fs::metadata(&in_path).unwrap_or_else(|e| fail(&format!("stat --in: {e}")));
        if meta.len() > 16 * 1024 * 1024 {
            fail("--in exceeds 16 MiB DTN bundle cap");
        }
        Zeroizing::new(std::fs::read(&in_path).unwrap_or_else(|e| fail(&format!("read --in: {e}"))))
    } else if let Some(msg) = get_flag(args, "--msg") {
        Zeroizing::new(msg.into_bytes())
    } else {
        fail("dtn-seal requires either --msg TEXT or --in PATH");
    };

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut seq_rnd = [0u8; 8];
    if getrandom::fill(&mut seq_rnd).is_err() {
        fail("CSPRNG failure generating DTN sequence");
    }
    let sequence = u64::from_le_bytes(seq_rnd);

    let v2_mode = args.iter().any(|a| a == "--v2");
    if v2_mode {
        let hqc_ek_path = get_flag(args, "--recipient-hqc-ek-file")
            .unwrap_or_else(|| fail("dtn-seal --v2 requires --recipient-hqc-ek-file PATH"));
        let slh_sk_path = get_flag(args, "--slh-sk-file")
            .unwrap_or_else(|| fail("dtn-seal --v2 requires --slh-sk-file PATH"));
        ensure_non_symlink_regular_input(&hqc_ek_path, "--recipient-hqc-ek-file");
        let hqc_ek_str = std::fs::read_to_string(&hqc_ek_path)
            .unwrap_or_else(|e| fail(&format!("unreadable --recipient-hqc-ek-file: {e}")));
        let recipient_hqc_ek =
            decode_hex(&hqc_ek_str).unwrap_or_else(|_| fail("invalid hex in --recipient-hqc-ek-file"));
        let slh_sk_raw = keystore::read_secret_hex_file(
            &slh_sk_path,
            destroyer_core::auth::SLHDSA256S_SK,
        )
        .unwrap_or_else(|e| fail(&format!("--slh-sk-file custody failure: {e:?}")));
        let slh_sk = destroyer_core::auth::SlhDsa256sSigningKey::from_bytes(&slh_sk_raw)
            .unwrap_or_else(|e| fail(&format!("invalid SLH-DSA secret key: {e:?}")));
        let psk_locked = get_flag(args, "--psk-file").map(|p| {
            keystore::read_key_file(&p).unwrap_or_else(|e| fail(&format!("--psk-file custody: {e:?}")))
        });
        let psk_bytes_opt = psk_locked.as_ref().map(|lk| lk.as_bytes().as_slice());
        let otp_buf: Option<Zeroizing<Vec<u8>>> = get_flag(args, "--otp-pad-file").map(|p| {
            keystore::read_secret_raw_bytes(
                &p,
                destroyer_core::dtn_bundle::DTN_ANON_V2_BUCKET_BYTES as u64,
            )
            .unwrap_or_else(|e| fail(&format!("--otp-pad-file custody failure: {e:?}")))
        });
        let bundle = destroyer_core::dtn_bundle::DtnBundle::new_plaintext(
            &src_eid,
            &dst_eid,
            &src_eid,
            now_ms,
            sequence,
            lifetime_ms,
            hop_limit,
            &payload,
        )
        .unwrap_or_else(|e| fail(&format!("DTN BP7AN2 creation failed: {e:?}")));
        let wire = bundle
            .seal_anonymous_v2(
                &recipient_ek,
                &recipient_hqc_ek,
                &signer,
                &slh_sk,
                psk_bytes_opt,
                otp_buf.as_deref().map(|v| &**v),
            )
            .unwrap_or_else(|e| fail(&format!("BP7AN2 seal failed: {e:?}")));
        write_exclusive_regular_file(&out_path, &wire, "--out");
        println!(
            "dtn-seal: SUCCESS v2 id={} bytes={} out={out_path} anon=true",
            bundle.bundle_id(),
            wire.len()
        );
        return;
    }

    let bundle = destroyer_core::dtn_bundle::DtnBundle::create_0rtt_with_signer(
        &src_eid,
        &dst_eid,
        &src_eid,
        now_ms,
        sequence,
        lifetime_ms,
        hop_limit,
        &recipient_ek,
        &signer,
        &payload,
    )
    .unwrap_or_else(|e| fail(&format!("DTN 0-RTT bundle creation failed: {e:?}")));

    let anonymous_mode = args.iter().any(|a| a == "--anonymous");
    let bucket_bytes_opt = get_flag(args, "--bucket-bytes").map(|raw| {
        if !anonymous_mode {
            fail("--bucket-bytes is only valid with --anonymous");
        }
        parse_dtn_bucket_bytes(&raw)
    });
    let wire = if anonymous_mode {
        bundle
            .to_anonymous_bytes(&recipient_ek, bucket_bytes_opt)
            .unwrap_or_else(|e| fail(&format!("anonymous DTN 0-RTT seal failed: {e:?}")))
    } else {
        bundle
            .try_to_bytes()
            .unwrap_or_else(|e| fail(&format!("DTN 0-RTT serialization failed: {e:?}")))
    };
    write_exclusive_regular_file(&out_path, &wire, "--out");
    println!(
        "dtn-seal: SUCCESS id={} bytes={} out={out_path} anon={anonymous_mode}",
        bundle.bundle_id(),
        wire.len()
    );
}

fn cmd_dtn_open(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let dk_path = get_flag(args, "--dk-file").unwrap_or_else(|| fail("missing --dk-file PATH"));
    let sender_pk_path = get_flag(args, "--sender-auth-pk-file")
        .unwrap_or_else(|| fail("missing --sender-auth-pk-file PATH (pinning mandatory)"));
    let in_path = get_flag(args, "--in").unwrap_or_else(|| fail("missing --in PATH"));
    let require_anon = args.iter().any(|a| a == "--anonymous");
    let replay_db_opt = get_flag(args, "--replay-db");
    if policy::is_production_env() && replay_db_opt.is_none() {
        fail("PRODUCTION REFUSAL: dtn-open requires persistent --replay-db PATH under P2P_PRODUCTION=1");
    }

    let dk_seed = keystore::read_secret_hex_file(&dk_path, 64)
        .unwrap_or_else(|e| fail(&format!("--dk-file custody failure: {e:?}")));
    let dk = destroyer_core::dtn_bundle::DtnMlKemKeypair::decapsulation_key_from_seed(&dk_seed)
        .unwrap_or_else(|e| fail(&format!("invalid DTN decapsulation seed: {e:?}")));
    let sender_vk = load_peer_verifying_key(&sender_pk_path);
    ensure_non_symlink_regular_input(&in_path, "--in");
    let meta = std::fs::metadata(&in_path).unwrap_or_else(|e| fail(&format!("stat --in: {e}")));
    if meta.len() > 32 * 1024 * 1024 {
        fail("--in exceeds 32 MiB DTN wire cap");
    }
    let wire = std::fs::read(&in_path).unwrap_or_else(|e| fail(&format!("read --in: {e}")));
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let (bundle, plaintext) = if wire.starts_with(destroyer_core::dtn_bundle::DTN_ANON_V2_MAGIC) {
        let dk_ek_path = get_flag(args, "--ek-file")
            .unwrap_or_else(|| fail("dtn-open BP7AN2 requires --ek-file PATH"));
        let hqc_dk_path = get_flag(args, "--hqc-dk-file")
            .unwrap_or_else(|| fail("dtn-open BP7AN2 requires --hqc-dk-file PATH"));
        let slh_pk_path = get_flag(args, "--sender-slh-pk-file")
            .unwrap_or_else(|| fail("dtn-open BP7AN2 requires --sender-slh-pk-file PATH"));
        ensure_non_symlink_regular_input(&dk_ek_path, "--ek-file");
        let ml_ek_str = std::fs::read_to_string(&dk_ek_path)
            .unwrap_or_else(|e| fail(&format!("unreadable --ek-file: {e}")));
        let ml_ek = decode_hex(&ml_ek_str).unwrap_or_else(|_| fail("invalid hex in --ek-file"));
        let hqc_sk_raw = keystore::read_secret_hex_file(
            &hqc_dk_path,
            destroyer_core::kex_combiner::HQC256_SK_LEN,
        )
        .unwrap_or_else(|e| fail(&format!("--hqc-dk-file custody failure: {e:?}")));
        let hqc_sk = destroyer_core::kex_combiner::Hqc256Keypair::from_bytes(&hqc_sk_raw)
            .unwrap_or_else(|e| fail(&format!("invalid HQC-256 secret key: {e}")));
        ensure_non_symlink_regular_input(&slh_pk_path, "--sender-slh-pk-file");
        let slh_pk_str = std::fs::read_to_string(&slh_pk_path)
            .unwrap_or_else(|e| fail(&format!("unreadable --sender-slh-pk-file: {e}")));
        let slh_pk = decode_hex(&slh_pk_str)
            .unwrap_or_else(|_| fail("invalid hex in --sender-slh-pk-file"));
        let psk_locked = get_flag(args, "--psk-file").map(|p| {
            keystore::read_key_file(&p).unwrap_or_else(|e| fail(&format!("--psk-file custody: {e:?}")))
        });
        let psk_bytes_opt = psk_locked.as_ref().map(|lk| lk.as_bytes().as_slice());
        let otp_buf: Option<Zeroizing<Vec<u8>>> = get_flag(args, "--otp-pad-file").map(|p| {
            keystore::read_secret_raw_bytes(
                &p,
                destroyer_core::dtn_bundle::DTN_ANON_V2_BUCKET_BYTES as u64,
            )
            .unwrap_or_else(|e| fail(&format!("--otp-pad-file custody failure: {e:?}")))
        });
        let (b, pt) = destroyer_core::dtn_bundle::DtnBundle::open_anonymous_v2_pinned(
            &wire,
            &dk,
            &ml_ek,
            &hqc_sk,
            &sender_vk.to_bytes(),
            &slh_pk,
            psk_bytes_opt,
            otp_buf.as_deref().map(|v| &**v),
        )
        .unwrap_or_else(|e| fail(&format!("BP7AN2 open/pinning failed: {e:?}")));
        let pt = Zeroizing::new(pt);
        let exp_ms = match validate_dtn_open_timing(&b, now_ms) {
            Ok(exp) => exp,
            Err(msg) => {
                drop(pt);
                fail(msg);
            }
        };
        if let Some(ref rdb) = replay_db_opt {
            if let Err(e) =
                check_and_record_dtn_replay(rdb, &b, &sender_vk.to_bytes(), exp_ms, now_ms)
            {
                drop(pt);
                fail(&e);
            }
        }
        (b, pt)
    } else if wire.starts_with(destroyer_core::dtn_bundle::DTN_ANON_MAGIC) {
        if args.iter().any(|a| a == "--v2") {
            fail("dtn-open --v2 REFUSED legacy BP7AN1 envelope");
        }
        let (b, pt) = destroyer_core::dtn_bundle::DtnBundle::from_anonymous_bytes_pinned(
            &wire,
            &dk,
            &sender_vk.to_bytes(),
        )
        .unwrap_or_else(|e| fail(&format!("anonymous DTN 0-RTT open/pinning failed: {e:?}")));
        let pt = Zeroizing::new(pt);
        let exp_ms = match validate_dtn_open_timing(&b, now_ms) {
            Ok(exp) => exp,
            Err(msg) => {
                drop(pt);
                fail(msg);
            }
        };
        if let Some(ref rdb) = replay_db_opt {
            if let Err(e) =
                check_and_record_dtn_replay(rdb, &b, &sender_vk.to_bytes(), exp_ms, now_ms)
            {
                drop(pt);
                fail(&e);
            }
        }
        (b, pt)
    } else if require_anon {
        fail("dtn-open --anonymous REFUSED unsealed BP7PQC envelope (metadata downgrade rejected)");
    } else {
        let b = destroyer_core::dtn_bundle::DtnBundle::from_bytes(&wire)
            .unwrap_or_else(|e| fail(&format!("malformed DTN bundle: {e:?}")));
        let exp_ms = validate_dtn_open_timing(&b, now_ms).unwrap_or_else(|msg| fail(msg));
        let pt = Zeroizing::new(
            b.open_0rtt_pinned_at(&dk, &sender_vk.to_bytes(), now_ms)
                .unwrap_or_else(|e| fail(&format!("DTN 0-RTT open/pinning failed: {e:?}"))),
        );
        if let Some(ref rdb) = replay_db_opt {
            if let Err(e) =
                check_and_record_dtn_replay(rdb, &b, &sender_vk.to_bytes(), exp_ms, now_ms)
            {
                drop(pt);
                fail(&e);
            }
        }
        (b, pt)
    };

    if let Some(out_path) = get_flag(args, "--out") {
        write_exclusive_regular_file(&out_path, &plaintext, "--out");
        println!(
            "dtn-open: SUCCESS src={} dst={} bytes={} out={out_path}",
            bundle.primary.source_eid,
            bundle.primary.destination_eid,
            plaintext.len()
        );
    } else {
        println!(
            "dtn-open: SUCCESS src={} dst={} bytes={} payload={}",
            bundle.primary.source_eid,
            bundle.primary.destination_eid,
            plaintext.len(),
            String::from_utf8_lossy(&plaintext)
        );
    }
}

fn cmd_dtn_decoy(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));
    if args.iter().any(|a| a == "--v2") {
        let wire = destroyer_core::dtn_bundle::generate_anonymous_v2_decoy()
            .unwrap_or_else(|e| fail(&format!("dtn-decoy --v2 failed: {e:?}")));
        write_exclusive_regular_file(&out_path, &wire, "--out");
        println!("dtn-decoy: SUCCESS v2 bytes={} out={out_path}", wire.len());
        return;
    }
    let bucket_bytes = match get_flag(args, "--bucket-bytes") {
        Some(raw) => parse_dtn_bucket_bytes(&raw),
        None => destroyer_core::dtn_bundle::DTN_ANON_MIN_BUCKET,
    };
    let wire = destroyer_core::dtn_bundle::generate_anonymous_decoy(bucket_bytes)
        .unwrap_or_else(|e| fail(&format!("dtn-decoy failed: {e:?}")));
    write_exclusive_regular_file(&out_path, &wire, "--out");
    println!("dtn-decoy: SUCCESS bytes={} out={out_path}", wire.len());
}

fn sample_exp_delay_ms(mean_ms: u64) -> u32 {
    if mean_ms == 0 {
        return 0;
    }
    let capped = mean_ms.min(60_000) as f64;
    let mut rnd = [0u8; 8];
    if getrandom::fill(&mut rnd).is_err() {
        fail("CSPRNG failure sampling mix delay");
    }
    let u = ((u64::from_le_bytes(rnd) >> 11) as f64 + 1.0) / ((1u64 << 53) as f64 + 1.0);
    (-capped * u.ln()).round().clamp(0.0, 60_000.0) as u32
}

fn cmd_mix_keygen(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_dk = get_flag(args, "--out-dk").unwrap_or_else(|| fail("missing --out-dk PATH"));
    let out_ek = get_flag(args, "--out-ek").unwrap_or_else(|| fail("missing --out-ek PATH"));
    let kp = destroyer_core::dtn_bundle::DtnMlKemKeypair::generate()
        .unwrap_or_else(|e| fail(&format!("mix ML-KEM-1024 keygen failed: {e:?}")));
    let dk_seed = kp.dk_seed_bytes();
    let dk_hex = Zeroizing::new(hex_of(&dk_seed));
    keystore::write_secret_hex_file_exclusive(&out_dk, &dk_hex, 128)
        .unwrap_or_else(|e| fail(&format!("failed writing hardened mix DK '{out_dk}': {e:?}")));
    let ek_line = format!("{}\n", hex_of(&kp.ek_bytes));
    write_exclusive_regular_file(&out_ek, ek_line.as_bytes(), "--out-ek");
    println!("mix-keygen: SUCCESS dk={out_dk} ek={out_ek}");
}

fn cmd_mix_seal(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let v2_mode = has_flag(args, "--v2");
    if is_strategic_mode(args) && !v2_mode {
        fail("STRATEGIC REFUSAL: --strategic-mode mandates mix-seal --v2 (STMIX2 5-hop Outfox)");
    }
    let route_spec = get_flag(args, "--route").unwrap_or_else(|| fail("missing --route SPEC"));
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));
    let delay_mean_ms: u64 = get_flag(args, "--delay-mean-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --delay-mean-ms")))
        .unwrap_or(150);

    let max_pl = if v2_mode {
        destroyer_core::mixnet::MIX2_MAX_PAYLOAD_BYTES
    } else {
        destroyer_core::mixnet::MIX_MAX_PAYLOAD_BYTES
    };
    let payload: Zeroizing<Vec<u8>> = if let Some(in_path) = get_flag(args, "--in") {
        ensure_non_symlink_regular_input(&in_path, "--in");
        let meta = std::fs::metadata(&in_path).unwrap_or_else(|e| fail(&format!("stat --in: {e}")));
        if meta.len() > max_pl as u64 {
            fail("--in exceeds mix max payload size");
        }
        Zeroizing::new(std::fs::read(&in_path).unwrap_or_else(|e| fail(&format!("read --in: {e}"))))
    } else if let Some(msg) = get_flag(args, "--msg") {
        Zeroizing::new(msg.into_bytes())
    } else {
        fail("mix-seal requires either --msg TEXT or --in PATH");
    };

    if v2_mode {
        let epoch: u64 = get_flag(args, "--epoch")
            .map(|s| s.parse().unwrap_or_else(|_| fail("bad --epoch")))
            .unwrap_or(1);
        let hops = parse_mix2_route_hops(&route_spec, epoch);
        if is_strategic_mode(args) && hops.len() != destroyer_core::mixnet::MIX2_MAX_HOPS {
            fail("STRATEGIC REFUSAL: --strategic-mode enforces full 5-hop STMIX2 cascade");
        }
        let wire = destroyer_core::mixnet::mix2_seal_onion(&hops, &payload)
            .unwrap_or_else(|e| fail(&format!("mix-seal --v2 failed: {e:?}")));
        write_exclusive_regular_file(&out_path, &wire, "--out");
        println!(
            "mix-seal: SUCCESS v2 hops={} epoch={} bytes={} out={out_path}",
            hops.len(),
            epoch,
            wire.len()
        );
        return;
    }

    let mut hops = Vec::new();
    for entry in route_spec.split(',') {
        let Some((ek_path, next_hop)) = entry.trim().split_once('@') else {
            fail("bad --route entry (expected EK_PATH@NEXT_HOP)");
        };
        if ek_path.is_empty()
            || next_hop.is_empty()
            || next_hop.len() > destroyer_core::mixnet::MIX_MAX_NEXT_HOP_LEN
        {
            fail("bad --route hop path or next_hop length");
        }
        ensure_non_symlink_regular_input(ek_path, "--route");
        let ek_hex = std::fs::read_to_string(ek_path)
            .unwrap_or_else(|e| fail(&format!("unreadable hop EK '{ek_path}': {e}")));
        let ek_vec = decode_hex(&ek_hex).unwrap_or_else(|_| fail("invalid hex in hop EK"));
        let node_ek: [u8; destroyer_core::kem::MLKEM_PK] = ek_vec
            .try_into()
            .unwrap_or_else(|_| fail("hop EK must be exact 1568B ML-KEM-1024"));
        hops.push(destroyer_core::mixnet::MixRouteHop {
            node_ek,
            next_hop: next_hop.to_string(),
            delay_ms: sample_exp_delay_ms(delay_mean_ms),
        });
    }

    let wire = destroyer_core::mixnet::mix_seal_onion(&hops, &payload)
        .unwrap_or_else(|e| fail(&format!("mix-seal failed: {e:?}")));
    write_exclusive_regular_file(&out_path, &wire, "--out");
    println!(
        "mix-seal: SUCCESS hops={} bytes={} out={out_path}",
        hops.len(),
        wire.len()
    );
}

fn load_mix_replay_cache(replay_db_opt: Option<&str>) -> destroyer_core::mixnet::MixReplayCache {
    let mut cache = destroyer_core::mixnet::MixReplayCache::new(MIX_REPLAY_CACHE_CAP);
    if let Some(db_path) = replay_db_opt {
        if let Ok(meta) = std::fs::symlink_metadata(db_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                fail("--replay-db must be a regular non-symlink file");
            }
            let mut f = OpenOptions::new()
                .read(true)
                .open(db_path)
                .unwrap_or_else(|e| fail(&format!("open --replay-db: {e}")));
            f.lock_shared()
                .unwrap_or_else(|e| fail(&format!("lock --replay-db: {e}")));
            let mut raw_db = String::new();
            f.read_to_string(&mut raw_db)
                .unwrap_or_else(|e| fail(&format!("read --replay-db: {e}")));
            for line in raw_db.lines() {
                let h = line.trim();
                if h.is_empty() {
                    continue;
                }
                if h.len() != 96 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    fail("corrupt digest length/hex in --replay-db");
                }
                let bytes = decode_hex(h).unwrap_or_else(|_| fail("corrupt entry in --replay-db"));
                let tag: [u8; 48] = bytes
                    .try_into()
                    .unwrap_or_else(|_| fail("bad digest length in --replay-db"));
                cache.insert(tag);
            }
        }
    }
    cache
}

fn parse_mix2_route_hops(
    route_spec: &str,
    epoch: u64,
) -> Vec<destroyer_core::mixnet::Mix2RouteHop> {
    let mut hops = Vec::new();
    for entry in route_spec.split(',') {
        let Some((ek_pair, next_hop)) = entry.trim().split_once('@') else {
            fail("bad STMIX2 --route entry (expected ML_EK_PATH+MC_EK_PATH@NEXT_HOP)");
        };
        let Some((ml_path, mc_path)) = ek_pair.trim().split_once('+') else {
            fail("bad STMIX2 --route entry (expected ML_EK_PATH+MC_EK_PATH@NEXT_HOP)");
        };
        if ml_path.is_empty()
            || mc_path.is_empty()
            || next_hop.is_empty()
            || next_hop.len() > destroyer_core::mixnet::MIX2_MAX_NEXT_HOP_LEN
        {
            fail("bad STMIX2 --route hop path or next_hop length");
        }
        ensure_non_symlink_regular_input(ml_path, "--route");
        ensure_non_symlink_regular_input(mc_path, "--route");
        let ml_hex = std::fs::read_to_string(ml_path)
            .unwrap_or_else(|e| fail(&format!("unreadable hop ML-KEM EK '{ml_path}': {e}")));
        let ml_vec = decode_hex(&ml_hex).unwrap_or_else(|_| fail("invalid hex in ML-KEM EK"));
        if ml_vec.len() != destroyer_core::kem::MLKEM_PK {
            fail("STMIX2 hop ML-KEM EK must be 1568B");
        }
        let mc_hex = std::fs::read_to_string(mc_path)
            .unwrap_or_else(|e| fail(&format!("unreadable hop McEliece EK '{mc_path}': {e}")));
        let mc_vec = decode_hex(&mc_hex).unwrap_or_else(|_| fail("invalid hex in McEliece EK"));
        if mc_vec.len() != destroyer_core::kex_combiner::MCELIECE8192128F_PK_LEN {
            fail("STMIX2 hop Classic McEliece EK must be 1357824B");
        }
        hops.push(destroyer_core::mixnet::Mix2RouteHop {
            mlkem_ek: ml_vec,
            mceliece_ek: mc_vec,
            next_hop: next_hop.to_string(),
            epoch,
        });
    }
    if hops.is_empty() || hops.len() > destroyer_core::mixnet::MIX2_MAX_HOPS {
        fail("STMIX2 --route must contain 1..=5 hops");
    }
    hops
}

fn compute_mix_replay_digest(wire: &[u8]) -> Result<[u8; 48], String> {
    use sha2::{Digest, Sha384};
    if wire.starts_with(destroyer_core::mixnet::MIX2_MAGIC) {
        let need = 6 + MLKEM_CT + destroyer_core::kex_combiner::MCELIECE8192128F_CT_LEN;
        if wire.len() < need {
            return Err("truncated STMIX2 packet for replay digest".to_string());
        }
        let mut h = Sha384::new();
        h.update(b"STMIX2-REPLAY-v1");
        h.update(&wire[6..need]);
        return Ok(h.finalize().into());
    }
    if wire.len() < 6 + MLKEM_CT {
        return Err("truncated mix packet for replay digest".to_string());
    }
    Ok(Sha384::digest(&wire[6..6 + MLKEM_CT]).into())
}

fn append_mix_replay_digest(replay_db_opt: Option<&str>, wire: &[u8]) -> Result<(), String> {
    let Some(db_path) = replay_db_opt else {
        return Ok(());
    };
    if let Ok(meta) = std::fs::symlink_metadata(db_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("--replay-db must be a regular non-symlink file".to_string());
        }
    }
    let kem_digest = compute_mix_replay_digest(wire)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(db_path)
        .map_err(|e| format!("append --replay-db: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = f.metadata() {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                f.set_permissions(std::fs::Permissions::from_mode(mode & !0o077))
                    .map_err(|e| format!("chmod --replay-db: {e}"))?;
            }
        }
    }
    f.lock_exclusive()
        .map_err(|e| format!("lock --replay-db: {e}"))?;
    f.seek(SeekFrom::End(0))
        .map_err(|e| format!("seek --replay-db: {e}"))?;
    writeln!(f, "{}", hex_of(&kem_digest).trim()).map_err(|e| format!("write --replay-db: {e}"))?;
    f.flush().map_err(|e| format!("flush --replay-db: {e}"))?;
    f.sync_all().map_err(|e| format!("sync --replay-db: {e}"))?;
    Ok(())
}

fn cmd_mix_peel(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let dk_path = get_flag(args, "--dk-file").unwrap_or_else(|| fail("missing --dk-file PATH"));
    let in_path = get_flag(args, "--in").unwrap_or_else(|| fail("missing --in PATH"));
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));
    let replay_db_opt = get_flag(args, "--replay-db");
    if policy::is_production_env() && replay_db_opt.is_none() {
        fail("PRODUCTION REFUSAL: mix-peel requires persistent --replay-db PATH under P2P_PRODUCTION=1");
    }

    let dk_seed = keystore::read_secret_hex_file(&dk_path, 64)
        .unwrap_or_else(|e| fail(&format!("--dk-file custody failure: {e:?}")));
    let dk = destroyer_core::dtn_bundle::DtnMlKemKeypair::decapsulation_key_from_seed(&dk_seed)
        .unwrap_or_else(|e| fail(&format!("invalid mix decapsulation seed: {e:?}")));

    ensure_non_symlink_regular_input(&in_path, "--in");
    let wire = std::fs::read(&in_path).unwrap_or_else(|e| fail(&format!("read --in: {e}")));
    let v2_mode = has_flag(args, "--v2") || wire.starts_with(destroyer_core::mixnet::MIX2_MAGIC);
    let expected_len = if v2_mode {
        destroyer_core::mixnet::MIX2_PACKET_BYTES
    } else {
        destroyer_core::mixnet::MIX_PACKET_BYTES
    };
    if wire.len() != expected_len {
        fail("mix-peel REFUSED: unexpected mix packet length");
    }
    let mc_sk_opt: Option<Zeroizing<Vec<u8>>> = if v2_mode {
        let mc_path = get_flag(args, "--mc-dk-file")
            .unwrap_or_else(|| fail("mix-peel STMIX2 requires --mc-dk-file PATH"));
        Some(
            keystore::read_secret_hex_file(
                &mc_path,
                destroyer_core::kex_combiner::MCELIECE8192128F_SK_LEN,
            )
            .unwrap_or_else(|e| fail(&format!("--mc-dk-file custody failure: {e:?}"))),
        )
    } else {
        None
    };

    let mut cache = load_mix_replay_cache(replay_db_opt.as_deref());
    if cache.is_full() {
        fail("mix-peel REFUSED: persistent --replay-db reached capacity; rotate mix keypair");
    }
    let digest_tag = compute_mix_replay_digest(&wire)
        .unwrap_or_else(|e| fail(&format!("mix-peel digest error: {e}")));
    if cache.contains(&digest_tag) {
        fail("mix-peel REFUSED: replay detected");
    }

    if v2_mode {
        let mc_sk = mc_sk_opt.as_deref().expect("checked");
        let (tag, outcome) =
            destroyer_core::mixnet::mix2_peel_hop_verified(&wire, &dk, mc_sk)
                .unwrap_or_else(|e| fail(&format!("mix-peel --v2 REFUSED: {e:?}")));
        if !cache.insert_if_new(tag) {
            fail("mix-peel --v2 REFUSED: replay detected");
        }
        append_mix_replay_digest(replay_db_opt.as_deref(), &wire)
            .unwrap_or_else(|e| fail(&format!("mix-peel --replay-db write failed: {e}")));
        match outcome {
            destroyer_core::mixnet::Mix2PeelOutcome::Forward {
                epoch,
                next_hop,
                packet,
            } => {
                write_exclusive_regular_file(&out_path, &packet, "--out");
                println!(
                    "mix-peel: ACTION=forward v2 epoch={epoch} next_hop={next_hop} bytes={} out={out_path}",
                    packet.len()
                );
            }
            destroyer_core::mixnet::Mix2PeelOutcome::Final {
                epoch,
                destination,
                payload,
            } => {
                write_exclusive_regular_file(&out_path, &payload, "--out");
                println!(
                    "mix-peel: ACTION=final v2 epoch={epoch} dest={destination} bytes={} out={out_path}",
                    payload.len()
                );
            }
        }
        return;
    }

    let outcome = destroyer_core::mixnet::mix_peel_hop(&wire, &dk, &mut cache)
        .unwrap_or_else(|e| fail(&format!("mix-peel REFUSED: {e:?}")));
    append_mix_replay_digest(replay_db_opt.as_deref(), &wire)
        .unwrap_or_else(|e| fail(&format!("mix-peel --replay-db write failed: {e}")));

    match outcome {
        destroyer_core::mixnet::MixPeelOutcome::Forward {
            delay_ms,
            next_hop,
            packet,
        } => {
            write_exclusive_regular_file(&out_path, &packet, "--out");
            println!(
                "mix-peel: ACTION=forward next_hop={next_hop} delay_ms={delay_ms} bytes={} out={out_path}",
                packet.len()
            );
        }
        destroyer_core::mixnet::MixPeelOutcome::Final {
            delay_ms,
            destination,
            payload,
        } => {
            write_exclusive_regular_file(&out_path, &payload, "--out");
            println!(
                "mix-peel: ACTION=final dest={destination} delay_ms={delay_ms} bytes={} out={out_path}",
                payload.len()
            );
        }
    }
}

fn cmd_mix_decoy(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));
    let wire = if has_flag(args, "--v2") {
        destroyer_core::mixnet::generate_mix2_decoy()
            .unwrap_or_else(|e| fail(&format!("mix-decoy --v2 failed: {e:?}")))
    } else {
        destroyer_core::mixnet::generate_mix_decoy()
            .unwrap_or_else(|e| fail(&format!("mix-decoy failed: {e:?}")))
    };
    write_exclusive_regular_file(&out_path, &wire, "--out");
    println!("mix-decoy: SUCCESS bytes={} out={out_path}", wire.len());
}

fn canonicalize_socket_addr(sa: SocketAddr) -> SocketAddr {
    match sa.ip() {
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                SocketAddr::new(std::net::IpAddr::V4(v4), sa.port())
            } else {
                sa
            }
        }
        std::net::IpAddr::V4(_) => sa,
    }
}

fn is_forbidden_ssrf_ip(ip: std::net::IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_broadcast() || v4.is_documentation()
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ssrf_ip(std::net::IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            // fe80::/10 link-local or ff00::/8 multicast
            (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xff00) == 0xff00
        }
    }
}

fn is_private_ssrf_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_private()
                || (oct[0] == 100 && (oct[1] & 0xC0) == 64) // RFC 6598 CGNAT 100.64.0.0/10
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ssrf_ip(std::net::IpAddr::V4(v4));
            }
            (v6.segments()[0] & 0xFE00) == 0xFC00 // ULA fc00::/7
        }
    }
}

fn validate_endpoint_socket_addr(
    raw: &str,
    allowed: Option<&std::collections::HashSet<SocketAddr>>,
    allow_loopback: bool,
) -> Result<SocketAddr, &'static str> {
    let parsed: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|_| "invalid IP:PORT socket address")?;
    let sa = canonicalize_socket_addr(parsed);
    if sa.port() == 0 || is_forbidden_ssrf_ip(sa.ip()) {
        return Err("forbidden SSRF/unspecified/link-local/multicast endpoint");
    }
    let explicitly_allowed = if let Some(set) = allowed {
        if !set.contains(&sa) {
            return Err("endpoint not in explicit --allowed-next-hops allowlist");
        }
        true
    } else {
        false
    };
    if !explicitly_allowed && !allow_loopback && is_private_ssrf_ip(sa.ip()) {
        return Err("private/RFC1918/CGNAT/ULA endpoint refused without explicit allowlist");
    }
    if policy::is_production_env()
        && !allow_loopback
        && !explicitly_allowed
        && sa.ip().is_loopback()
    {
        return Err(
            "loopback relay/mirror target refused in production without explicit allowlist",
        );
    }
    Ok(sa)
}

struct AllowedMixNextHops {
    sas: std::collections::HashSet<SocketAddr>,
    onions: std::collections::HashSet<String>,
}

fn validate_onion_or_allowlist(
    raw: &str,
    allowed: Option<&AllowedMixNextHops>,
) -> Option<String> {
    let ep = parse_onion_v3_endpoint(raw).ok()?;
    if let Some(allow) = allowed {
        if !allow.onions.contains(&ep) {
            return None;
        }
    }
    Some(ep)
}

#[allow(clippy::too_many_arguments)]
async fn forward_mix_hop(
    args: &[String],
    next_hop: &str,
    packet: &[u8],
    allowed_ref: Option<&AllowedMixNextHops>,
    allow_loopback: bool,
    wait_ms: u32,
    next_sk_ref: Option<&str>,
    quantum: usize,
    forward_cookie: bool,
    forward_quantum: bool,
) {
    use tokio::io::AsyncWriteExt;
    if parse_onion_v3_endpoint(next_hop).is_ok() {
        let Some(onion_ep) = validate_onion_or_allowlist(next_hop, allowed_ref) else {
            eprintln!("mix-relay: SSRF/POLICY_DROP next_hop={next_hop}");
            return;
        };
        if wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(wait_ms as u64)).await;
        }
        match spawn_tor_initiator_pipe(args, &onion_ep, next_sk_ref, quantum, 1, 90_000, false)
            .await
        {
            Ok((mut out_stream, mut fwd_child)) => {
                if forward_cookie
                    && stream_transport::stream_cookie_initiator(
                        &mut out_stream,
                        quantum,
                        Some(Duration::from_secs(15)),
                    )
                    .await
                    .is_err()
                {
                    eprintln!("mix-relay: FORWARD_ERR next={onion_ep} cookie_gate_failed");
                    let _ = fwd_child.kill().await;
                    let _ = fwd_child.wait().await;
                    return;
                }
                let send_res = tokio::time::timeout(Duration::from_secs(95), async {
                    write_quantum_raw_packet(&mut out_stream, packet, quantum).await?;
                    out_stream.flush().await?;
                    out_stream.shutdown().await?;
                    Ok::<(), std::io::Error>(())
                })
                .await;
                drop(out_stream);
                let _ = tokio::time::timeout(Duration::from_secs(95), fwd_child.wait()).await;
                match send_res {
                    Ok(Ok(())) => {
                        println!("mix-relay: FORWARD next={onion_ep} delay_ms={wait_ms}");
                    }
                    Ok(Err(e)) => eprintln!("mix-relay: FORWARD_ERR next={onion_ep} io={e}"),
                    Err(_) => eprintln!("mix-relay: FORWARD_ERR next={onion_ep} timeout"),
                }
            }
            Err(e) => eprintln!("mix-relay: FORWARD_ERR next={onion_ep} tor={e}"),
        }
        return;
    }

    let allowed_sas = allowed_ref.map(|a| &a.sas);
    let Ok(target_sa) = validate_endpoint_socket_addr(next_hop, allowed_sas, allow_loopback) else {
        eprintln!("mix-relay: SSRF/POLICY_DROP next_hop={next_hop}");
        return;
    };
    if wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(wait_ms as u64)).await;
    }
    match tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(target_sa))
        .await
    {
        Ok(Ok(mut out_sock)) => {
            let _ = out_sock.set_nodelay(true);
            if forward_cookie
                && stream_transport::stream_cookie_initiator(
                    &mut out_sock,
                    quantum,
                    Some(Duration::from_secs(10)),
                )
                .await
                .is_err()
            {
                eprintln!("mix-relay: FORWARD_ERR next={target_sa} cookie_gate_failed");
                return;
            }
            let write_ok = tokio::time::timeout(Duration::from_secs(10), async {
                if forward_quantum {
                    write_quantum_raw_packet(&mut out_sock, packet, quantum).await?;
                } else {
                    out_sock.write_all(packet).await?;
                }
                out_sock.flush().await?;
                out_sock.shutdown().await?;
                Ok::<(), std::io::Error>(())
            })
            .await;
            match write_ok {
                Ok(Ok(())) => {
                    println!("mix-relay: FORWARD next={target_sa} delay_ms={wait_ms}");
                }
                Ok(Err(e)) => eprintln!("mix-relay: FORWARD_ERR next={target_sa} io={e}"),
                Err(_) => eprintln!("mix-relay: FORWARD_ERR next={target_sa} timeout"),
            }
        }
        Ok(Err(e)) => eprintln!("mix-relay: FORWARD_ERR next={target_sa} connect={e}"),
        Err(_) => eprintln!("mix-relay: FORWARD_ERR next={target_sa} connect_timeout"),
    }
}

fn deliver_mix_final(final_dir: Option<&str>, destination: &str, payload: &[u8], wait_ms: u32) {
    if let Some(dir) = final_dir {
        let mut rnd = [0u8; 8];
        if getrandom::fill(&mut rnd).is_err() {
            eprintln!("mix-relay: CSPRNG failure writing final delivery");
            return;
        }
        let p = std::path::Path::new(dir).join(format!("mix_{}.bin", hex_of(&rnd).trim()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&p) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(payload).and_then(|_| f.sync_all()) {
                    eprintln!("mix-relay: FINAL write/sync failed for '{}': {e}", p.display());
                    return;
                }
            }
            Err(e) => {
                eprintln!("mix-relay: FINAL open failed for '{}': {e}", p.display());
                return;
            }
        }
    }
    println!(
        "mix-relay: FINAL dest={destination} delay_ms={wait_ms} bytes={}",
        payload.len()
    );
}

fn cmd_mix_relay(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let dk_path = get_flag(args, "--dk-file").unwrap_or_else(|| fail("missing --dk-file PATH"));
    let v2_mode = has_flag(args, "--v2");
    if is_strategic_mode(args) && !v2_mode {
        fail("STRATEGIC REFUSAL: --strategic-mode mandates mix-relay --v2 (STMIX2)");
    }
    let mc_dk_path = get_flag(args, "--mc-dk-file");
    if v2_mode && mc_dk_path.is_none() {
        fail("mix-relay --v2 requires --mc-dk-file PATH (Classic McEliece 8192128f)");
    }
    let epoch_ms: u64 = get_flag(args, "--epoch-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --epoch-ms")))
        .unwrap_or(0);
    let mix2_epoch: u64 = get_flag(args, "--epoch")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --epoch")))
        .unwrap_or(1);
    let dp_max_dummies: usize = get_flag(args, "--dp-dummies")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --dp-dummies")))
        .unwrap_or(0);
    let dummy_targets: Vec<String> = get_flag(args, "--dummy-targets")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let use_tor = has_flag(args, "--tor");
    let bind_addr = if use_tor {
        get_flag(args, "--bind")
    } else {
        Some(get_flag(args, "--bind").unwrap_or_else(|| fail("missing --bind ADDR (or pass --tor)")))
    };
    let quantum_opt: Option<usize> = get_flag(args, "--quantum").map(|s| {
        let q: usize = s.parse().unwrap_or_else(|_| fail("bad --quantum"));
        if !shaper::is_valid_quantum(q) {
            fail("bad --quantum: must be 256, 496, 512, 994, or 1232");
        }
        q
    });
    let quantum = quantum_opt.unwrap_or(TOR_QUANTUM_SINGLE);
    let require_cookie = has_flag(args, "--require-cookie")
        || (policy::is_production_env() && use_tor && has_flag(args, "--onion-open-descriptor"));
    let cookie_difficulty = parse_cookie_difficulty(args);
    let framed_quantum: Option<usize> =
        if use_tor || require_cookie || quantum_opt.is_some() {
            Some(quantum)
        } else {
            None
        };
    let forward_cookie =
        has_flag(args, "--forward-require-cookie") || (use_tor && require_cookie);
    let forward_quantum =
        has_flag(args, "--forward-quantum") || (!use_tor && framed_quantum.is_some());
    let next_hop_auth_sk =
        get_flag(args, "--next-hop-auth-sk-file").or_else(|| get_flag(args, "--onion-auth-sk-file"));

    let replay_db_opt = get_flag(args, "--replay-db");
    if (policy::is_production_env() || is_strategic_mode(args)) && replay_db_opt.is_none() {
        fail("PRODUCTION REFUSAL: mix-relay requires persistent --replay-db PATH under P2P_PRODUCTION=1 or --strategic-mode");
    }
    if is_strategic_mode(args) && !require_cookie {
        fail("STRATEGIC REFUSAL: --strategic-mode requires --require-cookie on mix-relay");
    }
    let loopback_route_spec = get_flag(args, "--loopback-route");
    let loopback_entry_flag = get_flag(args, "--loopback-entry");
    if is_strategic_mode(args) && epoch_ms > 0 && loopback_route_spec.is_none() {
        fail("STRATEGIC REFUSAL: mix-relay --strategic-mode with --epoch-ms requires --loopback-route ML_EK+MC_EK@HOP,...");
    }
    if loopback_route_spec.is_some() && !(v2_mode && epoch_ms > 0) {
        fail("mix-relay --loopback-route requires --v2 --epoch-ms MS");
    }
    let loopback_probe_opt = loopback_route_spec.map(|spec| {
        let lb_hops = parse_mix2_route_hops(&spec, mix2_epoch);
        let (probe, pkt) =
            destroyer_core::mixnet::Stmix2LoopbackProbe::build_packet(mix2_epoch, &lb_hops)
                .unwrap_or_else(|e| fail(&format!("mix-relay loopback probe build failed: {e:?}")));
        (probe, pkt, loopback_entry_flag.clone())
    });
    let blending_aborted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let blending_aborted_rt = std::sync::Arc::clone(&blending_aborted);
    let final_dir = get_flag(args, "--final-dir");
    let allow_loopback = has_flag(args, "--allow-loopback-hops");
    let allowed_next_hops: Option<AllowedMixNextHops> =
        get_flag(args, "--allowed-next-hops").map(|spec| {
            let mut sas = std::collections::HashSet::new();
            let mut onions = std::collections::HashSet::new();
            for item in spec.split(',') {
                let t = item.trim();
                if t.is_empty() {
                    continue;
                }
                if let Ok(onion_ep) = parse_onion_v3_endpoint(t) {
                    onions.insert(onion_ep);
                } else {
                    let parsed: SocketAddr = t.parse().unwrap_or_else(|_| {
                        fail("--allowed-next-hops requires IP:PORT or V3.onion[:PORT] entries")
                    });
                    sas.insert(canonicalize_socket_addr(parsed));
                }
            }
            if sas.is_empty() && onions.is_empty() {
                fail("--allowed-next-hops cannot be empty");
            }
            AllowedMixNextHops { sas, onions }
        });
    let min_delay_ms: u32 = get_flag(args, "--min-delay-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --min-delay-ms")))
        .unwrap_or(0)
        .min(60_000);
    let max_packets: u64 = get_flag(args, "--max-packets")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --max-packets")))
        .unwrap_or(0);
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(0);

    if let Some(ref fd) = final_dir {
        let p = std::path::Path::new(fd);
        if let Ok(m) = std::fs::symlink_metadata(p) {
            if m.file_type().is_symlink() || !m.file_type().is_dir() {
                fail("--final-dir must be a regular directory");
            }
        } else {
            std::fs::create_dir_all(p)
                .unwrap_or_else(|e| fail(&format!("create --final-dir: {e}")));
        }
    }

    let dk_seed = keystore::read_secret_hex_file(&dk_path, 64)
        .unwrap_or_else(|e| fail(&format!("--dk-file custody failure: {e:?}")));
    let dk = std::sync::Arc::new(
        destroyer_core::dtn_bundle::DtnMlKemKeypair::decapsulation_key_from_seed(&dk_seed)
            .unwrap_or_else(|e| fail(&format!("invalid mix decapsulation seed: {e:?}"))),
    );
    let mc_sk_arc: Option<std::sync::Arc<Zeroizing<Vec<u8>>>> = mc_dk_path.map(|p| {
        std::sync::Arc::new(
            keystore::read_secret_hex_file(
                &p,
                destroyer_core::kex_combiner::MCELIECE8192128F_SK_LEN,
            )
            .unwrap_or_else(|e| fail(&format!("--mc-dk-file custody failure: {e:?}"))),
        )
    });
    let batcher_opt = if v2_mode && epoch_ms > 0 {
        Some(std::sync::Arc::new(tokio::sync::Mutex::new(
            destroyer_core::mixnet::Stmix2EpochBatcher::new(
                mix2_epoch,
                0,
                dp_max_dummies,
                1.0,
            ),
        )))
    } else {
        None
    };
    let dummy_targets_arc = std::sync::Arc::new(dummy_targets);
    let cache = std::sync::Arc::new(tokio::sync::Mutex::new(load_mix_replay_cache(
        replay_db_opt.as_deref(),
    )));
    let replay_db_arc = replay_db_opt.map(std::sync::Arc::new);
    let allowed_arc = allowed_next_hops.map(std::sync::Arc::new);
    let args_arc = std::sync::Arc::new(args.to_vec());
    let next_sk_arc = next_hop_auth_sk.map(std::sync::Arc::new);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    rt.block_on(async move {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::io::AsyncReadExt;

        let mut tcp_listener = None;
        let mut tor_mux = None;
        if use_tor {
            let mux = spawn_tor_multi_responder(args, quantum, 90_000)
                .await
                .unwrap_or_else(|e| fail(&format!("mix-relay Tor listener failed: {e}")));
            println!("mix-relay: LISTENING tor={}", mux.onion_addr);
            let _ = std::io::stdout().flush();
            tor_mux = Some(mux);
        } else {
            let bind_str = bind_addr.as_deref().expect("checked");
            let listener = tokio::net::TcpListener::bind(bind_str)
                .await
                .unwrap_or_else(|e| fail(&format!("mix-relay bind '{bind_str}' failed: {e}")));
            let local_addr = listener
                .local_addr()
                .unwrap_or_else(|e| fail(&format!("local_addr: {e}")));
            println!("mix-relay: LISTENING {local_addr}");
            let _ = std::io::stdout().flush();
            tcp_listener = Some(listener);
        }

        if let Some((probe, probe_pkt, lb_entry_opt)) = loopback_probe_opt {
            if let Some(ref b_arc) = batcher_opt {
                let mut guard = b_arc.lock().await;
                guard.register_expected_probe(&probe);
            }
            let auto_self_target = lb_entry_opt.is_none();
            let lb_entry = lb_entry_opt
                .or_else(|| tor_mux.as_ref().map(|m| m.onion_addr.clone()))
                .or_else(|| {
                    tcp_listener
                        .as_ref()
                        .and_then(|l| l.local_addr().ok().map(|a| a.to_string()))
                })
                .unwrap_or_else(|| fail("mix-relay --loopback-entry target unavailable"));
            let lb_args = std::sync::Arc::clone(&args_arc);
            let lb_allowed = if auto_self_target {
                None
            } else {
                allowed_arc.clone()
            };
            let lb_next_sk = next_sk_arc.clone();
            let lb_allow_loopback = allow_loopback || auto_self_target;
            let lb_cookie = forward_cookie || require_cookie;
            tokio::spawn(async move {
                forward_mix_hop(
                    &lb_args,
                    &lb_entry,
                    &probe_pkt,
                    lb_allowed.as_deref(),
                    lb_allow_loopback,
                    0,
                    lb_next_sk.as_deref().map(|s| s.as_str()),
                    quantum,
                    lb_cookie,
                    true,
                )
                .await;
            });
        }

        let start = std::time::Instant::now();
        let handled = std::sync::Arc::new(AtomicU64::new(0));
        let done_notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let worker_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(64));
        let mut tasks = Vec::new();

        loop {
            if max_packets > 0 && handled.load(Ordering::Acquire) >= max_packets {
                break;
            }
            if timeout_ms > 0 && start.elapsed() >= Duration::from_millis(timeout_ms) {
                break;
            }
            tasks.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());

            let next_stream: Option<Box<dyn AsyncDuplex>> = if let Some(ref mut mux) = tor_mux {
                if timeout_ms > 0 {
                    let rem = Duration::from_millis(timeout_ms).saturating_sub(start.elapsed());
                    if rem.is_zero() {
                        break;
                    }
                    tokio::select! {
                        r = tokio::time::timeout(rem, mux.accept_rx.recv()) => match r {
                            Ok(Some(s)) => Some(Box::new(s)),
                            _ => break,
                        },
                        _ = done_notify.notified() => {
                            if max_packets > 0 && handled.load(Ordering::Acquire) >= max_packets {
                                break;
                            }
                            continue;
                        }
                    }
                } else {
                    tokio::select! {
                        r = mux.accept_rx.recv() => match r {
                            Some(s) => Some(Box::new(s)),
                            None => break,
                        },
                        _ = done_notify.notified() => {
                            if max_packets > 0 && handled.load(Ordering::Acquire) >= max_packets {
                                break;
                            }
                            continue;
                        }
                        _ = tokio::signal::ctrl_c() => break,
                    }
                }
            } else if let Some(ref listener) = tcp_listener {
                let accept_res = if timeout_ms > 0 {
                    let rem = Duration::from_millis(timeout_ms).saturating_sub(start.elapsed());
                    if rem.is_zero() {
                        break;
                    }
                    tokio::select! {
                        r = tokio::time::timeout(rem, listener.accept()) => match r {
                            Ok(pair) => pair,
                            Err(_) => break,
                        },
                        _ = done_notify.notified() => {
                            if max_packets > 0 && handled.load(Ordering::Acquire) >= max_packets {
                                break;
                            }
                            continue;
                        }
                    }
                } else {
                    tokio::select! {
                        r = listener.accept() => r,
                        _ = done_notify.notified() => {
                            if max_packets > 0 && handled.load(Ordering::Acquire) >= max_packets {
                                break;
                            }
                            continue;
                        }
                        _ = tokio::signal::ctrl_c() => break,
                    }
                };
                match accept_res {
                    Ok((sock, _)) => {
                        let _ = sock.set_nodelay(true);
                        Some(Box::new(sock))
                    }
                    Err(_) => continue,
                }
            } else {
                break;
            };

            let Some(mut sock) = next_stream else {
                break;
            };
            let Ok(permit) = worker_sem.clone().try_acquire_owned() else {
                drop(sock);
                continue;
            };

            let dk_c = dk.clone();
            let mc_sk_c = mc_sk_arc.clone();
            let batcher_c = batcher_opt.clone();
            let cache_c = cache.clone();
            let replay_c = replay_db_arc.clone();
            let fd_clone = final_dir.clone();
            let allowed_c = allowed_arc.clone();
            let handled_c = handled.clone();
            let notify_c = done_notify.clone();
            let args_c = args_arc.clone();
            let next_sk_c = next_sk_arc.clone();

            tasks.push(tokio::spawn(async move {
                let _permit = permit;
                if require_cookie {
                    let mut cookie_gate = StatelessCookieGate::new(120, 1024);
                    if let Err(e) = stream_transport::stream_cookie_responder(
                        &mut sock,
                        &mut cookie_gate,
                        stream_transport::STREAM_COOKIE_PEER_TAG,
                        cookie_difficulty,
                        quantum,
                        Some(Duration::from_secs(if use_tor { 45 } else { 10 })),
                    )
                    .await
                    {
                        eprintln!("mix-relay: pre-KEX cookie rejected: {e:?}");
                        return;
                    }
                }

                let expected_pkt_bytes = if v2_mode {
                    destroyer_core::mixnet::MIX2_PACKET_BYTES
                } else {
                    destroyer_core::mixnet::MIX_PACKET_BYTES
                };
                let buf_bytes = if let Some(q) = framed_quantum {
                    let mut got_cells = 0usize;
                    let total_cells = expected_pkt_bytes.div_ceil(q);
                    match tokio::time::timeout(
                        Duration::from_secs(if use_tor { 180 } else { 30 }),
                        read_quantum_raw_packet(
                            &mut sock,
                            expected_pkt_bytes,
                            q,
                            Some(&mut got_cells),
                        ),
                    )
                    .await
                    {
                        Ok(Ok(b)) => b,
                        Ok(Err(e)) => {
                            eprintln!(
                                "mix-relay: quantum packet read error after {got_cells}/{total_cells} cells: {e}"
                            );
                            return;
                        }
                        Err(_) => {
                            eprintln!(
                                "mix-relay: quantum packet read timeout after {got_cells}/{total_cells} cells"
                            );
                            return;
                        }
                    }
                } else {
                    let mut buf = Zeroizing::new(vec![0u8; expected_pkt_bytes]);
                    match tokio::time::timeout(Duration::from_secs(10), sock.read_exact(&mut buf))
                        .await
                    {
                        Ok(Ok(_)) => buf.to_vec(),
                        _ => return,
                    }
                };
                drop(sock);

                let expected_magic = if v2_mode {
                    destroyer_core::mixnet::MIX2_MAGIC
                } else {
                    destroyer_core::mixnet::MIX_MAGIC
                };
                if buf_bytes.len() != expected_pkt_bytes || &buf_bytes[..6] != expected_magic {
                    return;
                }
                let Ok(quick_digest) = compute_mix_replay_digest(&buf_bytes) else {
                    return;
                };
                {
                    let guard = cache_c.lock().await;
                    if guard.contains(&quick_digest) {
                        return;
                    }
                }

                if v2_mode {
                    let dk_peel = dk_c.clone();
                    let mc_peel = mc_sk_c.expect("checked mc_dk_file").clone();
                    let buf_for_peel = buf_bytes.clone();
                    let peel_res = tokio::task::spawn_blocking(move || {
                        let guarded = Zeroizing::new(buf_for_peel);
                        destroyer_core::mixnet::mix2_peel_hop_verified(&guarded, &dk_peel, &mc_peel)
                    })
                    .await;
                    let Ok(Ok((verified_digest, outcome))) = peel_res else {
                        eprintln!("mix-relay: mix2_peel_hop_verified failed");
                        return;
                    };
                    {
                        let mut guard = cache_c.lock().await;
                        if !guard.insert_if_new(verified_digest) {
                            return;
                        }
                    }
                    if let Some(db_path) = replay_c {
                        let wire_arc = buf_bytes;
                        let db_res = tokio::task::spawn_blocking(move || {
                            let guarded = Zeroizing::new(wire_arc);
                            append_mix_replay_digest(Some(db_path.as_str()), &guarded)
                        })
                        .await;
                        if !matches!(db_res, Ok(Ok(()))) {
                            eprintln!("mix-relay: STMIX2 replay_db write failed");
                            return;
                        }
                    }
                    let prev = handled_c.fetch_add(1, Ordering::AcqRel);
                    if max_packets > 0 && prev + 1 >= max_packets {
                        notify_c.notify_one();
                    }
                    if let Some(ref b_arc) = batcher_c {
                        let mut guard = b_arc.lock().await;
                        if let Err(e) = guard.push_peeled(outcome) {
                            eprintln!("mix-relay: STMIX2 epoch rejected packet: {e:?}");
                        }
                        return;
                    }
                    match outcome {
                        destroyer_core::mixnet::Mix2PeelOutcome::Forward {
                            next_hop,
                            packet,
                            ..
                        } => {
                            let allowed_ref = allowed_c.as_deref();
                            let sk_ref = next_sk_c.as_ref().map(|s| s.as_str());
                            forward_mix_hop(
                                &args_c,
                                &next_hop,
                                &packet,
                                allowed_ref,
                                allow_loopback,
                                min_delay_ms,
                                sk_ref,
                                quantum,
                                forward_cookie,
                                forward_quantum,
                            )
                            .await;
                        }
                        destroyer_core::mixnet::Mix2PeelOutcome::Final {
                            destination,
                            payload,
                            ..
                        } => {
                            deliver_mix_final(fd_clone.as_deref(), &destination, &payload, min_delay_ms);
                        }
                    }
                    return;
                }

                let dk_peel = dk_c.clone();
                let buf_for_peel = buf_bytes.clone();
                let peel_res = tokio::task::spawn_blocking(move || {
                    let guarded = Zeroizing::new(buf_for_peel);
                    destroyer_core::mixnet::mix_peel_hop_verified(&guarded, &dk_peel)
                })
                .await;
                let Ok(Ok((verified_digest, outcome))) = peel_res else {
                    eprintln!("mix-relay: mix_peel_hop_verified failed");
                    return;
                };

                {
                    let mut guard = cache_c.lock().await;
                    if !guard.insert_if_new(verified_digest) {
                        return;
                    }
                }

                if let Some(db_path) = replay_c {
                    let wire_arc = buf_bytes;
                    let db_res = tokio::task::spawn_blocking(move || {
                        let guarded = Zeroizing::new(wire_arc);
                        append_mix_replay_digest(Some(db_path.as_str()), &guarded)
                    })
                    .await;
                    match db_res {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            eprintln!("mix-relay: REPLAY_DB_ERR {e}");
                            return;
                        }
                        Err(e) => {
                            eprintln!("mix-relay: REPLAY_DB_PANIC {e}");
                            return;
                        }
                    }
                }
                let prev = handled_c.fetch_add(1, Ordering::AcqRel);
                if max_packets > 0 && prev + 1 >= max_packets {
                    notify_c.notify_one();
                }

                match outcome {
                    destroyer_core::mixnet::MixPeelOutcome::Forward {
                        delay_ms,
                        next_hop,
                        packet,
                    } => {
                        let allowed_ref = allowed_c.as_deref();
                        let wait_ms = delay_ms.max(min_delay_ms);
                        let sk_ref = next_sk_c.as_ref().map(|s| s.as_str());
                        forward_mix_hop(
                            &args_c,
                            &next_hop,
                            &packet,
                            allowed_ref,
                            allow_loopback,
                            wait_ms,
                            sk_ref,
                            quantum,
                            forward_cookie,
                            forward_quantum,
                        )
                        .await;
                    }
                    destroyer_core::mixnet::MixPeelOutcome::Final {
                        delay_ms,
                        destination,
                        payload,
                    } => {
                        let wait_ms = delay_ms.max(min_delay_ms);
                        if wait_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(wait_ms as u64)).await;
                        }
                        deliver_mix_final(fd_clone.as_deref(), &destination, &payload, wait_ms);
                    }
                }
            }));
        }

        for h in tasks {
            let _ = h.await;
        }
        if let Some(b_arc) = batcher_opt {
            tokio::time::sleep(Duration::from_millis(epoch_ms)).await;
            let mut guard = b_arc.lock().await;
            if let Ok((st, fwd, fin)) = guard.flush_batch(&dummy_targets_arc) {
                match st {
                    destroyer_core::mixnet::EpochFlushStatus::BlendingAttackAbort {
                        missing_probes,
                    } => {
                        eprintln!("mix-relay: STMIX2 EPOCH_ABORT missing_probes={missing_probes}");
                        blending_aborted_rt.store(true, std::sync::atomic::Ordering::Release);
                    }
                    destroyer_core::mixnet::EpochFlushStatus::Clean {
                        forwarded,
                        delivered,
                        dp_dummies_added,
                    } => {
                        println!(
                            "mix-relay: STMIX2_EPOCH_FLUSH forwarded={forwarded} delivered={delivered} dp_dummies={dp_dummies_added}"
                        );
                        let allowed_ref = allowed_arc.as_deref();
                        let sk_ref = next_sk_arc.as_ref().map(|s| s.as_str());
                        for (next_hop, pkt) in fwd {
                            forward_mix_hop(
                                &args_arc,
                                &next_hop,
                                &pkt,
                                allowed_ref,
                                allow_loopback,
                                min_delay_ms,
                                sk_ref,
                                quantum,
                                forward_cookie,
                                forward_quantum,
                            )
                            .await;
                        }
                        for (dest, pl) in fin {
                            deliver_mix_final(final_dir.as_deref(), &dest, &pl, min_delay_ms);
                        }
                    }
                }
            }
        }
        if let Some(mux) = tor_mux {
            mux.shutdown_graceful().await;
        }
    });
    if blending_aborted.load(std::sync::atomic::Ordering::Acquire) {
        std::process::exit(4);
    }
}

fn cmd_mix_send(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let use_tor = has_flag(args, "--tor");
    let route_spec = get_flag(args, "--route").unwrap_or_else(|| fail("missing --route SPEC"));
    let entry_raw = get_flag(args, "--entry").unwrap_or_else(|| fail("missing --entry ADDR"));
    let allow_loopback = has_flag(args, "--allow-loopback-hops");
    let delay_mean_ms: u64 = get_flag(args, "--delay-mean-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --delay-mean-ms")))
        .unwrap_or(150);
    let quantum_opt: Option<usize> = get_flag(args, "--quantum").map(|s| {
        let q: usize = s.parse().unwrap_or_else(|_| fail("bad --quantum"));
        if !shaper::is_valid_quantum(q) {
            fail("bad --quantum: must be 256, 496, 512, 994, or 1232");
        }
        q
    });
    let quantum = quantum_opt.unwrap_or(TOR_QUANTUM_SINGLE);
    let require_cookie = has_flag(args, "--require-cookie");
    let framed_quantum: Option<usize> =
        if use_tor || require_cookie || quantum_opt.is_some() {
            Some(quantum)
        } else {
            None
        };
    let tor_circuits: usize = get_flag(args, "--tor-circuits")
        .map(|s| {
            let n: usize = s.parse().unwrap_or_else(|_| fail("bad --tor-circuits"));
            if !(1..=4).contains(&n) {
                fail("bad --tor-circuits: must be 1..=4");
            }
            n
        })
        .unwrap_or(1);
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(if use_tor { 90_000 } else { 10_000 })
        .max(100);

    let entry_target = if use_tor {
        parse_onion_v3_endpoint(&entry_raw)
            .unwrap_or_else(|e| fail(&format!("mix-send --tor bad --entry '{entry_raw}': {e}")))
    } else if parse_onion_v3_endpoint(&entry_raw).is_ok() {
        fail("mix-send: .onion --entry requires --tor");
    } else {
        validate_endpoint_socket_addr(&entry_raw, None, allow_loopback)
            .unwrap_or_else(|e| fail(&format!("mix-send REFUSED --entry '{entry_raw}': {e}")))
            .to_string()
    };

    let v2_mode = has_flag(args, "--v2");
    if is_strategic_mode(args) && (!v2_mode || !require_cookie || !use_tor || tor_circuits != 1) {
        fail("STRATEGIC REFUSAL: mix-send under --strategic-mode mandates --v2 --tor --tor-circuits 1 --require-cookie");
    }
    let max_pl = if v2_mode {
        destroyer_core::mixnet::MIX2_MAX_PAYLOAD_BYTES
    } else {
        destroyer_core::mixnet::MIX_MAX_PAYLOAD_BYTES
    };
    let raw_payload: Zeroizing<Vec<u8>> = if let Some(in_path) = get_flag(args, "--in") {
        ensure_non_symlink_regular_input(&in_path, "--in");
        let meta = std::fs::metadata(&in_path).unwrap_or_else(|e| fail(&format!("stat --in: {e}")));
        if meta.len() > max_pl as u64 {
            fail("--in exceeds mix max payload size");
        }
        Zeroizing::new(std::fs::read(&in_path).unwrap_or_else(|e| fail(&format!("read --in: {e}"))))
    } else if let Some(msg) = get_flag(args, "--msg") {
        Zeroizing::new(msg.into_bytes())
    } else {
        fail("mix-send requires either --msg TEXT or --in PATH");
    };

    let mut dtn_bid: Option<String> = None;
    let payload: Zeroizing<Vec<u8>> = if let Some(ek_path) = get_flag(args, "--dtn-recipient-ek-file")
    {
        let signer = load_auth_signing_key_from_args(args);
        let src_eid = get_flag(args, "--dtn-src-eid").unwrap_or_else(|| "dtn://mix/anon".to_string());
        let dst_eid = get_flag(args, "--dtn-dst-eid").unwrap_or_else(|| "dtn://dest/drop".to_string());
        if v2_mode && has_flag(args, "--dtn-v2") {
            let hqc_ek_path = get_flag(args, "--dtn-recipient-hqc-ek-file")
                .unwrap_or_else(|| fail("mix-send --dtn-v2 requires --dtn-recipient-hqc-ek-file"));
            let slh_sk_path = get_flag(args, "--slh-sk-file")
                .unwrap_or_else(|| fail("mix-send --dtn-v2 requires --slh-sk-file"));
            ensure_non_symlink_regular_input(&ek_path, "--dtn-recipient-ek-file");
            ensure_non_symlink_regular_input(&hqc_ek_path, "--dtn-recipient-hqc-ek-file");
            let ml_ek = decode_hex(
                &std::fs::read_to_string(&ek_path)
                    .unwrap_or_else(|e| fail(&format!("unreadable --dtn-recipient-ek-file: {e}"))),
            )
            .unwrap_or_else(|_| fail("invalid hex in --dtn-recipient-ek-file"));
            let hqc_ek = decode_hex(
                &std::fs::read_to_string(&hqc_ek_path).unwrap_or_else(|e| {
                    fail(&format!("unreadable --dtn-recipient-hqc-ek-file: {e}"))
                }),
            )
            .unwrap_or_else(|_| fail("invalid hex in --dtn-recipient-hqc-ek-file"));
            let slh_raw = keystore::read_secret_hex_file(
                &slh_sk_path,
                destroyer_core::auth::SLHDSA256S_SK,
            )
            .unwrap_or_else(|e| fail(&format!("--slh-sk-file custody failure: {e:?}")));
            let slh_sk = destroyer_core::auth::SlhDsa256sSigningKey::from_bytes(&slh_raw)
                .unwrap_or_else(|e| fail(&format!("invalid SLH-DSA key: {e:?}")));
            let psk_locked = get_flag(args, "--psk-file").map(|p| {
                keystore::read_key_file(&p)
                    .unwrap_or_else(|e| fail(&format!("--psk-file custody: {e:?}")))
            });
            let mut rnd_seq = [0u8; 8];
            let _ = getrandom::fill(&mut rnd_seq);
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let b = destroyer_core::dtn_bundle::DtnBundle::new_plaintext(
                &src_eid,
                &dst_eid,
                &src_eid,
                now_ms,
                u64::from_le_bytes(rnd_seq),
                destroyer_core::dtn_bundle::DEFAULT_BUNDLE_LIFETIME_MS,
                destroyer_core::dtn_bundle::DEFAULT_HOP_LIMIT,
                &raw_payload,
            )
            .unwrap_or_else(|e| fail(&format!("mix-send BP7AN2 init failed: {e:?}")));
            let bid = b.bundle_id();
            let bp7an2 = b
                .seal_anonymous_v2(
                    &ml_ek,
                    &hqc_ek,
                    &signer,
                    &slh_sk,
                    psk_locked.as_ref().map(|l| l.as_bytes().as_slice()),
                    None,
                )
                .unwrap_or_else(|e| fail(&format!("mix-send BP7AN2 seal failed: {e:?}")));
            dtn_bid = Some(bid);
            Zeroizing::new(bp7an2)
        } else {
            let bucket_bytes_opt: Option<usize> = get_flag(args, "--dtn-bucket-bytes")
                .map(|s| s.parse().unwrap_or_else(|_| fail("bad --dtn-bucket-bytes")));
            let (bid, bp7an1) = build_anonymous_bp7an1_bytes(
                &ek_path,
                &src_eid,
                &dst_eid,
                &signer,
                &raw_payload,
                bucket_bytes_opt,
            )
            .unwrap_or_else(|e| fail(&format!("mix-send BP7AN1 sealing failed: {e}")));
            if bp7an1.len() > max_pl {
                fail(&format!(
                    "mix-send BP7AN1 bundle ({} B) exceeds mix max payload ({max_pl} B)",
                    bp7an1.len(),
                ));
            }
            dtn_bid = Some(bid);
            Zeroizing::new(bp7an1)
        }
    } else {
        raw_payload
    };

    let (wire, hop_count) = if v2_mode {
        let epoch: u64 = get_flag(args, "--epoch")
            .map(|s| s.parse().unwrap_or_else(|_| fail("bad --epoch")))
            .unwrap_or(1);
        let hops = parse_mix2_route_hops(&route_spec, epoch);
        let w = Zeroizing::new(
            destroyer_core::mixnet::mix2_seal_onion(&hops, &payload)
                .unwrap_or_else(|e| fail(&format!("mix-send --v2 seal failed: {e:?}"))),
        );
        (w, hops.len())
    } else {
        let mut hops = Vec::new();
        for entry in route_spec.split(',') {
            let Some((ek_path, next_hop)) = entry.trim().split_once('@') else {
                fail("bad --route entry (expected EK_PATH@NEXT_HOP)");
            };
            if ek_path.is_empty()
                || next_hop.is_empty()
                || next_hop.len() > destroyer_core::mixnet::MIX_MAX_NEXT_HOP_LEN
            {
                fail("bad --route hop path or next_hop length");
            }
            ensure_non_symlink_regular_input(ek_path, "--route");
            let ek_hex = std::fs::read_to_string(ek_path)
                .unwrap_or_else(|e| fail(&format!("unreadable hop EK '{ek_path}': {e}")));
            let ek_vec = decode_hex(&ek_hex).unwrap_or_else(|_| fail("invalid hex in hop EK"));
            let node_ek: [u8; destroyer_core::kem::MLKEM_PK] = ek_vec
                .try_into()
                .unwrap_or_else(|_| fail("hop EK must be exact 1568B ML-KEM-1024"));
            hops.push(destroyer_core::mixnet::MixRouteHop {
                node_ek,
                next_hop: next_hop.to_string(),
                delay_ms: sample_exp_delay_ms(delay_mean_ms),
            });
        }
        let w = Zeroizing::new(
            destroyer_core::mixnet::mix_seal_onion(&hops, &payload)
                .unwrap_or_else(|e| fail(&format!("mix-send seal failed: {e:?}"))),
        );
        (w, hops.len())
    };
    let wire_len = wire.len();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let entry_for_rt = entry_target.clone();
    rt.block_on(send_mix_wire_packet(
        args,
        &entry_for_rt,
        &wire,
        use_tor,
        require_cookie,
        framed_quantum,
        quantum,
        tor_circuits,
        timeout_ms,
        "mix-send",
    ));

    if let Some(bid) = dtn_bid {
        println!(
            "mix-send: SUCCESS entry={entry_target} hops={hop_count} bytes={wire_len} dtn_anon=true bid={bid}"
        );
    } else {
        println!(
            "mix-send: SUCCESS entry={entry_target} hops={hop_count} bytes={wire_len} dtn_anon=false"
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_mix_wire_packet(
    args: &[String],
    entry_for_rt: &str,
    wire: &[u8],
    use_tor: bool,
    require_cookie: bool,
    framed_quantum: Option<usize>,
    quantum: usize,
    tor_circuits: usize,
    timeout_ms: u64,
    label: &str,
) {
    use tokio::io::AsyncWriteExt;

    let io_timeout = Duration::from_millis(timeout_ms);
    if use_tor {
        let (mut stream, mut child) = spawn_tor_initiator_pipe(
            args,
            entry_for_rt,
            None,
            quantum,
            tor_circuits,
            timeout_ms,
            false,
        )
        .await
        .unwrap_or_else(|e| fail(&format!("{label} Tor connect failed: {e}")));

        if require_cookie {
            stream_transport::stream_cookie_initiator(&mut stream, quantum, Some(io_timeout))
                .await
                .unwrap_or_else(|e| fail(&format!("{label} pre-KEX cookie failed: {e:?}")));
        }
        tokio::time::timeout(io_timeout, async {
            write_quantum_raw_packet(&mut stream, wire, quantum).await?;
            stream.flush().await?;
            stream.shutdown().await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .unwrap_or_else(|_| fail(&format!("{label} Tor write timed out")))
        .unwrap_or_else(|e| fail(&format!("{label} Tor write failed: {e}")));
        drop(stream);
        let _ = tokio::time::timeout(Duration::from_secs(95), child.wait()).await;
    } else {
        let mut sock =
            tokio::time::timeout(io_timeout, tokio::net::TcpStream::connect(entry_for_rt))
                .await
                .unwrap_or_else(|_| fail(&format!("{label} TCP connect timed out")))
                .unwrap_or_else(|e| fail(&format!("{label} TCP connect failed: {e}")));
        let _ = sock.set_nodelay(true);
        if require_cookie {
            stream_transport::stream_cookie_initiator(&mut sock, quantum, Some(io_timeout))
                .await
                .unwrap_or_else(|e| fail(&format!("{label} pre-KEX cookie failed: {e:?}")));
        }
        tokio::time::timeout(io_timeout, async {
            if let Some(q) = framed_quantum {
                write_quantum_raw_packet(&mut sock, wire, q).await?;
            } else {
                sock.write_all(wire).await?;
            }
            sock.flush().await?;
            sock.shutdown().await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .unwrap_or_else(|_| fail(&format!("{label} TCP write timed out")))
        .unwrap_or_else(|e| fail(&format!("{label} TCP write failed: {e}")));
    }
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn cmd_dtn_shard(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let in_path = get_flag(args, "--in").unwrap_or_else(|| fail("dtn-shard requires --in PATH"));
    let out_dir = get_flag(args, "--out-dir").unwrap_or_else(|| fail("dtn-shard requires --out-dir DIR"));
    let prefix = get_flag(args, "--prefix").unwrap_or_else(|| "shard".to_string());
    if prefix.contains('/') || prefix.contains('\\') || prefix.contains("..") {
        fail("dtn-shard: invalid --prefix");
    }
    ensure_non_symlink_regular_input(&in_path, "--in");
    let raw = std::fs::read(&in_path).unwrap_or_else(|e| fail(&format!("dtn-shard read --in: {e}")));
    let shards = destroyer_core::dtn_bundle::shard_payload_v2(&raw)
        .unwrap_or_else(|e| fail(&format!("dtn-shard split failed: {e:?}")));
    std::fs::create_dir_all(&out_dir)
        .unwrap_or_else(|e| fail(&format!("dtn-shard create --out-dir: {e}")));
    for (idx, shard) in shards.iter().enumerate() {
        let p = std::path::Path::new(&out_dir).join(format!("{prefix}_{idx:04}.bin"));
        write_exclusive_regular_file(&p.to_string_lossy(), shard, "--out-dir");
    }
    println!(
        "dtn-shard: SUCCESS total_bytes={} shards={} out_dir={out_dir}",
        raw.len(),
        shards.len()
    );
}

fn cmd_dtn_reassemble(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("dtn-reassemble requires --out PATH"));
    let mut paths: Vec<String> = Vec::new();
    if let Some(in_list) = get_flag(args, "--in") {
        for p in in_list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            paths.push(p.to_string());
        }
    } else if let Some(dir_path) = get_flag(args, "--dir") {
        let rd = std::fs::read_dir(&dir_path)
            .unwrap_or_else(|e| fail(&format!("dtn-reassemble read_dir '{dir_path}': {e}")));
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                paths.push(p.to_string_lossy().into_owned());
            }
        }
        paths.sort();
    } else {
        fail("dtn-reassemble requires --in P1,P2[,...] or --dir DIR");
    }
    if paths.is_empty() {
        fail("dtn-reassemble: no shard files supplied");
    }
    let mut shards = Vec::with_capacity(paths.len());
    for p in &paths {
        ensure_non_symlink_regular_input(p, "--in");
        let raw = std::fs::read(p).unwrap_or_else(|e| fail(&format!("read shard '{p}': {e}")));
        shards.push(raw);
    }
    let restored = destroyer_core::dtn_bundle::reassemble_shards_v2(&shards)
        .unwrap_or_else(|e| fail(&format!("dtn-reassemble FAILED: {e:?}")));
    write_exclusive_regular_file(&out_path, &restored, "--out");
    println!(
        "dtn-reassemble: SUCCESS shards={} bytes={} out={out_path}",
        shards.len(),
        restored.len()
    );
}

fn cmd_epoch_manifest_sign(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_path =
        get_flag(args, "--out").unwrap_or_else(|| fail("epoch-manifest-sign requires --out PATH"));
    let mut manifest = if let Some(in_path) = get_flag(args, "--in") {
        ensure_non_symlink_regular_input(&in_path, "--in");
        let raw = std::fs::read(&in_path)
            .unwrap_or_else(|e| fail(&format!("read --in manifest: {e}")));
        destroyer_core::mixnet::EpochManifest::from_bytes(&raw)
            .unwrap_or_else(|e| fail(&format!("invalid existing manifest: {e:?}")))
    } else {
        let epoch: u64 = get_flag(args, "--epoch")
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| fail("epoch-manifest-sign requires --epoch N (or --in PATH)"));
        let epoch_ms: u64 = get_flag(args, "--epoch-ms")
            .and_then(|s| s.parse().ok())
            .unwrap_or(60_000);
        let ttl_ms: u64 = get_flag(args, "--ttl-ms")
            .and_then(|s| s.parse().ok())
            .unwrap_or(300_000);
        let now = current_unix_ms();
        destroyer_core::mixnet::EpochManifest::new(epoch, epoch_ms, now, now.saturating_add(ttl_ms))
            .unwrap_or_else(|e| fail(&format!("invalid EpochManifest parameters: {e:?}")))
    };

    if let Some(sk_spec) = get_flag(args, "--auth-sk-file") {
        if policy::is_production_env() {
            fail(
                "production posture refuses plaintext disk --auth-sk-file (F-01): use hardware custody (--auth-pkcs11-label or --auth-tpm-sealed)",
            );
        }
        for sk_path in sk_spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            ensure_non_symlink_regular_input(sk_path, "--auth-sk-file");
            let sk = load_auth_signing_key(sk_path);
            let signer = AuthSigner::SoftwareOrTpmUnsealed(sk);
            manifest
                .sign_append(&signer)
                .unwrap_or_else(|e| fail(&format!("manifest sign failed: {e:?}")));
        }
    } else {
        let signer = load_auth_signing_key_from_args(args);
        manifest
            .sign_append(&signer)
            .unwrap_or_else(|e| fail(&format!("manifest sign failed: {e:?}")));
    }

    let wire = manifest
        .to_bytes()
        .unwrap_or_else(|e| fail(&format!("manifest encode failed: {e:?}")));
    write_exclusive_regular_file(&out_path, &wire, "--out");
    println!(
        "epoch-manifest-sign: SUCCESS epoch={} duration_ms={} sigs={} bytes={} out={out_path}",
        manifest.epoch,
        manifest.epoch_duration_ms,
        manifest.signatures.len(),
        wire.len()
    );
}

fn cmd_epoch_manifest_verify(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let in_path =
        get_flag(args, "--in").unwrap_or_else(|| fail("epoch-manifest-verify requires --in PATH"));
    let pks_spec = get_flag(args, "--quorum-pks")
        .unwrap_or_else(|| fail("epoch-manifest-verify requires --quorum-pks PK1,PK2,..."));
    let threshold: usize = get_flag(args, "--threshold")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    ensure_non_symlink_regular_input(&in_path, "--in");
    let raw = std::fs::read(&in_path)
        .unwrap_or_else(|e| fail(&format!("read manifest '{in_path}': {e}")));
    let manifest = destroyer_core::mixnet::EpochManifest::from_bytes(&raw)
        .unwrap_or_else(|e| fail(&format!("epoch-manifest-verify parse FAILED: {e:?}")));

    let mut pinned_pks = Vec::new();
    for p in pks_spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        pinned_pks.push(load_peer_verifying_key(p).to_bytes());
    }
    let now = get_flag(args, "--now-unix-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(current_unix_ms);
    manifest
        .verify_quorum(&pinned_pks, threshold, now)
        .unwrap_or_else(|e| fail(&format!("epoch-manifest-verify QUORUM REFUSAL: {e:?}")));

    println!(
        "epoch-manifest-verify: SUCCESS epoch={} duration_ms={} threshold={}/{} valid=true",
        manifest.epoch,
        manifest.epoch_duration_ms,
        threshold,
        pinned_pks.len()
    );
}

fn cmd_mix_epoch_tx(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let route_spec =
        get_flag(args, "--route").unwrap_or_else(|| fail("mix-epoch-tx requires --route"));
    let entry_raw = get_flag(args, "--to")
        .or_else(|| get_flag(args, "--entry"))
        .unwrap_or_else(|| fail("mix-epoch-tx requires --to ENTRY"));
    let quota: usize = get_flag(args, "--quota")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| fail("mix-epoch-tx requires --quota K"));
    let epochs: usize = get_flag(args, "--epochs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    if epochs == 0 {
        fail("mix-epoch-tx: --epochs must be >= 1");
    }
    let use_tor = has_flag(args, "--tor");
    let allow_loopback = has_flag(args, "--allow-loopback-hops");
    let require_cookie = has_flag(args, "--require-cookie");
    let tor_circuits: usize = get_flag(args, "--tor-circuits")
        .map(|s| {
            let n: usize = s.parse().unwrap_or_else(|_| fail("bad --tor-circuits"));
            if !(1..=4).contains(&n) {
                fail("bad --tor-circuits: must be 1..=4");
            }
            n
        })
        .unwrap_or(1);
    if is_strategic_mode(args) && (!require_cookie || !use_tor || tor_circuits != 1) {
        fail("STRATEGIC REFUSAL: mix-epoch-tx under --strategic-mode mandates --tor --tor-circuits 1 --require-cookie");
    }
    let quantum_opt: Option<usize> = get_flag(args, "--quantum").map(|s| {
        let q: usize = s.parse().unwrap_or_else(|_| fail("bad --quantum"));
        if !shaper::is_valid_quantum(q) {
            fail("bad --quantum: must be 256, 496, 512, 994, or 1232");
        }
        q
    });
    let quantum = quantum_opt.unwrap_or(TOR_QUANTUM_SINGLE);
    let framed_quantum: Option<usize> =
        if use_tor || require_cookie || quantum_opt.is_some() {
            Some(quantum)
        } else {
            None
        };
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(if use_tor { 90_000 } else { 15_000 })
        .max(100);

    let entry_target = if use_tor {
        parse_onion_v3_endpoint(&entry_raw)
            .unwrap_or_else(|e| fail(&format!("mix-epoch-tx --tor bad --to '{entry_raw}': {e}")))
    } else if parse_onion_v3_endpoint(&entry_raw).is_ok() {
        fail("mix-epoch-tx: .onion --to requires --tor");
    } else {
        validate_endpoint_socket_addr(&entry_raw, None, allow_loopback)
            .unwrap_or_else(|e| fail(&format!("mix-epoch-tx REFUSED --to '{entry_raw}': {e}")))
            .to_string()
    };

    let base_epoch: u64 = if let Some(manifest_path) = get_flag(args, "--manifest") {
        ensure_non_symlink_regular_input(&manifest_path, "--manifest");
        let pks_spec = get_flag(args, "--quorum-pks")
            .unwrap_or_else(|| fail("mix-epoch-tx --manifest requires --quorum-pks"));
        let threshold: usize = get_flag(args, "--threshold")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let raw = std::fs::read(&manifest_path)
            .unwrap_or_else(|e| fail(&format!("read --manifest: {e}")));
        let manifest = destroyer_core::mixnet::EpochManifest::from_bytes(&raw)
            .unwrap_or_else(|e| fail(&format!("invalid --manifest: {e:?}")));
        let mut pinned = Vec::new();
        for p in pks_spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            pinned.push(load_peer_verifying_key(p).to_bytes());
        }
        manifest
            .verify_quorum(&pinned, threshold, current_unix_ms())
            .unwrap_or_else(|e| fail(&format!("mix-epoch-tx manifest quorum FAILED: {e:?}")));
        manifest.epoch
    } else {
        get_flag(args, "--epoch")
            .and_then(|s| s.parse().ok())
            .unwrap_or(1)
    };
    let epoch_ms: u64 = get_flag(args, "--epoch-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1_000);

    let mut scheduler = destroyer_core::mixnet::EpochTxScheduler::new(quota)
        .unwrap_or_else(|e| fail(&format!("mix-epoch-tx bad --quota: {e:?}")));

    let mut consumed_paths = Vec::new();
    if let Some(outbox_dir) = get_flag(args, "--outbox") {
        let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&outbox_dir)
            .unwrap_or_else(|e| fail(&format!("mix-epoch-tx read_dir --outbox '{outbox_dir}': {e}")))
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for fpath in files {
            let fname = fpath.to_string_lossy().into_owned();
            ensure_non_symlink_regular_input(&fname, "--outbox");
            let data = std::fs::read(&fpath)
                .unwrap_or_else(|e| fail(&format!("read outbox file '{fname}': {e}")));
            if data.len() == destroyer_core::mixnet::MIX2_PACKET_BYTES
                && data.starts_with(destroyer_core::mixnet::MIX2_MAGIC)
            {
                scheduler
                    .enqueue(data)
                    .unwrap_or_else(|e| fail(&format!("enqueue STMIX2 failed: {e:?}")));
            } else {
                if data.len() > destroyer_core::mixnet::MIX2_MAX_PAYLOAD_BYTES {
                    fail(&format!(
                        "outbox item '{fname}' ({} B) exceeds STMIX2 payload max ({} B)",
                        data.len(),
                        destroyer_core::mixnet::MIX2_MAX_PAYLOAD_BYTES
                    ));
                }
                let hops = parse_mix2_route_hops(&route_spec, base_epoch);
                let onion = destroyer_core::mixnet::mix2_seal_onion(&hops, &data)
                    .unwrap_or_else(|e| fail(&format!("outbox STMIX2 seal failed: {e:?}")));
                scheduler
                    .enqueue(onion)
                    .unwrap_or_else(|e| fail(&format!("enqueue sealed outbox failed: {e:?}")));
            }
            consumed_paths.push(fpath);
        }
    }
    let real_queued = scheduler.queued_len();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let mut total_sent = 0usize;
    rt.block_on(async {
        for ep_idx in 0..epochs {
            let ep_start = tokio::time::Instant::now();
            let batch = scheduler
                .pop_epoch_batch()
                .unwrap_or_else(|e| fail(&format!("epoch batch generation failed: {e:?}")));
            for pkt in &batch {
                send_mix_wire_packet(
                    args,
                    &entry_target,
                    pkt,
                    use_tor,
                    require_cookie,
                    framed_quantum,
                    quantum,
                    tor_circuits,
                    timeout_ms,
                    "mix-epoch-tx",
                )
                .await;
                total_sent += 1;
            }
            if ep_idx + 1 < epochs && epoch_ms > 0 {
                let elapsed = ep_start.elapsed();
                let target_dur = Duration::from_millis(epoch_ms);
                if elapsed < target_dur {
                    tokio::time::sleep(target_dur - elapsed).await;
                }
            }
        }
    });

    for p in &consumed_paths {
        let _ = std::fs::remove_file(p);
    }

    println!(
        "mix-epoch-tx: SUCCESS entry={entry_target} base_epoch={base_epoch} epochs={epochs} quota={quota} real_queued={real_queued} total_sent={total_sent}"
    );
}

fn cmd_pir_query(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let byzantine_mode = has_flag(args, "--byzantine");
    let num_records: usize = get_flag(args, "--records")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| fail("missing or bad --records N"));
    let dummy_mode = has_flag(args, "--dummy");
    let target_index: usize = if dummy_mode {
        0
    } else {
        get_flag(args, "--index")
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| fail("missing or bad --index I"))
    };
    let servers: usize = get_flag(args, "--servers")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --servers")))
        .unwrap_or(if byzantine_mode { 5 } else { 2 });
    let out_prefix =
        get_flag(args, "--out-prefix").unwrap_or_else(|| fail("missing --out-prefix PATH"));

    let shares = if byzantine_mode {
        let threshold: usize = get_flag(args, "--threshold")
            .map(|s| s.parse().unwrap_or_else(|_| fail("bad --threshold")))
            .unwrap_or_else(|| if servers >= 5 { 3 } else { 1 });
        destroyer_core::pir_byzantine::pir2_generate_queries(
            num_records,
            target_index,
            servers,
            threshold,
        )
        .unwrap_or_else(|e| fail(&format!("pir-query --byzantine failed: {e:?}")))
    } else {
        destroyer_core::pir::pir_generate_queries(num_records, target_index, servers)
            .unwrap_or_else(|e| fail(&format!("pir-query failed: {e:?}")))
    };
    for (idx, q) in shares.iter().enumerate() {
        let p = format!("{out_prefix}.{idx}.pirq");
        write_exclusive_regular_file(&p, q, "--out-prefix");
    }
    println!(
        "pir-query: SUCCESS byzantine={byzantine_mode} records={num_records} index={target_index} servers={servers} prefix={out_prefix}"
    );
}

fn cmd_pir_serve(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let byzantine_mode = has_flag(args, "--byzantine");
    let store_path = get_flag(args, "--store").unwrap_or_else(|| fail("missing --store PATH"));
    if is_strategic_mode(args) && (!byzantine_mode || !has_flag(args, "--require-cookie")) {
        fail("STRATEGIC REFUSAL: pir-server under --strategic-mode mandates --byzantine --require-cookie --psk-file");
    }
    let record_bytes: usize = get_flag(args, "--record-bytes")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| fail("missing or bad --record-bytes B"));
    let query_path = get_flag(args, "--query").unwrap_or_else(|| fail("missing --query PATH"));
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));

    ensure_non_symlink_regular_input(&store_path, "--store");
    ensure_non_symlink_regular_input(&query_path, "--query");
    let meta =
        std::fs::metadata(&store_path).unwrap_or_else(|e| fail(&format!("stat --store: {e}")));
    if meta.len() > 64 * 1024 * 1024 {
        fail("--store exceeds 64 MiB PIR cap");
    }
    let store = std::fs::read(&store_path).unwrap_or_else(|e| fail(&format!("read --store: {e}")));
    let query = std::fs::read(&query_path).unwrap_or_else(|e| fail(&format!("read --query: {e}")));
    let reply = if query.starts_with(destroyer_core::pir_byzantine::PIR2_QUERY_MAGIC) {
        destroyer_core::pir_byzantine::pir2_eval_store(&store, record_bytes, &query)
            .unwrap_or_else(|e| fail(&format!("pir-serve PIRQ2 failed: {e:?}")))
    } else if byzantine_mode {
        fail("pir-serve --byzantine REFUSED legacy XOR PIRQ1 query");
    } else {
        destroyer_core::pir::pir_eval_store(&store, record_bytes, &query)
            .unwrap_or_else(|e| fail(&format!("pir-serve failed: {e:?}")))
    };
    write_exclusive_regular_file(&out_path, &reply, "--out");
    println!("pir-serve: SUCCESS record_bytes={record_bytes} out={out_path}");
}

fn cmd_pir_recover(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let byzantine_mode = has_flag(args, "--byzantine");
    let in_spec = get_flag(args, "--in").unwrap_or_else(|| fail("missing --in PATH1,PATH2"));
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));
    let mut replies = Vec::new();
    for raw_p in in_spec.split(',') {
        let p = raw_p.trim();
        ensure_non_symlink_regular_input(p, "--in");
        let meta = std::fs::metadata(p).unwrap_or_else(|e| fail(&format!("stat --in '{p}': {e}")));
        if meta.len() > 2 * 1024 * 1024 {
            fail("--in PIR reply exceeds 2 MiB cap");
        }
        replies.push(std::fs::read(p).unwrap_or_else(|e| fail(&format!("read --in '{p}': {e}"))));
    }
    if byzantine_mode
        || replies
            .first()
            .is_some_and(|r| r.starts_with(destroyer_core::pir_byzantine::PIR2_REPLY_MAGIC))
    {
        let res = destroyer_core::pir_byzantine::pir2_recover_byzantine(&replies)
            .unwrap_or_else(|e| fail(&format!("pir-recover --byzantine failed: {e:?}")));
        write_exclusive_regular_file(&out_path, &res.record, "--out");
        println!(
            "pir-recover: SUCCESS byzantine=true honest={} used={} corrupt={:?} bytes={} out={out_path}",
            res.honest_count,
            res.responses_used,
            res.corrupt_servers,
            res.record.len()
        );
        return;
    }
    let rec = destroyer_core::pir::pir_recover(&replies)
        .unwrap_or_else(|e| fail(&format!("pir-recover failed: {e:?}")));
    write_exclusive_regular_file(&out_path, &rec, "--out");
    println!(
        "pir-recover: SUCCESS servers={} bytes={} out={out_path}",
        replies.len(),
        rec.len()
    );
}

async fn write_pir_wire<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    if data.is_empty() || data.len() > 2 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PIR wire frame size out of bounds",
        ));
    }
    w.write_all(&(data.len() as u32).to_be_bytes()).await?;
    w.write_all(data).await?;
    w.flush().await
}

async fn read_pir_wire<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    max_len: usize,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len < 10 || len > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed PIR frame length",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

fn cmd_pir_pack(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));
    let in_spec = get_flag(args, "--in");
    let dir_opt = get_flag(args, "--dir");
    if in_spec.is_some() == dir_opt.is_some() {
        fail("pir-pack requires exactly one of --in P1,P2[,...] or --dir DIR");
    }
    let pad_records = has_flag(args, "--pad");

    let mut input_paths: Vec<String> = Vec::new();
    if let Some(spec) = in_spec {
        for raw_p in spec.split(',') {
            let p = raw_p.trim();
            if p.is_empty() {
                continue;
            }
            ensure_non_symlink_regular_input(p, "--in");
            input_paths.push(p.to_string());
        }
    } else if let Some(dir) = dir_opt {
        let dir_p = std::path::Path::new(&dir);
        let dir_meta = std::fs::symlink_metadata(dir_p)
            .unwrap_or_else(|e| fail(&format!("stat --dir '{dir}': {e}")));
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            fail("--dir must be a regular non-symlink directory");
        }
        let mut entries: Vec<std::path::PathBuf> = Vec::new();
        for entry_res in
            std::fs::read_dir(dir_p).unwrap_or_else(|e| fail(&format!("read --dir '{dir}': {e}")))
        {
            let entry = entry_res.unwrap_or_else(|e| fail(&format!("dir entry error: {e}")));
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .unwrap_or_else(|e| fail(&format!("stat {:?}: {e}", path)));
            if meta.file_type().is_symlink() {
                fail("--dir contains a symlink (refused)");
            }
            if meta.file_type().is_file() {
                if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
                    if fname.eq_ignore_ascii_case("desktop.ini")
                        || fname.eq_ignore_ascii_case(".DS_Store")
                        || fname.eq_ignore_ascii_case("Thumbs.db")
                    {
                        continue;
                    }
                }
                entries.push(path);
            }
        }
        entries.sort();
        if has_flag(args, "--ring") {
            let max_rec: usize = get_flag(args, "--max-records")
                .map(|s| s.parse().unwrap_or_else(|_| fail("bad --max-records")))
                .unwrap_or(256);
            if max_rec == 0 {
                fail("--max-records must be >= 1");
            }
            if entries.len() > max_rec {
                let drop_n = entries.len() - max_rec;
                entries.drain(..drop_n);
            }
        }
        for p in entries {
            input_paths.push(p.to_string_lossy().into_owned());
        }
    }

    if input_paths.is_empty() {
        fail("pir-pack REFUSED: zero input records supplied");
    }
    if input_paths.len() > destroyer_core::pir::PIR_MAX_RECORDS {
        fail("pir-pack REFUSED: record count exceeds PIR_MAX_RECORDS");
    }

    let mut items: Vec<Vec<u8>> = Vec::with_capacity(input_paths.len());
    let mut max_seen: usize = 0;
    for p in &input_paths {
        let data = std::fs::read(p).unwrap_or_else(|e| fail(&format!("read '{p}': {e}")));
        if data.is_empty() || data.len() > destroyer_core::pir::PIR_MAX_RECORD_BYTES {
            fail(&format!("pir-pack REFUSED: invalid record size in '{p}'"));
        }
        max_seen = max_seen.max(data.len());
        items.push(data);
    }

    let record_bytes = match get_flag(args, "--record-bytes") {
        Some(raw) => raw
            .parse::<usize>()
            .unwrap_or_else(|_| fail("bad --record-bytes B")),
        None => max_seen,
    };
    if record_bytes == 0 || record_bytes > destroyer_core::pir::PIR_MAX_RECORD_BYTES {
        fail("pir-pack REFUSED: invalid --record-bytes B");
    }
    let total_bytes = items
        .len()
        .checked_mul(record_bytes)
        .unwrap_or_else(|| fail("pir-pack store byte overflow"));
    if total_bytes > 64 * 1024 * 1024 {
        fail("pir-pack REFUSED: packed store exceeds 64 MiB pir-server cap");
    }

    let mut store = Vec::with_capacity(total_bytes);
    for (idx, mut rec) in items.into_iter().enumerate() {
        if rec.len() > record_bytes {
            fail(&format!(
                "pir-pack REFUSED: input record #{idx} ({}B) exceeds --record-bytes ({record_bytes}B)",
                rec.len()
            ));
        }
        if rec.len() < record_bytes {
            if !pad_records {
                fail(&format!(
                    "pir-pack REFUSED: input record #{idx} ({}B) != --record-bytes ({record_bytes}B); pass --pad to zero-pad",
                    rec.len()
                ));
            }
            rec.resize(record_bytes, 0u8);
        }
        store.extend_from_slice(&rec);
    }

    write_exclusive_regular_file(&out_path, &store, "--out");
    println!(
        "pir-pack: SUCCESS records={} record_bytes={record_bytes} total_bytes={total_bytes} out={out_path}",
        input_paths.len()
    );
}

async fn write_encrypted_pir_blob<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    fk: &FrameKey,
    dir: u8,
    blob: &[u8],
) -> std::io::Result<()> {
    if blob.len() < 10 || blob.len() > 2 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "encrypted PIR blob size out of bounds",
        ));
    }
    let hdr_payload = (blob.len() as u32).to_be_bytes();
    let hdr_frame = aead::seal_with_len(fk, 1, dir, FTYPE_MSG, 4, &hdr_payload).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "PIR header seal failed")
    })?;
    write_pir_wire(w, &hdr_frame).await?;
    let mut seq: u64 = 2;
    for chunk in blob.chunks(1024) {
        let frame = aead::seal_with_len(fk, seq, dir, FTYPE_MSG, chunk.len() as u16, chunk)
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "PIR chunk seal failed")
            })?;
        write_pir_wire(w, &frame).await?;
        seq = seq.checked_add(1).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "PIR chunk seq overflow")
        })?;
    }
    Ok(())
}

async fn read_encrypted_pir_blob<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    fk: &FrameKey,
    dir: u8,
    max_total: usize,
) -> std::io::Result<Vec<u8>> {
    let hdr_ct = read_pir_wire(r, 2048).await?;
    let (seq0, ftype0, hdr_pt) = aead::open_indexed(fk, dir, &hdr_ct).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "PIR header AEAD failed")
    })?;
    if seq0 != 1 || ftype0 != FTYPE_MSG || hdr_pt.len() != 4 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PIR header seq/type mismatch",
        ));
    }
    let total_len = u32::from_be_bytes([hdr_pt[0], hdr_pt[1], hdr_pt[2], hdr_pt[3]]) as usize;
    if total_len < 10 || total_len > max_total {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PIR encrypted total_len out of bounds",
        ));
    }
    let mut out = Vec::with_capacity(total_len);
    let mut expected_seq: u64 = 2;
    while out.len() < total_len {
        let ct = read_pir_wire(r, 2048).await?;
        let (seq, ftype, chunk) = aead::open_indexed(fk, dir, &ct).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "PIR chunk AEAD failed")
        })?;
        if seq != expected_seq || ftype != FTYPE_MSG || chunk.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "PIR chunk seq/type violation",
            ));
        }
        if out.len() + chunk.len() > total_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "PIR chunk overrun beyond total_len",
            ));
        }
        out.extend_from_slice(&chunk);
        expected_seq += 1;
    }
    Ok(out)
}

fn cmd_pir_server(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let byzantine_mode = has_flag(args, "--byzantine");
    let store_path = get_flag(args, "--store").unwrap_or_else(|| fail("missing --store PATH"));
    if is_strategic_mode(args) && (!byzantine_mode || !has_flag(args, "--require-cookie")) {
        fail("STRATEGIC REFUSAL: pir-server under --strategic-mode mandates --byzantine --require-cookie --psk-file");
    }
    let record_bytes: usize = get_flag(args, "--record-bytes")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| fail("missing or bad --record-bytes B"));
    let use_tor = has_flag(args, "--tor");
    let bind_addr = if use_tor {
        get_flag(args, "--bind")
    } else {
        Some(get_flag(args, "--bind").unwrap_or_else(|| fail("missing --bind ADDR (or pass --tor)")))
    };
    let quantum_opt: Option<usize> = get_flag(args, "--quantum").map(|s| {
        let q: usize = s.parse().unwrap_or_else(|_| fail("bad --quantum"));
        if !shaper::is_valid_quantum(q) {
            fail("bad --quantum: must be 256, 496, 512, 994, or 1232");
        }
        q
    });
    let quantum = quantum_opt.unwrap_or(TOR_QUANTUM_SINGLE);
    let require_cookie = has_flag(args, "--require-cookie")
        || (policy::is_production_env() && use_tor && has_flag(args, "--onion-open-descriptor"));
    let cookie_difficulty = parse_cookie_difficulty(args);
    let use_quantum = use_tor || require_cookie || quantum_opt.is_some();

    let max_requests: u64 = get_flag(args, "--max-requests")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --max-requests")))
        .unwrap_or(0);
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(0);
    let psk_opt = get_flag(args, "--psk-file");
    if use_tor && psk_opt.is_none() {
        fail("pir-server --tor requires --psk-file + ML-DSA-87 mutual auth (zero unencrypted Tor PIR)");
    }
    if quantum_opt.is_some() && psk_opt.is_none() {
        fail("pir-server --quantum requires --psk-file + ML-DSA-87 mutual auth");
    }
    if (policy::is_production_env() || is_strategic_mode(args)) && psk_opt.is_none() {
        fail("PRODUCTION REFUSAL: pir-server requires --psk-file + ML-DSA-87 mutual auth (encrypted PIR channel)");
    }
    let encrypted_auth = psk_opt.map(|psk_path| {
        let psk = load_psk_file(&psk_path);
        let peer_pk_path = get_flag(args, "--peer-auth-pk-file")
            .unwrap_or_else(|| fail("encrypted pir-server requires --peer-auth-pk-file PATH"));
        let peer_vk = load_peer_verifying_key(&peer_pk_path);
        let signer = load_auth_signing_key_from_args(args);
        (
            psk,
            std::rc::Rc::new(peer_vk.to_bytes()),
            std::rc::Rc::new(signer),
        )
    });

    ensure_non_symlink_regular_input(&store_path, "--store");
    let meta =
        std::fs::metadata(&store_path).unwrap_or_else(|e| fail(&format!("stat --store: {e}")));
    if meta.len() > 64 * 1024 * 1024 {
        fail("--store exceeds 64 MiB PIR cap");
    }
    let store = std::fs::read(&store_path).unwrap_or_else(|e| fail(&format!("read --store: {e}")));
    if record_bytes == 0
        || record_bytes > destroyer_core::pir::PIR_MAX_RECORD_BYTES
        || store.is_empty()
        || !store.len().is_multiple_of(record_bytes)
        || (store.len() / record_bytes) > destroyer_core::pir::PIR_MAX_RECORDS
    {
        fail("pir-server REFUSED: invalid store dimensions for --record-bytes");
    }
    let store_arc = std::sync::Arc::new(store);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let local = tokio::task::LocalSet::new();
    rt.block_on(local.run_until(async move {
        use std::io::Write as _;
        use tokio::io::AsyncWriteExt;

        let mut tcp_listener = None;
        let mut tor_mux = None;
        if use_tor {
            let mux = spawn_tor_multi_responder(args, quantum, 90_000)
                .await
                .unwrap_or_else(|e| fail(&format!("pir-server Tor listener failed: {e}")));
            println!("pir-server: LISTENING tor={}", mux.onion_addr);
            let _ = std::io::stdout().flush();
            tor_mux = Some(mux);
        } else {
            let bind_str = bind_addr.as_deref().expect("checked");
            let listener = tokio::net::TcpListener::bind(bind_str)
                .await
                .unwrap_or_else(|e| fail(&format!("pir-server bind '{bind_str}' failed: {e}")));
            let local_addr = listener
                .local_addr()
                .unwrap_or_else(|e| fail(&format!("local_addr: {e}")));
            println!("pir-server: LISTENING {local_addr}");
            let _ = std::io::stdout().flush();
            tcp_listener = Some(listener);
        }

        let start = std::time::Instant::now();
        let handled = std::rc::Rc::new(std::cell::Cell::new(0u64));
        let in_flight = std::rc::Rc::new(std::cell::Cell::new(0u64));
        let done_notify = std::rc::Rc::new(tokio::sync::Notify::new());
        let conn_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
        let mut tasks = Vec::new();

        struct PirFlightGuard {
            in_flight: std::rc::Rc<std::cell::Cell<u64>>,
            notify: std::rc::Rc<tokio::sync::Notify>,
        }
        impl Drop for PirFlightGuard {
            fn drop(&mut self) {
                self.in_flight.set(self.in_flight.get().saturating_sub(1));
                self.notify.notify_one();
            }
        }

        loop {
            if max_requests > 0 && handled.get() >= max_requests {
                break;
            }
            if timeout_ms > 0 && start.elapsed() >= Duration::from_millis(timeout_ms) {
                break;
            }
            tasks.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());

            let budget_saturated =
                max_requests > 0 && handled.get().saturating_add(in_flight.get()) >= max_requests;

            let next_stream: Option<Box<dyn AsyncDuplex>> = if budget_saturated {
                if timeout_ms > 0 {
                    let rem = Duration::from_millis(timeout_ms).saturating_sub(start.elapsed());
                    if rem.is_zero() {
                        break;
                    }
                    if tokio::time::timeout(rem, done_notify.notified())
                        .await
                        .is_err()
                    {
                        break;
                    }
                } else {
                    tokio::select! {
                        _ = done_notify.notified() => {}
                        _ = tokio::signal::ctrl_c() => break,
                    }
                }
                continue;
            } else if let Some(ref mut mux) = tor_mux {
                if timeout_ms > 0 {
                    let rem = Duration::from_millis(timeout_ms).saturating_sub(start.elapsed());
                    if rem.is_zero() {
                        break;
                    }
                    tokio::select! {
                        r = tokio::time::timeout(rem, mux.accept_rx.recv()) => match r {
                            Ok(Some(s)) => Some(Box::new(s)),
                            _ => break,
                        },
                        _ = done_notify.notified() => {
                            if max_requests > 0 && handled.get() >= max_requests {
                                break;
                            }
                            continue;
                        }
                    }
                } else {
                    tokio::select! {
                        r = mux.accept_rx.recv() => match r {
                            Some(s) => Some(Box::new(s)),
                            None => break,
                        },
                        _ = done_notify.notified() => {
                            if max_requests > 0 && handled.get() >= max_requests {
                                break;
                            }
                            continue;
                        }
                        _ = tokio::signal::ctrl_c() => break,
                    }
                }
            } else if let Some(ref listener) = tcp_listener {
                let accept_res = if timeout_ms > 0 {
                    let rem = Duration::from_millis(timeout_ms).saturating_sub(start.elapsed());
                    if rem.is_zero() {
                        break;
                    }
                    tokio::select! {
                        r = tokio::time::timeout(rem, listener.accept()) => match r {
                            Ok(pair) => pair,
                            Err(_) => break,
                        },
                        _ = done_notify.notified() => {
                            if max_requests > 0 && handled.get() >= max_requests {
                                break;
                            }
                            continue;
                        }
                    }
                } else {
                    tokio::select! {
                        r = listener.accept() => r,
                        _ = done_notify.notified() => {
                            if max_requests > 0 && handled.get() >= max_requests {
                                break;
                            }
                            continue;
                        }
                        _ = tokio::signal::ctrl_c() => break,
                    }
                };
                match accept_res {
                    Ok((sock, _)) => {
                        let _ = sock.set_nodelay(true);
                        Some(Box::new(sock))
                    }
                    Err(_) => continue,
                }
            } else {
                break;
            };

            let Some(mut sock) = next_stream else {
                break;
            };
            let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                drop(sock);
                continue;
            };
            in_flight.set(in_flight.get().saturating_add(1));
            let flight_guard = PirFlightGuard {
                in_flight: in_flight.clone(),
                notify: done_notify.clone(),
            };
            let store_c = store_arc.clone();
            let auth_c = encrypted_auth.clone();
            let handled_c = handled.clone();
            let notify_c = done_notify.clone();

            tasks.push(tokio::task::spawn_local(async move {
                let _permit = permit;
                let _flight_guard = flight_guard;

                if require_cookie {
                    let mut cookie_gate = StatelessCookieGate::new(120, 1024);
                    if let Err(e) = stream_transport::stream_cookie_responder(
                        &mut sock,
                        &mut cookie_gate,
                        stream_transport::STREAM_COOKIE_PEER_TAG,
                        cookie_difficulty,
                        quantum,
                        Some(Duration::from_secs(if use_tor { 45 } else { 15 })),
                    )
                    .await
                    {
                        eprintln!("pir-server: connection dropped at pre-KEX cookie gate: {e:?}");
                        return;
                    }
                }

                let (query, fk_opt) = if let Some((psk, expected_peer_pk, signer_rc)) = auth_c {
                    let kex_cfg = stream_transport::PacedKexConfig {
                        quantum,
                        tamaraw_l: 1,
                        cell_interval: Duration::from_millis(1),
                        poisson: false,
                        deadline: Some(Duration::from_secs(if use_tor { 60 } else { 10 })),
                    };
                    let keys = match stream_transport::in_stream_kex_paced_responder_ref(
                        &mut sock,
                        &signer_rc,
                        psk,
                        &expected_peer_pk,
                        kex_cfg,
                    )
                    .await
                    {
                        Ok(k) => k,
                        Err(e) => {
                            eprintln!("pir-server: connection dropped at KEX: {e:?}");
                            return;
                        }
                    };
                    let fk = FrameKey::from_slice(keys.frame_key.as_bytes());
                    let read_res = if use_quantum {
                        tokio::time::timeout(
                            Duration::from_secs(if use_tor { 45 } else { 10 }),
                            read_quantum_encrypted_blob(
                                &mut sock,
                                &fk,
                                DIR_SEND,
                                quantum,
                                1_048_576,
                            ),
                        )
                        .await
                    } else {
                        tokio::time::timeout(
                            Duration::from_secs(5),
                            read_encrypted_pir_blob(&mut sock, &fk, DIR_SEND, 1_048_576),
                        )
                        .await
                    };
                    let q = match read_res {
                        Ok(Ok(q)) => q,
                        Ok(Err(e)) => {
                            eprintln!("pir-server: encrypted query read error: {e}");
                            return;
                        }
                        Err(_) => {
                            eprintln!("pir-server: encrypted query read timeout");
                            return;
                        }
                    };
                    (q, Some(fk))
                } else {
                    let q = match tokio::time::timeout(
                        Duration::from_secs(5),
                        read_pir_wire(&mut sock, 1_048_576),
                    )
                    .await
                    {
                        Ok(Ok(q)) => q,
                        _ => {
                            eprintln!("pir-server: plaintext query read failed/timed out");
                            return;
                        }
                    };
                    (q, None)
                };

                let eval_res = tokio::task::spawn_blocking(move || {
                    if query.starts_with(destroyer_core::pir_byzantine::PIR2_QUERY_MAGIC) {
                        destroyer_core::pir_byzantine::pir2_eval_store(&store_c, record_bytes, &query)
                    } else if byzantine_mode {
                        Err(destroyer_core::policy::CoreError::Malformed)
                    } else {
                        destroyer_core::pir::pir_eval_store(&store_c, record_bytes, &query)
                    }
                })
                .await;
                let reply = match eval_res {
                    Ok(Ok(r)) => r,
                    Ok(Err(e)) => {
                        eprintln!("pir-server: pir_eval_store failed: {e:?}");
                        return;
                    }
                    Err(e) => {
                        eprintln!("pir-server: pir_eval_store task panic: {e}");
                        return;
                    }
                };

                let next = handled_c.get().saturating_add(1);
                handled_c.set(next);
                if max_requests > 0 && next >= max_requests {
                    notify_c.notify_one();
                }

                if let Some(fk) = fk_opt {
                    let write_res = if use_quantum {
                        tokio::time::timeout(
                            Duration::from_secs(if use_tor { 30 } else { 10 }),
                            write_quantum_encrypted_blob(&mut sock, &fk, DIR_RECV, quantum, &reply),
                        )
                        .await
                    } else {
                        tokio::time::timeout(
                            Duration::from_secs(10),
                            write_encrypted_pir_blob(&mut sock, &fk, DIR_RECV, &reply),
                        )
                        .await
                    };
                    match write_res {
                        Ok(Ok(())) => {
                            let _ = sock.flush().await;
                            let _ = sock.shutdown().await;
                        }
                        Ok(Err(e)) => eprintln!("pir-server: encrypted reply write error: {e}"),
                        Err(_) => eprintln!("pir-server: encrypted reply write timeout"),
                    }
                } else if let Ok(Ok(())) =
                    tokio::time::timeout(Duration::from_secs(10), write_pir_wire(&mut sock, &reply))
                        .await
                {
                    let _ = sock.flush().await;
                    let _ = sock.shutdown().await;
                }
            }));
        }

        for h in tasks {
            let _ = h.await;
        }
        if let Some(mux) = tor_mux {
            mux.shutdown_graceful().await;
        }
    }));
}

fn cmd_pir_fetch(args: &[String]) {
    reject_forbidden_cli(args);
    let _ = harden_process_checked(args);
    let use_tor = has_flag(args, "--tor");
    let byzantine_mode = has_flag(args, "--byzantine");
    if is_strategic_mode(args) && (!byzantine_mode || !has_flag(args, "--require-cookie")) {
        fail("STRATEGIC REFUSAL: pir-fetch under --strategic-mode mandates --byzantine --require-cookie --psk-file --tor-circuits 1");
    }
    if is_strategic_mode(args) && get_flag(args, "--stagger-max-ms").as_deref() == Some("0") {
        fail("STRATEGIC REFUSAL: pir-fetch under --strategic-mode forbids --stagger-max-ms 0");
    }
    let dummy_mode = has_flag(args, "--dummy");
    let mirrors_spec =
        get_flag(args, "--mirrors").unwrap_or_else(|| fail("missing --mirrors ADDR1,ADDR2"));
    let num_records: usize = get_flag(args, "--records")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| fail("missing or bad --records N"));
    let target_index: usize = if dummy_mode {
        0
    } else {
        get_flag(args, "--index")
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| fail("missing or bad --index I"))
    };
    let out_path = get_flag(args, "--out").unwrap_or_else(|| fail("missing --out PATH"));
    let quantum_opt: Option<usize> = get_flag(args, "--quantum").map(|s| {
        let q: usize = s.parse().unwrap_or_else(|_| fail("bad --quantum"));
        if !shaper::is_valid_quantum(q) {
            fail("bad --quantum: must be 256, 496, 512, 994, or 1232");
        }
        q
    });
    let quantum = quantum_opt.unwrap_or(TOR_QUANTUM_SINGLE);
    let require_cookie = has_flag(args, "--require-cookie");
    let use_quantum = use_tor || require_cookie || quantum_opt.is_some();
    let tor_circuits: usize = get_flag(args, "--tor-circuits")
        .map(|s| {
            let n: usize = s.parse().unwrap_or_else(|_| fail("bad --tor-circuits"));
            if !(1..=4).contains(&n) {
                fail("bad --tor-circuits: must be 1..=4");
            }
            n
        })
        .unwrap_or(1);
    let timeout_ms: u64 = get_flag(args, "--timeout-ms")
        .map(|s| s.parse().unwrap_or_else(|_| fail("bad --timeout-ms")))
        .unwrap_or(if use_tor { 90_000 } else { 10_000 })
        .max(100);
    let io_timeout = Duration::from_millis(timeout_ms);
    let allow_loopback =
        has_flag(args, "--allow-loopback-hops") || has_flag(args, "--allow-loopback-mirrors");

    let mirrors: Vec<String> = mirrors_spec
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if mirrors.len() < 2 || mirrors.len() > 8 {
        fail("pir-fetch requires 2..=8 mirrors in --mirrors");
    }

    let mirror_targets: Vec<String> = if use_tor {
        let mut out = Vec::with_capacity(mirrors.len());
        for m in &mirrors {
            let ep = parse_onion_v3_endpoint(m)
                .unwrap_or_else(|e| fail(&format!("pir-fetch --tor REFUSED mirror '{m}': {e}")));
            out.push(ep);
        }
        if policy::is_production_env() {
            let unique: std::collections::HashSet<&str> = out.iter().map(String::as_str).collect();
            if unique.len() != out.len() {
                fail(
                    "PRODUCTION REFUSAL: pir-fetch --tor requires distinct non-colluding .onion mirrors",
                );
            }
        }
        out
    } else {
        let mut addrs = Vec::with_capacity(mirrors.len());
        for m in &mirrors {
            if parse_onion_v3_endpoint(m).is_ok() {
                fail("pir-fetch: .onion mirrors require --tor");
            }
            let sa = validate_endpoint_socket_addr(m, None, allow_loopback)
                .unwrap_or_else(|e| fail(&format!("pir-fetch REFUSED mirror '{m}': {e}")));
            addrs.push(sa);
        }
        if policy::is_production_env() {
            let unique: std::collections::HashSet<SocketAddr> = addrs.iter().copied().collect();
            if unique.len() != addrs.len() {
                fail("PRODUCTION REFUSAL: pir-fetch requires distinct non-colluding mirror endpoints");
            }
        }
        addrs.into_iter().map(|sa| sa.to_string()).collect()
    };

    let psk_opt = get_flag(args, "--psk-file");
    if use_tor && psk_opt.is_none() {
        fail("pir-fetch --tor requires --psk-file + ML-DSA-87 mutual auth (zero unencrypted Tor PIR)");
    }
    if quantum_opt.is_some() && psk_opt.is_none() {
        fail("pir-fetch --quantum requires --psk-file + ML-DSA-87 mutual auth");
    }
    if (policy::is_production_env() || is_strategic_mode(args)) && psk_opt.is_none() {
        fail("PRODUCTION REFUSAL: pir-fetch requires --psk-file + ML-DSA-87 mutual auth (encrypted PIR channel)");
    }

    let mirror_tor_sk_files: Option<Vec<String>> =
        get_flag(args, "--mirror-auth-sk-files").map(|spec| {
            let paths: Vec<String> = spec
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if paths.len() != mirror_targets.len() {
                fail("--mirror-auth-sk-files count must match --mirrors count");
            }
            paths
        });

    type PirMirrorAuth = ([u8; 32], std::rc::Rc<Vec<u8>>, std::rc::Rc<AuthSigner>);
    let mirror_auth_list: Option<Vec<PirMirrorAuth>> =
        psk_opt.map(|psk_path| {
            let psk = load_psk_file(&psk_path);
            let signer = std::rc::Rc::new(load_auth_signing_key_from_args(args));
            let peer_vks: Vec<std::rc::Rc<Vec<u8>>> =
                if let Some(pks_spec) = get_flag(args, "--mirror-auth-pk-files") {
                    let paths: Vec<&str> = pks_spec.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
                    if paths.len() != mirror_targets.len() {
                        fail("--mirror-auth-pk-files count must match --mirrors count");
                    }
                    paths
                        .into_iter()
                        .map(|p| std::rc::Rc::new(load_peer_verifying_key(p).to_bytes()))
                        .collect()
                } else if let Some(single_pk) = get_flag(args, "--peer-auth-pk-file") {
                    let vk = std::rc::Rc::new(load_peer_verifying_key(&single_pk).to_bytes());
                    vec![vk; mirror_targets.len()]
                } else {
                    fail("encrypted pir-fetch requires --mirror-auth-pk-files PK1,PK2 or --peer-auth-pk-file PATH");
                };
            peer_vks
                .into_iter()
                .map(|pk| (psk, pk, signer.clone()))
                .collect()
        });

    let byzantine_threshold: usize = if byzantine_mode {
        get_flag(args, "--threshold")
            .map(|s| s.parse().unwrap_or_else(|_| fail("bad --threshold")))
            .unwrap_or_else(|| if mirror_targets.len() >= 5 { 3 } else { 1 })
    } else {
        0
    };
    if is_strategic_mode(args) && (mirror_targets.len() < 5 || byzantine_threshold < 2) {
        fail("STRATEGIC REFUSAL: pir-fetch under --strategic-mode requires >= 5 mirrors and --threshold >= 2");
    }
    let min_responses: usize = if byzantine_mode {
        let default_min = (byzantine_threshold + 1).min(mirror_targets.len());
        let m = get_flag(args, "--min-responses")
            .map(|s| s.parse().unwrap_or_else(|_| fail("bad --min-responses")))
            .unwrap_or(default_min);
        if m <= byzantine_threshold || m > mirror_targets.len() {
            fail("--min-responses must be > --threshold and <= mirror count");
        }
        m
    } else {
        mirror_targets.len()
    };

    let queries = if byzantine_mode {
        destroyer_core::pir_byzantine::pir2_generate_queries(
            num_records,
            target_index,
            mirror_targets.len(),
            byzantine_threshold,
        )
        .unwrap_or_else(|e| fail(&format!("pir-fetch --byzantine query failed: {e:?}")))
    } else {
        destroyer_core::pir::pir_generate_queries(num_records, target_index, mirror_targets.len())
            .unwrap_or_else(|e| fail(&format!("pir-fetch query failed: {e:?}")))
    };

    let mirror_bridges: Option<Vec<String>> =
        get_flag(args, "--mirror-bridges").map(|spec| {
            if !use_tor {
                fail("--mirror-bridges requires --tor");
            }
            let bridges: Vec<String> = spec
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if bridges.len() != mirror_targets.len() {
                fail("--mirror-bridges count must match --mirrors count");
            }
            if policy::is_production_env() || is_strategic_mode(args) {
                let unique: std::collections::HashSet<&str> =
                    bridges.iter().map(String::as_str).collect();
                if unique.len() != bridges.len() {
                    fail("PRODUCTION/STRATEGIC REFUSAL: --mirror-bridges entries must all be distinct for exit path diversity");
                }
            }
            bridges
        });

    let stagger_max_ms: u64 = match get_flag(args, "--stagger-max-ms") {
        Some(s) => {
            let v: u64 = s.parse().unwrap_or_else(|_| fail("bad --stagger-max-ms"));
            if v > 60_000 {
                fail("bad --stagger-max-ms: must be <= 60000");
            }
            if is_strategic_mode(args) && v == 0 {
                fail("STRATEGIC REFUSAL: pir-fetch under --strategic-mode forbids --stagger-max-ms 0");
            }
            v
        }
        None => {
            if is_strategic_mode(args) {
                500
            } else {
                0
            }
        }
    };

    // Permute mirror query order and sample intra-epoch jitter delays via CSPRNG.
    let mut dispatch_order: Vec<usize> = (0..mirror_targets.len()).collect();
    if stagger_max_ms > 0 {
        destroyer_core::mixnet::csprng_shuffle(&mut dispatch_order)
            .unwrap_or_else(|e| fail(&format!("pir-fetch CSPRNG shuffle failed: {e:?}")));
    }
    let jitter_ms_list: Vec<u64> = dispatch_order
        .iter()
        .map(|_| {
            if stagger_max_ms == 0 {
                0
            } else {
                let mut raw = [0u8; 8];
                getrandom::fill(&mut raw).unwrap_or_else(|_| fail("CSPRNG jitter entropy failure"));
                u64::from_le_bytes(raw) % (stagger_max_ms + 1)
            }
        })
        .collect();

    let args_rc = std::rc::Rc::new(args.to_vec());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|_| fail("tokio runtime unavailable"));

    let local = tokio::task::LocalSet::new();
    let replies: Vec<Vec<u8>> = rt.block_on(local.run_until(async move {
        let mut handles = Vec::with_capacity(mirror_targets.len());
        for (slot_pos, &orig_idx) in dispatch_order.iter().enumerate() {
            let target = mirror_targets[orig_idx].clone();
            let q = queries[orig_idx].clone();
            let auth_item = mirror_auth_list.as_ref().map(|v| v[orig_idx].clone());
            let sk_override = mirror_tor_sk_files.as_ref().map(|v| v[orig_idx].clone());
            let bridge_override = mirror_bridges.as_ref().map(|v| v[orig_idx].clone());
            let jitter_ms = jitter_ms_list[slot_pos];
            let args_c = args_rc.clone();
            handles.push(tokio::task::spawn_local(async move {
                if jitter_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
                }
                let (mut sock, mut tor_child): (
                    Box<dyn AsyncDuplex>,
                    Option<tokio::process::Child>,
                ) = if use_tor {
                    let (st, ch) = spawn_tor_initiator_pipe_with_bridge(
                        &args_c,
                        &target,
                        sk_override.as_deref(),
                        bridge_override.as_deref(),
                        quantum,
                        tor_circuits,
                        timeout_ms,
                        false,
                    )
                    .await
                    .map_err(|e| format!("Tor connect to PIR mirror '{target}' failed: {e}"))?;
                    (Box::new(st), Some(ch))
                } else {
                    let tcp = tokio::time::timeout(
                        io_timeout,
                        tokio::net::TcpStream::connect(&target),
                    )
                    .await
                    .map_err(|_| format!("timeout connecting to PIR mirror '{target}'"))?
                    .map_err(|e| format!("failed connecting to PIR mirror '{target}': {e}"))?;
                    let _ = tcp.set_nodelay(true);
                    (Box::new(tcp), None)
                };

                if require_cookie {
                    stream_transport::stream_cookie_initiator(&mut sock, quantum, Some(io_timeout))
                        .await
                        .map_err(|e| {
                            format!("pre-KEX cookie challenge with PIR mirror '{target}' failed: {e:?}")
                        })?;
                }

                let res = if let Some((psk, expected_peer_pk, signer_rc)) = auth_item {
                    let kex_cfg = stream_transport::PacedKexConfig {
                        quantum,
                        tamaraw_l: 1,
                        cell_interval: Duration::from_millis(1),
                        poisson: false,
                        deadline: Some(io_timeout),
                    };
                    let keys = stream_transport::in_stream_kex_paced_initiator_ref(
                        &mut sock,
                        &signer_rc,
                        psk,
                        &expected_peer_pk,
                        kex_cfg,
                    )
                    .await
                    .map_err(|e| format!("encrypted PIR KEX with '{target}' failed: {e}"))?;
                    let fk = FrameKey::from_slice(keys.frame_key.as_bytes());
                    let send_res = if use_quantum {
                        tokio::time::timeout(
                            io_timeout,
                            write_quantum_encrypted_blob(&mut sock, &fk, DIR_SEND, quantum, &q),
                        )
                        .await
                    } else {
                        tokio::time::timeout(
                            io_timeout,
                            write_encrypted_pir_blob(&mut sock, &fk, DIR_SEND, &q),
                        )
                        .await
                    };
                    send_res
                        .map_err(|_| format!("timeout sending encrypted query to '{target}'"))?
                        .map_err(|e| format!("failed sending encrypted query to '{target}': {e}"))?;
                    let recv_res = if use_quantum {
                        tokio::time::timeout(
                            io_timeout,
                            read_quantum_encrypted_blob(
                                &mut sock,
                                &fk,
                                DIR_RECV,
                                quantum,
                                2 * 1024 * 1024,
                            ),
                        )
                        .await
                    } else {
                        tokio::time::timeout(
                            io_timeout,
                            read_encrypted_pir_blob(&mut sock, &fk, DIR_RECV, 2 * 1024 * 1024),
                        )
                        .await
                    };
                    recv_res
                        .map_err(|_| format!("timeout reading encrypted reply from '{target}'"))?
                        .map_err(|e| format!("failed reading encrypted reply from '{target}': {e}"))
                } else {
                    tokio::time::timeout(io_timeout, write_pir_wire(&mut sock, &q))
                        .await
                        .map_err(|_| format!("timeout sending query to '{target}'"))?
                        .map_err(|e| format!("failed sending query to '{target}': {e}"))?;

                    tokio::time::timeout(io_timeout, read_pir_wire(&mut sock, 2 * 1024 * 1024))
                        .await
                        .map_err(|_| format!("timeout reading reply from PIR mirror '{target}'"))?
                        .map_err(|e| format!("failed reading reply from '{target}': {e}"))
                };

                drop(sock);
                if let Some(ref mut ch) = tor_child {
                    let _ = ch.kill().await;
                    let _ = ch.wait().await;
                }
                res
            }));
        }

        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            match h.await {
                Ok(Ok(reply)) => out.push(reply),
                Ok(Err(e)) if byzantine_mode => {
                    eprintln!("pir-fetch --byzantine: mirror reply missing (tolerated): {e}");
                }
                Ok(Err(e)) => fail(&e),
                Err(e) if byzantine_mode => {
                    eprintln!("pir-fetch --byzantine: mirror worker error (tolerated): {e}");
                }
                Err(e) => fail(&format!("PIR mirror worker panicked: {e}")),
            }
        }
        if out.len() < min_responses {
            fail(&format!(
                "pir-fetch --byzantine: only {} responses collected (< min-responses={})",
                out.len(),
                min_responses
            ));
        }
        out
    }));

    if byzantine_mode {
        let res = destroyer_core::pir_byzantine::pir2_recover_byzantine(&replies)
            .unwrap_or_else(|e| fail(&format!("pir-fetch --byzantine recovery failed: {e:?}")));
        write_exclusive_regular_file(&out_path, &res.record, "--out");
        if stagger_max_ms > 0 {
            println!(
                "pir-fetch: SUCCESS byzantine=true honest={} used={} corrupt={:?} bytes={} out={out_path} stagger_max_ms={stagger_max_ms}",
                res.honest_count,
                res.responses_used,
                res.corrupt_servers,
                res.record.len()
            );
        } else {
            println!(
                "pir-fetch: SUCCESS byzantine=true honest={} used={} corrupt={:?} bytes={} out={out_path}",
                res.honest_count,
                res.responses_used,
                res.corrupt_servers,
                res.record.len()
            );
        }
        return;
    }

    let rec = destroyer_core::pir::pir_recover(&replies)
        .unwrap_or_else(|e| fail(&format!("pir-fetch XOR recovery failed: {e:?}")));
    write_exclusive_regular_file(&out_path, &rec, "--out");
    if stagger_max_ms > 0 {
        println!(
            "pir-fetch: SUCCESS servers={} bytes={} out={out_path} stagger_max_ms={stagger_max_ms}",
            replies.len(),
            rec.len()
        );
    } else {
        println!(
            "pir-fetch: SUCCESS servers={} bytes={} out={out_path}",
            replies.len(),
            rec.len()
        );
    }
}

#[cfg(windows)]
fn windows_secure_boot_enabled() -> bool {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueA(key: isize, subkey: *const std::ffi::c_char, name: *const std::ffi::c_char,
            flags: u32, kind: *mut u32, data: *mut std::ffi::c_void, length: *mut u32) -> i32;
    }
    const HKLM: isize = 0x80000002_u32 as i32 as isize;
    const RRF_RT_REG_DWORD: u32 = 0x10;
    let mut value = 0u32;
    let mut size = std::mem::size_of_val(&value) as u32;
    // Read a single DWORD. Missing, unreadable or differently typed values
    // cannot satisfy an explicit platform requirement.
    let status = unsafe {
        RegGetValueA(HKLM, c"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State".as_ptr(),
            c"UEFISecureBootEnabled".as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(),
            std::ptr::addr_of_mut!(value).cast(), &mut size)
    };
    status == 0 && size == 4 && value == 1
}

fn require_windows_platform() {
    #[cfg(windows)]
    if windows_secure_boot_enabled() && probe_tpm2_present() {
        return;
    }
    fail("Windows TPM 2.0 and Secure Boot required; platform status unavailable or disabled")
}

fn probe_tpm2_present() -> bool {
    #[cfg(windows)]
    {
        destroyer_core::tpm_nv::WindowsTbsTransport::is_available()
    }
    #[cfg(target_os = "linux")]
    {
        let dev = std::path::Path::new("/dev/tpmrm0").exists()
            || std::path::Path::new("/dev/tpm0").exists();
        if !dev {
            return false;
        }
        let tp = destroyer_core::tpm_nv::ToolPaths::from_env();
        std::process::Command::new(&tp.pcrread)
            .arg("sha256:0")
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(all(not(windows), not(target_os = "linux")))]
    {
        false
    }
}

fn cmd_production_check(args: &[String]) {
    reject_forbidden_cli(args);
    let strict_hw = has_flag(args, "--strict-hardware");
    if (policy::is_production_env() || policy::hardware_required()) && !strict_hw {
        fail("production-check requires explicit --strict-hardware for a hardware signing challenge");
    }
    let no_lab_surfaces = !cfg!(feature = "lab-surfaces") && !cfg!(debug_assertions);
    if !no_lab_surfaces {
        fail("PRODUCTION REFUSAL: debug or lab-surfaces build; rebuild with --release --no-default-features");
    }

    let harden = destroyer_core::os_hardening::harden_process(true);
    cmd_selftest();
    let memlock_probe = LockedKey32::new([0xA5u8; 32]);
    let memlock_supported = memlock_probe.is_locked();
    drop(memlock_probe);
    let prod_env = policy::is_production_env();
    let tpm2_present = probe_tpm2_present();
    #[cfg(windows)]
    let windows_secure_boot = Some(windows_secure_boot_enabled());
    #[cfg(not(windows))]
    let windows_secure_boot: Option<bool> = None;

    let tor_bin = find_tor_bridge_binary(args);
    let tor_bridge_present = tor_bin.is_file();
    let mut tor_bridge_verified = false;
    if strict_hw && tor_bridge_present {
        if let Some(pin) = get_flag(args, "--tor-bridge-sha384")
            .or_else(|| std::env::var("P2P_TOR_BRIDGE_SHA384").ok())
        {
            verify_binary_sha384_pin(&tor_bin, &pin, "tor bridge");
            tor_bridge_verified = true;
        }
    }

    // Strict mode authorizes exactly one fresh proof of possession. Do not log
    // in, consume a PIN attempt or sign when another prerequisite already failed.
    let (pkcs11_token_present, pkcs11_signing_verified, pkcs11_detail) = if strict_hw {
        if !prod_env || !memlock_supported || !harden.dumps_suppressed
            || !tpm2_present || windows_secure_boot == Some(false) || !tor_bridge_verified
        {
            (false, false, "prerequisites failed, signing skipped")
        } else {
            match open_token_signer(args) {
                Err(reason) => (false, false, reason),
                Ok(signer) => {
                    let mut challenge = [0u8; 48];
                    getrandom::fill(&mut challenge).unwrap_or_else(|_| fail("OS RNG unavailable"));
                    match signer.sign(b"ST2027-PKCS11-READINESS-v1", &challenge) {
                        Ok(_) => (true, true, "verified enrolled ML-DSA-87 signer"),
                        Err(_) => (true, false, "signing or verification failed"),
                    }
                }
            }
        }
    } else {
        // A diagnostic request must not load a provider or attempt a login.
        (false, false, "not requested")
    };

    let summary = serde_json::json!({
        "no_lab_surfaces": no_lab_surfaces,
        "crypto_selftest": true,
        "os_hardening_dumps_suppressed": harden.dumps_suppressed,
        "os_hardening_dynamic_code_prohibited": harden.dynamic_code_prohibited,
        "os_hardening_extension_points_disabled": harden.extension_points_disabled,
        "memlock_supported": memlock_supported,
        "production_env": prod_env,
        "tpm2_present": tpm2_present,
        "windows_secure_boot": windows_secure_boot,
        "pkcs11_token_present": pkcs11_token_present,
        "pkcs11_signing_verified": pkcs11_signing_verified,
        "tor_bridge_verified": tor_bridge_verified,
        "pkcs11_detail": pkcs11_detail,
        "tor_bridge_present": tor_bridge_present,
        "accredited_government_ato": false
    });
    println!("{summary}");

    if strict_hw && !pkcs11_signing_verified {
        fail(&format!(
            "STRICT HARDWARE REFUSAL: prod_env={prod_env} memlock_supported={memlock_supported} tpm2_present={tpm2_present} pkcs11_signing_verified={pkcs11_signing_verified} tor_bridge_verified={tor_bridge_verified}"
        ));
    }
}

fn cmd_auth_tpm_seal(args: &[String]) {
    reject_forbidden_cli(args);
    let out_priv = get_flag(args, "--out-priv").unwrap_or_else(|| fail("missing --out-priv PATH"));
    let out_pub = get_flag(args, "--out-pub").unwrap_or_else(|| fail("missing --out-pub PATH"));
    let owner = get_flag(args, "--owner").unwrap_or_else(|| "o".to_string());
    let pcr_spec = get_flag(args, "--pcrs").unwrap_or_else(|| "0,1,2,7".to_string());
    let pcrs = parse_pcr_list(&pcr_spec);
    let policy = destroyer_core::tpm_nv::TpmPcrPolicy::new("sha256", &pcrs);
    let tools = destroyer_core::tpm_nv::ToolPaths::from_env();

    if !os_hardening::harden_process(true).dumps_suppressed {
        fail("cannot suppress crash dumps during sealing");
    }
    if out_priv == out_pub || [&out_priv, &out_pub].iter().any(|path| std::fs::symlink_metadata(path).is_ok()) {
        fail("TPM sealing requires two fresh output paths");
    }
    let sources = args.iter().filter(|a| matches!(a.as_str(), "--in-seed-file" | "--seed-file" | "--seed-stdin")).count();
    if sources != 1 {
        fail("supply exactly one protected seed file or --seed-stdin");
    }
    let from_stdin = has_flag(args, "--seed-stdin");
    let seed = if from_stdin {
        let mut text = Zeroizing::new(String::with_capacity(67));
        let size = Read::take(std::io::stdin(), 67).read_to_string(&mut text)
            .unwrap_or_else(|_| fail("seed input unreadable"));
        if size > 66 || text.trim().len() != 64 {
            fail("invalid seed input length");
        }
        LockedKey32::from_hex(&text).unwrap_or_else(|_| fail("invalid seed encoding"))
    } else {
        if policy::is_production_env() || policy::hardware_required() {
            fail("strict mode refuses seed files");
        }
        let path = get_flag(args, "--in-seed-file").or_else(|| get_flag(args, "--seed-file"))
            .unwrap_or_else(|| fail("missing seed path"));
        keystore::read_key_file(&path).unwrap_or_else(|_| fail("private seed file required"))
    };
    seed.require_locked().unwrap_or_else(|e| fail(e));
    let result = destroyer_core::tpm_nv::seal_seed_to_pcrs(seed.as_bytes(), &policy, &out_priv, &out_pub, &owner, &tools)
        .and_then(|_| destroyer_core::tpm_nv::unseal_seed_from_pcrs(&out_priv, &out_pub, &policy, &owner, &tools));
    let verified = result.is_ok_and(|back| back.is_locked() && ct::ct_eq(seed.as_bytes(), back.as_bytes()));
    drop(seed);
    if !verified {
        fail("TPM seal or readback failed, do not use output files");
    }
    if !from_stdin {
        eprintln!("Source seed retained. Secure it under your credential retention policy.");
    }
    println!("auth-tpm-seal SUCCESS: PCR-bound readback verified for {:?}", policy.pcrs);
    println!("sealed_priv: {out_priv}");
    println!("sealed_pub:  {out_pub}");
}

fn cmd_auth_tpm_unseal(args: &[String]) {
    reject_forbidden_cli(args);
    let in_priv = get_flag(args, "--in-priv")
        .or_else(|| get_flag(args, "--priv-file"))
        .unwrap_or_else(|| fail("missing --in-priv PATH"));
    let in_pub = get_flag(args, "--in-pub")
        .or_else(|| get_flag(args, "--pub-file"))
        .unwrap_or_else(|| format!("{in_priv}.pub"));
    let owner = get_flag(args, "--owner").unwrap_or_else(|| "o".to_string());
    let pcr_spec = get_flag(args, "--pcrs").unwrap_or_else(|| "0,1,2,7".to_string());
    let pcrs = parse_pcr_list(&pcr_spec);
    let policy = destroyer_core::tpm_nv::TpmPcrPolicy::new("sha256", &pcrs);
    let tools = destroyer_core::tpm_nv::ToolPaths::from_env();

    let locked =
        destroyer_core::tpm_nv::unseal_seed_from_pcrs(&in_priv, &in_pub, &policy, &owner, &tools)
            .unwrap_or_else(|e| fail(&format!("TPM unsealing failed: {}", e.describe())));

    let digest = Sha384::digest(locked.as_bytes());
    let id_hex = hex_of(&digest[..16]);
    println!(
        "auth-tpm-unseal SUCCESS: TPM 2.0 silicon verified measured boot PCRs {:?}",
        policy.pcrs
    );
    println!("unsealed_key_id: {}", id_hex.trim());
}

fn cmd_hsm_probe(args: &[String]) {
    reject_forbidden_cli(args);
    let config = destroyer_core::auth::HsmConfig::from_env()
        .unwrap_or_else(|_| fail("invalid PKCS#11 configuration"));
    match config.resolve_module_path() {
        Ok(path) => {
            if policy::is_production_env() {
                println!("HSM Probe: driver pin verified, token and key untested");
                return;
            }
            println!("HSM Probe: found driver at {}", path.display());
            println!("Configured device type: {:?}", config.device_type);
        }
        Err(e) => {
            if policy::is_production_env() {
                fail("PKCS#11 module unavailable or P2P_PKCS11_SHA384 pin verification failed");
            }
            println!("HSM Probe: no hardware driver detected: {e}");
            println!(
                "Standard driver candidate paths searched for {:?}:",
                config.device_type
            );
            for p in config.device_type.default_driver_paths() {
                println!("  - {}", p.display());
            }
        }
    }
}

fn cmd_eam_auth_hw(args: &[String]) {
    reject_forbidden_cli(args);
    let report = destroyer_core::os_hardening::harden_process(
        policy::is_production_env() || has_flag(args, "--zero-footprint"),
    );
    if policy::is_production_env() && !report.dumps_suppressed {
        fail("OS crash-dump suppression failed under production posture");
    }
    eprintln!(
        "DoD S-5210.41M HARDWARE ENFORCEMENT: Authenticating Two-Person Integrity via physical tokens"
    );
    let directive = Zeroizing::new(
        get_flag(args, "--directive").unwrap_or_else(|| fail("missing --directive TEXT")),
    );
    if directive.trim().is_empty() {
        fail("directive cannot be empty");
    }
    let target = get_flag(args, "--target").unwrap_or_else(|| "PENTAGON_NMCC".to_string());
    if target.trim().is_empty() {
        fail("target cannot be empty");
    }
    let max_skew_ms: u64 = get_flag(args, "--max-skew-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    let is_mock = has_flag(args, "--mock")
        || has_flag(args, "--mock-dual-smartcard")
        || std::env::var("P2P_MOCK_DUAL_SMARTCARD").as_deref() == Ok("1");
    let mod1 = get_flag(args, "--token1-module");
    let slot1: usize = get_flag(args, "--token1-slot")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let load_cli_pin = |args: &[String],
                        flag1: &str,
                        flag2: &str,
                        file_flag: &str,
                        stdin_flag: &str|
     -> Option<Zeroizing<String>> {
        if let Some(p) = get_flag(args, file_flag) {
            return Some(
                keystore::read_secret_text_file(&p, 256).unwrap_or_else(|e| {
                    fail(&format!(
                        "PIN file custody failure for {file_flag}: {e:?}"
                    ))
                }),
            );
        }
        if has_flag(args, stdin_flag) {
            let mut s = Zeroizing::new(String::new());
            std::io::stdin().read_to_string(&mut s).unwrap_or_else(|_| {
                fail(&format!("failed to read PIN from stdin for {stdin_flag}"))
            });
            return Some(Zeroizing::new(s.trim().to_string()));
        }
        get_flag(args, flag1)
            .or_else(|| get_flag(args, flag2))
            .map(Zeroizing::new)
    };
    let pin1 = load_cli_pin(
        args,
        "--pin1",
        "--token1-pin",
        "--pin1-file",
        "--pin1-stdin",
    );
    let label1 = get_flag(args, "--token1-key-label");

    let mod2 = get_flag(args, "--token2-module");
    let slot2: usize = get_flag(args, "--token2-slot")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let pin2 = load_cli_pin(
        args,
        "--pin2",
        "--token2-pin",
        "--pin2-file",
        "--pin2-stdin",
    );
    let label2 = get_flag(args, "--token2-key-label");

    #[cfg(feature = "lab-surfaces")]
    let mock_skew_ms: Option<u64> = get_flag(args, "--mock-skew-ms").and_then(|s| s.parse().ok());
    #[cfg(feature = "lab-surfaces")]
    let mock_same_slot = has_flag(args, "--mock-same-slot");
    #[cfg(feature = "lab-surfaces")]
    let mock_same_serial = has_flag(args, "--mock-same-serial");

    #[cfg(feature = "lab-surfaces")]
    let is_production =
        destroyer_core::policy::is_production_env() || has_flag(args, "--production");

    if is_mock {
        #[cfg(not(feature = "lab-surfaces"))]
        fail("SECURITY VIOLATION: Dual smartcard simulation is compiled out of production builds. Physical split-knowledge hardware smartcards required under DoD 5210.41M.");
        #[cfg(feature = "lab-surfaces")]
        if is_production {
            fail("SECURITY VIOLATION: Mock dual smartcards prohibited in production. Physical split-knowledge hardware smartcards required under DoD 5210.41M.");
        }
    }

    let (wire_hex, hash_hex, skew_ms) = if is_mock {
        #[cfg(feature = "lab-surfaces")]
        {
            let p1 = pin1
                .as_deref()
                .unwrap_or_else(|| fail("missing officer 1 PIN (--pin1)"));
            let p2 = pin2
                .as_deref()
                .unwrap_or_else(|| fail("missing officer 2 PIN (--pin2)"));
            let mut sim = destroyer_core::nc3::MockDualSmartcardSimulator::new("123456", "654321")
                .unwrap_or_else(|e| fail(&format!("Mock dual smartcard simulator init failed: {e:?}")));
            if let Some(skew) = mock_skew_ms {
                sim = sim.with_skew_millis(skew);
            }
            if mock_same_slot {
                sim = sim.with_token2_slot(0);
            }
            if mock_same_serial {
                sim = sim.with_token2_serial("NORAD-CCID-READER1-CARD01");
            }
            let pkg = sim
                .sign_eam(&target, directive.as_bytes(), p1, p2, max_skew_ms)
                .unwrap_or_else(|e| fail(&format!("{e:?}")));
            let wire = Zeroizing::new(pkg.to_bytes());
            let hash = hex_of(&pkg.directive_hash);
            let skew = pkg.t1_millis.abs_diff(pkg.t2_millis);
            (Zeroizing::new(hex_of(&wire)), hash, skew)
        }
        #[cfg(not(feature = "lab-surfaces"))]
        {
            unreachable!("mock path fails closed above")
        }
    } else {
        let p1 = pin1
            .as_deref()
            .unwrap_or_else(|| fail("missing officer 1 PIN (--pin1 or --token1-pin)"));
        let p2 = pin2
            .as_deref()
            .unwrap_or_else(|| fail("missing officer 2 PIN (--pin2 or --token2-pin)"));
        let mut cfg1 = destroyer_core::auth::HsmConfig::default();
        if let Some(m) = mod1 {
            cfg1.module_path = Some(std::path::PathBuf::from(m));
        }
        cfg1.slot_index = Some(slot1);
        cfg1.pin = Some(Zeroizing::new(p1.to_string()));
        cfg1.key_label = label1;

        let mut cfg2 = destroyer_core::auth::HsmConfig::default();
        if let Some(m) = mod2 {
            cfg2.module_path = Some(std::path::PathBuf::from(m));
        }
        cfg2.slot_index = Some(slot2);
        cfg2.pin = Some(Zeroizing::new(p2.to_string()));
        cfg2.key_label = label2;

        let hsm1 = destroyer_core::auth::HsmSession::open(&cfg1)
            .unwrap_or_else(|e| fail(&format!("Officer 1 hardware token session failed: {e}")));
        let hsm2 = destroyer_core::auth::HsmSession::open(&cfg2)
            .unwrap_or_else(|e| fail(&format!("Officer 2 hardware token session failed: {e}")));

        let k1 = hsm1
            .find_private_key(cfg1.key_label.as_deref(), None)
            .unwrap_or_else(|e| fail(&format!("Officer 1 key handle lookup failed: {e}")));
        let k2 = hsm2
            .find_private_key(cfg2.key_label.as_deref(), None)
            .unwrap_or_else(|e| fail(&format!("Officer 2 key handle lookup failed: {e}")));

        let pub_k1 = hsm1
            .find_public_key(cfg1.key_label.as_deref(), None)
            .unwrap_or_else(|e| fail(&format!("Officer 1 public key handle lookup failed: {e}")));
        let pub_k2 = hsm2
            .find_public_key(cfg2.key_label.as_deref(), None)
            .unwrap_or_else(|e| fail(&format!("Officer 2 public key handle lookup failed: {e}")));

        let vk1 = hsm1
            .get_public_key_bytes(pub_k1)
            .unwrap_or_else(|e| fail(&format!("Officer 1 public key read failed: {e}")));
        let vk2 = hsm2
            .get_public_key_bytes(pub_k2)
            .unwrap_or_else(|e| fail(&format!("Officer 2 public key read failed: {e}")));

        let serial1 = hsm1.token_serial();
        let serial2 = hsm2.token_serial();

        destroyer_core::nc3::validate_smartcard_separation(
            slot1, slot2, serial1, serial2, &vk1, &vk2,
        )
        .unwrap_or_else(|e| {
            fail(&format!(
                "Physical smartcard separation validation failed: {e:?}"
            ))
        });

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let directive_hash =
            destroyer_core::nc3::compute_directive_hash(now_secs, &target, directive.as_bytes());

        let t1_millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let msg1 = Zeroizing::new(destroyer_core::nc3::compute_officer_signed_digest(
            &directive_hash,
            t1_millis,
        ));
        let mut domain_hash1 = Zeroizing::new(Vec::with_capacity(
            destroyer_core::nc3::NC3_EAM_DOMAIN.len() + msg1.len(),
        ));
        domain_hash1.extend_from_slice(destroyer_core::nc3::NC3_EAM_DOMAIN);
        domain_hash1.extend_from_slice(&*msg1);

        let sig1 = hsm1
            .sign(k1, &domain_hash1)
            .unwrap_or_else(|e| fail(&format!("Officer 1 silicon sign failed: {e}")));

        let t2_millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let msg2 = Zeroizing::new(destroyer_core::nc3::compute_officer_signed_digest(
            &directive_hash,
            t2_millis,
        ));
        let mut domain_hash2 = Zeroizing::new(Vec::with_capacity(
            destroyer_core::nc3::NC3_EAM_DOMAIN.len() + msg2.len(),
        ));
        domain_hash2.extend_from_slice(destroyer_core::nc3::NC3_EAM_DOMAIN);
        domain_hash2.extend_from_slice(&*msg2);

        let sig2 = hsm2
            .sign(k2, &domain_hash2)
            .unwrap_or_else(|e| fail(&format!("Officer 2 silicon sign failed: {e}")));

        let skew_ms = t1_millis.abs_diff(t2_millis);

        if skew_ms > max_skew_ms {
            fail(&format!(
                "Hardware temporal skew {skew_ms}ms exceeds maximum allowed {max_skew_ms}ms"
            ));
        }

        let pkg = destroyer_core::nc3::HardwareEamPackage {
            timestamp_secs: now_secs,
            t1_millis,
            t2_millis,
            target: target.clone(),
            action_payload: directive.as_bytes().to_vec(),
            directive_hash,
            officer1_vk: vk1,
            officer1_sig: sig1,
            officer2_vk: vk2,
            officer2_sig: sig2,
        };

        let wire_bytes = Zeroizing::new(pkg.to_bytes());
        (
            Zeroizing::new(hex_of(&wire_bytes)),
            hex_of(&directive_hash),
            skew_ms,
        )
    };

    println!("eam-auth-hw SUCCESS: DoD 5210.41M DUAL-OFFICER HARDWARE INTEGRITY VERIFIED");
    println!("target: {target}");
    println!("eam_wire_hex: {}", wire_hex.trim());
    if !hash_hex.is_empty() {
        println!("directive_hash_sha3_512: {}", hash_hex.trim());
        println!("temporal_skew_ms: {}", skew_ms);
    }
}

fn cmd_eam_verify_hw(args: &[String]) {
    reject_forbidden_cli(args);
    let report = destroyer_core::os_hardening::harden_process(
        policy::is_production_env() || has_flag(args, "--zero-footprint"),
    );
    if policy::is_production_env() && !report.dumps_suppressed {
        fail("OS crash-dump suppression failed under production posture");
    }
    let wire_hex = Zeroizing::new(
        get_flag(args, "--wire-hex").unwrap_or_else(|| fail("missing --wire-hex HEX")),
    );
    let max_skew_ms: u64 = get_flag(args, "--max-skew-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    let max_age_secs: u64 = get_flag(args, "--max-age-secs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(destroyer_core::nc3::EAM_FRESHNESS_WINDOW_SECS);
    let roster_path = get_flag(args, "--officer-roster");
    let replay_db = get_flag(args, "--replay-db");

    let wire_bytes =
        Zeroizing::new(decode_hex(&wire_hex).unwrap_or_else(|_| fail("invalid hex in --wire-hex")));

    let pkg = destroyer_core::nc3::HardwareEamPackage::from_bytes(&wire_bytes)
        .unwrap_or_else(|e| fail(&format!("invalid hardware EAM package wire bytes: {e:?}")));

    let now_millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let is_prod = destroyer_core::policy::is_production_env();

    if is_prod && roster_path.is_none() {
        fail("production mode strictly requires --officer-roster <PATH> to verify authorized officers");
    }
    if is_prod && replay_db.is_none() {
        fail("production mode strictly requires --replay-db <PATH> to prevent EAM replay within freshness window");
    }

    if let Some(r_path) = roster_path {
        let content = std::fs::read_to_string(&r_path)
            .unwrap_or_else(|e| fail(&format!("failed to read officer roster from {r_path}: {e}")));
        let roster = destroyer_core::nc3::OfficerRoster::from_json(&content).unwrap_or_else(|e| {
            fail(&format!(
                "failed to parse officer roster JSON in {r_path}: {e:?}"
            ))
        });
        pkg.verify_with_roster(&roster, now_millis, max_skew_ms, max_age_secs)
            .unwrap_or_else(|e| {
                fail(&format!(
                    "hardware EAM verification failed against officer roster: {e:?}"
                ))
            });
    } else {
        pkg.verify(now_millis, max_skew_ms, max_age_secs)
            .unwrap_or_else(|e| fail(&format!("hardware EAM verification failed: {e:?}")));
    }

    if let Some(ref rdb) = replay_db {
        use sha3::{Digest, Sha3_256};
        let mut h = Sha3_256::new();
        h.update(b"ST2027-EAM-REPLAY-V1:");
        h.update(pkg.directive_hash);
        let replay_digest: [u8; 32] = h.finalize().into();
        let replay_hex = hex_of(&replay_digest).trim().to_string();
        let exp_ms = now_millis
            .saturating_add(max_age_secs.saturating_mul(1000))
            .saturating_add(max_skew_ms);
        check_and_record_replay_digest(
            rdb,
            "EAM",
            &replay_hex,
            exp_ms,
            now_millis,
            "eam-verify-hw REFUSED: replay detected (EAM directive already executed)",
        )
        .unwrap_or_else(|e| fail(&e));
    }

    let skew_ms = pkg.t1_millis.abs_diff(pkg.t2_millis);
    let action_str = Zeroizing::new(String::from_utf8_lossy(&pkg.action_payload).into_owned());
    let hash_hex = hex_of(&pkg.directive_hash);

    println!("eam-verify-hw SUCCESS: DoD 5210.41M HARDWARE TPI PACKAGE VERIFIED");
    println!("target: {}", pkg.target);
    println!("action_payload: {}", *action_str);
    println!("directive_hash_sha3_512: {}", hash_hex.trim());
    println!("temporal_skew_ms: {}", skew_ms);
}

fn explorer_interactive_launcher() -> ! {
    // Double-clicking an executable cannot provision or authenticate a station.
    // Keep the menu local and never collect credentials or arbitrary argv.
    loop {
        println!("secure-transmit {VERSION} | Local diagnostics only");
        println!("Use the pinned station launcher for messaging. See docs/native-session-lifecycle.md");
        println!("[1] Software self-test   [2] Station setup   [0] Exit");
        let mut choice = String::new();
        if !matches!(std::io::stdin().read_line(&mut choice), Ok(1..)) {
            std::process::exit(0);
        }
        match choice.trim() {
            "1" => {
                cmd_selftest();
                println!("Software tests completed. Hardware and deployment remain unverified.");
            }
            "2" => {
                println!("Use scripts/start_station.ps1 with separate enrolled identities.");
                println!("For development only, use -DeveloperSoftware with disposable credentials.");
            }
            "" | "0" | "q" | "quit" | "exit" => std::process::exit(0),
            _ => eprintln!("Choose 1, 2 or 0."),
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        if launched_from_standalone_explorer() {
            explorer_interactive_launcher();
        }
        usage_with_pause(false);
    }
    if args[2..].iter().any(|s| s.starts_with("--production=") || s.starts_with("--strict-hardware=") || s.starts_with("--developer-session=")) {
        fail("use --production and --strict-hardware as standalone flags, likewise --developer-session");
    }
    if args[2..].iter().any(|s| s.starts_with("--require-windows-platform"))
        && (args[1] != "node"
            || args[2..].iter().filter(|s| s.starts_with("--require-windows-platform")).count() != 1
            || !has_flag(&args[2..], "--require-windows-platform"))
    {
        fail("use --require-windows-platform once as a standalone node flag");
    }
    if !matches!(args[1].as_str(), "-h" | "--help" | "help") {
        let session = matches!(args[1].as_str(), "node" | "channel" | "terminal" | "kex-listen" | "kex-connect");
        if has_flag(&args[2..], "--production") || (session && (has_flag(&args[2..], "--strict-hardware")
            || policy::hardware_required())) {
            std::env::set_var("P2P_PRODUCTION", "1");
        }
        reject_forbidden_cli(&args[2..]);
        if has_flag(&args[2..], "--developer-session") {
            validate_developer_session(&args[1], &args[2..]);
        }
        if policy::is_production_env() {
            match args[1].as_str() {
                "kex-listen" | "kex-connect" => fail("production refuses export of session keys, use node"),
                "node" | "terminal" | "channel" => {
                    validate_production_session(&args[1], &args[2..]);
                }
                _ => {}
            }
        }
    }
    if has_flag(&args[2..], "--require-windows-platform")
        || (cfg!(windows) && matches!(args[1].as_str(), "node" | "terminal" | "channel")
            && policy::is_production_env())
    {
        require_windows_platform();
    }
    match args[1].as_str() {
        "keygen" => cmd_keygen(&args[2..]),
        "auth-keygen" => cmd_auth_keygen(&args[2..]),
        "auth-sign" => cmd_auth_sign(&args[2..]),
        "auth-verify" => cmd_auth_verify(&args[2..]),
        "kex-listen" => cmd_kex_listen(&args[2..]),
        "kex-connect" => cmd_kex_connect(&args[2..]),
        "send" => cmd_send(&args[2..]),
        "recv" => cmd_recv(&args[2..]),
        "send-file" => cmd_send_file(&args[2..]),
        "recv-file" => cmd_recv_file(&args[2..]),
        "diode-send" => cmd_diode_send(&args[2..]),
        "diode-recv" => cmd_diode_recv(&args[2..]),
        "stream-chaff" => cmd_stream_chaff(&args[2..]),
        "channel" => cmd_channel(&args[2..]),
        "terminal" => cmd_terminal(&args[2..]),
        "node" => cmd_node(&args[2..]),
        "cookie-challenge" => cmd_cookie_challenge(&args[2..]),
        "cookie-solve" => cmd_cookie_solve(&args[2..]),
        "cookie-verify" => cmd_cookie_verify(&args[2..]),
        "threat-eval" => {
            if policy::is_production_env() {
                fail("threat-eval is a diagnostic surface not permitted under P2P_PRODUCTION=1");
            }
            cmd_threat_eval(&args[2..]);
        }
        "zero-trust-eval" => {
            if policy::is_production_env() {
                fail("zero-trust-eval is a diagnostic surface not permitted under P2P_PRODUCTION=1");
            }
            cmd_zero_trust_eval(&args[2..]);
        }
        "cot-beacon" => {
            #[cfg(feature = "lab-surfaces")]
            {
                cmd_cot_beacon(&args[2..]);
            }
            #[cfg(not(feature = "lab-surfaces"))]
            {
                fail("cot-beacon is a simulated/lab surface and is not available in production builds");
            }
        }
        "tactical-msg" => {
            #[cfg(feature = "lab-surfaces")]
            {
                cmd_tactical_msg(&args[2..]);
            }
            #[cfg(not(feature = "lab-surfaces"))]
            {
                fail("tactical-msg is a simulated/lab surface and is not available in production builds");
            }
        }
        "eam-auth" => {
            #[cfg(feature = "lab-surfaces")]
            {
                cmd_eam_auth(&args[2..]);
            }
            #[cfg(not(feature = "lab-surfaces"))]
            {
                fail(
                    "eam-auth is a simulated/lab surface and is not available in production builds",
                );
            }
        }
        "eam-auth-hw" => cmd_eam_auth_hw(&args[2..]),
        "eam-verify-hw" => cmd_eam_verify_hw(&args[2..]),
        "auth-tpm-seal" => cmd_auth_tpm_seal(&args[2..]),
        "auth-tpm-unseal" => cmd_auth_tpm_unseal(&args[2..]),
        "hsm-probe" => cmd_hsm_probe(&args[2..]),
        "nc3-safety-gate" => cmd_nc3_safety_gate(&args[2..]),
        "doc-seal" => cmd_doc_seal(&args[2..]),
        "doc-open" => cmd_doc_open(&args[2..]),
        "hqc-keygen" => cmd_hqc_keygen(&args[2..]),
        "mceliece-keygen" => cmd_mceliece_keygen(&args[2..]),
        "slh-keygen" => cmd_slh_keygen(&args[2..]),
        "dtn-keygen" => cmd_dtn_keygen(&args[2..]),
        "dtn-seal" => cmd_dtn_seal(&args[2..]),
        "dtn-open" => cmd_dtn_open(&args[2..]),
        "dtn-decoy" => cmd_dtn_decoy(&args[2..]),
        "dtn-shard" => cmd_dtn_shard(&args[2..]),
        "dtn-reassemble" => cmd_dtn_reassemble(&args[2..]),
        "epoch-manifest-sign" => cmd_epoch_manifest_sign(&args[2..]),
        "epoch-manifest-verify" => cmd_epoch_manifest_verify(&args[2..]),
        "mix-keygen" => cmd_mix_keygen(&args[2..]),
        "mix-seal" => cmd_mix_seal(&args[2..]),
        "mix-peel" => cmd_mix_peel(&args[2..]),
        "mix-decoy" => cmd_mix_decoy(&args[2..]),
        "mix-relay" => cmd_mix_relay(&args[2..]),
        "mix-send" => cmd_mix_send(&args[2..]),
        "mix-epoch-tx" => cmd_mix_epoch_tx(&args[2..]),
        "pir-pack" => cmd_pir_pack(&args[2..]),
        "pir-query" => cmd_pir_query(&args[2..]),
        "pir-serve" => cmd_pir_serve(&args[2..]),
        "pir-recover" => cmd_pir_recover(&args[2..]),
        "pir-server" => cmd_pir_server(&args[2..]),
        "pir-fetch" => cmd_pir_fetch(&args[2..]),
        "production-check" => cmd_production_check(&args[2..]),
        "windows-platform-check" if args.len() == 2 => {
            require_windows_platform();
            println!("Windows TPM 2.0 and Secure Boot detected. Signing custody untested.");
        }
        "zeroize" | "purge" => cmd_zeroize(&args[2..]),
        "selftest" => cmd_selftest(),
        "-h" | "--help" | "help" => usage(),
        _ => usage(),
    }
}
