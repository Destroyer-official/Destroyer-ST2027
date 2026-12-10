//! Post-Quantum Multi-Hop Layered Onion Mix Format & Stop-and-Go Relay (`STMIX1`).
//!
//! Adapts the Danezis-Goldberg Sphinx / Rial-Piotrowska-Halpin Outfox layered
//! onion routing construction to pure CNSA 2.0 primitives (`ML-KEM-1024`,
//! `HKDF-SHA512`, `AES-256-GCM`, `SHA3-256`) with zero unmaintained external crates.
//!
//! Cryptographic & Metadata Invariants:
//! 1. **Constant Packet Size:** Every packet at entry, intermediate mix hops `1..=4`,
//!    final exit, and `mix-decoy` cover loops is fixed at `MIX_PACKET_BYTES = 32768`
//!    (`32 KiB`), hiding path length, current hop position, and payload size.
//! 2. **Bitwise Unlinkability:** Each hop decapsulates one fresh `ML-KEM-1024`
//!    ciphertext (`IK-CCA` key-private), decrypts its `64B` routing tuple, verifies
//!    per-hop `AES-256-GCM` integrity bound over the entire remaining header & body,
//!    and shifts/re-randomizes remaining slots before forwarding.
//! 3. **Stop-and-Go Poisson Delay & Replay Immunity:** Each routing slot embeds a
//!    `delay_ms` hold timer and a per-hop `SHA3-256(kem_ct)` anti-replay tag checked
//!    against `MixReplayCache` (marked strictly post-AEAD to prevent cache DoS).

use std::collections::{HashSet, VecDeque};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, SharedKey},
    DecapsulationKey, MlKem1024,
};
use sha2::{Sha384, Sha512};
use sha3::Digest;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::auth::Mldsa87VerifyingKey;
use crate::dtn_bundle::DtnMlKemKeypair;
use crate::kem::{encapsulate_mlkem, MLKEM_CT, MLKEM_PK};
use crate::policy::{CoreError, MLDSA87_PK, MLDSA87_SIG};

/// Wire magic identifying a fixed-size Post-Quantum Sphinx/Outfox mix packet.
pub const MIX_MAGIC: &[u8; 6] = b"STMIX1";
/// Maximum onion route length supported inside the fixed header.
pub const MIX_MAX_HOPS: usize = 4;
/// Encrypted per-hop routing slot plaintext size (22B metadata + up to 74B address, fitting 68B v3 `.onion:port`).
const MIX_SLOT_PT_LEN: usize = 96;
/// Fixed wire size of each routing slot: `kem_ct(1568) + nonce(12) + ct(96) + tag(16) = 1692`.
pub const MIX_SLOT_BYTES: usize = MLKEM_CT + 12 + MIX_SLOT_PT_LEN + 16;
/// Fixed total header block size (`4 * 1692 = 6768`).
pub const MIX_HDR_BYTES: usize = MIX_MAX_HOPS * MIX_SLOT_BYTES;
/// Fixed trailing header length (`3 * 1692 = 5076`).
const MIX_REM_HDR_BYTES: usize = (MIX_MAX_HOPS - 1) * MIX_SLOT_BYTES;
/// Constant wire size for all live hops and cover decoys (`32 KiB`).
pub const MIX_PACKET_BYTES: usize = 32 * 1024;
/// Fixed encrypted payload body length (`32768 - 6 - 6768 = 25994`).
pub const MIX_BODY_BYTES: usize = MIX_PACKET_BYTES - 6 - MIX_HDR_BYTES;
/// Maximum user plaintext/inner-bundle size carried inside `MIX_BODY_BYTES` (fits `16 KiB` `BP7AN1`).
pub const MIX_MAX_PAYLOAD_BYTES: usize = MIX_BODY_BYTES - 4;
/// Maximum UTF-8 byte length of per-hop `next_hop` routing address inside a `96B` slot (fits full Tor v3 `.onion:port`).
pub const MIX_MAX_NEXT_HOP_LEN: usize = MIX_SLOT_PT_LEN - 22;

const DOMAIN_MIX_HOP_KDF: &[u8] = b"STMIX1-OUTFOX-MLKEM1024-HOP-V1";
const FLAG_RELAY: u8 = 0x01;
const FLAG_FINAL: u8 = 0x02;

/// One hop on an explicit onion route.
#[derive(Debug, Clone)]
pub struct MixRouteHop {
    pub node_ek: [u8; MLKEM_PK],
    pub next_hop: String,
    pub delay_ms: u32,
}

/// Action returned when peeling one mixnet packet layer at a relay or destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MixPeelOutcome {
    Forward {
        delay_ms: u32,
        next_hop: String,
        packet: Vec<u8>,
    },
    Final {
        delay_ms: u32,
        destination: String,
        payload: Vec<u8>,
    },
}

/// Bounded FIFO anti-replay cache tracking `SHA-384(kem_ct)` per relay identity.
pub struct MixReplayCache {
    seen: HashSet<[u8; 48]>,
    order: VecDeque<[u8; 48]>,
    cap: usize,
}

impl MixReplayCache {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(64);
        Self {
            seen: HashSet::with_capacity(cap.min(4096)),
            order: VecDeque::with_capacity(cap.min(4096)),
            cap,
        }
    }

    pub fn is_full(&self) -> bool {
        self.seen.len() >= self.cap
    }

    pub fn contains(&self, tag: &[u8; 48]) -> bool {
        self.seen.contains(tag)
    }

    /// Insert `tag` only if not already present, returning `true` if newly inserted.
    pub fn insert_if_new(&mut self, tag: [u8; 48]) -> bool {
        if self.seen.contains(&tag) {
            return false;
        }
        self.insert(tag);
        true
    }

    pub fn insert(&mut self, tag: [u8; 48]) {
        if self.seen.contains(&tag) {
            return;
        }
        if self.order.len() >= self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        self.order.push_back(tag);
        self.seen.insert(tag);
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct HopMaterial {
    kem_ct: [u8; MLKEM_CT],
    k_hdr: [u8; 32],
    n_hdr: [u8; 12],
    k_body: [u8; 32],
    n_body: [u8; 12],
    stream: Zeroizing<Vec<u8>>,
}

fn derive_hop_material(kem_ct: [u8; MLKEM_CT], ss: &[u8]) -> Result<HopMaterial, CoreError> {
    let hk = Hkdf::<Sha512>::new(Some(&kem_ct), ss);
    let mut okm = Zeroizing::new(vec![0u8; 88 + MIX_HDR_BYTES]);
    hk.expand(DOMAIN_MIX_HOP_KDF, okm.as_mut_slice())
        .map_err(|_| CoreError::Malformed)?;

    let mut k_hdr = [0u8; 32];
    k_hdr.copy_from_slice(&okm[0..32]);
    let mut n_hdr = [0u8; 12];
    n_hdr.copy_from_slice(&okm[32..44]);
    let mut k_body = [0u8; 32];
    k_body.copy_from_slice(&okm[44..76]);
    let mut n_body = [0u8; 12];
    n_body.copy_from_slice(&okm[76..88]);
    let stream = Zeroizing::new(okm[88..88 + MIX_HDR_BYTES].to_vec());

    Ok(HopMaterial {
        kem_ct,
        k_hdr,
        n_hdr,
        k_body,
        n_body,
        stream,
    })
}

fn xor_in_place(dst: &mut [u8], mask: &[u8]) {
    for (d, m) in dst.iter_mut().zip(mask.iter()) {
        *d ^= *m;
    }
}

/// Wrap `payload` (e.g., an inner `16,384B` `BP7AN1` sealed-sender DTN bundle or message)
/// into a fixed-`32,768B` multi-hop `STMIX1` layered Post-Quantum onion packet.
pub fn mix_seal_onion(hops: &[MixRouteHop], payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    let h = hops.len();
    if h == 0 || h > MIX_MAX_HOPS || payload.is_empty() || payload.len() > MIX_MAX_PAYLOAD_BYTES {
        return Err(CoreError::Malformed);
    }
    for hop in hops {
        let addr_len = hop.next_hop.len();
        if addr_len == 0 || addr_len > MIX_MAX_NEXT_HOP_LEN {
            return Err(CoreError::Malformed);
        }
    }

    let mut mats = Vec::with_capacity(h);
    for hop in hops {
        let (ct_vec, ss) = encapsulate_mlkem(&hop.node_ek).map_err(|_| CoreError::Malformed)?;
        let ct_arr: [u8; MLKEM_CT] = ct_vec.try_into().map_err(|_| CoreError::Malformed)?;
        mats.push(derive_hop_material(ct_arr, ss.as_slice())?);
    }

    // Danezis-Goldberg filler chain aligned to the right edge of the fixed 4-slot header.
    let mut filler = Zeroizing::new(Vec::<u8>::with_capacity((h - 1) * MIX_SLOT_BYTES));
    for m in mats.iter().take(h - 1) {
        filler.extend_from_slice(&[0u8; MIX_SLOT_BYTES]);
        let f_len = filler.len();
        let start = MIX_HDR_BYTES - f_len;
        xor_in_place(&mut filler, &m.stream[start..MIX_HDR_BYTES]);
    }

    let mut hdr = Zeroizing::new(vec![0u8; MIX_HDR_BYTES]);
    getrandom::fill(hdr.as_mut_slice()).map_err(|_| CoreError::Malformed)?;
    if !filler.is_empty() {
        let tail_start = MIX_HDR_BYTES - filler.len();
        hdr[tail_start..MIX_HDR_BYTES].copy_from_slice(&filler);
    }

    let mut body = Zeroizing::new(vec![0u8; MIX_BODY_BYTES]);
    getrandom::fill(body.as_mut_slice()).map_err(|_| CoreError::Malformed)?;
    body[0..4].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    body[4..4 + payload.len()].copy_from_slice(payload);

    for i in (0..h).rev() {
        let m = &mats[i];
        let rem_aad = &hdr[MIX_SLOT_BYTES..MIX_HDR_BYTES];
        let body_cipher = Aes256Gcm::new_from_slice(&m.k_body).map_err(|_| CoreError::Malformed)?;
        let body_ct_tag = Zeroizing::new(
            body_cipher
                .encrypt(
                    &Nonce::from(m.n_body),
                    Payload {
                        msg: &body,
                        aad: rem_aad,
                    },
                )
                .map_err(|_| CoreError::Malformed)?,
        );
        if body_ct_tag.len() != MIX_BODY_BYTES + 16 {
            return Err(CoreError::Malformed);
        }
        body.copy_from_slice(&body_ct_tag[..MIX_BODY_BYTES]);
        let body_tag = &body_ct_tag[MIX_BODY_BYTES..];

        let mut pt_slot = Zeroizing::new([0u8; MIX_SLOT_PT_LEN]);
        pt_slot[0] = if i + 1 == h { FLAG_FINAL } else { FLAG_RELAY };
        pt_slot[1..5].copy_from_slice(&hops[i].delay_ms.to_be_bytes());
        pt_slot[5..21].copy_from_slice(body_tag);
        let addr = hops[i].next_hop.as_bytes();
        pt_slot[21] = addr.len() as u8;
        pt_slot[22..22 + addr.len()].copy_from_slice(addr);

        let slot_cipher = Aes256Gcm::new_from_slice(&m.k_hdr).map_err(|_| CoreError::Malformed)?;
        let slot_ct = Zeroizing::new(
            slot_cipher
                .encrypt(
                    &Nonce::from(m.n_hdr),
                    Payload {
                        msg: pt_slot.as_slice(),
                        aad: &m.kem_ct,
                    },
                )
                .map_err(|_| CoreError::Malformed)?,
        );
        if slot_ct.len() != MIX_SLOT_PT_LEN + 16 {
            return Err(CoreError::Malformed);
        }

        hdr[0..MLKEM_CT].copy_from_slice(&m.kem_ct);
        hdr[MLKEM_CT..MLKEM_CT + 12].copy_from_slice(&m.n_hdr);
        hdr[MLKEM_CT + 12..MIX_SLOT_BYTES].copy_from_slice(&slot_ct);

        if i > 0 {
            let mut next_rem = Zeroizing::new(hdr[0..MIX_REM_HDR_BYTES].to_vec());
            xor_in_place(&mut next_rem, &mats[i - 1].stream[0..MIX_REM_HDR_BYTES]);
            hdr[MIX_SLOT_BYTES..MIX_HDR_BYTES].copy_from_slice(&next_rem);
        }
    }

    let mut out = Vec::with_capacity(MIX_PACKET_BYTES);
    out.extend_from_slice(MIX_MAGIC);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&body);
    if out.len() != MIX_PACKET_BYTES {
        return Err(CoreError::Malformed);
    }
    Ok(out)
}

/// Peel one onion layer and validate all header/payload fields without mutating replay cache.
/// Returns `(replay_digest, outcome)` so async relays can run CPU-heavy decapsulation off the
/// replay-cache lock and commit `replay_digest` atomically.
pub fn mix_peel_hop_verified(
    wire: &[u8],
    relay_dk: &DecapsulationKey<MlKem1024>,
) -> Result<([u8; 48], MixPeelOutcome), CoreError> {
    if wire.len() != MIX_PACKET_BYTES || &wire[..6] != MIX_MAGIC {
        return Err(CoreError::Malformed);
    }
    let hdr = &wire[6..6 + MIX_HDR_BYTES];
    let body_in = &wire[6 + MIX_HDR_BYTES..MIX_PACKET_BYTES];

    let kem_ct_arr: [u8; MLKEM_CT] = hdr[0..MLKEM_CT]
        .try_into()
        .map_err(|_| CoreError::Malformed)?;
    let n_hdr_slice = &hdr[MLKEM_CT..MLKEM_CT + 12];
    let slot_ct = &hdr[MLKEM_CT + 12..MIX_SLOT_BYTES];
    let rem_hdr = &hdr[MIX_SLOT_BYTES..MIX_HDR_BYTES];

    let replay_digest: [u8; 48] = Sha384::digest(kem_ct_arr).into();

    let ss: SharedKey<MlKem1024> = relay_dk.decapsulate(&kem_ct_arr.into());
    let mat = derive_hop_material(kem_ct_arr, ss.as_slice())?;

    // Decrypt unconditionally using derived nonce BEFORE comparing wire nonce slice so
    // an active adversary probing foreign relays or decoys gets no pre-AEAD timing oracle.
    let slot_cipher = Aes256Gcm::new_from_slice(&mat.k_hdr).map_err(|_| CoreError::Malformed)?;
    let pt_slot = Zeroizing::new(
        slot_cipher
            .decrypt(
                &Nonce::from(mat.n_hdr),
                Payload {
                    msg: slot_ct,
                    aad: &kem_ct_arr,
                },
            )
            .map_err(|_| CoreError::Malformed)?,
    );
    if !crate::ct::ct_eq(n_hdr_slice, &mat.n_hdr) {
        return Err(CoreError::Malformed);
    }
    if pt_slot.len() != MIX_SLOT_PT_LEN {
        return Err(CoreError::Malformed);
    }

    let flags = pt_slot[0];
    let delay_ms = u32::from_be_bytes([pt_slot[1], pt_slot[2], pt_slot[3], pt_slot[4]]);
    let body_tag = &pt_slot[5..21];
    let addr_len = pt_slot[21] as usize;
    if addr_len == 0 || addr_len > MIX_MAX_NEXT_HOP_LEN {
        return Err(CoreError::Malformed);
    }
    let next_hop = std::str::from_utf8(&pt_slot[22..22 + addr_len])
        .map_err(|_| CoreError::Malformed)?
        .to_string();

    let mut body_and_tag = Zeroizing::new(Vec::with_capacity(MIX_BODY_BYTES + 16));
    body_and_tag.extend_from_slice(body_in);
    body_and_tag.extend_from_slice(body_tag);
    let body_cipher = Aes256Gcm::new_from_slice(&mat.k_body).map_err(|_| CoreError::Malformed)?;
    let plain_body = Zeroizing::new(
        body_cipher
            .decrypt(
                &Nonce::from(mat.n_body),
                Payload {
                    msg: &body_and_tag,
                    aad: rem_hdr,
                },
            )
            .map_err(|_| CoreError::Malformed)?,
    );
    if plain_body.len() != MIX_BODY_BYTES {
        return Err(CoreError::Malformed);
    }

    let outcome = match flags {
        FLAG_FINAL => {
            let plen =
                u32::from_be_bytes([plain_body[0], plain_body[1], plain_body[2], plain_body[3]])
                    as usize;
            if plen == 0 || plen > MIX_MAX_PAYLOAD_BYTES {
                return Err(CoreError::Malformed);
            }
            MixPeelOutcome::Final {
                delay_ms,
                destination: next_hop,
                payload: plain_body[4..4 + plen].to_vec(),
            }
        }
        FLAG_RELAY => {
            let mut next_hdr = vec![0u8; MIX_HDR_BYTES];
            next_hdr[0..MIX_REM_HDR_BYTES].copy_from_slice(rem_hdr);
            xor_in_place(&mut next_hdr, &mat.stream);
            let mut out = Vec::with_capacity(MIX_PACKET_BYTES);
            out.extend_from_slice(MIX_MAGIC);
            out.extend_from_slice(&next_hdr);
            out.extend_from_slice(&plain_body);
            MixPeelOutcome::Forward {
                delay_ms,
                next_hop,
                packet: out,
            }
        }
        _ => return Err(CoreError::Malformed),
    };

    Ok((replay_digest, outcome))
}

/// Peel one onion layer from a fixed-`32,768B` `STMIX1` packet, running ML-KEM
/// decapsulation + AEAD verification BEFORE consulting `replay_cache` so foreign
/// relays gain no pre-AEAD timing/error hop-linking oracle.
pub fn mix_peel_hop(
    wire: &[u8],
    relay_dk: &DecapsulationKey<MlKem1024>,
    replay_cache: &mut MixReplayCache,
) -> Result<MixPeelOutcome, CoreError> {
    if wire.len() != MIX_PACKET_BYTES || &wire[..6] != MIX_MAGIC {
        return Err(CoreError::Malformed);
    }
    let (verified_digest, outcome) = mix_peel_hop_verified(wire, relay_dk)?;
    // Consult & mark anti-replay digest ONLY after ML-KEM + AEAD authentication succeed.
    if replay_cache.contains(&verified_digest) {
        return Err(CoreError::Stale);
    }
    replay_cache.insert(verified_digest);
    Ok(outcome)
}

/// Generate a fixed-`32,768B` `STMIX1` cover decoy packet indistinguishable from live onion traffic.
pub fn generate_mix_decoy() -> Result<Vec<u8>, CoreError> {
    let ephem = DtnMlKemKeypair::generate()?;
    let (kem_ct, _) = encapsulate_mlkem(&ephem.ek_bytes).map_err(|_| CoreError::Malformed)?;
    let mut out = vec![0u8; MIX_PACKET_BYTES];
    out[0..6].copy_from_slice(MIX_MAGIC);
    out[6..6 + MLKEM_CT].copy_from_slice(&kem_ct);
    getrandom::fill(&mut out[6 + MLKEM_CT..]).map_err(|_| CoreError::Malformed)?;
    Ok(out)
}

/// Wire magic for 2027+ Synchronous 5-Hop Dual-KEM Post-Quantum Outfox Mixnet (`128 KiB`).
pub const MIX2_MAGIC: &[u8; 6] = b"STMIX2";
/// Fixed 5-hop cascade depth (1..=5 permitted for testing; 5 enforced in strategic mode).
pub const MIX2_MAX_HOPS: usize = 5;
/// Exact fixed `128 KiB` (`131,072 B`) `STMIX2` wire packet length.
pub const MIX2_PACKET_BYTES: usize = 131_072;
/// Maximum next-hop address / destination string length per hop (fits Tor v3 `.onion:443`).
pub const MIX2_MAX_NEXT_HOP_LEN: usize = 70;
const MIX2_SLOT_PT_LEN: usize = 128; // flags(1) + epoch(8) + body_mac(48) + addr_len(1) + next_hop(70)
const MIX2_SLOT_CT_LEN: usize = MIX2_SLOT_PT_LEN + crate::aead::ETM_TAG_LEN; // 176
const MIX2_MC_CT_LEN: usize = crate::kex_combiner::MCELIECE8192128F_CT_LEN; // 208
/// Per-hop Outfox header slot bytes: `ML-KEM-1024 CT (1568) + McEliece CT (208) + Slot EtM (176) = 1952`.
pub const MIX2_SLOT_BYTES: usize = MLKEM_CT + MIX2_MC_CT_LEN + MIX2_SLOT_CT_LEN;
const MIX2_HDR_BYTES: usize = MIX2_MAX_HOPS * MIX2_SLOT_BYTES; // 9760
const MIX2_REM_HDR_BYTES: usize = (MIX2_MAX_HOPS - 1) * MIX2_SLOT_BYTES; // 7808
const MIX2_BODY_BYTES: usize = MIX2_PACKET_BYTES - 6 - MIX2_HDR_BYTES; // 121306
/// Maximum inner payload bytes inside `STMIX2` (`121,302 B`; cleanly fits `98,304 B BP7AN2`).
pub const MIX2_MAX_PAYLOAD_BYTES: usize = MIX2_BODY_BYTES - 4;
const DOMAIN_MIX2_HOP_KDF: &[u8] = b"ST2027-MIX2-OUTFOX-HOP-KDF-v1";
const LOOPBACK_DEST_PREFIX: &str = "lpbk:";

/// Per-hop routing instruction for `STMIX2` (`ML-KEM-1024 + Classic McEliece 8192128f`).
#[derive(Clone)]
pub struct Mix2RouteHop {
    pub mlkem_ek: Vec<u8>,
    pub mceliece_ek: Vec<u8>,
    pub next_hop: String,
    pub epoch: u64,
}

/// Decoded outcome after peeling one `STMIX2` hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mix2PeelOutcome {
    Forward {
        epoch: u64,
        next_hop: String,
        packet: Vec<u8>,
    },
    Final {
        epoch: u64,
        destination: String,
        payload: Vec<u8>,
    },
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct Mix2HopMaterial {
    mlkem_ct: [u8; MLKEM_CT],
    mc_ct: [u8; MIX2_MC_CT_LEN],
    k_hdr: [u8; 32],
    iv_hdr: [u8; 16],
    mac_hdr: [u8; 48],
    k_body: [u8; 32],
    iv_body: [u8; 16],
    mac_body: [u8; 48],
    stream: Zeroizing<Vec<u8>>,
}

fn derive_mix2_hop_material(
    mlkem_ct: [u8; MLKEM_CT],
    mc_ct: [u8; MIX2_MC_CT_LEN],
    ss_mlkem: &[u8],
    ss_mc: &[u8],
) -> Result<Mix2HopMaterial, CoreError> {
    use crate::kex_combiner::sp800_227_key_combine;
    let mut ct_bind = Vec::with_capacity(MLKEM_CT + MIX2_MC_CT_LEN);
    ct_bind.extend_from_slice(&mlkem_ct);
    ct_bind.extend_from_slice(&mc_ct);

    let okm64 = sp800_227_key_combine(
        b"STMIX2-HOP-COMBINE-v1",
        ss_mlkem,
        ss_mc,
        None,
        &ct_bind,
        &ct_bind,
    )
    .map_err(|_| CoreError::Malformed)?;

    let hk = Hkdf::<Sha512>::new(Some(&ct_bind), &*okm64);
    let total_need = 192 + MIX2_HDR_BYTES;
    // HKDF-SHA512 expands up to 255 * 64 = 16,320 bytes (>= 192 + 9,760 = 9,952 bytes!).
    let mut expanded = Zeroizing::new(vec![0u8; total_need]);
    hk.expand(DOMAIN_MIX2_HOP_KDF, expanded.as_mut_slice())
        .map_err(|_| CoreError::Malformed)?;

    let mut k_hdr = [0u8; 32];
    k_hdr.copy_from_slice(&expanded[0..32]);
    let mut iv_hdr = [0u8; 16];
    iv_hdr.copy_from_slice(&expanded[32..48]);
    let mut mac_hdr = [0u8; 48];
    mac_hdr.copy_from_slice(&expanded[48..96]);
    let mut k_body = [0u8; 32];
    k_body.copy_from_slice(&expanded[96..128]);
    let mut iv_body = [0u8; 16];
    iv_body.copy_from_slice(&expanded[128..144]);
    let mut mac_body = [0u8; 48];
    mac_body.copy_from_slice(&expanded[144..192]);
    let stream = Zeroizing::new(expanded[192..total_need].to_vec());

    Ok(Mix2HopMaterial {
        mlkem_ct,
        mc_ct,
        k_hdr,
        iv_hdr,
        mac_hdr,
        k_body,
        iv_body,
        mac_body,
        stream,
    })
}

fn ctr_hmac_seal_fixed(
    enc_key: &[u8; 32],
    iv: &[u8; 16],
    mac_key: &[u8; 48],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 48]), CoreError> {
    use aes::Aes256;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use ctr::Ctr128BE;
    use hmac::{Hmac, KeyInit, Mac};
    let mut ct = plaintext.to_vec();
    let mut cipher = Ctr128BE::<Aes256>::new(&(*enc_key).into(), &(*iv).into());
    cipher.apply_keystream(&mut ct);
    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(mac_key)
        .map_err(|_| CoreError::Malformed)?;
    mac.update(b"ST2027-MIX2-ETM");
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(aad);
    mac.update(&ct);
    let tag: [u8; 48] = mac.finalize().into_bytes().into();
    Ok((ct, tag))
}

fn ctr_hmac_open_fixed(
    enc_key: &[u8; 32],
    iv: &[u8; 16],
    mac_key: &[u8; 48],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    use aes::Aes256;
    use ctr::cipher::{KeyIvInit, StreamCipher};
    use ctr::Ctr128BE;
    use hmac::{Hmac, KeyInit, Mac};
    if tag.len() != 48 {
        return Err(CoreError::Malformed);
    }
    let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(mac_key)
        .map_err(|_| CoreError::Malformed)?;
    mac.update(b"ST2027-MIX2-ETM");
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(aad);
    mac.update(ciphertext);
    mac.verify_slice(tag).map_err(|_| CoreError::BadSignature)?;
    let mut pt = Zeroizing::new(ciphertext.to_vec());
    let mut cipher = Ctr128BE::<Aes256>::new(&(*enc_key).into(), &(*iv).into());
    cipher.apply_keystream(&mut pt);
    Ok(pt)
}

/// Seal a payload (such as a `96 KiB BP7AN2` bundle) into an exact `128 KiB STMIX2` Outfox onion.
pub fn mix2_seal_onion(hops: &[Mix2RouteHop], payload: &[u8]) -> Result<Vec<u8>, CoreError> {
    use crate::kex_combiner::McEliece8192128fKeypair;
    let h = hops.len();
    if h == 0 || h > MIX2_MAX_HOPS || payload.is_empty() || payload.len() > MIX2_MAX_PAYLOAD_BYTES
    {
        return Err(CoreError::Malformed);
    }
    for hop in hops {
        let alen = hop.next_hop.len();
        if alen == 0
            || alen > MIX2_MAX_NEXT_HOP_LEN
            || hop.mlkem_ek.len() != crate::kem::MLKEM_PK
            || hop.mceliece_ek.len() != crate::kex_combiner::MCELIECE8192128F_PK_LEN
        {
            return Err(CoreError::Malformed);
        }
    }

    let mut mats = Vec::with_capacity(h);
    for hop in hops {
        let (ml_ct_v, ss_ml) =
            encapsulate_mlkem(&hop.mlkem_ek).map_err(|_| CoreError::Malformed)?;
        let ml_ct: [u8; MLKEM_CT] = ml_ct_v.try_into().map_err(|_| CoreError::Malformed)?;
        let (mc_ct_v, ss_mc) = McEliece8192128fKeypair::encapsulate(&hop.mceliece_ek)
            .map_err(|_| CoreError::Malformed)?;
        let mc_ct: [u8; MIX2_MC_CT_LEN] = mc_ct_v.try_into().map_err(|_| CoreError::Malformed)?;
        mats.push(derive_mix2_hop_material(ml_ct, mc_ct, ss_ml.as_slice(), &*ss_mc)?);
    }

    let mut filler = Zeroizing::new(Vec::<u8>::with_capacity((h - 1) * MIX2_SLOT_BYTES));
    for m in mats.iter().take(h - 1) {
        filler.extend_from_slice(&[0u8; MIX2_SLOT_BYTES]);
        let start = MIX2_HDR_BYTES - filler.len();
        xor_in_place(&mut filler, &m.stream[start..MIX2_HDR_BYTES]);
    }

    let mut hdr = Zeroizing::new(vec![0u8; MIX2_HDR_BYTES]);
    getrandom::fill(hdr.as_mut_slice()).map_err(|_| CoreError::OsRandom)?;
    if !filler.is_empty() {
        let tail_start = MIX2_HDR_BYTES - filler.len();
        hdr[tail_start..MIX2_HDR_BYTES].copy_from_slice(&filler);
    }

    let mut body = Zeroizing::new(vec![0u8; MIX2_BODY_BYTES]);
    getrandom::fill(body.as_mut_slice()).map_err(|_| CoreError::OsRandom)?;
    body[0..4].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    body[4..4 + payload.len()].copy_from_slice(payload);

    for i in (0..h).rev() {
        let m = &mats[i];
        let rem_aad = &hdr[MIX2_SLOT_BYTES..MIX2_HDR_BYTES];
        let (body_ct, body_tag) =
            ctr_hmac_seal_fixed(&m.k_body, &m.iv_body, &m.mac_body, rem_aad, &body)?;
        body.copy_from_slice(&body_ct);

        let mut pt_slot = Zeroizing::new([0u8; MIX2_SLOT_PT_LEN]);
        pt_slot[0] = if i + 1 == h { FLAG_FINAL } else { FLAG_RELAY };
        pt_slot[1..9].copy_from_slice(&hops[i].epoch.to_be_bytes());
        pt_slot[9..57].copy_from_slice(&body_tag);
        let addr = hops[i].next_hop.as_bytes();
        pt_slot[57] = addr.len() as u8;
        pt_slot[58..58 + addr.len()].copy_from_slice(addr);

        let mut slot_aad = Vec::with_capacity(MLKEM_CT + MIX2_MC_CT_LEN);
        slot_aad.extend_from_slice(&m.mlkem_ct);
        slot_aad.extend_from_slice(&m.mc_ct);
        let (slot_ct, slot_tag) =
            ctr_hmac_seal_fixed(&m.k_hdr, &m.iv_hdr, &m.mac_hdr, &slot_aad, &*pt_slot)?;

        hdr[0..MLKEM_CT].copy_from_slice(&m.mlkem_ct);
        hdr[MLKEM_CT..MLKEM_CT + MIX2_MC_CT_LEN].copy_from_slice(&m.mc_ct);
        hdr[MLKEM_CT + MIX2_MC_CT_LEN..MLKEM_CT + MIX2_MC_CT_LEN + MIX2_SLOT_PT_LEN]
            .copy_from_slice(&slot_ct);
        hdr[MLKEM_CT + MIX2_MC_CT_LEN + MIX2_SLOT_PT_LEN..MIX2_SLOT_BYTES]
            .copy_from_slice(&slot_tag);

        if i > 0 {
            let mut next_rem = Zeroizing::new(hdr[0..MIX2_REM_HDR_BYTES].to_vec());
            xor_in_place(&mut next_rem, &mats[i - 1].stream[0..MIX2_REM_HDR_BYTES]);
            hdr[MIX2_SLOT_BYTES..MIX2_HDR_BYTES].copy_from_slice(&next_rem);
        }
    }

    let mut out = Vec::with_capacity(MIX2_PACKET_BYTES);
    out.extend_from_slice(MIX2_MAGIC);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(&body);
    if out.len() != MIX2_PACKET_BYTES {
        return Err(CoreError::Malformed);
    }
    Ok(out)
}

/// Peel one `STMIX2` dual-KEM hop and return `(sha384_replay_digest, outcome)` without mutating state.
pub fn mix2_peel_hop_verified(
    wire: &[u8],
    mlkem_dk: &DecapsulationKey<MlKem1024>,
    mceliece_sk_bytes: &[u8],
) -> Result<([u8; 48], Mix2PeelOutcome), CoreError> {
    use crate::kex_combiner::McEliece8192128fKeypair;
    if wire.len() != MIX2_PACKET_BYTES || !crate::ct::ct_eq(&wire[..6], MIX2_MAGIC) {
        return Err(CoreError::Malformed);
    }
    let hdr = &wire[6..6 + MIX2_HDR_BYTES];
    let body_in = &wire[6 + MIX2_HDR_BYTES..MIX2_PACKET_BYTES];

    let mlkem_ct_arr: [u8; MLKEM_CT] = hdr[0..MLKEM_CT]
        .try_into()
        .map_err(|_| CoreError::Malformed)?;
    let mc_ct_arr: [u8; MIX2_MC_CT_LEN] = hdr[MLKEM_CT..MLKEM_CT + MIX2_MC_CT_LEN]
        .try_into()
        .map_err(|_| CoreError::Malformed)?;
    let slot_ct =
        &hdr[MLKEM_CT + MIX2_MC_CT_LEN..MLKEM_CT + MIX2_MC_CT_LEN + MIX2_SLOT_PT_LEN];
    let slot_tag = &hdr[MLKEM_CT + MIX2_MC_CT_LEN + MIX2_SLOT_PT_LEN..MIX2_SLOT_BYTES];
    let rem_hdr = &hdr[MIX2_SLOT_BYTES..MIX2_HDR_BYTES];

    let mut h_rep = Sha384::new();
    h_rep.update(b"STMIX2-REPLAY-v1");
    h_rep.update(mlkem_ct_arr);
    h_rep.update(mc_ct_arr);
    let replay_digest: [u8; 48] = h_rep.finalize().into();

    let ss_ml: SharedKey<MlKem1024> = mlkem_dk.decapsulate(&mlkem_ct_arr.into());
    let ss_mc = McEliece8192128fKeypair::decapsulate_with_sk_bytes(mceliece_sk_bytes, &mc_ct_arr)
        .map_err(|_| CoreError::Malformed)?;
    let mat = derive_mix2_hop_material(mlkem_ct_arr, mc_ct_arr, ss_ml.as_slice(), &*ss_mc)?;

    let mut slot_aad = Vec::with_capacity(MLKEM_CT + MIX2_MC_CT_LEN);
    slot_aad.extend_from_slice(&mlkem_ct_arr);
    slot_aad.extend_from_slice(&mc_ct_arr);
    let pt_slot = ctr_hmac_open_fixed(
        &mat.k_hdr,
        &mat.iv_hdr,
        &mat.mac_hdr,
        &slot_aad,
        slot_ct,
        slot_tag,
    )?;
    if pt_slot.len() != MIX2_SLOT_PT_LEN {
        return Err(CoreError::Malformed);
    }

    let flags = pt_slot[0];
    let epoch = u64::from_be_bytes(
        pt_slot[1..9]
            .try_into()
            .map_err(|_| CoreError::Malformed)?,
    );
    let body_tag = &pt_slot[9..57];
    let addr_len = pt_slot[57] as usize;
    if addr_len == 0 || addr_len > MIX2_MAX_NEXT_HOP_LEN {
        return Err(CoreError::Malformed);
    }
    let next_hop = std::str::from_utf8(&pt_slot[58..58 + addr_len])
        .map_err(|_| CoreError::Malformed)?
        .to_string();

    let plain_body = ctr_hmac_open_fixed(
        &mat.k_body,
        &mat.iv_body,
        &mat.mac_body,
        rem_hdr,
        body_in,
        body_tag,
    )?;
    if plain_body.len() != MIX2_BODY_BYTES {
        return Err(CoreError::Malformed);
    }

    let outcome = match flags {
        FLAG_FINAL => {
            let plen = u32::from_be_bytes([
                plain_body[0],
                plain_body[1],
                plain_body[2],
                plain_body[3],
            ]) as usize;
            if plen == 0 || plen > MIX2_MAX_PAYLOAD_BYTES {
                return Err(CoreError::Malformed);
            }
            Mix2PeelOutcome::Final {
                epoch,
                destination: next_hop,
                payload: plain_body[4..4 + plen].to_vec(),
            }
        }
        FLAG_RELAY => {
            let mut next_hdr = vec![0u8; MIX2_HDR_BYTES];
            next_hdr[0..MIX2_REM_HDR_BYTES].copy_from_slice(rem_hdr);
            xor_in_place(&mut next_hdr, &mat.stream);
            let mut out = Vec::with_capacity(MIX2_PACKET_BYTES);
            out.extend_from_slice(MIX2_MAGIC);
            out.extend_from_slice(&next_hdr);
            out.extend_from_slice(&plain_body);
            if out.len() != MIX2_PACKET_BYTES {
                return Err(CoreError::Malformed);
            }
            Mix2PeelOutcome::Forward {
                epoch,
                next_hop,
                packet: out,
            }
        }
        _ => return Err(CoreError::Malformed),
    };
    Ok((replay_digest, outcome))
}

/// Generate a fixed-`128 KiB` (`131,072 B`) `STMIX2` cover decoy packet indistinguishable from live traffic.
pub fn generate_mix2_decoy() -> Result<Vec<u8>, CoreError> {
    static DUMMY_MC_EK: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let ephem_ml = DtnMlKemKeypair::generate()?;
    let (ml_ct, _) =
        encapsulate_mlkem(&ephem_ml.ek_bytes).map_err(|_| CoreError::Malformed)?;
    let mc_ek = DUMMY_MC_EK.get_or_init(|| {
        crate::kex_combiner::McEliece8192128fKeypair::generate()
            .expect("OS CSPRNG for ephemeral STMIX2 decoy PK")
            .0
    });
    let (mc_ct, _) = crate::kex_combiner::McEliece8192128fKeypair::encapsulate(mc_ek)
        .map_err(|_| CoreError::Malformed)?;
    let mut out = vec![0u8; MIX2_PACKET_BYTES];
    out[0..6].copy_from_slice(MIX2_MAGIC);
    out[6..6 + MLKEM_CT].copy_from_slice(&ml_ct);
    out[6 + MLKEM_CT..6 + MLKEM_CT + MIX2_MC_CT_LEN].copy_from_slice(&mc_ct);
    getrandom::fill(&mut out[6 + MLKEM_CT + MIX2_MC_CT_LEN..])
        .map_err(|_| CoreError::OsRandom)?;
    Ok(out)
}

fn csprng_u64() -> Result<u64, CoreError> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|_| CoreError::OsRandom)?;
    Ok(u64::from_le_bytes(b))
}

/// Unbiased CSPRNG Fisher-Yates shuffle so mix batch ordering never leaks arrival sequence.
pub fn csprng_shuffle<T>(items: &mut [T]) -> Result<(), CoreError> {
    for i in (1..items.len()).rev() {
        let bound = (i + 1) as u64;
        let zone = u64::MAX - (u64::MAX % bound);
        let j = loop {
            let r = csprng_u64()?;
            if r < zone {
                break (r % bound) as usize;
            }
        };
        items.swap(i, j);
    }
    Ok(())
}

/// Sample non-negative discrete differential-privacy cover count `base + |Lap(scale)|` bounded by `[min_d, max_d]`.
pub fn sample_dp_dummy_count(min_d: usize, max_d: usize, scale: f64) -> Result<usize, CoreError> {
    if min_d >= max_d {
        return Ok(min_d);
    }
    let u = ((csprng_u64()? >> 11) as f64 + 1.0) / ((1u64 << 53) as f64 + 1.0);
    let noise = (-scale.max(0.5) * u.ln()).round() as usize;
    Ok(min_d.saturating_add(noise).min(max_d))
}

/// Secret loopback heartbeat probe to detect active $n-1$ (blending / selective delay) attacks.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Stmix2LoopbackProbe {
    pub epoch: u64,
    pub nonce: [u8; 32],
}

impl Stmix2LoopbackProbe {
    pub fn build_packet(epoch: u64, hops: &[Mix2RouteHop]) -> Result<(Self, Vec<u8>), CoreError> {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| CoreError::OsRandom)?;
        let mut hops_with_loop = hops.to_vec();
        if let Some(last) = hops_with_loop.last_mut() {
            last.next_hop = format!("{LOOPBACK_DEST_PREFIX}{}", hex_encode_32(&nonce));
            last.epoch = epoch;
        }
        let mut probe_payload = Vec::with_capacity(56);
        probe_payload.extend_from_slice(b"ST2027-LOOPPROBE");
        probe_payload.extend_from_slice(&epoch.to_be_bytes());
        probe_payload.extend_from_slice(&nonce);
        let pkt = mix2_seal_onion(&hops_with_loop, &probe_payload)?;
        Ok((Self { epoch, nonce }, pkt))
    }

    pub fn matches_final(destination: &str, payload: &[u8]) -> Option<(u64, [u8; 32])> {
        if !destination.starts_with(LOOPBACK_DEST_PREFIX) || payload.len() != 56 {
            return None;
        }
        if &payload[..16] != b"ST2027-LOOPPROBE" {
            return None;
        }
        let epoch = u64::from_be_bytes(payload[16..24].try_into().ok()?);
        let nonce: [u8; 32] = payload[24..56].try_into().ok()?;
        let expected_dest = format!("{LOOPBACK_DEST_PREFIX}{}", hex_encode_32(&nonce));
        if crate::ct::ct_eq(destination.as_bytes(), expected_dest.as_bytes()) {
            Some((epoch, nonce))
        } else {
            None
        }
    }
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Active $n-1$ blending defense alert when expected loopback heartbeat fails to return in epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpochFlushStatus {
    Clean { forwarded: usize, delivered: usize, dp_dummies_added: usize },
    BlendingAttackAbort { missing_probes: usize },
}

/// Flushed output of a synchronous `STMIX2` epoch: `(status, forwards, final_deliveries)`.
pub type EpochFlushOutput = (EpochFlushStatus, Vec<(String, Vec<u8>)>, Vec<(String, Vec<u8>)>);

/// Synchronous Epoch Mix Batcher: accumulates packets for epoch $E$, verifies expected
/// loop-back probes returned (failing closed on missing probes against $n-1$ blending),
/// injects DP cover packets (`generate_mix2_decoy`), and CSPRNG-shuffles the outgoing batch.
pub struct Stmix2EpochBatcher {
    pub epoch: u64,
    pub dp_min_dummies: usize,
    pub dp_max_dummies: usize,
    pub dp_scale: f64,
    forwards: Vec<(String, Vec<u8>)>,
    finals: Vec<(String, Vec<u8>)>,
    expected_probes: Vec<[u8; 32]>,
    observed_probes: Vec<[u8; 32]>,
}

impl Stmix2EpochBatcher {
    pub fn new(epoch: u64, dp_min_dummies: usize, dp_max_dummies: usize, dp_scale: f64) -> Self {
        Self {
            epoch,
            dp_min_dummies,
            dp_max_dummies,
            dp_scale,
            forwards: Vec::new(),
            finals: Vec::new(),
            expected_probes: Vec::new(),
            observed_probes: Vec::new(),
        }
    }

    pub fn register_expected_probe(&mut self, probe: &Stmix2LoopbackProbe) {
        if probe.epoch == self.epoch {
            self.expected_probes.push(probe.nonce);
        }
    }

    pub fn push_peeled(&mut self, outcome: Mix2PeelOutcome) -> Result<bool, CoreError> {
        match outcome {
            Mix2PeelOutcome::Forward {
                epoch,
                next_hop,
                packet,
            } => {
                if epoch != self.epoch {
                    return Err(CoreError::Stale);
                }
                self.forwards.push((next_hop, packet));
                Ok(false)
            }
            Mix2PeelOutcome::Final {
                epoch,
                destination,
                payload,
            } => {
                if epoch != self.epoch {
                    return Err(CoreError::Stale);
                }
                if let Some((probe_ep, probe_nonce)) =
                    Stmix2LoopbackProbe::matches_final(&destination, &payload)
                {
                    if probe_ep == self.epoch {
                        self.observed_probes.push(probe_nonce);
                        return Ok(true);
                    }
                    return Err(CoreError::Stale);
                }
                self.finals.push((destination, payload));
                Ok(false)
            }
        }
    }

    /// Flush the epoch batch: aborts fail-closed (quarantining real packets) if ANY expected
    /// self-addressed loopback probe went missing ($n-1$ blending detection).
    pub fn flush_batch(&mut self, dummy_targets: &[String]) -> Result<EpochFlushOutput, CoreError>
    {
        let mut missing = 0usize;
        for exp in &self.expected_probes {
            let found = self
                .observed_probes
                .iter()
                .any(|obs| crate::ct::ct_eq(obs, exp));
            if !found {
                missing += 1;
            }
        }
        if missing > 0 {
            self.forwards.clear();
            self.finals.clear();
            self.expected_probes.clear();
            self.observed_probes.clear();
            return Ok((
                EpochFlushStatus::BlendingAttackAbort {
                    missing_probes: missing,
                },
                Vec::new(),
                Vec::new(),
            ));
        }

        let dp_count = if dummy_targets.is_empty() {
            0
        } else {
            sample_dp_dummy_count(self.dp_min_dummies, self.dp_max_dummies, self.dp_scale)?
        };
        for i in 0..dp_count {
            let target = dummy_targets[i % dummy_targets.len()].clone();
            let decoy = generate_mix2_decoy()?;
            self.forwards.push((target, decoy));
        }
        csprng_shuffle(&mut self.forwards)?;
        let fwd = core::mem::take(&mut self.forwards);
        let fin = core::mem::take(&mut self.finals);
        self.expected_probes.clear();
        self.observed_probes.clear();
        Ok((
            EpochFlushStatus::Clean {
                forwarded: fwd.len(),
                delivered: fin.len(),
                dp_dummies_added: dp_count,
            },
            fwd,
            fin,
        ))
    }
}

/// Wire magic for signed Quorum Epoch Manifest (`ST2027EP`).
pub const EPOCH_MANIFEST_MAGIC: &[u8; 8] = b"ST2027EP";
/// ML-DSA-87 signature domain for Quorum Epoch Manifests.
pub const EPOCH_MANIFEST_DOMAIN: &[u8] = b"ST2027-EPOCH-MANIFEST-v1";
const EPOCH_MANIFEST_MAX_SIGS: usize = 32;

/// Cryptographically signed Quorum Epoch Manifest anchoring synchronous `STMIX2` rounds
/// without trusting raw wall-clock NTP responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochManifest {
    pub epoch: u64,
    pub epoch_duration_ms: u64,
    pub issued_unix_ms: u64,
    pub expires_unix_ms: u64,
    /// Pairs of `(SHA-256(signer_mldsa87_pk), ML-DSA-87 signature over canonical_bytes)`.
    pub signatures: Vec<([u8; 32], Vec<u8>)>,
}

impl EpochManifest {
    pub fn new(
        epoch: u64,
        epoch_duration_ms: u64,
        issued_unix_ms: u64,
        expires_unix_ms: u64,
    ) -> Result<Self, CoreError> {
        if epoch_duration_ms == 0 || expires_unix_ms <= issued_unix_ms {
            return Err(CoreError::Malformed);
        }
        Ok(Self {
            epoch,
            epoch_duration_ms,
            issued_unix_ms,
            expires_unix_ms,
            signatures: Vec::new(),
        })
    }

    fn canonical_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        out.extend_from_slice(EPOCH_MANIFEST_MAGIC);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.epoch_duration_ms.to_be_bytes());
        out.extend_from_slice(&self.issued_unix_ms.to_be_bytes());
        out.extend_from_slice(&self.expires_unix_ms.to_be_bytes());
        out
    }

    pub fn sign_append(&mut self, signer: &crate::auth::AuthSigner) -> Result<(), CoreError> {
        use sha2::{Digest, Sha256};

        if self.signatures.len() >= EPOCH_MANIFEST_MAX_SIGS {
            return Err(CoreError::Oversize);
        }
        let pk = signer.verifying_bytes();
        if pk.len() != MLDSA87_PK {
            return Err(CoreError::Malformed);
        }
        let pk_hash: [u8; 32] = Sha256::digest(&pk).into();
        let body = self.canonical_body();
        let sig = signer.sign(EPOCH_MANIFEST_DOMAIN, &body)?;
        self.signatures.push((pk_hash, sig));
        Ok(())
    }

    /// Verify freshness (`issued_unix_ms <= now_unix_ms <= expires_unix_ms`) and at least
    /// `threshold` distinct pinned quorum authority `ML-DSA-87` signatures.
    pub fn verify_quorum(
        &self,
        pinned_pks: &[Vec<u8>],
        threshold: usize,
        now_unix_ms: u64,
    ) -> Result<(), CoreError> {
        use sha2::{Digest, Sha256};

        if self.epoch_duration_ms == 0
            || threshold == 0
            || pinned_pks.len() < threshold
            || now_unix_ms < self.issued_unix_ms
            || now_unix_ms > self.expires_unix_ms
        {
            return Err(CoreError::Stale);
        }

        let body = self.canonical_body();
        let mut valid_signers: Vec<[u8; 32]> = Vec::new();
        for pk_bytes in pinned_pks {
            if pk_bytes.len() != MLDSA87_PK {
                return Err(CoreError::Malformed);
            }
            let vk = Mldsa87VerifyingKey::from_bytes(pk_bytes)?;
            let pk_hash: [u8; 32] = Sha256::digest(pk_bytes).into();
            if valid_signers.iter().any(|seen| crate::ct::ct_eq(seen, &pk_hash)) {
                continue;
            }
            for (sig_pk_hash, sig) in &self.signatures {
                if crate::ct::ct_eq(sig_pk_hash, &pk_hash)
                    && vk.verify(EPOCH_MANIFEST_DOMAIN, &body, sig).is_ok()
                {
                    valid_signers.push(pk_hash);
                    break;
                }
            }
        }
        if valid_signers.len() >= threshold {
            Ok(())
        } else {
            Err(CoreError::AuthRequired)
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        if self.signatures.len() > EPOCH_MANIFEST_MAX_SIGS {
            return Err(CoreError::Oversize);
        }
        let mut out = self.canonical_body();
        out.push(self.signatures.len() as u8);
        for (pk_hash, sig) in &self.signatures {
            if sig.len() != MLDSA87_SIG {
                return Err(CoreError::Malformed);
            }
            out.extend_from_slice(pk_hash);
            out.extend_from_slice(&(sig.len() as u16).to_be_bytes());
            out.extend_from_slice(sig);
        }
        Ok(out)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() < 41 || !crate::ct::ct_eq(&raw[..8], EPOCH_MANIFEST_MAGIC) {
            return Err(CoreError::Malformed);
        }
        let epoch = u64::from_be_bytes(raw[8..16].try_into().unwrap());
        let epoch_duration_ms = u64::from_be_bytes(raw[16..24].try_into().unwrap());
        let issued_unix_ms = u64::from_be_bytes(raw[24..32].try_into().unwrap());
        let expires_unix_ms = u64::from_be_bytes(raw[32..40].try_into().unwrap());
        let sig_count = raw[40] as usize;
        if epoch_duration_ms == 0
            || expires_unix_ms <= issued_unix_ms
            || sig_count > EPOCH_MANIFEST_MAX_SIGS
        {
            return Err(CoreError::Malformed);
        }
        let mut off = 41usize;
        let mut signatures = Vec::with_capacity(sig_count);
        for _ in 0..sig_count {
            if raw.len().saturating_sub(off) < 34 {
                return Err(CoreError::Malformed);
            }
            let mut pk_hash = [0u8; 32];
            pk_hash.copy_from_slice(&raw[off..off + 32]);
            off += 32;
            let sig_len = u16::from_be_bytes(raw[off..off + 2].try_into().unwrap()) as usize;
            off += 2;
            if sig_len != MLDSA87_SIG || raw.len().saturating_sub(off) < sig_len {
                return Err(CoreError::Malformed);
            }
            let sig = raw[off..off + sig_len].to_vec();
            off += sig_len;
            signatures.push((pk_hash, sig));
        }
        if off != raw.len() {
            return Err(CoreError::Malformed);
        }
        Ok(Self {
            epoch,
            epoch_duration_ms,
            issued_unix_ms,
            expires_unix_ms,
            signatures,
        })
    }
}

/// Constant-Rate `STMIX2` Epoch Transmit Scheduler: guarantees an exact fixed `quota_per_epoch`
/// of uniform `131,072 B` packets per synchronous epoch regardless of real traffic volume.
pub struct EpochTxScheduler {
    pub quota_per_epoch: usize,
    queue: std::collections::VecDeque<Vec<u8>>,
}

impl EpochTxScheduler {
    pub fn new(quota_per_epoch: usize) -> Result<Self, CoreError> {
        if quota_per_epoch == 0 || quota_per_epoch > 4096 {
            return Err(CoreError::Malformed);
        }
        Ok(Self {
            quota_per_epoch,
            queue: std::collections::VecDeque::new(),
        })
    }

    pub fn enqueue(&mut self, packet: Vec<u8>) -> Result<(), CoreError> {
        if packet.len() != MIX2_PACKET_BYTES {
            return Err(CoreError::Oversize);
        }
        self.queue.push_back(packet);
        Ok(())
    }

    pub fn queued_len(&self) -> usize {
        self.queue.len()
    }

    /// Pop up to `quota_per_epoch` queued real `STMIX2` packets, fill all remaining slots
    /// with `generate_mix2_decoy()`, and CSPRNG-shuffle the outgoing epoch batch.
    pub fn pop_epoch_batch(&mut self) -> Result<Vec<Vec<u8>>, CoreError> {
        let mut batch = Vec::with_capacity(self.quota_per_epoch);
        for _ in 0..self.quota_per_epoch {
            if let Some(real_pkt) = self.queue.pop_front() {
                batch.push(real_pkt);
            } else {
                batch.push(generate_mix2_decoy()?);
            }
        }
        csprng_shuffle(&mut batch)?;
        Ok(batch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthSigner, Mldsa87SigningKey};
    use crate::dtn_bundle::DtnBundle;

    fn ek_arr(kp: &DtnMlKemKeypair) -> [u8; MLKEM_PK] {
        kp.ek_bytes.as_slice().try_into().unwrap()
    }

    #[test]
    fn four_hop_pq_mixnet_preserves_size_unlinkability_and_nests_bp7an1() {
        let mut keypairs = Vec::new();
        for _ in 0..4 {
            keypairs.push(DtnMlKemKeypair::generate().unwrap());
        }
        let mut caches: Vec<MixReplayCache> = (0..4).map(|_| MixReplayCache::new(128)).collect();

        let (sender_sk, sender_vk) = Mldsa87SigningKey::generate().unwrap();
        let recip_dtn = DtnMlKemKeypair::generate().unwrap();
        let inner_bundle = DtnBundle::create_0rtt_with_signer(
            "dtn://alpha.nc3",
            "dtn://bravo.nc3",
            "dtn://alpha.nc3",
            1_700_000_000_000,
            42,
            86_400_000,
            16,
            &recip_dtn.ek_bytes,
            &AuthSigner::SoftwareOrTpmUnsealed(sender_sk),
            b"GPA-RESISTANT-MIX-PAYLOAD",
        )
        .unwrap();
        let bp7an1 = inner_bundle
            .to_anonymous_bytes(&recip_dtn.ek_bytes, None)
            .unwrap();
        assert_eq!(bp7an1.len(), crate::dtn_bundle::DTN_ANON_MIN_BUCKET);

        let route = vec![
            MixRouteHop {
                node_ek: ek_arr(&keypairs[0]),
                next_hop: "relay1.onion:9101".to_string(),
                delay_ms: 120,
            },
            MixRouteHop {
                node_ek: ek_arr(&keypairs[1]),
                next_hop: "relay2.onion:9102".to_string(),
                delay_ms: 240,
            },
            MixRouteHop {
                node_ek: ek_arr(&keypairs[2]),
                next_hop: "relay3.onion:9103".to_string(),
                delay_ms: 360,
            },
            MixRouteHop {
                node_ek: ek_arr(&keypairs[3]),
                next_hop: "bravo.drop".to_string(),
                delay_ms: 480,
            },
        ];

        let p0 = mix_seal_onion(&route, &bp7an1).unwrap();
        let decoy = generate_mix_decoy().unwrap();
        assert_eq!(p0.len(), MIX_PACKET_BYTES);
        assert_eq!(decoy.len(), MIX_PACKET_BYTES);
        assert!(!p0.windows(16).any(|w| w == b"relay1.onion:910"));
        assert!(!p0.windows(10).any(|w| w == b"bravo.drop"));
        assert!(!p0.windows(6).any(|w| w == b"BP7AN1"));

        let MixPeelOutcome::Forward {
            delay_ms: d0,
            next_hop: n0,
            packet: p1,
        } = mix_peel_hop(&p0, &keypairs[0].dk, &mut caches[0]).unwrap()
        else {
            panic!("hop 0 must forward");
        };
        assert_eq!(
            (d0, n0.as_str(), p1.len()),
            (120, "relay1.onion:9101", MIX_PACKET_BYTES)
        );
        assert_ne!(&p0[6..128], &p1[6..128]);

        // Replay of p0 fails closed at hop 0.
        assert_eq!(
            mix_peel_hop(&p0, &keypairs[0].dk, &mut caches[0]),
            Err(CoreError::Stale)
        );

        let MixPeelOutcome::Forward {
            delay_ms: d1,
            next_hop: n1,
            packet: p2,
        } = mix_peel_hop(&p1, &keypairs[1].dk, &mut caches[1]).unwrap()
        else {
            panic!("hop 1 must forward");
        };
        assert_eq!(
            (d1, n1.as_str(), p2.len()),
            (240, "relay2.onion:9102", MIX_PACKET_BYTES)
        );

        let MixPeelOutcome::Forward {
            delay_ms: d2,
            next_hop: n2,
            packet: p3,
        } = mix_peel_hop(&p2, &keypairs[2].dk, &mut caches[2]).unwrap()
        else {
            panic!("hop 2 must forward");
        };
        assert_eq!(
            (d2, n2.as_str(), p3.len()),
            (360, "relay3.onion:9103", MIX_PACKET_BYTES)
        );

        // Corrupting trailing header bytes before final peel fails AEAD and does NOT poison replay cache.
        let mut tampered_p3 = p3.clone();
        tampered_p3[6 + MIX_SLOT_BYTES + 10] ^= 0xFF;
        assert_eq!(
            mix_peel_hop(&tampered_p3, &keypairs[3].dk, &mut caches[3]),
            Err(CoreError::Malformed)
        );

        let MixPeelOutcome::Final {
            delay_ms: d3,
            destination,
            payload: recovered_bp7an1,
        } = mix_peel_hop(&p3, &keypairs[3].dk, &mut caches[3]).unwrap()
        else {
            panic!("hop 3 must finalize");
        };
        assert_eq!((d3, destination.as_str()), (480, "bravo.drop"));
        assert_eq!(recovered_bp7an1, bp7an1);

        let (opened_bundle, pt) = DtnBundle::from_anonymous_bytes_pinned(
            &recovered_bp7an1,
            &recip_dtn.dk,
            &sender_vk.to_bytes(),
        )
        .unwrap();
        assert_eq!(pt, b"GPA-RESISTANT-MIX-PAYLOAD");
        assert_eq!(opened_bundle.primary.source_eid, "dtn://alpha.nc3");

        // Decoy fails closed cleanly.
        assert!(mix_peel_hop(&decoy, &keypairs[0].dk, &mut caches[0]).is_err());
    }

    #[test]
    fn two_hop_partial_route_preserves_exact_wire_size() {
        let k0 = DtnMlKemKeypair::generate().unwrap();
        let k1 = DtnMlKemKeypair::generate().unwrap();
        let mut c0 = MixReplayCache::new(64);
        let mut c1 = MixReplayCache::new(64);
        let route = vec![
            MixRouteHop {
                node_ek: ek_arr(&k0),
                next_hop: "hop1".to_string(),
                delay_ms: 10,
            },
            MixRouteHop {
                node_ek: ek_arr(&k1),
                next_hop: "dest".to_string(),
                delay_ms: 20,
            },
        ];
        let pkt = mix_seal_onion(&route, b"TWO-HOP-OK").unwrap();
        assert_eq!(pkt.len(), MIX_PACKET_BYTES);
        let MixPeelOutcome::Forward { packet: mid, .. } =
            mix_peel_hop(&pkt, &k0.dk, &mut c0).unwrap()
        else {
            panic!("expected forward");
        };
        assert_eq!(mid.len(), MIX_PACKET_BYTES);
        let MixPeelOutcome::Final { payload, .. } = mix_peel_hop(&mid, &k1.dk, &mut c1).unwrap()
        else {
            panic!("expected final");
        };
        assert_eq!(payload, b"TWO-HOP-OK");
    }

    #[test]
    fn full_tor_v3_onion_addresses_fit_and_peel_across_four_hops() {
        let keys: Vec<DtnMlKemKeypair> = (0..4)
            .map(|_| DtnMlKemKeypair::generate().unwrap())
            .collect();
        let onions = [
            "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion:443",
            "4ygfwx6dgix5impvg2j463vlfa2hgiivdot6ohoon6duko5waavs5zid.onion:443",
            "q2bxgrl3d5caayot3km4lotxrrw2w4niz4fsghthgbvl2rh3eydum6ad.onion:443",
            "enaxd67giwiaejfeln3offt7cqsonyn6mux4bq53an6skb2fsdedqhid.onion:443",
        ];
        assert!(onions[0].len() == 66 && onions[0].len() <= MIX_MAX_NEXT_HOP_LEN);
        let route: Vec<MixRouteHop> = keys
            .iter()
            .zip(onions.iter())
            .enumerate()
            .map(|(idx, (k, addr))| MixRouteHop {
                node_ek: ek_arr(k),
                next_hop: (*addr).to_string(),
                delay_ms: ((idx + 1) * 50) as u32,
            })
            .collect();
        let mut pkt = mix_seal_onion(&route, b"TOR-V3-ONION-MIX-PAYLOAD").unwrap();
        assert_eq!(pkt.len(), MIX_PACKET_BYTES);
        for (idx, k) in keys.iter().enumerate() {
            let (_digest, outcome) = mix_peel_hop_verified(&pkt, &k.dk).unwrap();
            match outcome {
                MixPeelOutcome::Forward {
                    next_hop, packet, ..
                } => {
                    assert_eq!(next_hop, onions[idx]);
                    assert_eq!(packet.len(), MIX_PACKET_BYTES);
                    pkt = packet;
                }
                MixPeelOutcome::Final {
                    destination,
                    payload,
                    ..
                } => {
                    assert_eq!(idx, 3);
                    assert_eq!(destination, onions[3]);
                    assert_eq!(payload, b"TOR-V3-ONION-MIX-PAYLOAD");
                    return;
                }
            }
        }
        panic!("did not reach final onion hop");
    }

    #[test]
    fn five_hop_stmix2_outfox_nests_bp7an2_and_detects_n_minus_1_blending() {
        use crate::auth::{AuthSigner, Mldsa87SigningKey, SlhDsa256sSigningKey};
        use crate::kex_combiner::{Hqc256Keypair, McEliece8192128fKeypair};

        let mut ml_keys = Vec::with_capacity(5);
        let mut mc_keys = Vec::with_capacity(5);
        let mut caches: Vec<MixReplayCache> = (0..5).map(|_| MixReplayCache::new(64)).collect();
        for _ in 0..5 {
            ml_keys.push(DtnMlKemKeypair::generate().unwrap());
            mc_keys.push(McEliece8192128fKeypair::generate().unwrap());
        }

        // Prepare inner 96 KiB BP7AN2 bundle
        let recip_ml = DtnMlKemKeypair::generate().unwrap();
        let (recip_hqc_ek, recip_hqc_sk) = Hqc256Keypair::generate().unwrap();
        let (s_mldsa_sk, s_mldsa_vk) = Mldsa87SigningKey::generate().unwrap();
        let signer = AuthSigner::SoftwareOrTpmUnsealed(s_mldsa_sk);
        let (s_slh_sk, s_slh_vk) = SlhDsa256sSigningKey::generate().unwrap();
        let bundle = DtnBundle::new_plaintext(
            "dtn://alpha.nc3",
            "dtn://bravo.nc3",
            "dtn://alpha.nc3",
            1_700_000_000_000,
            99,
            86_400_000,
            16,
            b"STMIX2-BP7AN2-NUCLEAR-GRADE-DIRECTIVE",
        )
        .unwrap();
        let bp7an2 = bundle
            .seal_anonymous_v2(
                &recip_ml.ek_bytes,
                &recip_hqc_ek,
                &signer,
                &s_slh_sk,
                None,
                None,
            )
            .unwrap();
        assert_eq!(bp7an2.len(), crate::dtn_bundle::DTN_ANON_V2_BUCKET_BYTES);

        let onions = [
            "hop1.onion:443",
            "hop2.onion:443",
            "hop3.onion:443",
            "hop4.onion:443",
            "drop5.onion:443",
        ];
        let epoch = 42_000u64;
        let route: Vec<Mix2RouteHop> = (0..5)
            .map(|i| Mix2RouteHop {
                mlkem_ek: ml_keys[i].ek_bytes.clone(),
                mceliece_ek: mc_keys[i].0.clone(),
                next_hop: onions[i].to_string(),
                epoch,
            })
            .collect();

        let mut pkt = mix2_seal_onion(&route, &bp7an2).unwrap();
        assert_eq!(pkt.len(), MIX2_PACKET_BYTES);
        let decoy = generate_mix2_decoy().unwrap();
        assert_eq!(decoy.len(), MIX2_PACKET_BYTES);
        assert!(mix2_peel_hop_verified(&decoy, &ml_keys[0].dk, mc_keys[0].1.secret_key_bytes()).is_err());

        for i in 0..5 {
            let (tag, outcome) =
                mix2_peel_hop_verified(&pkt, &ml_keys[i].dk, mc_keys[i].1.secret_key_bytes())
                    .expect("peel hop");
            assert!(caches[i].insert_if_new(tag), "fresh tag");
            assert!(!caches[i].insert_if_new(tag), "replay rejected");
            match outcome {
                Mix2PeelOutcome::Forward {
                    epoch: ep,
                    next_hop,
                    packet,
                } => {
                    assert_eq!(ep, epoch);
                    assert_eq!(next_hop, onions[i]);
                    assert_eq!(packet.len(), MIX2_PACKET_BYTES);
                    pkt = packet;
                }
                Mix2PeelOutcome::Final {
                    epoch: ep,
                    destination,
                    payload,
                } => {
                    assert_eq!(i, 4);
                    assert_eq!(ep, epoch);
                    assert_eq!(destination, "drop5.onion:443");
                    assert_eq!(payload, bp7an2);
                    let (_b, recovered) = DtnBundle::open_anonymous_v2_pinned(
                        &payload,
                        &recip_ml.dk,
                        &recip_ml.ek_bytes,
                        &recip_hqc_sk,
                        &s_mldsa_vk.to_bytes(),
                        &s_slh_vk.to_bytes(),
                        None,
                        None,
                    )
                    .unwrap();
                    assert_eq!(recovered, b"STMIX2-BP7AN2-NUCLEAR-GRADE-DIRECTIVE");
                    break;
                }
            }
        }

        // Verify Stmix2EpochBatcher DP dummies + loopback n-1 detection
        let (probe, probe_pkt) = Stmix2LoopbackProbe::build_packet(epoch, &route).unwrap();
        let mut p_walk = probe_pkt;
        let mut final_probe_outcome = None;
        for i in 0..5 {
            let (_, out) =
                mix2_peel_hop_verified(&p_walk, &ml_keys[i].dk, mc_keys[i].1.secret_key_bytes())
                    .unwrap();
            match out {
                Mix2PeelOutcome::Forward { packet, .. } => p_walk = packet,
                fin @ Mix2PeelOutcome::Final { .. } => {
                    final_probe_outcome = Some(fin);
                    break;
                }
            }
        }
        let mut batcher_ok = Stmix2EpochBatcher::new(epoch, 2, 4, 1.0);
        batcher_ok.register_expected_probe(&probe);
        assert!(batcher_ok.push_peeled(final_probe_outcome.unwrap()).unwrap());
        let (st_ok, fwd_ok, _) = batcher_ok.flush_batch(&["next.onion:443".into()]).unwrap();
        assert!(matches!(
            st_ok,
            EpochFlushStatus::Clean {
                dp_dummies_added,
                ..
            } if (2..=4).contains(&dp_dummies_added)
        ));
        assert!(fwd_ok.iter().all(|(_, b)| b.len() == MIX2_PACKET_BYTES));

        // Missing loopback probe triggers BlendingAttackAbort and quarantines real traffic!
        let mut batcher_attack = Stmix2EpochBatcher::new(epoch, 1, 2, 1.0);
        batcher_attack.register_expected_probe(&probe);
        batcher_attack
            .push_peeled(Mix2PeelOutcome::Forward {
                epoch,
                next_hop: "victim.onion:443".into(),
                packet: vec![0u8; MIX2_PACKET_BYTES],
            })
            .unwrap();
        let (st_abort, fwd_abort, fin_abort) =
            batcher_attack.flush_batch(&["next.onion:443".into()]).unwrap();
        assert_eq!(
            st_abort,
            EpochFlushStatus::BlendingAttackAbort { missing_probes: 1 }
        );
        assert!(fwd_abort.is_empty());
        assert!(fin_abort.is_empty());
    }

    #[test]
    fn test_epoch_manifest_quorum_and_constant_rate_tx_scheduler() {
        let (sk1, vk1) = crate::auth::Mldsa87SigningKey::generate().unwrap();
        let (sk2, vk2) = crate::auth::Mldsa87SigningKey::generate().unwrap();
        let (_sk3, vk3) = crate::auth::Mldsa87SigningKey::generate().unwrap();
        let s1 = crate::auth::AuthSigner::SoftwareOrTpmUnsealed(sk1);
        let s2 = crate::auth::AuthSigner::SoftwareOrTpmUnsealed(sk2);

        let mut manifest = EpochManifest::new(42, 60_000, 1_790_000_000_000, 1_790_000_120_000).unwrap();
        manifest.sign_append(&s1).unwrap();
        manifest.sign_append(&s2).unwrap();
        // Duplicate signature by s1 must not count twice toward threshold
        manifest.sign_append(&s1).unwrap();

        let wire = manifest.to_bytes().unwrap();
        let parsed = EpochManifest::from_bytes(&wire).unwrap();
        let pins = vec![vk1.to_bytes(), vk2.to_bytes(), vk3.to_bytes()];

        // Threshold 2 passes within validity window
        parsed.verify_quorum(&pins, 2, 1_790_000_050_000).unwrap();
        // Threshold 3 fails (only 2 distinct quorum signers signed)
        assert!(parsed.verify_quorum(&pins, 3, 1_790_000_050_000).is_err());
        // Expired clock fails
        assert!(parsed.verify_quorum(&pins, 2, 1_790_000_200_000).is_err());
        // Tampered manifest fails ML-DSA-87 verify
        let mut corrupted = wire.clone();
        corrupted[10] ^= 0x01;
        let bad = EpochManifest::from_bytes(&corrupted).unwrap();
        assert!(bad.verify_quorum(&pins, 2, 1_790_000_050_000).is_err());

        // Constant-rate TX scheduler emits exact quota_per_epoch of 131,072B frames regardless of backlog
        let mut sched = EpochTxScheduler::new(4).unwrap();
        let real_pkt = generate_mix2_decoy().unwrap();
        sched.enqueue(real_pkt.clone()).unwrap();
        assert_eq!(sched.queued_len(), 1);

        let batch1 = sched.pop_epoch_batch().unwrap();
        assert_eq!(batch1.len(), 4);
        assert!(batch1.iter().all(|p| p.len() == MIX2_PACKET_BYTES));
        assert!(batch1.contains(&real_pkt));
        assert_eq!(sched.queued_len(), 0);

        // Idle epoch produces exact same frame count (4) & size (131,072B) filled with decoys
        let batch2 = sched.pop_epoch_batch().unwrap();
        assert_eq!(batch2.len(), 4);
        assert!(batch2.iter().all(|p| p.len() == MIX2_PACKET_BYTES));
    }
}
