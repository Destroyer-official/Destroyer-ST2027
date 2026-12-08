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

use crate::dtn_bundle::DtnMlKemKeypair;
use crate::kem::{encapsulate_mlkem, MLKEM_CT, MLKEM_PK};
use crate::policy::CoreError;

/// Wire magic identifying a fixed-size Post-Quantum Sphinx/Outfox mix packet.
pub const MIX_MAGIC: &[u8; 6] = b"STMIX1";
/// Maximum onion route length supported inside the fixed header.
pub const MIX_MAX_HOPS: usize = 4;
/// Encrypted per-hop routing slot plaintext size.
const MIX_SLOT_PT_LEN: usize = 64;
/// Fixed wire size of each routing slot: `kem_ct(1568) + nonce(12) + ct(64) + tag(16) = 1660`.
pub const MIX_SLOT_BYTES: usize = MLKEM_CT + 12 + MIX_SLOT_PT_LEN + 16;
/// Fixed total header block size (`4 * 1660 = 6640`).
pub const MIX_HDR_BYTES: usize = MIX_MAX_HOPS * MIX_SLOT_BYTES;
/// Fixed trailing header length (`3 * 1660 = 4980`).
const MIX_REM_HDR_BYTES: usize = (MIX_MAX_HOPS - 1) * MIX_SLOT_BYTES;
/// Constant wire size for all live hops and cover decoys (`32 KiB`).
pub const MIX_PACKET_BYTES: usize = 32 * 1024;
/// Fixed encrypted payload body length (`32768 - 6 - 6640 = 26122`).
pub const MIX_BODY_BYTES: usize = MIX_PACKET_BYTES - 6 - MIX_HDR_BYTES;
/// Maximum user plaintext/inner-bundle size carried inside `MIX_BODY_BYTES` (fits `16 KiB` `BP7AN1`).
pub const MIX_MAX_PAYLOAD_BYTES: usize = MIX_BODY_BYTES - 4;
/// Maximum UTF-8 byte length of per-hop `next_hop` routing address inside a `64B` slot.
pub const MIX_MAX_NEXT_HOP_LEN: usize = 42;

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
}
