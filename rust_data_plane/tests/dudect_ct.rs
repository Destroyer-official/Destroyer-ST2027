//! DudeCT Statistical Timing Leakage Verification Suite for Rust Data Plane.
//!
//! Grounded in:
//! - Reparaz, Balasch, Verbauwhede (IEEE S&P / ePrint 2016/1123): "Dude, is my code constant time?"
//! - Evaluates whether secret data leaks via CPU timing variation.
//! - Uses Welch's two-sample t-test with interleaved samples over Class 0 (fixed secret)
//!   and Class 1 (random secret).
//! - Decision threshold: |t| < 4.5 (confidence > 99.999% that no timing difference exists).

#![allow(dead_code)]

#[path = "../src/ct.rs"]
mod ct;

#[path = "../src/nostd_microcore.rs"]
mod nostd_microcore;

use std::hint::black_box;
use std::time::Instant;

/// Online accumulator for sample mean and variance (Welford's algorithm).
#[derive(Debug, Clone, Default)]
struct WelfordAccumulator {
    count: usize,
    mean: f64,
    m2: f64,
}

impl WelfordAccumulator {
    fn new() -> Self {
        Self::default()
    }

    fn update(&mut self, x: f64) {
        self.count += 1;
        let delta = x - self.mean;
        self.mean += delta / (self.count as f64);
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    fn variance(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            self.m2 / ((self.count - 1) as f64)
        }
    }
}

fn welch_t_statistic(a: &WelfordAccumulator, b: &WelfordAccumulator) -> f64 {
    if a.count < 2 || b.count < 2 {
        return 0.0;
    }
    let var_a = a.variance();
    let var_b = b.variance();
    let denom = ((var_a / (a.count as f64)) + (var_b / (b.count as f64))).sqrt();
    if denom == 0.0 {
        return 0.0;
    }
    (a.mean - b.mean) / denom
}

/// Reparaz et al. (ePrint 2016/1123, §2.2) pooled upper-tail outlier cropping:
/// determines the 90th-percentile threshold blindly across combined classes so OS
/// scheduling/hypervisor spikes are discarded symmetrically without biasing classes.
fn cropped_welch_t_statistic(samples0: &[f64], samples1: &[f64]) -> f64 {
    let mut pooled = Vec::with_capacity(samples0.len() + samples1.len());
    pooled.extend_from_slice(samples0);
    pooled.extend_from_slice(samples1);
    if pooled.is_empty() {
        return 0.0;
    }
    pooled.sort_by(|a, b| a.total_cmp(b));
    let cutoff_idx = ((pooled.len() * 90) / 100).min(pooled.len() - 1);
    let cutoff = pooled[cutoff_idx];

    let mut acc0 = WelfordAccumulator::new();
    let mut acc1 = WelfordAccumulator::new();
    for &x in samples0 {
        if x <= cutoff {
            acc0.update(x);
        }
    }
    for &x in samples1 {
        if x <= cutoff {
            acc1.update(x);
        }
    }
    welch_t_statistic(&acc0, &acc1)
}

/// Simple deterministic xorshift64 RNG for reproducible testing without extra dependencies.
fn xorshift64(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// Intentionally leaky comparator (early exit) for detector validation.
#[inline(never)]
fn leaky_cmp(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if a[i] != b[i] {
            return false;
        }
    }
    true
}

fn measure_pair_t_statistic<T, F>(pairs: &[(T, T)], rng: &mut u64, mut op: F) -> f64
where
    F: FnMut(&T) -> bool,
{
    const BATCH: usize = 100;
    const SAMPLES: usize = 25_000;
    let mut samples0 = Vec::with_capacity(13_000);
    let mut samples1 = Vec::with_capacity(13_000);

    // Warm up caches and branch predictors evenly across both classes.
    for k in 0..2000 {
        let slot = &pairs[k % pairs.len()];
        black_box(op(black_box(&slot.0)));
        black_box(op(black_box(&slot.1)));
    }

    for i in 0..SAMPLES {
        let coin = (xorshift64(rng) & 1) == 0;
        let slot = &pairs[i % pairs.len()];
        let candidate = if coin { &slot.0 } else { &slot.1 };
        let t0 = Instant::now();
        let mut acc_res = 0u32;
        for _ in 0..BATCH {
            acc_res = acc_res.wrapping_add(op(black_box(candidate)) as u32);
        }
        let elapsed = t0.elapsed().as_nanos() as f64;
        black_box(acc_res);
        if coin {
            samples0.push(elapsed);
        } else {
            samples1.push(elapsed);
        }
    }

    cropped_welch_t_statistic(&samples0, &samples1)
}

#[test]
fn dudect_rust_ct_eq_passes_statistical_timing() {
    let mut rng: u64 = 0x8842A197D6E35B01;
    let fixed_secret_a = [0x5Au8; 64];
    // Store Class 0 and Class 1 inputs in an interleaved L1D-resident table (64 * 128B = 8 KB)
    // so both classes share identical heap alignment, cache-line footprint, and TLB pages.
    let mut pairs: Vec<([u8; 64], [u8; 64])> = Vec::with_capacity(64);
    for _ in 0..64 {
        let mut rnd = [0u8; 64];
        for b in rnd.iter_mut() {
            *b = (xorshift64(&mut rng) & 0xFF) as u8;
        }
        pairs.push(([0x5Au8; 64], rnd));
    }

    let t = measure_pair_t_statistic(&pairs, &mut rng, |cand| {
        ct::ct_eq(black_box(&fixed_secret_a), black_box(cand))
    });
    println!(
        "\n[DudeCT-Rust] ct::ct_eq: |t| = {:.4} (Threshold = 4.5)",
        t.abs()
    );
    assert!(
        t.abs() < 4.5,
        "ct::ct_eq exhibited statistically significant timing leakage! |t| = {}",
        t.abs()
    );
}

#[test]
fn dudect_rust_nostd_stack_secret_ct_eq_passes() {
    let mut rng: u64 = 0xFEDCBA9876543210;
    let fixed_secret_a =
        nostd_microcore::StackSecretBuffer::<32>::from_slice(&[0x42u8; 32]).unwrap();
    let mut pairs: Vec<(
        nostd_microcore::StackSecretBuffer<32>,
        nostd_microcore::StackSecretBuffer<32>,
    )> = Vec::with_capacity(64);
    for _ in 0..64 {
        let mut buf = [0u8; 32];
        for b in buf.iter_mut() {
            *b = (xorshift64(&mut rng) & 0xFF) as u8;
        }
        pairs.push((
            nostd_microcore::StackSecretBuffer::<32>::from_slice(&[0x42u8; 32]).unwrap(),
            nostd_microcore::StackSecretBuffer::<32>::from_slice(&buf).unwrap(),
        ));
    }

    let t = measure_pair_t_statistic(&pairs, &mut rng, |cand| {
        fixed_secret_a.ct_eq(black_box(cand))
    });
    println!(
        "[DudeCT-Rust] StackSecretBuffer::ct_eq: |t| = {:.4} (Threshold = 4.5)",
        t.abs()
    );
    assert!(
        t.abs() < 4.5,
        "StackSecretBuffer::ct_eq leaked timing! |t| = {}",
        t.abs()
    );
}

#[test]
fn dudect_rust_leaky_comparator_detected_as_positive_control() {
    let mut rng: u64 = 0x123456789ABCDEF0;
    let fixed_secret_a = [0x5Au8; 64];
    let mut mismatch_first = fixed_secret_a;
    mismatch_first[0] ^= 0xFF;
    let pairs = vec![([0x5Au8; 64], mismatch_first)];

    let t = measure_pair_t_statistic(&pairs, &mut rng, |cand| {
        leaky_cmp(black_box(&fixed_secret_a), black_box(cand))
    });
    println!(
        "[DudeCT-Rust] Leaky comparator: |t| = {:.4} (Threshold = 3.5)",
        t.abs()
    );
    assert!(
        t.abs() > 3.5,
        "DudeCT detector failed to flag leaky comparator! |t| = {}",
        t.abs()
    );
}

#[test]
fn dudect_rust_gf16_mul_passes_statistical_timing() {
    let mut rng: u64 = 0xA1B2C3D4E5F60718;
    let mut pairs: Vec<((u16, u16), (u16, u16))> = Vec::with_capacity(64);
    for _ in 0..64 {
        let a0 = (xorshift64(&mut rng) & 0x0003) as u16;
        let b0 = (xorshift64(&mut rng) & 0x0001) as u16;
        let a1 = 0xFFFF ^ ((xorshift64(&mut rng) & 0x00FF) as u16);
        let b1 = 0xFFFF ^ ((xorshift64(&mut rng) & 0x00FF) as u16);
        pairs.push(((a0, b0), (a1, b1)));
    }
    let t = measure_pair_t_statistic(&pairs, &mut rng, |&(a, b)| {
        let mut acc = 0u16;
        for _ in 0..16 {
            acc ^= destroyer_core::pir_byzantine::gf16_mul(black_box(a), black_box(b));
        }
        black_box(acc) != 0
    });
    println!(
        "[DudeCT-Rust] gf16_mul (sparse vs dense): |t| = {:.4} (Threshold = 4.5)",
        t.abs()
    );
    assert!(
        t.abs() < 4.5,
        "gf16_mul leaked timing! |t| = {}",
        t.abs()
    );
}

#[test]
fn dudect_rust_ct_is_all_zeros_passes_statistical_timing() {
    let mut rng: u64 = 0x55AA33CC77EE1199;
    let mut pairs: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(64);
    for _ in 0..64 {
        let mut non_zero = [0u8; 32];
        non_zero[0] = ((xorshift64(&mut rng) & 0xFE) | 1) as u8;
        pairs.push(([0u8; 32], non_zero));
    }
    let t = measure_pair_t_statistic(&pairs, &mut rng, |cand| {
        destroyer_core::kex_combiner::ct_is_all_zeros(black_box(cand))
    });
    println!(
        "[DudeCT-Rust] ct_is_all_zeros: |t| = {:.4} (Threshold = 4.5)",
        t.abs()
    );
    assert!(
        t.abs() < 4.5,
        "ct_is_all_zeros leaked timing! |t| = {}",
        t.abs()
    );
}

#[test]
fn dudect_rust_pq_kem_decap_implicit_rejection_timing() {
    let mut rng: u64 = 0x9988776655443322;
    let recip_ml = destroyer_core::dtn_bundle::DtnMlKemKeypair::generate().unwrap();
    let (hqc_ek, hqc_sk) = destroyer_core::kex_combiner::Hqc256Keypair::generate().unwrap();
    let (valid_hqc_ct, _) =
        destroyer_core::kex_combiner::Hqc256Keypair::encapsulate(&hqc_ek).unwrap();
    let mut bad_hqc_ct = valid_hqc_ct.clone();
    bad_hqc_ct[17] ^= 0x80;

    let (valid_ml_ct, _) = destroyer_core::kem::encapsulate_mlkem(&recip_ml.ek_bytes).unwrap();
    let mut bad_ml_ct = valid_ml_ct.clone();
    bad_ml_ct[11] ^= 0x40;

    let mut samples0 = Vec::with_capacity(200);
    let mut samples1 = Vec::with_capacity(200);
    for k in 0..40 {
        let c = if k & 1 == 0 { &valid_hqc_ct } else { &bad_hqc_ct };
        black_box(hqc_sk.decapsulate(black_box(c)).unwrap());
    }
    for _ in 0..320 {
        let coin = (xorshift64(&mut rng) & 1) == 0;
        let c = if coin { &valid_hqc_ct } else { &bad_hqc_ct };
        let t0 = Instant::now();
        let ss = hqc_sk.decapsulate(black_box(c)).unwrap();
        let elapsed = t0.elapsed().as_nanos() as f64;
        black_box(&*ss);
        if coin {
            samples0.push(elapsed);
        } else {
            samples1.push(elapsed);
        }
    }
    let t_hqc = cropped_welch_t_statistic(&samples0, &samples1);
    println!(
        "[DudeCT-Rust] HQC-256 decapsulate (valid vs implicit reject): |t| = {:.4} (Threshold = 4.5)",
        t_hqc.abs()
    );
    assert!(t_hqc.abs() < 4.5, "HQC-256 decap timing oracle! |t| = {}", t_hqc.abs());

    // Verify ML-KEM-1024 FO implicit rejection executes without fast-fail
    use ml_kem::kem::Decapsulate;
    use ml_kem::{Ciphertext, MlKem1024};
    let ml_valid_arr: [u8; destroyer_core::kem::MLKEM_CT] = valid_ml_ct.try_into().unwrap();
    let ml_bad_arr: [u8; destroyer_core::kem::MLKEM_CT] = bad_ml_ct.try_into().unwrap();
    let ml_c0: Ciphertext<MlKem1024> = ml_valid_arr.into();
    let ml_c1: Ciphertext<MlKem1024> = ml_bad_arr.into();
    let mut ml_s0 = Vec::with_capacity(200);
    let mut ml_s1 = Vec::with_capacity(200);
    for _ in 0..400 {
        let coin = (xorshift64(&mut rng) & 1) == 0;
        let c = if coin { &ml_c0 } else { &ml_c1 };
        let t0 = Instant::now();
        let ss = recip_ml.dk.decapsulate(black_box(c));
        let elapsed = t0.elapsed().as_nanos() as f64;
        black_box(ss.as_slice());
        if coin {
            ml_s0.push(elapsed);
        } else {
            ml_s1.push(elapsed);
        }
    }
    let t_ml = cropped_welch_t_statistic(&ml_s0, &ml_s1);
    println!(
        "[DudeCT-Rust] ML-KEM-1024 decapsulate (valid vs implicit reject): |t| = {:.4} (Threshold = 4.5)",
        t_ml.abs()
    );
    assert!(t_ml.abs() < 4.5, "ML-KEM-1024 decap timing oracle! |t| = {}", t_ml.abs());
}

#[test]
fn dudect_classic_mceliece_bp7an2_stmix2_timing() {
    let mut rng: u64 = 0xCAFEBABE12345678;
    let (mc_ek, mc_sk) =
        destroyer_core::kex_combiner::McEliece8192128fKeypair::generate().unwrap();
    let (mc_valid, _) = destroyer_core::kex_combiner::McEliece8192128fKeypair::encapsulate(&mc_ek).unwrap();
    let mut mc_bad = mc_valid.clone();
    mc_bad[5] ^= 0x5A;

    for k in 0..8 {
        let c = if k & 1 == 0 { &mc_valid } else { &mc_bad };
        black_box(mc_sk.decapsulate(black_box(c)).unwrap());
    }
    let mut mc0 = Vec::with_capacity(60);
    let mut mc1 = Vec::with_capacity(60);
    for _ in 0..120 {
        let coin = (xorshift64(&mut rng) & 1) == 0;
        let c = if coin { &mc_valid } else { &mc_bad };
        let t0 = Instant::now();
        let ss = mc_sk.decapsulate(black_box(c)).unwrap();
        let elapsed = t0.elapsed().as_nanos() as f64;
        black_box(&*ss);
        if coin {
            mc0.push(elapsed);
        } else {
            mc1.push(elapsed);
        }
    }
    let t_mc = cropped_welch_t_statistic(&mc0, &mc1);
    println!(
        "[DudeCT-Rust] Classic McEliece 8192128f decap (valid vs implicit reject): |t| = {:.4} (Threshold = 4.5)",
        t_mc.abs()
    );
    assert!(t_mc.abs() < 4.5, "Classic McEliece timing oracle! |t| = {}", t_mc.abs());

    // BP7AN2 open_anonymous_v2_pinned rejection invariance (corrupted KEM CT vs corrupted AEAD tag)
    let recip_ml = destroyer_core::dtn_bundle::DtnMlKemKeypair::generate().unwrap();
    let (hqc_ek, hqc_sk) = destroyer_core::kex_combiner::Hqc256Keypair::generate().unwrap();
    let (s_ml_sk, s_ml_vk) = destroyer_core::auth::Mldsa87SigningKey::generate().unwrap();
    let signer = destroyer_core::auth::AuthSigner::SoftwareOrTpmUnsealed(s_ml_sk);
    let (s_slh_sk, s_slh_vk) = destroyer_core::auth::SlhDsa256sSigningKey::generate().unwrap();
    let bundle = destroyer_core::dtn_bundle::DtnBundle::new_plaintext(
        "dtn://a/x",
        "dtn://b/y",
        "dtn://a/r",
        1_790_000_000_000,
        1,
        60_000,
        4,
        b"DUDECT-BP7AN2-PROBE",
    )
    .unwrap();
    let base_v2 = bundle
        .seal_anonymous_v2(&recip_ml.ek_bytes, &hqc_ek, &signer, &s_slh_sk, None, None)
        .unwrap();
    let mut bad_kem = base_v2.clone();
    bad_kem[10] ^= 0xFF;
    let mut bad_tag = base_v2;
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0xFF;

    for k in 0..8 {
        let p = if k & 1 == 0 { &bad_kem } else { &bad_tag };
        let _ = black_box(destroyer_core::dtn_bundle::DtnBundle::open_anonymous_v2_pinned(
            p,
            &recip_ml.dk,
            &recip_ml.ek_bytes,
            &hqc_sk,
            &s_ml_vk.to_bytes(),
            &s_slh_vk.to_bytes(),
            None,
            None,
        ));
    }
    let mut b0 = Vec::with_capacity(60);
    let mut b1 = Vec::with_capacity(60);
    for _ in 0..120 {
        let coin = (xorshift64(&mut rng) & 1) == 0;
        let p = if coin { &bad_kem } else { &bad_tag };
        let t0 = Instant::now();
        let r = destroyer_core::dtn_bundle::DtnBundle::open_anonymous_v2_pinned(
            black_box(p),
            &recip_ml.dk,
            &recip_ml.ek_bytes,
            &hqc_sk,
            &s_ml_vk.to_bytes(),
            &s_slh_vk.to_bytes(),
            None,
            None,
        );
        let elapsed = t0.elapsed().as_nanos() as f64;
        assert!(r.is_err());
        if coin {
            b0.push(elapsed);
        } else {
            b1.push(elapsed);
        }
    }
    let t_bp2 = cropped_welch_t_statistic(&b0, &b1);
    println!(
        "[DudeCT-Rust] BP7AN2 open_pinned (KEM tamper vs EtM tag tamper): |t| = {:.4} (Threshold = 4.5)",
        t_bp2.abs()
    );
    assert!(t_bp2.abs() < 4.5, "BP7AN2 open timing oracle! |t| = {}", t_bp2.abs());

    // STMIX2 mix2_peel_hop_verified rejection invariance
    let decoy_a = destroyer_core::mixnet::generate_mix2_decoy().unwrap();
    let decoy_b = destroyer_core::mixnet::generate_mix2_decoy().unwrap();
    let mut m0 = Vec::with_capacity(40);
    let mut m1 = Vec::with_capacity(40);
    for _ in 0..80 {
        let coin = (xorshift64(&mut rng) & 1) == 0;
        let p = if coin { &decoy_a } else { &decoy_b };
        let t0 = Instant::now();
        let r = destroyer_core::mixnet::mix2_peel_hop_verified(
            black_box(p),
            &recip_ml.dk,
            mc_sk.secret_key_bytes(),
        );
        let elapsed = t0.elapsed().as_nanos() as f64;
        assert!(r.is_err());
        if coin {
            m0.push(elapsed);
        } else {
            m1.push(elapsed);
        }
    }
    let t_mix2 = cropped_welch_t_statistic(&m0, &m1);
    println!(
        "[DudeCT-Rust] STMIX2 mix2_peel_hop_verified (decoy rejection): |t| = {:.4} (Threshold = 4.5)",
        t_mix2.abs()
    );
    assert!(t_mix2.abs() < 4.5, "STMIX2 peel timing oracle! |t| = {}", t_mix2.abs());
}
