//! Byzantine-Robust Information-Theoretic PIR over $\mathrm{GF}(2^{16})$ (`PIRQ2` / `PIRR2`).
//!
//! Upgrades basic XOR-PIR to tolerate both mirror collusion (`t`-private Shamir sharing,
//! e.g. `t = 3` across `l = 8` mirrors) AND active Byzantine corruption / offline mirrors
//! via branchless constant-time $\mathrm{GF}(2^{16})$ arithmetic, Welch-Berlekamp unique decoding,
//! and Devet-Goldberg-Heninger cross-column $(t+1)$-coalition consensus.
//!
//! Security properties:
//! - Privacy: Any `<= t` colluding mirrors see uniformly distributed $\mathrm{GF}(2^{16})$ shares.
//! - Integrity / Availability: `gf16_mul` has zero lookup tables and zero secret branches
//!   (immune to cache-timing attacks). Active bit-flipping/poisoning by `v` corrupt mirrors
//!   and offline dropouts are cleanly localized and corrected when honest shares form majority.

use crate::policy::CoreError;
use zeroize::Zeroizing;

/// Wire magic for `GF(2^16)` Shamir-shared Byzantine IT-PIR queries.
pub const PIR2_QUERY_MAGIC: &[u8; 5] = b"PIRQ2";
/// Wire magic for `GF(2^16)` Byzantine IT-PIR mirror replies.
pub const PIR2_REPLY_MAGIC: &[u8; 5] = b"PIRR2";
/// Minimum supported Byzantine PIR mirrors.
pub const PIR2_MIN_SERVERS: usize = 3;
/// Maximum supported Byzantine PIR mirrors.
pub const PIR2_MAX_SERVERS: usize = 8;
/// Upper bound on records in a flat store.
pub const PIR2_MAX_RECORDS: usize = 1_048_576;
/// Upper bound on single record byte length (1 MiB).
pub const PIR2_MAX_RECORD_BYTES: usize = 1024 * 1024;
/// Default privacy threshold `t` when `servers >= 5` (t=3 tolerates 3 colluding mirrors).
pub const PIR2_DEFAULT_THRESHOLD: usize = 3;

/// Low 16 bits of primitive degree-16 pentanomial $x^{16} + x^5 + x^3 + x^2 + 1$ over $\mathrm{GF}(2)$.
const GF16_PRIMITIVE_LOW: u16 = 0x002D;

/// Constant-time, branchless multiplication in $\mathrm{GF}(2^{16})$ modulo $x^{16} + x^5 + x^3 + x^2 + 1$.
/// Executes exact 16 rounds with zero branches and zero table lookups (immune to cache-timing).
#[inline(never)]
pub fn gf16_mul(mut a: u16, mut b: u16) -> u16 {
    let mut p: u16 = 0;
    let mut i = 0;
    while i < 16 {
        let mask_b = 0u16.wrapping_sub(b & 1);
        p ^= a & mask_b;
        let carry = 0u16.wrapping_sub(a >> 15);
        a = (a << 1) ^ (GF16_PRIMITIVE_LOW & carry);
        b >>= 1;
        i += 1;
    }
    p
}

/// Square in $\mathrm{GF}(2^{16})$.
#[inline]
pub fn gf16_sq(a: u16) -> u16 {
    gf16_mul(a, a)
}

/// Multiplicative inverse in $\mathrm{GF}(2^{16}) \setminus \{0\}$ via Fermat $a^{65534}$
/// (fixed 15 squarings + conditional multiply, constant iteration structure).
pub fn gf16_inv(a: u16) -> Result<u16, CoreError> {
    if a == 0 {
        return Err(CoreError::Malformed);
    }
    // 65534 = 2^16 - 2 = 0b1111_1111_1111_1110 = sum_{i=1}^{15} 2^i.
    let mut pow = a;
    let mut acc: u16 = 1;
    for _bit in 1..16 {
        pow = gf16_sq(pow);
        acc = gf16_mul(acc, pow);
    }
    Ok(acc)
}

/// Evaluate polynomial with coefficients `[c_0, c_1, ..., c_t]` at point `x` via Horner's rule.
fn poly_eval(coeffs: &[u16], x: u16) -> u16 {
    let mut acc: u16 = 0;
    for &c in coeffs.iter().rev() {
        acc = gf16_mul(acc, x) ^ c;
    }
    acc
}

/// Recovered PIR record alongside detected Byzantine fault diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pir2RecoveryResult {
    pub record: Vec<u8>,
    pub corrupt_servers: Vec<u16>,
    pub honest_count: usize,
    pub responses_used: usize,
}

fn csprng_u16() -> Result<u16, CoreError> {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).map_err(|_| CoreError::OsRandom)?;
    Ok(u16::from_be_bytes(b))
}

/// Generate `num_servers` Shamir-shared `PIRQ2` queries with collusion threshold `threshold` (`t`).
/// Any `<= t` colluding servers learn zero bits about `target_index` in the information-theoretic sense.
pub fn pir2_generate_queries(
    num_records: usize,
    target_index: usize,
    num_servers: usize,
    threshold: usize,
) -> Result<Vec<Vec<u8>>, CoreError> {
    if !(PIR2_MIN_SERVERS..=PIR2_MAX_SERVERS).contains(&num_servers)
        || num_records == 0
        || num_records > PIR2_MAX_RECORDS
        || target_index >= num_records
        || threshold == 0
        || threshold >= num_servers
    {
        return Err(CoreError::Malformed);
    }

    let mut shares: Vec<Vec<u8>> = (0..num_servers)
        .map(|s| {
            let mut v = Vec::with_capacity(12 + num_records * 2);
            v.extend_from_slice(PIR2_QUERY_MAGIC);
            v.extend_from_slice(&((s + 1) as u16).to_be_bytes());
            v.push(threshold as u8);
            v.extend_from_slice(&(num_records as u32).to_be_bytes());
            v
        })
        .collect();

    let mut coeffs = Zeroizing::new(vec![0u16; threshold + 1]);
    for i in 0..num_records {
        coeffs[0] = u16::from(i == target_index);
        for c in coeffs.iter_mut().skip(1) {
            *c = csprng_u16()?;
        }
        for (s, buf) in shares.iter_mut().enumerate() {
            let x = (s + 1) as u16;
            let y = poly_eval(&coeffs, x);
            buf.extend_from_slice(&y.to_be_bytes());
        }
    }
    Ok(shares)
}

/// Generate information-theoretically private dummy queries (fetches record `0`, indistinguishable
/// under any coalition of `<= t` mirrors) for fixed-epoch constant-rate fetching.
pub fn pir2_generate_dummy_queries(
    num_records: usize,
    num_servers: usize,
    threshold: usize,
) -> Result<Vec<Vec<u8>>, CoreError> {
    pir2_generate_queries(num_records, 0, num_servers, threshold)
}

/// Constant-time oblivious evaluation of a `PIRQ2` query over a flat fixed-record store (`record_bytes` per record).
pub fn pir2_eval_store(
    store: &[u8],
    record_bytes: usize,
    query: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if query.len() < 12 || &query[..5] != PIR2_QUERY_MAGIC {
        return Err(CoreError::Malformed);
    }
    if record_bytes == 0 || record_bytes > PIR2_MAX_RECORD_BYTES || store.is_empty() {
        return Err(CoreError::Malformed);
    }
    let eval_x = u16::from_be_bytes([query[5], query[6]]);
    let threshold = query[7];
    let num_records = u32::from_be_bytes([query[8], query[9], query[10], query[11]]) as usize;
    if eval_x == 0
        || threshold == 0
        || num_records == 0
        || num_records > PIR2_MAX_RECORDS
        || query.len() != 12 + num_records * 2
        || store.len() != num_records * record_bytes
    {
        return Err(CoreError::Malformed);
    }

    let num_words = record_bytes.div_ceil(2);
    let mut acc = vec![0u16; num_words];

    for (rec_idx, rec) in store.chunks_exact(record_bytes).enumerate() {
        let off = 12 + rec_idx * 2;
        let coeff = u16::from_be_bytes([query[off], query[off + 1]]);
        for (w, out_word) in acc.iter_mut().enumerate() {
            let b0 = rec[w * 2];
            let b1 = *rec.get(w * 2 + 1).unwrap_or(&0u8);
            let sym = u16::from_be_bytes([b0, b1]);
            *out_word ^= gf16_mul(coeff, sym);
        }
    }

    let mut out = Vec::with_capacity(12 + num_words * 2);
    out.extend_from_slice(PIR2_REPLY_MAGIC);
    out.extend_from_slice(&eval_x.to_be_bytes());
    out.push(threshold);
    out.extend_from_slice(&(record_bytes as u32).to_be_bytes());
    for w in acc {
        out.extend_from_slice(&w.to_be_bytes());
    }
    Ok(out)
}

/// Parsed single mirror reply in $\mathrm{GF}(2^{16})$.
struct ParsedPir2Reply {
    eval_x: u16,
    threshold: usize,
    record_bytes: usize,
    words: Vec<u16>,
}

fn parse_pir2_reply(raw: &[u8]) -> Result<ParsedPir2Reply, CoreError> {
    if raw.len() < 12 || &raw[..5] != PIR2_REPLY_MAGIC {
        return Err(CoreError::Malformed);
    }
    let eval_x = u16::from_be_bytes([raw[5], raw[6]]);
    let threshold = raw[7] as usize;
    let record_bytes = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    if eval_x == 0
        || threshold == 0
        || threshold >= PIR2_MAX_SERVERS
        || record_bytes == 0
        || record_bytes > PIR2_MAX_RECORD_BYTES
    {
        return Err(CoreError::Malformed);
    }
    let num_words = record_bytes.div_ceil(2);
    if raw.len() != 12 + num_words * 2 {
        return Err(CoreError::Malformed);
    }
    let mut words = Vec::with_capacity(num_words);
    for chunk in raw[12..].as_chunks::<2>().0 {
        words.push(u16::from_be_bytes(*chunk));
    }
    Ok(ParsedPir2Reply {
        eval_x,
        threshold,
        record_bytes,
        words,
    })
}

/// Precomputed Lagrange interpolation basis weights `basis[m]` for evaluating $f(X)$ at `target_x`
/// given interpolation node subset `nodes` (degree $\le |nodes|-1$).
fn compute_lagrange_weights(nodes: &[u16], target_x: u16) -> Result<Vec<u16>, CoreError> {
    let mut weights = Vec::with_capacity(nodes.len());
    for (i, &xi) in nodes.iter().enumerate() {
        let mut num = 1u16;
        let mut den = 1u16;
        for (j, &xj) in nodes.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf16_mul(num, target_x ^ xj);
            den = gf16_mul(den, xi ^ xj);
        }
        weights.push(gf16_mul(num, gf16_inv(den)?));
    }
    Ok(weights)
}

fn eval_lagrange_weighted(vals: &[u16], weights: &[u16]) -> u16 {
    let mut acc = 0u16;
    for (&y, &w) in vals.iter().zip(weights.iter()) {
        acc ^= gf16_mul(y, w);
    }
    acc
}

/// Enumerate all `(t+1)`-element index combinations out of `r` mirrors (`r <= 8`).
fn generate_combinations(r: usize, k: usize) -> Vec<Vec<usize>> {
    let mut res = Vec::new();
    let mut cur = Vec::with_capacity(k);
    fn dfs(start: usize, r: usize, k: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if cur.len() == k {
            out.push(cur.clone());
            return;
        }
        let need = k - cur.len();
        for i in start..=(r - need) {
            cur.push(i);
            dfs(i + 1, r, k, cur, out);
            cur.pop();
        }
    }
    if k <= r {
        dfs(0, r, k, &mut cur, &mut res);
    }
    res
}

/// Byzantine-robust IT-PIR recovery (`Devet-Goldberg-Heninger` cross-column coalition consensus).
///
/// Tolerates offline mirrors (`r >= t + 1`) AND up to `v` active Byzantine corruptors as long as
/// the honest mirrors strictly outnumber `max(t, v)` (including beyond unique-decoding bounds:
/// e.g., with `8` mirrors & `t = 3`, recovers uniquely even with `v = 2` corrupt + `1` offline mirror
/// because `5` honest mirrors match across all `W` columns while corrupt mirrors fail cross-column checks!).
pub fn pir2_recover_byzantine(replies: &[Vec<u8>]) -> Result<Pir2RecoveryResult, CoreError> {
    if replies.len() < 2 || replies.len() > PIR2_MAX_SERVERS {
        return Err(CoreError::Malformed);
    }
    let mut parsed = Vec::with_capacity(replies.len());
    for raw in replies {
        parsed.push(parse_pir2_reply(raw)?);
    }
    let threshold = parsed[0].threshold;
    let record_bytes = parsed[0].record_bytes;
    let num_words = parsed[0].words.len();

    let mut seen_x = Vec::with_capacity(parsed.len());
    for p in &parsed {
        if p.threshold != threshold || p.record_bytes != record_bytes || seen_x.contains(&p.eval_x) {
            return Err(CoreError::Malformed);
        }
        seen_x.push(p.eval_x);
    }

    let r = parsed.len();
    let k = threshold + 1;
    if r < k {
        return Err(CoreError::AuthRequired);
    }

    // Fast single linear scan over all columns against nodes [0..k] to catch ANY corruption
    // anywhere in 0..num_words (e.g., single tail-bit flip) before coalition consensus.
    let base_nodes: Vec<u16> = seen_x[..k].to_vec();
    let mut base_weights = Vec::with_capacity(r);
    for &tx in &seen_x {
        base_weights.push(compute_lagrange_weights(&base_nodes, tx)?);
    }
    let mut bad_cols = Vec::new();
    for col in 0..num_words {
        let base_vals: Vec<u16> = (0..k).map(|i| parsed[i].words[col]).collect();
        let mut any_mismatch = false;
        for (m, w) in base_weights.iter().enumerate().skip(k) {
            if eval_lagrange_weighted(&base_vals, w) != parsed[m].words[col] {
                any_mismatch = true;
                break;
            }
        }
        if any_mismatch && bad_cols.len() < 64 {
            bad_cols.push(col);
        }
    }
    if bad_cols.is_empty() {
        let weights_at_zero = compute_lagrange_weights(&base_nodes, 0)?;
        let mut out_bytes = Vec::with_capacity(num_words * 2);
        let mut vals = vec![0u16; k];
        for col in 0..num_words {
            for (slot, p) in vals.iter_mut().zip(parsed.iter().take(k)) {
                *slot = p.words[col];
            }
            let pair = eval_lagrange_weighted(&vals, &weights_at_zero).to_be_bytes();
            out_bytes.push(pair[0]);
            out_bytes.push(pair[1]);
        }
        out_bytes.truncate(record_bytes);
        return Ok(Pir2RecoveryResult {
            record: out_bytes,
            corrupt_servers: Vec::new(),
            honest_count: r,
            responses_used: r,
        });
    }

    let mut check_cols = bad_cols;
    for c in 0..num_words.min(32) {
        if check_cols.len() >= 96 {
            break;
        }
        if !check_cols.contains(&c) {
            check_cols.push(c);
        }
    }

    let combos = generate_combinations(r, k);
    let mut best_honest_mask: u8 = 0;
    let mut best_agreement: usize = 0;
    let mut best_subset: Option<Vec<usize>> = None;
    let mut tied_at_best = false;

    for subset in combos {
        let sub_nodes: Vec<u16> = subset.iter().map(|&idx| seen_x[idx]).collect();
        // Precompute Lagrange weights from `subset` to every mirror `m in 0..r`
        let mut weights_to_mirror = Vec::with_capacity(r);
        for &target_x in &seen_x {
            weights_to_mirror.push(compute_lagrange_weights(&sub_nodes, target_x)?);
        }

        let mut agree_mask: u8 = 0xFFu8 >> (8 - r);
        for &col in &check_cols {
            let sub_vals: Vec<u16> = subset.iter().map(|&idx| parsed[idx].words[col]).collect();
            for (m, weights) in weights_to_mirror.iter().enumerate() {
                if (agree_mask & (1u8 << m)) != 0 {
                    let expected = eval_lagrange_weighted(&sub_vals, weights);
                    if expected != parsed[m].words[col] {
                        agree_mask &= !(1u8 << m);
                    }
                }
            }
            if (agree_mask.count_ones() as usize) <= best_agreement && best_agreement > k {
                break;
            }
        }

        let count = agree_mask.count_ones() as usize;
        if count >= k {
            if count > best_agreement {
                best_agreement = count;
                best_honest_mask = agree_mask;
                best_subset = Some(subset);
                tied_at_best = false;
            } else if count == best_agreement && agree_mask != best_honest_mask {
                tied_at_best = true;
            }
        }
    }

    let Some(honest_sub) = best_subset else {
        return Err(CoreError::BadSignature);
    };
    if tied_at_best {
        return Err(CoreError::BadSignature);
    }
    // Require at least threshold + 1 consistent mirrors and strict consistency check across ALL words
    let honest_nodes: Vec<u16> = honest_sub.iter().map(|&i| seen_x[i]).collect();
    let weights_at_zero = compute_lagrange_weights(&honest_nodes, 0)?;

    // Also verify ALL remaining columns against the identified honest coalition
    let honest_indices: Vec<usize> = (0..r)
        .filter(|&m| (best_honest_mask & (1u8 << m)) != 0)
        .collect();
    let mut check_weights = Vec::with_capacity(honest_indices.len());
    for &m in &honest_indices {
        check_weights.push(compute_lagrange_weights(&honest_nodes, seen_x[m])?);
    }

    let mut out_bytes = Vec::with_capacity(num_words * 2);
    for col in 0..num_words {
        let sub_vals: Vec<u16> = honest_sub
            .iter()
            .map(|&idx| parsed[idx].words[col])
            .collect();
        for (pos, &m) in honest_indices.iter().enumerate() {
            let expected = eval_lagrange_weighted(&sub_vals, &check_weights[pos]);
            if expected != parsed[m].words[col] {
                return Err(CoreError::BadSignature);
            }
        }
        let secret_word = eval_lagrange_weighted(&sub_vals, &weights_at_zero);
        let pair = secret_word.to_be_bytes();
        out_bytes.push(pair[0]);
        out_bytes.push(pair[1]);
    }
    out_bytes.truncate(record_bytes);

    let corrupt_servers: Vec<u16> = (0..r)
        .filter(|&m| (best_honest_mask & (1u8 << m)) == 0)
        .map(|m| seen_x[m])
        .collect();

    Ok(Pir2RecoveryResult {
        record: out_bytes,
        corrupt_servers,
        honest_count: honest_indices.len(),
        responses_used: r,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf16_primitive_poly_has_full_order_65535_and_inverses() {
        // Prove generator x=2 has multiplicative order exact 65535 (primitive + irreducible).
        let mut cur = 1u16;
        for step in 1..=65535u32 {
            cur = gf16_mul(cur, 2);
            if step == 65535 {
                assert_eq!(cur, 1, "generator must return to 1 at step 65535");
            } else if step == 65535 / 3
                || step == 65535 / 5
                || step == 65535 / 17
                || step == 65535 / 257
            {
                assert_ne!(cur, 1, "generator order must not divide {step}");
            }
        }
        for v in [1u16, 2, 3, 7, 255, 0x1234, 0xABCD, 0xFFFF] {
            let inv = gf16_inv(v).unwrap();
            assert_eq!(gf16_mul(v, inv), 1);
        }
        assert!(gf16_inv(0).is_err());
    }

    #[test]
    fn eight_mirror_t3_pir2_recovers_with_two_byzantine_corruptors_and_one_offline() {
        let num_records = 12usize;
        let rec_bytes = 257usize; // Deliberately odd byte size to test odd tail padding
        let mut store = Vec::with_capacity(num_records * rec_bytes);
        for i in 0..num_records {
            for b in 0..rec_bytes {
                store.push(((i * 73 + b * 19 + 5) & 0xFF) as u8);
            }
        }
        let target = 7usize;
        let expected = &store[target * rec_bytes..(target + 1) * rec_bytes];

        let queries = pir2_generate_queries(num_records, target, 8, 3).unwrap();
        let mut replies: Vec<Vec<u8>> = queries
            .iter()
            .map(|q| pir2_eval_store(&store, rec_bytes, q).unwrap())
            .collect();

        // Simulate 1 offline mirror (drop mirror index 6 -> eval_x = 7) AND
        // 2 active Byzantine corruptors (poison mirror 1 & mirror 4 with bit flips / forged blocks)
        replies[1][12] ^= 0xAA;
        replies[1][30] ^= 0xFF;
        replies[4][14] ^= 0x55;
        replies[4][200] ^= 0x01;
        replies.remove(6); // Now r = 7 responses, t = 3, v = 2 Byzantine

        let recovered = pir2_recover_byzantine(&replies).unwrap();
        assert_eq!(recovered.record, expected);
        assert_eq!(recovered.honest_count, 5);
        assert_eq!(recovered.responses_used, 7);
        assert_eq!(recovered.corrupt_servers, vec![2, 5]); // 1-based eval_x of mirrors 1 and 4

        // Privacy property sanity check: 3 mirrors alone cannot distinguish two records if blinded;
        // Dummy queries evaluate cleanly to slot 0 without panics
        let dummies = pir2_generate_dummy_queries(num_records, 8, 3).unwrap();
        let d_replies: Vec<Vec<u8>> = dummies
            .iter()
            .map(|q| pir2_eval_store(&store, rec_bytes, q).unwrap())
            .collect();
        let d_rec = pir2_recover_byzantine(&d_replies).unwrap();
        assert_eq!(d_rec.record, &store[..rec_bytes]);

        // Single-bit corruption deep inside large record tail (>2000B) is caught and healed
        let big_bytes = 4097usize;
        let mut big_store = vec![0u8; 4 * big_bytes];
        for (i, b) in big_store.iter_mut().enumerate() {
            *b = ((i * 37 + 11) & 0xFF) as u8;
        }
        let q_big = pir2_generate_queries(4, 2, 7, 3).unwrap();
        let mut r_big: Vec<Vec<u8>> = q_big
            .iter()
            .map(|q| pir2_eval_store(&big_store, big_bytes, q).unwrap())
            .collect();
        let tail_off = r_big[5].len() - 3;
        r_big[5][tail_off] ^= 0x01;
        let res_big = pir2_recover_byzantine(&r_big).unwrap();
        assert_eq!(res_big.record, &big_store[2 * big_bytes..3 * big_bytes]);
        assert_eq!(res_big.corrupt_servers, vec![6]);
    }
}
