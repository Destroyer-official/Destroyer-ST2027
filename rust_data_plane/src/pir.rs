//! Multi-Server Information-Theoretic XOR Private Information Retrieval (`PIRQ1`/`PIRR1`).
//!
//! Eliminates single-server dead-drop index correlation metadata: against `k >= 2`
//! non-colluding replicated storage mirrors (`BP7AN1` `16 KiB` or `STMIX1` `32 KiB`
//! boards), a client issues `k` packed bitmask queries whose bitwise XOR equals `e_i`
//! (`1` strictly at `target_index`). Any strict subset of `< k` mirrors — even an
//! adversary with unbounded quantum computing power — observes pure CSPRNG noise
//! independent of `target_index`.

use crate::policy::CoreError;

pub const PIR_QUERY_MAGIC: &[u8; 5] = b"PIRQ1";
pub const PIR_REPLY_MAGIC: &[u8; 5] = b"PIRR1";
const PIR_VERSION: u8 = 1;

pub const PIR_MIN_SERVERS: usize = 2;
pub const PIR_MAX_SERVERS: usize = 8;
pub const PIR_MAX_RECORDS: usize = 1_048_576;
pub const PIR_MAX_RECORD_BYTES: usize = 1024 * 1024;

/// Generate `num_servers` (`2..=8`) information-theoretic XOR-PIR query shares targeting
/// record `target_index` in a board of `num_records` records.
pub fn pir_generate_queries(
    num_records: usize,
    target_index: usize,
    num_servers: usize,
) -> Result<Vec<Vec<u8>>, CoreError> {
    if !(PIR_MIN_SERVERS..=PIR_MAX_SERVERS).contains(&num_servers)
        || num_records == 0
        || num_records > PIR_MAX_RECORDS
        || target_index >= num_records
    {
        return Err(CoreError::Malformed);
    }
    let mask_bytes = num_records.div_ceil(8);
    let mut shares = Vec::with_capacity(num_servers);
    let mut final_mask = vec![0u8; mask_bytes];

    for _ in 0..(num_servers - 1) {
        let mut mask = vec![0u8; mask_bytes];
        getrandom::fill(&mut mask).map_err(|_| CoreError::Malformed)?;
        for (acc, b) in final_mask.iter_mut().zip(mask.iter()) {
            *acc ^= *b;
        }
        shares.push(encode_query_wire(num_records as u32, &mask));
    }

    let byte_idx = target_index / 8;
    let bit_mask = 1u8 << (target_index % 8);
    final_mask[byte_idx] ^= bit_mask;
    shares.push(encode_query_wire(num_records as u32, &final_mask));

    Ok(shares)
}

fn encode_query_wire(num_records: u32, mask: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + mask.len());
    out.extend_from_slice(PIR_QUERY_MAGIC);
    out.push(PIR_VERSION);
    out.extend_from_slice(&num_records.to_be_bytes());
    out.extend_from_slice(mask);
    out
}

/// Evaluate one XOR-PIR query against a packed flat database (`num_records * record_size`).
/// Constant-mask accumulation touches every record slot without index-dependent branching.
pub fn pir_eval_store(
    store: &[u8],
    record_size: usize,
    query_wire: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if record_size == 0
        || record_size > PIR_MAX_RECORD_BYTES
        || store.is_empty()
        || !store.len().is_multiple_of(record_size)
    {
        return Err(CoreError::Malformed);
    }
    let num_records = store.len() / record_size;
    if num_records > PIR_MAX_RECORDS {
        return Err(CoreError::Oversize);
    }
    if query_wire.len() < 10
        || &query_wire[0..5] != PIR_QUERY_MAGIC
        || query_wire[5] != PIR_VERSION
    {
        return Err(CoreError::Malformed);
    }
    let q_records = u32::from_be_bytes([
        query_wire[6],
        query_wire[7],
        query_wire[8],
        query_wire[9],
    ]) as usize;
    let mask = &query_wire[10..];
    if q_records != num_records || mask.len() != num_records.div_ceil(8) {
        return Err(CoreError::Malformed);
    }

    let mut acc = vec![0u8; record_size];
    for (idx, rec) in store.chunks_exact(record_size).enumerate() {
        let bit = (mask[idx / 8] >> (idx % 8)) & 1u8;
        let byte_mask = 0u8.wrapping_sub(bit);
        for (a, r) in acc.iter_mut().zip(rec.iter()) {
            *a ^= *r & byte_mask;
        }
    }

    let mut out = Vec::with_capacity(10 + record_size);
    out.extend_from_slice(PIR_REPLY_MAGIC);
    out.push(PIR_VERSION);
    out.extend_from_slice(&(record_size as u32).to_be_bytes());
    out.extend_from_slice(&acc);
    Ok(out)
}

/// Recover the target fixed-size record from `k >= 2` mirror XOR-PIR responses.
pub fn pir_recover(responses: &[Vec<u8>]) -> Result<Vec<u8>, CoreError> {
    if !(PIR_MIN_SERVERS..=PIR_MAX_SERVERS).contains(&responses.len()) {
        return Err(CoreError::Malformed);
    }
    let mut record_size: Option<usize> = None;
    let mut out = Vec::new();
    for resp in responses {
        if resp.len() < 10 || &resp[0..5] != PIR_REPLY_MAGIC || resp[5] != PIR_VERSION {
            return Err(CoreError::Malformed);
        }
        let rlen = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]) as usize;
        if rlen == 0 || rlen > PIR_MAX_RECORD_BYTES || resp.len() != 10 + rlen {
            return Err(CoreError::Malformed);
        }
        match record_size {
            None => {
                record_size = Some(rlen);
                out = resp[10..].to_vec();
            }
            Some(prev) if prev == rlen => {
                for (a, b) in out.iter_mut().zip(resp[10..].iter()) {
                    *a ^= *b;
                }
            }
            Some(_) => return Err(CoreError::Malformed),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtn_bundle::{generate_anonymous_decoy, DTN_ANON_MIN_BUCKET};

    #[test]
    fn two_and_four_server_it_pir_recovers_exact_anonymous_record() {
        let rec_len = DTN_ANON_MIN_BUCKET;
        let num_records = 12usize;
        let mut store = Vec::with_capacity(num_records * rec_len);
        let mut expected_records = Vec::with_capacity(num_records);
        for _ in 0..num_records {
            let rec = generate_anonymous_decoy(rec_len).unwrap();
            store.extend_from_slice(&rec);
            expected_records.push(rec);
        }

        for target in [0usize, 5, 11] {
            for servers in [2usize, 4] {
                let queries = pir_generate_queries(num_records, target, servers).unwrap();
                assert_eq!(queries.len(), servers);
                let mut responses = Vec::with_capacity(servers);
                for q in &queries {
                    responses.push(pir_eval_store(&store, rec_len, q).unwrap());
                }
                let recovered = pir_recover(&responses).unwrap();
                assert_eq!(recovered, expected_records[target]);
            }
        }
    }

    #[test]
    fn pir_rejects_invalid_bounds_and_mismatched_replies() {
        assert!(pir_generate_queries(10, 10, 2).is_err());
        assert!(pir_generate_queries(10, 0, 1).is_err());
        assert!(pir_generate_queries(0, 0, 2).is_err());

        let store = vec![0xAAu8; 64];
        let qs = pir_generate_queries(4, 2, 2).unwrap();
        let r0 = pir_eval_store(&store, 16, &qs[0]).unwrap();
        let mut bad_r1 = pir_eval_store(&store, 16, &qs[1]).unwrap();
        bad_r1.pop();
        assert!(pir_recover(&[r0, bad_r1]).is_err());
    }
}
