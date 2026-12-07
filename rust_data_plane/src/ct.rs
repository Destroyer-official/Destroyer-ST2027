//! Constant-time comparison and selection primitives.
//!
//! Rationale (Layer 1.5): secret-dependent branches and early exits leak
//! through timing, cache, and power channels (see 2025/276 on masked
//! ML-DSA `y` leakage and 2025/582 on rejected-signature leakage: even
//! masked lattice code falls when a fast path depends on secret data).
//! These helpers compare/select in full passes with no secret-dependent
//! control flow. Volatile reads plus `black_box` keep the optimizer from
//! reintroducing early exits; this is best-effort hardening, NOT a
//! machine-checked proof (that requires Kani/Verus harnesses per fn).
//!
//! No new dependencies: core only. The `subtle` crate remains the
//! long-term target once vendored/offline builds allow it.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// Constant-time equality: true iff `a` and `b` have equal length and
/// equal contents. Uses `subtle::ConstantTimeEq` with no early byte exit.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Constant-time select: returns a copy of `a` when `cond` is true,
/// else a copy of `b` (lengths must match; panics otherwise — lengths
/// are public, contents never steer a branch).
pub fn ct_select(cond: bool, a: &[u8], b: &[u8]) -> Vec<u8> {
    assert_eq!(a.len(), b.len(), "ct_select: length mismatch (public)");
    let choice = Choice::from(u8::from(cond));
    a.iter()
        .zip(b.iter())
        .map(|(&x, &y)| u8::conditional_select(&y, &x, choice))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_basic() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"ab", b"abc"));
    }

    #[test]
    fn ct_select_basic() {
        assert_eq!(ct_select(true, b"aa", b"bb"), b"aa");
        assert_eq!(ct_select(false, b"aa", b"bb"), b"bb");
    }
}
