# Formal Verification Models (ProVerif 2.05 & Kani)

This directory contains the machine-checked symbolic formal verification models and proofs for the Destroyer-ST2027 sovereign protocol suite.

## 1. Machine-Checked ProVerif Models

The protocol is formally modeled and **symbolically** verified in the applied pi-calculus using **ProVerif 2.05**, with the computational reduction established in `docs/formal/HAKE_SECURITY_PROOF.md`. The deployed handshake implements a SIGMA-I hybrid authenticated key exchange over a NIST SP 800-227 / SP 800-56C Rev 2 split-key combiner, using ML-DSA-87 signatures bound to domain-separated transcript hashes rather than vulnerable static lattice-KEM reuse (Hashimoto et al., CCS'24 / ePrint 2025/1758). The symbolic ProVerif model proves injective agreement, secrecy, forward secrecy, and identity privacy under unbounded active adversaries.

1. **`st2027_handshake.pv`**: Full symbolic model of the deployed Noise_XXhfs handshake with P-384 ECDHE, ML-KEM-1024, ML-DSA-87, AES-256-GCM, and transcript-bound KEM combination.
   - Evaluates secrecy of payload under session keys, injective agreement `inj-event(S_Accepts ==> C_Accepts)`, forward secrecy under ephemeral leak phases, client verification `C_VerifiedM2`, and initiator identity privacy.
2. **`st2027_pcs.pv`**: Symbolic model of the Continuous Epoch Ratchet (CER).
   - Evaluates Post-Compromise Security (PCS) healing: proves that an attacker who compromises epoch $N$ cannot compromise epoch $N+1$ once fresh ephemerals are exchanged.
3. **`st2027_kex_auth.pv`**, **`st2027_ratchet_pcs.pv`**, **`nc3_dual_custody.pv`**, and **`handshake_model.pv`**: Domain-separated ML-DSA-87 KEX authentication, fresh-KEM ratchet epoch isolation, DoD S-5210.41M two-person custody authorization, and structural baseline handshake verification.
4. **`st2027_tor_rendezvous.pv`**: Symbolic model of Tor v3 `ClientAuthV3` Restricted Discovery coupled with in-stream `Noise_XXhfs` (`SecP384r1MLKEM1024` + `ML-DSA-87` + `PSK`) channel binding, preventing untrusted peer rendezvous discovery and key-confusion / cross-session MITM.

### Running ProVerif

Requires ProVerif ≥ 2.05:

```sh
proverif docs/formal/st2027_handshake.pv
proverif docs/formal/st2027_pcs.pv
proverif docs/formal/st2027_kex_auth.pv
proverif docs/formal/st2027_ratchet_pcs.pv
proverif docs/formal/nc3_dual_custody.pv
proverif docs/formal/st2027_tor_rendezvous.pv
```

Automated verification suite:

```sh
pytest tests/test_proverif_st2027.py -v
sh docs/formal/check.sh --strict
```

### Verified Output

All **14 queries** executed across the five `check.sh --strict` models (`5` in `st2027_handshake.pv`, `4` in `st2027_kex_auth.pv`, `1` in `st2027_pcs.pv`, `1` in `st2027_ratchet_pcs.pv`, `3` in `st2027_tor_rendezvous.pv`) conclude true in their Dolev-Yao model abstraction (**20 queries** total across all 7 `.pv` files in `docs/formal/`):

```
RESULT Query not attacker_p1(secret_payload) is true.
RESULT Query inj-event(S_Accepts(k,h,pk)) ==> inj-event(C_Sends(k,n,msg)) is true.
RESULT Query inj-event(R_Receives(k,n,msg,pk)) ==> inj-event(C_Sends(k,n,msg)) is true.
```

## 2. Kani Inventory (audited against `rust_data_plane/tests/kani_harness.rs`)

Eight `#[kani::proof]` harnesses are DEFINED (exact names):

```
kani_cookie_gate_stateless_verification
kani_frame_split_reassemble_roundtrip
kani_max_stream_bytes_cap
kani_nonce_domain_separation
kani_nostd_frame_parse_never_panics
kani_replay_window_monotonic
kani_stream_frame_len_decoder_bounds
kani_tamaraw_shaper_epoch_modulo_bounds
```

Execution requires the Kani + CBMC toolchain (`cargo kani`); Linux CI
(`.github/workflows/kani-proofs.yml`) executes CBMC across the 2 library
harnesses (`rust_data_plane/src/shaper.rs`, `rust_data_plane/src/stream_transport.rs`) and the 6 bounded
`rust_data_plane/tests/kani_harness.rs` harnesses (`kani_nonce_domain_separation`,
`kani_max_stream_bytes_cap`, `kani_stream_frame_len_decoder_bounds`,
`kani_tamaraw_shaper_epoch_modulo_bounds`, `kani_replay_window_monotonic`, and
`kani_nostd_frame_parse_never_panics`), whereas `kani_frame_split_reassemble_roundtrip`
and `kani_cookie_gate_stateless_verification` exceed per-job CBMC SAT/unwind
budgets in CI and are exercised deterministically via `property_doubles`. What
DOES execute green under plain `cargo test` in all environments are all 10
deterministic property doubles in `property_doubles`:

```
cookie_gate_stateless_verification
ct_eq_and_select_no_secret_branch
frame_split_reassemble_roundtrip_bounded
max_stream_bytes_cap_enforced
nonce_domain_separation
nostd_frame_parse_never_panics_property_sweep
nostd_stack_secret_ct_eq_property_sweep
replay_window_monotonic_and_drops
stream_frame_len_decoder_bounds_sweep
tamaraw_shaper_epoch_modulo_invariant
```

(`test_stack_secret_zeroize_on_drop` is a plain `cargo test` unit test
in `nostd_microcore`, included alongside the 10 property doubles and
re-exported module unit tests in `kani_harness` under `--no-default-features`.)

## 3. Bridging Symbolic Models & Implementation: DudeCT Constant-Time Timing Analysis

To bridge the gap between symbolic Dolev-Yao protocol models (which assume perfect mathematical cryptography) and concrete physical execution, the engineering baseline implements a three-tiered verification hierarchy:

1. **Tier 1 — Symbolic Protocol Logic (ProVerif 2.05)**: Applied pi-calculus proves secrecy, mutual authentication, forward secrecy, and PCS healing under an unbounded active network adversary.
2. **Tier 2 — Bit-Precise Software Verification (Kani + CBMC)**: Bounded model checking proves memory safety, absence of undefined behavior, panic freedom on arbitrary wire inputs, and sliding window monotonicity in Rust.
3. **Tier 3 — Side-Channel & Timing Attack Freedom (DudeCT Statistical Leakage)**: Evaluates execution timing distributions using Welch's two-sample $t$-test (Reparaz et al. IEEE S&P / ePrint 2016/1123).

### DudeCT Verification Metrics

Executed via `cargo test --test dudect_ct` (Rust native) and `pytest tests/test_dudect_timing_analysis.py` (Python):
- **Criterion**: Fail to reject null hypothesis $H_0$ if $|t| < 4.5$ ($p > 99.999\%$ confidence of identical timing distributions between fixed and random secrets).
- **Positive Control**: Intentionally leaky early-exit comparators trigger $|t| > 4.5$ (e.g. $|t| \approx 7.5$ to $62.9$), proving zero false negatives.
- **Production Status**: `ct::ct_eq` ($|t| = 0.7110$) and `StackSecretBuffer::ct_eq` ($|t| = 0.6181$) pass well beneath the $4.5$ threshold.

## 4. Formal Verification Certificate Orchestrator

The verification suite includes an automated certificate generator:

```sh
python tools/formal_verification_orchestrator.py --strict
```

This tool runs all machine-checked models, executes the deterministic property doubles, checks cryptographic SHA-512 hashes of all formal source assets, and produces `docs/formal/formal_verification_certificate.json` and its SHA-512 seal (`formal_verification_certificate.json.sha512`). In CI, `.github/workflows/kani-proofs.yml` executes Kani via the official `model-checking/kani-github-action@v1` and uploads SARIF reports to GitHub Security Code Scanning.
