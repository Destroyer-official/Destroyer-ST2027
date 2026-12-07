//! Thin PyO3 control-plane bindings for the Rust secure core.
//!
//! DISCIPLINE (enforced by review, not by the type system):
//! - Python is orchestration ONLY. Session keys returned across this
//!   boundary land in CPython `bytes` (GC-copied, unwipable). Callers MUST
//!   feed them straight into `SecureEngine::establish_session` (Rust memory)
//!   and drop/overwrite the Python copy immediately. Long-lived secrets
//!   MUST live in `CoreRatchet` / `CoreKexResponder` (Rust memory), never
//!   in Python variables.
//! - Errors are coarse (`CoreError` display) — no oracle detail crosses.
//! - Signing keys never cross: `CoreMldsaSigner` holds the key in Rust;
//!   only signatures (public) and verifying keys (public) cross.
//!
//! Reference behavior mirrors the Python backup tree; production guarantees
//! live in the wrapped modules (`auth`, `kex_auth`, `ratchet`, `attest`).

use pyo3::exceptions::{PyPermissionError, PyValueError};
use pyo3::prelude::*;
use zeroize::Zeroizing;

use crate::attest::{
    appraise as attest_appraise, evaluate_policy, Evidence, Posture, TrustAnchorStore,
};
use crate::auth::{Mldsa87SigningKey, Mldsa87VerifyingKey};
use crate::handshake::Handshake;
use crate::kem::{EphemeralKeys, HYBRID_SS};
use crate::kex_auth::{
    initiator_begin, initiator_finish, responder_complete, transcript, AuthMaterial,
    INITIATOR_BUNDLE_LEN, RESPONDER_BUNDLE_LEN,
};
use crate::policy::{NONCE_LEN, TRANSCRIPT_LEN};
use crate::ratchet::PcsRatchet;
use crate::session::Transport;

fn err(e: crate::policy::CoreError) -> PyErr {
    PyValueError::new_err(format!("secure-core: {e}"))
}

fn psk32(mut v: Vec<u8>) -> Result<[u8; 32], PyErr> {
    use zeroize::Zeroize;
    if v.len() != 32 {
        v.zeroize();
        return Err(PyValueError::new_err("psk must be 32 bytes"));
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    v.zeroize();
    Ok(a)
}

/// ML-DSA-87 signer held in Rust memory. The signing key never crosses FFI.
#[pyclass]
pub struct CoreMldsaSigner {
    inner: Option<Mldsa87SigningKey>,
}

#[pymethods]
impl CoreMldsaSigner {
    #[new]
    pub fn new() -> PyResult<Self> {
        let (sk, _) = Mldsa87SigningKey::generate().map_err(err)?;
        Ok(Self { inner: Some(sk) })
    }

    /// Verifying-key bytes (2592, public — safe to pin/distribute).
    pub fn verifying_bytes(&self) -> PyResult<Vec<u8>> {
        Ok(self
            .inner
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("signer consumed"))?
            .verifying_bytes())
    }

    /// Sign `domain || message`. Domain must be a policy constant.
    pub fn sign(&self, domain: Vec<u8>, message: Vec<u8>) -> PyResult<Vec<u8>> {
        Ok(self
            .inner
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("signer consumed"))?
            .sign(&domain, &message))
    }

    /// Verify with an enrolled key (static; no secret involved).
    #[staticmethod]
    pub fn verify(
        vk_bytes: Vec<u8>,
        domain: Vec<u8>,
        message: Vec<u8>,
        sig: Vec<u8>,
    ) -> PyResult<()> {
        let vk = Mldsa87VerifyingKey::from_bytes(&vk_bytes).map_err(err)?;
        vk.verify(&domain, &message, &sig).map_err(err)
    }
}

pub(crate) fn check_production_key_export() -> PyResult<()> {
    if crate::policy::is_production_env() {
        return Err(pyo3::exceptions::PyPermissionError::new_err(
            "Production key boundary violation: exporting raw cryptographic keys to CPython runtime is strictly prohibited under production posture (F-03). All operational key handling must remain in native Rust memory.",
        ));
    }
    Ok(())
}

/// KEX responder: holds the ephemeral bundle in Rust; completes with
/// PSK and/or ML-DSA transcript-signature legs (verify-before-derive).
#[pyclass]
pub struct CoreKexResponder {
    keys: Option<EphemeralKeys>,
}

// Plain-Rust helper (NOT exposed to Python: `AuthMaterial` is a Rust type).
impl CoreKexResponder {
    fn finish_raw(
        this: &CoreKexResponder,
        ib: Vec<u8>,
        auth: &AuthMaterial<'_>,
    ) -> PyResult<(Vec<u8>, Vec<u8>, String)> {
        if ib.len() != INITIATOR_BUNDLE_LEN {
            return Err(PyValueError::new_err("initiator bundle malformed"));
        }
        let k = this
            .keys
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("responder consumed"))?;
        let s = responder_complete(k, &ib, auth).map_err(err)?;
        check_production_key_export()?;
        Ok((
            s.session_key().to_vec(),
            s.transcript().to_vec(),
            s.sas_string(),
        ))
    }
}

#[pymethods]
impl CoreKexResponder {
    #[new]
    pub fn new() -> PyResult<Self> {
        Ok(Self {
            keys: Some(
                EphemeralKeys::generate()
                    .map_err(|_| PyValueError::new_err("kex keygen failed"))?,
            ),
        })
    }

    /// Our bundle `p384_pub(97) || ml_ek(1568)` to send to the initiator.
    pub fn bundle(&self) -> PyResult<Vec<u8>> {
        let k = self
            .keys
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("responder consumed"))?;
        let mut b = Vec::with_capacity(RESPONDER_BUNDLE_LEN);
        b.extend_from_slice(&k.p_public);
        b.extend_from_slice(&k.ml_ek);
        Ok(b)
    }

    /// Complete with a 32-byte PSK leg.
    pub fn complete_psk(&self, ib: Vec<u8>, psk: Vec<u8>) -> PyResult<(Vec<u8>, Vec<u8>, String)> {
        let p = psk32(psk)?;
        let r = Self::finish_raw(self, ib, &AuthMaterial::Psk(&p));
        let mut z = Zeroizing::new(p);
        use zeroize::Zeroize;
        z.zeroize();
        r
    }

    /// Complete with ML-DSA legs (both directions verified pre-derive).
    pub fn complete_sigs(
        &self,
        ib: Vec<u8>,
        r_vk: Vec<u8>,
        r_sig: Vec<u8>,
        i_vk: Vec<u8>,
        i_sig: Vec<u8>,
    ) -> PyResult<(Vec<u8>, Vec<u8>, String)> {
        let rv = Mldsa87VerifyingKey::from_bytes(&r_vk).map_err(err)?;
        let iv = Mldsa87VerifyingKey::from_bytes(&i_vk).map_err(err)?;
        Self::finish_raw(
            self,
            ib,
            &AuthMaterial::Signatures {
                responder_vk: &rv,
                responder_sig: &r_sig,
                initiator_vk: &iv,
                initiator_sig: &i_sig,
            },
        )
    }

    /// Complete with PSK plus mutual ML-DSA-87 signatures (highest assurance, CNSA 2.0).
    pub fn complete_both(
        &self,
        ib: Vec<u8>,
        psk: Vec<u8>,
        r_vk: Vec<u8>,
        r_sig: Vec<u8>,
        i_vk: Vec<u8>,
        i_sig: Vec<u8>,
    ) -> PyResult<(Vec<u8>, Vec<u8>, String)> {
        let p = psk32(psk)?;
        let rv = Mldsa87VerifyingKey::from_bytes(&r_vk).map_err(err)?;
        let iv = Mldsa87VerifyingKey::from_bytes(&i_vk).map_err(err)?;
        let r = Self::finish_raw(
            self,
            ib,
            &AuthMaterial::Both {
                psk: &p,
                responder_vk: &rv,
                responder_sig: &r_sig,
                initiator_vk: &iv,
                initiator_sig: &i_sig,
            },
        );
        let mut z = Zeroizing::new(p);
        use zeroize::Zeroize;
        z.zeroize();
        r
    }
}

/// KEX initiator phase-1 handle: holds `(rb, ib, hybrid)` in Rust between
/// bundle exchange (phase 1) and transcript-signature verification (phase 2).
/// Signatures can only exist after both bundles are known.
#[pyclass]
pub struct CoreKexInitiator {
    rb: Vec<u8>,
    ib: Vec<u8>,
    hybrid: Option<Zeroizing<[u8; HYBRID_SS]>>,
}

// Plain-Rust helper (NOT exposed: `Zeroizing` is not a Python object).
impl CoreKexInitiator {
    fn take_hybrid(&mut self) -> PyResult<Zeroizing<[u8; HYBRID_SS]>> {
        self.hybrid
            .take()
            .ok_or_else(|| PyValueError::new_err("initiator already finished"))
    }
}

#[pymethods]
impl CoreKexInitiator {
    #[new]
    pub fn begin(responder_bundle: Vec<u8>) -> PyResult<Self> {
        let (ib, hybrid) = initiator_begin(&responder_bundle).map_err(err)?;
        Ok(Self {
            rb: responder_bundle,
            ib,
            hybrid: Some(hybrid),
        })
    }

    /// Our initiator bundle to send to the responder.
    pub fn bundle(&self) -> Vec<u8> {
        self.ib.clone()
    }

    /// Transcript `SHA-384(rb || ib)` — sign this (both sides) out-of-band.
    pub fn transcript(&self) -> PyResult<Vec<u8>> {
        Ok(transcript(&self.rb, &self.ib).map_err(err)?.to_vec())
    }

    /// Finish with a 32-byte PSK leg. Returns `(session_key, transcript, sas)`.
    pub fn finish_psk(&mut self, psk: Vec<u8>) -> PyResult<(Vec<u8>, Vec<u8>, String)> {
        let p = psk32(psk)?;
        let h = self.take_hybrid()?;
        let r = initiator_finish(&self.rb, &self.ib, &h, &AuthMaterial::Psk(&p)).map_err(err)?;
        let mut z = Zeroizing::new(p);
        use zeroize::Zeroize;
        z.zeroize();
        check_production_key_export()?;
        Ok((
            r.session_key().to_vec(),
            r.transcript().to_vec(),
            r.sas_string(),
        ))
    }

    /// Finish with ML-DSA legs (verified pre-derive).
    pub fn finish_sigs(
        &mut self,
        r_vk: Vec<u8>,
        r_sig: Vec<u8>,
        i_vk: Vec<u8>,
        i_sig: Vec<u8>,
    ) -> PyResult<(Vec<u8>, Vec<u8>, String)> {
        let rv = Mldsa87VerifyingKey::from_bytes(&r_vk).map_err(err)?;
        let iv = Mldsa87VerifyingKey::from_bytes(&i_vk).map_err(err)?;
        let h = self.take_hybrid()?;
        let r = initiator_finish(
            &self.rb,
            &self.ib,
            &h,
            &AuthMaterial::Signatures {
                responder_vk: &rv,
                responder_sig: &r_sig,
                initiator_vk: &iv,
                initiator_sig: &i_sig,
            },
        )
        .map_err(err)?;
        check_production_key_export()?;
        Ok((
            r.session_key().to_vec(),
            r.transcript().to_vec(),
            r.sas_string(),
        ))
    }

    /// Finish with PSK plus mutual ML-DSA-87 signatures (highest assurance, CNSA 2.0).
    pub fn finish_both(
        &mut self,
        psk: Vec<u8>,
        r_vk: Vec<u8>,
        r_sig: Vec<u8>,
        i_vk: Vec<u8>,
        i_sig: Vec<u8>,
    ) -> PyResult<(Vec<u8>, Vec<u8>, String)> {
        let p = psk32(psk)?;
        let rv = Mldsa87VerifyingKey::from_bytes(&r_vk).map_err(err)?;
        let iv = Mldsa87VerifyingKey::from_bytes(&i_vk).map_err(err)?;
        let h = self.take_hybrid()?;
        let r = initiator_finish(
            &self.rb,
            &self.ib,
            &h,
            &AuthMaterial::Both {
                psk: &p,
                responder_vk: &rv,
                responder_sig: &r_sig,
                initiator_vk: &iv,
                initiator_sig: &i_sig,
            },
        )
        .map_err(err)?;
        let mut z = Zeroizing::new(p);
        use zeroize::Zeroize;
        z.zeroize();
        check_production_key_export()?;
        Ok((
            r.session_key().to_vec(),
            r.transcript().to_vec(),
            r.sas_string(),
        ))
    }
}

/// Fresh-KEM PCS ratchet held in Rust memory. No legacy mode exists.
#[pyclass]
pub struct CoreRatchet {
    inner: Option<PcsRatchet>,
}

#[pymethods]
impl CoreRatchet {
    #[new]
    pub fn new(session_key: Vec<u8>) -> PyResult<Self> {
        let a = psk32(session_key)?;
        Ok(Self {
            inner: Some(PcsRatchet::new(&a).map_err(err)?),
        })
    }

    /// Currently advertised `(x_pub, ek)` pair.
    pub fn advertise(&self) -> PyResult<(Vec<u8>, Vec<u8>)> {
        let (x, ek) = self
            .inner
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("ratchet consumed"))?
            .advertise();
        Ok((x.to_vec(), ek))
    }

    pub fn epoch(&self) -> PyResult<u64> {
        Ok(self
            .inner
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("ratchet consumed"))?
            .epoch())
    }

    /// Sending step. Returns `(eph_p_pub, ml_ct, next_p_pub, next_ek, epoch, msg_key)`.
    #[allow(clippy::type_complexity)]
    pub fn send_step(
        &mut self,
        peer_p: Vec<u8>,
        peer_ek: Vec<u8>,
    ) -> PyResult<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, u64, Vec<u8>)> {
        if peer_p.len() != crate::kem::P384_PK {
            return Err(PyValueError::new_err("peer_p_pub must be 97 bytes"));
        }
        let mut pa = [0u8; crate::kem::P384_PK];
        pa.copy_from_slice(&peer_p);
        let r = self
            .inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("ratchet consumed"))?;
        let (step, key) = r.send_step(&pa, &peer_ek).map_err(err)?;
        check_production_key_export()?;
        Ok((
            step.eph_p_pub.to_vec(),
            step.ml_ct,
            step.next_p_pub.to_vec(),
            step.next_ek,
            step.epoch,
            key.to_vec(),
        ))
    }

    /// Receiving step. Returns the message key.
    pub fn receive_step(&mut self, eph_p: Vec<u8>, ml_ct: Vec<u8>) -> PyResult<Vec<u8>> {
        if eph_p.len() != crate::kem::P384_PK {
            return Err(PyValueError::new_err("eph_p_pub must be 97 bytes"));
        }
        let mut pa = [0u8; crate::kem::P384_PK];
        pa.copy_from_slice(&eph_p);
        check_production_key_export()?;
        Ok(self
            .inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("ratchet consumed"))?
            .receive_step(&pa, &ml_ct)
            .map_err(err)?
            .to_vec())
    }
}

/// Enrollment-bound attestation store (RATS verifier). No TOFU path.
#[pyclass]
pub struct CoreAttestStore {
    inner: TrustAnchorStore,
}

impl Default for CoreAttestStore {
    fn default() -> Self {
        Self::new()
    }
}

#[pymethods]
impl CoreAttestStore {
    #[new]
    pub fn new() -> Self {
        Self {
            inner: TrustAnchorStore::new(),
        }
    }

    /// Enroll `kid -> ML-DSA-87 public bytes` out-of-band.
    pub fn enroll(&mut self, kid: String, pub_bytes: Vec<u8>) -> PyResult<()> {
        self.inner.enroll(&kid, pub_bytes).map_err(err)
    }

    /// Appraise evidence. `message` is the caller-constructed canonical
    /// posture binding; `domain` the attestation domain string.
    #[allow(clippy::too_many_arguments)]
    pub fn appraise(
        &self,
        kid: String,
        pub_bytes: Vec<u8>,
        sig: Vec<u8>,
        message: Vec<u8>,
        nonce: Vec<u8>,
        expected_nonce: Vec<u8>,
        ts: f64,
        vk_bytes: Vec<u8>,
        domain: Vec<u8>,
    ) -> PyResult<()> {
        if nonce.len() != NONCE_LEN || expected_nonce.len() != NONCE_LEN {
            return Err(PyValueError::new_err("nonce must be 32 bytes"));
        }
        let vk = Mldsa87VerifyingKey::from_bytes(&vk_bytes).map_err(err)?;
        let ev = Evidence {
            kid: &kid,
            pub_bytes: &pub_bytes,
            sig: &sig,
            message: &message,
            nonce: &nonce,
            expected_nonce: &expected_nonce,
            ts,
            now: None,
        };
        attest_appraise(&self.inner, &ev, &vk, &domain).map_err(err)
    }

    /// Pure posture-policy check (no I/O).
    #[staticmethod]
    pub fn check_posture(
        secure_boot: bool,
        vbs: bool,
        hvci: bool,
        measured: bool,
        native: bool,
    ) -> PyResult<()> {
        evaluate_policy(&Posture {
            secure_boot,
            vbs_enforced: vbs,
            hvci_running: hvci,
            measured_boot: measured,
            native_core: native,
        })
        .map_err(err)
    }
}

/// Transcript length (48, SHA-384) for orchestrator buffer checks.
#[pyfunction]
pub fn transcript_len() -> usize {
    TRANSCRIPT_LEN
}

/// Shared frame key over split keys (byte-identical to
/// `noise_pq.derive_shared_frame_key`). Exposed so orchestrators and the
/// cross-implementation interop test can compare vectors bit-for-bit.
#[pyfunction]
pub fn derive_frame_key(
    k_send: Vec<u8>,
    k_recv: Vec<u8>,
    h: Vec<u8>,
    is_initiator: bool,
) -> PyResult<Vec<u8>> {
    let a = psk32(k_send)?;
    let b = psk32(k_recv)?;
    if h.len() != crate::handshake::HASHLEN {
        return Err(PyValueError::new_err("transcript must be 48 bytes"));
    }
    let mut hh = [0u8; crate::handshake::HASHLEN];
    hh.copy_from_slice(&h);
    check_production_key_export()?;
    Ok(crate::handshake::derive_shared_frame_key(&a, &b, &hh, is_initiator).to_vec())
}

/// Canonical certificate TBS bytes (byte-identical to
/// `trust_anchor.tbs_bytes`). Exposed for cross-implementation checks.

#[pyfunction]
pub fn x509_issue_certificate(
    serial: Vec<u8>,
    subject: String,
    subject_pk: Vec<u8>,
    not_before: u64,
    not_after: u64,
    signers: Vec<(String, pyo3::PyRef<CoreMldsaSigner>)>,
    sig_alg_oid: Option<String>,
) -> PyResult<Vec<u8>> {
    if serial.len() != 16 || subject_pk.len() != crate::policy::MLDSA87_PK {
        return Err(PyValueError::new_err("invalid serial or public key length"));
    }
    let mut s = [0u8; 16];
    s.copy_from_slice(&serial);
    let mut pk = [0u8; crate::policy::MLDSA87_PK];
    pk.copy_from_slice(&subject_pk);

    let mut refs: Vec<(&str, &Mldsa87SigningKey)> = Vec::new();
    for (label, signer) in &signers {
        let sk = signer
            .inner
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("signer closed"))?;
        refs.push((label.as_str(), sk));
    }

    let cert = crate::x509::issue_x509_certificate(
        s,
        &subject,
        &pk,
        not_before,
        not_after,
        &refs,
        sig_alg_oid.as_deref(),
    )
    .map_err(err)?;

    cert.to_der().map_err(err)
}

#[pyfunction]
pub fn x509_verify_certificate(
    der_bytes: Vec<u8>,
    custodians_json: String,
    now: f64,
) -> PyResult<(Vec<u8>, String, Vec<u8>)> {
    let cert = crate::x509::PqX509Certificate::from_der(&der_bytes).map_err(err)?;
    let custodians = crate::pki::parse_custodians_json(&custodians_json).map_err(err)?;
    cert.verify_threshold(&custodians, now).map_err(err)?;
    Ok((cert.serial.to_vec(), cert.subject, cert.subject_pk.to_vec()))
}

#[pyfunction]
pub fn x509_issue_crl(
    crl_number: u64,
    this_update: u64,
    next_update: u64,
    revoked_serials: Vec<Vec<u8>>,
    signers: Vec<(String, pyo3::PyRef<CoreMldsaSigner>)>,
) -> PyResult<Vec<u8>> {
    let mut serials_arr = Vec::new();
    for s in revoked_serials {
        if s.len() != 16 {
            return Err(PyValueError::new_err("each serial must be 16 bytes"));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&s);
        serials_arr.push(arr);
    }
    let mut refs: Vec<(&str, &Mldsa87SigningKey)> = Vec::new();
    for (label, signer) in &signers {
        let sk = signer
            .inner
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("signer closed"))?;
        refs.push((label.as_str(), sk));
    }
    let crl =
        crate::x509::issue_x509_crl(crl_number, this_update, next_update, &serials_arr, &refs)
            .map_err(err)?;

    crl.to_der().map_err(err)
}

#[pyfunction]
#[pyo3(signature = (der_bytes, custodians_json, now=None))]
pub fn x509_verify_crl(
    der_bytes: Vec<u8>,
    custodians_json: String,
    now: Option<f64>,
) -> PyResult<(u64, Vec<Vec<u8>>)> {
    let crl = crate::x509::PqX509Crl::from_der(&der_bytes).map_err(err)?;
    let custodians = crate::pki::parse_custodians_json(&custodians_json).map_err(err)?;
    let ts = now.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0)
    });
    crl.verify_threshold(&custodians, ts).map_err(err)?;
    let serials = crl
        .revoked_serials
        .into_iter()
        .map(|s| s.to_vec())
        .collect();
    Ok((crl.crl_number, serials))
}

#[pyfunction]
pub fn tpm_guard_crl_sequence(state_path: Option<String>, crl_seq: u64) -> PyResult<()> {
    crate::tpm_nv::guard_crl_sequence(state_path.as_deref(), crl_seq)
        .map_err(|e| PyValueError::new_err(format!("tpm rollback guard: {e}")))
}

#[pyfunction]
pub fn pki_tbs_bytes(
    serial: Vec<u8>,
    subject: String,
    subject_pk: Vec<u8>,
    not_before: u64,
    not_after: u64,
) -> PyResult<Vec<u8>> {
    crate::pki::tbs_bytes(&serial, &subject, &subject_pk, not_before, not_after).map_err(err)
}

/// Canonical revocation bytes (byte-identical to `trust_anchor.revoke_bytes`).
#[pyfunction]
pub fn pki_revoke_bytes(serial: Vec<u8>, reason: String, ts: f64, seq: u64) -> PyResult<Vec<u8>> {
    crate::pki::revoke_bytes(&serial, &reason, ts, seq).map_err(err)
}

/// Double-ratchet root over split keys (byte-identical to
/// `noise_pq.derive_double_ratchet_root`). Returns `(root_key, transcript)`.
#[pyfunction]
pub fn derive_ratchet_root(
    k_send: Vec<u8>,
    k_recv: Vec<u8>,
    h: Vec<u8>,
    is_initiator: bool,
) -> PyResult<(Vec<u8>, Vec<u8>)> {
    let a = psk32(k_send)?;
    let b = psk32(k_recv)?;
    if h.len() != crate::handshake::HASHLEN {
        return Err(PyValueError::new_err("transcript must be 48 bytes"));
    }
    let mut hh = [0u8; crate::handshake::HASHLEN];
    hh.copy_from_slice(&h);
    let (root, t) = crate::handshake::derive_double_ratchet_root(&a, &b, &hh, is_initiator);
    check_production_key_export()?;
    Ok((root.to_vec(), t.to_vec()))
}

/// Noise_XXhfs initiator (P-384 + ML-KEM-1024 + ML-DSA-87), identity key
/// generated and held in Rust. Pinning mandatory (`expected_pin`).
#[pyclass]
pub struct CoreHsInitiator {
    inner: Option<Handshake>,
    identity: Vec<u8>,
}

#[pymethods]
impl CoreHsInitiator {
    #[new]
    pub fn new() -> PyResult<Self> {
        let (sk, vk) = Mldsa87SigningKey::generate().map_err(err)?;
        let vk_bytes = vk.to_bytes();
        Ok(Self {
            inner: Some(Handshake::initiator(sk, vk_bytes.clone(), None).map_err(err)?),
            identity: vk_bytes,
        })
    }

    /// This side's ML-DSA-87 identity (public — pin it out-of-band).
    pub fn identity(&self) -> Vec<u8> {
        self.identity.clone()
    }

    /// M1 (`e_pub || ml_ek`, 1665 bytes).
    pub fn hello(&mut self) -> PyResult<Vec<u8>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("handshake consumed"))?
            .initiator_hello()
            .map_err(err)
    }

    /// Process M2 with mandatory peer pin.
    pub fn finish(&mut self, m2: Vec<u8>, expected_pin: Vec<u8>) -> PyResult<()> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("handshake consumed"))?
            .initiator_finish(&m2, &expected_pin)
            .map_err(err)
    }

    /// Emit M3 (exactly once).
    pub fn complete(&mut self) -> PyResult<Vec<u8>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("handshake consumed"))?
            .initiator_complete()
            .map_err(err)
    }

    /// Split → `(k_send, k_recv, transcript_h)`. Consumes the session.
    pub fn split(&mut self) -> PyResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let h = self
            .inner
            .take()
            .ok_or_else(|| PyValueError::new_err("handshake consumed"))?;
        let (a, b, t) = h.split().map_err(err)?;
        check_production_key_export()?;
        Ok((a.to_vec(), b.to_vec(), t.to_vec()))
    }
}

/// Noise_XXhfs responder. Identity held in Rust; pinning mandatory.
#[pyclass]
pub struct CoreHsResponder {
    inner: Option<Handshake>,
    identity: Vec<u8>,
}

#[pymethods]
impl CoreHsResponder {
    #[new]
    pub fn new() -> PyResult<Self> {
        let (sk, vk) = Mldsa87SigningKey::generate().map_err(err)?;
        let vk_bytes = vk.to_bytes();
        Ok(Self {
            inner: Some(Handshake::responder(sk, vk_bytes.clone(), None).map_err(err)?),
            identity: vk_bytes,
        })
    }

    /// This side's ML-DSA-87 identity (public — pin it out-of-band).
    pub fn identity(&self) -> Vec<u8> {
        self.identity.clone()
    }

    /// Process M1 → M2 (8916 bytes).
    pub fn reply(&mut self, m1: Vec<u8>) -> PyResult<Vec<u8>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("handshake consumed"))?
            .responder_reply(&m1)
            .map_err(err)
    }

    /// Process M3 with mandatory peer pin.
    pub fn complete(&mut self, m3: Vec<u8>, expected_pin: Vec<u8>) -> PyResult<()> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("handshake consumed"))?
            .responder_complete(&m3, &expected_pin)
            .map_err(err)
    }

    /// Split → `(k_send, k_recv, transcript_h)`. Consumes the session.
    pub fn split(&mut self) -> PyResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let h = self
            .inner
            .take()
            .ok_or_else(|| PyValueError::new_err("handshake consumed"))?;
        let (a, b, t) = h.split().map_err(err)?;
        check_production_key_export()?;
        Ok((a.to_vec(), b.to_vec(), t.to_vec()))
    }
}

/// Post-handshake transport over split keys (wire-identical to
/// `noise_pq.transport_send/recv`: `seqBE || AES-GCM(k, seqBE||dir||0³,
/// pt, "NPQ1")`, replay check → verify → mark).
#[pyclass]
pub struct CoreTransport {
    inner: Option<Transport>,
}

#[pymethods]
impl CoreTransport {
    #[new]
    pub fn new(k_send: Vec<u8>, k_recv: Vec<u8>, is_initiator: bool) -> PyResult<Self> {
        let a = psk32(k_send)?;
        let b = psk32(k_recv)?;
        Ok(Self {
            inner: Some(Transport::new(a, b, is_initiator)),
        })
    }

    /// Seal one message → wire bytes.
    pub fn send(&mut self, pt: Vec<u8>) -> PyResult<Vec<u8>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("transport closed"))?
            .send(&pt)
            .map_err(err)
    }

    /// Open one wire message (replay/tamper fail closed).
    pub fn recv(&mut self, wire: Vec<u8>) -> PyResult<Vec<u8>> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("transport closed"))?
            .recv(&wire)
            .map_err(err)
    }
}

use crate::acd::{ActiveCyberDefenseEngine, DefensivePlaybook, ThreatTrigger};
use crate::cookie::StatelessCookieGate;
use crate::zero_trust::{
    inspect_content_rtb, ClearanceLevel, SecurityRole, ZeroTrustEngine, MIN_TRUST_THRESHOLD,
};

#[pyclass]
pub struct CoreCookieGate {
    inner: StatelessCookieGate,
}

#[pymethods]
impl CoreCookieGate {
    #[new]
    #[pyo3(signature = (rotation_interval=None, max_cached=None))]
    pub fn new(rotation_interval: Option<u64>, max_cached: Option<usize>) -> Self {
        Self {
            inner: StatelessCookieGate::new(
                rotation_interval.unwrap_or(crate::cookie::DEFAULT_ROTATION_SECS),
                max_cached.unwrap_or(8192),
            ),
        }
    }

    pub fn create_cookie(
        &mut self,
        client_ip: &str,
        client_port: u16,
        m1_prefix: Vec<u8>,
    ) -> Vec<u8> {
        self.inner.create_cookie(client_ip, client_port, &m1_prefix)
    }

    pub fn verify_cookie(
        &mut self,
        cookie: Vec<u8>,
        client_ip: &str,
        client_port: u16,
        m1_prefix: Vec<u8>,
    ) -> bool {
        self.inner
            .verify_cookie(&cookie, client_ip, client_port, &m1_prefix)
    }

    pub fn create_challenge(
        &mut self,
        client_ip: &str,
        client_port: u16,
        m1_prefix: Vec<u8>,
        difficulty_bits: u8,
    ) -> Vec<u8> {
        self.inner
            .create_challenge(client_ip, client_port, &m1_prefix, difficulty_bits)
    }

    pub fn verify_response(
        &mut self,
        response: Vec<u8>,
        client_ip: &str,
        client_port: u16,
        m1_prefix: Vec<u8>,
        difficulty_bits: u8,
    ) -> bool {
        self.inner.verify_response(
            &response,
            client_ip,
            client_port,
            &m1_prefix,
            difficulty_bits,
        )
    }

    #[staticmethod]
    #[pyo3(signature = (challenge_payload, max_iterations=None))]
    pub fn solve_challenge(
        challenge_payload: Vec<u8>,
        max_iterations: Option<u64>,
    ) -> Option<Vec<u8>> {
        StatelessCookieGate::solve_challenge(
            &challenge_payload,
            max_iterations.unwrap_or(2_000_000),
        )
    }

    #[pyo3(signature = (wire, client_ip, client_port, require_cookie=false, difficulty_bits=0))]
    pub fn process_incoming_m1(
        &mut self,
        wire: Vec<u8>,
        client_ip: &str,
        client_port: u16,
        require_cookie: bool,
        difficulty_bits: u8,
    ) -> (String, Vec<u8>) {
        let (status, payload) = self.inner.process_incoming_m1(
            &wire,
            client_ip,
            client_port,
            require_cookie,
            difficulty_bits,
        );
        (status.to_string(), payload)
    }
}

#[pyclass]
pub struct CoreAcdEngine {
    pub(crate) inner: ActiveCyberDefenseEngine,
}

#[pymethods]
impl CoreAcdEngine {
    #[new]
    #[pyo3(signature = (replay_threshold=None, replay_window_secs=None, auth_fail_threshold=None, auth_fail_window_secs=None, quarantine_duration_secs=None))]
    pub fn new(
        replay_threshold: Option<usize>,
        replay_window_secs: Option<f64>,
        auth_fail_threshold: Option<usize>,
        auth_fail_window_secs: Option<f64>,
        quarantine_duration_secs: Option<f64>,
    ) -> Self {
        Self {
            inner: ActiveCyberDefenseEngine::new(
                replay_threshold.unwrap_or(3),
                replay_window_secs.unwrap_or(10.0),
                auth_fail_threshold.unwrap_or(5),
                auth_fail_window_secs.unwrap_or(30.0),
                quarantine_duration_secs.unwrap_or(300.0),
                None,
            ),
        }
    }

    pub fn is_quarantined(&self, source_id: &str) -> bool {
        self.inner.is_quarantined(source_id)
    }

    pub fn is_tactical_cloak_active(&self) -> bool {
        self.inner.is_tactical_cloak_active()
    }

    pub fn is_emergency_isolated(&self) -> bool {
        self.inner.is_emergency_isolated()
    }

    #[pyo3(signature = (source_id, duration_secs=None))]
    pub fn quarantine(&self, source_id: &str, duration_secs: Option<f64>) {
        let dur = duration_secs.map(std::time::Duration::from_secs_f64);
        self.inner.quarantine(source_id, dur);
    }

    pub fn record_event(&self, trigger_str: &str, source_id: &str) -> Option<String> {
        let trigger = match trigger_str {
            "replay" | "TRIGGER_REPLAY_BURST" => ThreatTrigger::ReplayBurst,
            "tamper" | "TRIGGER_TAMPER_DETECTED" => ThreatTrigger::TamperDetected,
            "auth_fail" | "TRIGGER_AUTH_FAILURE_FLOOD" => ThreatTrigger::AuthFailureFlood,
            "traffic" | "TRIGGER_TRAFFIC_ANOMALY" => ThreatTrigger::TrafficAnomaly,
            "fault" | "TRIGGER_KEY_EXPOSURE_RISK" => ThreatTrigger::FaultDetected,
            _ => return None,
        };
        self.inner
            .record_event(trigger, source_id)
            .map(|pb| match pb {
                DefensivePlaybook::QuarantinePeer => "PLAYBOOK_QUARANTINE_PEER".to_string(),
                DefensivePlaybook::SeverSessionAndIsolate => {
                    "PLAYBOOK_SEVER_SESSION_AND_ISOLATE".to_string()
                }
                DefensivePlaybook::BlockSourceAndRekey => {
                    "PLAYBOOK_BLOCK_SOURCE_AND_REKEY".to_string()
                }
                DefensivePlaybook::ForceTacticalCloak => {
                    "PLAYBOOK_FORCE_TACTICAL_CLOAK".to_string()
                }
                DefensivePlaybook::PurgeEphemeralState => {
                    "PLAYBOOK_PURGE_EPHEMERAL_STATE".to_string()
                }
            })
    }
}

#[pyclass]
pub struct CoreZeroTrustEngine {
    pub(crate) inner: ZeroTrustEngine,
}

#[pymethods]
impl CoreZeroTrustEngine {
    #[new]
    #[pyo3(signature = (min_threshold=None))]
    pub fn new(min_threshold: Option<u32>) -> Self {
        Self {
            inner: ZeroTrustEngine::new(min_threshold.unwrap_or(MIN_TRUST_THRESHOLD)),
        }
    }

    pub fn register_peer(&self, peer_id: &str, role_str: &str) -> PyResult<()> {
        let role = match role_str.to_lowercase().as_str() {
            "admin" => SecurityRole::Admin,
            "operator" => SecurityRole::Operator,
            "viewer" => SecurityRole::Viewer,
            _ => {
                return Err(PyValueError::new_err(
                    "invalid role: expected admin, operator, or viewer",
                ))
            }
        };
        self.inner.register_peer(peer_id, role);
        Ok(())
    }

    pub fn authorize(&self, peer_id: &str, perm_mask: u32) -> PyResult<()> {
        self.inner.authorize(peer_id, perm_mask).map_err(err)
    }

    pub fn record_success(&self, peer_id: &str) -> PyResult<u32> {
        self.inner.record_success(peer_id).map_err(err)
    }

    pub fn record_penalty(&self, peer_id: &str, penalty: u32) -> PyResult<u32> {
        self.inner.record_penalty(peer_id, penalty).map_err(err)
    }

    pub fn trust_score(&self, peer_id: &str) -> Option<u32> {
        self.inner.trust_score(peer_id)
    }

    pub fn is_trusted(&self, peer_id: &str) -> bool {
        self.inner.is_trusted(peer_id)
    }

    pub fn verify_read(
        &self,
        subject_clearance: u8,
        subject_caveats: u32,
        object_classification: u8,
        object_caveats: u32,
    ) -> PyResult<bool> {
        let sc = ClearanceLevel::from_u8(subject_clearance).map_err(err)?;
        let oc = ClearanceLevel::from_u8(object_classification).map_err(err)?;
        Ok(self
            .inner
            .verify_read(sc, subject_caveats, oc, object_caveats)
            .is_ok())
    }

    pub fn verify_write(&self, subject_clearance: u8, target_classification: u8) -> PyResult<bool> {
        let sc = ClearanceLevel::from_u8(subject_clearance).map_err(err)?;
        let tc = ClearanceLevel::from_u8(target_classification).map_err(err)?;
        Ok(self.inner.verify_write(sc, tc).is_ok())
    }

    pub fn inspect_content(&self, data: &[u8]) -> (bool, Option<String>) {
        match inspect_content_rtb(data) {
            Ok(()) => (true, None),
            Err(marker) => (false, Some(marker.to_string())),
        }
    }
}

#[pyclass]
pub struct CoreMemoryGuard;

#[pymethods]
impl CoreMemoryGuard {
    #[staticmethod]
    pub fn secure_wipe(buf: &Bound<'_, pyo3::types::PyByteArray>) -> PyResult<()> {
        let len = buf.len();
        if len > 0 {
            let ptr = buf.data();
            // SAFETY: Operating directly on raw pointer with volatile writes avoids
            // constructing an aliased `&mut [u8]` reference over a shared PyByteArray.
            unsafe {
                for i in 0..len {
                    std::ptr::write_volatile(ptr.add(i), 0x00);
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                for i in 0..len {
                    std::ptr::write_volatile(ptr.add(i), 0xFF);
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                let mut rnd = zeroize::Zeroizing::new(vec![0u8; len]);
                let _ = getrandom::fill(&mut rnd);
                for (i, &b) in rnd.iter().enumerate() {
                    std::ptr::write_volatile(ptr.add(i), b);
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
                for i in 0..len {
                    std::ptr::write_volatile(ptr.add(i), 0x00);
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            }
        }
        Ok(())
    }
}

#[pyclass]
pub struct CoreGroupRatchet {
    inner: crate::group_ratchet::SovereignGroupRatchet,
}

#[pymethods]
impl CoreGroupRatchet {
    #[new]
    pub fn new(
        group_id: String,
        local_member_id: String,
        initial_epoch_secret: Vec<u8>,
    ) -> PyResult<Self> {
        if initial_epoch_secret.len() != 48 {
            return Err(PyValueError::new_err(
                "initial_epoch_secret must be 48 bytes",
            ));
        }
        let mut secret = [0u8; 48];
        secret.copy_from_slice(&initial_epoch_secret);
        let inner =
            crate::group_ratchet::SovereignGroupRatchet::new(group_id, local_member_id, secret)
                .map_err(|e| PyValueError::new_err(format!("GroupRatchet error: {e:?}")))?;
        Ok(Self { inner })
    }

    pub fn add_member(&mut self, member_id: String, chain_key: Vec<u8>) -> PyResult<()> {
        if chain_key.len() != 48 {
            return Err(PyValueError::new_err("chain_key must be 48 bytes"));
        }
        let mut key = [0u8; 48];
        key.copy_from_slice(&chain_key);
        self.inner.add_member(member_id, key);
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> PyResult<Vec<u8>> {
        self.inner
            .encrypt_group_message(plaintext)
            .map_err(|e| PyValueError::new_err(format!("GroupRatchet encryption failed: {e:?}")))
    }

    pub fn decrypt(&mut self, sender_id: &str, wire_frame: &[u8]) -> PyResult<Vec<u8>> {
        self.inner
            .decrypt_group_message(sender_id, wire_frame)
            .map_err(|e| PyValueError::new_err(format!("GroupRatchet decryption failed: {e:?}")))
    }

    pub fn remove_member(&mut self, member_id: &str) -> PyResult<()> {
        self.inner.remove_member(member_id);
        Ok(())
    }

    pub fn compute_roster_hash(&self) -> PyResult<Vec<u8>> {
        Ok(self.inner.compute_roster_hash().to_vec())
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn generate_epoch_auth_token(
        &self,
        officer1_id: &str,
        officer1_key: Vec<u8>,
        officer2_id: &str,
        officer2_key: Vec<u8>,
        group_id: &str,
        target_epoch: u64,
        roster_hash: Vec<u8>,
        fresh_entropy: Vec<u8>,
    ) -> PyResult<(
        String,
        String,
        String,
        u64,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
    )> {
        if roster_hash.len() != 32 {
            return Err(PyValueError::new_err("roster_hash must be 32 bytes"));
        }
        if fresh_entropy.len() != 48 {
            return Err(PyValueError::new_err("fresh_entropy must be 48 bytes"));
        }
        let mut rh = [0u8; 32];
        rh.copy_from_slice(&roster_hash);
        let mut fe = [0u8; 48];
        fe.copy_from_slice(&fresh_entropy);
        let token = crate::group_ratchet::EpochAuthToken::generate(
            officer1_id,
            &officer1_key,
            officer2_id,
            &officer2_key,
            group_id,
            target_epoch,
            rh,
            &fe,
        )
        .map_err(|e| PyValueError::new_err(format!("EpochAuthToken generation failed: {e:?}")))?;

        Ok((
            token.officer1_id,
            token.officer2_id,
            token.group_id,
            token.target_epoch,
            token.roster_hash.to_vec(),
            token.entropy_commitment.to_vec(),
            token.officer1_auth_tag.to_vec(),
            token.officer2_auth_tag.to_vec(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn advance_epoch_authorized(
        &mut self,
        fresh_entropy: Vec<u8>,
        officer1_id: &str,
        officer2_id: &str,
        group_id: &str,
        target_epoch: u64,
        roster_hash: Vec<u8>,
        entropy_commitment: Vec<u8>,
        officer1_auth_tag: Vec<u8>,
        officer2_auth_tag: Vec<u8>,
        officer1_key: Vec<u8>,
        officer2_key: Vec<u8>,
    ) -> PyResult<u64> {
        if fresh_entropy.len() != 48 {
            return Err(PyValueError::new_err("fresh_entropy must be 48 bytes"));
        }
        if roster_hash.len() != 32
            || entropy_commitment.len() != 32
            || officer1_auth_tag.len() != 32
            || officer2_auth_tag.len() != 32
        {
            return Err(PyValueError::new_err(
                "roster_hash, entropy_commitment, and auth tags must each be 32 bytes",
            ));
        }
        let mut fe = [0u8; 48];
        fe.copy_from_slice(&fresh_entropy);
        let mut rh = [0u8; 32];
        rh.copy_from_slice(&roster_hash);
        let mut ec = [0u8; 32];
        ec.copy_from_slice(&entropy_commitment);
        let mut ot1 = [0u8; 32];
        ot1.copy_from_slice(&officer1_auth_tag);
        let mut ot2 = [0u8; 32];
        ot2.copy_from_slice(&officer2_auth_tag);

        let token = crate::group_ratchet::EpochAuthToken {
            officer1_id: officer1_id.to_string(),
            officer2_id: officer2_id.to_string(),
            group_id: group_id.to_string(),
            target_epoch,
            roster_hash: rh,
            entropy_commitment: ec,
            officer1_auth_tag: ot1,
            officer2_auth_tag: ot2,
        };

        self.inner
            .advance_epoch_authorized(&fe, &token, &officer1_key, &officer2_key)
            .map_err(|e| {
                PyValueError::new_err(format!(
                    "GroupRatchet advance_epoch_authorized failed: {e:?}"
                ))
            })
    }

    pub fn advance_epoch(&mut self, fresh_entropy: Vec<u8>) -> PyResult<u64> {
        if crate::policy::is_production_env() {
            return Err(PyPermissionError::new_err(
                "production mode refuses un-authorized advance_epoch (use advance_epoch_authorized with TPI)",
            ));
        }
        if fresh_entropy.len() != 48 {
            return Err(PyValueError::new_err("fresh_entropy must be 48 bytes"));
        }
        let mut entropy = [0u8; 48];
        entropy.copy_from_slice(&fresh_entropy);
        self.inner
            .advance_epoch(&entropy)
            .map_err(|e| PyValueError::new_err(format!("GroupRatchet advance_epoch failed: {e:?}")))
    }

    #[getter]
    pub fn epoch(&self) -> u64 {
        self.inner.epoch
    }

    #[getter]
    pub fn group_id(&self) -> String {
        self.inner.group_id.clone()
    }

    #[getter]
    pub fn local_member_id(&self) -> String {
        self.inner.local_member_id.clone()
    }
}

use crate::cot::{format_cot_xml, new_event, parse_cot_xml};
use crate::doc_transfer::{package_document, unpack_and_verify_document};
use crate::fragment::{fragment, Fragment, ReassemblyBuffer, TX_ID_LEN};
use crate::mmhs::{format_caveats, format_telegram, parse_telegram, Precedence};
use crate::nc3::{
    check_nc3_safety_gate, create_eam, verify_eam, verify_two_person_rule, EamDirective,
};
use crate::pipeline::{derive_war_key_sha512, ZeroGapPipeline};

#[pyclass]
pub struct CoreMmhs;

#[pymethods]
impl CoreMmhs {
    #[staticmethod]
    pub fn format(
        precedence_label: &str,
        clearance_u8: u8,
        caveats: u32,
        message: Vec<u8>,
    ) -> PyResult<Vec<u8>> {
        let prec = Precedence::from_label(precedence_label).map_err(err)?;
        let clr = ClearanceLevel::from_u8(clearance_u8).map_err(err)?;
        format_telegram(prec, clr, caveats, &message).map_err(err)
    }

    #[staticmethod]
    pub fn parse(telegram: Vec<u8>) -> PyResult<(String, u8, u32, Vec<u8>)> {
        let (prec, clr, cavs, body) = parse_telegram(&telegram).map_err(err)?;
        Ok((prec.label().to_string(), clr as u8, cavs, body))
    }

    #[staticmethod]
    pub fn format_caveats_str(caveats: u32) -> String {
        format_caveats(caveats)
    }
}

#[pyclass]
pub struct CoreNc3;

#[pymethods]
impl CoreNc3 {
    #[staticmethod]
    pub fn check_safety_gate(message: Vec<u8>) -> Option<String> {
        check_nc3_safety_gate(&message).err().map(|s| s.to_string())
    }

    #[staticmethod]
    pub fn verify_two_person(vk1_bytes: Vec<u8>, vk2_bytes: Vec<u8>) -> PyResult<()> {
        verify_two_person_rule(&vk1_bytes, &vk2_bytes).map_err(err)
    }

    #[staticmethod]
    pub fn create_eam_directive(
        directive_text: Vec<u8>,
        sk1: &CoreMldsaSigner,
        sk2: &CoreMldsaSigner,
    ) -> PyResult<Vec<u8>> {
        let s1 = sk1
            .inner
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("signer 1 consumed"))?;
        let s2 = sk2
            .inner
            .as_ref()
            .ok_or_else(|| PyValueError::new_err("signer 2 consumed"))?;
        let eam = create_eam(&directive_text, s1, s2).map_err(err)?;
        Ok(eam.to_bytes())
    }

    #[staticmethod]
    pub fn verify_eam_directive(
        eam_wire: Vec<u8>,
        vk1_bytes: Vec<u8>,
        vk2_bytes: Vec<u8>,
        max_age_secs: Option<u64>,
    ) -> PyResult<Vec<u8>> {
        let eam = EamDirective::from_bytes(&eam_wire).map_err(err)?;
        let vk1 = Mldsa87VerifyingKey::from_bytes(&vk1_bytes).map_err(err)?;
        let vk2 = Mldsa87VerifyingKey::from_bytes(&vk2_bytes).map_err(err)?;
        verify_eam(&eam, &vk1, &vk2, max_age_secs).map_err(err)?;
        Ok(eam.directive_text)
    }

    #[staticmethod]
    pub fn verify_threshold_mpc_wire(
        wire_bytes: Vec<u8>,
        payload_bytes: Vec<u8>,
        expected_master_pk: Vec<u8>,
    ) -> PyResult<u64> {
        let sig = crate::nc3_mpc::MpcThresholdSignature::from_bytes(&wire_bytes).map_err(err)?;
        crate::nc3_mpc::verify_threshold_mpc(&sig, &payload_bytes, &expected_master_pk)
            .map_err(err)?;
        Ok(sig.sync_skew_ms)
    }

    #[staticmethod]
    pub fn verify_temporal_window(timestamps_ms: Vec<u64>) -> PyResult<u64> {
        crate::nc3_mpc::verify_temporal_window(&timestamps_ms).map_err(err)
    }

    #[staticmethod]
    pub fn verify_silo_quorum(signer_indices: Vec<u32>, threshold: u16) -> PyResult<()> {
        crate::nc3_mpc::verify_silo_quorum(&signer_indices, threshold).map_err(err)
    }
}

#[pyclass]
pub struct CoreReassemblyBuffer {
    inner: ReassemblyBuffer,
}

#[pymethods]
impl CoreReassemblyBuffer {
    #[new]
    pub fn new(tx_id: Vec<u8>, total: u16) -> PyResult<Self> {
        if tx_id.len() != TX_ID_LEN {
            return Err(PyValueError::new_err("tx_id must be 8 bytes"));
        }
        let mut id = [0u8; TX_ID_LEN];
        id.copy_from_slice(&tx_id);
        let inner = ReassemblyBuffer::new(id, total).map_err(err)?;
        Ok(Self { inner })
    }

    pub fn insert_wire(&mut self, wire: Vec<u8>) -> PyResult<bool> {
        let frag = Fragment::from_wire(&wire).map_err(err)?;
        self.inner.insert(frag).map_err(err)
    }

    pub fn insert_text_line(&mut self, line: &str) -> PyResult<bool> {
        let frag = Fragment::from_text_line(line).map_err(err)?;
        self.inner.insert(frag).map_err(err)
    }

    pub fn is_complete(&self) -> bool {
        self.inner.is_complete()
    }

    pub fn reassemble(&self) -> PyResult<Vec<u8>> {
        self.inner.reassemble().map_err(err)
    }
}

#[pyclass]
pub struct CoreFragmenter;

#[pymethods]
impl CoreFragmenter {
    #[staticmethod]
    pub fn fragment_payload(payload: Vec<u8>, chunk_size: Option<usize>) -> PyResult<Vec<Vec<u8>>> {
        let size = chunk_size.unwrap_or(crate::fragment::DEFAULT_CHUNK_SIZE);
        let frags = fragment(&payload, size).map_err(err)?;
        Ok(frags.into_iter().map(|f| f.to_wire()).collect())
    }

    #[staticmethod]
    pub fn fragment_to_lines(payload: Vec<u8>, chunk_size: Option<usize>) -> PyResult<Vec<String>> {
        let size = chunk_size.unwrap_or(crate::fragment::DEFAULT_CHUNK_SIZE);
        let frags = fragment(&payload, size).map_err(err)?;
        Ok(frags.into_iter().map(|f| f.to_text_line()).collect())
    }
}

#[pyclass]
pub struct CoreDocTransfer;

#[pymethods]
impl CoreDocTransfer {
    #[staticmethod]
    pub fn package(filename: &str, content: Vec<u8>) -> (String, usize, String, Vec<u8>) {
        let (meta, wire) = package_document(filename, &content);
        (meta.filename, meta.size_bytes, meta.sha384_hex, wire)
    }

    #[staticmethod]
    pub fn unpack_and_verify(payload: Vec<u8>) -> PyResult<(String, usize, String, Vec<u8>)> {
        let (meta, content) = unpack_and_verify_document(&payload).map_err(err)?;
        Ok((meta.filename, meta.size_bytes, meta.sha384_hex, content))
    }
}

#[pyclass]
pub struct CorePtt;

#[pymethods]
impl CorePtt {
    #[staticmethod]
    pub fn package(
        callsign: &str,
        frame_count: u32,
        duration_ms: u32,
        audio_payload: Vec<u8>,
    ) -> Vec<u8> {
        crate::ptt::package_ptt_burst(callsign, frame_count, duration_ms, &audio_payload)
    }

    #[staticmethod]
    pub fn unpack(payload: Vec<u8>) -> PyResult<(String, u32, u32, Vec<u8>)> {
        let b = crate::ptt::unpack_ptt_burst(&payload).map_err(err)?;
        Ok((b.callsign, b.frame_count, b.duration_ms, b.audio_payload))
    }
}

#[pyclass]
pub struct CoreCot;

#[pymethods]
impl CoreCot {
    #[staticmethod]
    pub fn create_and_format(
        callsign: &str,
        event_type: &str,
        lat: f64,
        lon: f64,
        hae: f64,
        status: &str,
        stale_offset_secs: u64,
    ) -> String {
        let ev = new_event(
            callsign,
            event_type,
            lat,
            lon,
            hae,
            status,
            stale_offset_secs,
        );
        format_cot_xml(&ev)
    }

    #[allow(clippy::type_complexity)]
    #[staticmethod]
    pub fn parse(xml: &str) -> PyResult<(String, String, u64, u64, f64, f64, f64, String, String)> {
        let ev = parse_cot_xml(xml).map_err(err)?;
        Ok((
            ev.uid,
            ev.event_type,
            ev.time_secs,
            ev.stale_secs,
            ev.lat,
            ev.lon,
            ev.hae,
            ev.callsign,
            ev.status,
        ))
    }
}

#[pyclass]
pub struct CoreZeroGapPipeline {
    inner: Option<ZeroGapPipeline>,
}

#[pymethods]
impl CoreZeroGapPipeline {
    #[new]
    pub fn new(hybrid_root_key: Vec<u8>, is_initiator: bool, stealth: bool) -> PyResult<Self> {
        let a = psk32(hybrid_root_key)?;
        let inner = ZeroGapPipeline::new(&a, is_initiator, stealth).map_err(err)?;
        Ok(Self { inner: Some(inner) })
    }

    #[staticmethod]
    pub fn from_key_file(key_path: String, is_initiator: bool, stealth: bool) -> PyResult<Self> {
        let locked = crate::keystore::read_key_file(&key_path).map_err(err)?;
        let inner = ZeroGapPipeline::new(locked.as_bytes(), is_initiator, stealth).map_err(err)?;
        Ok(Self { inner: Some(inner) })
    }

    pub fn rotate_epoch(&mut self) -> PyResult<u64> {
        let pipe = self
            .inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("pipeline closed"))?;
        pipe.rotate_epoch().map_err(err)
    }

    #[allow(clippy::type_complexity)]
    pub fn seal(
        &mut self,
        plaintext: Vec<u8>,
        msg_type: u8,
        clearance: u8,
        ratchet: &mut CoreRatchet,
        peer_p: Vec<u8>,
        peer_ek: Vec<u8>,
    ) -> PyResult<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, u64, Vec<u8>)> {
        if peer_p.len() != crate::kem::P384_PK {
            return Err(PyValueError::new_err("peer_p must be 97 bytes"));
        }
        let mut px = [0u8; crate::kem::P384_PK];
        px.copy_from_slice(&peer_p);

        let pipe = self
            .inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("pipeline closed"))?;
        let r = ratchet
            .inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("ratchet consumed"))?;
        let clr = ClearanceLevel::from_u8(clearance).map_err(err)?;

        let (step, wire_frame) = pipe
            .seal(&plaintext, msg_type, clr, r, &px, &peer_ek)
            .map_err(err)?;

        Ok((
            step.eph_p_pub.to_vec(),
            step.ml_ct,
            step.next_p_pub.to_vec(),
            step.next_ek,
            step.epoch,
            wire_frame,
        ))
    }

    pub fn open(
        &mut self,
        wire_frame: Vec<u8>,
        ratchet: &mut CoreRatchet,
        peer_eph_p: Vec<u8>,
        peer_ml_ct: Vec<u8>,
    ) -> PyResult<(u8, Vec<u8>)> {
        if peer_eph_p.len() != crate::kem::P384_PK {
            return Err(PyValueError::new_err("peer_eph_p must be 97 bytes"));
        }
        let mut px = [0u8; crate::kem::P384_PK];
        px.copy_from_slice(&peer_eph_p);

        let pipe = self
            .inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("pipeline closed"))?;
        let r = ratchet
            .inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("ratchet consumed"))?;

        pipe.open(&wire_frame, r, &px, &peer_ml_ct).map_err(err)
    }

    #[staticmethod]
    pub fn derive_war_key(master_secret: Vec<u8>, info: Vec<u8>) -> PyResult<Vec<u8>> {
        let key = derive_war_key_sha512(&master_secret, &info).map_err(err)?;
        check_production_key_export()?;
        Ok(key.to_vec())
    }
}

use crate::chameleon::{ChameleonEngine, ChameleonProfile, QuicMorpher, WebRtcMorpher};

#[pyclass]
pub struct CoreWebRtcMorpher {
    inner: WebRtcMorpher,
}

#[pymethods]
impl CoreWebRtcMorpher {
    #[new]
    #[pyo3(signature = (payload_type=None, ssrc=None, target_quantum=None))]
    pub fn new(payload_type: Option<u8>, ssrc: Option<u32>, target_quantum: Option<usize>) -> Self {
        let mut m = WebRtcMorpher::new();
        if let Some(pt) = payload_type {
            m.payload_type = pt;
        }
        if let Some(s) = ssrc {
            m.ssrc = s;
        }
        if let Some(q) = target_quantum {
            m.target_quantum = Some(q);
        }
        Self { inner: m }
    }

    pub fn morph(&mut self, cell: Vec<u8>) -> PyResult<Vec<u8>> {
        Ok(self.inner.morph(&cell))
    }

    pub fn morph_chaff(&mut self, target_len: Option<usize>) -> Vec<u8> {
        self.inner.morph_chaff(target_len)
    }

    pub fn demorph(&mut self, packet: Vec<u8>) -> PyResult<Vec<u8>> {
        self.inner
            .demorph(&packet)
            .map_err(|e| PyValueError::new_err(format!("demorph failed: {e}")))
    }

    pub fn next_pacing_delay_ms(&mut self) -> f64 {
        self.inner.next_pacing_delay_ms()
    }

    pub fn generate_pacing_intervals(&self, count: usize) -> Vec<f64> {
        self.inner.generate_pacing_intervals(count)
    }

    #[allow(clippy::type_complexity)]
    pub fn get_telemetry(&self) -> PyResult<(u64, u64, u64, u64, u64, u64, u64, String)> {
        let t = self.inner.get_telemetry();
        Ok((
            t.packets_morphed,
            t.packets_demorphed,
            t.bytes_morphed,
            t.bytes_demorphed,
            t.malformed_drops,
            t.replay_drops,
            t.chaff_emitted,
            t.active_profile,
        ))
    }
}

#[pyclass]
pub struct CoreQuicMorpher {
    inner: QuicMorpher,
}

#[pymethods]
impl CoreQuicMorpher {
    #[new]
    #[pyo3(signature = (dcid=None, target_size=None, pin_dcid=false))]
    pub fn new(dcid: Option<Vec<u8>>, target_size: Option<usize>, pin_dcid: bool) -> Self {
        let mut m = QuicMorpher::new();
        if let Some(d) = dcid {
            m.dcid = d;
            m.pin_dcid = pin_dcid;
        }
        if let Some(s) = target_size {
            m.target_size = s;
        }
        Self { inner: m }
    }

    pub fn morph(&mut self, cell: Vec<u8>) -> PyResult<Vec<u8>> {
        Ok(self.inner.morph(&cell))
    }

    pub fn morph_chaff(&mut self, target_len: Option<usize>) -> Vec<u8> {
        self.inner.morph_chaff(target_len)
    }

    pub fn demorph(&mut self, packet: Vec<u8>) -> PyResult<Vec<u8>> {
        self.inner
            .demorph(&packet)
            .map_err(|e| PyValueError::new_err(format!("demorph failed: {e}")))
    }

    #[allow(clippy::type_complexity)]
    pub fn get_telemetry(&self) -> PyResult<(u64, u64, u64, u64, u64, u64, u64, String)> {
        let t = self.inner.get_telemetry();
        Ok((
            t.packets_morphed,
            t.packets_demorphed,
            t.bytes_morphed,
            t.bytes_demorphed,
            t.malformed_drops,
            t.replay_drops,
            t.chaff_emitted,
            t.active_profile,
        ))
    }
}

#[pyclass]
pub struct CoreChameleonEngine {
    inner: ChameleonEngine,
}

#[pymethods]
impl CoreChameleonEngine {
    #[new]
    #[pyo3(signature = (profile=None, target_size=None))]
    pub fn new(profile: Option<&str>, target_size: Option<usize>) -> Self {
        let prof = profile
            .and_then(ChameleonProfile::parse)
            .unwrap_or(ChameleonProfile::WebRtc);
        let mut inner = ChameleonEngine::new(prof);
        if let Some(sz) = target_size {
            inner.webrtc.target_quantum = Some(sz);
            inner.quic.target_size = sz;
        }
        Self { inner }
    }

    pub fn set_target_size(&mut self, target_size: usize) {
        self.inner.webrtc.target_quantum = Some(target_size);
        self.inner.quic.target_size = target_size;
    }

    pub fn morph(&mut self, cell: Vec<u8>) -> PyResult<Vec<u8>> {
        Ok(self.inner.morph(&cell))
    }

    pub fn morph_chaff(&mut self, target_len: Option<usize>) -> Vec<u8> {
        self.inner.morph_chaff(target_len)
    }

    pub fn demorph(&mut self, packet: Vec<u8>) -> PyResult<Vec<u8>> {
        self.inner
            .demorph(&packet)
            .map_err(|e| PyValueError::new_err(format!("demorph failed: {e}")))
    }

    pub fn set_profile(&mut self, profile: &str) -> PyResult<()> {
        let prof = ChameleonProfile::parse(profile)
            .ok_or_else(|| PyValueError::new_err(format!("unknown profile: {profile}")))?;
        self.inner.set_profile(prof);
        Ok(())
    }

    pub fn auto_evade(&mut self) -> PyResult<String> {
        let p = self.inner.auto_evade();
        let s = match p {
            ChameleonProfile::WebRtc => "webrtc",
            ChameleonProfile::QuicV2 => "quic",
        };
        Ok(s.to_string())
    }

    pub fn next_pacing_delay_ms(&mut self) -> f64 {
        self.inner.webrtc.next_pacing_delay_ms()
    }

    #[allow(clippy::type_complexity)]
    pub fn telemetry(&self) -> PyResult<(u64, u64, u64, u64, u64, u64, u64, String)> {
        let t = self.inner.telemetry();
        Ok((
            t.packets_morphed,
            t.packets_demorphed,
            t.bytes_morphed,
            t.bytes_demorphed,
            t.malformed_drops,
            t.replay_drops,
            t.chaff_emitted,
            t.active_profile,
        ))
    }
}

#[pyclass]
pub struct CoreTripleKex;

#[pymethods]
impl CoreTripleKex {
    #[staticmethod]
    pub fn derive_master(
        transcript: Vec<u8>,
        ss_mlkem: Vec<u8>,
        ss_mceliece: Vec<u8>,
        h_psk: Vec<u8>,
    ) -> PyResult<Vec<u8>> {
        triple_kex_derive_master(transcript, ss_mlkem, ss_mceliece, h_psk)
    }

    #[staticmethod]
    pub fn expand_session_keys(
        master_key: Vec<u8>,
        transcript_binding: Vec<u8>,
    ) -> PyResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        if master_key.len() != crate::kex_combiner::MASTER_KEY_LEN {
            return Err(PyValueError::new_err(format!(
                "master_key must be {} bytes",
                crate::kex_combiner::MASTER_KEY_LEN
            )));
        }
        let mut mk = [0u8; crate::kex_combiner::MASTER_KEY_LEN];
        mk.copy_from_slice(&master_key);
        let mk_obj = crate::kex_combiner::MasterKey::new(mk)
            .map_err(|e| PyValueError::new_err(format!("triple-kex: {e}")))?;
        let session_keys =
            crate::kex_combiner::TripleKex::expand_session_keys(&mk_obj, &transcript_binding)
                .map_err(|e| PyValueError::new_err(format!("triple-kex: {e}")))?;
        check_production_key_export()?;
        Ok((
            session_keys.initiator_traffic_key.to_vec(),
            session_keys.responder_traffic_key.to_vec(),
            session_keys.confirmation_key.to_vec(),
        ))
    }

    #[staticmethod]
    pub fn compute_confirmation_tag(
        confirmation_key: Vec<u8>,
        role_label: Vec<u8>,
        transcript_binding: Vec<u8>,
    ) -> PyResult<Vec<u8>> {
        if confirmation_key.len() != 32 {
            return Err(PyValueError::new_err("confirmation_key must be 32 bytes"));
        }
        let mut ck = [0u8; 32];
        ck.copy_from_slice(&confirmation_key);
        let tag = crate::kex_combiner::TripleKex::compute_confirmation_tag(
            &ck,
            &role_label,
            &transcript_binding,
        )
        .map_err(|e| PyValueError::new_err(format!("triple-kex confirmation: {e}")))?;
        Ok(tag.to_vec())
    }

    #[staticmethod]
    pub fn verify_confirmation_tag(
        confirmation_key: Vec<u8>,
        role_label: Vec<u8>,
        transcript_binding: Vec<u8>,
        expected_tag: Vec<u8>,
    ) -> PyResult<bool> {
        if confirmation_key.len() != 32 || expected_tag.len() != 32 {
            return Err(PyValueError::new_err(
                "confirmation_key and expected_tag must be 32 bytes",
            ));
        }
        let mut ck = [0u8; 32];
        ck.copy_from_slice(&confirmation_key);
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&expected_tag);
        let ok = crate::kex_combiner::TripleKex::verify_confirmation_tag(
            &ck,
            &role_label,
            &transcript_binding,
            &tag,
        )
        .is_ok();
        Ok(ok)
    }
}

#[pyfunction]
pub fn triple_kex_derive_master(
    transcript: Vec<u8>,
    ss_mlkem: Vec<u8>,
    ss_mceliece: Vec<u8>,
    h_psk: Vec<u8>,
) -> PyResult<Vec<u8>> {
    if ss_mlkem.len() != 32 {
        return Err(PyValueError::new_err("ss_mlkem must be 32 bytes"));
    }
    if ss_mceliece.len() != 32 {
        return Err(PyValueError::new_err("ss_mceliece must be 32 bytes"));
    }
    if h_psk.len() != 32 {
        return Err(PyValueError::new_err("h_psk must be 32 bytes"));
    }
    let mut ml = [0u8; 32];
    ml.copy_from_slice(&ss_mlkem);
    let mut mc = [0u8; 32];
    mc.copy_from_slice(&ss_mceliece);
    let mut psk = [0u8; 32];
    psk.copy_from_slice(&h_psk);

    let master = crate::kex_combiner::TripleKex::derive_master_key(&transcript, &ml, &mc, &psk)
        .map_err(|e| PyValueError::new_err(format!("triple-kex combiner: {e}")))?;
    check_production_key_export()?;
    Ok(master.as_bytes().to_vec())
}

use crate::diode::{DiodeReceiver, DiodeSender};

#[pyclass]
pub struct CoreDiodeSender {
    inner: DiodeSender,
}

#[pymethods]
impl CoreDiodeSender {
    #[new]
    pub fn new() -> PyResult<Self> {
        let sender = DiodeSender::generate()
            .map_err(|e| PyValueError::new_err(format!("diode sender: {e}")))?;
        Ok(Self { inner: sender })
    }

    pub fn verifying_key_bytes(&self) -> Vec<u8> {
        self.inner.verifying_key_bytes().to_vec()
    }

    #[pyo3(signature = (payload, k=None, m=None))]
    pub fn prepare_packets(
        &self,
        payload: Vec<u8>,
        k: Option<usize>,
        m: Option<usize>,
    ) -> PyResult<(Vec<u8>, Vec<Vec<u8>>)> {
        let (tx_id, packets) = self
            .inner
            .prepare_packets(&payload, k, m)
            .map_err(|e| PyValueError::new_err(format!("diode sender: {e}")))?;
        Ok((tx_id.to_vec(), packets))
    }

    #[pyo3(signature = (payload, target_addr, k=None, m=None, delay_ms=0.5))]
    pub fn send_simplex_udp(
        &self,
        payload: Vec<u8>,
        target_addr: String,
        k: Option<usize>,
        m: Option<usize>,
        delay_ms: f64,
    ) -> PyResult<Vec<u8>> {
        let delay = std::time::Duration::from_secs_f64(delay_ms / 1000.0);
        let tx_id = self
            .inner
            .send_simplex_udp(&payload, &target_addr, k, m, delay)
            .map_err(|e| PyValueError::new_err(format!("diode send failed: {e}")))?;
        Ok(tx_id.to_vec())
    }
}

#[pyclass]
pub struct CoreDiodeReceiver {
    inner: DiodeReceiver,
}

#[pymethods]
impl CoreDiodeReceiver {
    #[new]
    #[pyo3(signature = (expected_sender_vk=None, ttl_seconds=30.0, max_concurrent=128))]
    pub fn new(
        expected_sender_vk: Option<Vec<u8>>,
        ttl_seconds: f64,
        max_concurrent: usize,
    ) -> PyResult<Self> {
        if let Some(ref vk) = expected_sender_vk {
            if vk.len() != crate::policy::MLDSA87_PK {
                return Err(PyValueError::new_err(format!(
                    "expected_sender_vk must be {} bytes (ML-DSA-87)",
                    crate::policy::MLDSA87_PK
                )));
            }
        } else if crate::policy::is_production_env() {
            return Err(PyPermissionError::new_err(
                "production mode refuses unpinned CoreDiodeReceiver (expected_sender_vk mandatory)",
            ));
        }
        let ttl = std::time::Duration::from_secs_f64(ttl_seconds.max(0.01));
        Ok(Self {
            inner: DiodeReceiver::with_config(expected_sender_vk, ttl, max_concurrent.max(1)),
        })
    }

    pub fn process_packet(&mut self, wire: Vec<u8>) -> PyResult<Option<Vec<u8>>> {
        self.inner
            .process_packet(&wire)
            .map_err(|e| PyValueError::new_err(format!("diode receive error: {e}")))
    }

    #[pyo3(signature = (bind_addr, timeout_seconds=5.0))]
    pub fn listen_simplex_udp(
        &mut self,
        bind_addr: String,
        timeout_seconds: f64,
    ) -> PyResult<Vec<u8>> {
        let timeout = std::time::Duration::from_secs_f64(timeout_seconds);
        self.inner
            .listen_simplex_udp(&bind_addr, timeout)
            .map_err(|e| PyValueError::new_err(format!("diode listen error: {e}")))
    }
}

#[pyclass]
pub struct CoreDtnBundle;

#[pymethods]
impl CoreDtnBundle {
    #[staticmethod]
    #[allow(clippy::too_many_arguments)]
    pub fn create_0rtt_bundle(
        source_eid: String,
        destination_eid: String,
        report_to_eid: String,
        creation_time_ms: u64,
        sequence: u64,
        lifetime_ms: u64,
        hop_limit: u32,
        recipient_mlkem_pk: Vec<u8>,
        sender_mldsa_sk_seed: Vec<u8>,
        payload: Vec<u8>,
    ) -> PyResult<Vec<u8>> {
        if sender_mldsa_sk_seed.len() != 32 {
            return Err(PyValueError::new_err(
                "sender_mldsa_sk_seed must be 32 bytes (FIPS 204 seed)",
            ));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&sender_mldsa_sk_seed);
        let (sk, vk) = crate::auth::Mldsa87SigningKey::from_seed(&seed);
        let vk_bytes = vk.to_bytes();

        let bundle = crate::dtn_bundle::DtnBundle::create_0rtt(
            &source_eid,
            &destination_eid,
            &report_to_eid,
            creation_time_ms,
            sequence,
            lifetime_ms,
            hop_limit,
            &recipient_mlkem_pk,
            &sk,
            &vk_bytes,
            &payload,
        )
        .map_err(err)?;

        Ok(bundle.to_bytes())
    }

    #[staticmethod]
    pub fn open_0rtt_bundle(
        wire_bytes: Vec<u8>,
        recipient_mlkem_sk_seed: Vec<u8>,
    ) -> PyResult<Vec<u8>> {
        let bundle = crate::dtn_bundle::DtnBundle::from_bytes(&wire_bytes).map_err(err)?;
        if recipient_mlkem_sk_seed.len() != 64 {
            return Err(PyValueError::new_err(
                "recipient_mlkem_sk_seed must be 64 bytes (FIPS 203 seed)",
            ));
        }
        let mut seed = [0u8; 64];
        seed.copy_from_slice(&recipient_mlkem_sk_seed);
        use ml_kem::{DecapsulationKey, MlKem1024};
        let dk = DecapsulationKey::<MlKem1024>::from_seed(seed.into());

        bundle.open_0rtt(&dk).map_err(err)
    }

    #[staticmethod]
    pub fn process_hop(
        wire_bytes: Vec<u8>,
        current_time_ms: u64,
        hop_transit_time_ms: u64,
        current_node_eid: String,
    ) -> PyResult<Vec<u8>> {
        let mut bundle = crate::dtn_bundle::DtnBundle::from_bytes(&wire_bytes).map_err(err)?;
        bundle
            .process_hop(current_time_ms, hop_transit_time_ms, &current_node_eid)
            .map_err(err)?;
        Ok(bundle.to_bytes())
    }

    #[staticmethod]
    #[allow(clippy::type_complexity)]
    pub fn inspect_bundle(
        wire_bytes: Vec<u8>,
    ) -> PyResult<(
        String,
        String,
        String,
        u64,
        u64,
        u64,
        u32,
        u32,
        u64,
        Option<String>,
        bool,
    )> {
        let bundle = crate::dtn_bundle::DtnBundle::from_bytes(&wire_bytes).map_err(err)?;
        Ok((
            bundle.primary.source_eid,
            bundle.primary.destination_eid,
            bundle.primary.report_to_eid,
            bundle.primary.creation_time.time_ms,
            bundle.primary.creation_time.sequence,
            bundle.primary.lifetime_ms,
            bundle.hop_count.hop_limit,
            bundle.hop_count.hop_count,
            bundle.bundle_age.age_ms,
            bundle.previous_node,
            bundle.security.is_some(),
        ))
    }
}

#[pyclass]
pub struct CorePqZkp;

#[pymethods]
impl CorePqZkp {
    #[staticmethod]
    pub fn compute_leaf_hash(
        callsign: String,
        serial_number: String,
        clearance_level: u8,
        public_key_fingerprint: Vec<u8>,
    ) -> PyResult<Vec<u8>> {
        if public_key_fingerprint.len() != 32 {
            return Err(PyValueError::new_err(
                "public_key_fingerprint must be 32 bytes",
            ));
        }
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&public_key_fingerprint);
        let id = crate::pq_zkp::TacticalIdentityRecord {
            callsign,
            serial_number,
            clearance_level,
            public_key_fingerprint: fp,
        };
        Ok(id.leaf_hash().to_vec())
    }

    #[staticmethod]
    pub fn build_merkle_accumulator(
        leaf_hashes: Vec<Vec<u8>>,
    ) -> PyResult<(Vec<u8>, Vec<Vec<u8>>)> {
        let mut leaves = Vec::with_capacity(leaf_hashes.len());
        for lh in leaf_hashes {
            if lh.len() != 32 {
                return Err(PyValueError::new_err("leaf hash must be 32 bytes"));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&lh);
            leaves.push(arr);
        }
        let acc = crate::pq_zkp::MerkleAccumulator::build(leaves);
        let leaves_out = acc.leaves.iter().map(|l| l.to_vec()).collect();
        Ok((acc.root.to_vec(), leaves_out))
    }

    #[staticmethod]
    pub fn is_post_quantum() -> bool {
        crate::pq_zkp::PqZkpIdentityProof::is_post_quantum()
    }

    #[staticmethod]
    pub fn build_ring_accumulator(
        identities: Vec<(String, String, u8, Vec<u8>)>,
    ) -> PyResult<Vec<u8>> {
        let mut recs = Vec::with_capacity(identities.len());
        for (callsign, serial_number, clearance_level, fp_vec) in identities {
            if fp_vec.len() != 32 {
                return Err(PyValueError::new_err(
                    "public_key_fingerprint must be 32 bytes",
                ));
            }
            let mut fp = [0u8; 32];
            fp.copy_from_slice(&fp_vec);
            recs.push(crate::pq_zkp::TacticalIdentityRecord {
                callsign,
                serial_number,
                clearance_level,
                public_key_fingerprint: fp,
            });
        }
        let acc = crate::pq_zkp::RingAccumulator::build(&recs).map_err(err)?;
        Ok(acc.root.to_vec())
    }

    #[staticmethod]
    #[allow(clippy::too_many_arguments)]
    pub fn prove_identity(
        callsign: String,
        serial_number: String,
        clearance_level: u8,
        public_key_fingerprint: Vec<u8>,
        identities: Vec<(String, String, u8, Vec<u8>)>,
        claimed_min_clearance: u8,
        epoch_id: Vec<u8>,
        session_nonce: Vec<u8>,
    ) -> PyResult<Vec<u8>> {
        if public_key_fingerprint.len() != 32 {
            return Err(PyValueError::new_err(
                "public_key_fingerprint must be 32 bytes",
            ));
        }
        if epoch_id.len() != 16 {
            return Err(PyValueError::new_err("epoch_id must be 16 bytes"));
        }
        if session_nonce.len() != 32 {
            return Err(PyValueError::new_err("session_nonce must be 32 bytes"));
        }

        let mut fp = [0u8; 32];
        fp.copy_from_slice(&public_key_fingerprint);
        let mut ep = [0u8; 16];
        ep.copy_from_slice(&epoch_id);
        let mut sn = [0u8; 32];
        sn.copy_from_slice(&session_nonce);

        let id = crate::pq_zkp::TacticalIdentityRecord {
            callsign,
            serial_number,
            clearance_level,
            public_key_fingerprint: fp,
        };

        let mut recs = Vec::with_capacity(identities.len());
        for (c, s, lvl, fp_v) in identities {
            if fp_v.len() != 32 {
                return Err(PyValueError::new_err(
                    "identity public_key_fingerprint must be 32 bytes",
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&fp_v);
            recs.push(crate::pq_zkp::TacticalIdentityRecord {
                callsign: c,
                serial_number: s,
                clearance_level: lvl,
                public_key_fingerprint: arr,
            });
        }
        let acc = crate::pq_zkp::RingAccumulator::build(&recs).map_err(err)?;

        let proof = crate::pq_zkp::PqZkpIdentityProof::prove_ring(
            &id,
            &acc,
            claimed_min_clearance,
            &ep,
            &sn,
        )
        .map_err(err)?;

        Ok(proof.to_bytes())
    }

    #[staticmethod]
    pub fn verify_identity_wire(
        wire_bytes: Vec<u8>,
        trusted_root: Vec<u8>,
        session_nonce: Vec<u8>,
        expected_min_clearance: u8,
        epoch_seen_nullifiers: Vec<Vec<u8>>,
        strict_pq: Option<bool>,
    ) -> PyResult<(u8, Vec<u8>)> {
        if trusted_root.len() != 32 {
            return Err(PyValueError::new_err("trusted_root must be 32 bytes"));
        }
        if session_nonce.len() != 32 {
            return Err(PyValueError::new_err("session_nonce must be 32 bytes"));
        }
        let mut tr = [0u8; 32];
        tr.copy_from_slice(&trusted_root);
        let mut sn = [0u8; 32];
        sn.copy_from_slice(&session_nonce);

        let mut cache = Vec::with_capacity(epoch_seen_nullifiers.len());
        for n in epoch_seen_nullifiers {
            if n.len() != 32 {
                return Err(PyValueError::new_err(
                    "epoch_seen_nullifiers entries must each be 32 bytes",
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&n);
            cache.push(arr);
        }

        let enforce_strict_pq = crate::policy::is_production_env() || strict_pq.unwrap_or(false);
        let proof = crate::pq_zkp::PqZkpIdentityProof::from_bytes(&wire_bytes).map_err(err)?;
        let verified_clearance = if enforce_strict_pq {
            proof
                .verify_strict_pq(&tr, &sn, expected_min_clearance, &mut cache)
                .map_err(err)?
        } else {
            proof
                .verify(&tr, &sn, expected_min_clearance, &mut cache)
                .map_err(err)?
        };

        let nullifier_used = proof.nullifier.to_vec();
        Ok((verified_clearance, nullifier_used))
    }
}

#[pyclass]
pub struct CoreSdrDsss;

#[pymethods]
impl CoreSdrDsss {
    #[staticmethod]
    pub fn modulate_dsss_bits(
        bits: Vec<u8>,
        spreading_factor: usize,
    ) -> PyResult<(Vec<f32>, Vec<f32>)> {
        let mod_engine = crate::sdr_dsss::DsssModulator::new(spreading_factor);
        let iq = mod_engine.modulate_bits(&bits);
        let i_chan = iq.iter().map(|&(i, _)| i).collect();
        let q_chan = iq.iter().map(|&(_, q)| q).collect();
        Ok((i_chan, q_chan))
    }

    #[staticmethod]
    pub fn demodulate_dsss_bits(i_channel: Vec<f32>, spreading_factor: usize) -> PyResult<Vec<u8>> {
        let demod_engine = crate::sdr_dsss::DsssDemodulator::new(spreading_factor);
        let bits = demod_engine.demodulate_bits(&i_channel);
        Ok(bits)
    }

    #[staticmethod]
    pub fn to_cs16_pcm(
        i_channel: Vec<f32>,
        q_channel: Vec<f32>,
        amplitude: f32,
    ) -> PyResult<Vec<i16>> {
        if i_channel.len() != q_channel.len() {
            return Err(PyValueError::new_err(
                "i_channel and q_channel must have equal length",
            ));
        }
        let iq: Vec<(f32, f32)> = i_channel.into_iter().zip(q_channel).collect();
        let mod_engine = crate::sdr_dsss::DsssModulator::new(127);
        Ok(mod_engine.to_cs16(&iq, amplitude))
    }

    #[staticmethod]
    pub fn simulate_awgn_channel(i_channel: Vec<f32>, snr_db: f32) -> PyResult<Vec<f32>> {
        Ok(crate::sdr_dsss::add_awgn_noise(&i_channel, snr_db))
    }
}

#[pyclass]
pub struct CoreBlindedCds {
    inner: crate::blinded_cds::BlindedCdsGuard,
}

#[pymethods]
impl CoreBlindedCds {
    #[new]
    pub fn new(guard_id: String, filter_key: Vec<u8>) -> PyResult<Self> {
        let mut key = [0u8; 32];
        if filter_key.len() != 32 {
            return Err(PyValueError::new_err("filter_key must be exactly 32 bytes"));
        }
        key.copy_from_slice(&filter_key);
        Ok(Self {
            inner: crate::blinded_cds::BlindedCdsGuard::new(&guard_id, key),
        })
    }

    pub fn add_prohibited_pattern(&mut self, pattern: String) {
        self.inner.add_prohibited_pattern(&pattern);
    }

    pub fn blind_token(&self, word: String) -> Vec<u8> {
        self.inner.blind_token(&word).to_vec()
    }

    #[staticmethod]
    pub fn create_clearance_token(
        level: u8,
        compartments: u32,
        salt: Vec<u8>,
    ) -> PyResult<(Vec<u8>, Vec<u8>)> {
        let sec_level = crate::blinded_cds::SecurityLevel::from_u8(level)
            .ok_or_else(|| PyValueError::new_err("Invalid security level (0-5)"))?;
        let mut s = [0u8; 32];
        if salt.len() != 32 {
            return Err(PyValueError::new_err("salt must be 32 bytes"));
        }
        s.copy_from_slice(&salt);
        let token = crate::blinded_cds::BlindedClearanceToken::create(sec_level, compartments, s);
        Ok((
            token.level_commitment.to_vec(),
            token.compartment_commitment.to_vec(),
        ))
    }

    pub fn scan_blinded_tokens(&self, tokens: Vec<Vec<u8>>) -> PyResult<()> {
        let mut token_arrs = Vec::with_capacity(tokens.len());
        for t in &tokens {
            if t.len() != 32 {
                return Err(PyValueError::new_err("All blinded tokens must be 32 bytes"));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(t);
            token_arrs.push(arr);
        }
        self.inner
            .scan_blinded_tokens(&token_arrs)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn inspect_and_attest(
        &self,
        source_enclave: String,
        target_enclave: String,
        source_level: u8,
        source_comp: u32,
        source_salt: Vec<u8>,
        target_level: u8,
        target_comp: u32,
        target_salt: Vec<u8>,
        blinded_tokens: Vec<Vec<u8>>,
        payload_ciphertext: Vec<u8>,
        timestamp: u64,
    ) -> PyResult<Vec<u8>> {
        let s_lvl = crate::blinded_cds::SecurityLevel::from_u8(source_level)
            .ok_or_else(|| PyValueError::new_err("Invalid source security level"))?;
        let t_lvl = crate::blinded_cds::SecurityLevel::from_u8(target_level)
            .ok_or_else(|| PyValueError::new_err("Invalid target security level"))?;
        if source_salt.len() != 32 || target_salt.len() != 32 {
            return Err(PyValueError::new_err("Salts must be 32 bytes"));
        }
        let mut s_salt = [0u8; 32];
        s_salt.copy_from_slice(&source_salt);
        let mut t_salt = [0u8; 32];
        t_salt.copy_from_slice(&target_salt);

        let src_tok = crate::blinded_cds::BlindedClearanceToken::create(s_lvl, source_comp, s_salt);
        let tgt_tok = crate::blinded_cds::BlindedClearanceToken::create(t_lvl, target_comp, t_salt);

        let mut token_arrs = Vec::with_capacity(blinded_tokens.len());
        for t in &blinded_tokens {
            if t.len() != 32 {
                return Err(PyValueError::new_err("All blinded tokens must be 32 bytes"));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(t);
            token_arrs.push(arr);
        }

        let attestation = self
            .inner
            .inspect_and_attest(
                &source_enclave,
                &target_enclave,
                &src_tok,
                &tgt_tok,
                &token_arrs,
                &payload_ciphertext,
                timestamp,
            )
            .map_err(|e| PyValueError::new_err(e.to_string()))?;

        serde_json::to_vec(&attestation).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    pub fn verify_attestation(
        &self,
        attestation_json: Vec<u8>,
        payload_ciphertext: Vec<u8>,
    ) -> PyResult<bool> {
        let att: crate::blinded_cds::CdsEgressAttestation =
            serde_json::from_slice(&attestation_json)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| PyValueError::new_err("System clock error"))?
            .as_secs();
        match self
            .inner
            .verify_attestation_fresh(&att, &payload_ciphertext, now_secs, 120)
        {
            Ok(()) => Ok(true),
            Err(_) => Ok(false),
        }
    }
}

#[pyclass]
pub struct CoreFormalProofs;

#[pymethods]
impl CoreFormalProofs {
    #[staticmethod]
    pub fn verify_constant_time(iterations: usize) -> (String, bool, usize, usize, String) {
        let rep =
            crate::formal_proofs::FormalProofVerifier::verify_constant_time_contract(iterations);
        (
            rep.contract_name,
            rep.verified,
            rep.iterations_checked,
            rep.failure_counterexamples,
            rep.proof_technique,
        )
    }

    #[staticmethod]
    pub fn verify_bounded_arithmetic(max_tests: usize) -> (String, bool, usize, usize, String) {
        let rep = crate::formal_proofs::FormalProofVerifier::verify_bounded_arithmetic_contract(
            max_tests,
        );
        (
            rep.contract_name,
            rep.verified,
            rep.iterations_checked,
            rep.failure_counterexamples,
            rep.proof_technique,
        )
    }

    #[staticmethod]
    pub fn verify_replay_invariant(
        window_size: u64,
        test_vectors: usize,
    ) -> (String, bool, usize, usize, String) {
        let rep = crate::formal_proofs::FormalProofVerifier::verify_anti_replay_inductive_invariant(
            window_size,
            test_vectors,
        );
        (
            rep.contract_name,
            rep.verified,
            rep.iterations_checked,
            rep.failure_counterexamples,
            rep.proof_technique,
        )
    }

    #[staticmethod]
    pub fn verify_parser_no_panic(inputs: Vec<Vec<u8>>) -> (String, bool, usize, usize, String) {
        let rep =
            crate::formal_proofs::FormalProofVerifier::verify_parser_no_panic_contract(&inputs);
        (
            rep.contract_name,
            rep.verified,
            rep.iterations_checked,
            rep.failure_counterexamples,
            rep.proof_technique,
        )
    }

    #[staticmethod]
    pub fn generate_smt_theorems() -> String {
        crate::formal_proofs::FormalProofVerifier::generate_smt_lib2_theorems()
    }
}

#[pyclass]
pub struct CoreFsoTransceiver;

#[pymethods]
impl CoreFsoTransceiver {
    #[staticmethod]
    pub fn encode_fountain_packets(
        payload: Vec<u8>,
        symbol_len: usize,
        count: usize,
        block_id: u32,
    ) -> Vec<Vec<u8>> {
        let mut encoder =
            crate::fso_transceiver::FountainEncoder::new(&payload, symbol_len, block_id);
        let mut packets = Vec::with_capacity(count);
        for _ in 0..count {
            packets.push(encoder.produce_packet().to_bytes());
        }
        packets
    }

    #[staticmethod]
    pub fn decode_fountain_packets(
        packets: Vec<Vec<u8>>,
        k_symbols: usize,
        symbol_len: usize,
        original_len: usize,
    ) -> PyResult<Option<Vec<u8>>> {
        let mut decoder = crate::fso_transceiver::FountainDecoder::new(k_symbols, symbol_len);
        for p in packets {
            if let Some(pkt) = crate::fso_transceiver::FountainPacket::from_bytes(&p) {
                decoder.ingest_packet(&pkt);
                if decoder.is_complete() {
                    break;
                }
            }
        }
        Ok(decoder.reconstruct_payload(original_len))
    }

    #[staticmethod]
    pub fn frame_visual(packet_bytes: Vec<u8>) -> PyResult<Vec<u8>> {
        let pkt = crate::fso_transceiver::FountainPacket::from_bytes(&packet_bytes)
            .ok_or_else(|| PyValueError::new_err("Invalid fountain packet bytes"))?;
        Ok(crate::fso_transceiver::VisualAirgapDiode::frame_visual_packet(&pkt))
    }

    #[staticmethod]
    pub fn deframe_visual(frame_bytes: Vec<u8>) -> PyResult<Vec<u8>> {
        let pkt = crate::fso_transceiver::VisualAirgapDiode::deframe_visual_packet(&frame_bytes)
            .ok_or_else(|| PyValueError::new_err("Invalid or corrupted visual frame"))?;
        Ok(pkt.to_bytes())
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CoreBlindedCds>()?;
    m.add_class::<CoreFormalProofs>()?;
    m.add_class::<CoreFsoTransceiver>()?;
    m.add_class::<CoreSdrDsss>()?;
    m.add_class::<CorePqZkp>()?;
    m.add_class::<CoreDtnBundle>()?;
    m.add_class::<CoreDiodeSender>()?;
    m.add_class::<CoreDiodeReceiver>()?;
    m.add_class::<CoreTripleKex>()?;
    m.add_function(wrap_pyfunction!(triple_kex_derive_master, m)?)?;
    m.add_class::<CoreWebRtcMorpher>()?;
    m.add_class::<CoreQuicMorpher>()?;
    m.add_class::<CoreChameleonEngine>()?;
    m.add_class::<CoreMmhs>()?;
    m.add_class::<CoreNc3>()?;
    m.add_class::<CoreReassemblyBuffer>()?;
    m.add_class::<CoreFragmenter>()?;
    m.add_class::<CoreDocTransfer>()?;
    m.add_class::<CorePtt>()?;
    m.add_class::<CoreCot>()?;
    m.add_class::<CoreZeroGapPipeline>()?;
    m.add_class::<CoreMldsaSigner>()?;
    m.add_class::<CoreKexResponder>()?;
    m.add_class::<CoreKexInitiator>()?;
    m.add_class::<CoreRatchet>()?;
    m.add_class::<CoreAttestStore>()?;
    m.add_class::<CoreHsInitiator>()?;
    m.add_class::<CoreHsResponder>()?;
    m.add_class::<CoreTransport>()?;
    m.add_class::<CoreCookieGate>()?;
    m.add_class::<CoreAcdEngine>()?;
    m.add_class::<CoreZeroTrustEngine>()?;
    m.add_class::<CoreMemoryGuard>()?;
    m.add_class::<CoreGroupRatchet>()?;
    m.add_function(wrap_pyfunction!(transcript_len, m)?)?;
    m.add_function(wrap_pyfunction!(derive_frame_key, m)?)?;
    m.add_function(wrap_pyfunction!(derive_ratchet_root, m)?)?;
    m.add_function(wrap_pyfunction!(pki_tbs_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(pki_revoke_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(x509_issue_certificate, m)?)?;
    m.add_function(wrap_pyfunction!(x509_verify_certificate, m)?)?;
    m.add_function(wrap_pyfunction!(x509_issue_crl, m)?)?;
    m.add_function(wrap_pyfunction!(x509_verify_crl, m)?)?;
    m.add_function(wrap_pyfunction!(tpm_guard_crl_sequence, m)?)?;
    Ok(())
}
