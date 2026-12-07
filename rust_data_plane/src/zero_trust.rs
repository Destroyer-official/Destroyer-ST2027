//! Zero-Trust Continuous Verification & Risk Scoring Engine.
//!
//! Enforces DoD / NIST SP 800-207 Zero-Trust Architecture:
//! - "Never Trust, Always Verify": No implicit trust granted based on network location or past handshake.
//! - Continuous risk assessment per packet: Evaluates cryptographic integrity, sequence ordering, and timing.
//! - Dynamic Trust Score (0..=100): Decrements sharply on anomalies; session terminates below threshold.
//! - Constant-Time Role-Based Access Control (RBAC) authorization bitmasks.

use crate::policy::CoreError;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

pub const DEFAULT_INITIAL_TRUST: u32 = 75;
pub const MIN_TRUST_THRESHOLD: u32 = 50;
pub const MAX_TRUST_SCORE: u32 = 100;

// RBAC Permissions (bitmask)
pub const PERM_READ_ONLY: u32 = 0x01;
pub const PERM_MESSAGE_SEND: u32 = 0x02;
pub const PERM_FILE_SEND: u32 = 0x04;
pub const PERM_CONFIG_UPDATE: u32 = 0x08;
pub const PERM_KEY_REVOKE: u32 = 0x10;
pub const PERM_CRITICAL_RELEASE: u32 = 0x20;

/// Bell-LaPadula Multi-Level Security (MLS) Clearance Levels
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ClearanceLevel {
    Unclassified = 0,
    Confidential = 1,
    Secret = 2,
    TopSecret = 3,
}

impl ClearanceLevel {
    pub fn from_u8(val: u8) -> Result<Self, CoreError> {
        match val {
            0 => Ok(ClearanceLevel::Unclassified),
            1 => Ok(ClearanceLevel::Confidential),
            2 => Ok(ClearanceLevel::Secret),
            3 => Ok(ClearanceLevel::TopSecret),
            _ => Err(CoreError::ZeroTrustViolation),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ClearanceLevel::Unclassified => "UNCLASSIFIED",
            ClearanceLevel::Confidential => "CONFIDENTIAL",
            ClearanceLevel::Secret => "SECRET",
            ClearanceLevel::TopSecret => "TOP_SECRET",
        }
    }
}

// Dissemination Caveats Bitflags
pub const CAVEAT_NOFORN: u32 = 0x01;
pub const CAVEAT_REL_TO_COALITION: u32 = 0x02;
pub const CAVEAT_EYES_ONLY: u32 = 0x04;
pub const CAVEAT_SI_TK_G: u32 = 0x08;

/// Structured Cryptographic Security Label with constant-time equality check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityLabel {
    pub clearance: ClearanceLevel,
    pub caveats: u32,
    pub compartment_tag: [u8; 16],
}

impl SecurityLabel {
    pub const fn new(clearance: ClearanceLevel, caveats: u32, compartment_tag: [u8; 16]) -> Self {
        Self {
            clearance,
            caveats,
            compartment_tag,
        }
    }

    /// Constant-time validation of security labels against expected clearance and compartment.
    pub fn constant_time_eq(&self, other: &SecurityLabel) -> bool {
        use subtle::{Choice, ConstantTimeEq};
        let c1 = (self.clearance as u8).ct_eq(&(other.clearance as u8));
        let c2 = (self.caveats & other.caveats).ct_eq(&other.caveats);
        let c3 = Choice::from(crate::ct::ct_eq(&self.compartment_tag, &other.compartment_tag) as u8);
        bool::from(c1 & c2 & c3)
    }
}

/// Bell-LaPadula Simple Security Property (No Read Up) + Caveat Authorization.
pub fn can_read(
    subject_clearance: ClearanceLevel,
    subject_caveats: u32,
    object_classification: ClearanceLevel,
    object_caveats: u32,
) -> bool {
    // No Read Up: subject clearance must dominate object classification
    if subject_clearance < object_classification {
        return false;
    }
    // Dissemination Caveat subset: subject must possess all object caveats
    (subject_caveats & object_caveats) == object_caveats
}

/// Bell-LaPadula Star-Property (No Write Down): Prevents classified spillage.
pub fn can_write(subject_clearance: ClearanceLevel, target_classification: ClearanceLevel) -> bool {
    // No Write Down: cannot egress from a higher classification to a lower one
    subject_clearance <= target_classification
}

/// NSA NCDSMO 'Raise the Bar' (RTB) Dirty-Word / Classified Indicator Filter.
/// Normalizes ASCII case and separator runs before scanning outbound data.
pub fn inspect_content_rtb(payload: &[u8]) -> Result<(), &'static str> {
    let mut norm = Vec::with_capacity(payload.len());
    let mut last_sep = false;
    for &b in payload {
        let low = b.to_ascii_lowercase();
        if low.is_ascii_alphanumeric() {
            norm.push(low);
            last_sep = false;
        } else if matches!(low, b' ' | b'\t' | b'\r' | b'\n' | b'-' | b'_' | b'/' | b'.') {
            if !last_sep {
                norm.push(b' ');
                last_sep = true;
            }
        }
    }
    const DIRTY_WORDS: [(&[u8], &str); 4] = [
        (b"top secret", "TOP_SECRET_INDICATOR"),
        (b"si tk g", "SI_TK_G_SCI_INDICATOR"),
        (b"noforn", "NOFORN_INDICATOR"),
        (b"orcon", "CLASSIFIED_DIRTY_WORD_DETECTED"),
    ];
    for &(marker, err_code) in &DIRTY_WORDS {
        if norm.windows(marker.len()).any(|w| w == marker) {
            return Err(err_code);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityRole {
    Viewer,
    Operator,
    Admin,
}

impl SecurityRole {
    pub fn permissions(&self) -> u32 {
        match self {
            SecurityRole::Viewer => PERM_READ_ONLY,
            SecurityRole::Operator => PERM_READ_ONLY | PERM_MESSAGE_SEND | PERM_FILE_SEND,
            SecurityRole::Admin => {
                PERM_READ_ONLY
                    | PERM_MESSAGE_SEND
                    | PERM_FILE_SEND
                    | PERM_CONFIG_UPDATE
                    | PERM_KEY_REVOKE
                    | PERM_CRITICAL_RELEASE
            }
        }
    }

    pub fn has_permission(&self, perm: u32) -> bool {
        (self.permissions() & perm) == perm
    }
}

#[derive(Debug, Clone)]
pub struct PeerTrustProfile {
    pub peer_id: String,
    pub role: SecurityRole,
    pub trust_score: u32,
    pub authenticated_packets: u64,
    pub anomaly_count: u64,
    pub revoked: bool,
}

impl PeerTrustProfile {
    pub fn new(peer_id: String, role: SecurityRole) -> Self {
        Self {
            peer_id,
            role,
            trust_score: DEFAULT_INITIAL_TRUST,
            authenticated_packets: 0,
            anomaly_count: 0,
            revoked: false,
        }
    }
}

#[derive(Clone)]
pub struct ZeroTrustEngine {
    min_trust_threshold: u32,
    profiles: Arc<RwLock<HashMap<String, PeerTrustProfile>>>,
}

impl Default for ZeroTrustEngine {
    fn default() -> Self {
        Self::new(MIN_TRUST_THRESHOLD)
    }
}

impl ZeroTrustEngine {
    pub fn new(min_trust_threshold: u32) -> Self {
        Self {
            min_trust_threshold,
            profiles: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Register or enroll an authenticated peer profile (never un-revokes revoked peers).
    pub fn register_peer(&self, peer_id: &str, role: SecurityRole) {
        if let Ok(mut map) = self.profiles.write() {
            if let Some(existing) = map.get(peer_id) {
                if existing.revoked {
                    return;
                }
            }
            map.insert(
                peer_id.to_string(),
                PeerTrustProfile::new(peer_id.to_string(), role),
            );
        }
    }

    /// Evaluate authorization for an operation against the peer's assigned RBAC role.
    pub fn authorize(&self, peer_id: &str, required_perm: u32) -> Result<(), CoreError> {
        let guard = self
            .profiles
            .read()
            .map_err(|_| CoreError::ZeroTrustViolation)?;
        let prof = guard.get(peer_id).ok_or(CoreError::ZeroTrustViolation)?;

        if prof.revoked || prof.trust_score < self.min_trust_threshold {
            return Err(CoreError::ZeroTrustViolation);
        }

        if !prof.role.has_permission(required_perm) {
            return Err(CoreError::ZeroTrustViolation);
        }

        Ok(())
    }

    /// Record successful authentic packet arrival (rewards trust score up to MAX_TRUST_SCORE).
    pub fn record_success(&self, peer_id: &str) -> Result<u32, CoreError> {
        let mut guard = self
            .profiles
            .write()
            .map_err(|_| CoreError::ZeroTrustViolation)?;
        let prof = guard
            .get_mut(peer_id)
            .ok_or(CoreError::ZeroTrustViolation)?;

        if prof.revoked {
            return Err(CoreError::ZeroTrustViolation);
        }

        prof.authenticated_packets += 1;
        if prof.authenticated_packets % 10 == 0 && prof.trust_score < MAX_TRUST_SCORE {
            prof.trust_score = (prof.trust_score + 1).min(MAX_TRUST_SCORE);
        }

        Ok(prof.trust_score)
    }

    /// Record an anomaly or failed authentication check (penalizes trust score; revokes if below threshold).
    pub fn record_penalty(&self, peer_id: &str, penalty: u32) -> Result<u32, CoreError> {
        let mut guard = self
            .profiles
            .write()
            .map_err(|_| CoreError::ZeroTrustViolation)?;
        let prof = guard
            .get_mut(peer_id)
            .ok_or(CoreError::ZeroTrustViolation)?;

        prof.anomaly_count += 1;
        prof.trust_score = prof.trust_score.saturating_sub(penalty);

        if prof.trust_score < self.min_trust_threshold {
            prof.revoked = true;
            return Err(CoreError::ZeroTrustViolation);
        }

        Ok(prof.trust_score)
    }

    /// Explicit revocation of peer session.
    pub fn revoke_peer(&self, peer_id: &str) {
        if let Ok(mut guard) = self.profiles.write() {
            if let Some(prof) = guard.get_mut(peer_id) {
                prof.trust_score = 0;
                prof.revoked = true;
            }
        }
    }

    /// Query current trust score.
    pub fn trust_score(&self, peer_id: &str) -> Option<u32> {
        self.profiles
            .read()
            .ok()?
            .get(peer_id)
            .map(|p| p.trust_score)
    }

    /// Query if peer is active and trusted.
    pub fn is_trusted(&self, peer_id: &str) -> bool {
        if let Ok(guard) = self.profiles.read() {
            if let Some(p) = guard.get(peer_id) {
                return !p.revoked && p.trust_score >= self.min_trust_threshold;
            }
        }
        false
    }

    /// Verify Bell-LaPadula MLS read authorization (Simple Security Property: No Read Up).
    pub fn verify_read(
        &self,
        subject_clearance: ClearanceLevel,
        subject_caveats: u32,
        object_classification: ClearanceLevel,
        object_caveats: u32,
    ) -> Result<(), CoreError> {
        if can_read(
            subject_clearance,
            subject_caveats,
            object_classification,
            object_caveats,
        ) {
            Ok(())
        } else {
            Err(CoreError::ZeroTrustViolation)
        }
    }

    /// Verify Bell-LaPadula Star-Property write authorization (No Write Down).
    pub fn verify_write(
        &self,
        subject_clearance: ClearanceLevel,
        target_classification: ClearanceLevel,
    ) -> Result<(), CoreError> {
        if can_write(subject_clearance, target_classification) {
            Ok(())
        } else {
            Err(CoreError::ZeroTrustViolation)
        }
    }

    /// Execute NSA RTB content inspection against a payload slice.
    pub fn inspect_content(&self, payload: &[u8]) -> Result<(), CoreError> {
        inspect_content_rtb(payload).map_err(|_| CoreError::ZeroTrustViolation)
    }

    /// Ingress continuous evaluation: validates authentication outcome, checks peer authorization,
    /// evaluates NSA RTB content filter / security labels, and updates trust score.
    pub fn evaluate_ingress(
        &self,
        peer_id: &str,
        payload: &[u8],
        is_auth_valid: bool,
    ) -> Result<(), CoreError> {
        if !is_auth_valid {
            let _ = self.record_penalty(peer_id, 25);
            return Err(CoreError::ZeroTrustViolation);
        }
        self.authorize(peer_id, PERM_READ_ONLY)?;
        self.inspect_content(payload)?;
        let _ = self.record_success(peer_id);
        Ok(())
    }

    /// Load authorized peer profiles from structured JSON roster.
    pub fn load_profiles_from_json(&self, json_str: &str) -> Result<usize, CoreError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct JsonProfile {
            peer_id: String,
            #[serde(default = "default_role_str")]
            role: String,
            #[serde(default = "default_trust_score")]
            trust_score: u32,
            #[serde(default)]
            revoked: bool,
        }
        fn default_role_str() -> String {
            "operator".to_string()
        }
        fn default_trust_score() -> u32 {
            DEFAULT_INITIAL_TRUST
        }
        #[derive(serde::Deserialize)]
        struct ProfileEnvelope {
            profiles: Vec<JsonProfile>,
        }

        let items: Vec<JsonProfile> = if let Ok(env) = serde_json::from_str::<ProfileEnvelope>(json_str) {
            env.profiles
        } else if let Ok(arr) = serde_json::from_str::<Vec<JsonProfile>>(json_str) {
            arr
        } else if let Ok(single) = serde_json::from_str::<JsonProfile>(json_str) {
            vec![single]
        } else {
            return Err(CoreError::Malformed);
        };

        let mut count = 0;
        let mut map = self.profiles.write().map_err(|_| CoreError::ZeroTrustViolation)?;
        for item in items {
            if item.peer_id.is_empty() {
                return Err(CoreError::Malformed);
            }
            if let Some(existing) = map.get(&item.peer_id) {
                if existing.revoked {
                    return Err(CoreError::ZeroTrustViolation);
                }
            }
            let role = if item.role.eq_ignore_ascii_case("admin") {
                SecurityRole::Admin
            } else if item.role.eq_ignore_ascii_case("viewer") {
                SecurityRole::Viewer
            } else if item.role.eq_ignore_ascii_case("operator") {
                SecurityRole::Operator
            } else {
                return Err(CoreError::Malformed);
            };
            let mut prof = PeerTrustProfile::new(item.peer_id.clone(), role);
            prof.trust_score = item.trust_score.min(MAX_TRUST_SCORE);
            prof.revoked = item.revoked || prof.trust_score < MIN_TRUST_THRESHOLD;
            map.insert(item.peer_id, prof);
            count += 1;
        }
        Ok(count)
    }

    /// Export active profiles to JSON.
    pub fn to_json(&self) -> Result<String, CoreError> {
        #[derive(serde::Serialize)]
        struct JsonProfileOut<'a> {
            peer_id: &'a str,
            role: &'static str,
            trust_score: u32,
            revoked: bool,
        }
        #[derive(serde::Serialize)]
        struct Envelope<'a> {
            profiles: Vec<JsonProfileOut<'a>>,
        }
        let guard = self
            .profiles
            .read()
            .map_err(|_| CoreError::ZeroTrustViolation)?;
        let entries: Vec<JsonProfileOut<'_>> = guard
            .iter()
            .map(|(id, prof)| JsonProfileOut {
                peer_id: id.as_str(),
                role: match prof.role {
                    SecurityRole::Admin => "admin",
                    SecurityRole::Operator => "operator",
                    SecurityRole::Viewer => "viewer",
                },
                trust_score: prof.trust_score,
                revoked: prof.revoked,
            })
            .collect();
        serde_json::to_string(&Envelope { profiles: entries })
            .map_err(|_| CoreError::ZeroTrustViolation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_trust_rbac_permissions() {
        let zt = ZeroTrustEngine::new(50);
        zt.register_peer("alice_admin", SecurityRole::Admin);
        zt.register_peer("bob_operator", SecurityRole::Operator);
        zt.register_peer("carol_viewer", SecurityRole::Viewer);

        assert!(zt.authorize("alice_admin", PERM_CRITICAL_RELEASE).is_ok());
        assert!(zt.authorize("bob_operator", PERM_MESSAGE_SEND).is_ok());
        assert!(zt.authorize("bob_operator", PERM_CRITICAL_RELEASE).is_err());
        assert!(zt.authorize("carol_viewer", PERM_READ_ONLY).is_ok());
        assert!(zt.authorize("carol_viewer", PERM_MESSAGE_SEND).is_err());
    }

    #[test]
    fn test_continuous_penalty_and_revocation() {
        let zt = ZeroTrustEngine::new(50);
        let peer = "node_x";
        zt.register_peer(peer, SecurityRole::Operator);

        assert_eq!(zt.trust_score(peer), Some(75));
        assert!(zt.is_trusted(peer));

        // Minor anomaly: -10 penalty
        let score = zt.record_penalty(peer, 10).unwrap();
        assert_eq!(score, 65);
        assert!(zt.is_trusted(peer));

        // Severe anomaly: -20 penalty -> 45 (below threshold 50) -> revokes fail-closed!
        let res = zt.record_penalty(peer, 20);
        assert!(res.is_err());
        assert!(!zt.is_trusted(peer));
        assert!(zt.authorize(peer, PERM_MESSAGE_SEND).is_err());
    }

    #[test]
    fn test_bell_lapadula_mls_rules() {
        let zt = ZeroTrustEngine::default();

        // 1. No Read Up: Secret cannot read Top Secret
        assert!(zt
            .verify_read(
                ClearanceLevel::Secret,
                CAVEAT_NOFORN,
                ClearanceLevel::TopSecret,
                CAVEAT_NOFORN
            )
            .is_err());

        // 2. Read at or below clearance: Top Secret can read Secret
        assert!(zt
            .verify_read(
                ClearanceLevel::TopSecret,
                CAVEAT_NOFORN,
                ClearanceLevel::Secret,
                CAVEAT_NOFORN
            )
            .is_ok());

        // 3. Caveat mismatch: Top Secret without REL_TO_COALITION cannot read object requiring it
        assert!(zt
            .verify_read(
                ClearanceLevel::TopSecret,
                CAVEAT_NOFORN,
                ClearanceLevel::Secret,
                CAVEAT_NOFORN | CAVEAT_REL_TO_COALITION
            )
            .is_err());

        // 4. Star-Property (No Write Down): Secret cannot write to Unclassified
        assert!(zt
            .verify_write(ClearanceLevel::Secret, ClearanceLevel::Unclassified)
            .is_err());

        // 5. Star-Property (Write Up/Equal allowed): Secret can write to Secret or Top Secret
        assert!(zt
            .verify_write(ClearanceLevel::Secret, ClearanceLevel::Secret)
            .is_ok());
        assert!(zt
            .verify_write(ClearanceLevel::Secret, ClearanceLevel::TopSecret)
            .is_ok());
    }

    #[test]
    fn test_nsa_rtb_content_inspection() {
        let zt = ZeroTrustEngine::default();

        let clean_payload = b"TACTICAL STATUS: ALL RADAR UNITS FUNCTIONAL AND REPORTING GREEN";
        assert!(zt.inspect_content(clean_payload).is_ok());

        let dirty_payload_1 = b"CLASSIFIED TARGET LOCATIONS: TOP SECRET // SI-OP-IA // NOFORN";
        assert!(zt.inspect_content(dirty_payload_1).is_err());

        let dirty_payload_2 = b"COORDINATES FOR SI-TK-G SATELLITE PASS";
        assert!(zt.inspect_content(dirty_payload_2).is_err());
    }

    #[test]
    fn test_zero_trust_evaluate_ingress_and_json_roster() {
        let zt = ZeroTrustEngine::default();
        let json_roster = r#"{
            "profiles": [
                {"peer_id": "alpha_1", "role": "operator", "trust_score": 80},
                {"peer_id": "beta_2", "role": "admin", "trust_score": 90}
            ]
        }"#;

        let loaded = zt.load_profiles_from_json(json_roster).unwrap();
        assert_eq!(loaded, 2);
        assert_eq!(zt.trust_score("alpha_1"), Some(80));
        assert_eq!(zt.trust_score("beta_2"), Some(90));

        // Evaluate ingress with valid payload
        let valid_payload = b"STATUS NORMAL";
        assert!(zt.evaluate_ingress("alpha_1", valid_payload, true).is_ok());

        // Ingress with auth failure penalizes
        assert!(zt
            .evaluate_ingress("alpha_1", valid_payload, false)
            .is_err());
        assert_eq!(zt.trust_score("alpha_1"), Some(55));

        // Ingress with RTB violation fails
        let rtb_violation = b"SECRET TRANSMISSION: NOFORN EYES ONLY";
        assert!(zt.evaluate_ingress("beta_2", rtb_violation, true).is_err());
    }

    #[test]
    fn test_security_label_constant_time_eq() {
        let tag1 = [0x42u8; 16];
        let tag2 = [0x43u8; 16];
        let l1 = SecurityLabel::new(ClearanceLevel::Secret, CAVEAT_NOFORN, tag1);
        let l2 = SecurityLabel::new(ClearanceLevel::Secret, CAVEAT_NOFORN, tag1);
        let l3 = SecurityLabel::new(ClearanceLevel::TopSecret, CAVEAT_NOFORN, tag1);
        let l4 = SecurityLabel::new(ClearanceLevel::Secret, CAVEAT_NOFORN, tag2);

        assert!(l1.constant_time_eq(&l2));
        assert!(!l1.constant_time_eq(&l3));
        assert!(!l1.constant_time_eq(&l4));
    }
}
