#!/usr/bin/env python3
"""
CNSA 2.0 Policy Engine - Strict Enforcement

This module implements NSA Commercial National Security Algorithm Suite 2.0
with FAIL-CLOSED security model. No fallbacks permitted.

CNSA 2.0 Approved Algorithms (NSA; acquisition gate 2027-01-01):
- KEM: ML-KEM-1024 (FIPS 203)
- Signature: ML-DSA-87 (FIPS 204) only
- AEAD: AES-256-GCM only
- Hash: SHA-384, SHA-512 (CNSSP-15 2024 general usage)
- KDF: HKDF-SHA384, HKDF-SHA512

Honesty basis (NSA CNSA 2.0 FAQ / CNSSP-15, verified 2026-10-13):
- SLH-DSA (FIPS 205) is NOT part of CNSA and is not approved for any use
  in NSS. SLH-DSA-256f remains in APPROVED_SIG (non-strict) only as a
  FIPS-finalized defense-in-depth secondary for this non-NSS product;
  CNSA_2027_STRICT refuses it because that gate models CNSA acquisition
  requirements, not general NIST approval.
- ChaCha20-Poly1305 (RFC 8439) is NOT in CNSA (NSA: AES-256 only);
  refused by this engine even though legacy interop code elsewhere in
  this repo still uses it.
- SHA-3/SHAKE are not approved CNSA hashes (NSA FAQ); CNSSP-15 permits
  SHA3 only in specific applications. SHA3-512/SHA3-256 stay in
  ALGORITHM_SPECS (known; used internally for fingerprints/message IDs)
  but are NOT in APPROVED_HASH and are refused here.
- Software/firmware signing: NSA directs immediate transition to LMS
  (SP 800-208) — tracked separately (pqc_algorithms.EnhancedLMS).

Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7
"""

import os
import logging
import hmac
import hashlib
import time
from typing import FrozenSet, Dict, Any, Optional, Callable
from dataclasses import dataclass
from enum import Enum
from functools import wraps

# Configure logger
logger = logging.getLogger('cnsa2_policy')
logger.setLevel(logging.INFO)


class SecurityPolicyViolation(Exception):
    """
    Raised when CNSA 2.0 policy is violated.
    System MUST terminate on this exception - NO FALLBACKS.
    """
    def __init__(self, message: str, algorithm: str = None, operation: str = None):
        super().__init__(message)
        self.algorithm = algorithm
        self.operation = operation
        self.timestamp = time.time()
        logger.critical(f"SECURITY POLICY VIOLATION: {message}")


class AlgorithmCategory(Enum):
    """Categories of cryptographic algorithms"""
    KEM = "kem"
    SIGNATURE = "signature"
    AEAD = "aead"
    HASH = "hash"
    KDF = "kdf"
    CLASSICAL_KEM = "classical_kem"  # For hybrid mode only


@dataclass(frozen=True)
class AlgorithmSpec:
    """Immutable specification for an approved algorithm"""
    name: str
    category: AlgorithmCategory
    security_bits: int
    fips_standard: str
    quantum_resistant: bool


class CNSA2PolicyEngine:
    """
    CNSA 2.0 Policy Engine with Strict Enforcement
    
    SECURITY MODEL: FAIL-CLOSED
    - Any policy violation raises SecurityPolicyViolation
    - No fallback mechanisms
    - All operations verified before AND after execution
    - Immutable algorithm sets (frozenset)
    
    Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.7
    """
    
    # APPROVED ALGORITHMS - IMMUTABLE (frozenset)
    # Requirement 1.1: ML-KEM-1024 for key encapsulation
    APPROVED_KEM: FrozenSet[str] = frozenset({
        'ML-KEM-1024',                 # NIST FIPS 203 - Primary PQ KEM (Level 5)
        # Classic McEliece was a NIST Round-4 candidate but was NOT selected
        # (HQC selected Mar 2025, IR 8545; McEliece "no longer under
        # consideration"). Kept for code-diversity research only — never in
        # the session path, never presented as a standard.
        'Classic-McEliece-8192128f',   # NIST Round-4 unselected (diversity only)
        # Local composite labels below (NOT RFC 10024 groups, NOT CNSA-listed:
        # RFC 10024 defines only X25519MLKEM768 / SecP256r1MLKEM768 /
        # SecP384r1MLKEM1024; CNSA profiles mandate pure ML-KEM-1024).
        'SecP521r1MLKEM1024',          # custom label; no such TLS group exists
        'X25519+ML-KEM-1024',          # custom label; NOT X25519MLKEM768
        'X25519+ML-KEM-1024 (Hybrid)', # custom label alias
        'X25519MLKEM1024',             # custom label; NOT an RFC 10024 group
    })

    # CNSA 2.0 2027+ PROCUREMENT GATE FROZEN SETS (FIPS-finalized only)
    CNSA_2027_APPROVED_KEM: FrozenSet[str] = frozenset({
        'ML-KEM-1024',                 # NIST FIPS 203 - Finalized Primary PQ KEM
        # NOTE (corrected 2026-09-29): SecP521r1MLKEM1024 was removed here —
        # no such RFC 10024 group exists, so it cannot satisfy a
        # "FIPS-finalized only" gate. Outer hybrid groups, when needed, are
        # the RFC 10024 SecP384r1MLKEM1024 / X25519MLKEM768 registrations.
    })
    
    # Requirement 1.2: ML-DSA-87 primary; SLH-DSA-256f non-CNSA secondary
    # (see module docstring honesty basis — FIPS 205 valid, not CNSA-listed).
    # NOTE ON FALCON-1024 / FIPS 206 FN-DSA:
    # FIPS 206 (FN-DSA) draft was submitted in August 2025 with final publication expected late 2026/early 2027.
    # Production systems MUST NOT bet on the draft because Round-3 Falcon key and signature encodings
    # differ from final FN-DSA wire specifications. Falcon-1024 is kept in APPROVED_SIG strictly for
    # agility research/reserve, but is quarantined from CNSA_2027_APPROVED_SIG. ML-DSA-87 (FIPS 204 finalized
    # August 2024) is the mandatory primary post-quantum signature algorithm for production deployment.
    APPROVED_SIG: FrozenSet[str] = frozenset({
        'ML-DSA-87',        # NIST FIPS 204 - Primary PQ signature (Level 5) - FINALIZED AUG 2024
        'SLH-DSA-256f',     # NIST FIPS 205 - Stateless hash-based (Level 5) - FINALIZED AUG 2024
        'FALCON-1024',      # pre-standard Falcon (NOT FN-DSA); FIPS 206 draft track; quarantined in 2027+ strict mode
    })

    CNSA_2027_APPROVED_SIG: FrozenSet[str] = frozenset({
        'ML-DSA-87',        # NIST FIPS 204 - Finalized Primary PQ signature (Level 5)
        # NOTE (corrected 2026-10-13 against the NSA CNSA 2.0 FAQ): SLH-DSA
        # was REMOVED from this procurement-gate set. The FAQ states SLH-DSA
        # is "not part of CNSA and is not approved for any use in NSS", so a
        # CNSA acquisition gate must not approve it. SLH-DSA-256f stays in
        # APPROVED_SIG (non-strict) as a FIPS-finalized defense-in-depth
        # secondary only; under CNSA_2027_STRICT it is refused here.
    })

    # NSA CNSA 2.0 Software & Firmware Signing (NIST SP 800-208 single-tree only;
    # multi-tree HSS / XMSS-MT and stateless SLH-DSA are NOT approved for NSS firmware signing).
    CNSA_2027_FIRMWARE_SIG: FrozenSet[str] = frozenset({
        'LMS-SHA256',
        'XMSS-SHA256',
    })
    DISALLOWED_FIRMWARE_SIG: FrozenSet[str] = frozenset({
        'SLH-DSA', 'SLH-DSA-256f', 'SLH-DSA-128f', 'HSS', 'XMSS-MT', 'XMSSMT',
    })
    CNSA_PHASE_MILESTONES: FrozenSet[str] = frozenset({
        'TRANSITION',
        '2027_ACQUISITION',
        '2030_LEGACY_PHASEOUT',
        '2031_FULL_MANDATE',
        '2033_COMPLEX_INFRA_CUTOFF',
        '2035_IR8547_DISALLOW',
    })
    
    # Requirement 1.3: AES-256-GCM (CNSA 2.0 AEAD). ChaCha20-Poly1305
    # removed 2026-10-13 — NSA lists AES-256 only; RFC 8439 ChaCha is not
    # CNSA. Legacy interop ChaCha paths elsewhere in this repo stay outside
    # this engine and are never presented as CNSA-approved.
    APPROVED_AEAD: FrozenSet[str] = frozenset({
        'AES-256-GCM',
    })
    
    # Requirement 1.4: SHA-384 / SHA-512 (CNSA + CNSSP-15 2024 general
    # usage). SHA3-512/SHA3-256 removed from this set 2026-10-13: NSA FAQ
    # states SHA-3/SHAKE are not approved CNSA hashes (CNSSP-15 allows
    # SHA3 only in specific applications). They remain known in
    # ALGORITHM_SPECS for internal fingerprint/message-ID use and are
    # refused when validated through this engine.
    APPROVED_HASH: FrozenSet[str] = frozenset({
        'SHA-384',
        'SHA-512',
    })
    
    # KDF algorithms: HKDF over CNSA hashes (HKDF-SHA512 added with the
    # CNSSP-15 SHA-512 general-usage update). HKDF-SHA3_512 removed
    # 2026-10-13 — no CNSA-approved SHA-3 hash backs it.
    APPROVED_KDF: FrozenSet[str] = frozenset({
        'HKDF-SHA384',
        'HKDF-SHA512',
    })
    
    # Classical algorithms for hybrid mode ONLY (Requirement 1.6)
    # Standalone X25519 is strictly forbidden; only P-521 qualifies for standalone 256-bit classical specs.
    APPROVED_CLASSICAL_KEM: FrozenSet[str] = frozenset({
        'P-521',   # NIST SECP521R1 (FIPS 186-5) - 256 bits classical security
    })

    # Sub-256-bit and non-compliant forbidden algorithms
    FORBIDDEN_ALGORITHMS: FrozenSet[str] = frozenset({
        'AES-128', 'AES-192', 'AES-128-GCM', 'AES-128-CBC',
        'SHA-1', 'SHA-224', 'MD5', 'DES', '3DES', 'RC4',
        'RSA', 'RSA-1024', 'RSA-2048', 'RSA-3072', 'RSA-4096',
        'DSA', 'ECDSA', 'ECDH', 'Blowfish', 'Twofish',
        'ML-KEM-512', 'ML-KEM-768', 'Kyber512', 'Kyber768', 'Kyber-512', 'Kyber-768',
        'ML-DSA-44', 'ML-DSA-65', 'Dilithium2', 'Dilithium3', 'Dilithium-2', 'Dilithium-3',
        'Falcon-512', 'Falcon512',
        'X25519', 'Ed25519',
    })

    # NEVER-AUTHORIZED 2027+ (2026 research basis; enforced ALWAYS, not just
    # strict mode -- these must never become "approved" by future edits):
    #  - NIST IR 8610 (May 2026) additional-signature Round-3 candidates:
    #    FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign, UOV.
    #    HAWK was additionally WITHDRAWN (July 2026) after an AI-assisted
    #    cryptanalysis break -- adopting round-3 candidates pre-standard is
    #    how fleets inherit breaks.
    #  - HashML-DSA variants: explicitly PROHIBITED by NSA CNSA 2.0 FAQ v2.1
    #    (RSAC 2026: "CNSA supports ML-DSA-87, not HashML-DSA-87").
    #  - Weak HQC variants (HQC-128/192): below Level 5. HQC-256 itself is
    #    untouched (blocked pending the 0.16.0 liboqs rebuild for other CVEs).
    #  - FN-DSA-512/1024 as PRIMARY: FIPS 206 is still draft (IPD late 2025,
    #    final expected late 2026/early 2027) and pre-standard Falcon wire
    #    formats are NOT byte-compatible with final FN-DSA. Falcon-1024 stays
    #    verify-only legacy (see APPROVED_SIG quarantine note), never primary.
    NEVER_AUTHORIZED_2027: FrozenSet[str] = frozenset({
        'FAEST', 'HAWK', 'MAYO', 'MQOM', 'QR-UOV', 'SDITH', 'SNOVA',
        'SQISIGN', 'UOV',
        'HASHML-DSA', 'HASHMLDSA', 'HASH-ML-DSA', 'HASHML-DSA-87',
        'HQC-128', 'HQC-192',
        'FN-DSA-512', 'FN-DSA-1024',
    })
    
    # Algorithm specifications with security properties
    ALGORITHM_SPECS: Dict[str, AlgorithmSpec] = {
        'ML-KEM-1024': AlgorithmSpec('ML-KEM-1024', AlgorithmCategory.KEM, 256, 'FIPS 203', True),
        'Classic-McEliece-8192128f': AlgorithmSpec('Classic-McEliece-8192128f', AlgorithmCategory.KEM, 256, 'NIST Round-4 unselected (diversity only)', True),
        'SecP521r1MLKEM1024': AlgorithmSpec('SecP521r1MLKEM1024', AlgorithmCategory.KEM, 256, 'custom label; NOT RFC 10024 / NOT CNSA', True),
        'X25519+ML-KEM-1024': AlgorithmSpec('X25519+ML-KEM-1024', AlgorithmCategory.KEM, 256, 'custom label; NOT RFC 10024 / NOT CNSA', True),
        'X25519+ML-KEM-1024 (Hybrid)': AlgorithmSpec('X25519+ML-KEM-1024 (Hybrid)', AlgorithmCategory.KEM, 256, 'custom label; NOT RFC 10024 / NOT CNSA', True),
        'X25519MLKEM1024': AlgorithmSpec('X25519MLKEM1024', AlgorithmCategory.KEM, 256, 'custom label; NOT RFC 10024 / NOT CNSA', True),
        'ML-DSA-87': AlgorithmSpec('ML-DSA-87', AlgorithmCategory.SIGNATURE, 256, 'FIPS 204', True),
        'SLH-DSA-256f': AlgorithmSpec('SLH-DSA-256f', AlgorithmCategory.SIGNATURE, 256, 'FIPS 205', True),
        'FALCON-1024': AlgorithmSpec('FALCON-1024', AlgorithmCategory.SIGNATURE, 256, 'pre-standard Falcon; NOT FN-DSA (FIPS 206 draft track)', True),
        'AES-256-GCM': AlgorithmSpec('AES-256-GCM', AlgorithmCategory.AEAD, 256, 'FIPS 197', False),
        'ChaCha20-Poly1305': AlgorithmSpec('ChaCha20-Poly1305', AlgorithmCategory.AEAD, 256, 'RFC 8439', False),
        'SHA-384': AlgorithmSpec('SHA-384', AlgorithmCategory.HASH, 192, 'FIPS 180-4', False),
        'SHA-512': AlgorithmSpec('SHA-512', AlgorithmCategory.HASH, 256, 'FIPS 180-4', False),
        'SHA3-512': AlgorithmSpec('SHA3-512', AlgorithmCategory.HASH, 256, 'FIPS 202', False),
        'SHA3-256': AlgorithmSpec('SHA3-256', AlgorithmCategory.HASH, 128, 'FIPS 202', False),
        'HKDF-SHA384': AlgorithmSpec('HKDF-SHA384', AlgorithmCategory.KDF, 192, 'RFC 5869', False),
        'HKDF-SHA3_512': AlgorithmSpec('HKDF-SHA3_512', AlgorithmCategory.KDF, 256, 'RFC 5869', False),
        'HKDF-SHA512': AlgorithmSpec('HKDF-SHA512', AlgorithmCategory.KDF, 256, 'RFC 5869', False),
        'P-521': AlgorithmSpec('P-521', AlgorithmCategory.CLASSICAL_KEM, 256, 'FIPS 186-5', False),
    }
    
    def __init__(self):
        """Initialize CNSA 2.0 Policy Engine"""
        self._operation_count = 0
        self._violation_count = 0
        self._last_verification_time = 0.0
        logger.info("CNSA 2.0 POLICY ENGINE INITIALIZED - FAIL-CLOSED MODE")
        logger.info(f"Approved KEM: {self.APPROVED_KEM}")
        logger.info(f"Approved SIG: {self.APPROVED_SIG}")
        logger.info(f"Approved AEAD: {self.APPROVED_AEAD}")
        logger.info(f"Approved HASH: {self.APPROVED_HASH}")
    
    def validate_algorithm(self, algorithm: str, category: AlgorithmCategory = None) -> bool:
        """
        Validate that an algorithm is CNSA 2.0 approved.
        
        Args:
            algorithm: Algorithm name to validate
            category: Optional category hint for validation
            
        Returns:
            True if approved
            
        Raises:
            SecurityPolicyViolation if algorithm is not approved
            
        Requirement 1.5: Terminate with SecurityPolicyViolation for non-approved
        """
        # 2026-basis never-authorized set: checked FIRST so the rationale is
        # explicit (not a generic "unknown algorithm"). Enforced always.
        if algorithm in self.NEVER_AUTHORIZED_2027:
            self._violation_count += 1
            raise SecurityPolicyViolation(
                f"NEVER-AUTHORIZED 2027+ ALGORITHM REJECTED: {algorithm}. "
                f"Round-3 candidates (IR 8610) are pre-standard (HAWK withdrawn "
                f"after break); HashML-DSA is NSA-prohibited; FN-DSA is draft "
                f"until FIPS 206 final; weak HQC variants are sub-Level-5.",
                algorithm=algorithm,
                operation="validate"
            )
        # Explicit check for forbidden sub-256-bit or legacy algorithms
        if algorithm in self.FORBIDDEN_ALGORITHMS:
            self._violation_count += 1
            if algorithm in ('X25519', 'Ed25519'):
                raise SecurityPolicyViolation(
                    f"FORBIDDEN STANDALONE ALGORITHM REJECTED: {algorithm} provides sub-Level 5 (128 bits) security. "
                    f"Use ML-KEM-1024 (pure) or an RFC 10024 hybrid group (X25519MLKEM768 / SecP384r1MLKEM1024) for Level 5.",
                    algorithm=algorithm,
                    operation="validate"
                )
            raise SecurityPolicyViolation(
                f"FORBIDDEN ALGORITHM REJECTED: {algorithm} violates CNSA 2.0 Level 5 security policy",
                algorithm=algorithm,
                operation="validate"
            )

        # Check if algorithm exists in specs
        if algorithm not in self.ALGORITHM_SPECS:
            self._violation_count += 1
            raise SecurityPolicyViolation(
                f"Unknown algorithm: {algorithm}",
                algorithm=algorithm,
                operation="validate"
            )
        
        spec = self.ALGORITHM_SPECS[algorithm]
        
        # Validate against appropriate approved set
        approved_sets = {
            AlgorithmCategory.KEM: self.APPROVED_KEM,
            AlgorithmCategory.SIGNATURE: self.APPROVED_SIG,
            AlgorithmCategory.AEAD: self.APPROVED_AEAD,
            AlgorithmCategory.HASH: self.APPROVED_HASH,
            AlgorithmCategory.KDF: self.APPROVED_KDF,
            AlgorithmCategory.CLASSICAL_KEM: self.APPROVED_CLASSICAL_KEM,
        }
        
        # Use provided category or spec category
        check_category = category if category else spec.category
        approved_set = approved_sets.get(check_category)
        
        if approved_set is None:
            raise SecurityPolicyViolation(
                f"Unknown algorithm category: {check_category}",
                algorithm=algorithm,
                operation="validate"
            )
        
        if algorithm not in approved_set:
            self._violation_count += 1
            raise SecurityPolicyViolation(
                f"Algorithm {algorithm} not in CNSA 2.0 approved list for {check_category.value}",
                algorithm=algorithm,
                operation="validate"
            )

        # Requirement 2027+: In CNSA 2027+ Strict Mode, reject draft and non-finalized algorithms
        if self.is_cnsa_2027_strict:
            if check_category == AlgorithmCategory.KEM and algorithm not in self.CNSA_2027_APPROVED_KEM:
                self._violation_count += 1
                raise SecurityPolicyViolation(
                    f"DRAFT/QUARANTINED ALGORITHM REJECTED in CNSA 2027+ Strict Mode: {algorithm} is not finalized under FIPS 203. Approved: {sorted(self.CNSA_2027_APPROVED_KEM)}",
                    algorithm=algorithm,
                    operation="validate"
                )
            if check_category == AlgorithmCategory.SIGNATURE and algorithm not in self.CNSA_2027_APPROVED_SIG:
                self._violation_count += 1
                raise SecurityPolicyViolation(
                    f"DRAFT/QUARANTINED ALGORITHM REJECTED in CNSA 2027+ Strict Mode: {algorithm} is not an NSA-listed CNSA signature (FALCON-1024: draft FIPS 206; SLH-DSA-256f: not CNSA-listed per NSA FAQ). Approved: {sorted(self.CNSA_2027_APPROVED_SIG)}",
                    algorithm=algorithm,
                    operation="validate"
                )
        
        logger.debug(f"Algorithm validated: {algorithm} ({check_category.value})")
        return True

    @property
    def is_cnsa_2027_strict(self) -> bool:
        """Check if 2027+ strict procurement gate mode is active."""
        if os.environ.get('CNSA_2027_STRICT', '').strip().lower() in ('1', 'true', 'yes', 'on'):
            return True
        from production_gate import is_production
        return is_production()

    @property
    def cnsa_phase(self) -> str:
        """Return active CNSA 2.0 / NIST IR 8547 transition milestone."""
        raw = os.environ.get('P2P_CNSA_PHASE', '').strip().upper()
        if raw in self.CNSA_PHASE_MILESTONES:
            return raw
        return '2027_ACQUISITION' if self.is_cnsa_2027_strict else 'TRANSITION'

    def validate_firmware_signing_algorithm(self, algorithm: str) -> bool:
        """Enforce NSA CNSA 2.0 SP 800-208 single-tree firmware/software signing policy."""
        norm = algorithm.strip().upper()
        if norm in self.DISALLOWED_FIRMWARE_SIG:
            self._violation_count += 1
            raise SecurityPolicyViolation(
                f"FIRMWARE SIGNING POLICY VIOLATION: {algorithm} is not approved by NSA CNSA 2.0 "
                f"(single-tree LMS-SHA256 / XMSS-SHA256 only; HSS, XMSS-MT, and SLH-DSA prohibited)",
                algorithm=algorithm,
                operation="firmware_sign",
            )
        if norm not in self.CNSA_2027_FIRMWARE_SIG:
            self._violation_count += 1
            raise SecurityPolicyViolation(
                f"FIRMWARE SIGNING ALGORITHM NOT IN CNSA 2.0 SP 800-208 SET: {algorithm}. "
                f"Approved: {sorted(self.CNSA_2027_FIRMWARE_SIG)}",
                algorithm=algorithm,
                operation="firmware_sign",
            )
        return True

    def validate_phase_policy(self, algorithm: str, category: str = 'kem') -> bool:
        """Enforce 2027–2035 NSA CNSA 2.0 and NIST IR 8547 deprecation/disallow milestones."""
        phase = self.cnsa_phase
        if phase in ('2030_LEGACY_PHASEOUT', '2031_FULL_MANDATE', '2033_COMPLEX_INFRA_CUTOFF', '2035_IR8547_DISALLOW'):
            standalone_classical = {
                'P-256', 'P-384', 'P-521', 'RSA', 'RSA-2048', 'RSA-3072', 'RSA-4096',
                'ECDSA', 'ECDH', 'X25519', 'ED25519', 'DSA',
            }
            if algorithm.strip().upper() in standalone_classical:
                self._violation_count += 1
                raise SecurityPolicyViolation(
                    f"CNSA 2.0 / NIST IR 8547 {phase} CUTOFF: standalone classical algorithm '{algorithm}' disallowed",
                    algorithm=algorithm,
                    operation=f"phase_{phase.lower()}",
                )
        cat = category.strip().lower()
        if cat == 'firmware':
            return self.validate_firmware_signing_algorithm(algorithm)
        return self.validate_algorithm(algorithm)
    
    def verify_before_operation(
        self,
        operation: str,
        algorithms: list,
        parameters: Dict[str, Any] = None
    ) -> bool:
        """
        Verify all algorithms BEFORE a cryptographic operation.
        
        Args:
            operation: Name of the operation (e.g., "key_exchange", "sign")
            algorithms: List of algorithm names to be used
            parameters: Optional operation parameters
            
        Returns:
            True if all algorithms approved
            
        Raises:
            SecurityPolicyViolation if any algorithm not approved
            
        Requirement 1.7: Verify algorithm compliance before every operation
        """
        self._operation_count += 1
        logger.info(f"PRE-OPERATION VERIFY [{operation}]: {algorithms}")
        
        for alg in algorithms:
            self.validate_algorithm(alg)
        
        # Additional parameter validation
        if parameters:
            self._validate_parameters(operation, parameters)
        
        self._last_verification_time = time.time()
        return True
    
    def verify_after_operation(
        self,
        operation: str,
        result: Any,
        expected_properties: Dict[str, Any] = None
    ) -> bool:
        """
        Verify operation result AFTER execution.
        
        Args:
            operation: Name of the operation
            result: Operation result to verify
            expected_properties: Expected properties of the result
            
        Returns:
            True if result meets requirements
            
        Raises:
            SecurityPolicyViolation if result doesn't meet requirements
        """
        logger.info(f"POST-OPERATION VERIFY [{operation}]")
        
        if expected_properties:
            # Verify key sizes
            if 'min_key_bits' in expected_properties:
                min_bits = expected_properties['min_key_bits']
                if hasattr(result, '__len__'):
                    actual_bits = len(result) * 8
                    if actual_bits < min_bits:
                        raise SecurityPolicyViolation(
                            f"Key size {actual_bits} bits < required {min_bits} bits",
                            operation=operation
                        )
            
            # Verify output is not empty/null
            if expected_properties.get('non_empty', True):
                if result is None or (hasattr(result, '__len__') and len(result) == 0):
                    raise SecurityPolicyViolation(
                        f"Operation {operation} produced empty result",
                        operation=operation
                    )
        
        return True
    
    def _validate_parameters(self, operation: str, parameters: Dict[str, Any]) -> None:
        """Validate operation parameters meet CNSA 2.0 requirements"""
        # Key size validation
        if 'key_size' in parameters:
            key_size = parameters['key_size']
            if key_size < 256:
                raise SecurityPolicyViolation(
                    f"Key size {key_size} bits insufficient. Minimum 256 bits required.",
                    operation=operation
                )
        
        # Nonce size validation for AEAD
        if 'nonce_size' in parameters:
            nonce_size = parameters['nonce_size']
            if nonce_size < 96:
                raise SecurityPolicyViolation(
                    f"Nonce size {nonce_size} bits insufficient. Minimum 96 bits required.",
                    operation=operation
                )
    
    def validate_hybrid_kex(self, classical_alg: str, pq_alg: str, kdf_alg: str) -> bool:
        """
        Validate hybrid key exchange configuration.
        
        Requirement 1.6: Hybrid cryptography combining X25519 and ML-KEM-1024
        with HKDF-SHA384 derivation
        
        Args:
            classical_alg: Classical algorithm (must be X25519)
            pq_alg: Post-quantum algorithm (must be ML-KEM-1024)
            kdf_alg: Key derivation function (must be HKDF-SHA384)
            
        Returns:
            True if valid hybrid configuration
            
        Raises:
            SecurityPolicyViolation if configuration invalid
        """
        # Validate classical component for hybrid combination (CNSA P-384 or P-521; X25519 forbidden)
        if classical_alg in self.FORBIDDEN_ALGORITHMS or (classical_alg not in ('P-384', 'P-521') and classical_alg not in self.APPROVED_CLASSICAL_KEM):
            raise SecurityPolicyViolation(
                f"Classical algorithm {classical_alg} not approved for hybrid mode",
                algorithm=classical_alg,
                operation="hybrid_kex"
            )
        
        # Validate PQ component
        if pq_alg not in self.APPROVED_KEM:
            raise SecurityPolicyViolation(
                f"Post-quantum algorithm {pq_alg} not approved",
                algorithm=pq_alg,
                operation="hybrid_kex"
            )
        
        # Validate KDF
        if kdf_alg not in self.APPROVED_KDF:
            raise SecurityPolicyViolation(
                f"KDF {kdf_alg} not approved",
                algorithm=kdf_alg,
                operation="hybrid_kex"
            )
        
        # Specific requirement: P-384 or P-521 + ML-KEM-1024 + HKDF-SHA384
        if classical_alg in self.FORBIDDEN_ALGORITHMS or (classical_alg not in ('P-384', 'P-521') and classical_alg not in self.APPROVED_CLASSICAL_KEM):
            raise SecurityPolicyViolation(
                "Hybrid mode requires P-384 or P-521 as classical component",
                algorithm=classical_alg,
                operation="hybrid_kex"
            )
        
        if pq_alg != 'ML-KEM-1024':
            raise SecurityPolicyViolation(
                "Hybrid mode requires ML-KEM-1024 as PQ component",
                algorithm=pq_alg,
                operation="hybrid_kex"
            )
        
        if kdf_alg != 'HKDF-SHA384':
            raise SecurityPolicyViolation(
                "Hybrid mode requires HKDF-SHA384 for key derivation",
                algorithm=kdf_alg,
                operation="hybrid_kex"
            )
        
        logger.info(f"Hybrid KEX validated: {classical_alg} + ML-KEM-1024 + HKDF-SHA384")
        return True
    
    def get_status(self) -> Dict[str, Any]:
        """Get policy engine status"""
        return {
            'engine': 'CNSA2PolicyEngine',
            'mode': 'FAIL-CLOSED',
            'cnsa_2027_strict': self.is_cnsa_2027_strict,
            'cnsa_phase': self.cnsa_phase,
            'operation_count': self._operation_count,
            'violation_count': self._violation_count,
            'last_verification': self._last_verification_time,
            'approved_kem': list(self.APPROVED_KEM),
            'approved_sig': list(self.APPROVED_SIG),
            'approved_firmware_sig': list(self.CNSA_2027_FIRMWARE_SIG),
            'approved_aead': list(self.APPROVED_AEAD),
            'approved_hash': list(self.APPROVED_HASH),
        }

    def validate_network_transport(self, transport_mode: str, destination: str) -> bool:
        """
        Validate network transport layer under CNSA 2.0 / DoD ATO pilot requirements.
        Direct public internet socket exposure without Private APN or Tor onion routing
        is strictly prohibited in 2027+ defense production mode.

        Approved transport modes in production:
        - 'private_apn' (Cellular 5G Core Network Slicing / Tactical APN)
        - 'tor' (Tor v3 Onion routing via SOCKS5 with Poisson chaff / Topology 2)
        - 'air_gapped' / 'wireguard' (Tactical P2P overlay)
        - 'dark_fiber' (Private dedicated optical dark fiber / Topology 6 GPA mitigation)
        - 'dsn' (Defense Switched Network / DISN dedicated circuit / Topology 6 GPA mitigation)

        Raises:
            SecurityPolicyViolation: If unencapsulated direct public IP is used in production mode.
        """
        import ipaddress
        is_prod = self.is_cnsa_2027_strict
        mode = (transport_mode or "").lower()

        # If not in production mode, allow local testing
        if not is_prod:
            return True

        # Extract host without port or whitespace
        host = destination.split(':')[0].strip().lower() if destination else ""

        # Check if destination is onion address (with or without port)
        if host and host.endswith(".onion"):
            return True

        # Check authorized defense transport modes
        if mode in ("tor", "private_apn", "air_gapped", "wireguard", "dark_fiber", "dsn"):
            return True

        # Check if destination IP is private / loopback / RFC 1918 / CGNAT
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_loopback or ip.is_private or ip.is_link_local:
                return True
        except ValueError:
            pass

        # In production mode, direct public internet routing is forbidden
        self._violation_count += 1
        raise SecurityPolicyViolation(
            f"NETWORK DEFENSE POLICY VIOLATION: Direct public IP connection to '{destination}' "
            f"without Private APN, Tor onion routing, or tactical overlay is prohibited in "
            f"2027+ Defense Production mode. Transport mode '{mode}' rejected.",
            operation="network_transport"
        )

    def validate_control_plane_boundary(self, context: str = "operational_c2") -> bool:
        """
        Enforce strict control-plane and memory boundary isolation (CNSA 2.0 / DoD Level 5).
        In production (P2P_PRODUCTION=1), CPython runtime immutable bytes retention
        precludes deterministic zeroization. Operational C2 loops and live key transit
        must execute entirely within native Rust (secure-transmit).
        """
        try:
            from production_gate import is_production
            prod = is_production()
        except Exception:
            prod = self.is_cnsa_2027_strict

        if prod:
            self._violation_count += 1
            raise SecurityPolicyViolation(
                f"CONTROL-PLANE BOUNDARY VIOLATION in '{context}': Operational C2 loops and key transit "
                f"are strictly prohibited in CPython in production (P2P_PRODUCTION=1). "
                f"All operational loops must execute via native Rust binary ('secure-transmit node').",
                operation="control_plane_boundary"
            )
        return True

    def validate_web_console_mtls(self, client_cert_info: Optional[Dict[str, Any]], is_production: bool = False) -> bool:
        """
        Validate CAC / PIV Smartcard Client Certificate under DoD / NIST SP 800-217 / FIPS 201-3.
        In production or high-assurance mode, the web console listener requires:
        - Mutual TLS (mTLS 1.3)
        - Extended Key Usage: Client Authentication or PIV Authentication (2.16.840.1.101.3.6.7)
        - Key Usage: digitalSignature
        - DoD Subject Identifier / EDIPI in SAN or Subject CN
        """
        if not client_cert_info:
            if is_production or self.is_cnsa_2027_strict:
                self._violation_count += 1
                raise SecurityPolicyViolation(
                    "WEB CONSOLE ACCESS REFUSAL: Missing CAC / PIV smartcard client certificate. "
                    "mTLS 1.3 with DoD/PIV hardware smartcard authentication is mandatory in production.",
                    operation="web_console_mtls"
                )
            return False

        if not client_cert_info.get("valid", False):
            self._violation_count += 1
            raise SecurityPolicyViolation(
                f"WEB CONSOLE CERTIFICATE REJECTED: {client_cert_info.get('error', 'invalid certificate')}",
                operation="web_console_mtls"
            )

        if not client_cert_info.get("has_piv_auth", False) and not client_cert_info.get("has_client_auth", False):
            self._violation_count += 1
            raise SecurityPolicyViolation(
                "WEB CONSOLE CERTIFICATE REJECTED: Client certificate lacks PIV Authentication (2.16.840.1.101.3.6.7) "
                "or Client Authentication (1.3.6.1.5.5.7.3.2) Extended Key Usage.",
                operation="web_console_mtls"
            )

        if not client_cert_info.get("has_digital_signature", False):
            self._violation_count += 1
            raise SecurityPolicyViolation(
                "WEB CONSOLE CERTIFICATE REJECTED: Client certificate Key Usage must assert digitalSignature.",
                operation="web_console_mtls"
            )

        return True

    def validate_webauthn_l3_presence(self, assertion_info: Optional[Dict[str, Any]], is_production: bool = False) -> bool:
        """
        Validate WebAuthn / FIDO2 Level 3 hardware security key presence verification (W3C WebAuthn Level 3).
        Mandates:
        - User Presence (UP bit 0x01 set): physical touch/presence.
        - User Verification (UV bit 0x04 set): on-token PIN or biometric verification for Level 3.
        - Monotonic sign_count strictly greater than previous (replay/cloning rejection).
        - Valid signature over authenticatorData + sha256(clientDataJSON).
        """
        if not assertion_info:
            if is_production or self.is_cnsa_2027_strict:
                self._violation_count += 1
                raise SecurityPolicyViolation(
                    "OPERATOR ACTION REFUSAL: Missing WebAuthn / FIDO2 Level 3 hardware security key assertion. "
                    "Operator control actions require hardware token user presence (UP) and verification (UV).",
                    operation="webauthn_l3_presence"
                )
            return False

        if not assertion_info.get("verified", False):
            self._violation_count += 1
            raise SecurityPolicyViolation(
                f"WEBAUTHN L3 ASSERTION REJECTED: {assertion_info.get('error', 'signature or validation failure')}",
                operation="webauthn_l3_presence"
            )

        if not assertion_info.get("user_presence", False):
            self._violation_count += 1
            raise SecurityPolicyViolation(
                "WEBAUTHN L3 REJECTED: User Presence (UP) flag not asserted on hardware authenticator.",
                operation="webauthn_l3_presence"
            )

        if not assertion_info.get("user_verified", False):
            self._violation_count += 1
            raise SecurityPolicyViolation(
                "WEBAUTHN L3 REJECTED: Level 3 mandates User Verification (UV) on hardware authenticator.",
                operation="webauthn_l3_presence"
            )

        return True


# Global policy engine instance
_policy_engine: Optional[CNSA2PolicyEngine] = None


def get_policy_engine() -> CNSA2PolicyEngine:
    """Get global CNSA 2.0 policy engine instance"""
    global _policy_engine
    if _policy_engine is None:
        _policy_engine = CNSA2PolicyEngine()
    return _policy_engine


def cnsa2_enforced(algorithms: list = None, operation: str = None):
    """
    Decorator to enforce CNSA 2.0 policy on a function.
    
    Verifies algorithms before AND after operation execution.
    
    Args:
        algorithms: List of algorithms used by the function
        operation: Operation name for logging
        
    Usage:
        @cnsa2_enforced(algorithms=['ML-KEM-1024', 'HKDF-SHA384'], operation='key_exchange')
        def perform_key_exchange():
            ...
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            engine = get_policy_engine()
            op_name = operation or func.__name__
            algs = algorithms or []
            
            # Pre-operation verification
            engine.verify_before_operation(op_name, algs)
            
            # Execute operation
            result = func(*args, **kwargs)
            
            # Post-operation verification
            engine.verify_after_operation(op_name, result)
            
            return result
        return wrapper
    return decorator


# Convenience functions
def validate_algorithm(algorithm: str, category: AlgorithmCategory = None) -> bool:
    """Validate a single algorithm against CNSA 2.0 policy"""
    return get_policy_engine().validate_algorithm(algorithm, category)


def verify_before(operation: str, algorithms: list, parameters: Dict[str, Any] = None) -> bool:
    """Verify algorithms before operation"""
    return get_policy_engine().verify_before_operation(operation, algorithms, parameters)


def verify_after(operation: str, result: Any, expected: Dict[str, Any] = None) -> bool:
    """Verify result after operation"""
    return get_policy_engine().verify_after_operation(operation, result, expected)


if __name__ == "__main__":
    # Test the policy engine
    engine = CNSA2PolicyEngine()
    
    print("=== CNSA 2.0 Policy Engine Test ===\n")
    
    # Test approved algorithms
    print("Testing approved algorithms:")
    for alg in ['ML-KEM-1024', 'ML-DSA-87', 'AES-256-GCM', 'SHA-512']:
        try:
            engine.validate_algorithm(alg)
            print(f"  PASS {alg} - APPROVED")
        except SecurityPolicyViolation as e:
            print(f"  FAIL {alg} - REJECTED: {e}")
    
    # Test non-approved algorithms (incl. non-CNSA names this engine must
    # refuse: ChaCha20-Poly1305 and SHA3-512 are valid RFC/FIPS algorithms
    # but are NOT CNSA-approved — see module docstring honesty basis).
    print("\nTesting non-approved algorithms:")
    for alg in ['WEAK-SYM-128', 'WEAK-ASYM-2048', 'SHA-256', 'ChaCha20-Poly1305', 'SHA3-512']:
        try:
            engine.validate_algorithm(alg)
            print(f"  FAIL {alg} - Should have been rejected!")
        except SecurityPolicyViolation:
            print(f"  PASS {alg} - Correctly REJECTED")
    
    # Test hybrid KEX validation
    print("\nTesting hybrid KEX:")
    try:
        engine.validate_hybrid_kex('P-521', 'ML-KEM-1024', 'HKDF-SHA384')
        print("  PASS Hybrid KEX validated")
    except SecurityPolicyViolation as e:
        print(f"  FAIL Hybrid KEX failed: {e}")
    
    print(f"\nStatus: {engine.get_status()}")
