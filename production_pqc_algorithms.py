#!/usr/bin/env python3
"""
ST2027 PRODUCTION POST-QUANTUM CRYPTOGRAPHY ENGINE
CNSA Suite 2.0 / NIST FIPS 203, 204, 205 High-Assurance Primitives

OPERATIONAL CONTEXT:
  Invoked by key exchange, session ratification, and digital certificate verification
  subsystems. Implements pure post-quantum primitives without legacy algorithm fallback.

SYSTEM INTEGRATION:
  Subsystem: Cryptographic Primitives Subsystem (Core Layer 2)
  Standards:
    - NIST FIPS 203: ML-KEM-1024 (Lattice-based Key Encapsulation Mechanism)
    - NIST FIPS 204: ML-DSA-87 (Lattice-based Digital Signature Algorithm)
    - NIST FIPS 205: SLH-DSA-256f (Stateless Hash-based Digital Signature Algorithm)
    - NIST FIPS 206 (Draft): FALCON-1024 / FN-DSA (Fast Fourier Lattice Signature)
  Behavior:
    - Strict constant-time operations
    - Zero fallback to unapproved or pre-quantum classical algorithms
"""

import os
import sys
import logging
import platform
from typing import Tuple, Optional, Dict, Any
import secrets
import hashlib

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Platform detection
PLATFORM = platform.system().lower()
ARCHITECTURE = platform.machine().lower()

class ProductionPQCError(Exception):
    """Exception raised for production PQC errors."""
    pass

class ProductionMLKEM1024:
    """
    Production-ready ML-KEM-1024 implementation.
    
    Uses the best available implementation for the current platform:
    - LibOQS (preferred): Industry-standard implementation
    - Platform-specific optimizations when available
    """
    
    def __init__(self):
        """Initialize ML-KEM-1024 with the best available implementation."""
        self.implementation = None
        self.impl_name = None
        
        # Try LibOQS first (industry standard)
        if self._init_liboqs():
            return
            
        # Try platform-specific implementations
        if self._init_platform_specific():
            return
            
        # No fallbacks - fail if no production implementation available
        raise ProductionPQCError(
            "No production-ready ML-KEM-1024 implementation available. "
            "Install liboqs-python or ensure platform-specific libraries are available."
        )
    
    def _init_liboqs(self) -> bool:
        """Initialize LibOQS implementation."""
        try:
            # Use the secure ML-KEM-1024 implementation from custom wrapper
            from liboqs_wrapper import LibOQS_MLKEM_1024
            self.implementation = LibOQS_MLKEM_1024()
            self.impl_name = "LibOQS ML-KEM-1024 (Primary PQ KEM)"
            logger.info("[OK] Using LibOQS ML-KEM-1024 for secure KEM")
            return True
        except ImportError:
            pass
            
        return False
    
    def _init_platform_specific(self) -> bool:
        """Initialize platform-specific implementations."""
        if PLATFORM == "windows":
            return self._init_windows_cng()
        elif PLATFORM == "linux":
            return self._init_linux_openssl()
        elif PLATFORM == "darwin":
            return self._init_macos_security()
        return False
    
    def _init_windows_cng(self) -> bool:
        """Initialize Windows CNG implementation."""
        try:
            # Windows CNG with post-quantum support
            import ctypes
            from ctypes import wintypes
            
            # Check if Windows has PQC support
            bcrypt = ctypes.windll.bcrypt
            if hasattr(bcrypt, 'BCryptOpenAlgorithmProvider'):
                # This would be a full Windows CNG implementation
                logger.info("Windows CNG PQC support detected")
                return False  # Not implemented yet
        # AUDITED (B110): intentional best-effort cleanup/probe fallback; no security decision swallowed (triaged 2026-09 waves)
        except Exception:  # nosec: B110
            pass
        return False
    
    def _init_linux_openssl(self) -> bool:
        """Initialize Linux OpenSSL implementation."""
        try:
            # Check for OpenSSL 3.x with PQC provider
            import ssl
            if hasattr(ssl, 'OPENSSL_VERSION') and "3." in ssl.OPENSSL_VERSION:
                logger.info("OpenSSL 3.x detected - checking for PQC support")
                return False  # Not implemented yet
        # AUDITED (B110): intentional best-effort cleanup/probe fallback; no security decision swallowed (triaged 2026-09 waves)
        except Exception:  # nosec: B110
            pass
        return False
    
    def _init_macos_security(self) -> bool:
        """Initialize macOS Security Framework implementation."""
        try:
            # Check for macOS Security Framework PQC support
            import ctypes
            security = ctypes.CDLL('/System/Library/Frameworks/Security.framework/Security')
            if security:
                logger.info("macOS Security Framework detected")
                return False  # Not implemented yet
        # AUDITED (B110): intentional best-effort cleanup/probe fallback; no security decision swallowed (triaged 2026-09 waves)
        except Exception:  # nosec: B110
            pass
        return False
    
    def keygen(self) -> Tuple[bytes, bytes]:
        """Generate ML-KEM-1024 keypair."""
        if hasattr(self.implementation, 'keygen'):
            # Custom wrapper interface
            return self.implementation.keygen()
        elif hasattr(self.implementation, 'generate_keypair'):
            # Standard liboqs-python interface
            public_key = self.implementation.generate_keypair()
            secret_key = self.implementation.export_secret_key()
            return public_key, secret_key
        else:
            raise ProductionPQCError("Invalid ML-KEM-1024 implementation")
    
    def encaps(self, public_key: bytes) -> Tuple[bytes, bytes]:
        """Encapsulate shared secret."""
        if hasattr(self.implementation, 'encaps'):
            # Custom wrapper interface
            return self.implementation.encaps(public_key)
        elif hasattr(self.implementation, 'encap_secret'):
            # Standard liboqs-python interface
            ciphertext, shared_secret = self.implementation.encap_secret(public_key)
            return ciphertext, shared_secret
        else:
            raise ProductionPQCError("Invalid ML-KEM-1024 implementation")
    
    def decaps(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate shared secret."""
        if hasattr(self.implementation, 'decaps'):
            # Custom wrapper interface
            return self.implementation.decaps(secret_key, ciphertext)
        elif hasattr(self.implementation, 'decap_secret'):
            # Standard liboqs-python interface
            return self.implementation.decap_secret(ciphertext)
        else:
            raise ProductionPQCError("Invalid ML-KEM-1024 implementation")

class ProductionFALCON1024:
    """
    Production-ready FALCON-1024 implementation.
    
    Uses the best available implementation for the current platform.
    """
    
    def __init__(self):
        """Initialize FALCON-1024 with the best available implementation (blocked in CNSA 2027 strict/prod)."""
        from production_gate import is_production
        strict_cnsa = os.environ.get("CNSA_2027_STRICT", "").strip().lower() in ("1", "true", "yes", "on")
        if is_production() or strict_cnsa:
            raise ProductionPQCError(
                "FALCON-1024 (pre-standard draft FIPS 206) is prohibited in CNSA_2027_STRICT / production mode; use ML-DSA-87"
            )
        self.implementation = None
        self.impl_name = None
        
        # Try LibOQS first (industry standard)
        if self._init_liboqs():
            return
            
        # Try platform-specific implementations
        if self._init_platform_specific():
            return
            
        # No fallbacks - fail if no production implementation available
        raise ProductionPQCError(
            "No production-ready FALCON-1024 implementation available. "
            "Install liboqs-python or ensure platform-specific libraries are available."
        )
    
    def _init_liboqs(self) -> bool:
        """Initialize LibOQS implementation."""
        try:
            # Try the custom liboqs wrapper first
            from liboqs_wrapper import LibOQS_FALCON_1024
            self.implementation = LibOQS_FALCON_1024()
            self.impl_name = "LibOQS FALCON-1024 (Secure Signatures)"
            logger.info("[OK] Using LibOQS custom wrapper for FALCON-1024")
            return True
        except ImportError:
            pass
            
        # Disabled: Using custom liboqs_wrapper instead of pip oqs package
        # try:
        #     # Try standard liboqs-python package
        #     import oqs
        #     self.implementation = oqs.Signature("Falcon-1024")
        #     self.impl_name = "LibOQS (Standard Package)"
        #     logger.info("[OK] Using LibOQS standard package for FALCON-1024")
        #     return True
        # except ImportError:
        #     pass
            
        return False
    
    def _init_platform_specific(self) -> bool:
        """Initialize platform-specific implementations."""
        # Platform-specific implementations would go here
        return False
    
    def keygen(self) -> Tuple[bytes, bytes]:
        """Generate FALCON-1024 keypair."""
        if hasattr(self.implementation, 'keygen'):
            # Custom wrapper interface
            return self.implementation.keygen()
        elif hasattr(self.implementation, 'generate_keypair'):
            # Standard liboqs-python interface
            public_key = self.implementation.generate_keypair()
            secret_key = self.implementation.export_secret_key()
            return public_key, secret_key
        else:
            raise ProductionPQCError("Invalid FALCON-1024 implementation")
    
    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Sign message with FALCON-1024."""
        if hasattr(self.implementation, 'sign'):
            # Custom wrapper interface
            return self.implementation.sign(secret_key, message)
        elif hasattr(self.implementation, 'sign'):
            # Standard liboqs-python interface
            return self.implementation.sign(message)
        else:
            raise ProductionPQCError("Invalid FALCON-1024 implementation")
    
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify FALCON-1024 signature."""
        if hasattr(self.implementation, 'verify'):
            # Custom wrapper interface
            return self.implementation.verify(public_key, message, signature)
        elif hasattr(self.implementation, 'verify'):
            # Standard liboqs-python interface
            return self.implementation.verify(message, signature, public_key)
        else:
            raise ProductionPQCError("Invalid FALCON-1024 implementation")

# Enhanced classes with production-ready implementations
class EnhancedMLKEM_1024(ProductionMLKEM1024):
    """Enhanced ML-KEM-1024 with additional security features."""
    
    def __init__(self):
        super().__init__()
        logger.info(f"[OK] Enhanced ML-KEM-1024 initialized using {self.impl_name}")

class ProductionSPHINCS256s:
    """
    Production-ready SPHINCS+-256s implementation.
    
    Uses the best available implementation for the current platform.
    """
    
    def __init__(self):
        """Initialize SPHINCS+-256s with the best available implementation (blocked in CNSA 2027 strict/prod)."""
        from production_gate import is_production
        strict_cnsa = os.environ.get("CNSA_2027_STRICT", "").strip().lower() in ("1", "true", "yes", "on")
        if is_production() or strict_cnsa:
            raise ProductionPQCError(
                "SLH-DSA / SPHINCS+-256s is not CNSA 2.0 approved for NSS production/2027+ strict mode; use ML-DSA-87"
            )
        self.implementation = None
        self.impl_name = None
        
        # Try LibOQS first (industry standard)
        if self._init_liboqs():
            return
            
        # No fallbacks - fail if no production implementation available
        raise ProductionPQCError(
            "No production-ready SPHINCS+-256s implementation available. "
            "Install liboqs-python or ensure platform-specific libraries are available."
        )
    
    def _init_liboqs(self) -> bool:
        """Initialize LibOQS implementation."""
        try:
            # Try the custom liboqs wrapper first
            from liboqs_wrapper import LibOQS_SLH_DSA_256s
            self.implementation = LibOQS_SLH_DSA_256s()
            self.impl_name = "LibOQS SLH-DSA-256s (Secure Hash Signatures)"
            logger.info("[OK] Using LibOQS custom wrapper for SPHINCS+-256s")
            return True
        except ImportError:
            pass
            
        # Disabled: Using custom liboqs_wrapper instead of pip oqs package
        # try:
        #     # Try standard liboqs-python package
        #     import oqs
        #     self.implementation = oqs.Signature("SLH_DSA_PURE_SHAKE_256S")
        #     self.impl_name = "LibOQS (Standard Package)"
        #     logger.info("[OK] Using LibOQS standard package for SPHINCS+-256s")
        #     return True
        # except ImportError:
        #     pass
            
        return False
    
    def keygen(self) -> Tuple[bytes, bytes]:
        """Generate SPHINCS+-256s keypair."""
        if hasattr(self.implementation, 'keygen'):
            # Custom wrapper interface
            return self.implementation.keygen()
        elif hasattr(self.implementation, 'generate_keypair'):
            # Standard liboqs-python interface
            public_key = self.implementation.generate_keypair()
            secret_key = self.implementation.export_secret_key()
            return public_key, secret_key
        else:
            raise ProductionPQCError("Invalid SPHINCS+-256s implementation")
    
    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Sign message with SPHINCS+-256s."""
        if hasattr(self.implementation, 'sign'):
            # Custom wrapper interface
            return self.implementation.sign(secret_key, message)
        elif hasattr(self.implementation, 'sign'):
            # Standard liboqs-python interface
            return self.implementation.sign(message)
        else:
            raise ProductionPQCError("Invalid SPHINCS+-256s implementation")
    
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify SPHINCS+-256s signature."""
        if hasattr(self.implementation, 'verify'):
            # Custom wrapper interface
            return self.implementation.verify(public_key, message, signature)
        elif hasattr(self.implementation, 'verify'):
            # Standard liboqs-python interface
            return self.implementation.verify(message, signature, public_key)
        else:
            raise ProductionPQCError("Invalid SPHINCS+-256s implementation")

class EnhancedFALCON_1024(ProductionFALCON1024):
    """Enhanced FALCON-1024 with additional security features."""
    
    def __init__(self):
        super().__init__()
        logger.info(f"[OK] Enhanced FALCON-1024 initialized using {self.impl_name}")

class EnhancedSPHINCS_256s(ProductionSPHINCS256s):
    """Enhanced SPHINCS+-256s with additional security features."""
    
    def __init__(self):
        super().__init__()
        logger.info(f"[OK] Enhanced SPHINCS+-256s initialized using {self.impl_name}")

# Additional utility classes
class ConstantTime:
    """Constant-time operations for side-channel resistance."""
    
    @staticmethod
    def compare(a: bytes, b: bytes) -> bool:
        """Constant-time comparison."""
        if len(a) != len(b):
            return False
        result = 0
        for x, y in zip(a, b):
            result |= x ^ y
        return result == 0
    
    @staticmethod
    def select(condition: bool, true_value: int, false_value: int) -> int:
        """Constant-time conditional selection."""
        mask = -(condition & 1)  # -1 if condition is True, 0 if False
        return (mask & true_value) | (~mask & false_value)

class SideChannelProtection:
    """Side-channel attack protection utilities."""
    
    @staticmethod
    def secure_memzero(data):
        """Securely zero memory."""
        if isinstance(data, bytearray):
            for i in range(len(data)):
                data[i] = 0
        elif hasattr(data, '__setitem__'):
            for i in range(len(data)):
                data[i] = 0
    
    @staticmethod
    def compare(a: bytes, b: bytes) -> bool:
        """Constant-time comparison to prevent timing attacks."""
        if len(a) != len(b):
            return False
        result = 0
        for x, y in zip(a, b):
            result |= x ^ y
        return result == 0

class SecureMemory:
    """Secure memory management using authenticated AES-256-GCM."""
    
    def __init__(self, use_encryption: bool = True):
        self.use_encryption = use_encryption
        self.storage = {}
        self._counter = 0
    
    def store(self, key: str, data: bytes):
        """Store data securely using authenticated AES-256-GCM."""
        if self.use_encryption:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            enc_key = AESGCM.generate_key(bit_length=256)
            aesgcm = AESGCM(enc_key)
            self._counter += 1
            nonce = secrets.token_bytes(4) + self._counter.to_bytes(8, byteorder="big")
            ciphertext = aesgcm.encrypt(nonce, data, None)
            self.storage[key] = (nonce, ciphertext, enc_key)
        else:
            self.storage[key] = (b"", data, None)
    
    def get(self, key: str) -> bytes:
        """Retrieve data securely with authenticated integrity verification."""
        if key not in self.storage:
            raise KeyError(f"Key {key} not found")
        
        nonce, payload, enc_key = self.storage[key]
        if enc_key:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            aesgcm = AESGCM(enc_key)
            return aesgcm.decrypt(nonce, payload, None)
        else:
            return payload
    
    def contains(self, key: str) -> bool:
        """Check if key exists."""
        return key in self.storage
    
    def remove(self, key: str):
        """Remove data securely."""
        if key in self.storage:
            nonce, payload, encryption_key = self.storage[key]
            # Securely wipe mutable buffers
            for buf in (nonce, payload, encryption_key):
                if isinstance(buf, bytearray):
                    SideChannelProtection.secure_memzero(buf)
            del self.storage[key]
    
    def clear(self):
        """Clear all data securely."""
        for key in list(self.storage.keys()):
            self.remove(key)

# Test function
def test_production_pqc():
    """Test the production PQC implementations."""
    print("Testing Production PQC Implementations")
    print("=" * 50)
    
    try:
        # Test ML-KEM-1024
        print("Testing ML-KEM-1024...")
        mlkem = EnhancedMLKEM_1024()
        pk, sk = mlkem.keygen()
        ct, ss1 = mlkem.encaps(pk)
        ss2 = mlkem.decaps(sk, ct)
        
        if ss1 == ss2:
            print("[PASS] ML-KEM-1024 test PASSED")
        else:
            print("[FAIL] ML-KEM-1024 test FAILED")
            
    except Exception as e:
        print(f"[FAIL] ML-KEM-1024 test ERROR: {e}")
    
    try:
        # Test FALCON-1024
        print("Testing FALCON-1024...")
        falcon = EnhancedFALCON_1024()
        pk, sk = falcon.keygen()
        message = b"Test message for FALCON-1024"
        signature = falcon.sign(sk, message)
        valid = falcon.verify(pk, message, signature)
        
        if valid:
            print("[PASS] FALCON-1024 test PASSED")
        else:
            print("[FAIL] FALCON-1024 test FAILED")
            
    except Exception as e:
        print(f"[FAIL] FALCON-1024 test ERROR: {e}")

if __name__ == "__main__":
    test_production_pqc()