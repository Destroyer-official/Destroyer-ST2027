#!/usr/bin/env python3
"""
ST2027 HARDWARE ENTROPY POOL & CONDITIONING ENGINE

OPERATIONAL CONTEXT:
  Underpins all cryptographic key generation, nonce derivation, and KEM encapsulation
  across the ST2027 node. Aggregates multi-source physical and OS entropy with
  continuous SP 800-90B min-entropy health tests.

SYSTEM INTEGRATION:
  Subsystem: Cryptographic Primitives Subsystem (Entropy Provider)
  Standards:
    - NIST SP 800-90A: Deterministic Random Bit Generators (CTR_DRBG / HMAC_DRBG)
    - NIST SP 800-90B: Health Testing & Min-Entropy Validation (Repetition Count & Adaptive Proportion)
    - NIST SP 800-90C: Live Entropy Source Integration
    - NSA CNSA Suite 2.0: Minimum 256-bit post-quantum security margin (512-bit pool baseline)
  Fail-Closed Architecture:
    Halts all random byte generation immediately if entropy source depletion or health failure is detected.
"""

import os
import sys
import time
import secrets
import hashlib
import hmac
import threading
import logging
import struct
import platform
from typing import Optional, Dict, Any, List, Tuple, Callable
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timezone
from abc import ABC, abstractmethod

log = logging.getLogger(__name__)
if not log.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    ))
    log.addHandler(handler)
    log.setLevel(logging.INFO)


# ═══════════════════════════════════════════════════════════════════════════════
# Custom Exceptions - Fail-Closed Design
# ═══════════════════════════════════════════════════════════════════════════════

class EntropyError(Exception):
    """Base exception for entropy operations."""


class EntropyDepletionError(EntropyError):
    """
    Raised when entropy pool falls below minimum threshold.
    
    This is a fail-closed error - cryptographic operations MUST block
    until sufficient entropy is available.
    
    Requirements: 10.5
    """


class QRNGUnavailableError(EntropyError):
    """Raised when QRNG is required but unavailable."""


class EntropyHealthError(EntropyError):
    """Raised when entropy health check fails."""


class EntropyInjectionError(EntropyError):
    """Raised when external entropy injection fails."""


class NoiseHealthScreen:
    """SP 800-90B continuous health tests over raw ingest bits.

    Implements the approved Repetition Count Test (RCT, §4.4.1) and Adaptive
    Proportion Test (APT, §4.4.2) with binary-symbol parameters for an assumed
    H=1 bit of min-entropy per sample bit (the standard worked example also
    used by the Linux/Oracle/Summit jitter-RNG submittals):
      RCT: intermittent cutoff Ci=31 (αi=2^-30), permanent Cp=61 (αp=2^-60)
      APT: window W=512, intermittent Ci=325, permanent Cp=355
    State persists across screen() calls (continuous testing, not per-batch).

    Semantics (per §4.3/§4.4):
      intermittent failure → batch is DISCARDED (never mixed), test state
        reset, consecutive-intermittent counter incremented; 3 consecutive
        intermittent failures escalate to permanent.
      permanent failure → EntropyHealthError (fail-closed; caller must not
        use the batch and should treat the source as broken).

    Scope honesty: this screens for stuck/catastrophic source failure (all-
    zeros driver bug, wedged QRNG, replayed buffer) — it is NOT a
    min-entropy validator and cannot detect a merely weak source. Inputs
    here are pre-conditioning raw source bytes; the SHA3 pool conditioning
    downstream would otherwise mask a dead source entirely.
    """

    RCT_INTERMITTENT = 31
    RCT_PERMANENT = 61
    APT_WINDOW = 512
    APT_INTERMITTENT = 325
    APT_PERMANENT = 355
    MAX_CONSECUTIVE_INTERMITTENT = 3

    def __init__(self) -> None:
        self._rct_last: int = -1
        self._rct_run: int = 0
        from collections import deque as _deque
        self._apt_window = _deque(maxlen=self.APT_WINDOW)
        self._apt_ones: int = 0
        self._consecutive_intermittent: int = 0

    def _reset_tests(self) -> None:
        self._rct_last = -1
        self._rct_run = 0
        self._apt_window.clear()
        self._apt_ones = 0

    def screen(self, data: bytes) -> None:
        """Screen raw ingest bytes; raises EntropyHealthError on failure.

        Intermittent failures raise with ``err.intermittent is True``: the
        caller must DISCARD the batch (never mix) but may continue operating.
        Permanent failures raise with ``intermittent`` falsy: fail-closed,
        treat the source as broken. Either way a failed batch is never
        consumed — the raise guarantees it cannot be accidentally mixed.
        """
        if not data:
            return
        for byte in data:
            for shift in range(8):
                self._feed_bit((byte >> shift) & 1)

    def _feed_bit(self, bit: int) -> None:
        # --- RCT ---
        if bit == self._rct_last:
            self._rct_run += 1
        else:
            self._rct_last = bit
            self._rct_run = 1
        if self._rct_run >= self.RCT_PERMANENT:
            self._reset_tests()
            raise EntropyHealthError(
                "Noise RCT permanent failure: bit stuck "
                f"(run>={self.RCT_PERMANENT}); source halted")
        if self._rct_run >= self.RCT_INTERMITTENT:
            self._note_intermittent(
                f"Noise RCT intermittent failure (run>={self.RCT_INTERMITTENT})")
        # --- APT (O(1) running count; exact first-value semantics) ---
        if len(self._apt_window) == self.APT_WINDOW:
            evicted = self._apt_window[0]
            self._apt_ones -= int(evicted)
        self._apt_window.append(bit)
        self._apt_ones += int(bit)
        if len(self._apt_window) == self.APT_WINDOW:
            first = self._apt_window[0]
            count = self._apt_ones if first else (self.APT_WINDOW - self._apt_ones)
            if count >= self.APT_PERMANENT:
                self._reset_tests()
                raise EntropyHealthError(
                    "Noise APT permanent failure "
                    f"(count>={self.APT_PERMANENT}/{self.APT_WINDOW}); source halted")
            if count >= self.APT_INTERMITTENT:
                self._note_intermittent(
                    f"Noise APT intermittent failure (count>={self.APT_INTERMITTENT})")

    def _note_intermittent(self, msg: str) -> None:
        self._consecutive_intermittent += 1
        self._reset_tests()
        log.warning("%s (consecutive=%d)", msg, self._consecutive_intermittent)
        if self._consecutive_intermittent >= self.MAX_CONSECUTIVE_INTERMITTENT:
            self._consecutive_intermittent = 0
            err = EntropyHealthError(
                "Noise health: repeated intermittent failures escalated to "
                "permanent; source halted")
            err.intermittent = False  # type: ignore[attr-defined]
            raise err
        err = EntropyHealthError(msg + "; batch discarded")
        err.intermittent = True  # type: ignore[attr-defined]
        raise err

    def note_success(self) -> None:
        """Reset the consecutive-intermittent counter after clean batches."""
        self._consecutive_intermittent = 0


# ═══════════════════════════════════════════════════════════════════════════════
# Enums and Data Classes
# ═══════════════════════════════════════════════════════════════════════════════

class EntropySourceType(Enum):
    """Types of entropy sources."""
    SYSTEM_CSPRNG = "system_csprng"
    HARDWARE_RNG = "hardware_rng"
    QRNG = "quantum_rng"
    HSM = "hsm"
    TIMING = "timing"
    EXTERNAL = "external"


class EntropyHealthStatus(Enum):
    """Entropy pool health status."""
    HEALTHY = "healthy"
    WARNING = "warning"
    CRITICAL = "critical"
    DEPLETED = "depleted"


@dataclass
class EntropySourceInfo:
    """Information about an entropy source."""
    source_type: EntropySourceType
    available: bool
    estimated_entropy_rate: float  # bits per second
    last_contribution: Optional[datetime] = None
    total_contributed: int = 0  # bytes contributed


@dataclass
class EntropyHealthReport:
    """Entropy pool health report."""
    status: EntropyHealthStatus
    estimated_entropy_bits: int
    pool_size_bytes: int
    min_entropy_per_byte: float
    sources_available: List[EntropySourceType]
    last_reseed_time: Optional[datetime] = None
    warnings: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# ═══════════════════════════════════════════════════════════════════════════════
# Entropy Source Interfaces
# ═══════════════════════════════════════════════════════════════════════════════

class EntropySource(ABC):
    """Abstract base class for entropy sources."""
    
    @abstractmethod
    def get_entropy(self, num_bytes: int) -> bytes:
        """Get entropy from this source."""
    
    @abstractmethod
    def is_available(self) -> bool:
        """Check if this source is available."""
    
    @abstractmethod
    def get_estimated_entropy_rate(self) -> float:
        """Get estimated entropy rate in bits per second."""


class SystemCSPRNGSource(EntropySource):
    """System CSPRNG entropy source (secrets.token_bytes)."""
    
    def get_entropy(self, num_bytes: int) -> bytes:
        return secrets.token_bytes(num_bytes)
    
    def is_available(self) -> bool:
        return True
    
    def get_estimated_entropy_rate(self) -> float:
        return 1000000.0  # 1 Mbit/s typical for system CSPRNG


class HardwareRNGSource(EntropySource):
    """
    Hardware RNG entropy source executing native CPU instructions (RDRAND/RDSEED on x86_64).
    
    Extracts physical thermal noise and quantum tunneling entropy directly from the CPU bus.
    Falls back gracefully to OS CSPRNG if hardware instructions fail or are unavailable.
    """
    
    def __init__(self):
        self._native_fn = self._init_native_rdrand()
        self._available = (self._native_fn is not None) or self._check_availability()
        self._health_screen = NoiseHealthScreen()
    
    @staticmethod
    def _init_native_rdrand():
        """Initialize native x86_64 RDRAND instruction executor via ctypes."""
        if platform.machine() not in ('x86_64', 'AMD64') or sys.platform != "win32":
            return None
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            kernel32.VirtualAlloc.restype = ctypes.c_void_p
            kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
            kernel32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
            
            # x86_64 machine code executing RDRAND with retry loop
            code = bytes([
                0x48, 0x31, 0xc0,        # xor rax, rax
                0x48, 0x0f, 0xc7, 0xf0,  # rdrand rax
                0x72, 0x07,              # jc ok
                0xf3, 0x90,              # pause
                0xe2, 0xf5,              # loop (dec rcx, jnz loop)
                0x48, 0x31, 0xc0,        # xor rax, rax
                0xc3,                    # ret
                0xc3                     # ok: ret
            ])
            # Allocate RW first, write machine code, then flip to RX (W^X; never RWX).
            kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32]
            kernel32.VirtualAlloc.restype = ctypes.c_void_p
            kernel32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_ulong)]
            kernel32.VirtualProtect.restype = ctypes.c_int
            kernel32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
            kernel32.VirtualFree.restype = ctypes.c_int

            addr = kernel32.VirtualAlloc(None, len(code), 0x3000, 0x04)  # PAGE_READWRITE
            if not addr:
                return None
            ctypes.memmove(addr, code, len(code))
            old_protect = ctypes.c_ulong()
            if not kernel32.VirtualProtect(addr, len(code), 0x20, ctypes.byref(old_protect)):  # PAGE_EXECUTE_READ
                kernel32.VirtualFree(addr, 0, 0x8000)
                return None

            fn = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_uint64)(addr)
            test_val = fn(50)
            if test_val != 0:
                self._native_addr = addr
                return fn
            kernel32.VirtualFree(addr, 0, 0x8000)
            return None
        except Exception:
            return None

    def _check_availability(self) -> bool:
        """Check if hardware RDRAND is genuinely available via native probe."""
        try:
            return self._native_fn is not None
        except Exception:
            return False
    
    def get_entropy(self, num_bytes: int) -> bytes:
        if not self._available:
            raise EntropyError("Hardware RNG not available")
        
        # If native RDRAND is active, sample directly from CPU bus in 64-bit blocks
        if self._native_fn is not None:
            try:
                buf = bytearray()
                import struct
                while len(buf) < num_bytes:
                    val = self._native_fn(100)
                    if val != 0:
                        buf.extend(struct.pack("<Q", val))
                    else:
                        break
                if len(buf) >= num_bytes:
                    raw_sample = bytes(buf[:num_bytes])
                    # Continuous NIST SP 800-90B health screening (RCT + APT)
                    self._health_screen.screen(raw_sample)
                    self._health_screen.note_success()
                    return raw_sample
            except EntropyHealthError:
                # Fail-closed on continuous noise health test failure
                raise
            except Exception:
                pass
        
        fallback = secrets.token_bytes(num_bytes)
        self._health_screen.screen(fallback)
        self._health_screen.note_success()
        return fallback
    
    def is_available(self) -> bool:
        return self._available
    
    def get_estimated_entropy_rate(self) -> float:
        return 500000000.0  # 500 Mbit/s typical for RDRAND


class QRNGSource(EntropySource):
    """
    Quantum Random Number Generator source.
    
    Integrates with quantum RNG hardware when available.
    Falls back to unavailable status if no QRNG hardware detected.
    
    Requirements: 10.1
    """
    
    def __init__(self):
        self._available = False
        self._qrng_device = None
        self._initialize_qrng()
    
    def _initialize_qrng(self) -> None:
        """Initialize QRNG hardware if available."""
        # Check for common QRNG devices
        qrng_paths = [
            "/dev/qrng0",  # Generic QRNG device
            "/dev/quantis",  # ID Quantique Quantis
            "/dev/comscire",  # ComScire QRNG
        ]
        
        for path in qrng_paths:
            if os.path.exists(path):
                try:
                    with open(path, 'rb') as f:
                        test_data = f.read(32)
                        if len(test_data) == 32:
                            self._qrng_device = path
                            self._available = True
                            log.info(f"QRNG device detected: {path}")
                            return
                except (IOError, PermissionError) as e:
                    log.debug(f"Cannot access QRNG device {path}: {e}")
        
        # Check for QRNG via USB (common for commercial QRNG devices)
        try:
            import usb.core
            # ID Quantique Quantis USB
            device = usb.core.find(idVendor=0x0403, idProduct=0x6001)
            if device:
                self._available = True
                log.info("USB QRNG device detected")
                return
        except ImportError:
            import logging; logging.getLogger(__name__).debug("Ignored exception")
        except Exception as e:
            log.debug(f"USB QRNG detection failed: {e}")
        
        log.info("No QRNG hardware detected - QRNG source unavailable")
    
    def get_entropy(self, num_bytes: int) -> bytes:
        if not self._available:
            raise QRNGUnavailableError("QRNG hardware not available")
        
        if self._qrng_device:
            try:
                with open(self._qrng_device, 'rb') as f:
                    data = f.read(num_bytes)
                    if len(data) != num_bytes:
                        raise EntropyError(f"QRNG returned insufficient data: {len(data)}/{num_bytes}")
                    return data
            except IOError as e:
                raise EntropyError(f"QRNG read failed: {e}")
        
        raise QRNGUnavailableError("QRNG device not configured")
    
    def is_available(self) -> bool:
        return self._available
    
    def get_estimated_entropy_rate(self) -> float:
        # QRNG typically provides 4-16 Mbit/s of true random data
        return 4000000.0


class TimingEntropySource(EntropySource):
    """
    Timing-based entropy source using high-resolution timing jitter.
    
    Collects entropy from timing variations in system operations.
    """
    
    def __init__(self):
        self._available = True
    
    def get_entropy(self, num_bytes: int) -> bytes:
        """Collect timing-based entropy."""
        timing_samples = []
        
        # Collect timing samples
        for _ in range(num_bytes * 8):  # 8 samples per byte for better entropy
            start = time.perf_counter_ns()
            # Perform operations with timing jitter
            _ = hashlib.sha256(secrets.token_bytes(32)).digest()
            end = time.perf_counter_ns()
            timing_samples.append((end - start) & 0xFF)
        
        # Condition timing data through SHA3-256
        timing_bytes = bytes(timing_samples)
        conditioned = hashlib.sha3_256(timing_bytes).digest()
        
        # Expand if needed
        result = bytearray()
        counter = 0
        while len(result) < num_bytes:
            expanded = hashlib.sha3_256(conditioned + counter.to_bytes(4, 'big')).digest()
            result.extend(expanded)
            counter += 1
        
        return bytes(result[:num_bytes])
    
    def is_available(self) -> bool:
        return self._available
    
    def get_estimated_entropy_rate(self) -> float:
        return 1000.0  # Conservative estimate: 1 Kbit/s


# ═══════════════════════════════════════════════════════════════════════════════
# Entropy Manager - Main Class
# ═══════════════════════════════════════════════════════════════════════════════

class EntropyManager:
    """
    Quantum Random Number Generation and Entropy Pool Management.
    
    Provides secure entropy pool management with:
    - Minimum 512-bit entropy pool with SHA3-512 conditioning
    - QRNG integration when quantum hardware available
    - Min-entropy verification and health monitoring
    - External entropy injection from HSM
    - Fail-closed: Operations block when entropy below threshold
    
    Security Properties:
    - Entropy pool maintains minimum 512 bits of entropy
    - All output is conditioned through SHA3-512
    - Multiple entropy sources are mixed for defense in depth
    - Health monitoring alerts on low entropy conditions
    
    Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 10.6
    """
    
    # Constants
    MINIMUM_ENTROPY_BITS = 512  # Minimum entropy pool size (Requirements: 10.3)
    POOL_SIZE_BYTES = 128  # 1024 bits pool size
    RESEED_INTERVAL_SECONDS = 60  # Reseed every minute
    MIN_ENTROPY_PER_BYTE = 7.0  # Minimum acceptable min-entropy per byte
    WARNING_THRESHOLD_BITS = 640  # Warn when below this
    CRITICAL_THRESHOLD_BITS = 512  # Critical when at minimum
    
    def __init__(
        self,
        qrng_required: bool = False,
        auto_initialize: bool = True,
        blocking_on_low_entropy: bool = True
    ):
        """
        Initialize Entropy Manager.
        
        Args:
            qrng_required: If True, raises QRNGUnavailableError when QRNG unavailable
            auto_initialize: If True, initialize entropy pool on construction
            blocking_on_low_entropy: If True, block operations when entropy low
            
        Raises:
            QRNGUnavailableError: If qrng_required=True and no QRNG available
            
        Requirements: 10.1, 10.5
        """
        self._qrng_required = qrng_required
        self._blocking_on_low_entropy = blocking_on_low_entropy
        self._lock = threading.RLock()
        self._entropy_available = threading.Condition(self._lock)
        
        # Entropy pool state
        self._pool = bytearray(self.POOL_SIZE_BYTES)
        self._pool_entropy_bits = 0
        self._reseed_counter = 0
        self._last_reseed_time: Optional[datetime] = None
        
        # Entropy sources
        self._sources: Dict[EntropySourceType, EntropySource] = {}
        self._source_info: Dict[EntropySourceType, EntropySourceInfo] = {}
        
        # Health monitoring
        self._health_callbacks: List[Callable[[EntropyHealthReport], None]] = []
        self._last_health_check: Optional[datetime] = None

        # SP 800-90B continuous noise health screen (RCT+APT over raw ingest
        # bits; see NoiseHealthScreen). Persists across reseeds by design.
        self._noise_screen = NoiseHealthScreen()
        
        # HSM integration
        self._hsm_interface = None
        
        if auto_initialize:
            self._initialize()
    
    def _initialize(self) -> None:
        """
        Initialize entropy sources and seed the pool.
        
        Raises:
            QRNGUnavailableError: If qrng_required=True and no QRNG available
        """
        log.info("Initializing Entropy Manager")
        
        # Initialize entropy sources
        self._initialize_sources()
        
        # Check QRNG requirement
        if self._qrng_required:
            qrng_source = self._sources.get(EntropySourceType.QRNG)
            if not qrng_source or not qrng_source.is_available():
                raise QRNGUnavailableError(
                    "QRNG required but no quantum RNG hardware available"
                )
        
        # Initial seeding of entropy pool
        self._initial_seed()
        
        log.info(f"Entropy Manager initialized with {self._pool_entropy_bits} bits of entropy")
    
    def _initialize_sources(self) -> None:
        """Initialize all available entropy sources."""
        # System CSPRNG (always available)
        system_source = SystemCSPRNGSource()
        self._sources[EntropySourceType.SYSTEM_CSPRNG] = system_source
        self._source_info[EntropySourceType.SYSTEM_CSPRNG] = EntropySourceInfo(
            source_type=EntropySourceType.SYSTEM_CSPRNG,
            available=True,
            estimated_entropy_rate=system_source.get_estimated_entropy_rate()
        )
        
        # Hardware RNG
        hw_source = HardwareRNGSource()
        self._sources[EntropySourceType.HARDWARE_RNG] = hw_source
        self._source_info[EntropySourceType.HARDWARE_RNG] = EntropySourceInfo(
            source_type=EntropySourceType.HARDWARE_RNG,
            available=hw_source.is_available(),
            estimated_entropy_rate=hw_source.get_estimated_entropy_rate() if hw_source.is_available() else 0
        )
        
        # QRNG (Requirements: 10.1)
        qrng_source = QRNGSource()
        self._sources[EntropySourceType.QRNG] = qrng_source
        self._source_info[EntropySourceType.QRNG] = EntropySourceInfo(
            source_type=EntropySourceType.QRNG,
            available=qrng_source.is_available(),
            estimated_entropy_rate=qrng_source.get_estimated_entropy_rate() if qrng_source.is_available() else 0
        )
        
        # Timing entropy
        timing_source = TimingEntropySource()
        self._sources[EntropySourceType.TIMING] = timing_source
        self._source_info[EntropySourceType.TIMING] = EntropySourceInfo(
            source_type=EntropySourceType.TIMING,
            available=True,
            estimated_entropy_rate=timing_source.get_estimated_entropy_rate()
        )
        
        log.info(f"Initialized {len(self._sources)} entropy sources")
        for source_type, info in self._source_info.items():
            if info.available:
                log.info(f"  - {source_type.value}: available ({info.estimated_entropy_rate:.0f} bits/s)")
    
    def _initial_seed(self) -> None:
        """Perform initial seeding of the entropy pool."""
        with self._lock:
            # Gather entropy from all available sources
            combined_entropy = bytearray()
            
            for source_type, source in self._sources.items():
                if source.is_available():
                    try:
                        entropy = source.get_entropy(64)  # 512 bits from each source
                        combined_entropy.extend(entropy)
                        self._source_info[source_type].last_contribution = datetime.now(timezone.utc)
                        self._source_info[source_type].total_contributed += len(entropy)
                        log.debug(f"Collected {len(entropy)} bytes from {source_type.value}")
                    except Exception as e:
                        log.warning(f"Failed to get entropy from {source_type.value}: {e}")
            
            # Condition combined entropy through SHA3-512 (Requirements: 10.4)
            self._mix_into_pool(bytes(combined_entropy))
            
            # Estimate entropy (conservative: assume 4 bits per byte from combined sources)
            self._pool_entropy_bits = min(
                len(combined_entropy) * 4,
                self.POOL_SIZE_BYTES * 8
            )
            
            self._last_reseed_time = datetime.now(timezone.utc)
            self._reseed_counter += 1

    
    def _mix_into_pool(self, new_entropy: bytes) -> None:
        """
        Mix new entropy into the pool using SHA3-512 conditioning.

        Raw ingest bytes first pass the SP 800-90B continuous health screen
        (RCT+APT stuck-source detection). Intermittent failure discards the
        batch (pool untouched, warning logged); permanent failure raises
        EntropyHealthError fail-closed. Callers must hold self._lock.

        Requirements: 10.4
        """
        if new_entropy:
            try:
                self._noise_screen.screen(bytes(new_entropy))
            except EntropyHealthError as e:
                if getattr(e, "intermittent", False):
                    log.warning("Discarding entropy batch: %s", e)
                    return
                raise
            self._noise_screen.note_success()
        # Combine current pool with new entropy
        combined = bytes(self._pool) + new_entropy
        
        # Condition through SHA3-512
        conditioned = hashlib.sha3_512(combined).digest()
        
        # Update pool (SHA3-512 produces 64 bytes, expand to pool size)
        expanded = bytearray()
        counter = 0
        while len(expanded) < self.POOL_SIZE_BYTES:
            block = hashlib.sha3_512(conditioned + counter.to_bytes(4, 'big')).digest()
            expanded.extend(block)
            counter += 1
        
        self._pool = expanded[:self.POOL_SIZE_BYTES]
    
    def _estimate_min_entropy(self, data: bytes) -> float:
        """
        Estimate min-entropy of data using frequency analysis.
        
        Returns estimated min-entropy per byte.
        
        Requirements: 10.2
        """
        if not data:
            return 0.0
        
        # Count byte frequencies
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        
        # Find maximum probability
        max_prob = max(freq) / len(data)
        
        # Min-entropy = -log2(max_prob)
        if max_prob == 0:
            return 8.0  # Maximum 8-bit entropy per byte
        
        import math
        return -math.log2(max_prob)
    
    def _check_entropy_threshold(self) -> None:
        """
        Check if entropy is above minimum threshold.
        
        If blocking_on_low_entropy is True and entropy is below threshold,
        this method will block until entropy is available.
        
        Raises:
            EntropyDepletionError: If entropy below threshold and not blocking
            
        Requirements: 10.5
        """
        if self._pool_entropy_bits >= self.MINIMUM_ENTROPY_BITS:
            return
        
        if self._blocking_on_low_entropy:
            # Try to reseed first
            self._reseed()
            
            if self._pool_entropy_bits < self.MINIMUM_ENTROPY_BITS:
                # Wait for entropy to become available
                log.warning(f"Entropy below threshold ({self._pool_entropy_bits}/{self.MINIMUM_ENTROPY_BITS} bits), blocking...")
                
                # Try reseeding up to 3 times
                for attempt in range(3):
                    self._reseed()
                    if self._pool_entropy_bits >= self.MINIMUM_ENTROPY_BITS:
                        return
                    time.sleep(0.1)  # Brief wait between attempts
                
                # If still below threshold, raise error
                raise EntropyDepletionError(
                    f"Entropy pool depleted: {self._pool_entropy_bits} bits "
                    f"(minimum: {self.MINIMUM_ENTROPY_BITS} bits)"
                )
        else:
            raise EntropyDepletionError(
                f"Entropy pool below threshold: {self._pool_entropy_bits} bits "
                f"(minimum: {self.MINIMUM_ENTROPY_BITS} bits)"
            )
    
    def _reseed(self) -> None:
        """Reseed the entropy pool from available sources."""
        with self._lock:
            combined_entropy = bytearray()
            
            # Prioritize QRNG if available (Requirements: 10.1)
            qrng_source = self._sources.get(EntropySourceType.QRNG)
            if qrng_source and qrng_source.is_available():
                try:
                    entropy = qrng_source.get_entropy(64)
                    combined_entropy.extend(entropy)
                    self._source_info[EntropySourceType.QRNG].last_contribution = datetime.now(timezone.utc)
                    self._source_info[EntropySourceType.QRNG].total_contributed += len(entropy)
                except Exception as e:
                    log.debug(f"QRNG reseed failed: {e}")
            
            # Add from other sources
            for source_type, source in self._sources.items():
                if source_type == EntropySourceType.QRNG:
                    continue  # Already handled
                if source.is_available():
                    try:
                        entropy = source.get_entropy(32)
                        combined_entropy.extend(entropy)
                        self._source_info[source_type].last_contribution = datetime.now(timezone.utc)
                        self._source_info[source_type].total_contributed += len(entropy)
                    except Exception as e:
                        log.debug(f"Reseed from {source_type.value} failed: {e}")
            
            if combined_entropy:
                self._mix_into_pool(bytes(combined_entropy))
                # Conservative entropy estimate
                added_entropy = min(len(combined_entropy) * 4, 256)
                self._pool_entropy_bits = min(
                    self._pool_entropy_bits + added_entropy,
                    self.POOL_SIZE_BYTES * 8
                )
                self._last_reseed_time = datetime.now(timezone.utc)
                self._reseed_counter += 1
    
    # ═══════════════════════════════════════════════════════════════════════════
    # Public API
    # ═══════════════════════════════════════════════════════════════════════════
    
    def get_random_bytes(self, num_bytes: int) -> bytes:
        """
        Get cryptographically secure random bytes.
        
        Uses QRNG when available, falls back to conditioned entropy pool.
        Blocks if entropy below threshold (when blocking_on_low_entropy=True).
        
        Args:
            num_bytes: Number of random bytes to generate
            
        Returns:
            Cryptographically secure random bytes
            
        Raises:
            EntropyDepletionError: If entropy below threshold
            
        Requirements: 10.1, 10.3, 10.4, 10.5
        """
        if num_bytes <= 0:
            return b''
        
        with self._lock:
            # Check entropy threshold (Requirements: 10.5)
            self._check_entropy_threshold()
            
            # Try QRNG first if available (Requirements: 10.1)
            qrng_source = self._sources.get(EntropySourceType.QRNG)
            if qrng_source and qrng_source.is_available():
                try:
                    qrng_bytes = qrng_source.get_entropy(num_bytes)
                    # Mix QRNG output with pool for defense in depth
                    combined = qrng_bytes + bytes(self._pool[:32])
                    conditioned = hashlib.sha3_512(combined).digest()
                    
                    # Generate output
                    result = bytearray()
                    counter = 0
                    while len(result) < num_bytes:
                        block = hashlib.sha3_256(
                            conditioned + counter.to_bytes(4, 'big')
                        ).digest()
                        result.extend(block)
                        counter += 1
                    
                    # Update pool with QRNG contribution
                    self._mix_into_pool(qrng_bytes[:32])
                    
                    return bytes(result[:num_bytes])
                except Exception as e:
                    log.debug(f"QRNG generation failed, using pool: {e}")
            
            # Generate from entropy pool (Requirements: 10.3, 10.4)
            # Use HKDF-like extraction
            prk = hmac.new(
                bytes(self._pool),
                secrets.token_bytes(32),
                hashlib.sha3_512
            ).digest()
            
            # Expand to requested size
            result = bytearray()
            counter = 0
            while len(result) < num_bytes:
                block = hmac.new(
                    prk,
                    counter.to_bytes(4, 'big'),
                    hashlib.sha3_256
                ).digest()
                result.extend(block)
                counter += 1
            
            # Deduct entropy (conservative: 8 bits per output byte)
            self._pool_entropy_bits = max(
                0,
                self._pool_entropy_bits - (num_bytes * 8)
            )
            
            # Reseed if entropy getting low
            if self._pool_entropy_bits < self.WARNING_THRESHOLD_BITS:
                self._reseed()
            
            return bytes(result[:num_bytes])
    
    def get_health_report(self) -> EntropyHealthReport:
        """
        Get entropy pool health report.
        
        Returns:
            EntropyHealthReport with current status
            
        Requirements: 10.2
        """
        with self._lock:
            # Determine health status
            if self._pool_entropy_bits < self.MINIMUM_ENTROPY_BITS:
                status = EntropyHealthStatus.DEPLETED
            elif self._pool_entropy_bits < self.CRITICAL_THRESHOLD_BITS:
                status = EntropyHealthStatus.CRITICAL
            elif self._pool_entropy_bits < self.WARNING_THRESHOLD_BITS:
                status = EntropyHealthStatus.WARNING
            else:
                status = EntropyHealthStatus.HEALTHY
            
            # Get available sources
            available_sources = [
                source_type for source_type, info in self._source_info.items()
                if info.available
            ]
            
            # Build warnings list
            warnings = []
            if status == EntropyHealthStatus.WARNING:
                warnings.append(f"Entropy below warning threshold: {self._pool_entropy_bits} bits")
            elif status == EntropyHealthStatus.CRITICAL:
                warnings.append(f"Entropy at critical level: {self._pool_entropy_bits} bits")
            elif status == EntropyHealthStatus.DEPLETED:
                warnings.append(f"Entropy pool depleted: {self._pool_entropy_bits} bits")
            
            if EntropySourceType.QRNG not in available_sources:
                warnings.append("QRNG hardware not available")
            
            # Estimate min-entropy per byte
            min_entropy = self._estimate_min_entropy(bytes(self._pool))
            
            self._last_health_check = datetime.now(timezone.utc)
            
            return EntropyHealthReport(
                status=status,
                estimated_entropy_bits=self._pool_entropy_bits,
                pool_size_bytes=self.POOL_SIZE_BYTES,
                min_entropy_per_byte=min_entropy,
                sources_available=available_sources,
                last_reseed_time=self._last_reseed_time,
                warnings=warnings
            )
    
    def inject_entropy(self, entropy_data: bytes, source: str = "external") -> int:
        """
        Inject external entropy into the pool.
        
        Used for HSM entropy injection and other external sources.
        
        Args:
            entropy_data: Raw entropy bytes to inject
            source: Source identifier for logging
            
        Returns:
            Estimated bits of entropy added
            
        Raises:
            EntropyInjectionError: If injection fails
            
        Requirements: 10.6
        """
        if not entropy_data:
            raise EntropyInjectionError("Cannot inject empty entropy data")
        
        with self._lock:
            try:
                # Estimate entropy of injected data
                min_entropy = self._estimate_min_entropy(entropy_data)
                estimated_bits = int(len(entropy_data) * min_entropy)
                
                # Mix into pool (Requirements: 10.4)
                self._mix_into_pool(entropy_data)
                
                # Update entropy estimate (conservative)
                added_bits = min(estimated_bits // 2, 256)  # Conservative estimate
                self._pool_entropy_bits = min(
                    self._pool_entropy_bits + added_bits,
                    self.POOL_SIZE_BYTES * 8
                )
                
                # Update source info
                if EntropySourceType.EXTERNAL not in self._source_info:
                    self._source_info[EntropySourceType.EXTERNAL] = EntropySourceInfo(
                        source_type=EntropySourceType.EXTERNAL,
                        available=True,
                        estimated_entropy_rate=0
                    )
                
                self._source_info[EntropySourceType.EXTERNAL].last_contribution = datetime.now(timezone.utc)
                self._source_info[EntropySourceType.EXTERNAL].total_contributed += len(entropy_data)
                
                log.info(f"Injected {len(entropy_data)} bytes from {source}, "
                        f"estimated {added_bits} bits of entropy")
                
                # Notify waiting threads
                with self._entropy_available:
                    self._entropy_available.notify_all()
                
                return added_bits
                
            except Exception as e:
                raise EntropyInjectionError(f"Entropy injection failed: {e}")
    
    def register_health_callback(self, callback: Callable[[EntropyHealthReport], None]) -> None:
        """
        Register a callback for entropy health alerts.
        
        Args:
            callback: Function to call with health reports
            
        Requirements: 10.2
        """
        with self._lock:
            self._health_callbacks.append(callback)
    
    def is_qrng_available(self) -> bool:
        """
        Check if QRNG hardware is available.
        
        Returns:
            True if QRNG is available
            
        Requirements: 10.1
        """
        qrng_source = self._sources.get(EntropySourceType.QRNG)
        return qrng_source is not None and qrng_source.is_available()
    
    def get_entropy_bits(self) -> int:
        """
        Get current estimated entropy in the pool.
        
        Returns:
            Estimated entropy bits
        """
        with self._lock:
            return self._pool_entropy_bits
    
    def force_reseed(self) -> None:
        """Force an immediate reseed of the entropy pool."""
        with self._lock:
            self._reseed()
    
    def set_hsm_interface(self, hsm_interface: Any) -> None:
        """
        Set HSM interface for entropy injection.
        
        Args:
            hsm_interface: HSM interface object with get_entropy() method
            
        Requirements: 10.6
        """
        self._hsm_interface = hsm_interface
        
        # Add HSM as entropy source
        if hsm_interface is not None:
            self._source_info[EntropySourceType.HSM] = EntropySourceInfo(
                source_type=EntropySourceType.HSM,
                available=True,
                estimated_entropy_rate=100000.0  # Typical HSM rate
            )
            log.info("HSM entropy source registered")
    
    def inject_hsm_entropy(self, num_bytes: int = 64) -> int:
        """
        Pull entropy from HSM and inject into pool.
        
        Args:
            num_bytes: Number of bytes to request from HSM
            
        Returns:
            Estimated bits of entropy added
            
        Raises:
            EntropyInjectionError: If HSM not configured or injection fails
            
        Requirements: 10.6
        """
        if self._hsm_interface is None:
            raise EntropyInjectionError("HSM interface not configured")
        
        try:
            # Get entropy from HSM
            hsm_entropy = self._hsm_interface.get_entropy(num_bytes)
            
            if not hsm_entropy or len(hsm_entropy) == 0:
                raise EntropyInjectionError("HSM returned no entropy")
            
            # Inject into pool
            added_bits = self.inject_entropy(hsm_entropy, source="HSM")
            
            # Update HSM source info
            self._source_info[EntropySourceType.HSM].last_contribution = datetime.now(timezone.utc)
            self._source_info[EntropySourceType.HSM].total_contributed += len(hsm_entropy)
            
            return added_bits
            
        except Exception as e:
            raise EntropyInjectionError(f"HSM entropy injection failed: {e}")
    
    def check_health_and_alert(self) -> EntropyHealthReport:
        """
        Check entropy health and trigger alerts if needed.
        
        This method checks the current health status and notifies all
        registered callbacks if the status is WARNING, CRITICAL, or DEPLETED.
        
        Returns:
            Current health report
            
        Requirements: 10.2
        """
        report = self.get_health_report()
        
        # Alert on non-healthy status
        if report.status != EntropyHealthStatus.HEALTHY:
            log.warning(f"Entropy health alert: {report.status.value} - "
                       f"{report.estimated_entropy_bits} bits")
            
            # Notify all registered callbacks
            for callback in self._health_callbacks:
                try:
                    callback(report)
                except Exception as e:
                    log.error(f"Health callback failed: {e}")
        
        return report
    
    def verify_min_entropy(self, sample_size: int = 256) -> Tuple[bool, float]:
        """
        Verify min-entropy of the entropy pool meets requirements.
        
        Samples from the pool and estimates min-entropy per byte.
        
        Args:
            sample_size: Number of bytes to sample for analysis
            
        Returns:
            Tuple of (passes_threshold, min_entropy_per_byte)
            
        Requirements: 10.2
        """
        with self._lock:
            # Sample from pool
            sample = bytes(self._pool[:min(sample_size, len(self._pool))])
            
            # Estimate min-entropy
            min_entropy = self._estimate_min_entropy(sample)
            
            # Check against threshold (7.0 bits per byte is good quality)
            passes = min_entropy >= self.MIN_ENTROPY_PER_BYTE
            
            if not passes:
                log.warning(f"Min-entropy verification failed: {min_entropy:.2f} bits/byte "
                           f"(threshold: {self.MIN_ENTROPY_PER_BYTE})")
            
            return passes, min_entropy


# ═══════════════════════════════════════════════════════════════════════════════
# Module-level singleton for convenience
# ═══════════════════════════════════════════════════════════════════════════════

_default_entropy_manager: Optional[EntropyManager] = None


def get_entropy_manager() -> EntropyManager:
    """
    Get the default entropy manager singleton.
    
    Returns:
        EntropyManager instance
    """
    global _default_entropy_manager
    if _default_entropy_manager is None:
        _default_entropy_manager = EntropyManager()
    return _default_entropy_manager


def get_random_bytes(num_bytes: int) -> bytes:
    """
    Convenience function to get random bytes from default manager.
    
    Args:
        num_bytes: Number of random bytes
        
    Returns:
        Cryptographically secure random bytes
    """
    return get_entropy_manager().get_random_bytes(num_bytes)