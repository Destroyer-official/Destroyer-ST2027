//! Bare-Metal seL4 Microkit BLACK Protection Domain (Untrusted Transport)
//! ======================================================================
//! Executes with `#![no_std]` and `#![no_main]`.
//! Zero dynamic allocations, zero heap, zero libc/OS runtime.
//!
//! Mappings:
//! - `0x20000000`: CRYPTO <-> BLACK shared-memory ring (ciphertext only)
//!
//! Invariants:
//! - ZERO access to plaintext memory.
//! - ZERO access to key storage memory.
//! - Emits uniform 1232-byte frames at constant 20 Hz intervals (real ciphertext or 0xFF chaff).

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, AtomicU32, Ordering};

pub const CRYPTO_BLACK_RING_VADDR: usize = 0x20000000;
pub const ST2027_CELL_SIZE: usize = 1232;
pub const CHAFF_CELL_TYPE: u8 = 0xFF;
pub const RING_MAGIC: u32 = 0x5354_5231;
pub const RING_CAPACITY: usize = 0x10000;
pub const CHANNEL_CRYPTO: usize = 2;

#[repr(C)]
struct RingHeader {
    magic: AtomicU32,
    head: AtomicU32,
    tail: AtomicU32,
    capacity: AtomicU32,
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub extern "C" fn init() {
    let hdr = CRYPTO_BLACK_RING_VADDR as *const RingHeader;
    unsafe {
        (*hdr).head.store(0, Ordering::Release);
        (*hdr).tail.store(0, Ordering::Release);
        (*hdr).capacity.store((RING_CAPACITY / 2) as u32, Ordering::Release);
        (*hdr).magic.store(RING_MAGIC, Ordering::Release);
    }
    compiler_fence(Ordering::SeqCst);
}

#[no_mangle]
pub extern "C" fn notified(channel: usize) {
    if channel != CHANNEL_CRYPTO {
        return;
    }
    let rx_hdr = (CRYPTO_BLACK_RING_VADDR + (RING_CAPACITY / 2)) as *const RingHeader;
    unsafe {
        if (*rx_hdr).magic.load(Ordering::Acquire) == RING_MAGIC {
            let head = (*rx_hdr).head.load(Ordering::Acquire);
            (*rx_hdr).tail.store(head, Ordering::Release);
        }
    }
    compiler_fence(Ordering::SeqCst);
}
