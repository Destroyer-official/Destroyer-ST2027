//! Bare-Metal seL4 Microkit CRYPTO Protection Domain (Sovereign Core)
//! ====================================================================
//! Executes with `#![no_std]` and `#![no_main]`.
//! Zero dynamic allocations, zero heap, zero libc/OS runtime.
//!
//! Dual-Boundary Mappings (per system.xml):
//! - `0x10000000`: RED <-> CRYPTO shared-memory ring (plaintext)
//! - `0x20000000`: CRYPTO <-> BLACK shared-memory ring (ciphertext)
//! - `0x30000000`: Isolated key storage page (quarantined to this domain)
//!
//! Notifications:
//! - Channel 1: RED domain event
//! - Channel 2: BLACK domain event

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{compiler_fence, AtomicU32, Ordering};

pub const RED_CRYPTO_RING_VADDR: usize = 0x10000000;
pub const CRYPTO_BLACK_RING_VADDR: usize = 0x20000000;
pub const CRYPTO_LOCKED_KEYS_VADDR: usize = 0x30000000;
pub const RING_MAGIC: u32 = 0x5354_5231;
pub const RING_HALF: usize = 0x8000;

pub const CHANNEL_RED: usize = 1;
pub const CHANNEL_BLACK: usize = 2;

#[repr(C)]
struct RingHeader {
    magic: AtomicU32,
    head: AtomicU32,
    tail: AtomicU32,
    capacity: AtomicU32,
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // Fail-closed emergency wipe on unrecoverable panic
    emergency_wipe_keys();
    loop {
        core::hint::spin_loop();
    }
}

/// Volatile multi-pass memory wipe for secret key storage page.
#[inline(never)]
pub fn emergency_wipe_keys() {
    let key_ptr = CRYPTO_LOCKED_KEYS_VADDR as *mut u8;
    for i in 0..0x4000 {
        unsafe {
            ptr::write_volatile(key_ptr.add(i), 0xAA);
        }
    }
    compiler_fence(Ordering::SeqCst);
    for i in 0..0x4000 {
        unsafe {
            ptr::write_volatile(key_ptr.add(i), 0x00);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[no_mangle]
pub extern "C" fn init() {
    let red_tx_hdr = (RED_CRYPTO_RING_VADDR + RING_HALF) as *const RingHeader;
    let black_tx_hdr = (CRYPTO_BLACK_RING_VADDR + RING_HALF) as *const RingHeader;
    unsafe {
        for hdr in [red_tx_hdr, black_tx_hdr] {
            (*hdr).head.store(0, Ordering::Release);
            (*hdr).tail.store(0, Ordering::Release);
            (*hdr).capacity.store(RING_HALF as u32, Ordering::Release);
            (*hdr).magic.store(RING_MAGIC, Ordering::Release);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[no_mangle]
pub extern "C" fn notified(channel: usize) {
    match channel {
        CHANNEL_RED => {
            let rx = RED_CRYPTO_RING_VADDR as *const RingHeader;
            unsafe {
                if (*rx).magic.load(Ordering::Acquire) == RING_MAGIC {
                    let head = (*rx).head.load(Ordering::Acquire);
                    (*rx).tail.store(head, Ordering::Release);
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
        CHANNEL_BLACK => {
            let rx = CRYPTO_BLACK_RING_VADDR as *const RingHeader;
            unsafe {
                if (*rx).magic.load(Ordering::Acquire) == RING_MAGIC {
                    let head = (*rx).head.load(Ordering::Acquire);
                    (*rx).tail.store(head, Ordering::Release);
                }
            }
            compiler_fence(Ordering::SeqCst);
        }
        _ => {}
    }
}
