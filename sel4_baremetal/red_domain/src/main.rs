//! Bare-Metal seL4 Microkit RED Protection Domain (User / Plaintext)
//! =================================================================
//! Executes with `#![no_std]` and `#![no_main]`.
//! Zero dynamic allocations, zero heap, zero operating system dependencies.
//!
//! Communicates with the CRYPTO domain via seL4 Microkit shared-memory ring
//! buffer at virtual address `0x10000000` and notification channel 1.
//!
//! Architectural Invariant:
//! Zero networking hardware drivers or sockets exist in this domain.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, AtomicU32, Ordering};

/// seL4 Microkit Shared Memory Ring Base Address (from system.xml)
pub const RED_CRYPTO_RING_VADDR: usize = 0x10000000;
pub const RING_CAPACITY: usize = 0x10000; // 64 KiB
pub const RING_MAGIC: u32 = 0x5354_5231;
pub const CHANNEL_CRYPTO: usize = 1;

#[repr(C)]
struct RingHeader {
    magic: AtomicU32,
    head: AtomicU32,
    tail: AtomicU32,
    capacity: AtomicU32,
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // Fail-closed halt on any unrecoverable fault
    loop {
        core::hint::spin_loop();
    }
}

/// seL4 Microkit initialization hook called by Microkit runtime on domain startup.
#[no_mangle]
pub extern "C" fn init() {
    // Initialize control block on shared memory ring page
    let hdr = RED_CRYPTO_RING_VADDR as *const RingHeader;
    unsafe {
        (*hdr).head.store(0, Ordering::Release);
        (*hdr).tail.store(0, Ordering::Release);
        (*hdr).capacity.store((RING_CAPACITY / 2) as u32, Ordering::Release);
        (*hdr).magic.store(RING_MAGIC, Ordering::Release);
    }
    compiler_fence(Ordering::SeqCst);
}

/// seL4 Microkit notification hook called when channel 1 receives an event.
#[no_mangle]
pub extern "C" fn notified(channel: usize) {
    if channel != CHANNEL_CRYPTO {
        return;
    }
    let rx_hdr = (RED_CRYPTO_RING_VADDR + (RING_CAPACITY / 2)) as *const RingHeader;
    unsafe {
        if (*rx_hdr).magic.load(Ordering::Acquire) == RING_MAGIC {
            let head = (*rx_hdr).head.load(Ordering::Acquire);
            (*rx_hdr).tail.store(head, Ordering::Release);
        }
    }
    compiler_fence(Ordering::SeqCst);
}
