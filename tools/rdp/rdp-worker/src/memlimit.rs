//! Memory limit of the process. The IronRDP libraries assemble fragments of static and dynamic
//! channels without an upper bound, so a malicious server could grow the process's memory at will.
//! The global allocator counts the current sum of allocated bytes: once the hard threshold is
//! exceeded an allocation returns null (the process ends through the standard allocation error
//! path), and the soft threshold is checked by the main loop (`check_soft`), to end the session
//! with a readable error. It, `h264::mf` and `webauthn_win` (Windows) are the only modules
//! with `unsafe` (`GlobalAlloc` requires it), the rest of the process denies `unsafe_code`. Memory
//! allocated by GStreamer and Media Foundation goes through their own allocators and is not counted
//! here.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Hard threshold: above it an allocation fails.
pub const HARD_LIMIT: usize = 2 << 30;
/// Soft threshold: above it the main loop ends the session with an error. A buffer assembled from
/// fragments grows by doubling, so from a size just under the soft threshold it jumps to twice
/// that; this must fit under the hard threshold together with the rest of the process's memory
/// (`HEADROOM`), otherwise the process would end with an allocation error before the loop manages
/// to report a readable error.
pub const SOFT_LIMIT: usize = 896 << 20;
/// Margin for the rest of the process's memory when the biggest buffer doubles.
const HEADROOM: usize = 256 << 20;
const _: () = assert!(2 * SOFT_LIMIT + HEADROOM <= HARD_LIMIT);

/// Whether `request` bytes can be added to the current sum `current` without exceeding `limit`.
pub fn admit(current: usize, request: usize, limit: usize) -> bool {
    current.checked_add(request).is_some_and(|t| t <= limit)
}

/// An allocator counting bytes on top of the allocator `A`.
pub struct Counting<A> {
    inner: A,
    used: AtomicUsize,
    limit: usize,
}

impl<A> Counting<A> {
    pub const fn new(inner: A, limit: usize) -> Self {
        Self {
            inner,
            used: AtomicUsize::new(0),
            limit,
        }
    }

    /// Current sum of allocated bytes.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Reserves `n` bytes in the counter; false when that would exceed the hard threshold.
    fn reserve(&self, n: usize) -> bool {
        // A `compare_exchange` loop instead of `fetch_update`: works on every compiler version
        // (`fetch_update` is deprecated since Rust 1.100, and older ones lack its successor).
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            if !admit(current, n, self.limit) {
                return false;
            }
            match self.used.compare_exchange_weak(
                current,
                current + n,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(seen) => current = seen,
            }
        }
    }

    fn release(&self, n: usize) {
        self.used.fetch_sub(n, Ordering::Relaxed);
    }
}

// SAFETY: every method delegates to `A` with an unchanged layout, and the counter does not affect
// the validity of the returned blocks; on refusal null is returned, which `GlobalAlloc` allows.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Counting<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !self.reserve(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: `layout` comes from the caller and meets the contract of `GlobalAlloc::alloc`.
        let p = unsafe { self.inner.alloc(layout) };
        if p.is_null() {
            self.release(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if !self.reserve(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: `layout` comes from the caller and meets the contract of `alloc_zeroed`.
        let p = unsafe { self.inner.alloc_zeroed(layout) };
        if p.is_null() {
            self.release(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` and `layout` come from an earlier allocation of this allocator (the
        // `dealloc` contract).
        unsafe { self.inner.dealloc(ptr, layout) };
        self.release(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let old = layout.size();
        if new_size > old && !self.reserve(new_size - old) {
            return std::ptr::null_mut();
        }
        // SAFETY: `ptr` and `layout` come from this allocator, and `new_size` meets the `realloc`
        // contract.
        let p = unsafe { self.inner.realloc(ptr, layout, new_size) };
        if p.is_null() {
            // The old block stays valid, so we roll back only the reservation of the extra bytes.
            if new_size > old {
                self.release(new_size - old);
            }
        } else if new_size < old {
            self.release(old - new_size);
        }
        p
    }
}

#[global_allocator]
static ALLOC: Counting<System> = Counting::new(System, HARD_LIMIT);

/// Error when the process exceeded the soft memory threshold (checked in the main loop).
pub fn check_soft() -> anyhow::Result<()> {
    soft_check(ALLOC.used(), SOFT_LIMIT)
}

fn soft_check(used: usize, soft: usize) -> anyhow::Result<()> {
    if used > soft {
        anyhow::bail!(
            "{}",
            lang::tr!(
                "the RDP process used too much memory ({} MiB), session ended: the server sends too much data",
                "proces RDP zużył za dużo pamięci ({} MiB), sesja zakończona: serwer przysyła nadmiar danych",
                used >> 20
            )
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admit_decides_on_sum_and_limit() {
        assert!(admit(0, 100, 100));
        assert!(!admit(1, 100, 100));
        assert!(admit(40, 60, 100));
        assert!(!admit(usize::MAX, 1, usize::MAX));
        assert!(!admit(10, usize::MAX, usize::MAX));
    }

    #[test]
    fn soft_threshold_is_below_hard_and_reports_the_cause() {
        const { assert!(SOFT_LIMIT < HARD_LIMIT) };
        assert!(soft_check(SOFT_LIMIT, SOFT_LIMIT).is_ok());
        let e = soft_check(SOFT_LIMIT + 1, SOFT_LIMIT).unwrap_err();
        assert!(e.to_string().contains("too much memory"));
    }

    /// A buffer growing by doubling (like a `Vec` assembled from channel fragments) always hits the
    /// soft threshold before the next doubling exceeds the hard threshold, regardless of the
    /// fragment size. Between doublings the main loop gets back to `check_soft`.
    #[test]
    fn doubling_buffer_hits_soft_limit_before_hard() {
        for chunk in [1usize, 100, 1024, 1200, 1592, 2048, 4096, 65000, 1 << 20] {
            let other = HEADROOM;
            let mut cap = chunk;
            loop {
                if soft_check(other + cap, SOFT_LIMIT).is_err() {
                    break;
                }
                let next = cap * 2;
                // `realloc` reserves only the growth in the counter, so the new capacity counts.
                assert!(
                    admit(other + cap, next - cap, HARD_LIMIT),
                    "fragment {chunk} B: doubling from {cap} B exceeds the hard threshold before the soft one"
                );
                cap = next;
            }
        }
    }

    #[test]
    fn counter_tracks_alloc_zeroed_realloc_and_dealloc() {
        let a = Counting::new(System, 1000);
        let l = |n| Layout::from_size_align(n, 8).unwrap();
        // SAFETY: the layouts are valid, and every pointer is freed with a layout of the current
        // size.
        unsafe {
            let p = a.alloc(l(100));
            assert!(!p.is_null());
            assert_eq!(a.used(), 100);
            let p = a.realloc(p, l(100), 400);
            assert!(!p.is_null());
            assert_eq!(a.used(), 400);
            let p = a.realloc(p, l(400), 50);
            assert!(!p.is_null());
            assert_eq!(a.used(), 50);
            let z = a.alloc_zeroed(l(200));
            assert!(!z.is_null());
            assert_eq!(*z, 0);
            assert_eq!(a.used(), 250);
            a.dealloc(p, l(50));
            a.dealloc(z, l(200));
        }
        assert_eq!(a.used(), 0);
    }

    #[test]
    fn hard_limit_returns_null_without_changing_counter() {
        let a = Counting::new(System, 1000);
        let l = |n| Layout::from_size_align(n, 8).unwrap();
        // SAFETY: the layouts are valid; failed calls return no memory to free.
        unsafe {
            let p = a.alloc(l(600));
            assert!(!p.is_null());
            assert!(a.alloc(l(500)).is_null());
            assert!(a.alloc_zeroed(l(500)).is_null());
            assert!(a.realloc(p, l(600), 1001).is_null());
            assert_eq!(a.used(), 600);
            a.dealloc(p, l(600));
        }
        assert_eq!(a.used(), 0);
    }
}
