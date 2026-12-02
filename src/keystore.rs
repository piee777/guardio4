//! # Keystore memory-safety invariants
//!
//! `ShieldedKeyStore` exclusively owns the mapping(s) referenced by the raw
//! pointers in `KeyStoreInner`. `inner` and all pointer/length values are fixed
//! at construction; there are no setters and no raw pointer is exposed to
//! callers. Pointer-valued accessors (`payload_address`, `base_address`,
//! `page_size`) only copy integers and never dereference.
//!
//! Every dereference of a stored pointer goes through `lift()`, which holds
//! `access_lock` for as long as the resulting `KeyStoreGuard` exists. The guard
//! is lifetime-bound to `&self` and is not `Send`, so it cannot escape the
//! locking thread. `emergency_zeroize()` uses the same path. `Drop` can only run
//! after all references are gone, zeroizes through the same lock, and then
//! deallocates/unmaps the mapping exactly once. Consequently `Send` (moving the
//! whole owner) and `Sync` (sharing `&self`) cannot race a dereference against
//! zeroization or deallocation.

use std::sync::Mutex;
#[cfg(all(target_os = "linux", feature = "secretmem"))]
use std::sync::atomic::AtomicBool;
#[cfg(all(target_os = "linux", feature = "secretmem"))]
use std::sync::atomic::Ordering;
use zeroize::Zeroize;

use crate::crypto::{KEY_SIZE, NONCE_SIZE, ReconstructedKey, secure_zero};
use crate::error::SecurityError;
use crate::platform::{
    LockPolicy, PageProtection, allocate_guarded_pages, deallocate_guarded_pages,
    get_system_page_size, lock_and_mask_memory, set_page_protection, unlock_memory,
};

/// Test hook to simulate unavailability of `memfd_secret` syscall for fallback testing.
#[cfg(all(target_os = "linux", feature = "secretmem"))]
#[doc(hidden)]
pub static TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE: AtomicBool = AtomicBool::new(false);

/// Active keystore backend identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStoreBackend {
    /// Linux anonymous mmap with permanent PROT_NONE guard pages and transient mprotect lifting.
    MmapProtNone,
    /// Linux memfd_secret(2) mapping unmapped from the kernel direct map (requires secretmem feature).
    SecretMem,
}

enum KeyStoreInner {
    MmapGuarded {
        base_ptr: *mut u8,
        payload_ptr: *mut u8,
        page_size: usize,
        total_len: usize,
    },
    #[cfg(all(target_os = "linux", feature = "secretmem"))]
    SecretMem { ptr: *mut u8, len: usize },
}

/// Hardware-level shielded memory storage managing cryptographic split keys.
///
/// Supports automatic backend selection:
/// - If `--features secretmem` is enabled and supported by the kernel, uses `memfd_secret(2)`
///   (invisible to kernel direct map and `/proc/<pid>/mem`).
/// - Otherwise, falls back to standard page-aligned `mmap` with `PROT_NONE` guard pages.
/// - In `LockPolicy::RequireSecretMem` mode, container creation fails immediately if `memfd_secret` is unavailable.
pub struct ShieldedKeyStore {
    inner: KeyStoreInner,
    access_lock: Mutex<()>,
}

// SAFETY: The raw pointers in `KeyStoreInner` point to mappings owned
// exclusively by this `ShieldedKeyStore`. They are immutable after construction,
// never exposed, and are dereferenced only through `lift()`, whose
// `access_lock` guard is held for the entire lifetime of the returned
// `KeyStoreGuard`. Moving the owner between threads cannot leave a guard or
// borrow behind, so there is no cross-thread aliasing or use-after-free.
unsafe impl Send for ShieldedKeyStore {}

// SAFETY: Shared references can only call the methods audited in the module
// invariant note. Methods that merely copy pointer values never dereference
// them; every dereference is serialized by `access_lock`. The guard returned
// by `lift()` borrows `self` and contains a `MutexGuard`, so it cannot be sent
// to another thread. `Drop` needs exclusive ownership and therefore cannot run
// concurrently with any shared-reference method.
unsafe impl Sync for ShieldedKeyStore {}

/// Signal-based pre-faulting of `memfd_secret` mappings.
///
/// Secretmem pages are allocated lazily. When the `RLIMIT_MEMLOCK` budget (or the
/// kernel secretmem pool) is exhausted, the first page touch raises `SIGBUS`
/// instead of returning an errno. This module converts that signal into an
/// ordinary `Err` so the caller can fall back to `mmap + PROT_NONE`, or fail
/// closed under `LockPolicy::RequireSecretMem`.
///
/// Soundness invariants (all of them must be preserved):
/// 1. Jump state is per-thread, never a process-global pointer. The handler
///    only longjmps when the faulting thread has active state *and* `si_addr`
///    lies inside the mapping being prefaulted. Other faults are chained to
///    the previously installed handler.
/// 2. `siglongjmp` never skips a Rust destructor: the touched pages are written
///    in a leaf `extern "C"` function holding only `Copy` locals, and the jump
///    target lives in a frame whose only locals are `Copy`.
/// 3. The process-wide handler installation window is serialized by
///    `HANDLER_LOCK`, which is acquired outside the setjmp/longjmp region, and
///    the previous disposition is published before our handler is installed so
///    there is never a window where the handler is live but the disposition it
///    chains to is stale.
#[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "secretmem"))]
mod prefault {
    use std::cell::Cell;
    use std::ffi::{c_int, c_void};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

    use crate::error::SecurityError;
    use crate::platform::get_system_page_size;

    // const-init so the signal handler never triggers lazy TLS initialization.
    thread_local! {
        static JMP_PTR: Cell<usize> = const { Cell::new(0) };
        static FAULT_RANGE: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
        static JMP_BUF: std::cell::UnsafeCell<[libc::c_long; 32]> =
            const { std::cell::UnsafeCell::new([0; 32]) };
    }

    // Serializes the process-wide SIGBUS handler installation window.
    static HANDLER_LOCK: Mutex<()> = Mutex::new(());

    // Previous process-wide SIGBUS disposition, used to chain unrelated faults.
    static OLD_HANDLER: AtomicUsize = AtomicUsize::new(libc::SIG_DFL);
    static OLD_FLAGS: AtomicI32 = AtomicI32::new(0);

    unsafe extern "C" {
        fn __sigsetjmp(env: *mut c_void, savemask: c_int) -> c_int;
        fn siglongjmp(env: *const c_void, val: c_int) -> !;
    }

    /// Chains a SIGBUS that does not belong to the active pre-fault to the
    /// handler that was installed before ours. Works in practice on tested glibc/x86_64,
    /// with the caveats in docs/SIGNAL_HANDLER_AUDIT.md; no allocation or locking happens here.
    extern "C" fn chain_previous(
        sig: libc::c_int,
        info: *mut libc::siginfo_t,
        ucontext: *mut c_void,
    ) {
        // Acquire loads, paired with the Release stores in `prefault`: the
        // handler must never observe a disposition that was published after it
        // was installed. Both values are published before `sigaction` installs
        // this handler, so either load sees the pre-install snapshot.
        let old = OLD_HANDLER.load(Ordering::Acquire);
        let flags = OLD_FLAGS.load(Ordering::Acquire);
        unsafe {
            if old == libc::SIG_DFL {
                // Restore the default disposition and return: the faulting
                // instruction re-executes and takes the default action.
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = libc::SIG_DFL;
                sa.sa_flags = 0;
                libc::sigemptyset(&mut sa.sa_mask);
                let _ = libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
            } else if old != libc::SIG_IGN {
                if flags & libc::SA_SIGINFO != 0 {
                    let handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut c_void) =
                        std::mem::transmute(old);
                    handler(sig, info, ucontext);
                } else {
                    let handler: extern "C" fn(libc::c_int) = std::mem::transmute(old);
                    handler(sig);
                }
            }
        }
    }

    extern "C" fn sigbus_handler(
        sig: libc::c_int,
        info: *mut libc::siginfo_t,
        ucontext: *mut c_void,
    ) {
        let jmp = JMP_PTR.with(|c| c.get());
        let (lo, hi) = FAULT_RANGE.with(|c| c.get());
        let addr = if info.is_null() {
            0
        } else {
            unsafe { (*info).si_addr() as usize }
        };
        if jmp == 0 || lo == 0 || addr < lo || addr >= hi {
            chain_previous(sig, info, ucontext);
            return;
        }
        unsafe { siglongjmp(jmp as *const c_void, 1) }
    }

    /// Leaf function: only `Copy` locals exist between setjmp and longjmp.
    extern "C" fn touch_pages(ptr: *mut u8, len: usize, step: usize) {
        let mut offset = 0usize;
        while offset < len {
            unsafe { std::ptr::write_volatile(ptr.add(offset), 0u8) };
            offset = offset.wrapping_add(step);
        }
    }

    /// Jump target. All locals here are `Copy`; no `Drop` value is alive when
    /// `siglongjmp` returns a second time from `__sigsetjmp`.
    unsafe fn setjmp_and_touch(ptr: *mut u8, len: usize, jmp_buf: *mut c_void) -> bool {
        let step = get_system_page_size();
        if unsafe { __sigsetjmp(jmp_buf, 1) } == 0 {
            touch_pages(ptr, len, step);
            false
        } else {
            true
        }
    }

    pub(super) fn prefault(ptr: *mut u8, len: usize) -> Result<(), SecurityError> {
        // Cheap early rejection when the soft limit is obviously too small.
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        unsafe {
            if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rlim) == 0
                && rlim.rlim_cur != libc::RLIM_INFINITY
                && rlim.rlim_cur < len as libc::rlim_t
            {
                return Err(SecurityError::MemoryAllocationFailure(format!(
                    "RLIMIT_MEMLOCK limit ({} bytes) is insufficient for memfd_secret allocation ({} bytes)",
                    rlim.rlim_cur, len
                )));
            }
        }

        // The lock is acquired outside the jump region so its guard is never
        // skipped by siglongjmp.
        let _lock = HANDLER_LOCK.lock().unwrap_or_else(|p| p.into_inner());

        prefault_locked(ptr, len)
    }

    /// Body of [`prefault`] with [`HANDLER_LOCK`] already held. Split out so
    /// the restore-path test can drive two sequential calls while excluding any
    /// concurrent prefault from observing or disturbing the sentinel handler.
    fn prefault_locked(ptr: *mut u8, len: usize) -> Result<(), SecurityError> {
        // Force TLS initialization before the handler can observe it.
        JMP_PTR.with(|_| ());
        FAULT_RANGE.with(|_| ());
        JMP_BUF.with(|_| ());

        let failed = unsafe {
            let jmp_buf = JMP_BUF.with(|cell| cell.get() as *mut c_void);
            JMP_PTR.with(|c| c.set(jmp_buf as usize));
            FAULT_RANGE.with(|c| c.set((ptr as usize, ptr as usize + len)));

            // Snapshot the currently published chain target. It is restored
            // once our handler has been uninstalled so repeated prefault calls
            // are observationally pure (see the restore path below).
            let prev_old_handler = OLD_HANDLER.load(Ordering::Acquire);
            let prev_old_flags = OLD_FLAGS.load(Ordering::Acquire);

            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = sigbus_handler as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = libc::SA_SIGINFO;

            // Read the disposition we are about to replace and publish it
            // *before* installing our handler. `sigaction` reports the previous
            // disposition only as a side effect of installation, so installing
            // first would leave a window in which our handler is already live
            // while `OLD_HANDLER`/`OLD_FLAGS` still hold a previous prefault's
            // values. An unrelated SIGBUS on another thread in that window would
            // be chained to the wrong disposition (or to `SIG_DFL`, silently
            // overriding a real host handler). Publishing first makes the
            // half-installed state impossible: whenever our handler can run,
            // the previous disposition it chains to is already visible.
            let mut old_sa: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGBUS, std::ptr::null(), &mut old_sa) != 0 {
                JMP_PTR.with(|c| c.set(0));
                FAULT_RANGE.with(|c| c.set((0, 0)));
                return Err(SecurityError::MemoryAllocationFailure(
                    "Failed to read current SIGBUS disposition for memfd_secret pre-fault".into(),
                ));
            }
            OLD_HANDLER.store(old_sa.sa_sigaction, Ordering::Release);
            OLD_FLAGS.store(old_sa.sa_flags, Ordering::Release);

            if libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut()) != 0 {
                // The live disposition was never changed by us, so put the
                // published chain target back exactly as we found it.
                OLD_HANDLER.store(prev_old_handler, Ordering::Release);
                OLD_FLAGS.store(prev_old_flags, Ordering::Release);
                JMP_PTR.with(|c| c.set(0));
                FAULT_RANGE.with(|c| c.set((0, 0)));
                return Err(SecurityError::MemoryAllocationFailure(
                    "Failed to install SIGBUS handler for memfd_secret pre-fault".into(),
                ));
            }

            let failed = setjmp_and_touch(ptr, len, jmp_buf);

            // Restore live disposition first: after this call no new fault is
            // routed to our handler. Only then is it safe to restore the
            // published chain target.
            let restored = libc::sigaction(libc::SIGBUS, &old_sa, std::ptr::null_mut()) == 0;
            JMP_PTR.with(|c| c.set(0));
            FAULT_RANGE.with(|c| c.set((0, 0)));

            if !restored {
                // Our handler is still installed. Resetting OLD_* here would
                // recreate the half-installed state (live handler, stale chain
                // target), so keep the correct target and fail closed.
                return Err(SecurityError::MemoryAllocationFailure(
                    "Failed to restore previous SIGBUS disposition after memfd_secret pre-fault"
                        .into(),
                ));
            }

            OLD_HANDLER.store(prev_old_handler, Ordering::Release);
            OLD_FLAGS.store(prev_old_flags, Ordering::Release);
            failed
        };

        if failed {
            Err(SecurityError::MemoryAllocationFailure(
                "Page fault on memfd_secret triggered SIGBUS (RLIMIT_MEMLOCK exhausted or kernel secretmem unavailable)".into(),
            ))
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        extern "C" fn sentinel_sigbus_handler(
            _sig: libc::c_int,
            _info: *mut libc::siginfo_t,
            _ctx: *mut c_void,
        ) {
        }

        fn read_sigbus_disposition() -> libc::sigaction {
            let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::sigaction(libc::SIGBUS, std::ptr::null(), &mut sa) };
            assert_eq!(
                rc,
                0,
                "sigaction(SIGBUS, NULL, &sa) failed: {}",
                std::io::Error::last_os_error()
            );
            sa
        }

        /// Installs a distinct sentinel handler so the assertions can tell a
        /// restored disposition apart from the static's initial `SIG_DFL`.
        fn install_sentinel() -> libc::sigaction {
            let mut sentinel: libc::sigaction = unsafe { std::mem::zeroed() };
            sentinel.sa_sigaction = sentinel_sigbus_handler as *const () as usize;
            sentinel.sa_flags = libc::SA_SIGINFO;
            unsafe { libc::sigemptyset(&mut sentinel.sa_mask) };

            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::sigaction(libc::SIGBUS, &sentinel, &mut previous) };
            assert_eq!(
                rc,
                0,
                "installing sentinel SIGBUS handler failed: {}",
                std::io::Error::last_os_error()
            );
            previous
        }

        /// A normal anonymous page is enough: the test validates handler
        /// install/restore bookkeeping, not the secretmem fault path.
        #[test]
        fn prefault_twice_restores_live_disposition_and_chain_state() {
            let len = crate::platform::get_system_page_size();
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(
                ptr,
                libc::MAP_FAILED,
                "mmap failed: {}",
                std::io::Error::last_os_error()
            );

            // Hold the same lock `prefault` uses so no concurrent library
            // prefault can install/restore the handler between our assertions.
            let _lock = HANDLER_LOCK.lock().unwrap_or_else(|p| p.into_inner());

            let process_original = install_sentinel();
            // Snapshot immediately before the first prefault call. The live
            // disposition is the sentinel, while OLD_* still holds whatever the
            // static started with, so the two are distinguishable.
            let expected_live = read_sigbus_disposition();
            let expected_old = OLD_HANDLER.load(Ordering::Acquire);
            let expected_flags = OLD_FLAGS.load(Ordering::Acquire);
            assert_ne!(
                expected_live.sa_sigaction, expected_old,
                "test setup must distinguish the live disposition from OLD_HANDLER"
            );

            for call in 0..2 {
                prefault_locked(ptr as *mut u8, len).expect("prefault should succeed");

                let after = read_sigbus_disposition();
                assert_eq!(
                    after.sa_sigaction, expected_live.sa_sigaction,
                    "live SIGBUS handler not restored after prefault call {call}"
                );
                assert_eq!(
                    after.sa_flags, expected_live.sa_flags,
                    "live SIGBUS flags not restored after prefault call {call}"
                );
                assert_eq!(
                    OLD_HANDLER.load(Ordering::Acquire),
                    expected_old,
                    "OLD_HANDLER leaked after prefault call {call}"
                );
                assert_eq!(
                    OLD_FLAGS.load(Ordering::Acquire),
                    expected_flags,
                    "OLD_FLAGS leaked after prefault call {call}"
                );
            }

            unsafe { libc::sigaction(libc::SIGBUS, &process_original, std::ptr::null_mut()) };
            let rc = unsafe { libc::munmap(ptr, len) };
            assert_eq!(rc, 0, "munmap failed: {}", std::io::Error::last_os_error());
        }

        static PROBE_CHAINED: AtomicUsize = AtomicUsize::new(0);
        static PROBE_DIRECT: AtomicUsize = AtomicUsize::new(0);
        static PROBE_PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);
        static PROBE_LO: AtomicUsize = AtomicUsize::new(0);
        static PROBE_HI: AtomicUsize = AtomicUsize::new(0);

        struct SigbusDispositionGuard(libc::sigaction);

        impl Drop for SigbusDispositionGuard {
            fn drop(&mut self) {
                unsafe { libc::sigaction(libc::SIGBUS, &self.0, std::ptr::null_mut()) };
            }
        }

        /// Previous handler used by the chaining test. When invoked it records
        /// whether the library's handler was still installed (i.e. we were
        /// reached through `chain_previous`) or the kernel delivered the fault
        /// to us directly (the install window had already closed).
        ///
        /// It then replaces the faulting page with an anonymous page so the
        /// faulting instruction can be retried and the thread survives.
        extern "C" fn chaining_probe_handler(
            _sig: libc::c_int,
            info: *mut libc::siginfo_t,
            _ctx: *mut c_void,
        ) {
            let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
            unsafe { libc::sigaction(libc::SIGBUS, std::ptr::null(), &mut current) };
            if current.sa_sigaction == sigbus_handler as *const () as usize {
                PROBE_CHAINED.fetch_add(1, Ordering::SeqCst);
            } else {
                PROBE_DIRECT.fetch_add(1, Ordering::SeqCst);
            }

            if info.is_null() {
                return;
            }
            let addr = unsafe { (*info).si_addr() as usize };
            let lo = PROBE_LO.load(Ordering::SeqCst);
            let hi = PROBE_HI.load(Ordering::SeqCst);
            if addr >= lo && addr < hi {
                let page = PROBE_PAGE_SIZE.load(Ordering::SeqCst);
                let base = addr & !(page - 1);
                unsafe {
                    libc::mmap(
                        base as *mut c_void,
                        page,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                        -1,
                        0,
                    );
                }
            }
        }

        /// Regression for the half-installed window: while `prefault` has its
        /// SIGBUS handler installed, an unrelated SIGBUS on another thread must
        /// be chained to the handler that was live before `prefault`, never to
        /// `SIG_DFL` or a previous call's stale target.
        #[test]
        fn unrelated_sigbus_is_chained_to_previous_handler_during_prefault() {
            use std::time::{Duration, Instant};

            let page = crate::platform::get_system_page_size();
            PROBE_PAGE_SIZE.store(page, Ordering::SeqCst);
            PROBE_CHAINED.store(0, Ordering::SeqCst);
            PROBE_DIRECT.store(0, Ordering::SeqCst);

            // A zero-length memfd mapping raises SIGBUS on access.
            let name = std::ffi::CString::new("guardio4-sigbus-chain").unwrap();
            let fd = unsafe { libc::memfd_create(name.as_ptr(), 0) };
            assert!(
                fd >= 0,
                "memfd_create failed: {}",
                std::io::Error::last_os_error()
            );
            let trigger_len = 64 * page;
            let trigger = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    trigger_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            assert_ne!(
                trigger,
                libc::MAP_FAILED,
                "trigger mmap failed: {}",
                std::io::Error::last_os_error()
            );
            PROBE_LO.store(trigger as usize, Ordering::SeqCst);
            PROBE_HI.store(trigger as usize + trigger_len, Ordering::SeqCst);

            // A long-running prefault keeps the handler installed long enough
            // for the other thread to observe and use the window.
            let scratch_len = 16 * 1024 * 1024;
            let scratch = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    scratch_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(
                scratch,
                libc::MAP_FAILED,
                "scratch mmap failed: {}",
                std::io::Error::last_os_error()
            );

            let _lock = HANDLER_LOCK.lock().unwrap_or_else(|p| p.into_inner());

            let mut probe: libc::sigaction = unsafe { std::mem::zeroed() };
            probe.sa_sigaction = chaining_probe_handler as *const () as usize;
            probe.sa_flags = libc::SA_SIGINFO;
            unsafe { libc::sigemptyset(&mut probe.sa_mask) };
            let mut process_original: libc::sigaction = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::sigaction(libc::SIGBUS, &probe, &mut process_original) };
            assert_eq!(
                rc,
                0,
                "installing probe SIGBUS handler failed: {}",
                std::io::Error::last_os_error()
            );
            let _restore = SigbusDispositionGuard(process_original);

            let trigger_addr = trigger as usize;
            let library_handler = sigbus_handler as *const () as usize;
            let faulters = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(10);
                let mut page_index = 0usize;
                while PROBE_CHAINED.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                    let current = read_sigbus_disposition();
                    if current.sa_sigaction == library_handler {
                        let addr = trigger_addr + (page_index % 64) * page;
                        page_index += 1;
                        unsafe { std::ptr::read_volatile(addr as *const u8) };
                    } else {
                        std::thread::yield_now();
                    }
                }
            });

            let deadline = Instant::now() + Duration::from_secs(10);
            while PROBE_CHAINED.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
                prefault_locked(scratch as *mut u8, scratch_len).expect("prefault should succeed");
            }
            faulters.join().unwrap();

            let chained = PROBE_CHAINED.load(Ordering::SeqCst);
            let direct = PROBE_DIRECT.load(Ordering::SeqCst);

            unsafe {
                libc::munmap(scratch, scratch_len);
                libc::munmap(trigger, trigger_len);
                libc::close(fd);
            }

            assert!(
                chained > 0,
                "unrelated SIGBUS was not chained to the previous handler \
                 (chained={chained}, direct={direct})"
            );
        }
    }
}

impl ShieldedKeyStore {
    /// Total storage size inside the payload page for key shares and nonce:
    /// Share A (32 bytes) + Share B (32 bytes) + Nonce (12 bytes = 96 bits) = 76 bytes.
    pub const PAYLOAD_DATA_LEN: usize = KEY_SIZE + KEY_SIZE + NONCE_SIZE;

    /// Constructs a new shielded keystore with automatic backend selection.
    pub fn new(
        key_share_a: &[u8; KEY_SIZE],
        key_share_b: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        lock_policy: LockPolicy,
    ) -> Result<Self, SecurityError> {
        let page_size = get_system_page_size();

        #[cfg(target_os = "linux")]
        {
            #[cfg(feature = "secretmem")]
            {
                let simulate_unavailable =
                    TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE.load(Ordering::Acquire);
                if !simulate_unavailable {
                    match Self::try_allocate_secretmem(key_share_a, key_share_b, nonce, page_size) {
                        Ok(inner) => {
                            return Ok(Self {
                                inner,
                                access_lock: Mutex::new(()),
                            });
                        }
                        Err(e) => {
                            if lock_policy == LockPolicy::RequireSecretMem {
                                return Err(SecurityError::MemoryAllocationFailure(format!(
                                    "LockPolicy::RequireSecretMem specified but memfd_secret allocation failed: {}",
                                    e
                                )));
                            }
                            eprintln!(
                                "[!] Warning: memfd_secret allocation failed ({}), falling back to mmap+PROT_NONE backend.",
                                e
                            );
                        }
                    }
                } else if lock_policy == LockPolicy::RequireSecretMem {
                    return Err(SecurityError::MemoryAllocationFailure(
                        "LockPolicy::RequireSecretMem specified but memfd_secret is simulated unavailable"
                            .into(),
                    ));
                }
            }

            #[cfg(not(feature = "secretmem"))]
            {
                if lock_policy == LockPolicy::RequireSecretMem {
                    return Err(SecurityError::UnsupportedPlatform(
                        "LockPolicy::RequireSecretMem specified but `secretmem` cargo feature is not compiled in"
                            .into(),
                    ));
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        {
            if lock_policy == LockPolicy::RequireSecretMem {
                return Err(SecurityError::UnsupportedPlatform(
                    "memfd_secret is only available on Linux".into(),
                ));
            }
        }

        // Default Fallback: mmap + PROT_NONE Guard Pages
        Self::allocate_mmap_guarded(key_share_a, key_share_b, nonce, page_size, lock_policy)
    }

    #[cfg(all(target_os = "linux", feature = "secretmem"))]
    fn try_allocate_secretmem(
        key_share_a: &[u8; KEY_SIZE],
        key_share_b: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        page_size: usize,
    ) -> Result<KeyStoreInner, SecurityError> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        const SYS_MEMFD_SECRET: libc::c_long = 447;

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        unsafe {
            let fd = libc::syscall(SYS_MEMFD_SECRET, 0) as i32;
            if fd < 0 {
                return Err(SecurityError::MemoryAllocationFailure(format!(
                    "memfd_secret syscall failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            if libc::ftruncate(fd, page_size as libc::off_t) < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(SecurityError::MemoryAllocationFailure(format!(
                    "ftruncate on memfd_secret failed: {}",
                    err
                )));
            }

            let ptr = libc::mmap(
                std::ptr::null_mut(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            libc::close(fd);

            if ptr == libc::MAP_FAILED {
                return Err(SecurityError::MemoryAllocationFailure(format!(
                    "mmap on memfd_secret failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let p = ptr as *mut u8;

            // Pre-fault (Memory Touching) & Safe SIGBUS Error Handling (Phase 2):
            // Forcefully touch every page while catching any SIGBUS from RLIMIT_MEMLOCK exhaustion.
            if let Err(e) = Self::try_prefault_secretmem(p, page_size) {
                libc::munmap(ptr, page_size);
                return Err(e);
            }

            std::ptr::copy_nonoverlapping(key_share_a.as_ptr(), p, KEY_SIZE);
            std::ptr::copy_nonoverlapping(key_share_b.as_ptr(), p.add(KEY_SIZE), KEY_SIZE);
            std::ptr::copy_nonoverlapping(nonce.as_ptr(), p.add(KEY_SIZE + KEY_SIZE), NONCE_SIZE);

            Ok(KeyStoreInner::SecretMem {
                ptr: p,
                len: page_size,
            })
        }

        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            Err(SecurityError::UnsupportedPlatform(
                "memfd_secret is only available on x86_64 Linux".into(),
            ))
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "secretmem"))]
    fn try_prefault_secretmem(ptr: *mut u8, len: usize) -> Result<(), SecurityError> {
        prefault::prefault(ptr, len)
    }

    fn allocate_mmap_guarded(
        key_share_a: &[u8; KEY_SIZE],
        key_share_b: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        page_size: usize,
        lock_policy: LockPolicy,
    ) -> Result<Self, SecurityError> {
        let total_pages: usize = 3;
        let total_len = total_pages
            .checked_mul(page_size)
            .ok_or_else(|| SecurityError::MemoryAllocationFailure("Page size overflow".into()))?;

        let base_ptr = allocate_guarded_pages(total_len)?;
        let payload_ptr = unsafe { base_ptr.add(page_size) };

        // 1. Lift payload page to PROT_READ | PROT_WRITE first so it can be mlock'd and populated
        if let Err(e) = set_page_protection(payload_ptr, page_size, PageProtection::ReadWrite) {
            let _ = deallocate_guarded_pages(base_ptr, total_len);
            return Err(e);
        }

        // 2. Pin payload page in physical RAM (disables swapping and core dumps)
        if let Err(e) = lock_and_mask_memory(payload_ptr, page_size, lock_policy) {
            let _ = deallocate_guarded_pages(base_ptr, total_len);
            return Err(e);
        }

        // Write initial key shares and nonce
        unsafe {
            std::ptr::copy_nonoverlapping(key_share_a.as_ptr(), payload_ptr, KEY_SIZE);
            std::ptr::copy_nonoverlapping(
                key_share_b.as_ptr(),
                payload_ptr.add(KEY_SIZE),
                KEY_SIZE,
            );
            std::ptr::copy_nonoverlapping(
                nonce.as_ptr(),
                payload_ptr.add(KEY_SIZE + KEY_SIZE),
                NONCE_SIZE,
            );
        }

        // Re-seal payload page to PROT_NONE immediately
        if let Err(e) = set_page_protection(payload_ptr, page_size, PageProtection::NoAccess) {
            unlock_memory(payload_ptr, page_size);
            let _ = deallocate_guarded_pages(base_ptr, total_len);
            return Err(e);
        }

        Ok(Self {
            inner: KeyStoreInner::MmapGuarded {
                base_ptr,
                payload_ptr,
                page_size,
                total_len,
            },
            access_lock: Mutex::new(()),
        })
    }

    /// Returns the active backend variant of this keystore.
    pub fn backend(&self) -> KeyStoreBackend {
        match &self.inner {
            KeyStoreInner::MmapGuarded { .. } => KeyStoreBackend::MmapProtNone,
            #[cfg(all(target_os = "linux", feature = "secretmem"))]
            KeyStoreInner::SecretMem { .. } => KeyStoreBackend::SecretMem,
        }
    }

    /// Transient Scoped Unprotect: Grants read/write access to key memory.
    pub fn lift(&self) -> Result<KeyStoreGuard<'_>, SecurityError> {
        let lock_guard = match self.access_lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        match &self.inner {
            KeyStoreInner::MmapGuarded {
                payload_ptr,
                page_size,
                ..
            } => {
                set_page_protection(*payload_ptr, *page_size, PageProtection::ReadWrite)?;
                Ok(KeyStoreGuard {
                    payload_ptr: *payload_ptr,
                    page_size: *page_size,
                    backend: KeyStoreBackend::MmapProtNone,
                    _lock: lock_guard,
                })
            }
            #[cfg(all(target_os = "linux", feature = "secretmem"))]
            KeyStoreInner::SecretMem { ptr, len } => Ok(KeyStoreGuard {
                payload_ptr: *ptr,
                page_size: *len,
                backend: KeyStoreBackend::SecretMem,
                _lock: lock_guard,
            }),
        }
    }

    /// Emergency zeroizes the shielded key shares inside the payload page.
    pub fn emergency_zeroize(&self) {
        if let Ok(guard) = self.lift() {
            unsafe {
                let slice =
                    std::slice::from_raw_parts_mut(guard.payload_ptr, Self::PAYLOAD_DATA_LEN);
                secure_zero(slice);
            }
        }
    }

    pub fn payload_address(&self) -> usize {
        match &self.inner {
            KeyStoreInner::MmapGuarded { payload_ptr, .. } => *payload_ptr as usize,
            #[cfg(all(target_os = "linux", feature = "secretmem"))]
            KeyStoreInner::SecretMem { ptr, .. } => *ptr as usize,
        }
    }

    pub fn base_address(&self) -> usize {
        match &self.inner {
            KeyStoreInner::MmapGuarded { base_ptr, .. } => *base_ptr as usize,
            #[cfg(all(target_os = "linux", feature = "secretmem"))]
            KeyStoreInner::SecretMem { ptr, .. } => *ptr as usize,
        }
    }

    pub fn page_size(&self) -> usize {
        match &self.inner {
            KeyStoreInner::MmapGuarded { page_size, .. } => *page_size,
            #[cfg(all(target_os = "linux", feature = "secretmem"))]
            KeyStoreInner::SecretMem { len, .. } => *len,
        }
    }
}

impl Drop for ShieldedKeyStore {
    fn drop(&mut self) {
        self.emergency_zeroize();
        match &self.inner {
            KeyStoreInner::MmapGuarded {
                base_ptr,
                payload_ptr,
                page_size,
                total_len,
            } => {
                unlock_memory(*payload_ptr, *page_size);
                let _ = deallocate_guarded_pages(*base_ptr, *total_len);
            }
            #[cfg(all(target_os = "linux", feature = "secretmem"))]
            KeyStoreInner::SecretMem { ptr, len } => unsafe {
                libc::munmap(*ptr as *mut libc::c_void, *len);
            },
        }
    }
}

/// RAII Guard Page Lifter: Grants temporary read/write access to shielded key memory.
pub struct KeyStoreGuard<'a> {
    payload_ptr: *mut u8,
    page_size: usize,
    backend: KeyStoreBackend,
    _lock: std::sync::MutexGuard<'a, ()>,
}

impl<'a> KeyStoreGuard<'a> {
    /// Reads the raw split-key shares and nonce from the lifted page.
    pub fn read_shares(&self) -> ([u8; KEY_SIZE], [u8; KEY_SIZE], [u8; NONCE_SIZE]) {
        let mut key_a = [0u8; KEY_SIZE];
        let mut key_b = [0u8; KEY_SIZE];
        let mut nonce = [0u8; NONCE_SIZE];

        unsafe {
            std::ptr::copy_nonoverlapping(self.payload_ptr, key_a.as_mut_ptr(), KEY_SIZE);
            std::ptr::copy_nonoverlapping(
                self.payload_ptr.add(KEY_SIZE),
                key_b.as_mut_ptr(),
                KEY_SIZE,
            );
            std::ptr::copy_nonoverlapping(
                self.payload_ptr.add(KEY_SIZE + KEY_SIZE),
                nonce.as_mut_ptr(),
                NONCE_SIZE,
            );
        }

        (key_a, key_b, nonce)
    }

    /// Reconstructs the 256-bit key from the shares into a zeroizing `ReconstructedKey`.
    pub fn reconstruct_key(&self) -> (ReconstructedKey, [u8; NONCE_SIZE]) {
        let (mut key_a, mut key_b, nonce) = self.read_shares();
        let key = ReconstructedKey::from_shares(&key_a, &key_b);
        key_a.zeroize();
        key_b.zeroize();
        (key, nonce)
    }

    /// Writes updated split-key shares and nonce into the lifted page.
    pub fn write_shares(
        &mut self,
        key_a: &[u8; KEY_SIZE],
        key_b: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
    ) {
        unsafe {
            std::ptr::copy_nonoverlapping(key_a.as_ptr(), self.payload_ptr, KEY_SIZE);
            std::ptr::copy_nonoverlapping(key_b.as_ptr(), self.payload_ptr.add(KEY_SIZE), KEY_SIZE);
            std::ptr::copy_nonoverlapping(
                nonce.as_ptr(),
                self.payload_ptr.add(KEY_SIZE + KEY_SIZE),
                NONCE_SIZE,
            );
        }
    }

    pub fn backend(&self) -> KeyStoreBackend {
        self.backend
    }
}

impl<'a> Drop for KeyStoreGuard<'a> {
    fn drop(&mut self) {
        if self.backend == KeyStoreBackend::MmapProtNone {
            // Re-seal payload page to PROT_NONE immediately!
            if let Err(err) =
                set_page_protection(self.payload_ptr, self.page_size, PageProtection::NoAccess)
            {
                eprintln!("[FATAL] guardio4 failed to re-seal key page to PROT_NONE: {err}");
                std::process::abort();
            }
        }
    }
}

// =========================================================================
// DIRECT EXPERIMENTAL WRAPPER: SecretMemKeyStore
// =========================================================================

#[cfg(all(target_os = "linux", feature = "secretmem"))]
pub struct SecretMemKeyStore {
    store: ShieldedKeyStore,
}

#[cfg(all(target_os = "linux", feature = "secretmem"))]
impl SecretMemKeyStore {
    pub fn new(
        key_share_a: &[u8; KEY_SIZE],
        key_share_b: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        lock_policy: LockPolicy,
    ) -> Result<Self, SecurityError> {
        let store = ShieldedKeyStore::new(
            key_share_a,
            key_share_b,
            nonce,
            if lock_policy == LockPolicy::Strict {
                LockPolicy::RequireSecretMem
            } else {
                lock_policy
            },
        )?;
        Ok(Self { store })
    }

    pub fn payload_address(&self) -> usize {
        self.store.payload_address()
    }

    pub fn read_shares(&self) -> ([u8; KEY_SIZE], [u8; KEY_SIZE], [u8; NONCE_SIZE]) {
        let guard = self.store.lift().unwrap();
        guard.read_shares()
    }

    pub fn reconstruct_key(&self) -> (ReconstructedKey, [u8; NONCE_SIZE]) {
        let guard = self.store.lift().unwrap();
        guard.reconstruct_key()
    }

    pub fn write_shares(
        &self,
        key_a: &[u8; KEY_SIZE],
        key_b: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
    ) {
        let mut guard = self.store.lift().unwrap();
        guard.write_shares(key_a, key_b, nonce);
    }

    pub fn emergency_zeroize(&self) {
        self.store.emergency_zeroize();
    }
}
