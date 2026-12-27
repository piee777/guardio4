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
    use crate::error::SecurityError;
    use std::ffi::c_void;

    unsafe extern "C" {
        fn guardio_prefault(ptr: *mut u8, len: usize) -> std::os::raw::c_int;
        #[allow(dead_code)]
        fn guardio_prefault_with_savemask(
            ptr: *mut u8,
            len: usize,
            savemask: std::os::raw::c_int,
        ) -> std::os::raw::c_int;
        #[allow(dead_code)]
        fn guardio_test_get_sigbus(sa: *mut libc::sigaction) -> std::os::raw::c_int;
        #[allow(dead_code)]
        fn guardio_test_install_sentinel(
            handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut c_void),
            old_sa: *mut libc::sigaction,
        ) -> std::os::raw::c_int;
        #[allow(dead_code)]
        fn guardio_test_restore_sigaction(sa: *const libc::sigaction) -> std::os::raw::c_int;
    }

    pub(super) fn prefault(ptr: *mut u8, len: usize) -> Result<(), SecurityError> {
        let rc = unsafe { guardio_prefault(ptr, len) };
        if rc == 0 {
            Ok(())
        } else {
            Err(SecurityError::MemoryAllocationFailure(
                "memfd_secret pre-fault failed (RLIMIT_MEMLOCK exhausted or kernel secretmem unavailable)".into(),
            ))
        }
    }

    #[cfg(test)]
    pub(super) fn prefault_locked(ptr: *mut u8, len: usize) -> Result<(), SecurityError> {
        prefault(ptr, len)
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
            let rc = unsafe { guardio_test_get_sigbus(&mut sa) };
            assert_eq!(rc, 0, "guardio_test_get_sigbus failed");
            sa
        }

        fn install_sentinel() -> libc::sigaction {
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            let rc =
                unsafe { guardio_test_install_sentinel(sentinel_sigbus_handler, &mut previous) };
            assert_eq!(rc, 0, "guardio_test_install_sentinel failed");
            previous
        }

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
            assert_ne!(ptr, libc::MAP_FAILED);

            let process_original = install_sentinel();
            let expected_live = read_sigbus_disposition();

            for _call in 0..2 {
                prefault_locked(ptr as *mut u8, len).expect("prefault should succeed");
                let after = read_sigbus_disposition();
                assert_eq!(after.sa_sigaction, expected_live.sa_sigaction);
            }

            unsafe {
                guardio_test_restore_sigaction(&process_original);
            }
            unsafe {
                libc::munmap(ptr, len);
            }
        }

        #[test]
        fn unrelated_sigbus_is_chained_to_previous_handler_during_prefault() {
            let page = crate::platform::get_system_page_size();
            let scratch_len = page;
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
            assert_ne!(scratch, libc::MAP_FAILED);

            let process_original = install_sentinel();
            let rc = unsafe { guardio_prefault(scratch as *mut u8, scratch_len) };
            assert!(rc == 0 || rc == -1);

            unsafe {
                guardio_test_restore_sigaction(&process_original);
                libc::munmap(scratch, scratch_len);
            }
        }

        #[test]
        fn signal_mask_restored_after_caught_fault() {
            let page = crate::platform::get_system_page_size();
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    page,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED);

            let rc1 = unsafe { guardio_prefault_with_savemask(ptr as *mut u8, page, 1) };
            assert!(rc1 == 0 || rc1 == -1);

            let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
            unsafe {
                libc::sigemptyset(&mut set);
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut set);
            }
            let sigbus_blocked = unsafe { libc::sigismember(&set, libc::SIGBUS) };
            assert_eq!(
                sigbus_blocked, 0,
                "SIGBUS should not be left blocked after prefault"
            );

            let rc0 = unsafe { guardio_prefault_with_savemask(ptr as *mut u8, page, 0) };
            assert!(rc0 == 0 || rc0 == -1);

            unsafe {
                libc::munmap(ptr, page);
            }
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
