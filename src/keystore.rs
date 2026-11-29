use std::sync::Mutex;
#[cfg(all(target_os = "linux", feature = "secretmem"))]
use std::sync::atomic::AtomicBool;
#[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "secretmem"))]
use std::sync::atomic::AtomicUsize;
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

unsafe impl Send for ShieldedKeyStore {}
unsafe impl Sync for ShieldedKeyStore {}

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
        static PREFAULT_LOCK: Mutex<()> = Mutex::new(());
        let _lock = PREFAULT_LOCK.lock().unwrap_or_else(|p| p.into_inner());

        // Check RLIMIT_MEMLOCK first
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

        // The jump buffer lives in thread-local storage rather than a global
        // `static mut`, so concurrent keystore constructions never share it.
        // `PREFAULT_LOCK` above serialises the (process-wide) SIGBUS handler
        // installation window.
        thread_local! {
            static PREFAULT_JMP_BUF: std::cell::UnsafeCell<[libc::c_long; 32]> =
                const { std::cell::UnsafeCell::new([0; 32]) };
        }
        static PREFAULT_JMP_PTR: AtomicUsize = AtomicUsize::new(0);

        extern "C" fn prefault_sigbus_handler(_sig: libc::c_int) {
            let target = PREFAULT_JMP_PTR.load(Ordering::Acquire);
            if target != 0 {
                unsafe { siglongjmp(target as *const libc::c_void, 1) }
            }
        }

        unsafe extern "C" {
            fn __sigsetjmp(env: *mut libc::c_void, savemask: libc::c_int) -> libc::c_int;
            fn siglongjmp(env: *const libc::c_void, val: libc::c_int) -> !;
        }

        unsafe {
            let jmp_buf = PREFAULT_JMP_BUF.with(|cell| cell.get() as *mut libc::c_void);
            PREFAULT_JMP_PTR.store(jmp_buf as usize, Ordering::Release);

            let mut sa: libc::sigaction = std::mem::zeroed();
            let mut old_sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = prefault_sigbus_handler as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;

            if libc::sigaction(libc::SIGBUS, &sa, &mut old_sa) != 0 {
                PREFAULT_JMP_PTR.store(0, Ordering::Release);
                return Err(SecurityError::MemoryAllocationFailure(
                    "Failed to install SIGBUS handler for memfd_secret pre-fault".into(),
                ));
            }

            let mut failed = false;
            if __sigsetjmp(jmp_buf, 1) == 0 {
                // Forcefully touch every page to trigger page fault
                let step = get_system_page_size();
                let mut offset = 0;
                while offset < len {
                    std::ptr::write_volatile(ptr.add(offset), 0x00);
                    offset += step;
                }
            } else {
                // SIGBUS longjmp caught!
                failed = true;
            }

            libc::sigaction(libc::SIGBUS, &old_sa, std::ptr::null_mut());
            PREFAULT_JMP_PTR.store(0, Ordering::Release);

            if failed {
                Err(SecurityError::MemoryAllocationFailure(
                    "Page fault on memfd_secret triggered SIGBUS (RLIMIT_MEMLOCK exhausted or kernel secretmem disabled)"
                        .into(),
                ))
            } else {
                Ok(())
            }
        }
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
