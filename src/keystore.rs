use std::sync::Mutex;
use zeroize::Zeroize;

use crate::crypto::{KEY_SIZE, NONCE_SIZE, ReconstructedKey, secure_zero};
use crate::error::SecurityError;
use crate::platform::{
    LockPolicy, PageProtection, allocate_guarded_pages, deallocate_guarded_pages,
    get_system_page_size, lock_and_mask_memory, set_page_protection, unlock_memory,
};

/// Hardware-level shielded memory storage using page-aligned mmap with PROT_NONE guard pages.
///
/// Memory Layout:
/// ┌─────────────────────────┬─────────────────────────┬─────────────────────────┐
/// │ Lower Guard Page        │ Shielded Payload Page   │ Upper Guard Page        │
/// │ (PROT_NONE permanent)   │ (PROT_NONE by default)  │ (PROT_NONE permanent)   │
/// └─────────────────────────┴─────────────────────────┴─────────────────────────┘
pub struct ShieldedKeyStore {
    base_ptr: *mut u8,
    payload_ptr: *mut u8,
    page_size: usize,
    total_len: usize,
    access_lock: Mutex<()>,
}

// SAFETY:
// 1. Send: `ShieldedKeyStore` exclusively owns its virtual memory allocations (`base_ptr`, `payload_ptr`).
//    Moving ownership across threads does not create memory aliasing or data races.
// 2. Sync: All raw memory access to `payload_ptr` is strictly serialized by `access_lock: Mutex<()>`.
//    Concurrent readers and writers cannot access the raw pointer without acquiring the mutex.
unsafe impl Send for ShieldedKeyStore {}
unsafe impl Sync for ShieldedKeyStore {}

impl ShieldedKeyStore {
    /// Total storage size inside the payload page for key shares and nonce:
    /// Share A (32) + Share B (32) + Nonce (12) = 76 bytes.
    pub const PAYLOAD_DATA_LEN: usize = KEY_SIZE + KEY_SIZE + NONCE_SIZE;

    /// Allocates a 3-page region via mmap where all pages default to `PROT_NONE`.
    pub fn new(
        key_share_a: &[u8; KEY_SIZE],
        key_share_b: &[u8; KEY_SIZE],
        nonce: &[u8; NONCE_SIZE],
        lock_policy: LockPolicy,
    ) -> Result<Self, SecurityError> {
        let page_size = get_system_page_size();
        let total_pages: usize = 3;
        let total_len = total_pages
            .checked_mul(page_size)
            .ok_or_else(|| SecurityError::MemoryAllocationFailure("Page size overflow".into()))?;

        let base_ptr = allocate_guarded_pages(total_len)?;
        // SAFETY: `base_ptr` is verified non-null and points to a contiguous 3-page allocation.
        // Adding `page_size` lands exactly at the beginning of the second page (payload page).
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
        // SAFETY:
        // 1. `payload_ptr` has just been transitioned to `PROT_READ | PROT_WRITE`.
        // 2. `key_share_a`, `key_share_b`, and `nonce` are valid references with lengths 32, 32, and 12 bytes.
        // 3. Total written bytes (76) is strictly less than `page_size` (>= 4096 bytes).
        // 4. Memory regions are non-overlapping.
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

        // Re-seal payload page to PROT_NONE immediately: Page is now completely dark!
        if let Err(e) = set_page_protection(payload_ptr, page_size, PageProtection::NoAccess) {
            unlock_memory(payload_ptr, page_size);
            let _ = deallocate_guarded_pages(base_ptr, total_len);
            return Err(e);
        }

        Ok(Self {
            base_ptr,
            payload_ptr,
            page_size,
            total_len,
            access_lock: Mutex::new(()),
        })
    }

    /// Transient Scoped Unprotect: Temporarily lifts PROT_NONE to PROT_READ | PROT_WRITE.
    ///
    /// Returns a RAII `KeyStoreGuard` that re-seals PROT_NONE as soon as it drops.
    /// Resilient against lock poisoning: recovers the lock to ensure page permissions are restored.
    pub fn lift(&self) -> Result<KeyStoreGuard<'_>, SecurityError> {
        let lock_guard = match self.access_lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        set_page_protection(self.payload_ptr, self.page_size, PageProtection::ReadWrite)?;

        Ok(KeyStoreGuard {
            payload_ptr: self.payload_ptr,
            page_size: self.page_size,
            _lock: lock_guard,
        })
    }

    /// Emergency zeroizes the shielded key shares inside the payload page.
    pub fn emergency_zeroize(&self) {
        if let Ok(guard) = self.lift() {
            // SAFETY:
            // 1. `guard` guarantees the payload page is currently lifted to `PROT_READ | PROT_WRITE`.
            // 2. `guard.payload_ptr` is page-aligned and non-null.
            // 3. `PAYLOAD_DATA_LEN` (76 bytes) is strictly within `page_size` bounds (>= 4096 bytes).
            unsafe {
                let slice =
                    std::slice::from_raw_parts_mut(guard.payload_ptr, Self::PAYLOAD_DATA_LEN);
                secure_zero(slice);
            }
        }
    }

    pub fn payload_address(&self) -> usize {
        self.payload_ptr as usize
    }

    pub fn base_address(&self) -> usize {
        self.base_ptr as usize
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }
}

impl Drop for ShieldedKeyStore {
    fn drop(&mut self) {
        self.emergency_zeroize();
        unlock_memory(self.payload_ptr, self.page_size);
        let _ = deallocate_guarded_pages(self.base_ptr, self.total_len);
    }
}

/// RAII Guard Page Lifter: Grants temporary read/write access to shielded key memory.
///
/// Immediately re-seals the page to `PROT_NONE` when leaving scope (even during panics/unwinds).
pub struct KeyStoreGuard<'a> {
    payload_ptr: *mut u8,
    page_size: usize,
    _lock: std::sync::MutexGuard<'a, ()>,
}

impl<'a> KeyStoreGuard<'a> {
    /// Reads the raw split-key shares and nonce from the lifted page.
    pub fn read_shares(&self) -> ([u8; KEY_SIZE], [u8; KEY_SIZE], [u8; NONCE_SIZE]) {
        let mut key_a = [0u8; KEY_SIZE];
        let mut key_b = [0u8; KEY_SIZE];
        let mut nonce = [0u8; NONCE_SIZE];

        // SAFETY:
        // 1. `self.payload_ptr` is currently lifted to `PROT_READ | PROT_WRITE` under `KeyStoreGuard` lock.
        // 2. Destination arrays `key_a`, `key_b`, and `nonce` are valid mutable stack buffers.
        // 3. Source slices reside within the valid payload page bounds and do not overlap destination stack memory.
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
        // SAFETY:
        // 1. `self.payload_ptr` is currently lifted to `PROT_READ | PROT_WRITE` under `KeyStoreGuard` lock.
        // 2. Source buffers `key_a`, `key_b`, and `nonce` are valid arrays.
        // 3. Total bytes (76) is within `self.page_size` bounds and memory does not overlap.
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
}

impl<'a> Drop for KeyStoreGuard<'a> {
    fn drop(&mut self) {
        // Re-seal payload page to PROT_NONE immediately!
        // Failing to re-seal violates the core security invariant. We abort rather than leaving keys accessible in RAM.
        if let Err(err) =
            set_page_protection(self.payload_ptr, self.page_size, PageProtection::NoAccess)
        {
            eprintln!("[FATAL] MemoryGuard failed to re-seal key page to PROT_NONE: {err}");
            std::process::abort();
        }
    }
}
