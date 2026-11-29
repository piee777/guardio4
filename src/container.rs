use std::ops::{Deref, DerefMut};
use std::sync::{Arc, RwLock};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{
    AeadEngine, ReconstructedKey, generate_nonce, generate_split_key_shares, secure_zero,
};
use crate::error::SecurityError;
use crate::keystore::{KeyStoreBackend, ShieldedKeyStore};
use crate::platform::{LockPolicy, lock_and_mask_memory, unlock_memory};
use crate::registry::{
    allocate_container_id, is_emergency_purge_active, register_active_container_with_id,
    unregister_active_container,
};
use crate::traits::ProtectedValue;
use crate::watchdog::AntiDebug;

#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub static TEST_READ_INTERLEAVING_BARRIER: RwLock<Option<Arc<std::sync::Barrier>>> =
    RwLock::new(None);

#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn set_test_read_interleaving_barrier(barrier: Option<Arc<std::sync::Barrier>>) {
    if let Ok(mut lock) = TEST_READ_INTERLEAVING_BARRIER.write() {
        *lock = barrier;
    }
}

#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub static TEST_POST_CHECK_HANDOFF_BARRIER: RwLock<Option<Arc<std::sync::Barrier>>> =
    RwLock::new(None);

#[cfg(any(test, feature = "test-hooks"))]
#[doc(hidden)]
pub fn set_test_post_check_handoff_barrier(barrier: Option<Arc<std::sync::Barrier>>) {
    if let Ok(mut lock) = TEST_POST_CHECK_HANDOFF_BARRIER.write() {
        *lock = barrier;
    }
}

// These hooks deliberately publish raw reconstructed key material to the
// adversarial measurement harness. They are compiled only with `test-hooks`
// so production builds never copy the key outside its transient stack frame.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub static TEST_LAST_RECONSTRUCTED_KEY_ADDR: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub static TEST_LAST_RECONSTRUCTED_KEY_BYTES: RwLock<[u8; 32]> = RwLock::new([0u8; 32]);

/// Internal synchronized state of a protected container.
struct ContainerState {
    ciphertext: Box<[u8]>,
    poisoned: bool,
}

/// Shared internal handle managing synchronization, keys, and emergency purge.
pub(crate) struct ProtectedContainerInner {
    state: RwLock<ContainerState>,
    shielded_keys: Arc<ShieldedKeyStore>,
    policy: LockPolicy,
    registration_id: usize,
}

impl ProtectedContainerInner {
    /// Synchronously zeroizes ciphertext and shielded keys under write-lock protection.
    pub fn emergency_zeroize(&self) {
        let mut state = match self.state.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        state.poisoned = true;
        secure_zero(&mut state.ciphertext);
        drop(state);
        self.shielded_keys.emergency_zeroize();
    }

    /// Checks if the container has been permanently poisoned or purged.
    pub fn is_poisoned(&self) -> bool {
        match self.state.read() {
            Ok(g) => g.poisoned,
            Err(p) => p.into_inner().poisoned,
        }
    }
}

/// Hardware-shielded, AEAD-encrypted memory container for sensitive data.
///
/// Backed by:
/// - ChaCha20-Poly1305 authenticated encryption (with container registration AD binding).
/// - 2-out-of-2 XOR split keys stored in `PROT_NONE` hardware guard pages.
/// - Physical memory pinning (`mlock`) and core dump exclusion (`MADV_DONTDUMP`).
/// - Strict RwLock synchronization preventing concurrent emergency purge data races.
pub struct ProtectedMemory<T: ProtectedValue> {
    inner: Arc<ProtectedContainerInner>,
    _marker: std::marker::PhantomData<T>,
}

impl<T: ProtectedValue> ProtectedMemory<T> {
    /// Constructs a new protected container with the default `Strict` memory locking policy.
    pub fn new(value: T) -> Result<Self, SecurityError> {
        Self::with_policy(value, LockPolicy::default())
    }

    /// Constructs a new protected container with a configurable `LockPolicy`.
    pub fn with_policy(value: T, policy: LockPolicy) -> Result<Self, SecurityError> {
        if AntiDebug::is_debugger_attached() {
            return Err(SecurityError::DebuggerDetected);
        }

        let size = std::mem::size_of::<T>();
        let mut plaintext = Zeroizing::new(vec![0u8; size]);
        value.copy_to_slice(&mut plaintext);

        // Generate split key shares and nonce from OS CSPRNG
        let (key_share_a, key_share_b) = generate_split_key_shares()?;
        let full_key = ReconstructedKey::from_shares(&key_share_a, &key_share_b);
        let nonce = generate_nonce()?;

        // Allocate keys inside PROT_NONE Shielded Guard Pages
        let shielded_keys = Arc::new(ShieldedKeyStore::new(
            &key_share_a,
            &key_share_b,
            &nonce,
            policy,
        )?);

        // Allocate container registration ID first to bind it directly into Associated Data (AD)
        let registration_id = allocate_container_id();
        let ad = registration_id.to_le_bytes();

        // Encrypt in-place using ChaCha20-Poly1305 AEAD bound to container registration ID
        AeadEngine::encrypt_in_place(&full_key, &nonce, &ad, &mut plaintext)?;

        let boxed_cipher = std::mem::take(&mut *plaintext).into_boxed_slice();

        // Pin ciphertext in physical RAM
        lock_and_mask_memory(boxed_cipher.as_ptr(), boxed_cipher.len(), policy)?;

        let inner = Arc::new(ProtectedContainerInner {
            state: RwLock::new(ContainerState {
                ciphertext: boxed_cipher,
                poisoned: false,
            }),
            shielded_keys,
            policy,
            registration_id,
        });

        // Register purge callback with global active container registry.
        // Captures an Arc<ProtectedContainerInner>, acquiring synchronized write lock on purge
        // rather than using raw pointers to bypass container synchronization.
        let inner_clone = Arc::clone(&inner);
        let purge_closure = Box::new(move || {
            inner_clone.emergency_zeroize();
        });

        register_active_container_with_id(registration_id, purge_closure);

        Ok(Self {
            inner,
            _marker: std::marker::PhantomData,
        })
    }

    #[inline(always)]
    fn associated_data(&self) -> [u8; std::mem::size_of::<usize>()] {
        // Associated data binds ciphertext to container registration
        self.inner.registration_id.to_le_bytes()
    }

    pub fn registration_id(&self) -> usize {
        self.inner.registration_id
    }

    pub fn policy(&self) -> LockPolicy {
        self.inner.policy
    }

    /// Returns the active keystore backend of this protected container.
    pub fn backend(&self) -> KeyStoreBackend {
        self.inner.shielded_keys.backend()
    }

    pub fn emergency_zeroize(&self) {
        self.inner.emergency_zeroize();
    }

    /// Decrypts the value into an aligned stack buffer and returns a RAII `ProtectedReadGuard`.
    ///
    /// # Security Warning (RSK-01: Plaintext Copy Escape)
    /// Because `T: ProtectedValue` implements `Copy`, dereferencing the returned guard
    /// (`let leaked = *guard;`) silently copies the plaintext secret onto the caller's stack frame
    /// or unmanaged heap, escaping `mlock` RAM pinning and zeroization.
    ///
    /// Callers must NEVER dereference `*guard` to store or move the value out of the temporary scope.
    /// Prefer scoped borrowing via `with_read` or `with_secret_view`.
    pub fn read(&self) -> Result<ProtectedReadGuard<'_, T>, SecurityError> {
        if self.is_poisoned() {
            return Err(SecurityError::MemoryPoisoned);
        }

        if AntiDebug::is_emergency_active() || is_emergency_purge_active() {
            crate::registry::purge_all_active_containers();
            return Err(SecurityError::DebuggerDetected);
        }

        // Safely extract ciphertext under synchronized read lock
        let raw_bytes = {
            let state = match self.inner.state.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if state.poisoned {
                return Err(SecurityError::MemoryPoisoned);
            }
            state.ciphertext.to_vec()
        };

        let (full_key, nonce) = {
            let key_guard = self.inner.shielded_keys.lift()?;
            key_guard.reconstruct_key()
        };

        #[cfg(feature = "test-hooks")]
        {
            TEST_LAST_RECONSTRUCTED_KEY_ADDR.store(
                full_key.as_bytes().as_ptr() as usize,
                std::sync::atomic::Ordering::Relaxed,
            );
            if let Ok(mut lock) = TEST_LAST_RECONSTRUCTED_KEY_BYTES.write() {
                *lock = *full_key.as_bytes();
            }
        }

        #[cfg(any(test, feature = "test-hooks"))]
        if let Ok(guard) = TEST_READ_INTERLEAVING_BARRIER.read()
            && let Some(barrier) = guard.as_ref()
        {
            barrier.wait(); // Signal: key reconstructed
            barrier.wait(); // Wait: emergency purge execution completed
        }

        let mut decrypted_bytes = Zeroizing::new(raw_bytes);
        let ad = self.associated_data();

        // Authenticate and decrypt in-place
        AeadEngine::decrypt_in_place(&full_key, &nonce, &ad, &mut decrypted_bytes)?;

        // SOUNDNESS REMEDIATION: Safely validate representation to prevent UB/invalid bit patterns.
        // If from_slice fails or returns early, Zeroizing<Vec<u8>> guarantees that
        // decrypted_bytes is volatile-zeroized upon drop!
        let val = T::from_slice(&decrypted_bytes)?;
        let mut value = std::mem::MaybeUninit::new(val);
        drop(decrypted_bytes); // explicitly zeroize plaintext buffer

        // LINEARIZATION BARRIER:
        // Ensure container was not emergency-purged while key was lifted or ciphertext was decrypting.
        let is_purged = {
            let post_state = match self.inner.state.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            post_state.poisoned || AntiDebug::is_emergency_active() || is_emergency_purge_active()
        };
        if is_purged {
            // SAFETY: `value` was initialized via T::from_slice above.
            // Volatile-scrubbing memory is safe because T implements ProtectedValue (which is Copy).
            unsafe {
                let slice = std::slice::from_raw_parts_mut(
                    value.as_mut_ptr() as *mut u8,
                    std::mem::size_of::<T>(),
                );
                secure_zero(slice);
            }
            return Err(SecurityError::MemoryPoisoned);
        }

        // Post-check handoff barrier (Priority 1 TOCTOU verification)
        #[cfg(any(test, feature = "test-hooks"))]
        if let Ok(guard) = TEST_POST_CHECK_HANDOFF_BARRIER.read()
            && let Some(barrier) = guard.as_ref()
        {
            barrier.wait(); // Thread A: observed is_purged == false, pauses before returning guard
            barrier.wait(); // Thread A: waits for Thread B to complete emergency purge
        }

        Ok(ProtectedReadGuard {
            value,
            _parent: self,
        })
    }

    /// Decrypts the value for mutation and returns a RAII `ProtectedWriteGuard`.
    pub fn write(&mut self) -> Result<ProtectedWriteGuard<'_, T>, SecurityError> {
        if self.is_poisoned() {
            return Err(SecurityError::MemoryPoisoned);
        }

        if AntiDebug::is_emergency_active() || is_emergency_purge_active() {
            crate::registry::purge_all_active_containers();
            return Err(SecurityError::DebuggerDetected);
        }

        // Safely extract ciphertext under synchronized read lock
        let raw_bytes = {
            let state = match self.inner.state.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if state.poisoned {
                return Err(SecurityError::MemoryPoisoned);
            }
            state.ciphertext.to_vec()
        };

        let (full_key, nonce) = {
            let key_guard = self.inner.shielded_keys.lift()?;
            key_guard.reconstruct_key()
        };

        #[cfg(feature = "test-hooks")]
        {
            TEST_LAST_RECONSTRUCTED_KEY_ADDR.store(
                full_key.as_bytes().as_ptr() as usize,
                std::sync::atomic::Ordering::Relaxed,
            );
            if let Ok(mut lock) = TEST_LAST_RECONSTRUCTED_KEY_BYTES.write() {
                *lock = *full_key.as_bytes();
            }
        }

        let mut decrypted_bytes = Zeroizing::new(raw_bytes);
        let ad = self.associated_data();

        // Authenticate and decrypt in-place
        AeadEngine::decrypt_in_place(&full_key, &nonce, &ad, &mut decrypted_bytes)?;

        // SOUNDNESS REMEDIATION: Safely validate representation to prevent UB/invalid bit patterns
        let val = T::from_slice(&decrypted_bytes)?;
        let mut value = std::mem::MaybeUninit::new(val);
        drop(decrypted_bytes); // explicitly zeroize plaintext buffer

        // LINEARIZATION BARRIER:
        // Ensure container was not emergency-purged while key was lifted or ciphertext was decrypting.
        let is_purged = {
            let post_state = match self.inner.state.read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            post_state.poisoned || AntiDebug::is_emergency_active() || is_emergency_purge_active()
        };
        if is_purged {
            // SAFETY: `value` was initialized via T::from_slice above.
            // Volatile-scrubbing memory is safe because T implements ProtectedValue (which is Copy).
            unsafe {
                let slice = std::slice::from_raw_parts_mut(
                    value.as_mut_ptr() as *mut u8,
                    std::mem::size_of::<T>(),
                );
                secure_zero(slice);
            }
            return Err(SecurityError::MemoryPoisoned);
        }

        Ok(ProtectedWriteGuard {
            value,
            parent: self,
        })
    }

    /// Scoped read access with automatic volatile wiping of the stack buffer on exit.
    ///
    /// # Security Warning (RSK-01: Plaintext Copy Escape)
    /// Calling `let leaked = *val;` inside the closure implicitly copies the plaintext secret
    /// onto the caller's stack frame. To prevent accidental copying, use `with_secret_view`.
    pub fn with_read<R, F: FnOnce(&T) -> R>(&self, f: F) -> Result<R, SecurityError> {
        let guard = self.read()?;
        Ok(f(&*guard))
    }

    /// Scoped read access with a non-dereferenceable `SecretView`, mitigating RSK-01 plaintext copy escapes.
    ///
    /// Unlike `with_read` which passes `&T` (allowing `let leaked = *val;` when `T: Copy`),
    /// `with_secret_view` passes `&SecretView<'_, T>`, which does NOT implement `Deref` or `Copy`.
    /// Callers cannot accidentally copy the secret via dereferencing.
    pub fn with_secret_view<R, F: FnOnce(&SecretView<'_, T>) -> R>(
        &self,
        f: F,
    ) -> Result<R, SecurityError> {
        let guard = self.read()?;
        let view = SecretView::new(&*guard);
        Ok(f(&view))
    }

    /// Scoped write access with dynamic re-keying and volatile wiping on exit.
    pub fn with_write<R, F: FnOnce(&mut T) -> R>(&mut self, f: F) -> Result<R, SecurityError> {
        let mut guard = self.write()?;
        Ok(f(&mut *guard))
    }

    /// Re-keys the secret with a fresh key, fresh nonce, and fresh Poly1305 AEAD tag.
    pub fn rotate(&mut self) -> Result<(), SecurityError> {
        let mut guard = self.write()?;
        let _ = &mut *guard;
        Ok(())
    }

    /// Returns a copy of raw ciphertext bytes currently in RAM under read-lock synchronization.
    pub fn raw_heap_bytes(&self) -> Vec<u8> {
        let state = match self.inner.state.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        state.ciphertext.to_vec()
    }

    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    pub fn shielded_key_address(&self) -> usize {
        self.inner.shielded_keys.payload_address()
    }
}

impl<T: ProtectedValue> Drop for ProtectedMemory<T> {
    fn drop(&mut self) {
        unregister_active_container(self.inner.registration_id);
        self.emergency_zeroize();
        let state = match self.inner.state.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        unlock_memory(state.ciphertext.as_ptr(), state.ciphertext.len());
    }
}

// =========================================================================
// THREAD-SAFE CONCURRENT CONTAINER: ConcurrentProtected<T>
// =========================================================================

/// Thread-safe wrapper around `ProtectedMemory<T>` utilizing `RwLock`.
///
/// Permits multiple concurrent readers while serializing writers and key rotators.
pub struct ConcurrentProtected<T: ProtectedValue> {
    inner: RwLock<ProtectedMemory<T>>,
}

// SAFETY:
// 1. `Send`: Moving `ConcurrentProtected<T>` across thread boundaries is safe because all
//    contained state is owned exclusively and protected by `RwLock`.
// 2. `Sync`: Accessing `&ConcurrentProtected<T>` concurrently across multiple threads is safe
//    because the underlying `RwLock` provides thread-safe shared-read and exclusive-write access.
unsafe impl<T: ProtectedValue> Send for ConcurrentProtected<T> {}
unsafe impl<T: ProtectedValue> Sync for ConcurrentProtected<T> {}

impl<T: ProtectedValue> ConcurrentProtected<T> {
    pub fn new(value: T) -> Result<Self, SecurityError> {
        Ok(Self {
            inner: RwLock::new(ProtectedMemory::new(value)?),
        })
    }

    pub fn with_policy(value: T, policy: LockPolicy) -> Result<Self, SecurityError> {
        Ok(Self {
            inner: RwLock::new(ProtectedMemory::with_policy(value, policy)?),
        })
    }

    pub fn from_protected(protected: ProtectedMemory<T>) -> Self {
        Self {
            inner: RwLock::new(protected),
        }
    }

    pub fn with_read<R, F: FnOnce(&T) -> R>(&self, f: F) -> Result<R, SecurityError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| SecurityError::MemoryPoisoned)?;
        guard.with_read(f)
    }

    /// Scoped read access with a non-dereferenceable `SecretView`, mitigating RSK-01 plaintext copy escapes.
    pub fn with_secret_view<R, F: FnOnce(&SecretView<'_, T>) -> R>(
        &self,
        f: F,
    ) -> Result<R, SecurityError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| SecurityError::MemoryPoisoned)?;
        guard.with_secret_view(f)
    }

    pub fn with_write<R, F: FnOnce(&mut T) -> R>(&self, f: F) -> Result<R, SecurityError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| SecurityError::MemoryPoisoned)?;
        guard.with_write(f)
    }

    pub fn rotate(&self) -> Result<(), SecurityError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| SecurityError::MemoryPoisoned)?;
        guard.rotate()
    }

    pub fn raw_heap_bytes(&self) -> Vec<u8> {
        if let Ok(guard) = self.inner.read() {
            guard.raw_heap_bytes()
        } else {
            Vec::new()
        }
    }

    pub fn shielded_key_address(&self) -> usize {
        if let Ok(guard) = self.inner.read() {
            guard.shielded_key_address()
        } else {
            0
        }
    }

    /// Returns the active keystore backend of this protected container.
    pub fn backend(&self) -> KeyStoreBackend {
        if let Ok(guard) = self.inner.read() {
            guard.backend()
        } else {
            KeyStoreBackend::MmapProtNone
        }
    }

    pub fn is_poisoned(&self) -> bool {
        if let Ok(guard) = self.inner.read() {
            guard.is_poisoned()
        } else {
            true
        }
    }
}

// =========================================================================
// RAII GUARDS (READ & WRITE)
// =========================================================================

pub struct ProtectedReadGuard<'a, T: ProtectedValue> {
    value: std::mem::MaybeUninit<T>,
    _parent: &'a ProtectedMemory<T>,
}

impl<'a, T: ProtectedValue> std::fmt::Debug for ProtectedReadGuard<'a, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectedReadGuard")
            .field("value", &"[REDACTED_PROTECTED_MEMORY]")
            .finish()
    }
}

impl<'a, T: ProtectedValue> Deref for ProtectedReadGuard<'a, T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        // SAFETY: `value` was successfully reconstructed and representation-validated from AEAD-decrypted bytes
        // via `T::from_slice` before `ProtectedReadGuard` was constructed.
        unsafe { self.value.assume_init_ref() }
    }
}

impl<'a, T: ProtectedValue> Drop for ProtectedReadGuard<'a, T> {
    fn drop(&mut self) {
        // SAFETY: `self.value` was initialized upon construction.
        // Volatile-wiping its memory is safe because `T: ProtectedValue` is `Copy` with no destructor side effects.
        unsafe {
            let slice = std::slice::from_raw_parts_mut(
                self.value.as_mut_ptr() as *mut u8,
                std::mem::size_of::<T>(),
            );
            secure_zero(slice);
        }
    }
}

/// A restricted scoped view into a protected container that mitigates RSK-01 plaintext copy escapes.
///
/// Unlike plain `&T` (which allows `let leaked: T = *v;` when `T: Copy`),
/// `SecretView<'a, T>` intentionally does NOT implement `Deref` or `Copy`.
/// Callers cannot accidentally copy the secret out via dereference.
pub struct SecretView<'a, T: ProtectedValue> {
    inner: &'a T,
}

impl<'a, T: ProtectedValue> SecretView<'a, T> {
    #[inline(always)]
    pub(crate) fn new(inner: &'a T) -> Self {
        Self { inner }
    }

    /// Explicitly inspects the secret via a scoped callback.
    ///
    /// # Security Note
    /// Avoid copying or cloning the borrowed reference inside `f`.
    #[inline(always)]
    pub fn inspect<R, F: FnOnce(&T) -> R>(&self, f: F) -> R {
        f(self.inner)
    }

    /// Borrows the underlying secret memory as raw bytes.
    ///
    /// # Security Note
    /// This is an **explicit escape hatch**: the returned slice can be copied
    /// (e.g. `.to_vec()`) into unmanaged memory that is neither pinned nor
    /// zeroized. `SecretView` prevents *accidental* dereference copies, not
    /// deliberate extraction. Prefer `inspect` for scoped access.
    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: T implements ProtectedValue, guaranteeing continuous initialized memory.
        unsafe {
            std::slice::from_raw_parts(
                self.inner as *const T as *const u8,
                std::mem::size_of::<T>(),
            )
        }
    }
}

impl<'a, T: ProtectedValue> std::fmt::Debug for SecretView<'a, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretView")
            .field("value", &"[REDACTED_PROTECTED_MEMORY]")
            .finish()
    }
}

pub struct ProtectedWriteGuard<'a, T: ProtectedValue> {
    value: std::mem::MaybeUninit<T>,
    parent: &'a mut ProtectedMemory<T>,
}

impl<'a, T: ProtectedValue> std::fmt::Debug for ProtectedWriteGuard<'a, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectedWriteGuard")
            .field("value", &"[REDACTED_PROTECTED_MEMORY]")
            .finish()
    }
}

impl<'a, T: ProtectedValue> Deref for ProtectedWriteGuard<'a, T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        // SAFETY: `value` was successfully reconstructed and validated via `T::from_slice`
        // before `ProtectedWriteGuard` was constructed.
        unsafe { self.value.assume_init_ref() }
    }
}

impl<'a, T: ProtectedValue> DerefMut for ProtectedWriteGuard<'a, T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: `value` was successfully reconstructed and validated via `T::from_slice`.
        // `ProtectedWriteGuard` holds unique `&mut` access to `self`.
        unsafe { self.value.assume_init_mut() }
    }
}

impl<'a, T: ProtectedValue> Drop for ProtectedWriteGuard<'a, T> {
    fn drop(&mut self) {
        let size = std::mem::size_of::<T>();

        // Acquire synchronized write lock to prevent race conditions during write-back
        let mut state = match self.parent.inner.state.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };

        // Panic detection: If thread is unwinding from a panic, DO NOT commit half-written/corrupt state!
        // Mark container permanently poisoned and wipe stack value.
        if std::thread::panicking() {
            state.poisoned = true;
            // SAFETY: `self.value` was initialized. Wiping memory is safe as `T: ProtectedValue` is `Copy`.
            unsafe {
                let slice =
                    std::slice::from_raw_parts_mut(self.value.as_mut_ptr() as *mut u8, size);
                secure_zero(slice);
            }
            return;
        }

        // Emergency abort & anti-resurrection check under synchronized lock:
        // If container was poisoned or emergency purge active, wipe stack value and abort!
        if state.poisoned || AntiDebug::is_emergency_active() || is_emergency_purge_active() {
            state.poisoned = true;
            // SAFETY: `self.value` was initialized. Wiping memory is safe as `T: ProtectedValue` is `Copy`.
            unsafe {
                let slice =
                    std::slice::from_raw_parts_mut(self.value.as_mut_ptr() as *mut u8, size);
                secure_zero(slice);
            }
            return;
        }

        let mut plaintext = Zeroizing::new(vec![0u8; size]);
        // SAFETY: `self.value` was initialized upon construction.
        let val_ref = unsafe { self.value.assume_init_ref() };
        val_ref.copy_to_slice(&mut plaintext);

        // Derive BRAND NEW key shares and nonce for the write transaction
        let mut write_success = false;
        if let (Ok((mut new_share_a, mut new_share_b)), Ok(new_nonce)) =
            (generate_split_key_shares(), generate_nonce())
        {
            let new_key = ReconstructedKey::from_shares(&new_share_a, &new_share_b);
            let ad = self.parent.associated_data();

            if AeadEngine::encrypt_in_place(&new_key, &new_nonce, &ad, &mut plaintext).is_ok() {
                // Update shielded key store FIRST before committing new ciphertext to prevent desync
                match self.parent.inner.shielded_keys.lift() {
                    Ok(mut key_guard) => {
                        key_guard.write_shares(&new_share_a, &new_share_b, &new_nonce);
                        state.ciphertext.copy_from_slice(&plaintext);
                        write_success = true;
                    }
                    Err(_) => {
                        // Keystore lift failed! Poison container to prevent state corruption / crypto-bricking
                        state.poisoned = true;
                    }
                }
            }

            new_share_a.zeroize();
            new_share_b.zeroize();
        }

        if !write_success {
            // If key generation, encryption, or keystore update failed, poison the container
            // to ensure torn or desynchronized state cannot be accessed.
            state.poisoned = true;
        }

        // SAFETY: `self.value` was initialized. Volatile-wiping memory ensures plaintext does not persist on stack.
        unsafe {
            let slice = std::slice::from_raw_parts_mut(self.value.as_mut_ptr() as *mut u8, size);
            secure_zero(slice);
        }
    }
}
