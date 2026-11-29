extern crate self as memory_guard;

pub(crate) mod container;
pub(crate) mod crypto;
pub mod error;
pub(crate) mod keystore;
pub(crate) mod platform;
pub(crate) mod registry;
pub mod traits;
pub(crate) mod watchdog;

#[doc(hidden)]
pub mod _internal {
    pub mod container {
        pub use crate::container::*;
    }
    pub mod crypto {
        pub use crate::crypto::*;
    }
    pub mod keystore {
        pub use crate::keystore::*;
    }
    pub mod platform {
        pub use crate::platform::*;
    }
    pub mod registry {
        pub use crate::registry::*;
    }
    pub mod watchdog {
        pub use crate::watchdog::*;
    }
}

use std::sync::Arc;

// Re-export public API items
pub use container::{
    ConcurrentProtected, ProtectedMemory, ProtectedReadGuard, ProtectedWriteGuard, SecretView,
};
pub use crypto::{KEY_SIZE, NONCE_SIZE, TAG_SIZE, secure_zero};
pub use error::SecurityError;
#[cfg(all(target_os = "linux", feature = "secretmem"))]
pub use keystore::SecretMemKeyStore;
pub use keystore::{KeyStoreBackend, KeyStoreGuard, ShieldedKeyStore};
pub use platform::{
    LockPolicy, get_system_page_size, harden_process, is_dontdump_supported,
    is_guard_pages_supported, is_memlock_supported,
};
pub use registry::{get_active_container_count, purge_all_active_containers};
pub use traits::ProtectedValue;
pub use watchdog::{AntiDebug, GuardianThread, WatchdogPolicy};

// Re-export procedural macros
/// Procedural macro for defining memory-protected structs.
///
/// # Compile-Fail Guarantees:
///
/// Structs with uninitialized padding bytes are rejected at compile time:
/// ```compile_fail
/// use memory_guard_macros::protected;
///
/// #[protected]
/// pub struct PaddedStruct {
///     pub flag: u8,
///     pub val: u64,
/// }
/// ```
///
/// Structs with references are rejected at compile time:
/// ```compile_fail
/// use memory_guard_macros::protected;
///
/// #[protected]
/// pub struct RefStruct<'a> {
///     pub ptr: &'a str,
/// }
/// ```
///
/// Structs with raw pointers are rejected at compile time:
/// ```compile_fail
/// use memory_guard_macros::protected;
///
/// #[protected]
/// pub struct PtrStruct {
///     pub ptr: *const u8,
/// }
/// ```
///
/// Non-`ProtectedValue` types cannot be passed to containers:
/// ```compile_fail
/// use memory_guard::ProtectedValue;
///
/// struct NonPod {
///     data: String,
/// }
///
/// fn check<T: ProtectedValue>() {}
/// check::<NonPod>();
/// ```
pub use memory_guard_macros::{Protected, protected};

// =========================================================================
// ERGONOMIC EXTENSION TRAIT & DECLARATIVE MACRO
// =========================================================================

/// Extension trait enabling `.protect()` and `.protect_shared()` on any type implementing `ProtectedValue`.
pub trait ProtectExt: ProtectedValue + Sized {
    /// Wraps the value inside an AEAD-encrypted, hardware-shielded `ProtectedMemory` container.
    fn protect(self) -> Result<ProtectedMemory<Self>, SecurityError> {
        ProtectedMemory::new(self)
    }

    /// Wraps the value inside a `ProtectedMemory` container with an explicit `LockPolicy`.
    fn protect_with_policy(
        self,
        policy: LockPolicy,
    ) -> Result<ProtectedMemory<Self>, SecurityError> {
        ProtectedMemory::with_policy(self, policy)
    }

    /// Wraps the value inside an `Arc<ConcurrentProtected<Self>>` for thread-safe concurrent access.
    fn protect_shared(self) -> Result<Arc<ConcurrentProtected<Self>>, SecurityError> {
        Ok(Arc::new(ConcurrentProtected::new(self)?))
    }
}

impl<T: ProtectedValue> ProtectExt for T {}

#[macro_export]
macro_rules! secure_var {
    ($val:expr) => {
        $val.protect()
    };
    (let $name:ident = $val:expr) => {
        let $name = $val.protect()?;
    };
    (let mut $name:ident = $val:expr) => {
        let mut $name = $val.protect()?;
    };
}

// =========================================================================
// DEMONSTRATION STRUCT DEFINED VIA #[protected] PROCEDURAL MACRO
// =========================================================================

#[protected]
pub struct EnterpriseVault {
    pub vault_id: u64,
    pub reserve_balance: f64,
    pub operational_token: [u8; 16],
    pub transaction_counter: u64,
}

/// Helper function to format raw byte buffers as hex strings for memory inspection.
pub fn hex_dump(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{:02X} ", b))
        .collect::<Vec<String>>()
        .join("")
}

// =========================================================================
// UNIT TESTS
// =========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{AeadEngine, ReconstructedKey, generate_nonce, generate_split_key_shares};

    #[test]
    fn test_chacha20_poly1305_round_trip() {
        let (share_a, share_b) =
            generate_split_key_shares().expect("Failed to generate split keys");
        let key = ReconstructedKey::from_shares(&share_a, &share_b);
        let nonce = generate_nonce().expect("Failed to generate nonce");
        let ad = b"container-binding-ad";

        let original_data = b"MemoryGuard Enterprise Confidential Payload! 2026";
        let mut buffer = original_data.to_vec();

        // Encrypt in-place (appends 16-byte Poly1305 authentication tag)
        AeadEngine::encrypt_in_place(&key, &nonce, ad, &mut buffer).expect("Encryption failed");
        assert_ne!(buffer.as_slice(), original_data);
        assert_eq!(buffer.len(), original_data.len() + TAG_SIZE);

        // Decrypt in-place (verifies Poly1305 tag)
        AeadEngine::decrypt_in_place(&key, &nonce, ad, &mut buffer).expect("Decryption failed");
        assert_eq!(buffer.as_slice(), original_data);
    }

    #[test]
    fn test_aead_authentication_failure_on_ciphertext_tampering() {
        let (share_a, share_b) =
            generate_split_key_shares().expect("Failed to generate split keys");
        let key = ReconstructedKey::from_shares(&share_a, &share_b);
        let nonce = generate_nonce().expect("Failed to generate nonce");
        let ad = b"container-binding-ad";

        let original_data = b"Sensitive Financial Transaction Record";
        let mut buffer = original_data.to_vec();

        AeadEngine::encrypt_in_place(&key, &nonce, ad, &mut buffer).expect("Encryption failed");

        // Tamper with a single bit in the ciphertext
        buffer[5] ^= 0x01;

        // Decryption MUST fail with AuthenticationFailure
        let result = AeadEngine::decrypt_in_place(&key, &nonce, ad, &mut buffer);
        assert_eq!(result, Err(SecurityError::AuthenticationFailure));
    }

    #[test]
    fn test_aead_authentication_failure_on_tag_tampering() {
        let (share_a, share_b) =
            generate_split_key_shares().expect("Failed to generate split keys");
        let key = ReconstructedKey::from_shares(&share_a, &share_b);
        let nonce = generate_nonce().expect("Failed to generate nonce");
        let ad = b"container-binding-ad";

        let original_data = b"Confidential Auth Token";
        let mut buffer = original_data.to_vec();

        AeadEngine::encrypt_in_place(&key, &nonce, ad, &mut buffer).expect("Encryption failed");

        // Tamper with the Poly1305 tag (last byte)
        let last_idx = buffer.len() - 1;
        buffer[last_idx] ^= 0x80;

        let result = AeadEngine::decrypt_in_place(&key, &nonce, ad, &mut buffer);
        assert_eq!(result, Err(SecurityError::AuthenticationFailure));
    }

    #[test]
    fn test_aead_authentication_failure_on_associated_data_mismatch() {
        let (share_a, share_b) =
            generate_split_key_shares().expect("Failed to generate split keys");
        let key = ReconstructedKey::from_shares(&share_a, &share_b);
        let nonce = generate_nonce().expect("Failed to generate nonce");

        let mut buffer = b"Secret Payload".to_vec();
        AeadEngine::encrypt_in_place(&key, &nonce, b"container-1", &mut buffer)
            .expect("Encryption failed");

        // Attempt decryption with different associated data (simulates cross-container transplant attack)
        let result = AeadEngine::decrypt_in_place(&key, &nonce, b"container-2", &mut buffer);
        assert_eq!(result, Err(SecurityError::AuthenticationFailure));
    }

    #[test]
    fn test_secure_zero_wipes_all_bytes() {
        let mut buffer = vec![0xFFu8; 128];
        assert!(buffer.iter().all(|&b| b == 0xFF));

        secure_zero(&mut buffer);
        assert!(buffer.iter().all(|&b| b == 0x00));
    }

    #[test]
    fn test_protected_memory_lifecycle() {
        let initial_val = 1_234_567.89f64;
        let mut protected = initial_val.protect().expect("Failed to protect value");

        // Initial read
        let val = protected.with_read(|v| *v).expect("Initial read failed");
        assert_eq!(val, initial_val);

        // Write mutation
        protected
            .with_write(|v| {
                *v += 100.0;
            })
            .expect("Write mutation failed");

        let updated = protected.with_read(|v| *v).expect("Second read failed");
        assert_eq!(updated, initial_val + 100.0);

        // Rotation
        protected.rotate().expect("Rotation failed");
        let after_rot = protected
            .with_read(|v| *v)
            .expect("Read after rotation failed");
        assert_eq!(after_rot, initial_val + 100.0);
    }

    #[test]
    fn test_secure_var_macro() {
        let mut token = 0xABCD_EF01u32.protect().expect("Protection failed");
        token
            .with_write(|t| *t = 0x9988_7766)
            .expect("Write failed");
        let res = token.with_read(|t| *t).expect("Read failed");
        assert_eq!(res, 0x9988_7766);
    }

    #[test]
    fn test_readme_usage_guide_workflow() {
        #[protected]
        pub struct VaultRecord {
            pub vault_id: u64,
            pub balance: f64,
            pub token: [u8; 16],
        }

        harden_process();

        let mut vault = VaultRecord::new(1001, 500_000.00, *b"AUTH_TOKEN_BYTES")
            .expect("VaultRecord::new failed");

        let backend = vault.backend();
        assert!(backend == KeyStoreBackend::MmapProtNone || backend == KeyStoreBackend::SecretMem);

        vault
            .with_secret_view(|view| {
                view.inspect(|v| {
                    assert_eq!(v.vault_id, 1001);
                    assert_eq!(v.balance, 500_000.00);
                });
            })
            .expect("with_secret_view failed");

        vault
            .with_write(|v| {
                v.balance += 25_000.00;
            })
            .expect("with_write failed");

        vault.rotate().expect("rotate failed");

        vault
            .with_read(|v| {
                assert_eq!(v.balance, 525_000.00);
            })
            .expect("with_read failed");
    }
}
