use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::SecurityError;

/// Number of bytes in a 256-bit ChaCha20-Poly1305 key.
pub const KEY_SIZE: usize = 32;

/// Number of bytes in a 96-bit ChaCha20-Poly1305 nonce.
pub const NONCE_SIZE: usize = 12;

/// Number of bytes in a 128-bit Poly1305 authentication tag.
pub const TAG_SIZE: usize = 16;

/// Secure memory zeroization using the audited `zeroize` crate.
/// Ensures compiler optimization passes cannot eliminate memory clearing.
#[inline(always)]
pub fn secure_zero(slice: &mut [u8]) {
    slice.zeroize();
}

/// Cryptographically secure random bytes generator backed by the host OS kernel entropy source.
///
/// Returns `SecurityError::RandomnessUnavailable` if the OS CSPRNG fails.
pub fn generate_secure_bytes<const N: usize>() -> Result<[u8; N], SecurityError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| SecurityError::RandomnessUnavailable)?;
    Ok(buf)
}

/// An ephemeral, zeroizing wrapper for reconstructed 256-bit symmetric keys.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ReconstructedKey {
    key: [u8; KEY_SIZE],
}

impl ReconstructedKey {
    /// Reconstructs the 256-bit key from two 2-out-of-2 XOR shares: K = S_A ^ S_B.
    pub fn from_shares(share_a: &[u8; KEY_SIZE], share_b: &[u8; KEY_SIZE]) -> Self {
        let mut key = [0u8; KEY_SIZE];
        for i in 0..KEY_SIZE {
            key[i] = share_a[i] ^ share_b[i];
        }
        Self { key }
    }

    /// Exposes the key bytes to the AEAD constructor.
    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.key
    }
}

/// Generates a fresh 256-bit symmetric key split into two independent 2-out-of-2 XOR shares.
///
/// Mathematical guarantee: S_B = K ^ S_A.
/// Both S_A and S_B are statistically independent random shares.
pub fn generate_split_key_shares() -> Result<([u8; KEY_SIZE], [u8; KEY_SIZE]), SecurityError> {
    let mut full_key: [u8; KEY_SIZE] = generate_secure_bytes()?;
    let share_a: [u8; KEY_SIZE] = generate_secure_bytes()?;
    let mut share_b = [0u8; KEY_SIZE];

    for i in 0..KEY_SIZE {
        share_b[i] = full_key[i] ^ share_a[i];
    }

    full_key.zeroize();

    Ok((share_a, share_b))
}

/// Generates a fresh 96-bit nonce using cryptographically secure OS entropy (`getrandom`).
pub fn generate_nonce() -> Result<[u8; NONCE_SIZE], SecurityError> {
    generate_secure_bytes::<NONCE_SIZE>()
}

/// Authenticated Encryption with Associated Data (AEAD) Engine using ChaCha20-Poly1305.
pub struct AeadEngine;

impl AeadEngine {
    /// Encrypts plaintext in-place, appending the 16-byte Poly1305 authentication tag.
    ///
    /// Binds `associated_data` to ensure ciphertext cannot be transplanted across containers.
    pub fn encrypt_in_place(
        key: &ReconstructedKey,
        nonce_bytes: &[u8; NONCE_SIZE],
        associated_data: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), SecurityError> {
        let key_arr = Key::from(*key.as_bytes());
        let nonce = Nonce::from(*nonce_bytes);
        let cipher = ChaCha20Poly1305::new(&key_arr);
        let payload = Payload {
            msg: buffer.as_slice(),
            aad: associated_data,
        };

        let ciphertext = cipher
            .encrypt(&nonce, payload)
            .map_err(|e| SecurityError::EncryptionFailure(e.to_string()))?;

        // Securely zeroize plaintext in original buffer before deallocating/replacing with ciphertext
        buffer.zeroize();
        *buffer = ciphertext;
        Ok(())
    }

    /// Authenticates and decrypts ciphertext in-place, verifying the Poly1305 authentication tag.
    ///
    /// If the ciphertext, tag, or associated data has been tampered with or corrupted,
    /// this returns `SecurityError::AuthenticationFailure` without writing any plaintext to `buffer`.
    pub fn decrypt_in_place(
        key: &ReconstructedKey,
        nonce_bytes: &[u8; NONCE_SIZE],
        associated_data: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), SecurityError> {
        let key_arr = Key::from(*key.as_bytes());
        let nonce = Nonce::from(*nonce_bytes);
        let cipher = ChaCha20Poly1305::new(&key_arr);
        let payload = Payload {
            msg: buffer.as_slice(),
            aad: associated_data,
        };

        let plaintext = cipher
            .decrypt(&nonce, payload)
            .map_err(|_| SecurityError::AuthenticationFailure)?;

        // Securely zeroize ciphertext in original buffer before replacing with plaintext
        buffer.zeroize();
        *buffer = plaintext;
        Ok(())
    }
}
