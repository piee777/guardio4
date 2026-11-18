// ADV-07: Empty Associated Data in AEAD encryption
use chacha20poly1305::aead::{Aead, Payload};

pub fn vulnerable_encrypt(cipher: &chacha20poly1305::ChaCha20Poly1305, nonce: &chacha20poly1305::Nonce, msg: &[u8]) {
    let _ = cipher.encrypt(nonce, Payload { msg, aad: b"" });
}
