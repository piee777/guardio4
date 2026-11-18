// ADV-15: Static nonce reuse across multiple encryptions under the same key
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

pub const STATIC_NONCE: [u8; 12] = [0x42; 12];

pub fn encrypt_multiple_records(key_bytes: &[u8; 32], messages: &[&[u8]]) -> Vec<Vec<u8>> {
    let key = Key::from_slice(key_bytes);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce = Nonce::from_slice(&STATIC_NONCE);

    let mut ciphertexts = Vec::new();
    for msg in messages {
        // Re-encrypting different messages under the SAME key and SAME nonce!
        let ct = cipher.encrypt(nonce, Payload { msg, aad: b"aad" }).unwrap();
        ciphertexts.push(ct);
    }
    ciphertexts
}
