// NEG-04: Sound AEAD encryption with container-bound Associated Data
use chacha20poly1305::aead::{Aead, Payload};

pub fn sound_encrypt(cipher: &chacha20poly1305::ChaCha20Poly1305, nonce: &chacha20poly1305::Nonce, msg: &[u8], container_id: usize) {
    let ad = container_id.to_le_bytes();
    let payload = Payload {
        msg,
        aad: &ad,
    };
    let _ = cipher.encrypt(nonce, payload);
}
