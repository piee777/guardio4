// ADV-16: Complex False Negative: Empty AAD constructed across function and variable boundaries
use chacha20poly1305::aead::{Aead, Payload};

fn get_contextual_binding() -> &'static [u8] {
    // Flawed implementation: returns empty slice instead of container ID
    b""
}

pub fn encrypt_with_computed_binding(
    cipher: &chacha20poly1305::ChaCha20Poly1305,
    nonce: &chacha20poly1305::Nonce,
    plaintext: &[u8],
) {
    let aad_bytes = get_contextual_binding();
    let payload = Payload {
        msg: plaintext,
        aad: aad_bytes, // Scanner regex looks for literal `aad: b""` or `aad: &[]` on the encrypt line!
    };
    let _ = cipher.encrypt(nonce, payload);
}
