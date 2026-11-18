#![no_main]

use libfuzzer_sys::fuzz_target;
use memory_guard::crypto::{AeadEngine, ReconstructedKey, KEY_SIZE, NONCE_SIZE};

fuzz_target!(|data: &[u8]| {
    if data.len() < KEY_SIZE * 2 + NONCE_SIZE {
        return;
    }

    let share_a: [u8; KEY_SIZE] = data[0..KEY_SIZE].try_into().unwrap();
    let share_b: [u8; KEY_SIZE] = data[KEY_SIZE..KEY_SIZE * 2].try_into().unwrap();
    let nonce: [u8; NONCE_SIZE] = data[KEY_SIZE * 2..KEY_SIZE * 2 + NONCE_SIZE].try_into().unwrap();
    let payload = &data[KEY_SIZE * 2 + NONCE_SIZE..];

    let key = ReconstructedKey::from_shares(&share_a, &share_b);
    let mut buffer = payload.to_vec();

    // Fuzz decryption: must reject garbage without panicking or leaking memory
    let _ = AeadEngine::decrypt_in_place(&key, &nonce, b"fuzz-ad", &mut buffer);
});
