#![no_main]

use libfuzzer_sys::fuzz_target;
use memory_guard::crypto::{ReconstructedKey, KEY_SIZE};

fuzz_target!(|data: &[u8]| {
    if data.len() < KEY_SIZE * 2 {
        return;
    }

    let share_a: [u8; KEY_SIZE] = data[0..KEY_SIZE].try_into().unwrap();
    let share_b: [u8; KEY_SIZE] = data[KEY_SIZE..KEY_SIZE * 2].try_into().unwrap();

    let reconstructed = ReconstructedKey::from_shares(&share_a, &share_b);
    let key_bytes = reconstructed.as_bytes();

    // Verify constant-time XOR invariant
    for i in 0..KEY_SIZE {
        assert_eq!(key_bytes[i], share_a[i] ^ share_b[i]);
    }
});
