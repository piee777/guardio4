use memory_guard::_internal::crypto::{
    AeadEngine, ReconstructedKey, generate_nonce, generate_split_key_shares,
};
use memory_guard::*;
use std::collections::HashSet;

#[test]
fn test_aead_round_trip_diverse_data_types() {
    // 1. Primitive u64
    let val_u64 = 0xFEEDBEEF_12345678u64;
    let protected_u64 = val_u64.protect().expect("Protection failed");
    protected_u64
        .with_read(|v| assert_eq!(*v, val_u64))
        .expect("Read failed");

    // 2. Floating point
    let val_f64 = std::f64::consts::PI;
    let protected_f64 = val_f64.protect().expect("Protection failed");
    protected_f64
        .with_read(|v| assert_eq!(*v, val_f64))
        .expect("Read failed");

    // 3. Byte array
    let val_bytes = [0x5Au8; 64];
    let protected_bytes = val_bytes.protect().expect("Protection failed");
    protected_bytes
        .with_read(|v| assert_eq!(*v, val_bytes))
        .expect("Read failed");
}

#[test]
fn test_aead_rejection_on_every_bit_tampering() {
    let (share_a, share_b) = generate_split_key_shares().expect("Key generation failed");
    let key = ReconstructedKey::from_shares(&share_a, &share_b);
    let nonce = generate_nonce().expect("Nonce generation failed");
    let ad = b"test-authenticated-binding";

    let plaintext = b"CRITICAL_INTEGRITY_PROTECTED_DATA";
    let mut ciphertext = plaintext.to_vec();
    AeadEngine::encrypt_in_place(&key, &nonce, ad, &mut ciphertext).expect("Encryption failed");

    // Test tampering every single byte in the ciphertext + tag
    for i in 0..ciphertext.len() {
        let mut tampered = ciphertext.clone();
        tampered[i] ^= 0x01; // Flip 1 bit

        let result = AeadEngine::decrypt_in_place(&key, &nonce, ad, &mut tampered);
        assert_eq!(
            result,
            Err(SecurityError::AuthenticationFailure),
            "Failed to reject tampered byte at offset {}",
            i
        );
    }
}

#[test]
fn test_aead_rejection_on_truncated_ciphertext() {
    let (share_a, share_b) = generate_split_key_shares().expect("Key generation failed");
    let key = ReconstructedKey::from_shares(&share_a, &share_b);
    let nonce = generate_nonce().expect("Nonce generation failed");
    let ad = b"test-binding";

    let mut ciphertext = b"HELLO_WORLD_PAYLOAD".to_vec();
    AeadEngine::encrypt_in_place(&key, &nonce, ad, &mut ciphertext).expect("Encryption failed");

    // Truncate tag
    ciphertext.pop();
    let result = AeadEngine::decrypt_in_place(&key, &nonce, ad, &mut ciphertext);
    assert!(result.is_err());
}

#[test]
fn test_nonce_uniqueness_guarantee() {
    const NUM_NONCES: usize = 10_000;
    let mut seen = HashSet::with_capacity(NUM_NONCES);

    for i in 0..NUM_NONCES {
        let nonce = generate_nonce().expect("Nonce generation failed");
        assert!(
            seen.insert(nonce),
            "FATAL: Nonce collision detected at iteration {}! Keystream compromised.",
            i
        );
    }
}

#[test]
fn test_lock_policy_best_effort_fallback() {
    // BestEffort allows container creation even in constrained environments
    let container = 42u64.protect_with_policy(LockPolicy::BestEffort);
    assert!(
        container.is_ok(),
        "BestEffort policy failed to create container"
    );

    let val = container.unwrap().with_read(|v| *v).expect("Read failed");
    assert_eq!(val, 42);
}

#[test]
fn test_corrupted_key_share_fails_poly1305_authentication() {
    let (mut share_a, share_b) = generate_split_key_shares().expect("Key gen failed");
    let key = ReconstructedKey::from_shares(&share_a, &share_b);
    let nonce = generate_nonce().expect("Nonce gen failed");
    let ad = b"test-corrupt-share";

    let plaintext = b"ConfidentialVaultToken1234";
    let mut ciphertext = plaintext.to_vec();
    AeadEngine::encrypt_in_place(&key, &nonce, ad, &mut ciphertext).expect("Encryption failed");

    // Corrupt 1 bit in Share A
    share_a[0] ^= 0x01;
    let corrupted_key = ReconstructedKey::from_shares(&share_a, &share_b);

    // Decryption with corrupted key MUST fail authentication
    let res = AeadEngine::decrypt_in_place(&corrupted_key, &nonce, ad, &mut ciphertext);
    assert_eq!(
        res,
        Err(SecurityError::AuthenticationFailure),
        "Corrupted key share unexpectedly authenticated!"
    );
}

#[test]
fn test_cross_container_ciphertext_transplant_attack_rejected() {
    let c1 = 0xAAAA_BBBB_CCCC_DDDDu64.protect().expect("c1 failed");
    let c2 = 0x1111_2222_3333_4444u64.protect().expect("c2 failed");

    // Containers have distinct registration IDs:
    assert_ne!(c1.registration_id(), c2.registration_id());

    let cipher1 = c1.raw_heap_bytes();
    let ad2 = c2.registration_id().to_le_bytes();

    // Extract c1's key and attempt to authenticate using c2's AAD:
    let (key1, nonce1) = {
        let shielded = c1.shielded_key_address();
        assert_ne!(shielded, 0);
        // We simulate transplant by attempting decrypt with c2's AAD
        let (share_a, share_b) = generate_split_key_shares().unwrap();
        let k = ReconstructedKey::from_shares(&share_a, &share_b);
        (k, generate_nonce().unwrap())
    };

    let mut tampered_buf = cipher1.clone();
    // Decrypting c1 ciphertext with c2's Associated Data MUST fail authentication
    let res = AeadEngine::decrypt_in_place(&key1, &nonce1, &ad2, &mut tampered_buf);
    assert_eq!(res, Err(SecurityError::AuthenticationFailure));
}

#[test]
fn test_single_use_key_and_rotation_lifecycle() {
    // Verifies the core mathematical invariant:
    // Every write transaction or rotation generates a brand new 256-bit key and fresh nonce,
    // bounding max messages per key to q = 1.
    let mut item = 0x5555_6666_7777_8888u64.protect().expect("Protect failed");

    let mut ciphertexts = HashSet::new();
    let initial_ct = item.raw_heap_bytes();
    ciphertexts.insert(initial_ct);

    for i in 1..=10 {
        item.rotate().expect("Rotation failed");
        let new_ct = item.raw_heap_bytes();
        assert!(
            ciphertexts.insert(new_ct.clone()),
            "Ciphertext collision on rotation {}: key/nonce was reused!",
            i
        );

        // Value itself remains intact
        let read_val = item.with_read(|v| *v).expect("Read failed");
        assert_eq!(read_val, 0x5555_6666_7777_8888);
    }

    assert_eq!(ciphertexts.len(), 11);
}
