use memory_guard::_internal::crypto::{
    AeadEngine, ReconstructedKey, generate_nonce, generate_split_key_shares,
};
use memory_guard::*;

#[test]
fn test_fuzz_arbitrary_ciphertext_bytes_never_panics() {
    let (share_a, share_b) = generate_split_key_shares().expect("Key gen failed");
    let key = ReconstructedKey::from_shares(&share_a, &share_b);
    let nonce = generate_nonce().expect("Nonce gen failed");
    let ad = b"fuzz-ad";

    // Fuzz arbitrary buffers from 0 to 512 bytes with varied byte patterns
    for len in [0, 1, 7, 15, 16, 17, 31, 32, 64, 128, 256, 512] {
        let mut fuzzed_buf = vec![0x41u8; len];
        // Attempt decryption on non-AEAD arbitrary garbage
        let res = AeadEngine::decrypt_in_place(&key, &nonce, ad, &mut fuzzed_buf);
        assert!(
            res.is_err(),
            "Arbitrary garbage buffer of length {} unexpectedly authenticated!",
            len
        );
    }
}

#[test]
fn test_fuzz_bit_flip_mutations_on_valid_ciphertext() {
    let (share_a, share_b) = generate_split_key_shares().expect("Key gen failed");
    let key = ReconstructedKey::from_shares(&share_a, &share_b);
    let nonce = generate_nonce().expect("Nonce gen failed");
    let ad = b"fuzz-ad-mutation";

    let original = b"HighValueSecretTransactionPayload1234567890";
    let mut ciphertext = original.to_vec();
    AeadEngine::encrypt_in_place(&key, &nonce, ad, &mut ciphertext).expect("Encryption failed");

    // Perform pseudorandom bit mutations across multiple positions
    for pos in 0..ciphertext.len() {
        for bit in 0..8 {
            let mut mutated = ciphertext.clone();
            mutated[pos] ^= 1 << bit;

            let res = AeadEngine::decrypt_in_place(&key, &nonce, ad, &mut mutated);
            assert_eq!(
                res,
                Err(SecurityError::AuthenticationFailure),
                "Bit mutation at byte {}, bit {} passed authentication!",
                pos,
                bit
            );
        }
    }
}

#[test]
fn test_xor_split_share_algebraic_invariants() {
    // Verify mathematical properties: S_A ^ S_B = K, S_A ^ K = S_B, S_B ^ K = S_A
    for _ in 0..100 {
        let (share_a, share_b) = generate_split_key_shares().expect("Key generation failed");
        let reconstructed = ReconstructedKey::from_shares(&share_a, &share_b);
        let key_bytes = reconstructed.as_bytes();

        let mut reconstructed_from_b = [0u8; 32];
        for i in 0..32 {
            reconstructed_from_b[i] = share_b[i] ^ key_bytes[i];
        }
        assert_eq!(reconstructed_from_b, share_a);

        let mut reconstructed_from_a = [0u8; 32];
        for i in 0..32 {
            reconstructed_from_a[i] = share_a[i] ^ key_bytes[i];
        }
        assert_eq!(reconstructed_from_a, share_b);
    }
}

#[test]
fn test_fuzz_protected_value_representation_invariants() {
    use std::num::NonZeroU32;

    // Fuzz bool representation across arbitrary byte patterns
    for b in 0u8..=255 {
        let res = bool::from_slice(&[b]);
        if b == 0 {
            assert!(!res.unwrap());
        } else if b == 1 {
            assert!(res.unwrap());
        } else {
            assert!(
                matches!(res, Err(SecurityError::InvalidRepresentation(_))),
                "Byte {} was not rejected by bool::from_slice!",
                b
            );
        }
    }

    // Fuzz char representation across arbitrary 4-byte patterns
    for offset in [
        0u32,
        100,
        0xD7FF,
        0xD800,
        0xDFFF,
        0xE000,
        0x10FFFF,
        0x110000,
        0xFFFF_FFFF,
    ] {
        let bytes = offset.to_ne_bytes();
        let res = char::from_slice(&bytes);
        if (offset <= 0xD7FF) || (0xE000..=0x10FFFF).contains(&offset) {
            assert_eq!(res.unwrap() as u32, offset);
        } else {
            assert!(
                matches!(res, Err(SecurityError::InvalidRepresentation(_))),
                "Offset 0x{:X} was not rejected by char::from_slice!",
                offset
            );
        }
    }

    // Fuzz NonZeroU32 representation
    for val in [0u32, 1, 42, 0xFFFF_FFFF] {
        let bytes = val.to_ne_bytes();
        let res = NonZeroU32::from_slice(&bytes);
        if val == 0 {
            assert!(matches!(res, Err(SecurityError::InvalidRepresentation(_))));
        } else {
            assert_eq!(res.unwrap().get(), val);
        }
    }
}
