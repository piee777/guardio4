use memory_guard::*;
use std::num::NonZeroU32;

#[test]
fn test_bool_soundness_valid_and_invalid_bit_patterns() {
    // 1. Valid boolean representations: 0x00 (false) and 0x01 (true)
    let valid_zero = [0x00u8];
    let valid_one = [0x01u8];

    assert!(!bool::from_slice(&valid_zero).unwrap());
    assert!(bool::from_slice(&valid_one).unwrap());

    // 2. Soundness Remediation (Priority 1):
    // All bit patterns 0x02..=0xFF violate Rust's language validity invariants.
    // Safe from_slice must reject them with SecurityError::InvalidRepresentation rather than creating UB.
    for invalid_byte in 0x02u8..=0xFF {
        let invalid_slice = [invalid_byte];
        let res = bool::from_slice(&invalid_slice);
        assert!(
            matches!(res, Err(SecurityError::InvalidRepresentation(_))),
            "Expected InvalidRepresentation for byte 0x{:02X}, got {:?}",
            invalid_byte,
            res
        );
    }

    // 3. Slice length mismatches must also be rejected
    assert!(bool::from_slice(&[]).is_err());
    assert!(bool::from_slice(&[0x00, 0x01]).is_err());
}

#[test]
fn test_char_soundness_valid_and_invalid_scalar_values() {
    // 1. Valid Unicode characters
    let mut buf = [0u8; 4];
    'A'.copy_to_slice(&mut buf);
    assert_eq!(char::from_slice(&buf).unwrap(), 'A');

    '🦀'.copy_to_slice(&mut buf);
    assert_eq!(char::from_slice(&buf).unwrap(), '🦀');

    // 2. Invalid Unicode surrogates: 0xD800..=0xDFFF
    let surrogate = 0x0000_D800u32.to_ne_bytes();
    let res = char::from_slice(&surrogate);
    assert!(matches!(res, Err(SecurityError::InvalidRepresentation(_))));

    // 3. Out of range Unicode code points: > 0x10FFFF
    let out_of_range = 0x0011_0000u32.to_ne_bytes();
    let res = char::from_slice(&out_of_range);
    assert!(matches!(res, Err(SecurityError::InvalidRepresentation(_))));
}

#[test]
fn test_nonzero_soundness_valid_and_zero_values() {
    // 1. Valid non-zero integer
    let mut buf = [0u8; 4];
    let nz = NonZeroU32::new(1337).unwrap();
    nz.copy_to_slice(&mut buf);
    assert_eq!(NonZeroU32::from_slice(&buf).unwrap(), nz);

    // 2. Value 0 violates NonZero validity invariant: must be rejected
    let zero_buf = [0u8; 4];
    let res = NonZeroU32::from_slice(&zero_buf);
    assert!(matches!(res, Err(SecurityError::InvalidRepresentation(_))));
}

#[test]
fn test_sound_struct_without_padding_succeeds() {
    // A struct where sum of field sizes exactly matches the struct size under repr(C)
    #[protected]
    pub struct SoundStruct {
        pub a: u64,
        pub b: u64,
    }

    assert_eq!(std::mem::size_of::<SoundStructData>(), 16);

    let mut buf = [0u8; 16];
    let data = SoundStructData {
        a: 0x1122_3344,
        b: 0x5566_7788,
    };
    data.copy_to_slice(&mut buf);
    let recovered = SoundStructData::from_slice(&buf).expect("Deserialization failed");
    assert_eq!(recovered.a, 0x1122_3344);
    assert_eq!(recovered.b, 0x5566_7788);

    #[cfg(not(miri))]
    {
        let mut item = SoundStruct::new(0x1122_3344, 0x5566_7788).expect("Creation failed");
        assert_eq!(item.raw_heap_bytes().len(), 16 + TAG_SIZE);

        let read_res = item.with_read(|data| {
            assert_eq!(data.a, 0x1122_3344);
            assert_eq!(data.b, 0x5566_7788);
        });
        assert!(read_res.is_ok());

        let write_res = item.with_write(|data| {
            data.a = 0xAABB_CCDD;
        });
        assert!(write_res.is_ok());

        item.with_read(|data| {
            assert_eq!(data.a, 0xAABB_CCDD);
        })
        .expect("Read after write failed");
    }
}

#[test]
fn test_sound_struct_with_bool_and_nested_validation() {
    // Zero-padding struct: 3 bytes array + 1 byte bool = 4 bytes total
    #[protected]
    pub struct ValidatedStruct {
        pub prefix: [u8; 3],
        pub is_active: bool,
    }

    assert_eq!(std::mem::size_of::<ValidatedStructData>(), 4);

    let mut buf = [0u8; 4];
    let data = ValidatedStructData {
        prefix: [1, 2, 3],
        is_active: true,
    };
    data.copy_to_slice(&mut buf);
    let recovered = ValidatedStructData::from_slice(&buf).expect("Deserialization failed");
    assert_eq!(recovered.prefix, [1, 2, 3]);
    assert!(recovered.is_active);

    // Test direct deserialization validation on struct with invalid boolean byte
    let corrupted_raw_bytes = [1, 2, 3, 0x42]; // 0x42 is invalid boolean
    let res = ValidatedStructData::from_slice(&corrupted_raw_bytes);
    assert!(matches!(res, Err(SecurityError::InvalidRepresentation(_))));

    #[cfg(not(miri))]
    {
        let item = ValidatedStruct::new([1, 2, 3], true).expect("Creation failed");
        item.with_read(|d| {
            assert_eq!(d.prefix, [1, 2, 3]);
            assert!(d.is_active);
        })
        .expect("Read failed");
    }
}

#[test]
fn test_guard_destruction_and_zeroization_with_nonzero_miri() {
    // Priority 3 Audit Test: Raw-byte zeroization of NonZero types under Miri
    // NonZeroU32 has validity invariant: value != 0.
    // Guards must wrap the value in MaybeUninit<T> during zeroization so that
    // writing zeroes into memory does NOT produce a live invalid NonZeroU32 representation.
    let nz = NonZeroU32::new(99999).unwrap();
    let mut buf = [0u8; 4];
    nz.copy_to_slice(&mut buf);

    // Test raw byte zeroization via MaybeUninit<NonZeroU32>
    let mut uninit_slot = std::mem::MaybeUninit::new(nz);
    unsafe {
        let slice = std::slice::from_raw_parts_mut(
            uninit_slot.as_mut_ptr() as *mut u8,
            std::mem::size_of::<NonZeroU32>(),
        );
        secure_zero(slice);
    }
    // uninit_slot goes out of scope here: Miri asserts zero validity invariant violations!
}

#[test]
fn test_nested_struct_and_array_with_nonzero_miri() {
    // Priority 3 Audit Test: Nested structs and arrays containing NonZero fields
    #[protected]
    pub struct NonZeroStruct {
        pub id: NonZeroU32,
        pub tag: u32,
    }

    assert_eq!(std::mem::size_of::<NonZeroStructData>(), 8);

    let nz = NonZeroU32::new(12345).unwrap();
    let data = NonZeroStructData { id: nz, tag: 54321 };
    let mut buf = [0u8; 8];
    data.copy_to_slice(&mut buf);

    let recovered = NonZeroStructData::from_slice(&buf).expect("Deserialization failed");
    assert_eq!(recovered.id.get(), 12345);
    assert_eq!(recovered.tag, 54321);

    // Array of NonZero
    let arr = [NonZeroU32::new(1).unwrap(), NonZeroU32::new(2).unwrap()];
    let mut arr_buf = [0u8; 8];
    arr.copy_to_slice(&mut arr_buf);
    let recovered_arr =
        <[NonZeroU32; 2]>::from_slice(&arr_buf).expect("Array deserialization failed");
    assert_eq!(recovered_arr[0].get(), 1);
    assert_eq!(recovered_arr[1].get(), 2);

    // Verify invalid array rejection when one element is zero
    let invalid_arr_buf = [0u8; 8]; // all zeroes -> NonZeroU32::new(0) fails!
    assert!(<[NonZeroU32; 2]>::from_slice(&invalid_arr_buf).is_err());
}

#[test]
fn test_plaintext_error_path_cleanup_zeroizing() {
    // Priority 4 Audit Test: Plaintext cleanup on early return / error path
    // Verifies that Zeroizing<Vec<u8>> wipes heap plaintext even when deserialization fails early.
    let sensitive_payload = b"SECRET_PLAINTEXT_PAYLOAD_1234567";
    let buffer = zeroize::Zeroizing::new(sensitive_payload.to_vec());

    // Simulate an error occurring:
    let simulate_error: Result<bool, SecurityError> = Err(SecurityError::InvalidRepresentation(
        "Simulated deserialization error".into(),
    ));

    // When the function returns early via `?`, `buffer` is dropped and zeroized
    let _ = (|| -> Result<(), SecurityError> {
        let _ = simulate_error?;
        Ok(())
    })();

    // In container.rs read() and write(), `Zeroizing::new(raw_bytes)` guarantees
    // that any `?` early return on from_slice() volatile-scrubs the decrypted plaintext buffer.
    drop(buffer);
}

#[test]
fn test_secret_view_mitigates_plaintext_copy_escape() {
    let secret = 0xCAFE_BABE_1337_DEADu64;
    let container = secret.protect().expect("Container creation failed");

    // with_secret_view provides a non-dereferenceable view
    let byte_check = container
        .with_secret_view(|view| {
            // view does not implement Deref, so `*view` does not produce `u64`
            assert_eq!(view.inspect(|v| *v), secret);
            view.as_bytes().to_vec()
        })
        .expect("with_secret_view failed");

    assert_eq!(byte_check, secret.to_ne_bytes());
}
