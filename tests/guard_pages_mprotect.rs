use memory_guard::crypto::generate_secure_bytes;
use memory_guard::platform::*;
use memory_guard::*;

#[test]
fn test_shielded_key_store_page_alignment_and_guard_bounds() {
    let page_size = get_system_page_size();
    let key_a = [0xAAu8; 32];
    let key_b = [0xBBu8; 32];
    let nonce = [0xCCu8; 12];

    let store = ShieldedKeyStore::new(&key_a, &key_b, &nonce, LockPolicy::Strict)
        .expect("Failed to initialize ShieldedKeyStore");

    let base_addr = store.base_address();
    let payload_addr = store.payload_address();

    // Verify page alignment
    assert_eq!(base_addr % page_size, 0, "Base pointer is not page-aligned");
    assert_eq!(
        payload_addr % page_size,
        0,
        "Payload pointer is not page-aligned"
    );

    // Verify layout: For MmapProtNone, Payload page is exactly 1 page above base page (lower guard)
    if store.backend() == KeyStoreBackend::MmapProtNone {
        assert_eq!(
            payload_addr - base_addr,
            page_size,
            "Payload page is not adjacent to lower guard page"
        );
    }

    // Verify reading key shares through RAII lifter
    {
        let guard = store.lift().expect("Failed to lift key store page");
        let (read_a, read_b, read_nonce) = guard.read_shares();
        assert_eq!(read_a, key_a);
        assert_eq!(read_b, key_b);
        assert_eq!(read_nonce, nonce);
    } // guard dropped -> page re-sealed to PROT_NONE
}

#[test]
fn test_split_key_xor_reconstruction() {
    let full_key = [0x55u8; 32];
    let mut key_a = [0u8; 32];
    let mut key_b = [0u8; 32];

    // Generate split shares: key = share_a ^ share_b
    let entropy_a = generate_secure_bytes::<32>().expect("Entropy failed");
    key_a.copy_from_slice(&entropy_a);
    for i in 0..32 {
        key_b[i] = full_key[i] ^ key_a[i];
    }

    let nonce = [0x12u8; 12];
    let store = ShieldedKeyStore::new(&key_a, &key_b, &nonce, LockPolicy::Strict)
        .expect("Failed to create ShieldedKeyStore");

    // Lift and reconstruct
    let (reconstructed_key, recovered_nonce) = {
        let guard = store.lift().expect("Failed to lift key store");
        guard.reconstruct_key()
    };

    assert_eq!(
        reconstructed_key.as_bytes(),
        &full_key,
        "Split key XOR reconstruction mismatch"
    );
    assert_eq!(recovered_nonce, nonce, "Nonce mismatch");
}

#[test]
fn test_shielded_key_store_emergency_zeroize() {
    let key_a = [0x99u8; 32];
    let key_b = [0x88u8; 32];
    let nonce = [0x77u8; 12];

    let store = ShieldedKeyStore::new(&key_a, &key_b, &nonce, LockPolicy::Strict)
        .expect("Failed to initialize ShieldedKeyStore");

    // Verify shares exist prior to zeroization
    {
        let guard = store.lift().expect("Lift failed");
        let (a, b, n) = guard.read_shares();
        assert_eq!(a, key_a);
        assert_eq!(b, key_b);
        assert_eq!(n, nonce);
    }

    // Trigger emergency zeroize
    store.emergency_zeroize();

    // Verify shares are wiped to 0x00
    {
        let guard = store.lift().expect("Lift failed");
        let (a, b, n) = guard.read_shares();
        assert_eq!(a, [0u8; 32], "Key share A not zeroized");
        assert_eq!(b, [0u8; 32], "Key share B not zeroized");
        assert_eq!(n, [0u8; 12], "Nonce not zeroized");
    }
}

#[test]
fn test_platform_memory_primitives_strict_boundary_validation() {
    let page_size = get_system_page_size();

    // 1. allocate_guarded_pages rejects 0 and unaligned lengths
    assert!(allocate_guarded_pages(0).is_err());
    assert!(allocate_guarded_pages(page_size - 1).is_err());
    assert!(allocate_guarded_pages(page_size + 1).is_err());

    // 2. allocate_guarded_pages succeeds with valid page multiple
    let valid_ptr = allocate_guarded_pages(page_size * 2).expect("mmap failed");
    assert!(!valid_ptr.is_null());
    assert_eq!((valid_ptr as usize) % page_size, 0);

    // 3. set_page_protection rejects null pointer or zero length
    assert!(
        set_page_protection(std::ptr::null_mut(), page_size, PageProtection::NoAccess).is_err()
    );
    assert!(set_page_protection(valid_ptr, 0, PageProtection::NoAccess).is_err());

    // 4. deallocate_guarded_pages rejects unaligned pointers or lengths
    let unaligned_ptr = unsafe { valid_ptr.add(1) };
    assert!(deallocate_guarded_pages(unaligned_ptr, page_size * 2).is_err());
    assert!(deallocate_guarded_pages(valid_ptr, (page_size * 2) - 1).is_err());

    // 5. Clean deallocation of valid allocation
    assert!(deallocate_guarded_pages(valid_ptr, page_size * 2).is_ok());
}
