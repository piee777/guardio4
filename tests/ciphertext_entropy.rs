use memory_guard::*;
use std::collections::HashSet;

fn count_bit_differences(a: &[u8], b: &[u8]) -> usize {
    assert_eq!(a.len(), b.len());
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (x ^ y).count_ones() as usize)
        .sum()
}

#[test]
fn test_ciphertext_changes_on_every_rotation() {
    let secret_value = 0xDEAD_BEEF_CAFE_BABE_u64;
    let mut protected = secret_value.protect().expect("Protection failed");

    // Verify initial raw heap bytes are NOT plaintext
    let initial_cipher = protected.raw_heap_bytes().to_vec();
    let plaintext_bytes = secret_value.to_le_bytes();

    // With AEAD, ciphertext is size + 16 bytes (Poly1305 tag)
    assert_eq!(initial_cipher.len(), plaintext_bytes.len() + TAG_SIZE);
    assert_ne!(
        &initial_cipher[..plaintext_bytes.len()],
        plaintext_bytes.as_slice()
    );

    let mut snapshots: Vec<Vec<u8>> = Vec::new();
    snapshots.push(initial_cipher);

    // Perform 10 consecutive rotations without mutating the underlying value
    const ROTATION_COUNT: usize = 10;
    for i in 1..=ROTATION_COUNT {
        protected.rotate().expect("Rotation failed");
        let current_cipher = protected.raw_heap_bytes().to_vec();
        snapshots.push(current_cipher.clone());

        // Value must remain unchanged upon read
        let read_val = protected.with_read(|v| *v).expect("Read failed");
        assert_eq!(
            read_val, secret_value,
            "Value corrupted after rotation #{}",
            i
        );
    }

    // Verify all 11 snapshots are globally unique (no repeating keystreams/nonces)
    let mut unique_snapshots = HashSet::new();
    for (idx, snap) in snapshots.iter().enumerate() {
        assert!(
            unique_snapshots.insert(snap.clone()),
            "Duplicate ciphertext detected at snapshot index {}! Nonce collision.",
            idx
        );
    }

    // Verify high bit diffusion between consecutive snapshots
    let total_bits = (std::mem::size_of::<u64>() + TAG_SIZE) * 8; // (8 + 16) * 8 = 192 bits
    for i in 1..snapshots.len() {
        let diff_bits = count_bit_differences(&snapshots[i - 1], &snapshots[i]);
        // Strong diffusion across ChaCha20-Poly1305 (expecting ~35% - 65% bit flips)
        assert!(
            (40..=150).contains(&diff_bits),
            "Insufficient bit diffusion between rotation {} and {}: {}/{} bits flipped",
            i - 1,
            i,
            diff_bits,
            total_bits
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C)]
struct AccountRecord {
    balance: f64,
    seq: u64,
}

unsafe impl ProtectedValue for AccountRecord {
    fn copy_to_slice(&self, dest: &mut [u8]) {
        assert_eq!(dest.len(), 16);
        self.balance.copy_to_slice(&mut dest[0..8]);
        self.seq.copy_to_slice(&mut dest[8..16]);
    }

    fn from_slice(src: &[u8]) -> Result<Self, SecurityError> {
        if src.len() != 16 {
            return Err(SecurityError::InvalidRepresentation(
                "Slice length mismatch for AccountRecord".into(),
            ));
        }
        let balance = f64::from_slice(&src[0..8])?;
        let seq = u64::from_slice(&src[8..16])?;
        Ok(Self { balance, seq })
    }
}

#[test]
fn test_ciphertext_changes_on_every_write_transaction() {
    let initial_record = AccountRecord {
        balance: 50_000.0,
        seq: 1,
    };

    let mut protected = initial_record.protect().expect("Protection failed");
    let cipher_before_write = protected.raw_heap_bytes().to_vec();

    // Perform write transaction
    protected
        .with_write(|acc| {
            acc.balance += 15_000.0;
            acc.seq += 1;
        })
        .expect("Write transaction failed");

    let cipher_after_write = protected.raw_heap_bytes().to_vec();

    // Verify ciphertext mutated
    assert_ne!(
        cipher_before_write, cipher_after_write,
        "Raw heap ciphertext did not mutate after with_write transaction!"
    );

    // Verify updated value decrypts accurately
    protected
        .with_read(|acc| {
            assert_eq!(acc.balance, 65_000.0);
            assert_eq!(acc.seq, 2);
        })
        .expect("Read transaction failed");
}

#[test]
fn test_concurrent_protected_ciphertext_rotation() {
    let vault = EnterpriseVault::new(12345, 999.0, *b"TOKEN_TEST_BYTES", 100)
        .expect("EnterpriseVault creation failed");
    let shared = vault.into_shared();

    let cipher_initial = shared.raw_heap_bytes();
    assert!(!cipher_initial.is_empty());

    shared.rotate().expect("Concurrent rotate failed");
    let cipher_after_rotate = shared.raw_heap_bytes();

    assert_ne!(
        cipher_initial, cipher_after_rotate,
        "ConcurrentProtected raw heap bytes did not change after rotate()"
    );

    shared
        .with_read(|v| {
            assert_eq!(v.vault_id, 12345);
            assert_eq!(v.reserve_balance, 999.0);
            assert_eq!(v.transaction_counter, 100);
        })
        .expect("Read after concurrent rotate failed");
}
