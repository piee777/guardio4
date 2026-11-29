use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use memory_guard::_internal::crypto::{
    AeadEngine, ReconstructedKey, generate_nonce, generate_split_key_shares,
};
use memory_guard::*;
use std::hint::black_box;
use zeroize::{Zeroize, ZeroizeOnDrop};

// -----------------------------------------------------------------------------
// Baseline Comparison Structures
// -----------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct NormalStorage {
    value: u64,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ZeroizeStorage {
    value: u64,
}

// -----------------------------------------------------------------------------
// 1. Primitive Storage & Operations Comparison
// -----------------------------------------------------------------------------

fn bench_storage_comparison(c: &mut Criterion) {
    let mut group = c.benchmark_group("Storage_Paradigms");

    // Baseline: Normal in-memory read
    let normal = NormalStorage {
        value: 0x1234_5678_9ABC_DEF0,
    };
    group.bench_function("1_Normal_RAM_Read", |b| {
        b.iter(|| {
            let val = black_box(normal.value);
            black_box(val);
        });
    });

    // Baseline: Zeroize-backed read
    let zeroize_box = ZeroizeStorage {
        value: 0x1234_5678_9ABC_DEF0,
    };
    group.bench_function("2_Zeroize_RAM_Read", |b| {
        b.iter(|| {
            let val = black_box(zeroize_box.value);
            black_box(val);
        });
    });

    // MemoryGuard: Scoped Read (includes mprotect lift, share read, ChaCha20-Poly1305 decryption, reseal to PROT_NONE)
    let protected = 0x1234_5678_9ABC_DEF0u64
        .protect_with_policy(LockPolicy::BestEffort)
        .expect("Protection failed");

    group.bench_function("3_MemoryGuard_Scoped_Read", |b| {
        b.iter(|| {
            protected
                .with_read(|val| {
                    black_box(*val);
                })
                .expect("Read failed");
        });
    });

    // MemoryGuard: Container Construction
    group.bench_function("4_MemoryGuard_Create_Container", |b| {
        b.iter(|| {
            let c = black_box(0x1234_5678_9ABC_DEF0u64)
                .protect_with_policy(LockPolicy::BestEffort)
                .expect("Creation failed");
            black_box(c);
        });
    });

    // MemoryGuard: Scoped Write (decrypt, mutate, derive fresh keys/nonce, AEAD re-encrypt, reseal)
    let mut protected_write = 0x1234_5678_9ABC_DEF0u64
        .protect_with_policy(LockPolicy::BestEffort)
        .expect("Protection failed");

    group.bench_function("5_MemoryGuard_Scoped_Write", |b| {
        b.iter(|| {
            protected_write
                .with_write(|val| {
                    *val = val.wrapping_add(1);
                })
                .expect("Write failed");
        });
    });

    // MemoryGuard: Ciphertext Rotation
    group.bench_function("6_MemoryGuard_Rotate", |b| {
        b.iter(|| {
            protected_write.rotate().expect("Rotation failed");
        });
    });

    group.finish();
}

// -----------------------------------------------------------------------------
// 2. Cryptographic AEAD & Hardware mprotect Primitives
// -----------------------------------------------------------------------------

fn bench_crypto_and_mprotect(c: &mut Criterion) {
    let mut group = c.benchmark_group("Low_Level_Primitives");

    let (share_a, share_b) = generate_split_key_shares().expect("Key generation failed");
    let key = ReconstructedKey::from_shares(&share_a, &share_b);
    let nonce = generate_nonce().expect("Nonce generation failed");
    let ad = b"benchmark-binding";

    // AEAD Encryption
    let payload = [0x55u8; 64];
    group.bench_function("ChaCha20Poly1305_Encrypt_64B", |b| {
        b.iter(|| {
            let mut buf = payload.to_vec();
            AeadEngine::encrypt_in_place(&key, &nonce, ad, &mut buf).expect("Encryption failed");
            black_box(buf);
        });
    });

    // AEAD Decryption
    let mut cipher_buf = payload.to_vec();
    AeadEngine::encrypt_in_place(&key, &nonce, ad, &mut cipher_buf).expect("Encryption failed");

    group.bench_function("ChaCha20Poly1305_Decrypt_64B", |b| {
        b.iter(|| {
            let mut buf = cipher_buf.clone();
            AeadEngine::decrypt_in_place(&key, &nonce, ad, &mut buf).expect("Decryption failed");
            black_box(buf);
        });
    });

    // Hardware mprotect Scoped Unprotect Cycle
    let key_store = ShieldedKeyStore::new(&share_a, &share_b, &nonce, LockPolicy::BestEffort)
        .expect("ShieldedKeyStore failed");

    group.bench_function("Hardware_mprotect_Lift_Reseal_Cycle", |b| {
        b.iter(|| {
            let guard = key_store.lift().expect("Lift failed");
            black_box(guard.read_shares());
            // guard dropped -> libc::mprotect(PROT_NONE) executed
        });
    });

    group.finish();
}

// -----------------------------------------------------------------------------
// 3. Concurrent Scaling with Thread Count
// -----------------------------------------------------------------------------

fn bench_concurrent_scaling(c: &mut Criterion) {
    let mut group = c.benchmark_group("Concurrent_Scaling");

    for threads in [1, 2, 4, 8].iter() {
        let vault = EnterpriseVault::new(12345, 1_000_000.0, *b"BENCHMARK_TOKEN!", 0)
            .expect("EnterpriseVault failed");
        let shared = vault.into_shared();

        group.bench_with_input(
            BenchmarkId::new("Concurrent_Reads", threads),
            threads,
            |b, &thread_count| {
                b.iter(|| {
                    std::thread::scope(|s| {
                        for _ in 0..thread_count {
                            let vault_ref = &shared;
                            s.spawn(move || {
                                vault_ref
                                    .with_read(|data| {
                                        black_box(data.reserve_balance);
                                    })
                                    .expect("Read failed");
                            });
                        }
                    });
                });
            },
        );
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_storage_comparison,
    bench_crypto_and_mprotect,
    bench_concurrent_scaling
);
criterion_main!(benches);
