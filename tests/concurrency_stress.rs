use memory_guard::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

fn run_concurrency_stress(
    num_readers: usize,
    num_writers: usize,
    num_rotators: usize,
    iterations_per_writer: u64,
) {
    let initial_balance = 1_000_000.00f64;
    let initial_vault_id = 99001122u64;
    let initial_token = *b"INITIAL_TOKEN_16";

    let vault = EnterpriseVault::new(initial_vault_id, initial_balance, initial_token, 0)
        .expect("Failed to initialize EnterpriseVault");
    let shared_vault = vault.into_shared();

    let total_workers = num_readers + num_writers + num_rotators;
    let deposit_per_write = 100.0f64;

    let barrier = Arc::new(Barrier::new(total_workers));
    let stop_signal = Arc::new(AtomicBool::new(false));
    let total_successful_reads = Arc::new(AtomicU64::new(0));
    let total_successful_rotations = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(total_workers);

    // 1. Readers
    for _ in 0..num_readers {
        let vault_clone = Arc::clone(&shared_vault);
        let barrier_clone = Arc::clone(&barrier);
        let stop_clone = Arc::clone(&stop_signal);
        let reads_counter = Arc::clone(&total_successful_reads);

        handles.push(thread::spawn(move || {
            barrier_clone.wait();
            while !stop_clone.load(Ordering::Relaxed) {
                let res = vault_clone.with_read(|data| {
                    assert_eq!(data.vault_id, initial_vault_id);
                    assert!(data.reserve_balance >= initial_balance);
                });
                assert!(res.is_ok(), "Reader failed: {:?}", res.err());
                reads_counter.fetch_add(1, Ordering::Relaxed);
                thread::yield_now();
            }
        }));
    }

    // 2. Writers
    for _ in 0..num_writers {
        let vault_clone = Arc::clone(&shared_vault);
        let barrier_clone = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            barrier_clone.wait();
            for _ in 0..iterations_per_writer {
                let res = vault_clone.with_write(|data| {
                    data.reserve_balance += deposit_per_write;
                    data.transaction_counter += 1;
                    data.operational_token = *b"ACTIVE_MUTATION!";
                });
                assert!(res.is_ok(), "Writer failed: {:?}", res.err());
                thread::yield_now();
            }
        }));
    }

    // 3. Rotators
    for _ in 0..num_rotators {
        let vault_clone = Arc::clone(&shared_vault);
        let barrier_clone = Arc::clone(&barrier);
        let stop_clone = Arc::clone(&stop_signal);
        let rotations_counter = Arc::clone(&total_successful_rotations);

        handles.push(thread::spawn(move || {
            barrier_clone.wait();
            while !stop_clone.load(Ordering::Relaxed) {
                let res = vault_clone.rotate();
                assert!(res.is_ok(), "Rotator failed: {:?}", res.err());
                rotations_counter.fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(1));
            }
        }));
    }

    // Join writers first
    for handle in handles.drain(num_readers..num_readers + num_writers) {
        handle.join().expect("Writer thread panicked unexpectedly");
    }

    // Stop readers and rotators cleanly
    stop_signal.store(true, Ordering::Relaxed);

    for handle in handles {
        handle.join().expect("Worker thread panicked unexpectedly");
    }

    // Final state consistency check
    let expected_txs = (num_writers as u64) * iterations_per_writer;
    let expected_balance = initial_balance + (expected_txs as f64 * deposit_per_write);

    shared_vault
        .with_read(|final_data| {
            assert_eq!(final_data.vault_id, initial_vault_id, "Vault ID corrupted");
            assert_eq!(
                final_data.transaction_counter, expected_txs,
                "Tx counter mismatch"
            );
            assert!(
                (final_data.reserve_balance - expected_balance).abs() < 1e-4,
                "Balance mismatch"
            );
        })
        .expect("Final read failed");
}

#[test]
fn test_concurrency_1_thread() {
    run_concurrency_stress(0, 1, 0, 50);
}

#[test]
fn test_concurrency_2_threads() {
    run_concurrency_stress(1, 1, 0, 25);
}

#[test]
fn test_concurrency_8_threads() {
    run_concurrency_stress(4, 2, 2, 20);
}

#[test]
fn test_concurrency_16_threads_hammer() {
    run_concurrency_stress(8, 4, 4, 15);
}

#[test]
fn test_concurrency_32_threads_burst() {
    run_concurrency_stress(16, 8, 8, 10);
}

#[test]
fn test_concurrency_64_threads_extreme() {
    run_concurrency_stress(32, 16, 16, 5);
}
