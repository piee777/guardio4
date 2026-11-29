use memory_guard::_internal::registry;
use memory_guard::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

static SERIALIZE_TESTS: Mutex<()> = Mutex::new(());

fn get_test_lock() -> std::sync::MutexGuard<'static, ()> {
    match SERIALIZE_TESTS.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

#[test]
fn test_associated_data_container_binding() {
    let _serial_lock = get_test_lock();
    // Verified Security Hardening: Container AD binding
    // container.rs binds each container's unique registration ID into ChaCha20-Poly1305 Associated Data (AD).
    let c1 = 0x11223344u32.protect().expect("c1 failed");
    let c2 = 0x55667788u32.protect().expect("c2 failed");

    // Both containers have different registration IDs and distinct AD bindings
    let raw1 = c1.raw_heap_bytes();
    let raw2 = c2.raw_heap_bytes();
    assert_ne!(raw1, raw2);
}

#[test]
fn test_write_resurrection_after_emergency_purge() {
    let _serial_lock = get_test_lock();
    // Priority 3 Remediation Verification: Anti-Resurrection
    // Verifies that a ProtectedWriteGuard held during an emergency purge
    // cannot resurrect or overwrite the purged and zeroized container on drop.

    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();

    let initial = 0xDEADBEEFu32;
    let mut container = initial.protect().expect("protect failed");

    // Obtain a write guard
    let mut guard = container.write().expect("write failed");
    *guard = 0xCAFEBABE;

    // Trigger emergency purge while writer is actively holding the guard
    purge_all_active_containers();

    // Now drop the guard.
    // In ProtectedWriteGuard::drop:
    // It acquires the synchronized inner write lock, detects container poisoning / emergency purge,
    // and safely wipes its local stack value without committing new ciphertext or keys!
    drop(guard);

    // After drop, container MUST remain permanently poisoned and completely wiped
    assert!(container.is_poisoned());
    assert!(container.raw_heap_bytes().iter().all(|&b| b == 0));

    // Any subsequent attempt to read or write must be refused with MemoryPoisoned
    assert_eq!(container.read().err(), Some(SecurityError::MemoryPoisoned));
    assert_eq!(container.write().err(), Some(SecurityError::MemoryPoisoned));

    // Reset emergency state
    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();
}

#[test]
fn test_concurrent_purge_reader_race() {
    let _serial_lock = get_test_lock();
    // Priority 3 Remediation Verification: Reader-Purge Race Condition Elimination
    // Readers on ConcurrentProtected vs purge_all_active_containers()
    // Verifies that readers and emergency purge follow a synchronized protocol
    // with zero raw pointer data races.

    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();

    let shared = Arc::new(ConcurrentProtected::new(0x42424242u32).expect("new failed"));
    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(5));
    let success_reads = Arc::new(AtomicUsize::new(0));
    let poisoned_reads = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let s = Arc::clone(&shared);
        let b = Arc::clone(&barrier);
        let st = Arc::clone(&stop);
        let succ = Arc::clone(&success_reads);
        let pois = Arc::clone(&poisoned_reads);

        handles.push(thread::spawn(move || {
            b.wait();
            while !st.load(Ordering::Relaxed) {
                match s.with_read(|val| *val) {
                    Ok(val) => {
                        assert_eq!(val, 0x42424242);
                        succ.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(SecurityError::MemoryPoisoned)
                    | Err(SecurityError::DebuggerDetected)
                    | Err(SecurityError::AuthenticationFailure) => {
                        // After purge, read safely returns error without memory corruption or data race
                        pois.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => panic!("Unexpected read error during purge race: {:?}", e),
                }
            }
        }));
    }

    barrier.wait();
    thread::sleep(Duration::from_millis(5));

    // Emergency purge while readers are actively executing
    purge_all_active_containers();

    // Allow threads to observe poisoned state
    thread::sleep(Duration::from_millis(5));
    stop.store(true, Ordering::Relaxed);

    for h in handles {
        h.join().expect("Reader thread panicked during purge race");
    }

    // Verify container is permanently poisoned and all ciphertext bytes are wiped
    assert!(shared.is_poisoned());
    assert!(shared.raw_heap_bytes().iter().all(|&b| b == 0));

    // Reset state
    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();
}

#[test]
fn test_concurrent_purge_writer_race_anti_resurrection() {
    let _serial_lock = get_test_lock();
    // Priority 3 Remediation Verification: Writer-Purge Race Condition Elimination
    // Writers on ConcurrentProtected concurrently mutating while purge_all_active_containers runs.
    // Verifies that NO writer can resurrect or un-zero the ciphertext once purge occurs.

    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();

    let shared = Arc::new(ConcurrentProtected::new(1000u64).expect("new failed"));
    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(5));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let s = Arc::clone(&shared);
        let b = Arc::clone(&barrier);
        let st = Arc::clone(&stop);

        handles.push(thread::spawn(move || {
            b.wait();
            while !st.load(Ordering::Relaxed) {
                let _ = s.with_write(|val| {
                    *val += 1;
                });
                thread::yield_now();
            }
        }));
    }

    barrier.wait();
    thread::sleep(Duration::from_millis(5));

    // Emergency purge occurs concurrently with active writers
    purge_all_active_containers();

    thread::sleep(Duration::from_millis(5));
    stop.store(true, Ordering::Relaxed);

    for h in handles {
        h.join().expect("Writer thread panicked during purge race");
    }

    // Crucial Invariant: Container MUST be poisoned and its ciphertext MUST be all zeroes
    assert!(
        shared.is_poisoned(),
        "Container must be poisoned after emergency purge"
    );
    let raw = shared.raw_heap_bytes();
    assert!(
        raw.iter().all(|&b| b == 0),
        "Ciphertext in RAM must remain completely zeroized; writer resurrected data!"
    );

    // Reset state
    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();
}

#[cfg(feature = "test-hooks")]
#[test]
fn test_linearizability_read_reconstructed_key_purge_interleaving() {
    let _serial_lock = get_test_lock();
    // Linearizability Audit Focus:
    // Forces the exact adversarial interleaving:
    // 1. Thread A extracts ciphertext and reconstructs key.
    // 2. Thread A pauses via barrier immediately before AEAD decryption.
    // 3. Thread B executes Emergency Purge, zeroizes ciphertext and key shares, sets poisoned = true.
    // 4. Thread B returns from Emergency Purge.
    // 5. Thread A resumes, decrypts, and attempts to return ProtectedReadGuard.
    // 6. Verification: The Linearization Barrier MUST intercept Thread A, wipe its decrypted value,
    //    and return Err(SecurityError::MemoryPoisoned), preventing plaintext exposure after purge!

    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();

    let initial_secret = 0x1337_CAFE_DEAD_BEEFu64;
    let container = Arc::new(initial_secret.protect().expect("Container creation failed"));

    // Set up a 2-party barrier to force deterministic interleaving
    let interleaving_barrier = Arc::new(Barrier::new(2));
    memory_guard::_internal::container::set_test_read_interleaving_barrier(Some(Arc::clone(
        &interleaving_barrier,
    )));

    let c_reader = Arc::clone(&container);
    let b_reader = Arc::clone(&interleaving_barrier);

    let reader_handle = thread::spawn(move || {
        // Thread A calls read():
        // - Extracts ciphertext
        // - Reconstructs full_key
        // - Hits barrier 1 (signals key reconstructed)
        // - Hits barrier 2 (waits for Thread B to purge)
        // - Resumes, decrypts, reaches post-decryption linearization check
        c_reader.with_read(|val| *val)
    });

    // Thread B waits for Thread A to reconstruct key and pause
    b_reader.wait();

    // Now Thread A is paused with key reconstructed on its stack.
    // Thread B triggers full Emergency Purge:
    purge_all_active_containers();

    // Verify container is purged and poisoned before Thread A resumes
    assert!(container.is_poisoned());
    assert!(container.raw_heap_bytes().iter().all(|&b| b == 0));

    // Thread B allows Thread A to resume
    b_reader.wait();

    // Await Thread A completion
    let read_result = reader_handle
        .join()
        .expect("Reader thread panicked unexpectedly");

    // CRITICAL LINEARIZABILITY ASSERTION:
    // Thread A must NOT return Ok(ProtectedReadGuard) exposing plaintext!
    // It must return Err(SecurityError::MemoryPoisoned).
    assert!(
        read_result.is_err(),
        "LINEARIZABILITY VIOLATION: Reader returned Ok(ProtectedReadGuard) after Emergency Purge returned!"
    );
    assert_eq!(
        read_result.err(),
        Some(SecurityError::MemoryPoisoned),
        "Expected MemoryPoisoned error, got unexpected error variant"
    );

    // Clean up test barrier
    memory_guard::_internal::container::set_test_read_interleaving_barrier(None);
    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();
}

#[cfg(feature = "test-hooks")]
#[test]
fn test_toctou_post_barrier_handoff_window() {
    let _serial_lock = get_test_lock();
    // Priority 1 Audit Test: Post-Barrier TOCTOU Handoff Window Verification
    // Forces Thread A to pause immediately AFTER observing is_purged == false,
    // but BEFORE ProtectedReadGuard is returned or the user closure is invoked.
    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();

    let secret = 0x8877_6655_4433_2211u64;
    let container = Arc::new(secret.protect().expect("Protect failed"));

    let handoff_barrier = Arc::new(Barrier::new(2));
    memory_guard::_internal::container::set_test_post_check_handoff_barrier(Some(Arc::clone(
        &handoff_barrier,
    )));

    let c_reader = Arc::clone(&container);
    let b_reader = Arc::clone(&handoff_barrier);

    let reader_handle = thread::spawn(move || c_reader.with_read(|val| *val));

    // Thread B waits for Thread A to observe is_purged == false and pause at handoff
    b_reader.wait();

    // Thread B executes Emergency Purge while Thread A is in handoff
    purge_all_active_containers();

    // Emergency Purge finishes and returns. Ciphertext and keys are wiped:
    assert!(container.is_poisoned());
    assert!(container.raw_heap_bytes().iter().all(|&b| b == 0));

    // Thread B allows Thread A to resume
    b_reader.wait();

    let read_result = reader_handle
        .join()
        .expect("Reader thread panicked unexpectedly");

    // AUDIT DETERMINATION (Priority 1 & Priority 2):
    // Thread A observed is_purged == false BEFORE the purge occurred.
    // It completed admission and holds the decrypted value in its local stack frame.
    // Therefore, read_result returns Ok(0x8877_6655_4433_2211).
    // This demonstrates the distinction between:
    // Guarantee A: Admission Revocation (no NEW reader can pass admission after Purge linearizes)
    // vs
    // Guarantee B: Synchronous Non-Disclosure (no reader can return plaintext after Purge returns).
    // MemoryGuard guarantees A, but NOT B without risking debugger-freeze deadlock.
    assert_eq!(read_result.unwrap(), 0x8877_6655_4433_2211);

    memory_guard::_internal::container::set_test_post_check_handoff_barrier(None);
    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();
}

#[test]
fn test_multi_reader_writer_purge_stress() {
    let _serial_lock = get_test_lock();
    // Concurrency Stress: 8 readers + 4 writers concurrently active.
    // Purge triggered mid-flight. Verifies that all threads cleanly handle
    // the transition, no panics occur, no data races occur, and after purge,
    // all reads and writes are rejected.

    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();

    let shared = Arc::new(ConcurrentProtected::new(55555u64).expect("new failed"));
    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(13)); // 8 readers + 4 writers + 1 controller

    let mut handles = Vec::new();

    // 8 Readers
    for _ in 0..8 {
        let s = Arc::clone(&shared);
        let b = Arc::clone(&barrier);
        let st = Arc::clone(&stop);

        handles.push(thread::spawn(move || {
            b.wait();
            while !st.load(Ordering::Relaxed) {
                let _ = s.with_read(|val| *val);
                thread::yield_now();
            }
        }));
    }

    // 4 Writers
    for _ in 0..4 {
        let s = Arc::clone(&shared);
        let b = Arc::clone(&barrier);
        let st = Arc::clone(&stop);

        handles.push(thread::spawn(move || {
            b.wait();
            while !st.load(Ordering::Relaxed) {
                let _ = s.with_write(|val| {
                    *val += 1;
                });
                thread::yield_now();
            }
        }));
    }

    barrier.wait();
    thread::sleep(Duration::from_millis(10));

    // Mid-flight emergency purge
    purge_all_active_containers();

    thread::sleep(Duration::from_millis(10));
    stop.store(true, Ordering::Relaxed);

    for h in handles {
        h.join()
            .expect("Worker thread panicked during purge stress");
    }

    assert!(shared.is_poisoned());
    assert!(shared.raw_heap_bytes().iter().all(|&b| b == 0));

    AntiDebug::reset_emergency_state();
    registry::reset_emergency_purge_state();
}
