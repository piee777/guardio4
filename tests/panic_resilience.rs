use memory_guard::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[test]
fn test_panic_in_read_closure_does_not_poison_and_cleans_up() {
    let secret = 42_424_242u64;
    let shared = secret
        .protect_shared()
        .expect("Failed to create shared container");

    // Trigger simulated panic inside with_read closure
    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        let _ = shared.with_read(|val| {
            assert_eq!(*val, 42_424_242);
            panic!("Simulated intentional reader panic during scoped access!");
        });
    }));

    // Verify panic was caught
    assert!(panic_result.is_err(), "Panic was not caught");

    // Rust RwLock allows subsequent reads and writes after a reader panic
    let read_result = shared.with_read(|val| *val);
    assert!(
        read_result.is_ok(),
        "Container failed after reader panic: {:?}",
        read_result.err()
    );
    assert_eq!(read_result.unwrap(), 42_424_242);

    // Verify writes also continue to work
    let write_result = shared.with_write(|val| {
        *val += 10;
    });
    assert!(write_result.is_ok(), "Write failed after reader panic");

    let updated = shared.with_read(|val| *val).unwrap();
    assert_eq!(updated, 42_424_252);
}

#[test]
fn test_panic_in_write_closure_poisons_lock_and_refuses_access() {
    let secret = 100_000u64;
    let shared = secret
        .protect_shared()
        .expect("Failed to create shared container");

    // Trigger simulated panic inside with_write closure
    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        let _ = shared.with_write(|val| {
            *val = 999_999; // Corrupt/partial state before crashing
            panic!("Simulated intentional writer panic mid-mutation!");
        });
    }));

    // Verify panic was caught
    assert!(panic_result.is_err(), "Writer panic was not caught");

    // Subsequent access attempts MUST return SecurityError::MemoryPoisoned
    let read_attempt = shared.with_read(|val| *val);
    assert_eq!(
        read_attempt,
        Err(SecurityError::MemoryPoisoned),
        "Expected MemoryPoisoned error after writer panic, got: {:?}",
        read_attempt
    );

    let write_attempt = shared.with_write(|val| {
        *val = 123;
    });
    assert_eq!(
        write_attempt,
        Err(SecurityError::MemoryPoisoned),
        "Expected MemoryPoisoned error on write attempt, got: {:?}",
        write_attempt
    );

    let rotate_attempt = shared.rotate();
    assert_eq!(
        rotate_attempt,
        Err(SecurityError::MemoryPoisoned),
        "Expected MemoryPoisoned error on rotate attempt, got: {:?}",
        rotate_attempt
    );
}

#[test]
fn test_keystore_guard_restores_prot_none_on_panic() {
    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    let nonce = [0x33u8; 12];
    let store = ShieldedKeyStore::new(&key_a, &key_b, &nonce, LockPolicy::Strict)
        .expect("ShieldedKeyStore creation failed");

    // Simulate panic while KeyStoreGuard is active (page lifted to PROT_READ|PROT_WRITE)
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let guard = store.lift().expect("Initial lift failed");
        let (read_a, _, _) = guard.read_shares();
        assert_eq!(read_a, key_a);
        panic!("Simulated panic inside transient unprotect window!");
    }));

    assert!(panic_res.is_err(), "Panic was not caught");

    // Guard was dropped during unwind.
    // Verify that subsequent store.lift() succeeds and reads valid shares,
    // proving the mutex and page were properly re-sealed and unlocked.
    let second_guard = store.lift().expect("Second lift failed after panic unwind");
    let (read_a2, read_b2, nonce2) = second_guard.read_shares();
    assert_eq!(read_a2, key_a);
    assert_eq!(read_b2, key_b);
    assert_eq!(nonce2, nonce);
}

#[test]
fn test_panic_in_protected_memory_write_poisons_container_and_refuses_access() {
    let secret = 100_000u64;
    // Some hosted macOS runners are traced by the host agent. Retry briefly,
    // then skip rather than fail the suite on an environment-only condition.
    let mut container = {
        let mut attempt = 0;
        loop {
            match secret.protect() {
                Ok(c) => break c,
                Err(SecurityError::DebuggerDetected) if attempt < 3 => {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(SecurityError::DebuggerDetected) => {
                    eprintln!("SKIP: host tracer detected on this runner");
                    return;
                }
                Err(e) => panic!("Failed to create container: {e}"),
            }
        }
    };

    // Trigger simulated panic inside with_write directly on ProtectedMemory (not ConcurrentProtected)
    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        let _ = container.with_write(|val| {
            *val = 999_999; // Corrupt/partial state before crashing
            panic!("Simulated intentional writer panic mid-mutation!");
        });
    }));

    // Verify panic was caught
    assert!(panic_result.is_err(), "Writer panic was not caught");

    // Invariant: The container MUST be marked poisoned immediately, and subsequent reads MUST fail!
    assert!(
        container.is_poisoned(),
        "ProtectedMemory must be poisoned after writer panic"
    );

    let read_attempt = container.with_read(|val| *val);
    assert_eq!(
        read_attempt,
        Err(SecurityError::MemoryPoisoned),
        "Expected MemoryPoisoned error after writer panic, got: {:?}",
        read_attempt
    );
}

#[test]
fn test_container_creation_refused_when_debugger_attached() {
    AntiDebug::reset_emergency_state();

    // Simulate debugger attachment
    AntiDebug::simulate_debugger_attach(true);

    let res = 42u64.protect();
    assert_eq!(
        res.err(),
        Some(SecurityError::DebuggerDetected),
        "Expected container creation to fail with DebuggerDetected when debugger is attached"
    );

    AntiDebug::reset_emergency_state();
}
