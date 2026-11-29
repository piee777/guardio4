use memory_guard::*;

#[test]
fn test_registry_mutex_poisoning_resilience() {
    // Verified Security Hardening: Registry Mutex Poisoning Recovery
    // In src/registry.rs:
    // Registry functions recover from poisoned mutexes via .into_inner(),
    // ensuring a panic in one callback does not disable subsequent container purges.

    AntiDebug::reset_emergency_state();

    // 1. Simulate a panic occurring inside an active container's purge callback
    let _ = std::panic::catch_unwind(|| {
        let _ = memory_guard::_internal::registry::register_active_container(Box::new(|| {
            panic!("Critical panic inside purge callback while holding registry lock");
        }));
        purge_all_active_containers();
    });

    // 2. Allocate a new high-security container
    let secret = 0x1337C0DEu32.protect().expect("protect failed");
    assert!(!secret.is_poisoned());

    // 3. Trigger emergency purge
    purge_all_active_containers();

    // 4. Verify that the emergency purge succeeded despite prior lock poisoning
    let raw_bytes = secret.raw_heap_bytes();
    let is_zeroed = raw_bytes.iter().all(|&b| b == 0);

    assert!(
        is_zeroed,
        "Secret must be zeroized: Registry lock poisoning recovery ensures purge executes."
    );
    assert!(
        secret.is_poisoned(),
        "Container must be marked poisoned after emergency purge."
    );
}
