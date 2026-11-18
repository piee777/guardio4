use memory_guard::*;
use std::sync::Mutex;

static REGISTRY_TEST_MUTEX: Mutex<()> = Mutex::new(());

#[test]
fn test_active_container_registration_and_unregistration_lifecycle() {
    let _lock = REGISTRY_TEST_MUTEX.lock().unwrap();
    let baseline_count = get_active_container_count();

    // Allocate 5 distinct containers
    let c1 = 100u64.protect().expect("c1 failed");
    let c2 = 200u64.protect().expect("c2 failed");
    let c3 = 300u64.protect().expect("c3 failed");
    let c4 = 400u64.protect().expect("c4 failed");
    let c5 = 500u64.protect().expect("c5 failed");

    assert_eq!(
        get_active_container_count(),
        baseline_count + 5,
        "Active container registry count mismatch after allocation"
    );

    // Drop 3 containers
    drop(c1);
    drop(c3);
    drop(c5);

    assert_eq!(
        get_active_container_count(),
        baseline_count + 2,
        "Active container registry did not unregister dropped containers"
    );

    // Drop remaining 2 containers
    drop(c2);
    drop(c4);

    assert_eq!(
        get_active_container_count(),
        baseline_count,
        "Active container registry leaked dropped container callbacks"
    );
}

#[test]
fn test_emergency_purge_all_active_containers() {
    let _lock = REGISTRY_TEST_MUTEX.lock().unwrap();
    // Reset emergency state before test
    AntiDebug::reset_emergency_state();

    let initial_val_1 = 0x1122334455667788u64;
    let initial_val_2 = 0xAABBCCDDEEFF0011u64;

    let c1 = initial_val_1.protect().expect("c1 failed");
    let c2 = initial_val_2.protect().expect("c2 failed");

    assert!(!c1.is_poisoned());
    assert!(!c2.is_poisoned());

    // Verify ciphertext is non-zero before purge
    let cipher1_before = c1.raw_heap_bytes().to_vec();
    let cipher2_before = c2.raw_heap_bytes().to_vec();
    assert!(cipher1_before.iter().any(|&b| b != 0));
    assert!(cipher2_before.iter().any(|&b| b != 0));

    // Trigger process-wide emergency purge
    purge_all_active_containers();

    // 1. Verify all raw heap ciphertext bytes are zeroized to 0x00
    let cipher1_after = c1.raw_heap_bytes();
    let cipher2_after = c2.raw_heap_bytes();
    assert!(
        cipher1_after.iter().all(|&b| b == 0),
        "Container 1 ciphertext was not wiped to 0x00 during emergency purge!"
    );
    assert!(
        cipher2_after.iter().all(|&b| b == 0),
        "Container 2 ciphertext was not wiped to 0x00 during emergency purge!"
    );

    // 2. Verify containers are poisoned
    assert!(c1.is_poisoned(), "Container 1 not marked poisoned");
    assert!(c2.is_poisoned(), "Container 2 not marked poisoned");

    // 3. Verify subsequent read attempts are refused
    let read_res1 = c1.read();
    assert!(
        read_res1.is_err(),
        "Read succeeded on emergency-purged container 1!"
    );

    let read_res2 = c2.read();
    assert!(
        read_res2.is_err(),
        "Read succeeded on emergency-purged container 2!"
    );

    // 4. Verify registry was cleared
    assert_eq!(
        get_active_container_count(),
        0,
        "Registry was not cleared after purge_all_active_containers"
    );

    // Reset emergency state so other tests can proceed cleanly
    AntiDebug::reset_emergency_state();
}
