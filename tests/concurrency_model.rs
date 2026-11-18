//! Isolated Concurrency State Machine Verification & Deadlock Freedom Model
//!
//! Models the formal concurrency protocol of MemoryGuard:
//! - Strict DAG Lock Hierarchy: Tier 1 (Registry) -> Tier 2 (Container State) -> Tier 3 (Keystore)
//! - Deadlock Freedom Invariant: Locks are strictly acquired in descending tier order, never inverted.
//! - Poisoning Isolation & Anti-Resurrection under concurrent Reader/Writer/Purge interleavings.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

// =========================================================================
// 1. ISOLATED CONCURRENCY STATE MACHINE ABSTRACTION
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModelError {
    Poisoned,
}

struct ModelContainerState {
    version: u64,
    data: u64,
    poisoned: bool,
}

struct ModelKeystore {
    key_shares: Mutex<(u64, u64)>, // Tier 3 Lock
}

struct ModelContainer {
    _id: usize,
    state: RwLock<ModelContainerState>, // Tier 2 Lock
    keystore: ModelKeystore,
}

struct ModelRegistry {
    containers: Mutex<Vec<Arc<ModelContainer>>>, // Tier 1 Lock
    emergency_active: AtomicBool,
}

impl ModelContainer {
    fn new(id: usize, initial_data: u64) -> Self {
        Self {
            _id: id,
            state: RwLock::new(ModelContainerState {
                version: 1,
                data: initial_data,
                poisoned: false,
            }),
            keystore: ModelKeystore {
                key_shares: Mutex::new((100, 200)),
            },
        }
    }

    /// Reader transaction: Tier 2 (Shared) -> Tier 3 (Exclusive) -> Release Tier 3 -> Release Tier 2
    fn read(&self) -> Result<u64, ModelError> {
        let state_guard = self.state.read().map_err(|_| ModelError::Poisoned)?;
        if state_guard.poisoned {
            return Err(ModelError::Poisoned);
        }

        // Transient Key Lift: Tier 3
        let _key_guard = self.keystore.key_shares.lock().unwrap();
        // Read key, drop key guard immediately
        drop(_key_guard);

        Ok(state_guard.data)
    }

    /// Writer transaction: Tier 2 (Exclusive) -> Tier 3 (Exclusive) -> Release Tier 3 -> Release Tier 2
    fn write<F: FnOnce(&mut u64)>(&self, f: F) -> Result<(), ModelError> {
        let mut state_guard = self.state.write().map_err(|_| ModelError::Poisoned)?;
        if state_guard.poisoned {
            return Err(ModelError::Poisoned);
        }

        f(&mut state_guard.data);
        state_guard.version += 1;

        // Transient Key Lift: Tier 3
        let mut key_guard = self.keystore.key_shares.lock().unwrap();
        key_guard.0 += 1;
        key_guard.1 += 1;
        drop(key_guard);

        Ok(())
    }

    /// Emergency purge: Tier 2 (Exclusive) -> Mark Poisoned -> Zeroize -> Tier 3 (Exclusive) -> Zeroize Key
    fn emergency_purge(&self) {
        let mut state_guard = match self.state.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        state_guard.poisoned = true;
        state_guard.data = 0;
        drop(state_guard);

        let mut key_guard = match self.keystore.key_shares.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *key_guard = (0, 0);
    }
}

impl ModelRegistry {
    fn new() -> Self {
        Self {
            containers: Mutex::new(Vec::new()),
            emergency_active: AtomicBool::new(false),
        }
    }

    /// Global purge: Tier 1 (Exclusive) -> Drain -> Release Tier 1 -> For each: Tier 2 -> Tier 3
    fn purge_all(&self) {
        self.emergency_active.store(true, Ordering::SeqCst);
        let drained = {
            let mut reg = self.containers.lock().unwrap();
            let items: Vec<Arc<ModelContainer>> = reg.drain(..).collect();
            items
        }; // Tier 1 lock released HERE! Eliminates re-entrancy deadlocks.

        for c in drained {
            c.emergency_purge();
        }
    }
}

// =========================================================================
// 2. CONCURRENCY MODEL TESTS
// =========================================================================

#[test]
fn test_concurrency_model_lock_hierarchy_dag_deadlock_freedom() {
    let registry = Arc::new(ModelRegistry::new());
    let c1 = Arc::new(ModelContainer::new(1, 1000));
    let c2 = Arc::new(ModelContainer::new(2, 2000));

    {
        let mut reg = registry.containers.lock().unwrap();
        reg.push(Arc::clone(&c1));
        reg.push(Arc::clone(&c2));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();

    // 4 Concurrent Readers on c1 and c2
    for _ in 0..4 {
        let c1_clone = Arc::clone(&c1);
        let c2_clone = Arc::clone(&c2);
        let stop_clone = Arc::clone(&stop);
        handles.push(thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                let _ = c1_clone.read();
                let _ = c2_clone.read();
                thread::yield_now();
            }
        }));
    }

    // 2 Concurrent Writers on c1 and c2
    for _ in 0..2 {
        let c1_clone = Arc::clone(&c1);
        let c2_clone = Arc::clone(&c2);
        let stop_clone = Arc::clone(&stop);
        handles.push(thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                let _ = c1_clone.write(|d| *d += 1);
                let _ = c2_clone.write(|d| *d += 1);
                thread::yield_now();
            }
        }));
    }

    // 1 Thread executing intermittent global purges
    let reg_clone = Arc::clone(&registry);
    let stop_clone = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        for _ in 0..5 {
            thread::sleep(std::time::Duration::from_millis(5));
            reg_clone.purge_all();
        }
        stop_clone.store(true, Ordering::Relaxed);
    }));

    for h in handles {
        h.join()
            .expect("Worker thread panicked: deadlock detected!");
    }

    assert!(c1.state.read().unwrap().poisoned);
    assert!(c2.state.read().unwrap().poisoned);
    assert_eq!(c1.read(), Err(ModelError::Poisoned));
    assert_eq!(c2.read(), Err(ModelError::Poisoned));
}

#[test]
fn test_concurrency_model_anti_resurrection_guarantee() {
    let container = Arc::new(ModelContainer::new(10, 42));

    // Simulate Writer acquiring write lock, then interrupted by emergency purge
    let c_clone = Arc::clone(&container);
    let writer_handle = thread::spawn(move || {
        c_clone.write(|val| {
            // Simulate slow write
            thread::sleep(std::time::Duration::from_millis(10));
            *val = 9999;
        })
    });

    thread::sleep(std::time::Duration::from_millis(2));
    // Purge runs while writer is executing or queueing
    container.emergency_purge();

    let _ = writer_handle.join();

    // Invariant: After purge, container MUST remain poisoned and data MUST be 0
    let state = container.state.read().unwrap();
    assert!(state.poisoned);
    assert_eq!(
        state.data, 0,
        "Anti-resurrection violation: data resurrected after purge!"
    );
}
