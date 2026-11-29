use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

/// Trait implemented by protected memory containers to handle emergency zeroization.
#[allow(dead_code)]
pub trait ContainerPurgeHandler: Send + Sync {
    /// Zeroizes keys, ciphertexts, and permanently poisons the container.
    fn emergency_purge(&self);
}

pub type PurgeCallback = Box<dyn Fn() + Send + Sync>;

static ACTIVE_CONTAINERS: OnceLock<Mutex<Vec<(usize, PurgeCallback)>>> = OnceLock::new();
static NEXT_CONTAINER_ID: AtomicUsize = AtomicUsize::new(1);
static EMERGENCY_ZEROIZE_ACTIVE: AtomicBool = AtomicBool::new(false);

fn get_registry() -> &'static Mutex<Vec<(usize, PurgeCallback)>> {
    ACTIVE_CONTAINERS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Allocates a new unique container registration ID.
pub fn allocate_container_id() -> usize {
    NEXT_CONTAINER_ID.fetch_add(1, Ordering::SeqCst)
}

/// Registers an already allocated container ID with its purge callback.
pub fn register_active_container_with_id(id: usize, purge_fn: PurgeCallback) {
    let mut reg = match get_registry().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    reg.push((id, purge_fn));
}

/// Registers a container's purge callback with the global active container registry.
#[allow(dead_code)]
pub fn register_active_container(purge_fn: PurgeCallback) -> usize {
    let id = allocate_container_id();
    register_active_container_with_id(id, purge_fn);
    id
}

/// Unregisters a container from the global active container registry upon drop.
pub fn unregister_active_container(id: usize) {
    let mut reg = match get_registry().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    reg.retain(|(item_id, _)| *item_id != id);
}

/// Returns the current number of active containers registered in the process.
pub fn get_active_container_count() -> usize {
    match get_registry().lock() {
        Ok(r) => r.len(),
        Err(poisoned) => poisoned.into_inner().len(),
    }
}

/// Triggers emergency zeroization across all registered active containers.
pub fn purge_all_active_containers() {
    EMERGENCY_ZEROIZE_ACTIVE.store(true, Ordering::SeqCst);
    let callbacks: Vec<(usize, PurgeCallback)> = {
        let mut reg = match get_registry().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        reg.drain(..).collect()
    };

    // Execute purge callbacks with lock released to prevent re-entrancy deadlocks,
    // and catch unwinds so a panic in one container does not abort purging remaining containers.
    for (_, purge_fn) in callbacks {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            purge_fn();
        }));
    }
}

/// Checks if emergency zeroization has been activated.
#[inline(always)]
pub fn is_emergency_purge_active() -> bool {
    EMERGENCY_ZEROIZE_ACTIVE.load(Ordering::SeqCst)
}

/// Resets the global emergency purge flag (primarily used for test harness teardown).
pub fn reset_emergency_purge_state() {
    EMERGENCY_ZEROIZE_ACTIVE.store(false, Ordering::SeqCst);
}
