# Reference: Concurrency, Lock Hierarchies & Thread-Safety in Rust

This reference documents the security rules for concurrency, deadlock prevention, lock hierarchy design, panic isolation (poisoning), and soundness of `Send`/`Sync` implementations.

---

## 1. Lock Hierarchy & Deadlock Prevention

Deadlocks occur when threads acquire multiple locks in different orders (the classic ABBA deadlock).

### The Invariant:
> **All locks across the entire system must form a strict Directed Acyclic Graph (DAG) and be acquired in a single deterministic global order.**

### Canonical MemoryGuard Lock Hierarchy:
```
Tier 1: ContainerRegistry Mutex (Global lock for registration / purge)
   │
   ▼
Tier 2: Container RwLock (Per-container write/read lock)
   │
   ▼
Tier 3: KeyStoreGuard Mutex (Hardware page lift serialization lock)
```

### Audit Rules:
1. **Never Invert:** Code holding Tier 3 (`KeyStoreGuard`) must **never** attempt to acquire Tier 2 or Tier 1.
2. **Never Acquire Siblings:** If two containers must be locked simultaneously, sort them by memory address or unique container ID before acquiring both.
3. **Minimize Scope:** Drop locks before executing expensive computation, I/O, or user closures.

---

## 2. Lock Poisoning & Panic Isolation

When a thread panics while holding a standard `std::sync::Mutex` or `std::sync::RwLock`, the lock enters a **poisoned** state (`PoisonError`). Subsequent attempts to acquire the lock return `Err(PoisonError)`.

### Poisoning Strategies:
1. **Poison Propagation / Fail-Closed (Recommended for High Security):**
   - If a thread panics mid-mutation, internal state may be corrupt or half-written.
   - Return `SecurityError::LockPoisoned` to callers and permanently refuse further access to that container.
2. **Intentional Recovery (Only if verified clean):**
   - `match lock.write() { Ok(g) => g, Err(poisoned) => { let mut g = poisoned.into_inner(); g.repair_invariants(); g } }`
   - Only acceptable if state can be verified or rolled back to an infallible baseline.
3. **`parking_lot` Considerations:**
   - `parking_lot::Mutex` and `parking_lot::RwLock` do **not** poison on panics.
   - If using `parking_lot`, manual invariant validation or panic barriers (`catch_unwind`) must be used to ensure half-written ciphertext is never read.

---

## 3. Atomic Memory Orderings

Atomics control memory visibility and CPU instruction reordering across thread boundaries.

| Ordering | Semantics | Appropriate Use Cases | Dangerous Misuse |
| :--- | :--- | :--- | :--- |
| `Relaxed` | No synchronization or ordering constraints. Only guarantees atomicity of the single variable. | Diagnostic counters, metrics. | **Never use on status flags, lock flags, or purge barriers.** |
| `Acquire` | Ensures subsequent reads/writes cannot be reordered before this read. | Reading a `ready`, `valid`, or `is_purged` flag before accessing guarded data. | Reordering memory reads before checking authorization. |
| `Release` | Ensures prior reads/writes cannot be reordered after this write. | Publishing new ciphertext or marking a container `ready`. | Writing data after setting flag. |
| `AcqRel` | Combines `Acquire` and `Release`. | Read-modify-write operations (e.g. `compare_exchange`, `fetch_add` on counters). | - |
| `SeqCst` | Enforces a single globally consistent sequential order across all threads. | Emergency purge barriers, cryptographic rotation synchronization. | Performance overhead in tight loops. |

---

## 4. Manual `unsafe impl Send` and `unsafe impl Sync`

By default, types containing raw pointers (`*const T`, `*mut T`) do not implement `Send` or `Sync`. Implementing them manually requires an `unsafe impl`.

### Verification Checklist:
1. **`Send` Contract:** Guarantees it is safe to transfer ownership of `T` across a thread boundary.
   - The type must not hold thread-local state, thread-specific handles, or stack pointers from the origin thread.
2. **`Sync` Contract:** Guarantees it is safe to access `&T` concurrently across multiple threads.
   - All internal mutability must be mediated by proper synchronization (`Mutex`, `RwLock`, `Atomic*`).
   - If raw pointers are dereferenced, concurrent callers must not be able to execute simultaneous unsynchronized reads and writes.

```rust
// ✅ AUDITED & SOUND PATTERN
pub struct ShieldedKeyStore {
    base_ptr: *mut u8,
    page_size: usize,
    // Serialization lock protects raw pointer operations
    lift_lock: std::sync::Mutex<()>,
}

// SAFETY:
// 1. Send: ShieldedKeyStore owns its mmap virtual allocation. Transferring across threads does not alias memory.
// 2. Sync: Any access to `base_ptr` requires acquiring `lift_lock`, serializing all hardware mprotect lifts and memory mutations.
unsafe impl Send for ShieldedKeyStore {}
unsafe impl Sync for ShieldedKeyStore {}
```
