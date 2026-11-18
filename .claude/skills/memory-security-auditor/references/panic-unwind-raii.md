# Reference: Panic & Unwind RAII Guard Invariants in Rust

This reference documents the security rules for ensuring exception safety, invariant restoration during panics, leak-free unwinding, and zeroization of sensitive memory.

---

## 1. Exception Safety Guarantees

In Rust, when `panic = "unwind"` is active (the default in standard builds and tests), a thread panic causes stack unwinding. Every active RAII guard on the call stack has its `Drop::drop` implementation invoked.

Low-level systems code must guarantee:
1. **Basic Exception Safety (No Memory Leaks / No UB):** Memory remains valid, resources are released or sealed, no dangling pointers remain.
2. **Strong Exception Safety (Security Invariant Restoration):** If a panic occurs while a page is lifted to `PROT_READ | PROT_WRITE`, the page **must unconditionally be resealed to `PROT_NONE`** before unwinding completes.
3. **Zeroization Invariant:** Ephemeral plaintext, reconstructed keys, and temporary buffers must be wiped (`zeroize`) even when a panic interrupts a scoped operation.

---

## 2. Robust RAII Reseal Pattern (`KeyStoreGuard`)

The canonical pattern for transiently lifting MMU permissions and guaranteeing resealing:

```rust
pub struct KeyStoreGuard<'a> {
    payload_ptr: *mut u8,
    page_size: usize,
    _lock: std::sync::MutexGuard<'a, ()>,
}

impl<'a> KeyStoreGuard<'a> {
    pub fn lift(payload_ptr: *mut u8, page_size: usize, lock: std::sync::MutexGuard<'a, ()>) -> Result<Self, SecurityError> {
        // Lift to Read/Write
        // SAFETY: payload_ptr is page-aligned and points to the mmap payload page.
        let ret = unsafe {
            libc::mprotect(
                payload_ptr as *mut libc::c_void,
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if ret != 0 {
            return Err(SecurityError::MemoryProtectionFailure(std::io::Error::last_os_error()));
        }

        Ok(Self { payload_ptr, page_size, _lock: lock })
    }
}

impl<'a> Drop for KeyStoreGuard<'a> {
    fn drop(&mut self) {
        // Infallible reseal to PROT_NONE on exit or panic
        // SAFETY: payload_ptr remains valid and page-aligned.
        let ret = unsafe {
            libc::mprotect(
                self.payload_ptr as *mut libc::c_void,
                self.page_size,
                libc::PROT_NONE,
            )
        };
        if ret != 0 {
            // CRITICAL: Cannot panic here! Panicking inside Drop during an active unwind causes double panic abort.
            // Log or trigger emergency halt if resealing fails.
            eprintln!("[FATAL SECURITY ERROR] Failed to reseal guard page to PROT_NONE: {}", std::io::Error::last_os_error());
        }
    }
}
```

---

## 3. The Double-Panic Rule in `Drop`

### The Rule:
> **`Drop::drop(&mut self)` MUST NEVER PANIC.**

### Why:
If code inside `Drop::drop` panics while the thread is *already unwinding from a previous panic*, the Rust runtime has no mechanism to handle two concurrent unwinds. It immediately aborts the process:
```text
fatal runtime error: double panic
Aborted (core dumped)
```

### Audit Heuristics:
1. Search for `.unwrap()`, `.expect(...)`, `panic!(...)`, or `assert!(...)` inside any `impl Drop`.
2. All error codes in `Drop` must be handled silently, logged to `stderr`, or recorded in atomic status flags.
3. Slice indexing `arr[i]` inside `Drop` must use `.get(i)` or bounded iteration to avoid out-of-bounds panics.

---

## 4. Zeroization and Dead-Store Elimination

Compilers aggressively optimize away writes to memory if the buffer is never read again before being deallocated (Dead Store Elimination / DSE).

### Requirements:
1. Use the audited `zeroize` crate (`zeroize::Zeroize` or `zeroize::ZeroizeOnDrop`).
2. When implementing manual zeroization, use `std::ptr::write_volatile` or `core::sync::atomic::compiler_fence(Ordering::SeqCst)`:

```rust
// ❌ VULNERABLE: Compiler will optimize this away
for b in buffer.iter_mut() {
    *b = 0;
}

// ✅ AUDITED & SAFE: volatile writes cannot be eliminated
pub fn secure_zero_memory(slice: &mut [u8]) {
    for byte in slice.iter_mut() {
        // SAFETY: byte is a valid mutable reference
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
```

---

## 5. `catch_unwind` and `AssertUnwindSafe` Boundaries

When using `std::panic::catch_unwind`, Rust requires that the captured closure implements `UnwindSafe`. If a closure holds `&mut` references, the compiler flags a lack of unwind safety because a panic could leave data in an inconsistent intermediate state.

Using `AssertUnwindSafe` overrides this compiler check.

### Audit Checklist:
1. Verify what state was mutated before the panic occurred.
2. If state was partially written, is it marked poisoned, rolled back, or cleared?
3. Never swallow panics in security boundaries if the underlying data structure could be observed by other threads in a corrupt state.
