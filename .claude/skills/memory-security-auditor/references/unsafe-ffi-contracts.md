# Reference: Unsafe Blocks & FFI Safety Contracts in Rust

This reference documents the mandatory safety contracts, verification heuristics, and safe patterns for low-level memory operations, raw pointer dereferencing, and `libc` FFI bindings.

---

## 1. Safety Contracts on `unsafe` Blocks & Functions

Every `unsafe` block or `unsafe fn` represents a contract where the developer guarantees invariants that the Rust compiler cannot verify.

### Requirements:
1. **Mandatory Documentation:** Every `unsafe` block must be immediately preceded by a `// SAFETY:` comment explicitly detailing:
   - What invariants the caller or surrounding code must establish.
   - Why the pointer arithmetic or FFI call cannot cause Undefined Behavior (UB).
   - How bounds, alignment, and valid bit patterns are guaranteed.
2. **Minimal Lexical Scope:** Keep `unsafe` blocks as small as possible. Never enclose entire functions in `unsafe { ... }` when only a 2-line pointer read requires it.

```rust
// ❌ VULNERABLE / UNVERIFIABLE
unsafe {
    let val = *raw_ptr;
    do_complex_safe_computation(val);
}

// ✅ AUDITED & SAFE
// SAFETY:
// 1. `raw_ptr` was obtained from `payload_ptr` which is guaranteed non-null and aligned to `align_of::<u64>()`.
// 2. The memory region is currently lifted to PROT_READ via KeyStoreGuard.
// 3. The read size (8 bytes) is strictly within the allocated page boundary.
let val = unsafe { std::ptr::read_volatile(raw_ptr) };
do_complex_safe_computation(val);
```

---

## 2. libc Memory Management Primitives

When interacting with virtual memory via `libc`, error checking and strict boundary calculations are essential.

| libc Call | Soundness & Preconditions | Error Return | Verified Recovery |
| :--- | :--- | :--- | :--- |
| `mmap` | Length must be > 0 and a multiple of page size; flags must include `MAP_ANONYMOUS \| MAP_PRIVATE`. | `MAP_FAILED` (`-1 as *mut c_void`) | Check `p == libc::MAP_FAILED`, map to `io::Error::last_os_error()`. |
| `munmap` | Addr must be page-aligned; length must match `mmap` size. | `-1` | Check `ret == 0`. Leaks or crashes on failure. |
| `mprotect` | Addr must be page-aligned (`addr % page_size == 0`); prot flags valid. | `-1` | Check `ret == 0`. Unhandled failure leaves pages in wrong protection state. |
| `mlock` | Addr page-aligned; respects `RLIMIT_MEMLOCK`. | `-1` | Check `ret == 0`. Map to `MemoryLockFailure` or fallback based on `LockPolicy`. |
| `munlock` | Addr page-aligned; unlocks previously pinned memory. | `-1` | Check `ret == 0`. |
| `madvise` | Addr page-aligned; advisory flag valid (e.g. `MADV_DONTDUMP`). | `-1` | Check `ret == 0`. Fails with `EINVAL` if addr is not page-aligned. |

---

## 3. Strict Page Alignment Mathematics

Linux kernel syscalls (`mprotect`, `mlock`, `madvise`) **strictly reject unaligned virtual addresses** with `EINVAL`. Memory allocated on the heap (via standard allocators like `jemalloc` or `mimalloc`) is not aligned to system page boundaries ($4096$ or $65536$ bytes).

### The Canonical Page Alignment Algorithm:
```rust
/// Aligns an arbitrary virtual address and length to enclosing page boundaries.
///
/// Returns `(aligned_addr, aligned_len, page_size)`.
pub fn page_align_enclosing(addr: *const u8, len: usize) -> Result<(*const u8, usize, usize), SecurityError> {
    if addr.is_null() || len == 0 {
        return Err(SecurityError::InvalidParameters);
    }

    // SAFETY: sysconf(_SC_PAGESIZE) is an infallible POSIX query.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return Err(SecurityError::SystemQueryFailure);
    }
    let page_size = page_size as usize;
    let page_mask = page_size - 1;

    let raw_addr = addr as usize;
    // Round down to the nearest page boundary
    let aligned_addr = raw_addr & !page_mask;
    // Calculate the offset between aligned page base and original pointer
    let offset = raw_addr - aligned_addr;
    // Round up the total length including the initial offset
    let aligned_len = ((len + offset + page_mask) / page_size) * page_size;

    Ok((aligned_addr as *const u8, aligned_len, page_size))
}
```

---

## 4. Hardware Guard Pages (`PROT_NONE` Bounds Protection)

To protect against buffer overruns, underflows, and speculative reads, memory keys must be shielded by hardware MMU guard pages:

```
[ Lower Guard Page (PROT_NONE) ] -> Access triggers SIGSEGV
[ Payload Page     (PROT_NONE) ] -> Transiently lifted to PROT_READ/WRITE via RAII
[ Upper Guard Page (PROT_NONE) ] -> Access triggers SIGSEGV
```

### Verification Checklist:
1. **Total Allocation:** Exactly 3 contiguous virtual pages allocated via a single `libc::mmap` call.
2. **Guard Protection:** Pages 0 and 2 must be sealed with `libc::mprotect(addr, page_size, libc::PROT_NONE)` immediately after allocation and **never lifted**.
3. **Payload Protection:** Page 1 must default to `PROT_NONE`. It is lifted only inside an RAII scope (`KeyStoreGuard`) and resealed to `PROT_NONE` on `Drop`.
4. **Core Dump Exclusion:** Page 1 must have `libc::madvise(payload_addr, page_size, libc::MADV_DONTDUMP)` applied to prevent key leakage in `/proc/kcore` or crash dumps.
5. **Memory Pinning:** Page 1 must be pinned via `libc::mlock` to prevent swapping sensitive key shares to unencrypted swap partitions.

---

## 5. Raw Pointer Provenance & Undefined Behavior

1. **`as_ptr()` vs `as_mut_ptr()`:** Never cast a `*const T` derived from an immutable reference `&T` to `*mut T` and write through it. This violates Rust's aliasing rules (LLVM `noalias`) and causes instantaneous Undefined Behavior.
2. **Alignment of Types:** Reading `*const T` requires that `addr % align_of::<T>() == 0`. If reading potentially unaligned bytes, always use `std::ptr::read_unaligned`.
3. **Null Checks:** Every raw pointer received from C FFI or external callers must be checked with `.is_null()` before dereferencing.
4. **Pointer Arithmetic:** Use `pointer.add(n)` or `pointer.offset(n)` only when $n$ is guaranteed to stay within the allocated object bounds. Out-of-bounds pointer offsets are UB even if not dereferenced.
