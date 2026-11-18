---
name: memory-security-auditor
description: Rigorous security inspection of Rust low-level memory systems, unsafe blocks, FFI bindings (mprotect, mlock, mmap), panic/unwind RAII guards, lock hierarchies, and cryptographic boundaries (ChaCha20-Poly1305, OS CSPRNG entropy). Automates scanning and runs cargo check, test, clippy to catch regressions. Trigger whenever the user asks to audit, inspect, review, or verify Rust unsafe code, low-level memory security, FFI bindings, panic safety, cryptographic boundaries, or run security audits on low-level systems code.
---

# Rust Memory & Cryptographic Security Auditor (`system:memory-security-auditor`)

Automated, reproducible security inspection of low-level Rust systems code, memory-protection architectures, FFI boundaries, exception unwinding invariants, and cryptographic primitives.

---

## Operational Mental Model

When auditing low-level systems code, assume that:
1. **Compilers are adversarial optimizers:** Any write without volatile semantics or memory fences will be subject to Dead-Store Elimination (DSE).
2. **Panics happen at the worst possible microsecond:** If a panic unwinds a thread while an invariant is broken (e.g., page lifted to `PROT_READ`), that invariant remains broken unless an RAII `Drop` guard unconditionally restores it.
3. **Double panics are fatal:** Any panic inside `Drop::drop(&mut self)` during an active unwind immediately causes `fatal runtime error: double panic` and aborts the process.
4. **C FFI is unchecked by the type system:** `libc` calls return `-1` or `MAP_FAILED` and set `errno`. Unchecked return codes lead to silent catastrophic failures.
5. **Nonce reuse in AEAD is catastrophic:** Encrypting two plaintexts with the same key and nonce in ChaCha20-Poly1305 or AES-GCM destroys confidentiality (keystream XOR leak) and authenticity (Poly1305 key recovery).

---

## The 5-Stage Audit Workflow

Whenever this skill is invoked, execute the following 5 stages systematically:

```
┌────────────────────────────────────────────────────────────────────────┐
│  STAGE 1: Unsafe & FFI Audit (Contracts, Alignment, libc Errors)       │
├────────────────────────────────────────────────────────────────────────┤
│  STAGE 2: Panic & Unwind Safety (RAII Guards, Invariant Reseal, DSE)   │
├────────────────────────────────────────────────────────────────────────┤
│  STAGE 3: Concurrency & Lock Safety (DAG Hierarchies, Poisoning)       │
├────────────────────────────────────────────────────────────────────────┤
│  STAGE 4: Cryptographic Compliance (AEAD, getrandom CSPRNG, Nonces)    │
├────────────────────────────────────────────────────────────────────────┤
│  STAGE 5: Automated Verification (cargo check, test, clippy, script)   │
└────────────────────────────────────────────────────────────────────────┘
```

---

### STAGE 1: Unsafe & FFI Audit

Scan all `unsafe` blocks, raw pointer dereferences, and `libc` FFI bindings across `src/` and `tests/`.

#### 1.1 Safety Contracts Verification
- Every `unsafe` block must be immediately preceded by a `// SAFETY:` rationale explaining:
  - Exact preconditions required for memory safety.
  - Invariants maintained across pointer dereferences.
  - Bounds, alignment, and non-null guarantees.
- Flag any `unsafe` block lacking explicit safety documentation.

#### 1.2 `libc` Memory Primitives & Error Handling
Audit all calls to:
- `libc::mmap`: Verify length > 0, page-aligned, and return value checked against `libc::MAP_FAILED` (`-1 as *mut libc::c_void`).
- `libc::munmap`: Verify address is page-aligned and return code `ret == 0`.
- `libc::mprotect`: Verify page alignment and return code `ret == 0`.
- `libc::mlock` / `libc::munlock`: Verify page alignment and explicit handling of `RLIMIT_MEMLOCK` errors (`ENOMEM`, `EPERM`).
- `libc::madvise`: Check flag correctness (e.g. `libc::MADV_DONTDUMP`). Note: Linux `madvise` fails with `EINVAL` if the address is not page-aligned.

#### 1.3 Strict Page Alignment Verification
Check that arbitrary virtual addresses passed to kernel memory calls are converted to page boundaries using the canonical algorithm:
```rust
let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
let page_mask = page_size - 1;
let aligned_addr = (addr as usize) & !page_mask;
let offset = (addr as usize) - aligned_addr;
let aligned_len = ((len + offset + page_mask) / page_size) * page_size;
```
> For complete reference, see `references/unsafe-ffi-contracts.md`.

---

### STAGE 2: Panic & Unwind Safety Verification

Verify that RAII guards guarantee system invariant restoration during normal execution, early error returns, and thread panics (`panic = "unwind"`).

#### 2.1 RAII Guard Invariant Restoration
- Check every `impl Drop`: If a guard lifts protection (e.g., `libc::mprotect` to `PROT_READ | PROT_WRITE`), its `Drop` implementation must unconditionally reseal the pages back to `PROT_NONE`.
- Verify that `Drop` executes even if the thread panics inside a scoped closure.

#### 2.2 The Double-Panic Rule
- **No panics inside `Drop`:** Inspect all `Drop` implementations for `.unwrap()`, `.expect(...)`, `panic!(...)`, or unbounded slice indexing.
- Panicking inside `Drop` while already unwinding aborts the entire process (`fatal runtime error: double panic`). All errors in `Drop` must be logged, mapped to status flags, or handled infallibly.

#### 2.3 Buffer Zeroization & Compiler Optimization Defense
- Verify that sensitive buffers (plaintexts, reconstructed keys, split shares) implement `Zeroize` or `ZeroizeOnDrop`.
- Ensure manual wiping uses volatile operations (`std::ptr::write_volatile` or `core::sync::atomic::compiler_fence(Ordering::SeqCst)`) so the optimizer cannot eliminate dead stores.

#### 2.4 `catch_unwind` and `AssertUnwindSafe`
- Review all usages of `std::panic::catch_unwind`.
- Inspect closures wrapped in `AssertUnwindSafe`: Ensure that if a panic occurs mid-mutation, internal state is not exposed in a torn or corrupted condition to other threads.
> For complete reference, see `references/panic-unwind-raii.md`.

---

### STAGE 3: Concurrency & Thread-Safety Check

Ensure freedom from deadlocks, sound lock hierarchies, proper panic isolation, and correct atomic orderings.

#### 3.1 Lock Hierarchies (Directed Acyclic Graph)
- Map all locks in the codebase to a strict acquisition hierarchy (e.g., Tier 1: Registry Lock $\rightarrow$ Tier 2: Container Lock $\rightarrow$ Tier 3: KeyStore Guard Lock).
- Verify that locks are never acquired in inverted order (ABBA deadlocks).
- Ensure locks are never held across long-running operations or user-supplied closures.

#### 3.2 Lock Poisoning & Panic Isolation
- If using standard `std::sync::Mutex` / `std::sync::RwLock`:
  - Check how `PoisonError` is handled. Does the code fail-closed (`SecurityError::LockPoisoned`) to prevent reading torn state?
  - If using `.unwrap()` on lock acquisition, verify whether cascading panic is intentional or a defect.
- If using `parking_lot` (which does not poison on panics):
  - Ensure operations inside the lock maintain transactional invariants or rollback on panic.

#### 3.3 Atomic Memory Orderings
- Audit all `Atomic*` operations.
- Flag any `Ordering::Relaxed` used on synchronization flags, status barriers, or purge triggers.
- Require `Ordering::Acquire` for state checks, `Ordering::Release` for state publishing, or `Ordering::SeqCst` for cross-system barriers.

#### 3.4 Soundness of `unsafe impl Send / Sync`
- Inspect manual implementations of `Send` and `Sync` over types with raw pointers.
- Verify that all raw pointer access is serialized by mutual exclusion primitives.
> For complete reference, see `references/concurrency-lock-safety.md`.

---

### STAGE 4: Cryptographic Compliance

Validate authenticated encryption (AEAD), entropy sources, and nonce uniqueness across threads.

#### 4.1 AEAD Authenticate-Then-Decrypt Invariants
- Verify usage of modern AEAD ciphers (`ChaCha20-Poly1305` via `chacha20poly1305` or AES-GCM).
- Ensure the Poly1305 MAC tag is verified before any decrypted plaintext is returned or used.
- Verify Associated Data (AAD) context binding: Ciphertexts must bind container IDs or metadata in AAD (`Payload { msg, aad }`) to prevent cross-container ciphertext transplant attacks.

#### 4.2 OS CSPRNG Entropy Sourcing
- Enforce that all cryptographic keys and nonces originate from an audited OS CSPRNG (`getrandom::getrandom`, `rand::rngs::OsRng`, or `ring::rand::SystemRandom`).
- Strictly ban user-space or non-cryptographic PRNGs (`rand::thread_rng`, `Xoshiro`, `StdRng`, `rand::random`) in security paths.

#### 4.3 Strict Nonce Uniqueness & Collision Resistance
- ChaCha20-Poly1305 requires a **unique 96-bit (12-byte) nonce** for every encryption under the same key.
- Verify that nonces are freshly sampled from the OS CSPRNG on every write/rotation or incremented via atomic counters.
- Check multi-threaded write paths for race conditions that could lead to nonce collisions.

#### 4.4 Split-Key Lifecycle
- When using 2-out-of-2 XOR split keys ($K = S_A \oplus S_B$), ensure shares are stored at isolated offsets in guarded memory.
- Verify that reconstructed keys implement `ZeroizeOnDrop` and exist only for the immediate microsecond duration of the cipher call.
> For complete reference, see `references/crypto-aead-entropy.md`.

---

### STAGE 5: Automated Command Execution & Verification

Run automated commands to catch syntax errors, type violations, broken tests, and compiler/clippy warnings.

#### 5.1 Execute Automated Verification Suite
Run the bundled verification script or execute commands individually:
```bash
# Option A: Run the unified automated invariant verification script
./.claude/skills/memory-security-auditor/scripts/verify_memory_invariants.sh

# Option B: Run individual cargo commands
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets -- -D warnings

# Option C: Run the Python static security scanner
python3 .claude/skills/memory-security-auditor/scripts/audit_runner.py --path .
```

#### 5.2 Deep Verification (When Tools are Available)
- Run `cargo miri test` to detect Undefined Behavior, memory leaks, and invalid pointer provenance.
- Run `cargo audit` to check dependency vulnerability advisories.

---

## Findings Reporting Standard

When the audit completes, format all findings using the structured standard from `references/audit-report-template.md`:
1. **Executive Summary:** Pass/Fail status, total findings breakdown by severity (Critical, High, Medium, Low, Informational).
2. **Automated Verification Matrix:** Status and exit codes of `cargo check`, `cargo test`, and `cargo clippy`.
3. **Detailed Findings:**
   - **ID & Title:** e.g., `SEC-001: Unchecked libc::mprotect return value`
   - **Location:** `file_path:line_number` (clickable format)
   - **Severity:** `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`
   - **Vulnerability Description & Failure Scenario:** Step-by-step description of how the invariant fails.
   - **Vulnerable Code Snippet vs Verified Remediation Diff:** Actionable patch.

---

## Bundled Resources

- `scripts/audit_runner.py`: Python static security scanner and automated test runner.
- `scripts/verify_memory_invariants.sh`: Shell wrapper for cargo check, test, clippy, and static analysis.
- `references/unsafe-ffi-contracts.md`: Detailed contracts for `mprotect`, `mlock`, `mmap`, alignment, and provenance.
- `references/panic-unwind-raii.md`: Deep dive on exception safety, `Drop` resealing, and preventing double-panics.
- `references/concurrency-lock-safety.md`: Lock hierarchy DAG, deadlock prevention, poisoning, and `Send`/`Sync`.
- `references/crypto-aead-entropy.md`: ChaCha20-Poly1305 specs, AAD binding, CSPRNG entropy, and nonce hygiene.
- `references/audit-report-template.md`: Industry-standard security audit report markdown template.
