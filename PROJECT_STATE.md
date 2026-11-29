# MemoryGuard: Project Architecture & Session Handover State

**Status**: Public Release v1.5.0 (defense-in-depth library; see documented threat model)  
**Language**: Rust (Edition 2024, MSRV 1.87)  
**Location**: repository root (`.`)  
**Test Suite**: 79/79 tests passed default (67 native + 12 compile-fail doctests); 84/84 with `--features secretmem` (72 native + 12 doctests); 83/83 with `--features test-hooks` (71 native + 12 doctests); 88/88 with `--features secretmem,test-hooks` (76 native + 12 doctests). The opt-in `test-hooks` feature contains the reconstructed-key instrumentation used only by the in-flight sampler tests and must never be enabled in production. Clippy `-D warnings` clean; zero compiler warnings; rustfmt compliant; cargo-deny clean.

---

## 1. Executive Summary & Defensible Purpose

`MemoryGuard` is a publicly released runtime memory protection library engineered to **minimize plaintext exposure windows and reduce the attack surface** of sensitive runtime variables in process memory. Its documented threat-model limits still apply.

Instead of keeping secrets in plaintext in ordinary heap or stack allocations, variables reside as **ephemeral ChaCha20-Poly1305 AEAD ciphertext** bound to container identities via associated data. Encryption keys are split into independent **2-out-of-2 XOR shares** stored inside **hardware MMU `PROT_NONE` guard pages**. Plaintext is transiently decrypted only during the strict lexical scope of RAII guards or scoped closures, followed by immediate zeroization via `zeroize`.

---

## 2. Implemented Subsystems & Low-Level Mechanics

### A. ChaCha20-Poly1305 AEAD Engine (`AeadEngine`)
- Upgraded from unauthenticated stream encryption to audited **ChaCha20-Poly1305 AEAD** (`chacha20poly1305` crate).
- Every record is authenticated with a 128-bit Poly1305 tag.
- Ciphertext tampering, truncated records, or memory modifications return `SecurityError::AuthenticationFailure`.
- Associated Data (AD) binds ciphertext to container registration, preventing cross-container ciphertext transplant attacks.

### B. OS Kernel Entropy (`getrandom`)
- Replaced non-cryptographic PRNG (Xoshiro256++) with audited OS CSPRNG (`getrandom`).
- Safe against process forks, virtual machine cloning, and seed starvation.
- Generates 256-bit keys and 96-bit nonces. Fails safely with `SecurityError::RandomnessUnavailable`.

### C. 2-out-of-2 XOR Secret Sharing & ReconstructedKey
- 256-bit key $K = S_A \oplus S_B$.
- Both shares $S_A$ and $S_B$ are generated independently via the OS CSPRNG.
- `ReconstructedKey` implements `ZeroizeOnDrop` to ensure temporary keys are wiped from memory as soon as the cipher operation completes.

### D. Hardware Guard Pages & PROT_NONE Shielding Subsystem (`ShieldedKeyStore`)
- 3 contiguous virtual memory pages allocated via `mmap`:
  - **Page 0 (Lower Guard Page)**: `PROT_NONE` permanent. Sequential underflow triggers hardware MMU `SIGSEGV`.
  - **Page 1 (Payload Page)**: Holds split-key shares ($S_A, S_B$) and nonce. Default permission is `PROT_NONE`. Pinned via `mlock` and excluded via `MADV_DONTDUMP`.
  - **Page 2 (Upper Guard Page)**: `PROT_NONE` permanent. Sequential overflow triggers hardware MMU `SIGSEGV`.
- **Transient Scoped Unprotect (`KeyStoreGuard`)**:
  - `lift()` lifts Page 1 to `PROT_READ | PROT_WRITE` via `libc::mprotect` for microseconds to read or mutate key shares.
  - On `Drop` (including during Rust panic unwinds), `KeyStoreGuard` immediately re-seals Page 1 to `PROT_NONE`.

### E. Memory Locking & Page Alignment Engine (`platform`)
- `lock_and_mask_memory`: Computes exact page-aligned boundaries (`aligned_addr & !(page_size - 1)`), solving Linux `madvise(MADV_DONTDUMP)` `EINVAL` requirements on heap buffers.
- Configurable `LockPolicy`:
  - `LockPolicy::Strict`: Container creation fails immediately if `mlock` fails (`SecurityError::MemoryLockFailure`).
  - `LockPolicy::BestEffort`: Warns and continues unpinned in constrained environments (e.g. unprivileged user limits).

### F. ProtectedValue Soundness & Macro Compile-Time Verification
- `ProtectedValue` safe deserialization: `from_slice(src) -> Result<Self, SecurityError>`.
- Strict representation validation for types with restricted bit patterns (`bool`, `char`, `NonZero*`), eliminating undefined behavior from invalid bit patterns.
- `#[protected]` procedural macro injects static compile-time assertions proving `size_of::<Struct>() == sum of field sizes`, rejecting structs with uninitialized padding bytes, references (`&T`), or raw pointers (`*const T`).
- Validated under Miri (`cargo miri`) and 12 compile-fail tests.

### G. Concurrency Synchronization & Anti-Resurrection
- Refactored `ProtectedMemory` to encapsulate mutable ciphertext in internal `RwLock<ContainerState>`.
- Emergency purges acquire write lock, eliminating unsynchronized raw pointer data races with concurrent readers.
- `ProtectedWriteGuard::drop` verifies poisoning status under write lock, preventing purged container write resurrection.

### H. Background Guardian Watchdog & Configurable Response Policies
- Dedicated `GuardianThread` with configurable `WatchdogPolicy`:
  - `WatchdogPolicy::LogOnly`: Security alert logged to stderr.
  - `WatchdogPolicy::RejectNewAccess`: Refuses subsequent calls with `SecurityError::DebuggerDetected`.
  - `WatchdogPolicy::PurgeAndInvalidate`: Immediately wipes all containers to `0x00` and poisons state.
  - `WatchdogPolicy::EmergencyExit`: Purges all active containers and calls `exit(101)`.

---

## 3. Test & Benchmark Summary

- **Test Suite**: 58 unit, integration, stress, and compile-fail tests covering:
  - Writer panic unwinding isolation and anti-corruption poisoning.
  - Strict system call boundary and page-alignment validation (`mmap`, `munmap`, `mprotect`).
  - Fail-closed container instantiation rejection during active debugger attachment.
  - Soundness and invalid bit representation rejection (`bool`, `char`, `NonZero*`).
  - Compile-time rejection of padded structs, references, and raw pointers.
  - Concurrency scaling from 1 to 64 threads under heavy read/write/rotate loads.
  - Race-free emergency purge and anti-resurrection guarantees.
  - Cryptographic tampering, bit-flipping, tag truncation, and AD mismatch rejection.
  - Panic unwinding, lock poisoning isolation, and `PROT_NONE` restoration.
- **Empirical Benchmarks (Criterion 0.8)**:
  - Scoped Read: `29.81 µs` (lift + decrypt + tag verify + scrub + reseal)
  - Scoped Write: `54.63 µs` (decrypt + mutate + re-key + AEAD re-encrypt + reseal)
  - Dynamic Rotation: `71.43 µs`
  - ChaCha20-Poly1305 Decrypt (64B): `702 ns`
  - Double `mprotect` Transition: `4.16 µs`
