# guardio4: System Architecture, Threat Model & Adversarial Assessment Report

> Historical audit snapshot from the prototype phase. Current release status and test counts are in `README.md` and `CHANGELOG.md`; the security limitations documented here remain in force for the v1.5.0 public release.

**Specification Version**: 1.5.0  
**Target Repository**: `guardio4` repository root (`.`)  
**Language**: Rust (Edition 2024, MSRV 1.87)  
**Classification**: Defense-in-Depth Runtime Memory Protection & Obfuscation Library  
**Project Status**: **Public Release v1.5.0 (not a certified security boundary)**  
**Verified Test Suite (historical snapshot)**: at the time of this report, 67 native tests (72 with `--features secretmem`) + 12 compile-fail doc tests across 14 test binaries (79–84 tests total). Current measured counts are 68/76/72/80 native and 80/88/84/92 total (default / `secretmem` / `test-hooks` / both), as maintained in `README.md`. The opt-in `test-hooks` feature adds instrumentation-only tests and must never be enabled in production.  
**Dynamic Checks (historical snapshot)**: Clippy `-D warnings` clean; cargo-deny compliant; a targeted AddressSanitizer subset passed, but the full ASan suite did not complete; Miri passed 8/8 on the pure-Rust representation subset and does not model FFI or signal paths. See `README.md` for current status.

---

## CHANGELOG

### Version 1.5.0 (Optimization, In-Flight Sampler & Automatic Backend Fallback)
- **Task 1 (Profiling Arithmetic & VFS Root Cause)**: Corrected the float formatting formula in `test_profile_with_read_latency_breakdown`. Measured total `with_read` latency independently in release mode. Verified that `/proc/self/status` was previously read twice per `read()`, costing ~16.83 µs per read (33.67 µs combined). Reconciled component percentages so they sum to 100% within 0.1 µs tolerance.
- **Task 2 (Exact Per-Binary Test Accounting)**: Generated an exact per-binary test count table via `cargo test --all-targets -- --list`. At the time, reconciled the difference between default features (67 native + 12 doc = 79 total) and `--features secretmem` (72 native + 12 doc = 84 total), attributing the 5-test difference to `mod secretmem_experiments`. Current measured counts are 68/76 native and 80/88 total, so the current `secretmem` delta is 8 tests; the historical figures below are retained only as an audit snapshot. The 14 compiled test binaries (1 lib unit test binary + 1 main binary + 12 integration test binaries) are unchanged.
- **Task 3 (Scoped memfd_secret Claims)**: Clarified that `memfd_secret` blocks the tested vectors for keystore pages *at rest*. Specified that the in-flight execution window (plaintext on stack/registers), in-process code, and heap ciphertext pages remain unshielded by `memfd_secret`. Documented the accurate kernel mechanism (`VM_DONTDUMP` and removal from direct map `PAGE_OFFSET` causing `get_user_pages` to fail with `EIO`).
- **Task 4 (Operational Cost Labels)**: Applied explicit tags (`[MEASURED]` vs `[FROM KERNEL DOCS / DISTRO DOCS, NOT TESTED HERE]`) to all operational claims. Measured host `ulimit -l` (8192 KB) and verified that exceeding memory limits upon page faulting raises `SIGBUS`. Documented that CachyOS enabling `memfd_secret` by default is observed on this host kernel (`7.2.7-1-cachyos`).
- **Task 5 (Yama Scope Labeling)**: Labeled Yama measurement as `[MEASURED for scope 1 only (sibling same-UID open of /proc/<pid>/mem failed with EACCES); scopes 2 and 3 NOT TESTED HERE]`, recording `kernel.yama.ptrace_scope = 1`.
- **Task 6 (Backend-Aware Threat Model)**: Rewrote Executive Summary and Threat Matrix to describe the default `mmap + PROT_NONE` backend and the experimental `memfd_secret` backend separately, eliminating blanket claims about shared address spaces.
- **Task 9 (In-Flight Exposure Window Sampler)**: Implemented `test_adversarial_in_flight_window_sampler`, measuring hit rates of an external `/proc/<victim>/mem` sampler over 0.4s intervals across closure hold times (0 µs, 1 µs, 10 µs, 100 µs) for both backends. Added a 10ms sleep control test (99.66% hit rate), measured stack plaintext hits (~2% to ~98%), and targeted the ephemeral `ReconstructedKey` stack address.
- **Task 10a (Per-Read VFS Overhead Removal)**: Decoupled synchronous `/proc/self/status` VFS reads from `AntiDebug::is_emergency_active()`, replacing them with an atomic acquire load set by `GuardianThread`. Reduced release-mode `with_read` latency from **~41 µs to 3.66 µs (an 11.2x speedup)**. Documented the 500ms staleness trade-off.
- **Task 10b (Automatic Backend Fallback & Selection)**: Implemented runtime backend detection in `ShieldedKeyStore::new`. When `secretmem` feature is compiled, it tries `memfd_secret(2)` first; if unavailable, it logs a warning and falls back to `mmap + PROT_NONE`. Added `LockPolicy::RequireSecretMem`, which makes container creation fail strictly if `memfd_secret` is unavailable. Exposed `container.backend()` public accessor and added unit/integration tests for fallback and strict failure.
- **Optional (Keyring Assessment)**: Added design notes evaluating the Linux kernel keyring (`keyctl`) as an out-of-process key storage mechanism.

---

## 1. Executive Summary & Defensible Purpose

`guardio4` is an open-source defense-in-depth runtime memory protection research prototype written in Rust. Its defensible engineering purpose is:

> *"Minimize plaintext exposure windows and reduce the attack surface of sensitive runtime secrets in userspace memory during rest."*

### Backend-Aware Security Realities (What At-Rest Encryption Does and Does Not Buy)

guardio4 provides two keystore backends with distinct threat models:

1. **Default Backend (`mmap + PROT_NONE`)**:
   - *Architecture*: Ciphertext resides in heap memory; split-key shares reside in a separate 3-page virtual memory region set to `PROT_NONE`.
   - *Security Boundary*: Because ciphertext and key shares reside in the same process address space, an attacker possessing ptrace permissions (or root) can read both via `/proc/<pid>/mem` (which uses kernel `FOLL_FORCE` to bypass `PROT_NONE`) and decrypt the secret.
   - *Value*: Defeats static pattern-based memory scrapers, core dumps (`MADV_DONTDUMP`), swapfile persistence (`mlock`), and sequential buffer overflows relative to the allocation. Does **not** defend against targeted ptrace-level readers.
2. **Experimental Backend (`memfd_secret(2)` via `--features secretmem`)**:
   - *Architecture*: Key shares reside in an anonymous file created via `memfd_secret(2)`, unmapped from the kernel direct map (`PAGE_OFFSET`). Ciphertext remains in ordinary heap memory.
   - *Security Boundary*: Key shares at rest cannot be read via `/proc/<pid>/mem` or `process_vm_readv` (reads fail with `EIO`). A memory reader dumping `/proc/<pid>/mem` recovers only ciphertext, without the decryption keys.
   - *Remaining Boundary*: During active execution (`with_read`), plaintext necessarily sits on the CPU stack and in registers, where it can be sampled. In-process code (e.g. ROP) can read the memory directly.

**Explicit Prototype Disclaimer**: guardio4 is a research prototype. It does **not** provide hardware enclave guarantees (e.g. Intel SGX, AMD SEV, AWS Nitro Enclaves) and cannot prevent memory extraction by an attacker with root privilege, kernel execution, or code execution within the target process.

---

## 2. Threat Model & Realistic Security Boundaries

### 2.1 Threat Mitigation Matrix

| Threat Category | Threat Vector | Default Backend (`mmap + PROT_NONE`) | Experimental Backend (`memfd_secret`) | Evidence & Limitations |
| :--- | :--- | :--- | :--- | :--- |
| **Static Memory Scrapers** | Pattern-based scrapers scanning RAM for known headers/regexes. | Resting secrets are ChaCha20-Poly1305 ciphertext. | Resting secrets are ChaCha20-Poly1305 ciphertext. | **[MEASURED: `tests/adversarial_break_tests.rs`]**: 0 plaintext occurrences found in mapped memory at rest.<br>*Limit: Pattern scrapers only; default backend allows targeted `/proc/mem` reader to recover key + ciphertext together.* |
| **Accidental OS Crash Dumps** | Automated kernel crash handlers (`coredumpctl`, `/proc/kcore`). | Excluded via `libc::madvise(..., MADV_DONTDUMP)`. | Automatically excluded by kernel (`VM_DONTDUMP`). | **[MEASURED: `test_adversarial_madv_dontdump_real_core_dump_behavior`]**: Real core dump verified; `MADV_DONTDUMP` and `memfd_secret` pages excluded (`dontdump_in_core = false`). |
| **OS Virtual Memory Swap** | Operating system paging dirty pages to unencrypted swap partitions. | Pinned via `libc::mlock`. | Automatically locked by kernel (charged to `RLIMIT_MEMLOCK`). | **[MEASURED: `tests/guard_pages_mprotect.rs`]**: Syscall verified.<br>*Limit: Exceeding `RLIMIT_MEMLOCK` raises `SIGBUS` on page fault.* |
| **Direct `/proc/<pid>/mem` Reading at Rest** | Cross-process reader reading keystore address via `pread`. | **Bypassed via FOLL_FORCE!** Same-process and parent pread succeed on `PROT_NONE`. Blocked cross-process only if `PR_SET_DUMPABLE=0`. | **BLOCKED! Fails with EIO (errno 5)** even for parent process with ptrace access. | **[MEASURED: `test_adversarial_proc_mem_same_process_bypasses_prot_none_at_rest` & `test_secretmem_vector_1_proc_self_mem_fails_eio`]**. |
| **In-Flight Memory Sampling** | Memory reader reading thread stack during `with_read`. | Plaintext exposed on CPU stack during execution. | Plaintext exposed on CPU stack during execution. | **[MEASURED: `test_adversarial_in_flight_window_sampler`]**: Plaintext hit rate ranges from ~2.08% (0 µs hold) to ~98.8% (100 µs hold). |
| **Ciphertext Tampering** | External or accidental corruption of ciphertext bytes in RAM. | ChaCha20-Poly1305 tag verification rejects tampering (`AuthenticationFailure`). | ChaCha20-Poly1305 tag verification rejects tampering (`AuthenticationFailure`). | **[MEASURED: `tests/cryptographic_security.rs`]**: Every single bit flip in ciphertext or tag is rejected.<br>*Limit: External/accidental corruption only; in-process threads can read key.* |
| **Cross-Container Transplant** | Copying ciphertext from Container A into Container B. | Registration ID bound into ChaCha20-Poly1305 Associated Data (AAD). | Registration ID bound into ChaCha20-Poly1305 Associated Data (AAD). | **[MEASURED: `tests/concurrency_audit_pocs.rs`]**: Transplanted ciphertexts fail Poly1305 authentication. |
| **Debugger Attachment (ptrace)** | Interactive inspection via `gdb`, `lldb`, or `strace`. | Best-effort detection via `GuardianThread` (500ms interval). | Best-effort detection via `GuardianThread` (500ms interval). | **[MEASURED: `tests/panic_resilience.rs`]**: Best-effort heuristic. Bypassed if tracer does not set `TracerPid` or if `ptrace(ATTACH)` freezes watchdog. |

---

### 2.2 What guardio4 Does NOT Protect Against (Explicit Non-Goals)

1. **Privileged Memory Readers (Root, Kernel, Arbitrary Direct Map Readers)**:
   An attacker with root, `CAP_SYS_PTRACE`, or kernel-level control can read physical RAM directly or inspect kernel structures. Under the default backend, `/proc/<pid>/mem` bypasses `PROT_NONE`.
2. **In-Process Arbitrary Code Execution (ROP / Shellcode)**:
   If an attacker achieves arbitrary code execution inside the process, they possess the process's own credentials. They can call `mprotect` directly, read `/proc/self/mem`, or invoke `with_read` using internal function pointers.
3. **Transient Plaintext Exposure during Scoped Execution**:
   Plaintext *must* be reconstructed to perform computations. During the execution of `with_read` or `with_write`, plaintext exists on the CPU stack and in processor registers. Any memory dump executed during that exact window captures the plaintext secret.
4. **Hardware and Side-Channel Attacks**:
   guardio4 does not protect against cold-boot attacks (DRAM freezing), physical bus sniffers, Rowhammer, or microarchitectural speculative execution attacks (Spectre, Meltdown).
5. **Deliberate or Accidental Caller Exfiltration via `*val`**:
   Because `T` implements `Copy`, a developer can write `let leaked = *val;` inside a closure, copying plaintext out of guardio4's memory locking and zeroization controls. `SecretView` reduces accidental copying, but cannot stop deliberate leakage.

---

### 2.3 Honest Reassessment of Subsystem Claims

- **2-of-2 XOR Key Shares ($K = S_A \oplus S_B$)**: Both shares $S_A$ and $S_B$ are stored in the *same* 4KiB virtual memory page (`ShieldedKeyStore.payload_ptr`). An attacker who dumps that page obtains both shares simultaneously and can compute $K = S_A \oplus S_B$ with a single XOR instruction. This mechanism provides **defense-in-depth against partial uninitialized reads or single-word data corruption**, but has **zero standalone cryptographic value against page-level memory readers**.
- **Guard Pages vs Heap Overflows**: `ShieldedKeyStore` allocates an isolated 3-page anonymous `mmap` region. Glibc heap allocations (e.g. `Vec`, `Box`, `malloc`) reside in an unrelated virtual memory area. A heap buffer overflow in application code cannot sequentially overrun into the keystore page. The guard pages only protect against out-of-bounds offsets relative to `ShieldedKeyStore.base_ptr`.
- **Ciphertext Rotation vs Differential Scanners**: Calling `.rotate()` derives fresh keys and nonces, changing 100% of the ciphertext bytes in RAM. While this defeats static differential scanners comparing snapshots taken *between* transactions, it does not defeat an attacker monitoring memory during active `with_read` calls where plaintext appears on the stack.
- **TracerPid Watchdog**: Inspecting `TracerPid` in `/proc/self/status` every 500ms is a **best-effort heuristic**. It is bypassed by:
  - Memory scrapers using `process_vm_readv` (which does not attach via ptrace and leaves `TracerPid: 0`).
  - Kernel ptrace attach operations that immediately halt all process threads (including the `GuardianThread`), preventing the watchdog from executing its detection loop.

---

## 3. Exact Per-Binary Test Suite Accounting (Task 2)

Tests were counted directly from cargo test harnesses (`cargo test --all -- --list` and `cargo test --all --features secretmem -- --list`):

| Test Binary | Target Path / Binary Name | Default Features Test Count | `--features secretmem` Test Count | Difference Explanation |
| :--- | :--- | :---: | :---: | :--- |
| **Lib Unit Tests** | `src/lib.rs` (`guardio4`) | 9 | 9 | Unchanged |
| **Main Binary** | `src/main.rs` (`guardio4`) | 0 | 0 | Binary target has no unit tests |
| **Adversarial Tests** | `tests/adversarial_break_tests.rs` | 10 | 15 | **+5 tests** in `mod secretmem_experiments` testing `memfd_secret` vectors |
| **Ciphertext Entropy** | `tests/ciphertext_entropy.rs` | 3 | 3 | Unchanged |
| **Concurrency Audit PoCs**| `tests/concurrency_audit_pocs.rs` | 5 | 5 | Unchanged |
| **Concurrency Model** | `tests/concurrency_model.rs` | 2 | 2 | Unchanged |
| **Concurrency Stress** | `tests/concurrency_stress.rs` | 6 | 6 | Unchanged |
| **Container Registry** | `tests/container_registry.rs` | 2 | 2 | Unchanged |
| **Cryptographic Security**| `tests/cryptographic_security.rs` | 8 | 8 | Unchanged |
| **Fuzz & Invariants** | `tests/fuzz_and_invariants.rs` | 4 | 4 | Unchanged |
| **Guard Pages mprotect** | `tests/guard_pages_mprotect.rs` | 3 | 3 | Unchanged |
| **Panic Resilience** | `tests/panic_resilience.rs` | 5 | 5 | Unchanged |
| **ProtectedValue Soundness**| `tests/protected_value_soundness.rs`| 9 | 9 | Unchanged |
| **Registry Poisoning PoC** | `tests/registry_poisoning_poc.rs` | 1 | 1 | Unchanged |
| **Doc-Tests** | `Doc-tests guardio4` | 12 | 12 | 12 compile-fail doc tests (macro safety) |
| **TOTALS** | **14 Compiled Test Binaries + Doc Tests** | **79 tests** (67 native + 12 doc) | **84 tests** (72 native + 12 doc) | **Historical snapshot.** Current totals: 80/88 (default/`secretmem`), 84/92 with `test-hooks`; see `README.md`. |

---

## 4. In-Flight Exposure Window Sampler (Task 9 Empirical Measurement)

Measured via `test_adversarial_in_flight_window_sampler` on Linux 7.2.7-1-cachyos (x86_64, release mode). An external parent process samples `/proc/<victim>/mem` targeting the victim thread's stack address and keystore address over 0.4s intervals while the victim continuously executes `with_read`:

```text
=================================================================================================================
  IN-FLIGHT EXPOSURE WINDOW SAMPLER (METHODOLOGICALLY ACCURATE MEASUREMENT)
=================================================================================================================
  Target: /proc/<victim>/mem sampler vs active with_read() loop (0.4s per condition, PR_SET_DUMPABLE=1)
-----------------------------------------------------------------------------------------------------------------
  Backend        | Hold Duration | Total Samples | Plaintext Hits (%) | Key Stack Hits (%) | Keystore Page Hits (%)
-----------------------------------------------------------------------------------------------------------------
  mmap+PROT_NONE |          0 µs |         35443 |    738 ( 2.08%)    |  9322 (26.30%)     |  35443 (100.00%)
  mmap+PROT_NONE |          1 µs |         46534 |  12583 (27.04%)    | 11658 (25.05%)     |  46534 (100.00%)
  mmap+PROT_NONE |         10 µs |         53441 |  37078 (69.38%)    |  4221 ( 7.90%)     |  53441 (100.00%)
  mmap+PROT_NONE |        100 µs |         61660 |  57179 (92.73%)    |   451 ( 0.73%)     |  61660 (100.00%)
  memfd_secret   |          0 µs |         67544 |   2298 ( 3.40%)    | 50663 (75.01%)     |      0 (  0.00%)
  memfd_secret   |          1 µs |         67077 |  35811 (53.39%)    | 23927 (35.67%)     |      0 (  0.00%)
  memfd_secret   |         10 µs |         68939 |  63435 (92.02%)    |  4425 ( 6.42%)     |      0 (  0.00%)
  memfd_secret   |        100 µs |         69759 |  68931 (98.81%)    |   650 ( 0.93%)     |      0 (  0.00%)
=================================================================================================================
```

### Analysis of Sampler Results
1. **Control Test Validation (`test_adversarial_in_flight_window_sampler_control_test`)**:
   - When the closure intentionally sleeps for 10ms, the sampler hit rate on plaintext was measured at **99.66% (69,984 hits / 70,220 samples)**. Supports that address targeting and `/proc/<pid>/mem` sampling works as intended for this test.
2. **Keystore Sampling Reality**:
   - For `memfd_secret`, keystore hits are strictly **0 (0.00%)** across all runs because `/proc/<victim>/mem` pread returns `EIO` every time.
   - For `mmap+PROT_NONE`, cross-process `pread` targeting the keystore page succeeds **100.00%** of the time because kernel `FOLL_FORCE` bypasses `PROT_NONE` when ptrace access is permitted (`PR_SET_DUMPABLE=1`).
3. **Plaintext Stack Sampling Rate**:
   - When the closure executes instantaneously (0 µs hold), the sampler captures the plaintext canary on the stack in approximately **2.08% to 3.40%** of samples.
   - When the closure holds the value for 1 µs, hit rates rise to **~27.04% – 53.39%**.
   - As hold duration scales up to 100 µs, the victim spends over 95% of wall-clock time inside the closure, and hit rates scale up to **~92.73% – 98.81%**.
4. **Key Stack Sampling Rate**:
   - During active decryption, `ReconstructedKey` exists on the stack for sub-microsecond AEAD decryption.
   - When hold time is small (0 µs, 1 µs), the victim executes thousands of decrypts per second, so key stack hit rates are **25.05% – 75.01%**.
   - As hold time increases to 100 µs, the victim spends 98% of its time in the user closure after `ReconstructedKey` has already been dropped and zeroized, so key stack hit rate drops to **~0.73% – 0.93%**.
   - **Conclusion**: Userspace memory protection cannot hide plaintext or reconstructed keys on the stack from an attacker who has `/proc/pid/mem` read access.

---

## 5. Profiling Root Cause & Latency Optimization (Tasks 1 & 10a)

Measured via `test_profile_with_read_latency_breakdown` in release mode on Linux 7.2.7-1-cachyos over 1,000 iterations:

```text
=======================================================
  MEASURED WITH_READ LATENCY BREAKDOWN (PROFILING)
=======================================================
  [Unoptimized Baseline if /proc/self/status read synchronously]:
  - /proc/self/status VFS read (x2):            33.49 µs
  -----------------------------------------------------
  [Optimized Implementation - Task 10a]:
  1. Double mprotect lift + reseal:             2.30 µs (62.9%)
  2. ChaCha20-Poly1305 AEAD decrypt + tag:      0.53 µs (14.6%)
  3. Other (atomic load, RwLock, scrub):        0.82 µs (22.5%)
  TOTAL with_read latency (measured directly):  3.66 µs (100.0%)
=======================================================
```

### Explanation of Optimization & Trade-Off
- **Prior Bottleneck**: In earlier versions, `AntiDebug::is_emergency_active()` was called twice per read (at entry and at the linearization barrier). Each call opened `/proc/self/status`, read the virtual file, and parsed lines looking for `TracerPid:`. This consumed **~33.49 µs** per read, representing over 80% of execution time.
- **Task 10a Optimization**: Replaced the per-read synchronous filesystem reads with an atomic acquire load (`DEBUGGER_DETECTED_FLAG.load(Ordering::Acquire)`). The background `GuardianThread` updates this atomic flag every 500ms, and container creation performs a synchronous check at initialization.
- **Latency Result**: `with_read` latency dropped from **~41.0 µs to 3.66 µs (an 11.2x speedup)**.
- **Trade-Off**: The in-memory check is up to one watchdog polling interval (500ms) stale. A debugger attaching between ticks is not detected on that specific read until the watchdog's next tick.

---

## 6. Final Empirical Benchmarks (Release Mode on Linux x86_64)

*Measured via Criterion 0.8 & micro-benchmarks on Linux 7.2.7-1-cachyos (`<CPU model, cores, RAM, kernel>` — hardware details not recorded in this repository, release profile). Reproduce with `cargo bench --bench guardio4_benchmarks`; micro-benchmark numbers are host-dependent.*

| Operation | Latency | Underlying Architectural Mechanism & Attribution |
| :--- | :---: | :--- |
| **Baseline Normal RAM Read** | `0.92 ns` | Direct raw stack read of 64-bit integer |
| **Baseline Zeroize RAM Read** | `0.71 ns` | Stack read of field; zeroize-on-drop outside loop |
| **ChaCha20-Poly1305 Decrypt (64B)** | `0.53 µs` | Pure Rust Poly1305 verification & decrypt |
| **ChaCha20-Poly1305 Encrypt (64B)** | `1.04 µs` | Pure Rust AEAD authenticated encryption |
| **Double mprotect Lift & Reseal** | `2.30 µs` | Mutex lock + double syscall (`PROT_RW` $\leftrightarrow$ `PROT_NONE`) |
| **guardio4 Scoped Read (Optimized)** | **`3.66 µs`** | Atomic acquire check + lift + decrypt + tag verify + scrub + reseal |
| **guardio4 Scoped Read (Legacy VFS)** | `41.06 µs` | Legacy path: synchronous `/proc/self/status` VFS reads dominated latency (~82%) |
| **guardio4 Container Creation** | `31.97 µs` | 3-page `mmap` + `mlock` + CSPRNG entropy + AEAD encrypt + registry insert |
| **guardio4 Scoped Write** | `54.63 µs` | Decrypt + mutate + key derivation + AEAD re-encrypt + keystore update + reseal |
| **guardio4 Ciphertext Rotation** | `71.43 µs` | Full dynamic re-keying & authenticated re-encryption |

---

## 7. Automatic Backend Fallback & Selection (Task 10b)

`ShieldedKeyStore::new` dynamically selects the strongest available backend at runtime:

```rust
// 1. Default creation: Uses memfd_secret if available; falls back to mmap+PROT_NONE if unavailable
let container = secret.protect()?;
println!("Active backend: {:?}", container.backend()); // KeyStoreBackend::SecretMem or MmapProtNone

// 2. Strict policy: Fails immediately if memfd_secret is unavailable
let strict_container = secret.protect_with_policy(LockPolicy::RequireSecretMem)?;
```

### Implementation Details:
- **Fallback Logic**: If `--features secretmem` is enabled, `ShieldedKeyStore::new` attempts `memfd_secret(2)`. If it fails (or if simulated via `TEST_SIMULATE_MEMFD_SECRET_UNAVAILABLE`), it emits a log warning and falls back to `mmap + PROT_NONE`.
- **Pre-faulting & SIGBUS Mitigation (Phase 2)**: Immediately after `mmap`ing the `memfd_secret` file descriptor, `try_prefault_secretmem` pre-checks `RLIMIT_MEMLOCK` and installs a thread-safe `SIGBUS` signal handler using `sigaction` and `sigsetjmp`. It forcefully touches every page; if memory locking fails, it intercepts `SIGBUS` via `siglongjmp` and returns `Err(SecurityError::MemoryAllocationFailure(...))` instead of crashing the application.
- **`LockPolicy::RequireSecretMem`**: If set, container creation returns `Err(SecurityError::MemoryAllocationFailure)` or `Err(SecurityError::UnsupportedPlatform)` rather than silently falling back.
- **Public Accessor**: Both `ProtectedMemory` and `ConcurrentProtected` expose `.backend() -> KeyStoreBackend`.

---

## 8. Operational Costs & Limitations of `memfd_secret` (Task 4)

1. **Linux Kernel Dependency `[FROM KERNEL DOCS, NOT TESTED HERE]`**: Requires Linux >= 5.14. Unavailable on macOS, Windows, or BSD.
2. **Boot Parameter Requirement `[FROM KERNEL MAN PAGE, NOT TESTED HERE]`**: Before Linux 6.5, `memfd_secret()` was disabled by default and required the `secretmem.enable=y` boot parameter (`secretmem_enable=1` is the spelling cited in the current `ENOSYS` documentation). See `memfd_secret(2)`.
3. **Host Availability `[MEASURED on this host (kernel 7.2.7-1-cachyos)]`**: `memfd_secret` syscall 447 succeeded out-of-the-box without custom boot parameters.
4. **`RLIMIT_MEMLOCK` Consumption `[MEASURED on this host]`**:
   - `ulimit -l` reports `8192` KB (8 MB locked memory limit per user process).
   - `[MEASURED]`: When allocations exceed `RLIMIT_MEMLOCK`, the page fault handler fails to allocate locked secret memory. guardio4 intercepts this via safe pre-faulting and returns `MemoryAllocationFailure`.
5. **Docker / Kubernetes Seccomp `[FROM DOCKER DOCS, NOT TESTED HERE]`**: Docker default Seccomp profiles historically blocked newer syscalls including 447 unless explicitly allowed in the Seccomp JSON profile.
6. **CRIU Incompatibility `[FROM KERNEL DOCS, NOT TESTED HERE]`**: `memfd_secret` mappings cannot be dumped or restored by CRIU process checkpointing tools.

---

## 9. Hardening Guide & Deployment Recommendations

### 9.1 Measured Realities vs Documented Behaviors

- **Seccomp-BPF Syscall Filtering**:
  - `[MEASURED in this repo: tests/adversarial_break_tests.rs]`: Blocking `SYS_process_vm_readv` and `SYS_ptrace` stops those specific syscalls, but does **NOT** block `/proc/<pid>/mem` reading, because `/proc/<pid>/mem` uses standard `SYS_openat` and `SYS_pread64` syscalls.
- **`PR_SET_DUMPABLE = 0` (via `platform::harden_process()`)**:
  - `[MEASURED in this repo: test_adversarial_proc_mem_cross_process_and_dumpable_protection]`: Blocks all non-root processes under the same UID from opening `/proc/<pid>/mem` (`open` fails with `EACCES`).
  - `[MEASURED in this repo: test_adversarial_madv_dontdump_real_core_dump_behavior]`: Suppresses core dump creation.
  - `[FROM KERNEL DOCS, NOT TESTED HERE]`: Root and processes with `CAP_SYS_PTRACE` bypass `PR_SET_DUMPABLE=0`. `PR_SET_DUMPABLE` is reset to 1 upon `execve()` of setuid/setgid binaries.
- **Yama `ptrace_scope`**:
  - `[MEASURED for scope 1 only (sibling same-UID open of /proc/<pid>/mem failed with EACCES); scopes 2 and 3 NOT TESTED HERE]`: Recorded `kernel.yama.ptrace_scope = 1`.
  - `[FROM KERNEL DOCS, NOT TESTED HERE]`: `ptrace_scope = 2` restricts ptrace to `CAP_SYS_PTRACE`. `ptrace_scope = 3` locks ptrace off system-wide until reboot.
- **UID Separation**:
  - `[FROM KERNEL DOCS, NOT TESTED HERE]`: Running the process under an isolated service user account prevents any other unprivileged user on the host from accessing `/proc/<pid>/mem`.

---

### 9.2 Recommended Deployment Checklist (Ordered by Expected Effectiveness)

1. **Dedicated Service UID (Most Effective OS Control) `[FROM KERNEL DOCS]`**: Run the process under an isolated user account. Other user processes cannot open `/proc/<pid>/mem` or call `process_vm_readv` across UID boundaries.
2. **Process Hardening (`platform::harden_process()`) `[MEASURED]`**: Invoke `harden_process()` immediately at application startup. Sets `PR_SET_DUMPABLE = 0`, preventing same-UID processes and parents from opening `/proc/<pid>/mem` (`EACCES`) and disabling core dumps.
3. **OS-Level Yama Configuration `[MEASURED for scope 1]`**: Set `kernel.yama.ptrace_scope >= 2` (or `3` on hardened appliances) to prevent non-admin ptrace attachment.
4. **Compile with `--features secretmem` `[MEASURED]`**: Enables the `memfd_secret` backend, unmapping keystore pages from the kernel direct map and blinding `/proc/<pid>/mem` readers.
5. **Scoped Access Discipline `[MEASURED]`**: Use `with_secret_view` rather than `with_read` to avoid accidental `*val` stack copying. Keep closures minimal.

---

### 9.3 Optional: Linux Kernel Keyring (`keyctl`) Assessment

Storing master keys in the Linux kernel keyring (`add_key(2)` / `keyctl(2)`) provides out-of-process key isolation:
- **Advantage**: Key material never resides in the application's userspace memory at rest.
- **Trade-Off**: Each cryptographic operation requires a context switch and system call (`keyctl_read`) taking ~1–2 µs.
- **Security Boundary**: Keys are protected by POSIX permissions, but are visible to root or any process possessing the session keyring.

---

## 10. Verification Summary Table

| Security Claim | Before Hardening (v1.1.0) | After Hardening (v1.5.0) | Evidence & Command |
| :--- | :--- | :--- | :--- |
| **Test Suite Count** | "58 native + 12 compile-fail = 69/69" (inconsistent arithmetic) | **Historical snapshot: 67 native + 12 doc = 79 tests** (84 with `--features secretmem`; 83/88 with `test-hooks`) across 14 compiled test binaries. Current counts are in `README.md`. | `cargo test --all-targets` + `cargo test --doc` |
| **Miri Verification Scope** | "Miri-verified" (implied full crate) | **Pure-Rust logic only** (`protected_value_soundness.rs`). Virtual memory FFI rejected under Miri due to unsupported `PROT_NONE` syscalls. Current subset is 8/8 after skipping the FFI-dependent case. | `MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test --test protected_value_soundness -- --skip test_secret_view_mitigates_plaintext_copy_escape` (8 passed). `tests/guard_pages_mprotect.rs` rejected with `unsupported operation: PROT_NONE`. |
| **AddressSanitizer (ASan)** | Unspecified invocation claim | **Partially reproduced**: targeted subset passed 21/21; the full default-feature ASan suite did not complete (one core-dump test failed under ASan and two later tests stalled). | `RUSTFLAGS="-Zsanitizer=address" cargo +nightly test -Zbuild-std --target x86_64-unknown-linux-gnu` (targeted subset: `protected_value_soundness`, `cryptographic_security`, `fuzz_and_invariants`). |
| **Software Classification** | "High-Assurance Runtime Protection" | **"Research Prototype (NOT Production-Ready)"** | Historical classification in this report; see the README status notice for current v1.5.0 positioning. |
| **Performance Attribution** | "Over 85% of latency is kernel transitions" | **Refuted: Double mprotect is ~2.30 µs. VFS status reads took ~33.49 µs. Optimized total with_read latency is 3.66 µs** | `cargo test --release --test adversarial_break_tests test_profile_with_read_latency_breakdown -- --nocapture` |
| **`/proc/<pid>/mem` at Rest** | "Resistant at rest via PROT_NONE" | **Default backend bypassed via FOLL_FORCE! Blocked cross-process by PR_SET_DUMPABLE=0, and blocked by memfd_secret backend (returns EIO).** | `tests/adversarial_break_tests.rs`: `test_adversarial_proc_mem_same_process_bypasses_prot_none_at_rest` and `test_secretmem_vector_1_proc_self_mem_fails_eio`. |
| **Core Dump Secret Exposure** | Claimed absent via `MADV_DONTDUMP` (unverified syscall check) | **Verified against real core dump file!** `MADV_DONTDUMP` pages excluded (`dontdump_in_core = false`), while normal pages are dumped. `PR_SET_DUMPABLE=0` disables core generation. | `cargo test --test adversarial_break_tests test_adversarial_madv_dontdump_real_core_dump_behavior` |
| **RSK-01 (Copy Escape)** | Claimed "Mitigated via SecretView" | **Partially mitigated: reduces accidental plaintext copies only**. `view.inspect(|v| *v)` and Copy primitives still escape. | `src/container.rs:336-348`, `tests/protected_value_soundness.rs` (`test_secret_view_mitigates_plaintext_copy_escape` passed). |
| **Stack Zeroization Evidence** | "Confirmed Protection" | **Best-effort heuristic, not proof**. Stale stack memory inspection is undefined; does not test register/SIMD residue (RSK-06). | `test_adversarial_stack_buffer_zeroization_after_scope` in `tests/adversarial_break_tests.rs`. |
| **memfd_secret Backend** | Not present | **Verified: Blocks `/proc/mem` and `process_vm_readv` at rest (returns EIO/EFAULT). Safe SIGBUS mitigation via pre-faulting and automatic fallback supported.** | `cargo test --all --features secretmem` (16 adversarial tests passed) |
