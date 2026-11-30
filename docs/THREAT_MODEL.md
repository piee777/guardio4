# guardio4: Comprehensive Threat Model & Security Posture

**Specification Version**: 1.1.0  
**Target Architecture**: `guardio4` OS-Enforced Runtime Memory Protection  
**Classification**: Engineering Threat Model Specification  
**Status**: Independently Verified (Hardened Library Phase)  

---

## 1. Security Goal & Definition

The explicit, defensible security goal of **guardio4** is:

> *"Minimize plaintext exposure windows and reduce the attack surface associated with sensitive runtime memory in process address spaces."*

guardio4 does **not** and cannot claim that secrets never exist in plaintext in RAM. Plaintext must necessarily be reconstructed in transient stack buffers to perform authorized computations. guardio4 ensures that resting secrets exist only as **ChaCha20-Poly1305 AEAD ciphertext** (in an `mlock`-pinned heap buffer) and that plaintext exposure is strictly bounded to the lexical scope of an executed closure, followed by volatile zeroization. Key shares are shielded by one of two backends: the default `mmap + PROT_NONE` guard pages, or (with `--features secretmem` on Linux >= 5.14) a `memfd_secret` mapping removed from the kernel direct map.

guardio4 provides **OS-enforced runtime memory protection** via standard operating system virtual memory primitives (`mmap`, `mprotect`, `mlock`). It is **not** a hardware enclave (such as Intel SGX, AMD SEV, or ARM TrustZone) and does not provide hardware attestation against a compromised kernel.

---

## 2. Threat Classification & Mitigation Matrix

### A. Protected Against (Demonstrable Mitigation)

| Threat | Threat Agent / Vector | Mechanism of Mitigation |
| :--- | :--- | :--- |
| **Static Memory Dump Scrapers** | Malware scanning RAM for known patterns (private key headers, credit card regexes, cleartext tokens via `strings`). | Secrets in RAM reside as high-entropy ChaCha20-Poly1305 ciphertext with randomized nonces. Static signature scans find only cryptographic noise. |
| **Accidental OS Crash & Core Dumps** | Automated kernel crash handlers (`gcore`, `coredumpctl`, `/proc/kcore`) dumping process memory to persistent storage. | guardio4 invokes `libc::madvise(..., MADV_DONTDUMP)` on Linux for both ciphertext and shielded key pages, excluding them from core dumps. |
| **OS Virtual Memory Swap Persistence** | OS swapping memory pages to unencrypted swap partitions (`/dev/swap`, `pagefile.sys`). | Backing pages are locked into physical RAM via `libc::mlock` / `VirtualLock`, preventing swapfile persistence. |

**Test-harness `fork()` risk (not a library guarantee).** The adversarial suite still contains `libc::fork()` uses in a multithreaded harness. The highest-risk sites are `tests/adversarial_break_tests.rs:1497` (`run_in_flight_sampler`, which allocates and locks in the child) and `:314` (`ShieldedKeyStore::new` and `format!` in the child). This is a test-harness hazard, not part of the library API. Replacement with the re-exec pattern and the full line inventory are tracked in <https://github.com/piee777/guardio4/issues/2>.

**Core-dump exclusion is backend-specific.** On the default `mmap` backend, `platform::exclude_from_core_dump` calls `madvise(MADV_DONTDUMP)` on the page-aligned payload range, which sets `VM_DONTDUMP` on that VMA. On the `memfd_secret` backend the library does not call `madvise` for the keystore page: the kernel applies `VM_DONTDUMP` to the secretmem VMA itself when the mapping is created, so the page is excluded independently of any userspace syscall. The default-backend guarantee is exercised end-to-end by `tests/adversarial_break_tests.rs::test_adversarial_library_dontdump_real_core_dump_behavior`, which creates a real `ShieldedKeyStore` and asserts that its 76 B payload is absent from a core produced by `coredumpctl`, with a normal anonymous page as a positive control. `prctl(PR_SET_DUMPABLE, 0)` remains the stronger process-wide control and suppresses core generation entirely when `harden_process()` is called.
| **Differential Memory Search Scanners** | Interactive cheat tools (e.g. Cheat Engine, GameGuardian) performing "Unchanged Value" differential diffs across snapshots. | Calling `.rotate()` derives fresh random split keys and nonces, re-encrypting the ciphertext in-place. All bytes mutate, blinding differential scans. |
| **Accidental Heap / Buffer Overflow** | Buffer underflow or overflow from adjacent unmanaged allocations reading sensitive key pages. | `ShieldedKeyStore` places permanent `PROT_NONE` Lower and Upper Guard Pages immediately adjacent to the payload page, causing immediate OS `SIGSEGV` via page tables on sequential overflow. |
| **Ciphertext Tampering / Bit-Flipping** | In-memory modification of ciphertext by unprivileged threads or external corruption. | ChaCha20-Poly1305 AEAD authenticates ciphertext and associated data (bound to container registration ID) with a 128-bit Poly1305 tag. Any modification returns `SecurityError::AuthenticationFailure`. |

---

### B. Partially Mitigated (Conditional Defense-in-Depth)

| Threat | Limitations & Failure Modes |
| :--- | :--- |
| **Transient Memory Scraping** | If an attacker or tracer dumps process memory during the microsecond window of `.with_read()` or `.with_write()`, plaintext exists on the CPU stack. The window is minimized (~25–30 µs), but non-zero. |
| **Interactive Debugger / Tracer Attachment** | The Guardian watchdog inspects `TracerPid` every 500ms. A 0–500ms race window exists. Furthermore, when `ptrace(ATTACH)` is invoked, the Linux kernel halts all process threads (including the watchdog), freezing the watchdog while the debugger is attached. |
| **Direct Memory Syscall Scraping (`process_vm_readv`)** | Tools using `process_vm_readv` or `/proc/$PID/mem` without ptrace do not set `TracerPid`, meaning the watchdog cannot detect them. Requires seccomp-bpf to prevent. |
| **Unprivileged In-Process Tracing** | Hardening via `libc::prctl(PR_SET_DUMPABLE, 0)` blocks non-root `/proc/$PID/mem` reads on Linux, but does not prevent root or `CAP_SYS_PTRACE` processes from inspecting memory. |
| **Stack & CPU Register Residue** | While `ProtectedReadGuard` and `ProtectedWriteGuard` zeroize stack buffers on drop, compiler register spills and CPU SIMD vector registers (YMM/ZMM) cannot be cleared without platform-specific assembly. |

---

### C. NOT Protected Against (Explicit Non-Goals & Limitations)

The following threats are **outside the security boundary** of userspace memory protection libraries and must be clearly understood:

1. **Fully Compromised Process Execution (Arbitrary Code Execution / ROP)**:
   If an attacker achieves arbitrary code execution (shellcode, ROP/JOP) inside the process, they possess the process's own credentials and can invoke `.with_read()` directly or call `mprotect` to unshield the key page.
2. **Malicious Kernel / Root Attackers**:
   An attacker with root, `CAP_SYS_ADMIN`, or kernel-level control can inspect physical RAM via kernel modules, DMA devices, or virtualization hypervisors, bypassing all OS-level virtual memory protections.
3. **Hardware & Cold-Boot Attacks**:
   guardio4 does not protect against physical hardware interposers, bus sniffers, Rowhammer, or DRAM freezing (cold-boot attacks).
4. **Caller Exfiltration & Leaks**:
   If the developer's closure copies plaintext out (e.g. `let leaked = container.with_read(|v| *v)?`), guardio4 cannot prevent the caller from mismanaging the exported value.
5. **Microarchitectural & Side-Channel Leakage**:
   Spectre, Meltdown, cache-timing side-channels, and speculative execution side-channels are governed by CPU microcode and hardware boundaries, not software memory encryption wrappers.

---

## 3. Cryptographic Lifecycle & Security Invariants

```
[Generation]
OS CSPRNG (getrandom) -> Generate 256-bit Key K
Split: Share A (32 B, Random) ^ Share B (32 B) = K
Nonce: 96-bit / 12 B Cryptographically Secure Random OS Entropy (getrandom)
Keystore payload: 32 B + 32 B + 12 B = 76 B total
  │
  ▼
[Resting State]
Backing RAM: ChaCha20-Poly1305 Ciphertext (mlock-pinned Box<[u8]> heap buffer,
             MADV_DONTDUMP requested on Linux)
Key Store (default backend): mmap payload page set to PROT_NONE, bounded by
             permanent PROT_NONE lower/upper guard pages
Key Store (--features secretmem, Linux >= 5.14): memfd_secret mapping removed
             from kernel direct map; kernel readers receive EIO. Falls back to
             the mmap backend unless LockPolicy::RequireSecretMem is used.
Key Shares: Share A, Share B, Nonce (76 B total) stored in the shielded key store
  │
  ▼
[Transient Scoped Access]
Mutex Lock -> libc::mprotect(PROT_READ | PROT_WRITE)
Reconstruct Key K = Share A ^ Share B into ephemeral ReconstructedKey (ZeroizeOnDrop)
Decrypt & Authenticate Poly1305 Tag (Associated Data: Container Registration ID)
libc::mprotect(PROT_NONE) [Aborts on failure] -> Mutex Unlock
Closure executes with &T on stack
  │
  ▼
[Scrubbing & Zeroization]
Closure finishes / unwinds -> RAII Drop calls secure_zero() on stack buffer
ReconstructedKey drops -> Zeroize clears temporary key array from memory
```

---

## 4. Type System & Representation Soundness Model

### 4.1 Strict Representation Invariants on Deserialization
Under the Rust language memory model, instantiating values with invalid bit patterns (such as a `bool` whose byte value is neither `0x00` nor `0x01`, or a `char` whose value is in the surrogate range `0xD800..=0xDFFF` or `> 0x10FFFF`) is **immediate undefined behavior**.

guardio4 enforces the following invariants:
1. **Fallible Deserialization**: All types implementing `ProtectedValue` must provide `from_slice(src: &[u8]) -> Result<Self, SecurityError>`. Safe functions never perform unrestricted transmutation (`assume_init`) without representation validation.
2. **Exhaustive Validation**:
   - `bool`: accepts strictly `0x00` and `0x01`. All other bytes return `Err(SecurityError::InvalidRepresentation)`.
   - `char`: validates against Unicode scalar value bounds via `char::from_u32()`.
   - `NonZero*`: rejects zero bit patterns via `NonZero*::new()`.
   - Primitive integers & floats: verified against slice length constraints and reconstructed using safe `from_ne_bytes()`.

### 4.2 Zero-Padding Guarantee
Structs processed via `#[protected]` are subjected to compile-time static assertions ensuring `size_of::<Struct>() == sum of field sizes`. Any struct with inter-field or trailing uninitialized padding bytes is rejected during compilation. This prevents reading uninitialized memory into initialized slices and stops sensitive stack residue from leaking into encrypted ciphertexts.

### 4.3 Secretmem Pre-Fault Signal Handling (2026-11-30)

The original `memfd_secret` pre-fault used a process-global `sigjmp_buf` pointer and a single `SIGBUS` handler, then `siglongjmp`-ed from the signal handler while a serialization lock guard was still live in Rust code. That design could not distinguish an expected allocation fault from an unrelated `SIGBUS` on another thread, and jumping past a live `MutexGuard` is unsound. It has been replaced with per-thread const-initialized jump state, an `SA_SIGINFO` handler that requires the fault address to lie inside the mapping being populated, chaining of unrelated faults to the previous handler, a leaf `extern "C"` page-touching function containing only `Copy` locals, and lock acquisition outside the setjmp/longjmp region. Signal-free alternatives were measured on this machine and were not usable: direct touch raises `SIGBUS`, `mlock` returns `ENOMEM`, `MAP_POPULATE` still faults on touch, `MADV_POPULATE_WRITE`/`msync` return `EINVAL`, `process_vm_readv` returns `EFAULT`, and blocked-SIGBUS plus `sigtimedwait` still terminates the process. Miri (2026-11-30) verifies only the pure-Rust representation/validation subset (8/8 tests after excluding the FFI-dependent case); it does **not** validate `mmap`, `mprotect`, `memfd_secret`, signal handlers, or `siglongjmp` behavior.

---

## 5. Concurrency & Emergency Purge Synchronization Model

### 5.1 Mutual Exclusion of Purge and Ciphertext Access
Emergency purging and container reads/writes follow a unified synchronization protocol:
- Container ciphertext and poisoning status are encapsulated in `RwLock<ContainerState>`.
- Emergency purge acquires `state.write()`, zeroizes the ciphertext slice in-place, marks `state.poisoned = true`, and zeroizes the key store.
- Readers extract ciphertext under `state.read()`. If purge executes, readers wait until active extraction completes, or subsequent reads observe `poisoned == true` and fail safely with `SecurityError::MemoryPoisoned`.
- Raw pointers are prohibited from bypassing container synchronization.

### 5.2 Anti-Resurrection Guarantee
A writer holding `ProtectedWriteGuard` acquires `state.write()` upon drop. Under the write lock, it verifies that the container has not been poisoned or purged. If poisoned, write-back is immediately aborted and the local stack copy is zeroized, mathematically preventing a writer thread from resurrecting a purged container.

---

## 6. Plaintext Copy & Caller Exfiltration Analysis (Priority 4)

### 6.1 The `T: Copy` Trade-Off
The `ProtectedValue` trait requires `Copy + Send + Sync + 'static`. In Rust, types implementing `Copy` are prohibited from implementing `Drop` (compiler error `E0184`). Consequently, the inner payload `T` cannot implement `ZeroizeOnDrop`.

If a developer executes:
```rust
let leaked: T = container.with_read(|val| *val)?;
```
The dereference operation duplicates the plaintext out of the protected memory container into ordinary, unpinned, unmonitored process RAM.

### 6.2 Structural Boundaries of Userspace Rust
No userspace Rust library can prevent a caller from copying data from an immutable reference `&T` if `T` is copiable, or from copying individual primitive fields (`let token = val.auth_token;`).

**Defense-in-Depth Guidance**:
- guardio4 is designed to protect data **at rest in RAM** and **during encrypted lifecycle transitions**; it does not make those protections unconditional against a privileged or in-process attacker.
- Plaintext exposure is strictly bounded to the lexical scope of `.with_read()` or `.with_write()`.
- Developers must not copy or export secret payloads out of closures into unmanaged variables.
- Scoped guard stack buffers are zeroized via `secure_zero()` on a best-effort basis when the guard drops; the compiler may retain copies outside the library's control.
