# guardio4 🛡️

**Runtime Memory Protection & Obfuscation Library in Rust**

> **Status — v1.5.0 public release.** guardio4 is a defense-in-depth memory-obfuscation library published for public use and evaluation. It is **not a certified security boundary** and does not provide hardware-enclave attestation or kernel-level isolation. Review the threat-model limits below before adopting it.

---

## 1. Threat Model & Security Boundaries (What guardio4 CANNOT Protect Against)

Before considering guardio4, understand what userspace runtime memory protection **cannot** defend against:

1. **Privileged Memory Readers (Root, Kernel, Arbitrary Direct Map Readers)**:
   An attacker with root, `CAP_SYS_PTRACE`, or kernel execution can inspect physical RAM directly, modify page tables, or read `/proc/<pid>/mem`. Userspace memory encryption cannot defend against a compromised kernel or root user.
2. **In-Flight Stack & Register Plaintext Exposure**:
   Secrets *must* exist as plaintext on the CPU stack and in processor registers during active computation (`with_read`, `with_write`). Any memory reader or debugger sampling memory while a closure is executing captures the plaintext secret. Empirical sampling measured in `tests/adversarial_break_tests.rs` demonstrated in-flight hit rates ranging from ~2.08% (0 µs hold) to ~98.8% (100 µs hold).
3. **`/proc/<pid>/mem` Access under Default `mmap` Backend**:
   Because ciphertext and key shares reside in the same process address space under the default `mmap` backend, an attacker with ptrace access to `/proc/<pid>/mem` bypasses `PROT_NONE` via kernel `FOLL_FORCE`, extracting both keys and ciphertext simultaneously. (Mitigated by the experimental `memfd_secret` backend).
4. **In-Process Arbitrary Code Execution (ROP / Shellcode)**:
   If an attacker achieves arbitrary code execution inside the process, they possess the process's own credentials and can invoke `mprotect` directly on the payload address, read `/proc/self/mem`, or call `with_read`.
5. **Caller Leaks & the `Copy` Escape Hazard (RSK-01)**:
   Because `ProtectedValue` requires `Copy`, calling `let leaked = *val;` inside `with_read(|val| ...)` silently copies plaintext out of guardio4's memory locking and zeroization controls. `with_secret_view` reduces accidental copying, but cannot stop deliberate leakage.
6. **Hardware & Side-Channel Attacks**:
   guardio4 does not protect against cold-boot DRAM freezing, physical bus interposers, Rowhammer, or microarchitectural speculative execution attacks (Spectre, Meltdown).
7. **OS-Specific Platform Bypasses & Limitations (Windows & Apple macOS)**:
   - **Windows Crash/MiniDump Exclusion**: Windows lacks a direct per-page memory masking syscall analogous to Linux `MADV_DONTDUMP`. While `VirtualLock` pins pages in the working set, unhandled crash dumps (`MiniDumpWriteDump` without custom exclusion filter callbacks) can capture keystore pages.
   - **Windows Process Introspection**: Callers holding `PROCESS_VM_READ` or `SeDebugPrivilege` can read memory via `ReadProcessMemory`, bypassing userspace page protections.
   - **macOS `MADV_NOCORE` Support**: macOS does not support Linux `MADV_DONTDUMP`. guardio4 requests `madvise(..., MADV_NOCORE)` on Apple Darwin; however, full-system core dumps or diagnostic reports under disabled SIP can still capture userspace RAM.
   - **`memfd_secret` Exclusivity**: Kernel direct-map removal (`memfd_secret`) is Linux-exclusive (Linux kernel >= 5.14). On Windows and macOS, guardio4 operates strictly on the hardware MMU `VirtualProtect`/`mprotect` guarded architecture; setting `LockPolicy::RequireSecretMem` on Windows or macOS strictly returns `Err(SecurityError::UnsupportedPlatform("memfd_secret is only available on Linux"))`.

---

## 2. What guardio4 DOES Provide (Defensible Purpose)

guardio4 is engineered to **minimize plaintext exposure windows and reduce the attack surface** of sensitive runtime variables during rest:

- **At-Rest AEAD Ciphertext**: Sensitive data resides at rest as ChaCha20-Poly1305 ciphertext (in an `mlock`-pinned heap buffer), authenticated with a 128-bit Poly1305 tag and bound to container registration IDs via Associated Data (AAD). Transient plaintext still exists during scoped access, as described above.
- **Transient Scoped Reconstruction**: Plaintext is reconstructed only for the microsecond duration of a closure (`with_read`, `with_secret_view`), followed by volatile zeroization (`zeroize`).
- **Exclusion from Core Dumps**: on the default `mmap` backend, `libc::madvise(..., MADV_DONTDUMP)` requests exclusion of ciphertext and keystore pages from core dumps; the test suite verifies this through the library's own `platform::exclude_from_core_dump` path with a real `ShieldedKeyStore`, not only through a direct `madvise` call. The experimental `memfd_secret` backend does not rely on `madvise`: the kernel marks the secretmem VMA with `VM_DONTDUMP` when it is created. Both mechanisms are verified against real core dumps via `coredumpctl`.
- **Physical Memory Pinning**: Backing pages are locked into physical RAM via `libc::mlock` to prevent unencrypted disk swapfile persistence.
- **Process Hardening**: `platform::harden_process()` invokes `prctl(PR_SET_DUMPABLE, 0)`, preventing same-UID non-root processes from opening `/proc/<pid>/mem` (`EACCES`) and suppressing core dumps entirely.

**Caveat on XOR key shares**: The two 32 B shares are a 2-out-of-2 XOR *obfuscation* of the 256-bit key, split from OS CSPRNG entropy. This is **not** a threshold secret-sharing scheme with redundancy: reconstructing the key requires both shares, and an attacker who reads both shares (e.g. via `/proc/<pid>/mem` under the default backend) recovers the full key. The shares are protected by OS page protections, not by information-theoretic secret sharing.

---

## 3. Dual Keystore Backends: `mmap` vs `memfd_secret`

guardio4 provides two keystore backends with distinct OS properties:

| Security Vector | Default Backend (`mmap + PROT_NONE`) | Experimental Backend (`memfd_secret(2)`) |
| :--- | :--- | :--- |
| **Cargo Feature** | Default (always available) | `--features secretmem` |
| **OS Requirement** | POSIX `mmap` / `mprotect` (Unix / Linux) | Linux kernel >= 5.14 with syscall 447 |
| **At-Rest Protection** | Set to `PROT_NONE` via `mprotect` | Unmapped from kernel direct map (`PAGE_OFFSET`) |
| **`/proc/self/mem` pread at rest** | **Bypassed!** Kernel `FOLL_FORCE` reads the 76 B keystore payload (two 32 B shares + 12 B nonce). | **BLOCKED!** Fails with `EIO` (errno 5). |
| **Cross-Process Parent pread** | **Bypassed** under default dumpable; blocked if `DUMPABLE=0`. | **BLOCKED!** Fails with `EIO` (errno 5). |
| **`process_vm_readv` at rest** | Fails with `EFAULT` (14). | Fails with `res = -1` (`EFAULT`). |
| **In-Flight Key Readability** | Readable while lifted to `PROT_RW`. | Mapping permanently returns `EIO` to kernel readers. |
| **Automatic Core Dump Exclusion** | Requires explicit `MADV_DONTDUMP` syscall. | Automatic (`VM_DONTDUMP` flag set by kernel). |
| **Memory Locking Cost** | Explicit `libc::mlock`. | Automatically charged against `RLIMIT_MEMLOCK`. |
| **Runtime Fallback** | Baseline fallback. | Falls back to `mmap` if unavailable; `RequireSecretMem` forces failure. |

The keystore payload is **76 B total**: Share A = 32 B, Share B = 32 B, and nonce = 12 B. The nonce is **96 bits (12 bytes)** — not 96 bytes. These values come from `KEY_SIZE`, `NONCE_SIZE`, and `ShieldedKeyStore::PAYLOAD_DATA_LEN` in `src/crypto.rs` and `src/keystore.rs`.

**`secretmem` feature caveats**: `memfd_secret(2)` requires Linux >= 5.14; on kernels before 6.5 it was disabled by default and required the `secretmem.enable=y` boot parameter (see `memfd_secret(2)`; this repo does not set that parameter). When the syscall is unavailable at runtime, the default backend selection falls back to `mmap + PROT_NONE` with a warning; `LockPolicy::RequireSecretMem` makes container creation fail instead of falling back. `memfd_secret` is Linux/x86_64-only; Windows and macOS always use the MMU-guard backend.

### Cross-Platform Architecture: Platform Abstraction Layer (PAL)

guardio4 enforces its memory protection invariants across platforms through the internal `PlatformMemoryBackend` trait:

| Subsystem Contract | Linux (`linux.rs`) | Apple macOS (`macos.rs`) | Microsoft Windows (`windows.rs`) |
| :--- | :--- | :--- | :--- |
| **Memory Allocation** | `libc::mmap(MAP_ANONYMOUS \| MAP_PRIVATE, PROT_NONE)` | `libc::mmap(MAP_ANON \| MAP_PRIVATE, PROT_NONE)` | `VirtualAlloc(MEM_COMMIT \| MEM_RESERVE, PAGE_NOACCESS)` |
| **Memory Deallocation** | `libc::munmap` | `libc::munmap` | `VirtualFree(..., 0, MEM_RELEASE)` |
| **No-Access Shielding** | `libc::mprotect(..., PROT_NONE)` | `libc::mprotect(..., PROT_NONE)` | `VirtualProtect(..., PAGE_NOACCESS)` |
| **Transient Read/Write Lift** | `libc::mprotect(..., PROT_READ \| PROT_WRITE)` | `libc::mprotect(..., PROT_READ \| PROT_WRITE)` | `VirtualProtect(..., PAGE_READWRITE)` |
| **Physical RAM Pinning** | `libc::mlock` (fails on `RLIMIT_MEMLOCK`) | `libc::mlock` | `VirtualLock` (fails on `ERROR_WORKING_SET_QUOTA`) |
| **RAM Unpinning** | `libc::munlock` | `libc::munlock` | `VirtualUnlock` |
| **Core Dump Exclusion** | `libc::madvise(..., MADV_DONTDUMP)` | `libc::madvise(..., MADV_NOCORE)` | Best-effort / handled via process MiniDump callbacks |
| **Anti-Debugging Detection** | `/proc/self/status` (`TracerPid`) | `sysctl([CTL_KERN, KERN_PROC, KERN_PROC_PID])` (`P_TRACED`) | `IsDebuggerPresent()` & `CheckRemoteDebuggerPresent()` |
| **Process Hardening** | `prctl(PR_SET_DUMPABLE, 0)` | `ptrace(PT_DENY_ATTACH, 0, 0, 0)` | Best-effort / No-op |
| **`memfd_secret` Support** | Full support (`SYS_MEMFD_SECRET` = 447) | Unsupported (`Err(UnsupportedPlatform)`) | Unsupported (`Err(UnsupportedPlatform)`) |

---

## 4. Final Empirical Benchmarks (Release Mode on Linux x86_64)

*Measured via Criterion 0.8 & micro-benchmarks on Linux 7.2.7-1-cachyos (`<CPU model, cores, RAM>` not recorded in this repository, release profile). Reproduce with `cargo bench --bench guardio4_benchmarks`; numbers are host-dependent.*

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

## 5. Verified Test Suite & Tooling Status

- **Native Test Suite**: **68 native tests** under default features; **76 native tests** with `--features secretmem`; **72 / 80** respectively when the opt-in `test-hooks` feature is also enabled.
- **Compile-Fail Doc Tests**: **12 compile-fail doc tests** (verifying static compile-time rejection of uninitialized padding bytes, references, raw pointers, and non-POD types).
- **Total Tests**: **80 tests** (default) / **88 tests** (`secretmem`) / **84 tests** (`test-hooks`) / **92 tests** (`secretmem,test-hooks`) across **14 compiled test binaries** (1 lib unit test binary + 1 main binary + 12 integration test binaries). All listed tests passed on the measurement host; exact counts and pass status can vary with kernel features, ptrace policy, and available tooling (see the limitations below).
- **`test-hooks` Feature**: Instrumentation-only feature required by the two in-flight exposure sampler tests. It intentionally publishes reconstructed key bytes to the test harness and must never be enabled in a production build; default builds contain no such copy.
- **Miri Dynamic Verification (2026-11-30)**: `MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test --test protected_value_soundness -- --skip test_secret_view_mitigates_plaintext_copy_escape` passed **8/8** pure-Rust tests, covering representation validation (`bool`, `char`, `NonZero*`) and zero-padding struct layout. The skipped test constructs a real `ProtectedMemory` and calls `mmap`/`mprotect`; Miri explicitly rejects those FFI/syscall operations, so it cannot validate the virtual-memory backend or the SIGBUS pre-fault path.
- **AddressSanitizer (ASan) (2026-11-30)**: Full default-suite rerun did **not** complete: the build succeeded and 9 lib tests passed, but `tests/adversarial_break_tests.rs` had one failure (`test_adversarial_madv_dontdump_real_core_dump_behavior`, where both `normal_in_core` and `dontdump_in_core` were true under ASan) and two subsequent tests stalled; the run was terminated. A targeted rerun of `protected_value_soundness`, `cryptographic_security`, and `fuzz_and_invariants` passed **21/21** with no ASan report. The earlier full-suite ASan claim is therefore historical and is not revalidated by this pass.
- **Linters & Supply Chain (2026-11-30)**: Clippy `-D warnings` passed across default and `secretmem` targets; `cargo deny check` passed with `advisories ok, bans ok, licenses ok, sources ok`.

### Known Test-Suite Limitations

- **Miri covers only pure-Rust logic.** The `protected_value_soundness` subset does not model `mmap`, `mprotect`, `mlock`, `memfd_secret`, `sigaction`, or the `SIGBUS` pre-fault path. A clean Miri run is not evidence that those FFI and signal paths are free of undefined behavior.
- **The full ASan suite is not continuously green.** The last full default-feature ASan run did not complete (one core-dump test failed under ASan and two later tests stalled); a targeted subset passed 21/21 with no ASan report. Treat ASan coverage as partial.
- **Core-dump tests are environment-dependent.** The `coredumpctl`-based tests skip their assertions when a core cannot be extracted. Results depend on `systemd-coredump`, `kernel.core_pattern`, `RLIMIT_CORE`, and container/seccomp policy.
- **Several adversarial tests require Linux facilities.** Results depend on the kernel version, `memfd_secret` availability (`secretmem.enable` on kernels before 6.5), Yama `ptrace_scope`, and the container's allowed syscalls. Tests may return early instead of exercising the target behavior on unsupported hosts.
- **Some tests use `fork()` in a multithreaded harness.** Remaining uses are tracked in the issue noted in `docs/THREAT_MODEL.md`; they are a test-harness risk, not a library API guarantee.
- **`test-hooks` is instrumentation-only.** It can expose reconstructed key bytes to the harness and must never be enabled in a production or release build.
- **Counts are feature- and host-dependent.** The numbers above are a snapshot from 2026-11-30 on Linux x86_64; re-run the commands listed in the report rather than treating them as invariant.

---

## 6. Release & Support

- **Crates**: [`guardio4`](https://crates.io/crates/guardio4) and [`guardio4_macros`](https://crates.io/crates/guardio4_macros) at version `1.5.0`.
- **Versioning**: Semantic Versioning. Public top-level re-exports are covered by the `1.x` stability policy; items under the doc-hidden `_internal` namespace are not.
- **MSRV**: Rust `1.87`.
- **Changelog**: [`CHANGELOG.md`](CHANGELOG.md).
- **Security reports**: see [`SECURITY.md`](SECURITY.md) and use a private GitHub security advisory.
- **Historical audits**: reports in `docs/` and `SYSTEM_ARCHITECTURE_AND_SECURITY_REPORT.md` are preserved as prototype-phase evidence; their documented limitations still apply to this release.

---

## 7. Usage Guide

```rust
use guardio4::*;

// 1. Statically validated POD struct with zero padding bytes
#[protected]
pub struct VaultRecord {
    pub vault_id: u64,
    pub balance: f64,
    pub token: [u8; 16],
}

fn main() -> Result<(), SecurityError> {
    // Harden process: disables core dumps and prevents non-root same-UID /proc/pid/mem opens
    harden_process();

    // 2. Initialize protected container (automatically selects memfd_secret if compiled)
    let mut vault = VaultRecord::new(
        1001,
        500_000.00,
        *b"AUTH_TOKEN_BYTES",
    )?;

    println!("Active Keystore Backend: {:?}", vault.backend());

    // 3. Scoped Read using SecretView (mitigates accidental *val copy escape)
    vault.with_secret_view(|view| {
        view.inspect(|v| {
            println!("Vault ID: {}, Balance: ${:.2}", v.vault_id, v.balance);
        });
    })?;

    // 4. Scoped Write (automatically re-keys and re-encrypts in RAM)
    vault.with_write(|v| {
        v.balance += 25_000.00;
    })?;

    // 5. Dynamic Rotation (re-encrypts in-place with fresh keys and nonce)
    vault.rotate()?;

    Ok(())
}
```

---

## 8. Recommended Deployment Checklist

1. **Dedicated Service UID**: Run the process under an isolated service user account. Other user processes on the host cannot open `/proc/<pid>/mem` or call `process_vm_readv` across UID boundaries.
2. **Process Hardening (`harden_process()`)**: Invoke `harden_process()` immediately at application startup. Sets `PR_SET_DUMPABLE = 0`, preventing same-UID processes and parents from opening `/proc/<pid>/mem` (`EACCES`) and disabling core dumps.
3. **OS-Level Yama Configuration**: Set `kernel.yama.ptrace_scope >= 2` (or `3` on hardened appliances) to prevent non-admin ptrace attachment.
4. **Compile with `--features secretmem`**: Enables the `memfd_secret` backend, unmapping keystore pages from the kernel direct map and blinding `/proc/<pid>/mem` readers.
5. **Scoped Access Discipline**: Use `with_secret_view` rather than `with_read` to avoid accidental `*val` stack copying. Keep closures minimal.
