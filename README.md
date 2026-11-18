# MemoryGuard 🛡️

**OS-Enforced Runtime Memory Protection & Obfuscation Framework for Rust**

`MemoryGuard` is an open-source, defense-in-depth memory security library engineered to **minimize plaintext exposure windows and reduce the attack surface** of sensitive runtime variables (cryptographic keys, financial records, session tokens, master passwords) in process memory.

> ⚠️ **Verification Status Notice**: `MemoryGuard` is a security research and educational prototype. It is **not declared production-ready**. Consult [docs/CRITICAL_REMEDIATION.md](docs/CRITICAL_REMEDIATION.md), [docs/INDEPENDENT_VERIFICATION.md](docs/INDEPENDENT_VERIFICATION.md), and [docs/REMAINING_SECURITY_RISKS.md](docs/REMAINING_SECURITY_RISKS.md) for full remediation reports, audit matrices, and structural limitations.

---

## 1. Security Architecture

Rather than keeping secrets as plaintext in ordinary heap or stack allocations, `MemoryGuard` stores data as **authenticated ChaCha20-Poly1305 ciphertext** bound to container identities via associated data. Keys are split into **2-out-of-2 XOR shares** ($K = S_A \oplus S_B$) allocated in dedicated **virtual memory `PROT_NONE` guard pages**.

Plaintext is reconstructed **transiently only within the strict lexical scope of RAII closures**, followed by immediate volatile zeroization via `zeroize`.

```
┌────────────────────────────────────────────────────────────────────────┐
│                        ProtectedMemory<T>                              │
│                                                                        │
│  Heap RAM: Pinned via mlock & MADV_DONTDUMP (Linux)                    │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │ Encrypted Ciphertext + Poly1305 Tag (ChaCha20-Poly1305 AEAD)      │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
               Key Reconstruction   │ $K = S_A \oplus S_B$
               Only inside transient│ (Bound to lexical scope of closure)
               permission lifter    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│             ShieldedKeyStore (3 Contiguous 4KiB Pages)                 │
│                                                                        │
│  ┌────────────────────┬────────────────────────┬────────────────────┐  │
│  │ Lower Guard Page   │ Shielded Payload Page  │ Upper Guard Page   │  │
│  │ (PROT_NONE)        │ (PROT_NONE by default) │ (PROT_NONE)        │  │
│  │ Kernel MMU Trap    │ Holds $S_A, S_B$, Nonce│ Kernel MMU Trap    │  │
│  └────────────────────┴────────────────────────┴────────────────────┘  │
│                           ▲                                            │
│                           │ Scoped Transient Lifter                    │
│                           │ (KeyStoreGuard: PROT_READ|WRITE)           │
└───────────────────────────┴────────────────────────────────────────────┘
```

---

## 2. Verified Core Capabilities

* **ChaCha20-Poly1305 AEAD Encryption**:
  Authenticated encryption via the audited `chacha20poly1305` crate (RustCrypto). Verifies a 128-bit Poly1305 tag over ciphertext and associated data (bound to container registration ID). Any memory tampering or bit-flipping immediately returns `SecurityError::AuthenticationFailure`.
* **Virtual Memory Guard Pages & `PROT_NONE` Shielding**:
  Key shares reside on an aligned virtual memory page sandwiched between permanent `PROT_NONE` guard pages. Resting permission is `PROT_NONE`. Access requires scoped RAII lifters that re-seal permissions upon exit or immediately abort the process if resealing fails.
* **2-out-of-2 XOR Secret Sharing**:
  Encryption keys are split into independent random shares ($K = S_A \oplus S_B$) derived from the OS CSPRNG (`getrandom`). Reconstructed keys implement `ZeroizeOnDrop`.
* **OS Memory Pinning & Core Dump Masking**:
  Enforces `libc::mlock` to disable OS paging to the swapfile, and applies `libc::madvise(..., MADV_DONTDUMP)` on Linux to exclude ciphertext and key pages from crash dumps.
* **Strict RAII Scoped Access**:
  Plaintext exists in memory only during `.with_read()` or `.with_write()` closures. Temporary stack buffers implement volatile zeroization on drop to prevent dead-store elimination.
* **Dynamic Ciphertext Rotation (`.rotate()`)**:
  Generates fresh split keys, nonces, and AEAD tags, re-encrypting data in-place without altering the underlying secret, blinding differential memory diff scanners (e.g. Cheat Engine).
* **Multi-Threaded Concurrency (`ConcurrentProtected<T>`)**:
  Thread-safe `RwLock` container enabling parallel scoped reads and serialized exclusive mutations with full lock-poisoning resilience and race-free emergency purge synchronization.
* **Type System Representation Invariant Verification**:
  Safe deserialization with strict validation for types with restricted bit patterns (`bool`, `char`, `NonZero*`), completely preventing invalid representations and undefined behavior.
* **Zero-Padding Compile-Time Verification**:
  Procedural macro `#[protected]` statically validates struct memory layout, rejecting structs with padding bytes, references, or raw pointers at compile time.

---

## 3. Platform Compatibility Matrix

| Feature | Linux (x86_64 / aarch64) | macOS / BSD (Unix) | Windows |
| :--- | :---: | :---: | :---: |
| **ChaCha20-Poly1305 AEAD** | Full Support | Full Support | Full Support |
| **OS CSPRNG (`getrandom`)** | Full Support | Full Support | Full Support |
| **Virtual Guard Pages (`mmap`/`mprotect`)** | Full Support | Full Support | Unsupported |
| **Memory Pinning (`mlock`)** | Full Support (`mlock`) | Full Support (`mlock`) | Supported (`VirtualLock`) |
| **Core Dump Masking (`MADV_DONTDUMP`)** | Full Support | Unsupported | Unsupported |
| **Process Hardening (`PR_SET_DUMPABLE`)** | Full Support | Unsupported | Unsupported |

---

## 4. Empirical Performance Benchmarks

*Measured via Criterion 0.8 on Linux 7.2.7-1-cachyos (Release Profile, Native Optimization):*

| Operation | Median Latency | Regression Slope (Mean) | Benchmark Mechanics & Measurement Notes |
| :--- | :---: | :---: | :--- |
| **Baseline Normal RAM Read** | `0.92 ns` | `1.29 ns` | Direct raw stack read of 64-bit integer |
| **Baseline Zeroize RAM Read** | `0.71 ns` | `0.72 ns` | Stack read of field; zeroize-on-drop outside loop |
| **ChaCha20-Poly1305 Decrypt (64B)** | `0.59 µs` | `0.70 µs` | Pure Rust Poly1305 verification & decrypt |
| **ChaCha20-Poly1305 Encrypt (64B)** | `0.99 µs` | `1.04 µs` | Pure Rust AEAD authenticated encryption |
| **mprotect Lift & Reseal Cycle** | `3.69 µs` | `4.16 µs` | Mutex lock + double syscall (`PROT_RW` $\rightarrow$ `PROT_NONE`) |
| **MemoryGuard Scoped Read** | `25.84 µs` | `29.81 µs` | Lift + Decrypt + Tag Verify + Zeroize + Reseal |
| **MemoryGuard Container Creation** | `39.02 µs` | `31.97 µs` | Combined creation (mmap + mlock + AEAD) & drop (munmap) |
| **MemoryGuard Scoped Write** | `49.64 µs` | `54.63 µs` | Decrypt + Mutate + Key derivation + AEAD + Reseal |
| **MemoryGuard Ciphertext Rotation** | `60.60 µs` | `71.43 µs` | Full dynamic re-keying & authenticated re-encryption |

*Note on Benchmarks*: Prior documentation reported Criterion regression slopes as medians. The table above reports both verified Criterion metrics. Latencies reflect Linux kernel system call overheads for virtual memory permission modifications.

---

## 5. Usage Example

```rust
use memory_guard::*;

fn main() -> Result<(), SecurityError> {
    // 1. Wrap primitive values
    let mut balance = 250_000.00f64.protect()?;

    // 2. Scoped Read (plaintext strictly bounded to closure execution)
    balance.with_read(|val| {
        println!("Current verified balance: ${:.2}", *val);
    })?;

    // 3. Scoped Mutation (automatically derives fresh keys & re-encrypts)
    balance.with_write(|val| {
        *val += 50_000.0;
    })?;

    // 4. Dynamic Ciphertext Rotation (blinds differential memory scanners)
    balance.rotate()?;

    // 5. Multi-Threaded Shared Vault
    let shared_vault = EnterpriseVault::new(
        100923,
        15_000_000.00,
        *b"MASTER_AUTH_TOK!",
        0,
    )?.into_shared();

    shared_vault.with_read(|vault| {
        println!("Audited Vault Balance: ${:.2}", vault.reserve_balance);
    })?;

    Ok(())
}
```

---

## 6. Security Documentation & Disclosures

- **Critical Security Defect Remediation**: See [docs/CRITICAL_REMEDIATION.md](docs/CRITICAL_REMEDIATION.md) for full root-cause analysis, exact remediations, and Miri/concurrency execution evidence across all remediated defects.
- **Independent Verification Report**: See [docs/INDEPENDENT_VERIFICATION.md](docs/INDEPENDENT_VERIFICATION.md) for master claim verification matrix, audit methodology, and verified security claims.
- **Remaining Security Risks**: See [docs/REMAINING_SECURITY_RISKS.md](docs/REMAINING_SECURITY_RISKS.md) for full disclosure of structural limitations, compiler register residue, and watchdog caveats.
- **Threat Model & Non-Goals**: See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for explicit protection boundaries.
- **Vulnerability Disclosure Policy**: See [SECURITY.md](SECURITY.md).
