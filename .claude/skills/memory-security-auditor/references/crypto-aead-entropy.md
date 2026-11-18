# Reference: Cryptographic Compliance, AEAD & Entropy in Rust

This reference documents the security rules for authenticated encryption (AEAD), operating system entropy sourcing, nonce management, and split-key secret sharing.

---

## 1. ChaCha20-Poly1305 AEAD Integrity & Authenticity

`ChaCha20-Poly1305` (RFC 8439) is an Authenticated Encryption with Associated Data (AEAD) algorithm combining:
- **ChaCha20:** 256-bit key stream cipher.
- **Poly1305:** 128-bit one-time polynomial authenticator.

### Mandatory Rules:
1. **Never Decrypt Unauthenticated Data:** Decryption must strictly verify the Poly1305 tag **before** exposing any plaintext bytes. If authentication fails, the ciphertext and any intermediate plaintext must be discarded and zeroized immediately, returning `SecurityError::AuthenticationFailure`.
2. **Associated Data (AAD) Context Binding:**
   - Every encryption operation must bind contextual metadata in the Associated Data parameter:
     - Container ID or UUID
     - Creation timestamp or epoch
     - Memory address or owner reference
   - **Why:** Ciphertext transplant attacks occur when an attacker copies a valid ciphertext block from one container to another. If AAD is empty (`b""`), the recipient will authenticate and decrypt data belonging to a different object.

```rust
// ✅ AUDITED & SAFE ENCRYPTION WITH AAD BINDING
let cipher = ChaCha20Poly1305::new(&key);
let payload = Payload {
    msg: plaintext,
    aad: container_id.as_bytes(), // Contextual binding prevents transplant
};
let ciphertext = cipher.encrypt(&nonce, payload)
    .map_err(|_| SecurityError::EncryptionFailure)?;
```

---

## 2. OS CSPRNG Entropy Discipline

### The Rule:
> **All cryptographic keys, split shares, and nonces must be sourced directly from the OS Kernel CSPRNG (`getrandom`).**

### Banned Sources in Cryptographic Code:
- ❌ `rand::thread_rng()` (Not guaranteed fork-safe across process forks in all crates; user-space cached state).
- ❌ `rand::rngs::StdRng` or `SmallRng` (Deterministic PRNGs vulnerable to state recovery or seed starvation).
- ❌ `rand_xoshiro` (Non-cryptographic PRNGs; linear complexity allows full state reconstruction from output).
- ❌ `SystemTime::now()` or PID seeding.

### Approved Entropy API:
```rust
use getrandom::getrandom;

pub fn generate_secure_bytes(buffer: &mut [u8]) -> Result<(), SecurityError> {
    getrandom(buffer).map_err(|e| SecurityError::RandomnessUnavailable(e))
}
```

---

## 3. Strict Nonce Uniqueness & Collision Resistance

ChaCha20-Poly1305 uses a **96-bit (12-byte) nonce**.

### Catastrophic Failure Mode of Nonce Reuse:
If two distinct plaintexts $P_1$ and $P_2$ are encrypted using the **same key $K$ and same nonce $N$**:
1. **Keystream Reuse:** $C_1 \oplus C_2 = (P_1 \oplus KS) \oplus (P_2 \oplus KS) = P_1 \oplus P_2$. Plaintext XOR is directly leaked.
2. **Poly1305 Key Recovery:** The one-time authentication key $r$ is identical. With two known ciphertexts and tags, an attacker can solve for the Poly1305 key using polynomial root-finding, allowing forgery of arbitrary ciphertexts.

### Discipline:
1. **Per-Operation Fresh Nonce:** Generate a fresh 96-bit nonce via `getrandom` for every single write transaction or rotation.
2. **Atomic Monotonic Counters:** If using counter nonces, increment via `AtomicU64::fetch_add(1, Ordering::SeqCst)`.
3. **Multi-Thread Guarding:** Nonce generation must never suffer from race conditions or duplicate generation across threads.

---

## 4. 2-out-of-2 XOR Split-Key Secret Sharing

To ensure that the 256-bit encryption key $K$ never exists in contiguous static memory:
$$K = S_A \oplus S_B$$

### Invariants:
1. **Independent Shares:** Both share $S_A$ and share $S_B$ are generated independently using OS CSPRNG.
2. **Information-Theoretic Security:** Knowledge of $S_A$ alone reveals 0 bits of information about $K$.
3. **Isolated Storage:** $S_A$ and $S_B$ are stored at distinct offsets in a hardware-guarded MMU page (`PROT_NONE`).
4. **Ephemeral Reconstruction:** $K$ is computed only within the lexical scope of `ReconstructedKey` and wiped immediately upon completion:
   ```rust
   pub struct ReconstructedKey([u8; 32]);
   impl Drop for ReconstructedKey {
       fn drop(&mut self) {
           self.0.zeroize();
       }
   }
   ```

---

## 5. Constant-Time Operations

All tag comparisons, key equality checks, and cryptographic token verifications must execute in **constant time** to prevent timing side-channel attacks:

```rust
use subtle::ConstantTimeEq;

pub fn verify_tag_constant_time(expected: &[u8; 16], actual: &[u8; 16]) -> bool {
    expected.ct_eq(actual).into()
}
```
