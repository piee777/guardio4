# memory_guard_macros

Compile-time validation and container-generation macros for
[`memory_guard`](https://crates.io/crates/memory_guard).

Most users should depend on `memory_guard` directly; the derive and attribute macros
are re-exported there.

```rust
use memory_guard::*;

#[protected]
pub struct VaultRecord {
    pub vault_id: u64,
    pub balance: f64,
    pub token: [u8; 16],
}
```

`#[protected]` rejects generic structs, references, raw pointers, trait objects,
function pointers, and structs with uninitialized padding bytes at compile time.

See the [main crate documentation](https://docs.rs/memory_guard) for the threat model
and supported guarantees.
