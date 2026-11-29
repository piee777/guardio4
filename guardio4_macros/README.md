# guardio4_macros

Compile-time validation and container-generation macros for
[`guardio4`](https://crates.io/crates/guardio4).

Most users should depend on `guardio4` directly; the derive and attribute macros
are re-exported there.

```rust
use guardio4::*;

#[protected]
pub struct VaultRecord {
    pub vault_id: u64,
    pub balance: f64,
    pub token: [u8; 16],
}
```

`#[protected]` rejects generic structs, references, raw pointers, trait objects,
function pointers, and structs with uninitialized padding bytes at compile time.

See the [main crate documentation](https://docs.rs/guardio4) for the threat model
and supported guarantees.
