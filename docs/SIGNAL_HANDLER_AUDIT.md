# SIGBUS Handler Audit (Item 4)

**Scope**: `src/keystore.rs` on branch `fix/unsafe-soundness`. The handler code
was introduced at commit `d16fe50` and is unchanged through `4efe28a`; line
numbers below are from the current tree.

The original question labels were not preserved in the working notes. The four
questions actually at issue in this review are answered below; each answer is
explicit and tied to the current source.

## (a) Is the half-installed handler state impossible?

**YES**, for the state the library controls: whenever `sigbus_handler` can run,
`OLD_HANDLER` and `OLD_FLAGS` already contain the disposition that was live
immediately before installation.

- The previous disposition is read without installing: `sigaction(SIGBUS,
  NULL, &old_sa)` at `src/keystore.rs:273`.
- It is published before the handler is installed: Release stores at
  `src/keystore.rs:280-281`.
- Only then is `sigbus_handler` installed: `sigaction(SIGBUS, &sa, NULL)` at
  `src/keystore.rs:283`.
- If installation fails, the live disposition was never changed; the previously
  published values are restored at `src/keystore.rs:286-287`.
- On success, the live disposition is restored first at
  `src/keystore.rs:300`, and only then are `OLD_*` restored at
  `src/keystore.rs:314-315`.
- If restoration fails, the handler remains installed, so the code deliberately
  keeps the correct `OLD_*` values and returns `Err` instead of resetting them
  (`src/keystore.rs:304-311`). That is the only case where `OLD_*` does not
  return to its pre-call value, and it is required to avoid recreating the
  half-installed state.
- A second `prefault` call snapshots the already-restored values at
  `src/keystore.rs:254-255` and restores them again at `:314-315`. The unit test
  `prefault_twice_restores_live_disposition_and_chain_state` asserts that the
  live disposition and `OLD_*` are unchanged after each call, using a sentinel
  handler so equality is meaningful.

## (b) Do all `OLD_HANDLER`/`OLD_FLAGS` loads in `chain_previous` use Acquire or stronger, and is the pairing documented?

**YES.**

- `OLD_HANDLER.load(Ordering::Acquire)` at `src/keystore.rs:148`.
- `OLD_FLAGS.load(Ordering::Acquire)` at `src/keystore.rs:149`.
- The pairing comment is at `src/keystore.rs:144-147`; it points at the Release
  stores at `:280-281`, `:286-287`, and `:314-315`.
- The snapshot loads before installation are also Acquire
  (`src/keystore.rs:254-255`).

## (c) Does the handler allocate, lock, format, or enter Rust code that can allocate?

**NO.**

The handler path contains no heap allocation, no `Mutex`/`RwLock` acquisition,
no formatting, and no panic path. `HANDLER_LOCK` is acquired in `prefault`
(`src/keystore.rs:232`) and in the test helper, outside the setjmp/longjmp
region and outside the handler. `std::mem::zeroed`, `std::mem::transmute`, and
raw pointer reads are compile-time/no-runtime-call operations.

The one deliberate Rust-level operation is const-initialized TLS access via
`JMP_PTR.with` and `FAULT_RANGE.with`; the TLS slots are `const` initialized so
the handler does not trigger lazy TLS allocation
(`src/keystore.rs:117-122`).

## (d) Are all calls made by the handler async-signal-safe?

**NO, not in the strict POSIX sense**, though the library-owned calls are the
safe ones and the unsafe surface is bounded and documented:

| Call | Line | Status |
| :--- | :--- | :--- |
| `JMP_PTR.with(|c| c.get())` | `src/keystore.rs:177` | Rust TLS access. Const-initialized and allocation-free here, but not a POSIX-listed async-signal-safe function. |
| `FAULT_RANGE.with(|c| c.get())` | `src/keystore.rs:178` | Same as above. |
| `info.is_null()` | `src/keystore.rs:179` | Inlined pointer comparison; no call. |
| `(*info).si_addr()` | `src/keystore.rs:182` | `siginfo_t` accessor; reads the kernel-provided `si_addr` field. |
| `chain_previous(...)` | `src/keystore.rs:185` | Calls the prior disposition; see below. |
| `siglongjmp(...)` | `src/keystore.rs:188` | POSIX async-signal-safe. |
| `OLD_HANDLER.load(Acquire)` | `src/keystore.rs:148` | Atomic load; lock-free. |
| `OLD_FLAGS.load(Acquire)` | `src/keystore.rs:149` | Atomic load; lock-free. |
| `std::mem::zeroed()` | `src/keystore.rs:154` | No runtime call. |
| `libc::sigemptyset(...)` | `src/keystore.rs:157` | POSIX async-signal-safe. |
| `libc::sigaction(...)` | `src/keystore.rs:158` | POSIX async-signal-safe. |
| `std::mem::transmute(...)` | `src/keystore.rs:162,165` | No runtime call. |
| previous handler call | `src/keystore.rs:163,166` | Caller-owned code. The library cannot prove it is async-signal-safe. |

The exact call list inside `sigbus_handler` is therefore:
`JMP_PTR.with`, `FAULT_RANGE.with`, `info.is_null`, `si_addr`, `chain_previous`,
and `siglongjmp`. Inside `chain_previous` it is:
`OLD_HANDLER.load`, `OLD_FLAGS.load`, `sigemptyset`, `sigaction`, and the
previous handler (either the `SA_SIGINFO` three-argument form or the
one-argument form).

Residual risk: a host that installed a non-async-signal-safe `SIGBUS` handler
will have that handler invoked from signal context by the chain. That is
inherent in chaining to an arbitrary previous disposition; it is not introduced
by guardio4, and the alternative (silently replacing or ignoring the previous
handler) is worse.
