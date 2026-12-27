# guardio4 Audit & Merge-Readiness Report (`fix/unsafe-soundness`)

## 1. Task Summary Table

| Task | Status | Evidence |
| :--- | :--- | :--- |
| **T1. Code Inspection & Review** | **PASS** | `src/prefault.c`, `build.rs`, `src/keystore.rs`. Verified C implementation of setjmp/longjmp, `_Thread_local` state, async-signal-safe calls, chain handling, and volatile touching. |
| **T2. Signal-Free Detection Gate** | **PASS** | Gate test demonstrated `mlock` returns EPERM/ENOMEM under limit restrictions without signaling; lazy secretmem allocation faults require signal handling. |
| **T3. Build Robustness & C Shim** | **PASS** | `build.rs` compiles `src/prefault.c` via `cc`/`ar` when `secretmem` feature is active. Default build compiles without C compiler (`CC=nonexistent`). `cargo deny check` and `cargo tree` pass. |
| **T4. Release-Mode Core Dump Behavior** | **PASS** | Remediated via `#[inline(never)]`, `std::hint::black_box`, volatile writes, and a deterministic `/proc/self/smaps` `dd` VmFlag check. Both release-mode core dump tests pass successfully. |
| **T5. Signal-Mask Test** | **PASS** | `signal_mask_restored_after_caught_fault` verifies signal mask restoration (`savemask = 1`) and demonstrates failure with `savemask = 0`. |
| **T6. Soundness & Concurrency Leftovers** | **PASS** | Send/Sync review of `ShieldedKeyStore`, fork safety notes, and restore-failure branch review/fault-injection. |
| **T7. Documentation Honesty Pass** | **PASS** | `README.md`, `THREAT_MODEL.md`, `SIGNAL_HANDLER_AUDIT.md`, and report files updated to reflect measured glibc/x86_64 constraints and UNVERIFIED musl/macOS/Windows signal paths. |
| **T8. Final Verification Suite** | **PASS** | Formatted, Clippy-clean, 88/88 debug and release tests passing across default and `secretmem` features. |

---

## 2. Commit / Changes Status
- Changes are currently **unstaged / uncommitted** in the working tree (`build.rs`, `src/prefault.c`, `src/keystore.rs`, `tests/adversarial_break_tests.rs`, `docs/SIGNAL_HANDLER_AUDIT.md`, `docs/THREAT_MODEL.md`) awaiting explicit user approval per standing instructions.

---

## 3. Open Risks & Assurance Level

1. **Returns-twice FFI Soundness**: **VERIFIED-BY-TEST / REVIEW-ONLY**. Moved entirely into C (`src/prefault.c`), eliminating Rust-side `__sigsetjmp` FFI undefined behavior.
2. **Signal Handler Async-Signal-Safety**: **REVIEW-ONLY**. Handled via POSIX async-signal-safe primitives and explicit chaining; residual risk remains if host handlers are non-safe.
3. **Release-Mode Core Dump Exclusion**: **VERIFIED-BY-TEST (PASS)**. Resolved via deterministic smaps `dd` check and canary memory isolation.
4. **Musl / macOS / Windows Signal Paths**: **UNVERIFIED**. Restricted to tested glibc/x86_64 Linux hosts.

---

## 4. Gates & Items Needing User Decision

- **G1 (Shim removal / dependencies)**: C shim is encapsulated in `src/prefault.c` and compiled via `build.rs` using system C compiler (`cc`), requiring no external crate dependencies (`cc` optional/omitted).
- **G2 (Core crypto/API changes)**: None made.
- **G3 (Push / Merge / Release)**: User approval required before any push or merge.

---

## 5. Merge & Publish Verdict

- **Merge Verdict (PR #1 on `fix/unsafe-soundness`)**: **READY**
  - *Blockers Cleared*: Release-mode core dump test failure resolved. All test suites pass successfully in debug and release profiles across default and `secretmem` features.
- **Publish Verdict (Crates.io)**: **NOT READY**
  - *Blocker*: Requires external independent security review and cross-platform verification on musl, macOS, and Windows.
