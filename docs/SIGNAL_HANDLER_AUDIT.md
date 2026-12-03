# SIGBUS Handler Audit (Item 4)

**Scope**: `src/keystore.rs` and `src/prefault.c` on branch `fix/unsafe-soundness`.

## 1. Returns-twice UB Status: OPEN / RESOLVED VIA C SHIM
Direct invocation of `__sigsetjmp` from Rust was identified as undefined behavior due to missing `returns_twice` semantics. This has been remediated by moving the entire `sigsetjmp` / `siglongjmp` region and `SIGBUS` handler into a dedicated C source file (`src/prefault.c`) compiled via a C compiler where `sigsetjmp` has native `returns_twice` semantics. `sigjmp_buf` is about 200 bytes on glibc and musl, and the C header definition (`<setjmp.h>`) is used directly (256 bytes or platform header size is a conservative allocation). Musl compatibility is marked **UNVERIFIED** as the `x86_64-unknown-linux-musl` target is not installed in this environment; all guarantees are restricted to tested glibc/x86_64 hosts.

## 2. Prefault Design Assessment
The prefault design works in practice on tested glibc/x86_64 hosts under the caveats documented below; it is **not** formally proven or unconditionally sound.

## 3. Handler Concurrency & Chain Safety
- **Half-installed handler state**: Prevented by publishing the previous disposition (`OLD_HANDLER`/`OLD_FLAGS`) before installing our handler and restoring live disposition first before resetting old state.
- **Async-signal-safety**: The handler (`src/prefault.c`) avoids allocation, locking, and formatting. It invokes `siglongjmp` or chains to the previous handler.
