# guardio4 Standing Instructions

- **Branch**: `fix/unsafe-soundness` (PR #1).
- **Goal**: Make the branch merge-ready honestly. Auditor/engineer mindset: truthful "NOT READY" is good; false "PASS" is the worst.
- **Hard rules**:
  1. Never push, merge, rebase onto, or modify `main`. Never force-push.
  2. Never change KDF, AEAD usage, nonce handling, share splitting, zeroization order, or public API without stopping and asking (G2).
  3. Never weaken or delete an assertion to make a test pass.
  4. Never write unmeasured conclusions (mark UNVERIFIED). No guessing causes without evidence.
  5. Paste raw command output for every verification.
  6. Scratch mutation checks must fail, then revert (`git status` clean).
  7. Write long reports to `REPORT.md`.
