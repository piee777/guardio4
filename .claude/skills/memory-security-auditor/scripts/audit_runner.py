#!/usr/bin/env python3
"""
Rust Low-Level Memory Security & Cryptographic Compliance Auditor
Automates static scanning of unsafe blocks, FFI boundaries, RAII/unwind guards,
concurrency primitives, and cryptographic compliance, followed by cargo test/clippy execution.
"""

import os
import sys
import re
import json
import argparse
import subprocess
from pathlib import Path

# ANSI colors
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


class SecurityFinding:
    def __init__(self, category, severity, file_path, line_num, snippet, title, description, remediation):
        self.category = category      # unsafe_ffi, panic_unwind, concurrency, crypto
        self.severity = severity      # CRITICAL, HIGH, MEDIUM, LOW, INFO
        self.file_path = file_path
        self.line_num = line_num
        self.snippet = snippet
        self.title = title
        self.description = description
        self.remediation = remediation

    def to_dict(self):
        return {
            "category": self.category,
            "severity": self.severity,
            "file": str(self.file_path),
            "line": self.line_num,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
            "snippet": self.snippet
        }


class MemorySecurityAuditor:
    def __init__(self, root_dir: Path):
        self.root_dir = root_dir.resolve()
        self.findings = []
        self.cargo_results = {}

    def scan_all(self):
        """Run all static security inspection passes."""
        rust_files = list(self.root_dir.glob("src/**/*.rs")) + list(self.root_dir.glob("tests/**/*.rs"))
        for file_path in rust_files:
            try:
                content = file_path.read_text(encoding="utf-8")
                lines = content.splitlines()
                self._audit_unsafe_and_ffi(file_path, lines)
                self._audit_panic_and_unwind(file_path, lines, content)
                self._audit_concurrency(file_path, lines)
                self._audit_cryptography(file_path, lines, content)
            except Exception as e:
                print(f"{YELLOW}[!] Warning: failed to read {file_path}: {e}{RESET}", file=sys.stderr)

    def _audit_unsafe_and_ffi(self, file_path: Path, lines: list):
        """Pass 1: Unsafe blocks, raw pointer dereferences, libc FFI calls."""
        libc_calls = {"mprotect", "mlock", "munlock", "mmap", "munmap", "madvise"}

        in_unsafe_block = False
        unsafe_depth = 0
        has_safety_comment = False

        for i, line in enumerate(lines, start=1):
            stripped = line.strip()

            # Track safety documentation comments
            if "SAFETY:" in line or "/// # Safety" in line or "// Safety:" in line:
                has_safety_comment = True

            # Detect unsafe keyword
            if re.search(r"\bunsafe\s*(\{|fn\b|trait\b|impl\b)", line):
                # Check if preceded by SAFETY comment within 3 lines
                preceding_lines = lines[max(0, i-4):i-1]
                documented = any("SAFETY:" in pl or "Safety:" in pl for pl in preceding_lines) or has_safety_comment

                if not documented and not str(file_path).endswith("test.rs") and "tests/" not in str(file_path):
                    self.findings.append(SecurityFinding(
                        category="unsafe_ffi",
                        severity="MEDIUM",
                        file_path=file_path.relative_to(self.root_dir),
                        line_num=i,
                        snippet=stripped,
                        title="Undocumented `unsafe` block or function",
                        description="`unsafe` block lacks explicit `// SAFETY:` rationale explaining invariants and soundness preconditions.",
                        remediation="Add an explicit `// SAFETY:` comment documenting why this operation is memory-safe and cannot invoke Undefined Behavior."
                    ))

            # Detect dangerous libc memory management calls
            for call in libc_calls:
                if f"libc::{call}" in line or f"::{call}(" in line or f"{call}(" in line and "libc" in line:
                    # Check if return code is checked
                    if not any(pattern in line for pattern in ["!=", "==", "let ret", "let res", "match", "if ", "ret < 0", "-1"]):
                        # Check surrounding lines for return check
                        surrounding = "\n".join(lines[max(0, i-1):min(len(lines), i+3)])
                        if "==" not in surrounding and "!=" not in surrounding and "ret" not in surrounding and "res" not in surrounding:
                            self.findings.append(SecurityFinding(
                                category="unsafe_ffi",
                                severity="HIGH",
                                file_path=file_path.relative_to(self.root_dir),
                                line_num=i,
                                snippet=stripped,
                                title=f"Unchecked libc::{call} return value",
                                description=f"Direct invocation of `libc::{call}` without apparent return code / errno verification.",
                                remediation=f"Verify `libc::{call}` return code (`ret != 0` or `MAP_FAILED`) and map failures to `std::io::Error::last_os_error()`."
                            ))

            # Check for page alignment on mprotect / mlock
            if ("libc::mprotect" in line or "libc::mlock" in line or "libc::madvise" in line):
                # Search surrounding lines (up to 10 lines prior) for page alignment
                context = "\n".join(lines[max(0, i-12):i])
                has_alignment = ("aligned" in context or "page_size" in context or "& !" in context or "align" in context)
                if not has_alignment:
                    self.findings.append(SecurityFinding(
                        category="unsafe_ffi",
                        severity="HIGH",
                        file_path=file_path.relative_to(self.root_dir),
                        line_num=i,
                        snippet=stripped,
                        title=f"Potential unaligned address passed to libc memory call",
                        description=f"Call to memory management function near line {i} does not show clear page boundary alignment logic in immediate context.",
                        remediation="Ensure addresses passed to mprotect/mlock/madvise are strictly page-aligned: `addr & !(page_size - 1)` with adjusted lengths."
                    ))

            # Detect raw pointer dereferences
            if re.search(r"\*const\s+\w+|\*mut\s+\w+", line) and ("as_ptr" in line or "as_mut_ptr" in line or "offset(" in line):
                if "transmute" in line:
                    self.findings.append(SecurityFinding(
                        category="unsafe_ffi",
                        severity="HIGH",
                        file_path=file_path.relative_to(self.root_dir),
                        line_num=i,
                        snippet=stripped,
                        title="Dangerous std::mem::transmute usage",
                        description="`std::mem::transmute` bypasses type system; improper usage can cause layout mismatch, invalid bit patterns, or UB.",
                        remediation="Prefer safe casts, `bytemuck`, or explicit pointer reads with layout verification."
                    ))

    def _audit_panic_and_unwind(self, file_path: Path, lines: list, content: str):
        """Pass 2: RAII guards, Drop implementation, invariant restoration, double-panic safety."""
        # Find struct and Drop implementations
        drop_blocks = list(re.finditer(r"impl(?:<[^>]+>)?\s+Drop\s+for\s+([A-Za-z0-9_]+)", content))
        for match in drop_blocks:
            type_name = match.group(1)
            start_pos = match.start()
            line_num = content[:start_pos].count("\n") + 1

            # Extract body of drop
            drop_sub = content[start_pos:start_pos+1500]

            # Check for double-panic triggers (.unwrap(), .expect(), panic!) inside Drop
            if re.search(r"\.(unwrap|expect)\s*\(", drop_sub) or "panic!(" in drop_sub:
                self.findings.append(SecurityFinding(
                    category="panic_unwind",
                    severity="CRITICAL",
                    file_path=file_path.relative_to(self.root_dir),
                    line_num=line_num,
                    snippet=f"impl Drop for {type_name}",
                    title=f"Potential panic inside `Drop` for `{type_name}`",
                    description=f"`Drop::drop` for `{type_name}` contains `.unwrap()`, `.expect()`, or `panic!()`. Panicking in `Drop` during an active unwind causes an immediate process abort (`double panic`).",
                    remediation="Replace all panicking calls in `Drop` with silent error handling, fallback logging, or infallible cleanups."
                ))

            # If the type looks like a memory or key protection guard, verify reseal logic
            if any(term in type_name.lower() for term in ["guard", "shield", "protect", "key", "secret"]):
                has_reseal = any(pattern in drop_sub for pattern in [
                    "PROT_NONE", "mprotect", "reseal", "zeroize", "munmap", "mlock", "munlock", "protect("
                ])
                if not has_reseal:
                    self.findings.append(SecurityFinding(
                        category="panic_unwind",
                        severity="HIGH",
                        file_path=file_path.relative_to(self.root_dir),
                        line_num=line_num,
                        snippet=f"impl Drop for {type_name}",
                        title=f"RAII Guard `{type_name}` may lack system invariant restoration",
                        description=f"`{type_name}` appears to manage sensitive resources but `Drop` does not show explicit memory re-protection (`PROT_NONE`) or zeroization.",
                        remediation="Ensure `Drop` unconditionally restores security invariants (e.g. `mprotect(PROT_NONE)`, `zeroize`) during both normal exit and panic unwinding."
                    ))

        # Check for catch_unwind usage
        for i, line in enumerate(lines, start=1):
            if "catch_unwind" in line:
                # Check for AssertUnwindSafe
                surrounding = "\n".join(lines[max(0, i-3):min(len(lines), i+3)])
                if "AssertUnwindSafe" in surrounding:
                    self.findings.append(SecurityFinding(
                        category="panic_unwind",
                        severity="LOW",
                        file_path=file_path.relative_to(self.root_dir),
                        line_num=i,
                        snippet=line.strip(),
                        title="AssertUnwindSafe boundary inspection required",
                        description="`AssertUnwindSafe` asserts that state remains consistent across panic. If state was half-mutated, caught panics can expose corrupt data.",
                        remediation="Audit the closure passed to `catch_unwind` to ensure state is either rolled back, marked poisoned, or completely isolated."
                    ))

    def _audit_concurrency(self, file_path: Path, lines: list):
        """Pass 3: Concurrency, lock hierarchy, poisoning handling, atomic orderings."""
        for i, line in enumerate(lines, start=1):
            stripped = line.strip()

            # Relaxed atomic ordering on sensitive flags
            if "Ordering::Relaxed" in line and any(term in line.lower() for term in ["state", "lock", "protect", "valid", "purge", "barrier", "flag"]):
                self.findings.append(SecurityFinding(
                    category="concurrency",
                    severity="MEDIUM",
                    file_path=file_path.relative_to(self.root_dir),
                    line_num=i,
                    snippet=stripped,
                    title="Potentially weak memory ordering (`Ordering::Relaxed`)",
                    description="`Ordering::Relaxed` does not enforce memory visibility barriers or synchronization between threads. Prior memory writes may be reordered past this operation.",
                    remediation="Use `Ordering::Acquire` (for reads), `Ordering::Release` (for writes), or `Ordering::SeqCst` when synchronizing access across threads."
                ))

            # Lock unwrapping without poisoning inspection
            if (".lock().unwrap()" in line or ".read().unwrap()" in line or ".write().unwrap()" in line) and "tests/" not in str(file_path):
                self.findings.append(SecurityFinding(
                    category="concurrency",
                    severity="LOW",
                    file_path=file_path.relative_to(self.root_dir),
                    line_num=i,
                    snippet=stripped,
                    title="Unchecked `.unwrap()` on lock acquisition",
                    description="Calling `.unwrap()` on standard Mutex/RwLock propagates thread panics through lock poisoning. If intentional, document panic cascade strategy.",
                    remediation="Handle `PoisonError` explicitly: either return `SecurityError::LockPoisoned`, restore consistent state, or document intentional thread-death propagation."
                ))

            # Manual Send / Sync implementation
            if "unsafe impl" in line and ("Send for" in line or "Sync for" in line):
                self.findings.append(SecurityFinding(
                    category="concurrency",
                    severity="HIGH",
                    file_path=file_path.relative_to(self.root_dir),
                    line_num=i,
                    snippet=stripped,
                    title=f"Manual `unsafe impl Send/Sync`",
                    description="Manual implementation of `Send` or `Sync` overrides the Rust compiler's concurrency safety proofs. Any internal raw pointer or unsynchronized mutability can cause data races.",
                    remediation="Confirm all internal state is guarded by synchronization primitives (Mutex, RwLock, Atomics) or thread-confined via raw pointer safety contracts."
                ))

    def _audit_cryptography(self, file_path: Path, lines: list, content: str):
        """Pass 4: AEAD cipher usage, OS CSPRNG entropy sources, nonce uniqueness."""
        for i, line in enumerate(lines, start=1):
            stripped = line.strip()

            # Check for insecure PRNGs in security/crypto paths
            insecure_prngs = ["thread_rng", "StdRng", "Xoshiro", "SmallRng", "rand::random"]
            for prng in insecure_prngs:
                if prng in line and "dev-dependencies" not in content and "benches/" not in str(file_path):
                    # Check if getrandom or OsRng is used instead
                    self.findings.append(SecurityFinding(
                        category="crypto",
                        severity="CRITICAL",
                        file_path=file_path.relative_to(self.root_dir),
                        line_num=i,
                        snippet=stripped,
                        title=f"Weak/Predictable PRNG ({prng}) detected in cryptographic path",
                        description=f"Using `{prng}` instead of an audited OS CSPRNG (`getrandom`) can lead to key predictability, seed exhaustion, or fork replication.",
                        remediation="Replace with OS CSPRNG: `getrandom::getrandom`, `rand::rngs::OsRng`, or `ring::rand::SystemRandom`."
                    ))

            # Check for hardcoded or static nonces (ignore tests checking zeroization)
            if ("nonce" in line.lower() or "iv" in line.lower()) and "assert" not in line and "tests/" not in str(file_path):
                if any(pattern in line for pattern in ["DEFAULT_NONCE", "static NONCE", "NONCE: [u8;"]) or (
                    re.search(r"=\s*\[0u8;\s*(?:NONCE_SIZE|12)\]", line)
                    and not any(term in next_l for next_l in lines[i:min(len(lines), i+15)]
                               for term in ["getrandom", "read_exact", "copy_from_slice", "copy_nonoverlapping", "as_mut_ptr"])
                ):
                    self.findings.append(SecurityFinding(
                        category="crypto",
                        severity="CRITICAL",
                        file_path=file_path.relative_to(self.root_dir),
                        line_num=i,
                        snippet=stripped,
                        title="Potential static or unpopulated cryptographic nonce",
                        description="ChaCha20-Poly1305 and AES-GCM require unique nonces for every encryption operation under a given key. Nonce reuse completely breaks confidentiality and authenticity.",
                        remediation="Ensure nonces are generated fresh per encryption from OS CSPRNG or monotonically incremented via atomic counters."
                    ))

            # Check AEAD Associated Data (AAD)
            if "encrypt(" in line and "Payload" in line:
                if "aad: b\"\"" in line or "aad: &[]" in line or 'aad: b""' in line:
                    self.findings.append(SecurityFinding(
                        category="crypto",
                        severity="MEDIUM",
                        file_path=file_path.relative_to(self.root_dir),
                        line_num=i,
                        snippet=stripped,
                        title="Empty Associated Data (AAD) in AEAD encryption",
                        description="Passing empty Associated Data allows ciphertext transplant attacks where valid ciphertext is copied into a different container or memory context.",
                        remediation="Bind container ID, memory address, or owner identity into the AEAD Associated Data."
                    ))

    def run_cargo_commands(self, run_all_targets: bool = True):
        """Pass 5: Execute cargo check, cargo test, and cargo clippy."""
        commands = [
            ("cargo_check", ["cargo", "check", "--all-targets"]),
            ("cargo_test", ["cargo", "test", "--all-targets"] if run_all_targets else ["cargo", "test"]),
            ("cargo_clippy", ["cargo", "clippy", "--all-targets", "--", "-D", "warnings"]),
        ]

        for name, cmd in commands:
            print(f"{CYAN}[+] Running {BOLD}{' '.join(cmd)}{RESET}...")
            try:
                res = subprocess.run(
                    cmd,
                    cwd=str(self.root_dir),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=120
                )
                passed = (res.returncode == 0)
                self.cargo_results[name] = {
                    "passed": passed,
                    "returncode": res.returncode,
                    "stdout": res.stdout,
                    "stderr": res.stderr
                }
                status_color = GREEN if passed else RED
                status_text = "PASSED" if passed else "FAILED"
                print(f"    └─ Status: {status_color}{status_text}{RESET} (Exit code: {res.returncode})")
                if not passed:
                    print(f"{RED}Error Output:\n{res.stderr[:1000]}{RESET}")
            except subprocess.TimeoutExpired:
                self.cargo_results[name] = {
                    "passed": False,
                    "returncode": -1,
                    "stdout": "",
                    "stderr": "Command timed out after 120 seconds."
                }
                print(f"    └─ Status: {RED}TIMEOUT{RESET}")
            except Exception as e:
                self.cargo_results[name] = {
                    "passed": False,
                    "returncode": -1,
                    "stdout": "",
                    "stderr": str(e)
                }
                print(f"    └─ Status: {RED}ERROR: {e}{RESET}")

    def generate_report(self, json_output: bool = False) -> str:
        """Produce final structured audit report."""
        if json_output:
            return json.dumps({
                "findings": [f.to_dict() for f in self.findings],
                "cargo_results": {
                    k: {"passed": v["passed"], "returncode": v["returncode"]}
                    for k, v in self.cargo_results.items()
                }
            }, indent=2)

        # Markdown format
        lines = []
        lines.append("# MEMORY & CRYPTOGRAPHIC SECURITY AUDIT REPORT")
        lines.append(f"**Target Codebase:** `{self.root_dir}`")
        lines.append(f"**Total Findings:** {len(self.findings)}")
        lines.append("")

        # Cargo Verification Status
        lines.append("## 1. Automated Compiler & Test Suite Verification")
        lines.append("| Verification Step | Command | Status | Exit Code |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for name, res in self.cargo_results.items():
            status_emoji = "✅ PASSED" if res["passed"] else "❌ FAILED"
            cmd_name = "cargo check" if "check" in name else ("cargo test" if "test" in name else "cargo clippy")
            lines.append(f"| {name.replace('_', ' ').title()} | `{cmd_name}` | {status_emoji} | `{res['returncode']}` |")
        lines.append("")

        # Findings Summary
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        lines.append("## 2. Findings Severity Breakdown")
        lines.append(f"- 🔴 **CRITICAL**: {counts['CRITICAL']}")
        lines.append(f"- 🟠 **HIGH**: {counts['HIGH']}")
        lines.append(f"- 🟡 **MEDIUM**: {counts['MEDIUM']}")
        lines.append(f"- 🔵 **LOW / INFO**: {counts['LOW'] + counts['INFO']}")
        lines.append("")

        # Detailed Findings by Category
        categories = [
            ("unsafe_ffi", "Unsafe Blocks, Raw Pointers & FFI Boundaries"),
            ("panic_unwind", "Panic & Unwind RAII Guard Invariants"),
            ("concurrency", "Concurrency, Lock Ordering & Poisoning Isolation"),
            ("crypto", "Cryptographic Compliance, Entropy & Nonce Discipline"),
        ]

        lines.append("## 3. Detailed Security Findings")
        for cat_id, cat_title in categories:
            cat_findings = [f for f in self.findings if f.category == cat_id]
            lines.append(f"### {cat_title} ({len(cat_findings)} findings)")
            if not cat_findings:
                lines.append("No security anomalies detected in this category. ✅\n")
                continue

            for f in sorted(cat_findings, key=lambda x: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(x.severity)):
                sev_badge = f"**[{f.severity}]**"
                lines.append(f"#### {sev_badge} {f.title}")
                lines.append(f"- **Location:** `{f.file_path}:{f.line_num}`")
                lines.append(f"- **Snippet:** `{f.snippet}`")
                lines.append(f"- **Vulnerability Description:** {f.description}")
                lines.append(f"- **Actionable Remediation:** {f.remediation}")
                lines.append("")

        return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Rust Low-Level Memory & Cryptographic Security Auditor")
    parser.add_argument("--path", "-p", default=".", help="Root directory of Rust crate/workspace (default: .)")
    parser.add_argument("--json", action="store_true", help="Output findings as JSON")
    parser.add_argument("--skip-cargo", action="store_true", help="Skip cargo check/test/clippy execution")
    parser.add_argument("--no-all-targets", action="store_true", help="Run tests without --all-targets")
    args = parser.parse_args()

    root_path = Path(args.path)
    if not (root_path / "Cargo.toml").exists():
        print(f"{RED}[-] Error: No Cargo.toml found in {root_path.resolve()}{RESET}", file=sys.stderr)
        sys.exit(1)

    auditor = MemorySecurityAuditor(root_path)

    print(f"{BOLD}{BLUE}================================================================={RESET}")
    print(f"{BOLD}{BLUE}   RUST LOW-LEVEL MEMORY & CRYPTOGRAPHIC SECURITY AUDITOR       {RESET}")
    print(f"{BOLD}{BLUE}================================================================={RESET}")
    print(f"{CYAN}[*] Target Directory: {root_path.resolve()}{RESET}")
    print(f"{CYAN}[*] Scanning codebase for unsafe, FFI, panic, concurrency, & crypto invariants...{RESET}")

    auditor.scan_all()
    print(f"{GREEN}[+] Static analysis complete. Identified {len(auditor.findings)} items for review.{RESET}")

    if not args.skip_cargo:
        print(f"\n{CYAN}[*] Triggering automated compiler and test suite verification...{RESET}")
        auditor.run_cargo_commands(run_all_targets=not args.no_all_targets)

    report = auditor.generate_report(json_output=args.json)
    if not args.json:
        print(f"\n{BOLD}{MAGENTA}======================= AUDIT REPORT ======================={RESET}\n")
    print(report)


if __name__ == "__main__":
    main()
