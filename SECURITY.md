# Security Policy

## Supported Versions

Security updates and critical vulnerability fixes are applied to the active branch:

| Version | Supported          |
| ------- | ------------------ |
| 1.5.x   | :white_check_mark: |
| < 1.0   | :x:                |

---

## Reporting a Vulnerability

We take the security of `MemoryGuard` and runtime process protection seriously. If you discover a security vulnerability, flaw in cryptographic implementation, or potential memory safety issue, please report it responsibly.

### How to Report

1. **Do not open a public GitHub issue** for vulnerabilities that have not been triaged or patched.
2. Submit a private advisory: https://github.com/piee777/memory_guard/security/advisories/new
3. Include:
   - A detailed description of the vulnerability.
   - Proof-of-concept (PoC) code or minimal reproducible test case.
   - Operating system, kernel version, Rust toolchain version, and CPU architecture.
   - Analysis of potential impact and exploitability under the documented threat model (see `docs/THREAT_MODEL.md`).

### Response Timeline

- **Initial Triage**: Within 48 hours of report receipt.
- **Remediation & Fix Proposal**: Within 7 business days.
- **Public Disclosure**: Coordinated disclosure after release of the security advisory and patch.

---

## Threat Model & Scope Notice

Before submitting reports, please review `docs/THREAT_MODEL.md`. 
Specifically, the following are **explicit non-goals** of userspace runtime memory protection:
- Attackers with existing arbitrary code execution (shellcode, ROP) inside the same address space.
- Attackers with root, `CAP_SYS_ADMIN`, or kernel-level inspection capabilities.
- Physical bus probing or DRAM cold-boot hardware attacks.
- Callers intentionally leaking plaintext outside of `.with_read()` closures.
