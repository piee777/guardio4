#!/usr/bin/env bash
set -euo pipefail

# ANSI color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_SCRIPT="${SCRIPT_DIR}/audit_runner.py"

echo -e "${BLUE}=================================================================${NC}"
echo -e "${BLUE}  AUTOMATED RUST MEMORY & CRYPTOGRAPHIC COMPLIANCE AUDITOR       ${NC}"
echo -e "${BLUE}=================================================================${NC}"

TARGET_DIR="${1:-.}"
echo -e "${CYAN}[+] Target Directory: ${TARGET_DIR}${NC}"

# 1. Compiler Sanity
echo -e "\n${YELLOW}[Step 1/4] Running cargo check --all-targets...${NC}"
cargo check --all-targets

# 2. Comprehensive Test Suite
echo -e "\n${YELLOW}[Step 2/4] Running cargo test --all-targets...${NC}"
cargo test --all-targets

# 3. Strict Clippy Linters
echo -e "\n${YELLOW}[Step 3/4] Running cargo clippy --all-targets -- -D warnings...${NC}"
cargo clippy --all-targets -- -D warnings

# 4. Invariant Static Analysis
echo -e "\n${YELLOW}[Step 4/4] Running static security scanner...${NC}"
python3 "${AUDIT_SCRIPT}" --path "${TARGET_DIR}" --skip-cargo

echo -e "\n${GREEN}[✓] Full verification pipeline completed successfully!${NC}"
