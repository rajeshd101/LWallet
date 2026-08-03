#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

for command in cargo-audit cargo-deny; do
  if ! command -v "$command" >/dev/null 2>&1; then
    echo "required security tool is missing: $command" >&2
    exit 1
  fi
done

cargo audit --locked --deny warnings
cargo deny check advisories bans licenses sources
cargo fmt --check
cargo test --workspace --locked
cargo test --workspace --release --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

if grep -RInE 'unsafe[[:space:]]*\{|unsafe[[:space:]]+fn|unsafe[[:space:]]+impl' crates apps; then
  echo "project-owned unsafe Rust detected" >&2
  exit 1
fi
