#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

release_kind="production"
if [ "${1:-}" = "--development" ]; then
  release_kind="development"
elif [ "$#" -ne 0 ]; then
  echo "usage: $0 [--development]" >&2
  exit 1
else
  ./scripts/security-gate.sh
fi

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) target="aarch64-apple-darwin" ;;
  Darwin-x86_64) target="x86_64-apple-darwin" ;;
  Linux-x86_64) target="x86_64-unknown-linux-gnu" ;;
  Linux-aarch64) target="aarch64-unknown-linux-gnu" ;;
  *) echo "unsupported release host" >&2; exit 1 ;;
esac

version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)"
package="lwallet-cli-${version}-${release_kind}-${target}"
source_package="lwallet-source-${version}-${release_kind}"
dist="$(pwd)/dist"
stage="${dist}/${package}"

cargo fmt --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo build --release --locked --target "$target"

rm -rf "$stage"
mkdir -p "$stage"
cp "target/${target}/release/lwallet-cli" "$stage/"
cp LICENSE README.md OPEN_SOURCE.md PLATFORM_SUPPORT.md SECURITY_STRATEGY.md SECURITY.md \
  REMEDIATION_STATUS.md "$stage/"
cargo tree --workspace --locked --prefix none --format '{p}' > "$stage/dependency-inventory.txt"

find "$stage" -exec touch -t 202601010000 {} +

COPYFILE_DISABLE=1 tar -C "$dist" -cf - "$package" | gzip -n > "${dist}/${package}.tar.gz"
COPYFILE_DISABLE=1 tar -cf - \
  --exclude='target' --exclude='dist' --exclude='.git' \
  Cargo.toml Cargo.lock rust-toolchain.toml LICENSE README.md OPEN_SOURCE.md \
  SECURITY.md REMEDIATION_STATUS.md AGENTS.md ARCHITECTURE.md BUILD_STATUS.md \
  FOUNDATIONAL_SECURITY_CONTROLS.md \
  PLATFORM_SUPPORT.md SECURITY_STRATEGY.md deny.toml .github apps crates fuzz scripts | \
  gzip -n > "${dist}/${source_package}.tar.gz"
if command -v shasum >/dev/null 2>&1; then
  shasum -a 256 "${dist}/${package}.tar.gz" "${dist}/${source_package}.tar.gz" \
    > "${dist}/SHA256SUMS"
else
  sha256sum "${dist}/${package}.tar.gz" "${dist}/${source_package}.tar.gz" \
    > "${dist}/SHA256SUMS"
fi

"$stage/lwallet-cli" --version
echo "${dist}/${package}.tar.gz"
echo "${dist}/${source_package}.tar.gz"
echo "${dist}/SHA256SUMS"
