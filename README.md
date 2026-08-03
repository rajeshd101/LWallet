# LWallet

Security-first, Bitcoin-only offline wallet research implementation.

MIT-licensed and vendor-neutral. Linux with TPM 2.0 is a first-class reference
platform; macOS hardware integration is optional. The security core contains no
Apple APIs or proprietary cloud dependencies. See [OPEN_SOURCE.md](OPEN_SOURCE.md).

Supported host policy: maintained 64-bit Linux and macOS on x86-64 and AArch64.
See [PLATFORM_SUPPORT.md](PLATFORM_SUPPORT.md).

## Current build

The repository contains the first non-signing vertical slice:

- `lwallet-core`: safe Rust, `no_std`, fixed-capacity policy and display-commitment logic.
- `lwallet-bitcoin`: offline PSBT analysis and ownership/change derivation from authenticated, checksummed ranged descriptors.
- `lwallet-vault`: XChaCha20-Poly1305 vault encryption combining Argon2id passphrase hardening with a hardware-derived key.
- `lwallet-cli`: reference PSBT inspection tool.

The code deliberately does **not** generate keys or sign mainnet transactions. Hardware entropy, secure-element selection, display binding, physical confirmation and fault/side-channel testing must be completed before production signing is introduced.

The vault library accepts the optional BIP39 mnemonic passphrase commonly called
the "25th word." It accepts any UTF-8 string (including an empty string), applies
BIP39 NFKD normalization, requires matching confirmation during creation, derives
the standard PBKDF2-HMAC-SHA512 seed, and zeroizes returned seed material. The
passphrase must never be stored with the 24-word mnemonic. Every passphrase creates
a valid different wallet, so recovery must verify a known descriptor or address.

## Verify

```sh
cargo fmt --check
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

### macOS privileged hardware verification

Run only Apple's read-only Secure Boot inspection with administrator privileges:

```sh
sudo /usr/bin/bputil -d
```

Enter the password at the macOS prompt. The reported mode must be Full Security.
Reduced Security, Permissive Security, command failure, or an unverifiable result
blocks secret generation, vault unlocking, and signing.

Never run `lwallet-cli`, Cargo, test binaries, build scripts, or the wallet with
`sudo`. Build and run them as the normal logged-in user. Root access is restricted
to the Secure Boot inspection command above.

Run the remaining checks without `sudo`:

```sh
fdesetup status
csrutil status
ioreg -r -c AppleSEPManager -d 1
```

Before any future secret-bearing operation, disconnect wired and wireless network
interfaces and verify no default route remains. An active network forces view-only
mode; there is no override.

## Inspect a PSBT

```sh
cargo run -p lwallet-cli -- inspect unsigned.psbt \
  --network bitcoin \
  --policy-id <descriptor-policy-commitment> \
  --external-descriptor 'wsh(.../0/*)#checksum' \
  --change-descriptor 'wsh(.../1/*)#checksum' \
  --range-start 0 \
  --range-end 1000 \
  --max-fee-sat 100000 \
  --max-fee-rate 200
```

Input must be binary PSBT data. Descriptors must carry valid BIP 380 checksums,
use native P2WSH, include key-origin information, match the selected Bitcoin
network, and contain a ranged wildcard. The policy ID commits to both descriptors
and the exact derivation range. Successful output means “authorized for trusted
display,” not signed.

## Build a release package

Run as a normal user, never with `sudo`:

```sh
./scripts/package-release.sh
```

Production packaging fails unless `cargo-audit` and `cargo-deny` are installed and
every security gate passes. Local prototype artifacts may be generated with
`./scripts/package-release.sh --development`; their filenames are permanently
marked `development` and they are not releasable.

The script checks formatting, runs every test, enforces strict Clippy, builds from
the locked dependency graph, creates a platform-specific archive under `dist/`,
writes a SHA-256 checksum, includes Cargo dependency metadata, and executes the
packaged binary. Release builds enable fat LTO, one code-generation unit, overflow
checks, abort-on-panic, and stripped symbols.

This artifact is deployable only as a **non-signing PSBT inspection prototype**.
It is not a production wallet and cannot generate, store, derive, or use private
keys to sign transactions.

## Mandatory rules

See [AGENTS.md](AGENTS.md), [ARCHITECTURE.md](ARCHITECTURE.md), [FOUNDATIONAL_SECURITY_CONTROLS.md](FOUNDATIONAL_SECURITY_CONTROLS.md), and [SECURITY_STRATEGY.md](SECURITY_STRATEGY.md).

Current remediation evidence and unresolved production gates are tracked in
[REMEDIATION_STATUS.md](REMEDIATION_STATUS.md).
