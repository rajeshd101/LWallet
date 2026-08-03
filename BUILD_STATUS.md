# LWallet Build Status

Updated: 2026-08-03

## Implemented

- MIT-licensed, vendor-neutral source distribution with no Apple APIs in the
  security core or Bitcoin policy layer.
- Linux TPM 2.0 is a first-class reference hardware root; Apple hardware support
  is an optional peer adapter governed by the same fail-closed capability policy.
- Rust 2024 workspace pinned to Rust 1.97.0.
- Mandatory fail-closed Mac/Linux hardware policy: Apple Silicon Secure Enclave or Intel T2 on Mac; TPM 2.0, Secure Boot, measured boot, LUKS2, IOMMU, hardware RNG, memory locking, and maintained firmware/OS on Linux. Missing hardware is view-only with no bypass.
- Safe-Rust policy: workspace forbids unsafe code and denies Clippy correctness, safety, panic, and unwrap violations.
- `lwallet-core`:
  - `#![no_std]` and verified on `aarch64-unknown-none`;
  - fixed-capacity transaction summaries;
  - network, absolute-fee, fee-rate, external-output, and change policies;
  - SHA-256 domain-separated display commitment;
  - canonical fixed-size request/response envelope header;
  - bounded payload declarations and rejection of non-canonical reserved fields.
- `lwallet-bitcoin`:
  - binary PSBT parsing through pinned `rust-bitcoin` 0.32.7;
  - 1 MiB PSBT limit and 256-input limit;
  - verified input UTXO totals;
  - authenticated BIP 380 checksummed descriptors;
  - bounded ranged external/change derivation with complete key origins;
  - local input ownership and change classification from derived scripts;
  - duplicate-input rejection;
  - legacy input rejection when the complete previous transaction is missing;
  - conflicting UTXO metadata rejection;
  - v1 sighash allowlist limited to default/all semantics;
  - negative-fee and arithmetic-overflow rejection;
  - compile-time output bound.
- `lwallet-vault`:
  - canonical bounded XChaCha20-Poly1305 encrypted format;
  - Argon2id passphrase hardening at 64 MiB and three iterations;
  - HKDF-SHA256 combination with a hardware-derived non-exportable key;
  - authenticated policy, hardware identity, security epoch and vault lineage;
  - rollback, binding, malformed-input and tamper rejection;
  - compiler-resistant secret-key and plaintext zeroization.
  - optional BIP39 mnemonic passphrase derivation with NFKD normalization,
    creation confirmation, 24-word enforcement and zeroized seed output.
- `lwallet-cli`:
  - reads binary PSBT files;
  - requires authenticated external/change descriptors and their policy commitment;
  - accepts bounded derivation ranges and fee limits;
  - emits a display authorization summary and display commitment;
  - never signs or handles seed material.
- Fifty-six unit, adversarial, official-vector, malformed-corpus, portability, library end-to-end,
  and compiled-binary end-to-end tests.
- Bounded multi-frame transport assembly with request binding, complete frame digests, duplicate rejection, out-of-order assembly, and incomplete-set rejection.
- Fail-closed signer approval state machine binding policy approval, display commitment, user presence, transaction digest, session ID, and a typed secure-element command.
- Dual-source entropy conditioner interface with mandatory health and independence evidence; identical-source catastrophic failure rejection.
- Firmware manifest model with hardware binding, minimum bootloader, security epoch anti-rollback, payload integrity, and pluggable immutable release-verifier boundary.
- Privacy-preserving local audit-receipt digest.
- Recovery policy validation and distinct-signer 2-of-3 quorum tracking.
- End-to-end emulator test covering PSBT analysis through policy, display commitment, approval command, audit receipt, and quorum.
- Unforgeable hardware-authorization token: signing sessions cannot be loaded unless every mandatory hardware check succeeds.
- Authenticated vault-authorization token with hardware binding, format version, security epoch anti-rollback, ciphertext commitment, and platform-authenticator boundary.
- Signing sessions require both current hardware authorization and a vault authorization bound to the same wallet policy.
- Deterministic high-value classification using absolute amount, percentage of wallet balance, cumulative daily spending, contextual risk indicators, and mandatory quorum.
- Formatting, debug/release workspace tests, strict Clippy, RustSec advisory,
  dependency license/source policy, unsafe-code, and bare-metal core checks pass.
- Hardened release profile with fat LTO, one code-generation unit, overflow checks,
  abort-on-panic, and stripped symbols.
- Locked, platform-specific release packaging with SHA-256 checksum and dependency
  inventory.
- Compiler-resistant entropy zeroization through pinned `zeroize` 1.9.0; secret
  entropy types cannot be formatted or compared.
- Session, policy, boot-measurement, and monotonic-counter binding for linear
  hardware and vault authorization capabilities.
- High-value classification and bound quorum are mandatory inputs to signer loading.
- Canonical PSBT allowlist rejects unknown, proprietary, pre-signed, finalized,
  empty, coinbase-like, and unsupported signing requests.
- Human-readable network-qualified output addresses are shown with script hashes.
- Mandatory policy identifier and bounded, deduplicated script policy inputs.
- P2WSH-only wallet change policy for long-exposure quantum hardening.
- Vendor-neutral quantum-readiness model that cannot label classical Bitcoin
  spending as short-exposure quantum resistant.
- Reproducible same-host development archives and fail-closed production security gate.
- Rust fuzz target plus CI jobs for advisory checks, Miri and parser fuzzing.

## Intentionally not implemented

- Seed generation.
- Production private-key storage or derivation.
- Transaction signing.
- Secure-element integration.
- QR camera/image decoder and physical optical transport. The bounded logical framing layer is implemented.
- Trusted display and physical-confirmation hardware.
- Production hardware-backed descriptor and vault enrollment ceremony.
- Secure boot, measured boot, update signing, or anti-rollback hardware.
- Recovery shares.
- Multisig coordinator.
- Mainnet broadcast.
- Apple Developer ID signing and notarization; locally built macOS artifacts are
  linker-signed ad hoc and are rejected by Gatekeeper on other machines.

These are excluded because implementing them before hardware, entropy, secure-element, display, and recovery decisions are reviewed would create a dangerous software-wallet prototype inconsistent with the approved architecture.

## Next release gate

Architecture Gate B must select:

1. macOS Secure Enclave/Keychain wrapping integration and Linux TPM 2.0/LUKS2 wrapping integration.
2. TPM 2.0 and Secure Enclave adapters, protected counters, and memory-lock/dump-protection behavior.
3. Desktop display/input hardening and independent high-value verification ceremony.
4. Two independent physical entropy sources and conditioning design.
5. QR codec/framing limits.
6. Recovery profile and descriptor scope.

Only after independent review of these decisions should hardware key generation or signing code be added.
