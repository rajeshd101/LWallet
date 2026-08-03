# Open-source and portability policy

LWallet is MIT-licensed open-source software. Security-critical behavior must
remain inspectable, reproducible, and usable without an Apple account, Apple
Developer membership, cloud service, proprietary server, or Apple-only device.

## Platform architecture

- `lwallet-core` is safe Rust and `no_std`; it contains no operating-system SDK calls.
- `lwallet-bitcoin` is platform-neutral Rust and contains no Apple framework calls.
- Platform adapters gather evidence and perform hardware-backed vault wrapping.
- Linux with TPM 2.0 is a first-class reference implementation, not a fallback.
- macOS Secure Enclave/T2 support is an optional adapter with identical fail-closed
  capability requirements.
- Portable source releases must build on supported Linux x86-64, Linux AArch64,
  macOS x86-64, and macOS AArch64 systems.
- No platform adapter may weaken policy because another vendor capability is absent.

## Open standards

Prefer documented, interoperable standards: Bitcoin PSBT and descriptors, TPM 2.0,
UEFI Secure Boot, measured boot, LUKS2, PKCS #11 where appropriate, reproducible
build metadata, SPDX identifiers, and platform-neutral canonical encodings.

## Distribution

Every release must include source code, the MIT license, locked Rust dependencies,
dependency metadata, build instructions, binary checksums, and independently
verifiable release signatures when production signing is introduced.

Apple code signing and notarization may be offered for macOS convenience but can
never be required to obtain, inspect, compile, test, or use the source on Linux.
