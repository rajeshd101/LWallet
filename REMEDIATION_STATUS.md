# Security remediation status

Updated: 2026-08-02

The project remains non-signing and prohibited for production custody. “Blocked”
means the control cannot be truthfully completed in this repository or on the
current Mac and therefore prevents production packaging rather than being bypassed.

| # | Control | Status | Evidence / remaining gate |
|---:|---|---|---|
| 1 | Secret-memory handling | Implemented baseline | Root entropy is non-formatable; inputs and output use compiler-resistant zeroization. OS page locking, dump suppression and physical leakage testing remain blocked until the signing runtime exists. |
| 2 | Linux TPM evidence and vault backend | Blocked, fail closed | No TPM-equipped Linux host is available. Boolean capability policy remains a model, not attestation. Production signing stays absent. |
| 3 | Authenticated descriptors and ownership | Partial, fail closed | Policy ID is mandatory; scripts are bounded/deduplicated. Descriptor derivation and authenticated ranged change proofs remain a production blocker. |
| 4 | Session-bound authorization | Implemented model | Hardware/vault/quorum capabilities bind session, policy, boot measurement and monotonic counter; capabilities are non-copyable and consumed on load. Real hardware attestation remains blocked by item 2. |
| 5 | High-value quorum enforcement | Implemented model | High-value signer loading fails without a context-bound quorum meeting the configured threshold. Cryptographic signer identity verification remains part of hardware integration. |
| 6 | Trusted transaction review | Partial, fail closed | CLI shows network-qualified addresses, amounts, change status and script commitments. A physically isolated trusted display and confirmation input remain unavailable. |
| 7 | Encrypted vault and recovery | Blocked, fail closed | Authenticated header, rollback and binding model exists. No production AEAD vault, key wrapping, descriptor recovery or share implementation exists; signing remains disabled. |
| 8 | Fuzzing and dynamic analysis | Implemented configuration; execution pending | Malformed corpus test passes; fuzz and Miri CI jobs exist. Local cargo-fuzz and Miri are not installed. |
| 9 | Reproducible signed supply chain | Partial, fail closed | Two consecutive development archives were byte-identical. Production packaging requires cargo-audit/cargo-deny and currently refuses to run. Independent builders, SBOM provenance and maintainer signatures remain external gates. |
| 10 | Post-quantum agility | Implemented policy model | Firmware verifier supports variable signature envelopes; quantum model distinguishes long/short exposure; change requires P2WSH. ML-DSA/SLH-DSA and Bitcoin consensus support are not implemented or falsely claimed. |
| 11 | Independent audits | External blocker | The project cannot audit itself. Cryptography, Bitcoin, hardware, supply-chain and usable-security audits remain mandatory with zero unresolved critical/high findings. |
| 12 | Testnet signing | Deliberately blocked | Private-key generation and signing will not be added until items 2, 3, 6, 7, 9 and 11 have independent evidence. |

## Current local evidence

- 48 tests pass.
- Strict Clippy passes with warnings denied.
- Bare-metal AArch64 core check passes.
- Same-host development binary and source archives reproduce byte-for-byte.
- Production package gate fails because `cargo-audit` is missing; this is expected.
- Current Mac remains network-connected and Secure Boot detail requires privileged
  inspection, so secret-bearing operations would be denied even if implemented.
