# Security policy

## Production status

LWallet is not approved for production key generation, custody, signing, recovery,
or mainnet use. Reports must not describe the current non-signing prototype as a
hardware wallet.

## Reporting vulnerabilities

Do not open a public issue containing exploit details, secrets, wallet data, or
proofs against real funds. Contact the maintainers through a private security
channel published by the eventual project repository. Until that channel and a
response SLA exist, production distribution is prohibited.

## Mandatory release gates

- Clean, reviewed, committed source revision.
- `cargo audit` and `cargo deny` with no warnings.
- Formatting, debug tests, release tests and strict Clippy.
- Fuzzing, Miri, sanitizer and coverage reports from pinned CI workers.
- Reproducible artifacts from at least two independent builders.
- CycloneDX SBOM and signed SLSA provenance.
- Threshold release signatures using independent maintainers and hardware tokens.
- Independent cryptography, Bitcoin protocol, hardware, supply-chain and usable
  security reviews with all critical/high findings resolved.
- Testnet burn-in and an incident-response/recovery exercise.

Missing evidence fails closed. There is no emergency bypass for production builds.
