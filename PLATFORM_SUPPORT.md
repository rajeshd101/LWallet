# Mac and Linux Hardware Policy

Status: mandatory fail-closed hardware decision  
Decision: LWallet may perform secret-bearing operations on Mac and Linux only when every mandatory hardware capability is present, enabled, healthy, and verified.

## No-bypass rule

If any mandatory requirement is absent, unverified, disabled, unhealthy, or later disappears:

- key generation is unavailable;
- wallet import and recovery are unavailable;
- encrypted-vault unlock is unavailable;
- transaction signing is unavailable;
- no software fallback, warning override, command-line flag, environment variable, developer menu, or “continue anyway” path exists;
- the application is restricted to watch-only balances and unsigned-transaction inspection.

Capability checks run before every wallet creation, vault unlock, recovery, and signing session. A failure after initialization locks the vault; it never migrates to software-only protection.

## Mandatory requirements on every signing machine

- Physical 64-bit computer using Apple Silicon, supported Intel Mac with T2, Linux x86-64, or Linux AArch64.
- Hardware root of trust: Apple Secure Enclave/T2 or TPM 2.0.
- Healthy hardware random-number generator through the platform security boundary.
- Verified secure boot using an approved chain.
- Verified measured-boot state and evidence.
- Hardware-backed non-exportable vault-wrapping key.
- Hardware-rooted full-disk encryption.
- IOMMU enabled: Apple platform equivalent, Intel VT-d, AMD-Vi, or AArch64 SMMU/IOMMU.
- NX/XN memory protection and operating-system process isolation enabled.
- Secret memory locking and core-dump suppression available.
- Local physical user-presence/authentication mechanism.
- All network interfaces disabled during secret-bearing operations.
- Maintained operating system and vendor firmware receiving security updates.
- Physical local display and keyboard; remote approval is forbidden.

These are hard requirements, not recommendations.

## Mandatory Mac hardware

### Privileged verification procedure

Detailed Apple Secure Boot inspection requires administrator privileges. Run:

```sh
sudo /usr/bin/bputil -d
```

The reported security mode must be Full Security. Reduced Security, Permissive
Security, command failure, or output that cannot be verified is a failed capability
check. Never run the wallet, Cargo, build scripts, tests, or wallet data-processing
commands as root. Administrative access is permitted only for this narrowly scoped,
read-only Secure Boot inspection.

Signing-capable:

- Apple Silicon Mac with Secure Enclave: M1 or later.
- Intel Mac only when it contains an Apple T2 Security Chip.

Required configuration:

- Apple Secure Boot set to Full Security.
- FileVault enabled and verified.
- Secure Enclave-backed non-exportable vault-wrapping key.
- Current supported macOS and device firmware.
- Local authentication/user presence; Touch ID when available or explicit local account authentication.
- No remote login, remote desktop, virtualization, or network connection during signing.

View-only, never signing-capable:

- Intel Mac without T2.
- T1-only Mac.
- Reduced Security or No Security boot configuration.
- FileVault disabled.
- Unsupported macOS or firmware.
- Virtual machine, Hackintosh, hosted/remote Mac, or unverified logic-board replacement.

## Mandatory Linux hardware

Signing-capable Linux requires all of:

- Physical x86-64 or AArch64 computer; no VM, cloud instance, container, WSL, or shared server.
- TPM 2.0 security device. High-assurance mode requires a discrete TPM 2.0 chip. Firmware TPM is permitted only in a separately labeled standard profile after platform review.
- TPM self-tests pass and endorsement provenance is verified during enrollment.
- UEFI Secure Boot enabled using an approved key chain.
- TPM measured boot with approved PCR policy and consistent event log.
- LUKS2 full-disk encryption with the vault wrapping policy sealed to approved TPM PCR state plus an independent strong recovery factor.
- CPU/platform hardware RNG available through the Linux kernel and combined with the mandatory second entropy source.
- IOMMU enabled: Intel VT-d, AMD-Vi, or AArch64 SMMU/IOMMU.
- Kernel lockdown and verified/signed module policy appropriate to Secure Boot.
- Current manufacturer firmware and maintained Linux kernel/distribution.
- Local physical display and keyboard; no SSH, serial-console, remote-desktop, or unattended approval.

View-only, never signing-capable:

- No TPM, TPM 1.2, disabled TPM, unexpected TPM clear, failed TPM self-test, or unverifiable TPM provenance.
- Secure Boot disabled or unapproved boot keys.
- Missing/inconsistent measured-boot event log or PCR state.
- Unencrypted disk or LUKS2 not bound to approved hardware state.
- IOMMU unavailable or disabled.
- Virtualized, cloud-hosted, containerized, WSL, live/shared, or remotely operated system.
- Unsupported kernel, distribution, firmware, or CPU architecture.

## Use of the security chip

Apple Secure Enclave/T2 or Linux TPM 2.0 must:

- generate or protect a device-specific non-exportable wrapping key;
- seal vault access to approved boot state and local user presence;
- provide rollback-resistant or monotonic state where available;
- fail closed when hardware identity or measured state changes.

They must not be described as holding or signing Bitcoin asset keys unless compatible in-hardware secp256k1 behavior is demonstrated and independently reviewed. Until then, the chip protects the encrypted vault-wrapping hierarchy; asset keys exist in locked, dump-suppressed memory only for the shortest signing window.

## High-value profile

- Native Bitcoin 2-of-3 multisig.
- At least two operating systems, physical machines, administrative domains, and locations.
- At least one Apple Silicon Mac and one Linux system with a discrete TPM 2.0 chip.
- Each signer independently parses and displays the complete PSBT.
- One host compromise cannot authorize a spend.
- Recovery shares are geographically separate from signer devices.

## Build targets

- `aarch64-apple-darwin`
- `x86_64-apple-darwin`
- `x86_64-unknown-linux-gnu`
- `aarch64-unknown-linux-gnu`

The security core remains safe Rust and `no_std`. Platform probes and vault integrations remain outside it behind narrow, testable interfaces.

## Required capability report

Before each secret-bearing operation LWallet displays locally:

- physical platform and CPU architecture;
- OS and firmware support status;
- online/offline state;
- FileVault or LUKS2 state;
- Full Secure Boot/UEFI Secure Boot state;
- measured-boot/PCR evidence status;
- Secure Enclave/T2 or TPM 2.0 identity and health;
- non-exportable wrapping-key status;
- IOMMU status;
- hardware RNG status;
- memory-locking/dump-protection status;
- local-presence status;
- signing-capable or view-only result with exact hard-failure reason.

Users cannot relabel, suppress, or override a failed result.

## Residual risks

Even compliant general-purpose computers remain exposed to malicious firmware/kernel, screen overlays, local input injection, cold-boot/invasive memory attacks, compromised platform updates, supply-chain tampering, and coercion. Mandatory heterogeneous 2-of-3 multisig contains these risks for high-value custody.
