# LWallet Reference Architecture

Version: 0.1 architecture review draft
Scope: Bitcoin-first offline signing system for 64-bit Mac and Linux computers
Language: stable Rust; signer firmware uses `#![no_std]`

Implemented software boundaries currently include `lwallet-core`,
`lwallet-bitcoin`, `lwallet-vault`, and the non-signing `lwallet-cli`. Components
requiring physical trusted hardware remain architectural requirements and cannot
be satisfied by a software fallback.

## 1. Architecture decision

LWallet is split into independent security domains so compromise of the online computer cannot reveal keys or silently authorize a different transaction.

```text
Internet / Bitcoin network
          |
          v
+------------------------ UNTRUSTED ONLINE DOMAIN -------------------------+
| Node A       Node B                                                    |
|    \           /                                                       |
|     Chain-state verifier                                               |
|              |                                                         |
|     Watch-only coordinator                                             |
|     - descriptors/xpubs only                                           |
|     - creates PSBT                                                     |
|     - cannot sign                                                      |
+-------------|------------------------------------------------------------+
              | bounded versioned transfer envelope
              v
+------------------------- OFFLINE DEVICE --------------------------------+
| Transport decoder -> Bitcoin parser -> Policy engine                    |
|                              |              |                            |
|                              +---- Display model                        |
|                                         |                               |
|                              Trusted display + physical input           |
|                                         | exact transaction commitment  |
|                              Secure-element gateway                     |
|                                         |                               |
|                              Secure element                             |
|                              - root key                                 |
|                              - derivation                               |
|                              - signing                                  |
|                              - PIN counters                             |
|                                                                         |
| Entropy subsystem     Secure boot/update     Local audit receipt        |
+-------------|------------------------------------------------------------+
              | signed PSBT only
              v
        Watch-only coordinator -> Node A and Node B -> Bitcoin network

HIGH-VALUE PROFILE
  Policy requires approvals from 2-of-3 independent offline signers.
```

## 2. Trust boundaries

| Boundary | Trusted for | Never trusted for |
|---|---|---|
| Online coordinator | User workflow, watch-only history | Keys, recipient truth, change classification, fee safety, signing meaning |
| Transfer channel | Moving bounded bytes | Authenticity, correctness, safety, confidentiality |
| Main signer MCU | Parsing, policy, trusted display, orchestration | Long-term plaintext root-key storage |
| Secure element | Root-key custody, PIN counter, derivation, signing | Transaction interpretation or user-interface meaning by itself |
| User | Final intent confirmation | Manually decoding hashes or opaque scripts |
| Build/release system | Producing candidate artifacts | Single-party authorization of production firmware |
| Manufacturer | Hardware assembly and per-device provisioning | User keys, wallet seeds, universal recovery or debug access |
| Recovery holders | Availability of assigned shares | Unilateral spending in threshold profiles |

## 3. Component catalogue

### C01 — Watch-only coordinator

Purpose:

- Runs on a network-connected desktop.
- Tracks balances using public descriptors.
- Constructs unsigned PSBTs.
- Imports signed PSBTs and broadcasts final transactions.

Security boundary:

- Fully untrusted by the signer.
- Never receives a seed, private key, recovery share, PIN, or decrypted secret.
- A complete coordinator compromise must not be sufficient to steal funds.

Inputs:

- Wallet descriptors and scoped public keys.
- Chain state from C02.
- Recipient and amount supplied by the user.
- Signed PSBT returned by the signer.

Outputs:

- Canonical signing request envelope to C03.
- Final transaction to C02.

Required controls:

- Rust transaction core.
- Explicit network/genesis identity.
- No address or change label is considered trusted by the offline signer.
- Privacy-preserving connection to user-controlled nodes.
- Displays its own transaction summary for comparison, but the device display is authoritative.

Failure containment:

- It may lie, crash, leak xpub-derived history, or construct a malicious PSBT.
- C04–C07 must reject or visibly expose the malicious request.

### C02 — Independent chain-state verifier

Purpose:

- Compares data from two independently administered Bitcoin nodes.
- Supplies confirmed UTXOs, transaction status, fee estimates, and broadcast.

Why two sources:

- A single malicious or stale node can hide transactions, lie about confirmations, or distort fee information.
- Agreement does not prove truth, but disagreement is a hard warning.

Required controls:

- Prefer the user's own Bitcoin Core node as source A.
- Source B must not share the same provider or administrative account for high-value use.
- Pin network identity and detect chain-tip disagreement.
- The signer still validates PSBT contents; node agreement never authorizes signing.

### C03 — Transfer envelope and physical transport

Purpose:

- Moves an unsigned request into the offline device and a signed response out.

Recommended v1 transport:

- Animated QR with a narrowly defined framing protocol.
- Removable media may be added only as a separate profile.
- No USB data, Bluetooth, Wi-Fi, NFC, or radio in the high-security device.

Envelope fields:

- magic value and protocol version;
- direction: request or response;
- Bitcoin network/genesis identifier;
- wallet policy identifier;
- unique request identifier;
- expiry or freshness value where applicable;
- payload length and digest;
- frame count and frame digest;
- critical-feature bitmap.

Required controls:

- Canonical encoding.
- Hard maximum total size, frame count, nesting depth, and processing time.
- Reject duplicate fields, unknown critical fields, non-canonical integers, decompression, executable content, and trailing bytes.
- Transport is assumed malicious; integrity is recomputed after complete assembly.

### C04 — Transport decoder

Purpose:

- Converts camera frames into a bounded request object.
- Provides no transaction interpretation and no signing capability.

Implementation:

- Small safe-Rust `#![no_std]` crate.
- Fixed-capacity buffers.
- No heap, recursion, image formats beyond the selected QR decoder, archives, fonts, scripting, or general-purpose serialization.

Failure behavior:

- Fail closed and clear partial state.
- Never recover malformed input “best effort.”
- A panic resets the parsing session and cannot reach secret material.

Verification:

- Continuous coverage-guided and structure-aware fuzzing.
- Property tests for frame order, duplication, truncation, oversized values, and state reset.

### C05 — Bitcoin transaction and PSBT parser

Purpose:

- Independently determines the exact transaction and signature digest.
- Turns untrusted PSBT bytes into a canonical internal representation.

Required checks:

- Parse only explicitly supported PSBT versions and fields.
- Verify referenced UTXO data and reject inconsistencies.
- Recompute inputs, outputs, transaction commitments, and sighash.
- Reject unsupported scripts, sighash flags, key origins, Taproot paths, annexes, or proprietary fields.
- Detect duplicate keys, conflicting fields, integer overflow, trailing data, excessive counts, and ambiguous encodings.

Implementation rule:

- The parser never accepts host-generated display strings.
- Parsing produces typed objects; invalid states cannot reach C06.

Verification:

- Bitcoin Core vectors plus an independent implementation.
- Differential testing, property testing, formal properties, and continuous fuzzing.

### C06 — Wallet policy engine

Purpose:

- Decides whether the canonical transaction conforms to the wallet's committed rules.

Policy inputs:

- Wallet descriptor commitment.
- Allowed network.
- Supported script and sighash policy.
- Spending limits and velocity window.
- Maximum absolute fee and fee rate.
- Maximum external outputs.
- Destination allowlist or required recipient verification.
- Delay and quorum requirements for high-value operations.

Critical behavior:

- Derives ownership and change locally from the descriptor.
- Treats every host label as untrusted.
- Unknown policy elements fail closed.
- Policy changes require the same or stronger authorization as spending.
- The exact policy decision is committed into C07 and C09.

### C07 — Trusted display model

Purpose:

- Creates the only authoritative human-readable transaction summary.
- Binds what the user sees to what will be signed.

Required fields:

- Bitcoin network.
- Full recipient address, grouped for verification.
- Amount for every external output.
- Total amount leaving wallet.
- Absolute fee and fee rate.
- Verified change outputs.
- Locktime, replacement behavior, or unusual sighash behavior.
- Policy warnings and quorum/delay status.

Binding rule:

- C07 creates a display commitment from the canonical transaction, policy result, screen sequence, and wallet policy identifier.
- User approval is valid only for this commitment.
- C09 accepts a signing request only when the approved display commitment matches the transaction digest.

Forbidden behavior:

- Blind signing.
- Showing only prefixes/suffixes of an address.
- Green status based merely on valid syntax.
- Scrolling past changed fields without renewed final confirmation.

### C08 — Trusted display and physical input hardware

Purpose:

- Provides an output and confirmation path controlled solely by authenticated firmware.

Required controls:

- Display connected inside the trusted enclosure.
- Physical confirmation button or touch path resistant to host-generated events.
- Final confirmation requires a deliberate action after all critical pages.
- Screen size and layout support complete critical fields without ambiguity.
- Pairing identity lets users distinguish their device from a substituted one.
- Display failure, stuck button, or input ambiguity fails closed.

### C09 — Secure-element gateway

Purpose:

- Enforces the protocol between the main MCU and secure element.
- Prevents the secure element from becoming a generic signing oracle.

Protocol state:

1. Establish authenticated device-local session.
2. Verify boot measurement and security epoch.
3. Authenticate wallet policy identifier.
4. Receive canonical transaction digest and display commitment.
5. Verify an approved user-presence event bound to that commitment.
6. Enforce PIN counter, rate limit, and policy authorization.
7. Request derivation/signing from C10.
8. Return signature and authenticated receipt material.

Required controls:

- Authenticated, replay-protected, length-bounded inter-chip messages.
- No raw memory or arbitrary signing commands.
- Transaction/session identifiers prevent approval reuse.
- Abnormal voltage, reset, sequence, or duplicate messages abort the session.

### C10 — Secure element and key vault

Purpose:

- Holds the root secret.
- Derives approved child keys.
- Generates signatures.
- Enforces protected PIN attempts, monotonic counters, and security epoch.

Root-key rule:

- Root secret is generated after purchase and never exported in plaintext.
- The main MCU does not receive the root secret after initialization.
- No manufacturer, vendor, or cloud recovery key can decrypt every device.

Required controls:

- Current relevant secure-element evaluation plus independent laboratory testing.
- Secure boot binding or authenticated firmware measurement.
- Encrypted/authenticated internal storage and buses.
- Fault, voltage, clock, temperature, EM, and optical protections.
- Constant-time/side-channel-hardened implementations.
- Irreversible production debug disable.
- Per-device secrets; never a fleet-wide secret.

Residual risk:

- Certification does not prove resistance to every physical attack.
- High-value mode therefore requires independent threshold signers.

Desktop implementation:

- Mac and Linux are the selected host platforms; see [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md).
- Apple Secure Enclave/T2 or Linux TPM 2.0 may seal a vault-wrapping key when available.
- General-purpose platform hardware must not be misrepresented as a universal secure element for Bitcoin signing.
- Hardware missing any mandatory capability is view-only and cannot create, unlock, recover, or sign a wallet.
- Capability evidence is re-evaluated before every secret-bearing operation; failure locks the vault without fallback.
- High-value mode uses heterogeneous 2-of-3 multisig so one compromised general-purpose host cannot spend.

### C11 — Entropy subsystem

Purpose:

- Generates at least 256 bits of unpredictable root entropy.

Sources:

- Secure-element physical entropy source.
- Independent MCU physical/system entropy source.
- Optional measured user dice/coin contribution as additional input only.

Pipeline:

```text
Source health tests -> source-specific conditioning -> domain-separated extractor
                    -> approved DRBG -> 256-bit wallet entropy
```

Required behavior:

- Creation fails closed when a required source or health test fails.
- No weak mode, fallback seed, brain wallet, application PRNG, time-based seed, or production deterministic test path.
- Raw entropy is never logged, exported, displayed, or included in attestation.
- Entropy design receives independent SP 800-90B-aligned assessment.

### C12 — Secure boot and update subsystem

Purpose:

- Ensures only approved, non-revoked firmware executes.

Boot chain:

```text
Immutable root -> first-stage boot -> firmware manifest -> firmware partitions
```

Manifest binds:

- hardware model/revision;
- firmware version and security epoch;
- source commit and dependency lock digest;
- payload digest;
- minimum bootloader version;
- threshold release authorization;
- classical and future PQ release signatures under versioned policy.

Required controls:

- Measured boot.
- Anti-rollback monotonic state.
- Threshold release signatures held in independent security domains.
- User-initiated updates only.
- Recovery updater is smaller than normal firmware and cannot sign.
- Interrupted update returns to last verified image or recovery mode.

### C13 — Local audit receipt

Purpose:

- Allows the user or institution to prove what the device parsed, displayed, approved, and signed without exposing a key.

Receipt fields:

- request identifier;
- wallet policy identifier;
- firmware measurement/security epoch;
- transaction ID or commitment;
- display commitment;
- policy result;
- user-presence event counter;
- signer identifier scoped to the wallet, not a global tracking identity;
- signature and timestamp/chain-height context when available.

Privacy:

- Receipts remain local by default.
- No global device identifier or vendor telemetry.
- Receipt keys are separated from asset keys.

### C14 — Recovery and succession subsystem

Purpose:

- Restores control after device loss, damage, vendor failure, incapacity, or death.

Profiles:

- Standard: two geographically separate copies of one recovery secret.
- Resilient: reviewed SLIP-0039 2-of-3 recovery shares.
- Institutional: distributed signing plus separately governed disaster-recovery quorum.

Required controls:

- Vendor-independent, versioned, open recovery format and reference utility.
- Recovery test before significant funding.
- Shares never photographed, typed into an online computer, or stored in cloud/password managers.
- Recovery import assumes the previous environment may be compromised and directs immediate migration where appropriate.
- Succession instructions identify process and holders without storing shares beside the map.

### C15 — High-value quorum controller

Purpose:

- Prevents one device, implementation, operator, or location from authorizing catastrophic loss.

Recommended initial design:

- Native Bitcoin 2-of-3 multisig using devices from at least two vendors/implementations.
- Each signer parses and displays the complete transaction independently.
- Signers do not trust another signer's approval.
- Policy requires geographic and administrative separation.

Why multisig before FROST:

- Native multisig is operationally visible and easier to audit initially.
- FROST improves privacy and efficiency but introduces distributed nonce, coordinator, liveness, and implementation risks.
- FROST remains a later separately reviewed institutional profile.

### C16 — Build, release, and transparency system

Purpose:

- Makes a firmware binary traceable to reviewed source and prevents one compromised identity from shipping malware.

Pipeline:

```text
Reviewed source + pinned toolchain/dependencies
        -> hermetic builder A
        -> hermetic builder B
        -> bit-for-bit comparison
        -> SBOM + provenance + transparency entry
        -> threshold release approval
        -> staged publication
```

Required controls:

- Network-disabled hermetic production build.
- Reproducible output confirmed by independent builders.
- Dependency/source diff review.
- Release keys in independent HSM/security domains.
- Source, build, release, package registry, CDN, and website privileges are separate.
- Signed revocation and emergency advisory channels.

### C17 — Manufacturing and provisioning

Purpose:

- Produces authentic devices without giving the factory control of user assets.

Required controls:

- User root keys are generated only after receipt.
- Factory firmware cannot sign mainnet transactions.
- No universal debug, seed, recovery, or decryption key.
- Per-device identity is distinct from wallet keys.
- Component traceability, counterfeit controls, sample destructive analysis, and audited provisioning.
- Debug interfaces are irreversibly disabled before production exit.
- Device and packaging checks provide evidence but are not the sole root of trust.

## 4. End-to-end transaction flow

### Receive

1. C01 derives a receive address from the watch-only descriptor.
2. C01 sends the address and derivation claim to the offline signer.
3. C05/C06 derive and verify the address from the committed wallet policy.
4. C07/C08 display the complete address.
5. User shares only the address verified on the trusted display.

### Spend

1. User enters recipient and amount into C01.
2. C01 obtains chain state through C02 and constructs a PSBT.
3. C03 frames the canonical request and transfers it to C04.
4. C04 validates envelope/framing bounds.
5. C05 parses PSBT, verifies UTXOs, and recomputes the signing data.
6. C06 verifies descriptor ownership, change, fee, outputs, and spending policy.
7. C07 creates the trusted summary and display commitment.
8. C08 obtains deliberate user approval.
9. C09 binds approval, policy, boot measurement, transaction digest, and display commitment.
10. C10 derives the approved key and signs.
11. C13 emits a local audit receipt.
12. C03 transfers the signed PSBT to C01.
13. C01 validates the signature and requests broadcast through C02.
14. C02 checks both nodes and reports confirmation state.

### High-value spend

1. The same PSBT is independently transferred to each signer.
2. Each signer performs steps 4–11 independently.
3. C15 verifies the expected quorum and policy.
4. C01 finalizes only after valid independent signatures are present.

## 5. Data classification

| Data | Storage | Export allowed | Logging |
|---|---|---|---|
| Root seed/private keys | Secure element only | Never plaintext | Never |
| Recovery shares | User-controlled physical media | Only during explicit offline recovery ceremony | Never |
| PIN/passphrase | Transient trusted input; protected verifier/counter | Never | Never |
| xpub/descriptors | Coordinator and offline policy store | Explicit scoped export | Redacted |
| Transaction/PSBT | Coordinator and transient signer memory | Yes, through bounded envelope | Local opt-in receipt |
| Firmware measurement | Device and receipt | Yes, privacy-preserving | Yes |
| Global device identity | Manufacturing only if necessary | Not to transaction systems | Never correlated with wallet |
| Audit receipt | Local user/institution storage | User-controlled | No vendor upload |

## 6. Process isolation and privilege

Offline firmware should use hardware privilege separation when the MCU supports it:

- Boot/update code: privileged, immutable or separately protected.
- Transport/camera task: unprivileged, fixed memory region, no secure-element access.
- Parser task: unprivileged, bounded memory, receives assembled bytes only.
- Policy/display task: privileged enough to drive trusted UI, no root-key access.
- Secure-element gateway: narrow privileged service with typed commands.
- Audit task: separate non-secret key and bounded storage.

An MPU configuration must deny executable RAM, cross-task writes, peripheral access outside ownership, and access to debug registers. A task fault resets the signing session; it never resumes mid-authorization.

## 7. Architecture-wide invariants

1. No online component holds private asset keys.
2. No external byte reaches signing without bounded decoding, canonical parsing, policy approval, trusted display, and user presence.
3. The signed digest, displayed summary, policy decision, and approval event are cryptographically bound.
4. Secure element cannot sign arbitrary host or MCU hashes.
5. Root secret never leaves secure element after initialization.
6. Entropy failure cannot fall back or continue.
7. One employee, build system, dependency publisher, or release key cannot ship production firmware.
8. One signer cannot spend a high-value vault.
9. Production firmware cannot enable debug or deterministic entropy.
10. Recovery is vendor-independent and tested before material funding.

## 8. Architecture review gates

### Gate A — before coding

- Approve trust boundaries, scope, invariants, transaction allowlist, recovery profile, and physical attacker budget.

### Gate B — before hardware selection

- Approve secure-element feature/certification matrix, entropy design, inter-chip protocol, debug lifecycle, and PQ resource budget.

### Gate C — before PCB freeze

- Complete prototype side-channel/fault assessment, power/reset testing, bus analysis, display-binding proof, and manufacturing threat review.

### Gate D — before mainnet beta

- Parser/cryptography audits, continuous fuzzing, reproducible builds, independent release verification, recovery drills, malicious-transaction UX study, and capped-value red team.

### Gate E — before general availability

- Production-equivalent physical lab report, two independent audits, three independent reproducible builds, incident drill, manufacturing audit, zero unresolved critical/high findings, and published residual-risk register.

## 9. Review order with the owner

Review and approve one decision at a time:

1. Bitcoin-only v1 and explicit exclusions.
2. Online/offline trust boundary.
3. QR-only high-security transport.
4. Transaction parser allowlist.
5. Policy and trusted-display fields.
6. Secure-element responsibilities and prohibition on arbitrary signing.
7. Mandatory entropy pipeline.
8. Recovery profile offered to initial users.
9. Standard vs high-value quorum model.
10. Secure boot, reproducible builds, and release quorum.
11. Physical attacker budget and testing laboratory.
12. Privacy, manufacturing, support, and end-of-life model.

No hardware purchase or production implementation should begin until items 1–7 are approved.

## 10. Open architecture decisions

| ID | Decision | Recommended default | Status |
|---|---|---|---|
| ADR-001 | Initial chain scope | Bitcoin only | Proposed |
| ADR-002 | High-security transport | QR only | Proposed |
| ADR-003 | MCU/secure-element split | Dual-domain | Proposed |
| ADR-004 | Root entropy | 256-bit combined hardware sources | Mandatory |
| ADR-005 | Firmware language | Stable Rust `no_std` | Mandatory |
| ADR-006 | Standard recovery | SLIP-0039 2-of-3, with compatibility study | Proposed |
| ADR-007 | High-value authorization | Native 2-of-3 multisig with diverse devices | Proposed |
| ADR-008 | User PIN/passphrase | PIN for device access; optional strong passphrase only as advanced defense | Proposed |
| ADR-009 | Device platform | MCU with MPU + independently evaluated secure element | Research required |
| ADR-010 | Release authentication | Threshold classical signatures, PQ-hybrid migration prepared | Proposed |
| ADR-011 | Audit receipt | Local, wallet-scoped, privacy-preserving | Proposed |
| ADR-012 | Physical assurance target | Independent invasive/non-invasive laboratory target | Owner decision required |
| ADR-013 | Host platform | Any maintained 64-bit Mac/Linux; assurance is capability-tiered | Approved |
