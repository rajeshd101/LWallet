# LWallet: Security and Post-Quantum Strategy

Version: research draft 0.1  
Date: 2026-08-01  
Status: strategy and validation plan; not a security claim or production specification

## 1. Executive decision

Build LWallet as a **transaction-verification system with an offline signing core**, not merely as a device that stores a seed.

The strongest defensible product is a system with:

1. A minimal, deterministic, physically hardened offline signer.
2. A separate untrusted online coordinator/watch-only wallet.
3. A trusted display and trusted input path on the signer.
4. Human-readable transaction decoding and policy enforcement on the signer.
5. Threshold recovery and, for high-value users, threshold authorization across independently implemented devices.
6. Reproducible open-source firmware, independently built and signed releases, transparent provenance, and anti-rollback.
7. Cryptographic agility so chain-supported post-quantum signatures can be added without replacing the security model.
8. A continuous adversarial assurance program: formal methods, independent laboratories, red teams, public bounty, incident drills, and transparent disclosures.

Do **not** market the product as “unhackable,” “brute-force proof,” or “quantum proof.” No honest engineering team can guarantee those properties. State measurable claims instead: security level, attacker capabilities considered, certifications achieved, audited source revision, supported transaction semantics, and residual risks.

The initial market should be Bitcoin-only, high-value cold storage. Multichain and smart-contract signing multiply the parser, protocol, dependency, and user-deception surface. Ethereum should be a later, separately isolated product profile only after semantic simulation and policy controls are proven.

## 2. Non-negotiable truths

### 2.1 Brute force is not the primary practical threat

A uniformly generated 256-bit seed is beyond classical exhaustive search. Even an idealized Grover search would reduce the generic work factor only to roughly 128 bits. Real wallets are lost through weak entropy, seed exposure, malicious firmware, compromised signing workflows, phishing, blind signing, physical extraction, recovery mistakes, and coerced users—not by enumerating a correct 256-bit key.

Therefore, adding more key bits while leaving the workflow vulnerable is security theater.

### 2.2 A wallet cannot make a chain quantum-resistant by itself

Bitcoin and Ethereum currently depend on elliptic-curve signatures. A sufficiently capable cryptographically relevant quantum computer running Shor's algorithm could recover a private key from an exposed public key. A wallet can:

- protect secrets and backups with quantum-resistant symmetric primitives;
- minimize public-key exposure and address reuse where the chain permits;
- support crypto-agile firmware and offline generation of future PQ keys;
- support hybrid or PQ validation through smart accounts where a chain already permits it;
- prepare migration transactions and emergency procedures.

It cannot cause legacy consensus nodes to accept ML-DSA or SLH-DSA signatures. Native protection requires a chain upgrade or a chain-native account mechanism. Ethereum describes account abstraction as the central execution-layer migration route; Bitcoin PQ mechanisms remain an ecosystem/consensus design problem.

### 2.3 “Air-gapped” is a property to verify, not a marketing word

USB, QR, microSD, camera, display, power, firmware updates, and electromagnetic leakage are all channels. An offline device can sign a malicious transaction correctly if its parser, display, firmware, or operator is deceived.

### 2.4 Availability is part of security

A design that prevents theft but causes unrecoverable loss is not secure. Recovery must tolerate fire, flood, device failure, forgotten PINs, death, geographic disruption, vendor disappearance, and incompatible future software without making theft easy.

## 3. Product boundary and staged scope

### Phase-A product: Bitcoin vault

- Bitcoin mainnet/testnet only.
- Descriptor-based watch-only coordination.
- PSBT v0/v2 import and signed PSBT export.
- Taproot and SegWit policies only after independent parser conformance.
- Single-signature for normal users; native multisig and an expert threshold-signing profile for institutions.
- No browser, Wi-Fi, Bluetooth, NFC, cellular modem, microphone, general-purpose package manager, scripting, DApp connector, or cloud seed recovery.
- QR and removable-media transports are optional modules, separately threat-modeled.
- No arbitrary message signing in the first release.

### Phase-B product: institutional policy vault

- Multiple independent signers and vendors.
- Quorum approvals, roles, spending limits, velocity limits, destination allowlists, cooling periods, and out-of-band verification.
- Independent transaction construction and verification nodes.
- Tamper-evident audit receipts without logging secrets.
- Disaster recovery and succession workflows.

### Phase-C product: isolated Ethereum smart-account profile

- Separate firmware feature set and parser, not a flag inside the Bitcoin build.
- EIP-712 typed data only when the complete meaning can be rendered.
- No blind signing by default; unsupported calls fail closed.
- Independent simulation from at least two implementations/providers.
- Contract account controls: session keys, scoped permissions, spend limits, delays, guardians, key rotation, recovery, and emergency pause.
- ERC-4337/account-abstraction design where mature and chain-supported.
- Token approvals show spender, asset, amount, expiry, chain, verifying contract, and downstream effects.

### Explicitly out of scope until proven safe

- Yield discovery, swaps, bridges, staking, NFT browsing, or DApp marketplace.
- Seed entry on a phone or computer.
- Email/SMS recovery.
- Vendor-held recovery material.
- Automatic firmware updates.
- Unlimited token approvals.
- Opaque contract signing.
- A proprietary new blockchain or proprietary cryptographic primitive.

## 4. Security objectives and invariants

The following invariants become release-blocking requirements:

1. Seed/private-key material never crosses the offline signer's security boundary in plaintext.
2. No single component, employee, build system, recovery holder, or vendor can silently steal assets.
3. The signer signs only a canonical transaction that it parsed independently and displayed completely enough for informed approval.
4. Host-supplied labels, fiat values, token metadata, change status, derivation paths, and contract descriptions are treated as untrusted.
5. Every security-relevant input is length-bounded, versioned, canonicalized, and fail-closed.
6. Firmware cannot be downgraded below a revoked security epoch.
7. Production firmware can be reproduced from published source and its provenance can be independently verified.
8. The device remains safe when the companion application and transaction transport are fully hostile.
9. Recovery is testable without exposing the production secret.
10. Debug interfaces and manufacturing secrets cannot authorize production firmware or reveal user keys.
11. The loss of one signer or one recovery location does not destroy funds; compromise of one does not spend funds in high-security mode.
12. Security-critical cryptography is replaceable through versioned interfaces and migrations, not runtime algorithm negotiation controlled by an attacker.

## 5. Threat actors

| Actor | Capability to assume | Primary defenses |
|---|---|---|
| Remote commodity attacker | Malware, phishing, clipboard replacement, malicious sites | Offline signer, trusted display, semantic policy, no blind signing |
| Supply-chain attacker | Dependency takeover, poisoned build, stolen publisher token | Hermetic builds, pinning, provenance, two-person release, reproducibility |
| Malicious host/coordinator | Crafts transaction, lies about recipient/change/fee | Independent parsing, descriptor verification, trusted display, policy engine |
| Skilled physical attacker | Device theft, probing, voltage/clock/laser glitch, EM/power analysis | Certified secure element, encrypted/authenticated buses, sensors, masking, zeroization, PIN rate limiting |
| Evil-maid attacker | Temporary access, swaps device or firmware | Secure boot, attestation, tamper evidence, user pairing secret, anti-rollback |
| Insider/manufacturer | Inserts backdoor or retains secrets | No universal extraction key, split duties, reproducible builds, public design, independent audits |
| Recovery-share thief | Steals one backup or coerces one holder | Threshold shares, geographic/organizational diversity, passphrase where appropriate |
| Coercer | Threatens owner or family | Distributed authorization, time delay, low-value decoy optional, personal security playbook |
| State actor | Long dwell time, zero-days, supplier compromise, coercion | Diversity, threshold devices, minimal interfaces, transparent assurance, compartmentalization |
| Future quantum adversary | Shor against ECC; Grover-style generic search | PQ migration, 256-bit symmetric strength, chain-supported PQ/hybrid signatures |
| User error | Wrong address, lost backup, wrong network, fake update | Constrained UX, verification ceremony, recovery drills, explicit network/domain display |

## 6. Incident and failure corpus

No static document can literally contain every crypto hack. Thousands of incidents include disputed or incomplete root causes. The correct deliverable is a maintained incident database plus a root-cause taxonomy. The examples below are representative security requirements, not a loss leaderboard.

| Incident/class | Failure pattern | Required LWallet response |
|---|---|---|
| Mt. Gox and repeated exchange losses | Centralized hot custody, weak operational controls, poor accounting/segregation | Non-custodial core; proof-like internal reconciliation for institutional coordinators; hot balance caps |
| Bitfinex 2016 | A multisig arrangement did not prevent automated/coordinated compromise | Multisig alone is insufficient; enforce independent policy engines, human context, rate/amount limits, delays |
| Parity multisig 2017 | Smart-contract initialization and library lifecycle bugs | Avoid custom custody contracts initially; formal verification, invariant tests, immutable/minimal upgrade design |
| Ronin 2022 | Validator key compromise and social engineering; too few effective independent parties | Organizational and implementation diversity; quorum health monitoring; revoke stale access |
| Wormhole 2022 | Signature-verification logic failure | Multiple independent verification implementations; negative tests; formal protocol models |
| Nomad 2022 | Faulty upgrade initialized a trusted root so arbitrary messages passed | Upgrade invariants, state migration proofs, canary limits, delayed activation, rollback plan |
| Harmony Horizon 2022 | Low-threshold multisig compromise | Threshold proportional to value; independent custody domains; no two keys on one administrative plane |
| Atomic Wallet 2023 | End-user wallet compromise with uncertain/contested technical root cause | Minimize telemetry and network code; publish forensic logging design; deterministic releases; never rely on obscurity |
| Trust Wallet extension 2022/2023 disclosure | Predictable entropy caused wallet keys to be enumerable | SP 800-90B-style entropy design and health tests; multi-source conditioning; factory and field entropy validation |
| Android Bitcoin wallets 2013 | Improperly initialized PRNG repeated ECDSA nonces/keys | Deterministic standardized nonces where applicable; validated RNG; known-answer and continuous health tests; forced key rotation after entropy incidents |
| Profanity vanity-address exploit 2022 | Search-space/PRNG weakness made keys recoverable | No vanity generation; no user-selected entropy shortcuts; reject weak/manual schemes unless measured and combined safely |
| Ledger Connect Kit 2023 | Former employee publisher access was phished; malicious NPM package drained users | Offline product has no dynamic web code; publisher access lifecycle; pinned dependencies; provenance; trusted-display semantic signing |
| Ledger customer-data breach 2020 | Commerce/marketing data enabled targeted phishing and physical threats | Collect minimal customer data; separate commerce from product identity; short retention; allow anonymous purchase channels where lawful |
| LastPass breaches and crypto theft allegations | Cloud password vault compromise exposed stored seed phrases | Never instruct users to store seeds in password managers/cloud; detect and warn on digital seed export |
| WazirX 2024 | Multisig/custody workflow compromise and UI/transaction interpretation dispute | Device computes full transaction semantics; independent coordinator comparison; policy rejects unexpected contract upgrades |
| DMM Bitcoin 2024 | Key/signing infrastructure compromise reported as likely root class | Threshold signing, egress controls, velocity caps, independent anomaly detection |
| Bybit/Safe 2025 | Compromised signing interface/supply chain deceived cold-wallet signers; $1.5B theft attributed by FBI to DPRK | Treat front end as hostile; signer's own parser, bytecode/contract target pinning, expected-state hash, policy simulation, diverse approval paths |
| Address poisoning/clipboard malware | Similar address substituted and user checks only prefix/suffix | Show full address in grouped chunks; verified address book commitment; recipient pairing; never teach partial comparison |
| Approval phishing/permit drainers | User signs unlimited approval or opaque typed data | Decode exact authority; default exact amount and expiry; risk score is secondary to hard policy; revoke dashboard |
| Malicious firmware/update server | Signed or compromised update exfiltrates seed, possibly through signatures | Reproducible firmware, threshold release signatures, deterministic nonce or anti-kleptographic protocol, delayed releases, transparency log |
| Hardware extraction | Fault injection, side-channel, debug/bus access extracts seed after theft | Certified secure element plus hardened MCU, encrypted bus, side-channel lab testing, strong passphrase/high-security threshold mode |
| Nonce subliminal channel | Backdoored signer leaks seed through apparently valid ECDSA signatures | Deterministic nonce generation and host/device anti-klepto nonce protocol where supported; reproducible code; signature-distribution tests |
| QR/parser exploitation | Malicious oversized or recursive payload attacks offline decoder | Tiny memory-safe decoder, strict schema, bounded frames, no compressed archives, fuzzing, one-way protocol state |
| USB/microSD attack | Malformed filesystem/device stack compromises signer | Avoid USB data in high-security mode; minimal read-only filesystem/parser; disposable media; hardware write blocker/data diode where feasible |
| Physical coercion (“wrench attack”) | Cryptography is bypassed through violence | Distributed threshold holders, delays, duress process, privacy, balance compartmentalization; never promise a technical cure |
| Inheritance/recovery failure | Owner dies, loses shares, or heirs cannot operate tools | Recovery standard, drills, plain-language succession packet, open recovery utility, no vendor dependency |

Industry reporting reinforces prioritization: Chainalysis attributed 43.8% of 2024 stolen value to private-key compromise, and TRM reported infrastructure attacks—primarily private-key and seed compromise—at nearly 70% of stolen funds in 2024. This makes key lifecycle and signing integrity the first-order problem, ahead of speculative quantum attacks.

## 7. Reference architecture

```text
UNTRUSTED / ONLINE DOMAIN
  Full node A + Full node B
           | independent chain-state comparison
  Watch-only coordinator
  - descriptors/public keys only
  - constructs canonical unsigned request
  - simulates and explains transaction
  - never decides what signer displays
           |
           | versioned, bounded, authenticated transfer envelope
           v
OFFLINE TRUSTED DOMAIN
  Transport decoder (least privilege, memory safe)
           |
  Canonical transaction parser <-> Chain-specific policy module
           |                              |
           +------> trusted summary <-----+
                         |
  Secure display + physical confirmation + optional second factor
                         |
  Signing service inside secure boundary
  - derivation
  - nonce generation / anti-klepto
  - signature
  - key never exportable
                         |
  signed response + signed audit receipt

HIGH-VALUE PROFILE
  Signer A (vendor/implementation A)
  Signer B (vendor/implementation B)
  Signer C (geographically separate)
  Policy: 2-of-3 or 3-of-5, with independent verification
```

### 7.1 Hardware partition

Use a dual-domain design:

- A general MCU handles display, input, transport, and canonical parsing.
- A high-assurance secure element stores root secrets, performs derivation/signing, enforces PIN attempt counters, and binds secrets to approved firmware measurements.
- The MCU must never receive the root seed after initialization.
- Messages between MCU and secure element are authenticated, replay-protected, length-bounded, and state-machine checked.
- The secure element must not blindly sign a host hash. It authorizes only a digest accompanied by an authenticated policy decision tied to the exact displayed transaction commitment.
- No global vendor recovery key, debug unlock key, or shared device secret exists.
- Production debug is irreversibly disabled or protected by per-device keys destroyed after manufacturing.

Secure-element certification is evidence, not proof. Require a current Common Criteria protection profile appropriate to secure elements, public certification reports where possible, and independent attacks beyond the certificate scope. FIPS 140-3 validation may support institutional procurement but does not substitute for wallet-specific adversarial testing.

### 7.2 Trusted display and input

- Display is physically inside the signer boundary and driven by authenticated firmware.
- Minimum screen size must support complete critical fields without ambiguous scrolling.
- Confirmation is a physical action bound to the final page, not a generic “approve” button.
- Display full recipient or a cryptographic identity with a previously verified address-book commitment.
- Always show network, asset, amount, fee, fee rate, recipient, change, contract, authority granted, and warnings.
- Require a hold-to-confirm or two-step confirmation for policy exceptions.
- Accessibility cannot rely on moving secrets to a phone; provide secure large-format review or an independent review device.

### 7.3 Transport

Preferred order for the high-security profile:

1. Visual one-way transfer with a narrowly specified QR protocol and manual direction changes.
2. Dedicated removable media with minimal, read-only, fixed-format parsing.
3. USB only in a lower-assurance convenience profile with a minimal class implementation.

Transport rules:

- Canonical CBOR or another rigorously specified encoding; reject duplicate map keys, indefinite lengths, unknown critical fields, non-canonical integers, nested bombs, and payloads above a small hard limit.
- Envelope contains protocol version, chain ID, request ID, expiry, payload digest, expected wallet policy ID, and direction.
- No HTML, images, PDFs, archives, JavaScript, fonts, or user-supplied executable/plugin content.
- Camera decoder accepts only the product's framing and resolution limits.
- Fuzz every decoder continuously with coverage and differential oracles.

### 7.4 Transaction firewall

The signer is a transaction firewall, not a signature oracle.

Bitcoin checks:

- Validate PSBT structure and every referenced UTXO.
- Recompute sighash and transaction ID data locally.
- Verify inputs belong to the committed descriptor and expected derivation paths.
- Identify change from the descriptor, never from host labels.
- Reject unknown scripts, sighash modes, annexes, or policy paths unless explicitly enabled.
- Show absolute fee and fee rate; enforce configurable maxima.
- Detect dust, unexpected locktime/sequence, replacement semantics, and multiple external outputs.
- Bind approvals to network/genesis identifier.

Ethereum checks:

- Canonically decode chain ID, nonce, value, destination, calldata, gas fields, access list, and typed-data domain.
- Resolve function selectors only from locally pinned/verified schemas; a label from the host is not evidence.
- Simulate against two independent state sources and show state deltas.
- Display proxy implementation and warn on implementation/admin changes.
- Parse multicalls recursively with strict depth/size limits.
- Treat delegatecall, arbitrary call targets, unlimited approval, permit/Permit2, ownership transfer, upgrade, and validator changes as high-risk policy events.
- Reject messages without replay protection/domain separation.

## 8. Cryptographic design

### 8.1 Classical security baseline

- Root entropy: 256 bits from independently conditioned sources.
- At-rest authenticated encryption: AES-256-GCM-SIV or an equivalently reviewed misuse-resistant AEAD where platform support is mature; never unauthenticated encryption.
- Key derivation for device secrets: HKDF-SHA-512 or a standardized equivalent with explicit domain separation.
- Password/passphrase protection: a memory-hard KDF such as Argon2id with device-calibrated parameters for backup containers; do not pretend a low-entropy PIN becomes a strong encryption key.
- Hashes: SHA-256/SHA-512/SHA-3 as protocol-appropriate; preserve 256-bit preimage security for long-lived internal commitments.
- Signatures: chain-required schemes only, using mature constant-time libraries and deterministic nonces where the scheme permits.
- Never implement a new cipher, curve, signature, secret-sharing polynomial, or RNG primitive.

Final algorithm selections require a cryptographic design review against hardware acceleration, side-channel properties, library maturity, certification, protocol interoperability, and PQ migration. The list above is a direction, not permission to compose primitives casually.

### 8.2 Entropy ceremony

**Mandatory entropy rule:** every production wallet is generated from at least 256 bits of cryptographically secure entropy. This is enforced by the product, not presented as an optional strength setting. There is no weak, fast, compatibility, or user-created entropy mode.

1. Secure-element hardware noise source with continuous health tests.
2. Independent MCU/system entropy source meeting a documented model.
3. Optional user entropy from dice only through a protocol that measures required rolls and mixes it; never replace device entropy with user input.
4. Combine independent full-entropy inputs through a domain-separated cryptographic extractor.
5. Run startup and continuous health tests; catastrophic test failure bricks key generation and signing until serviced.
6. Provide a public entropy design and laboratory assessment aligned to NIST SP 800-90B concepts.
7. Add deterministic test mode only in non-production builds with permanent visual and attestation differences.
8. Maintain a key-rotation incident mechanism if any entropy source is later found defective.

Wallet creation fails closed when an entropy source, health test, conditioner, or validation step fails. The device must reject brain wallets, user-created mnemonic sentences, timestamps, PIN/password-derived seeds, vanity-address entropy, application PRNG output, and incomplete dice/coin ceremonies. Deterministic entropy is restricted to visibly non-production test firmware that cannot sign mainnet transactions or attest as genuine production firmware.

Do not expose raw entropy samples in production logs. Statistical tests cannot prove unpredictability; the physical model, conditioning, health tests, implementation, and supply chain all matter.

### 8.3 Seed and derivation

- Bitcoin interoperability requires BIP32-compatible derivation; BIP32 advises 256-bit seeds.
- BIP39 may be supported for interoperability, but the product should prefer a versioned recovery container or SLIP-0039 profile with 256-bit master entropy.
- Harden account boundaries and document derivation paths.
- Do not export an account xpub without explaining the privacy impact and verifying its scope.
- Never accept a user-created sentence as a mnemonic.
- A passphrase is optional defense-in-depth, not mandatory for ordinary users: forgotten or mistyped passphrases create silent alternate wallets and permanent loss.

### 8.4 Backups and threshold recovery

Offer three explicit profiles:

1. **Standard:** one 256-bit recovery secret, two geographically separate tamper-evident metal copies; suitable only when the owner understands that either copy can spend.
2. **Resilient:** SLIP-0039 2-of-3 or a carefully reviewed equivalent, with shares in independent locations. Test recovery before funding.
3. **Institutional:** threshold signing keys remain distributed and are never reconstructed for normal operation; a separately governed disaster-recovery quorum exists.

Important distinction:

- Shamir backup splitting protects a secret at rest but reconstructs it during recovery.
- Multisig/threshold signatures distribute authorization during every spend.
- FROST (RFC 9591) is a reviewed threshold Schnorr construction but is an informational CFRG RFC, and chain integration, nonce safety, coordinator behavior, availability, and implementation maturity still need dedicated review.
- Never use “split the 24 words into pieces” homemade schemes.

Recovery requirements:

- Open, versioned, vendor-independent recovery specification and reference tool.
- Paper-only instructions sufficient to identify the format and derivation standard.
- Recovery drill using a test wallet at onboarding, annually for institutions, and after any custody change.
- Share-holder identity and location inventory stored separately from shares.
- Succession plan defines who can locate, combine, verify, and move funds.
- Recovery import wipes or isolates prior wallet state and warns about potentially compromised environments.

## 9. Post-quantum program

### 9.1 Threat model

- Shor threatens ECDSA, Schnorr, EdDSA, RSA, and Diffie-Hellman-style public-key systems.
- Grover gives a quadratic generic speedup, so 256-bit symmetric keys/hashes retain approximately a 128-bit generic quantum work factor under simplified assumptions.
- Wallet confidentiality data can be protected now with 256-bit symmetric cryptography and PQ/hybrid transport key establishment.
- Asset authorization remains limited by each chain's accepted signature and account rules.

### 9.2 Standards position

NIST finalized:

- FIPS 203: ML-KEM for key establishment.
- FIPS 204: ML-DSA for signatures.
- FIPS 205: SLH-DSA, a hash-based signature alternative.

Use ML-KEM for future encrypted management/recovery channels only if such channels are introduced. It does not sign blockchain transactions. Evaluate ML-DSA and SLH-DSA for release signing, attestation, recovery-container authentication, and chain integrations. Do not deploy FN-DSA/Falcon as a product promise until its final standard, hardened implementation, and side-channel behavior meet the product's assurance bar.

### 9.3 Hybrid policy

For vendor release metadata and long-lived offline artifacts, plan a versioned hybrid signature policy:

- classical signature **and** ML-DSA (or SLH-DSA for a deliberately conservative backup path);
- verification requires both while the hybrid policy is active;
- algorithm identifiers and domain separation are unambiguous;
- downgrade to classical-only is rejected by security epoch;
- multiple independent implementations verify test vectors.

Hybrid composition is easy to get wrong. Follow finalized standards/profiles rather than inventing concatenation rules. Current IETF composite-signature work remains draft material and must be tracked, not frozen prematurely into a wallet format.

### 9.4 Chain migration plan

Maintain a quarterly “Q-readiness register” per supported chain:

- current signature exposure model;
- whether public keys are hidden until spend;
- address-reuse exposure;
- protocol proposals and activation dependencies;
- supported smart-account/PQ verification path;
- PQ signature/key sizes, verification cost, statefulness, and side-channel risks;
- migration transaction format and operational lead time;
- emergency action and user communications.

Bitcoin today:

- Avoid address reuse.
- Prefer outputs that do not unnecessarily expose public keys before spend, while recognizing the public key becomes visible when spending and Taproot outputs expose an x-coordinate key in the output.
- Do not claim a legacy Bitcoin balance is PQ-secure.
- Implement PQ algorithms behind disabled, test-only interfaces and participate in ecosystem standardization.
- Prepare descriptor and recovery migrations once a consensus-supported method is mature.

Ethereum today:

- An EOA's classical key remains vulnerable under the quantum threat.
- Account abstraction can allow alternative validation logic, but the entry point, smart account, upgrade keys, bundlers, recovery, and underlying consensus also remain in the system threat model.
- Follow the Ethereum Foundation's execution, consensus, data-availability, and proof-system PQ work; do not equate a PQ smart-account signature with full-chain quantum resistance.

### 9.5 Crypto-agility rules

- Version keys, signatures, envelopes, and derivation schemes explicitly.
- Keep algorithm selection in signed policy, never unauthenticated input.
- Support parallel old/new keys and an auditable migration state.
- Inventory every use of public-key cryptography: boot, update, device attestation, pairing, transport, backup, release process, website/CDN, source provenance, internal PKI, and blockchain signing.
- Store no long-lived encrypted secret using only quantum-vulnerable key exchange.
- Run PQ performance, stack/memory, fault, and side-channel benchmarks on target hardware before product commitment.

## 10. Firmware and software engineering

### 10.1 Language and architecture

- **Mandatory language rule:** Rust is the primary implementation language for LWallet. All new security-critical production code must use stable Rust.
- Offline signer firmware uses `#![no_std]` unless a documented and independently reviewed hardware constraint prevents it.
- Safe Rust is mandatory by default. Use `#![deny(unsafe_code)]` for every crate that does not require direct hardware access.
- `unsafe` Rust, C, C++, and assembly are allowed only at unavoidable boot, hardware-abstraction, secure-element vendor, or reviewed cryptographic boundaries. Every exception requires written justification, documented invariants, narrow isolation, two-person security review, and dedicated tests.
- Keep unavoidable C/assembly in tiny, isolated cryptographic/hardware layers with explicit unsafe boundaries.
- No dynamic allocation in secret-handling and critical parser paths where practical.
- No runtime plugins, interpreters, scripting engines, reflection-heavy serializers, or network stacks in the signer.
- Separate chain support into compile-time product profiles with minimal shared trusted code.
- Other languages may be used only for non-trusted development tooling and must never handle production seed material or execute inside the offline signing boundary.
- Changing the primary language or weakening this rule requires a formal architecture decision record and explicit owner approval.

### 10.2 Secure coding requirements

- Constant-time secret-dependent operations; validate with tooling and lab measurement.
- Explicit zeroization, while documenting compiler/hardware limitations.
- Checked arithmetic and bounded collections.
- Canonical parsing with no “best effort” recovery.
- State machines expressed as types; invalid transitions unrepresentable where practical.
- Domain separation for every hash/MAC/signature context.
- Exact dependency pinning and minimal dependencies.
- No secret-bearing crash dumps, logs, telemetry, swap, or debug output.
- Differential tests against independent chain implementations.
- Golden test vectors for every supported transaction and rejection case.

### 10.3 Formal methods

Prioritize formal verification where failure loses all assets:

1. Boot/update state machine and anti-rollback.
2. Transaction canonicalization and sighash computation.
3. Descriptor/path ownership and change detection.
4. Policy-to-displayed-summary binding.
5. Secure-element authorization state machine.
6. Recovery share encoding/decoding and thresholds.
7. Threshold-signing nonce lifecycle.
8. Smart-account authorization invariants if Ethereum is added.

Use executable specifications and property tests even where full proofs are impractical. A proof covers a model; independently verify that implementation, compiler, hardware, and UI match the model.

## 11. Secure boot, updates, and release governance

- Immutable ROM/root-of-trust verifies first-stage boot.
- Measured boot extends hashes through all security-critical components.
- Firmware manifests contain device model, hardware revision, version, security epoch, build source commit, dependency lock digest, payload digest, and minimum allowed bootloader.
- Require threshold approval from separated release roles and keys.
- Release keys live in independent HSM/security domains; no CI administrator can release alone.
- Anti-rollback fuse/counter blocks revoked security epochs.
- Update is user initiated, hash-verified on device, and never requires exposing the seed.
- Provide a recovery/update mode whose parser is smaller than the normal firmware and cannot sign.
- Publish signed revocation and vulnerability metadata through multiple channels.
- Delay general release after reproducible artifacts are published so independent builders can compare.

Supply-chain target:

- Hermetic builds with no undeclared network access.
- Reproducible bit-for-bit firmware.
- Two independent build infrastructures and toolchain diversity where feasible.
- SLSA-style provenance, SBOM, source commit, builder identity, and transparency log.
- Dependency vendoring/pinning, license/security review, and automated diff review for updates.
- Protected branches, phishing-resistant hardware MFA, short-lived credentials, mandatory review, signed commits/tags where useful.
- External publisher access inventory and automated offboarding; the Ledger Connect Kit incident shows why repository offboarding alone is insufficient.

## 12. Manufacturing and device lifecycle

### Manufacturing

- Contract manufacturer never receives a universal seed, signing key, or debug unlock.
- User keys are generated only after receipt and initialization.
- Per-device identity is injected inside an audited secure boundary and is distinct from wallet keys.
- Factory firmware cannot sign mainnet transactions.
- Components have traceability, incoming inspection, X-ray/sample destructive analysis, and counterfeit controls.
- Device enclosure includes meaningful tamper evidence but does not imply tamper proof.
- Packaging authenticity is confirmed through multiple signals; avoid a single sticker as the root of trust.

### Initialization

- Device genuineness check is transparent about privacy and does not require identifying the owner.
- User verifies firmware measurement and device pairing code.
- Generate entropy on device; never ship a preprinted seed or initialized wallet.
- Force a backup verification or a deliberate “no backup yet” state with funding limits.
- Display first receive address on the signer and compare with coordinator.

### Decommissioning

- Authenticated wipe destroys wrapped keys and verifies erase state.
- Explain that flash remanence and physical lab recovery may remain relevant.
- High-value users destroy secure elements and backup media under a documented ceremony.
- Published lifecycle includes end-of-support dates, final recovery tools, and vendor-failure plan.

## 13. Usability security

The user is part of the authorization system. Test security UX with novices under stress, not only developers.

- Replace “sign transaction?” with an intent summary and consequences.
- Never show a green check merely because a transaction is structurally valid.
- Separate verified facts from host claims and simulation estimates.
- Show full critical identifiers with checksum/grouping and allow QR-to-QR recipient pairing.
- Use consistent dangerous-action language across device and coordinator.
- Make the safe path the shortest path; exceptions require additional friction.
- Do not normalize blind signing.
- Explain that support will never request seed words, shares, PIN, or screen-sharing during recovery.
- Provide a permanent on-device anti-phishing phrase/pairing identity.
- Rate-limit and cool down abnormal spending; do not reveal exact security thresholds to an untrusted host unnecessarily.
- Support a “verify-only” second device that independently renders the same transaction commitment.

## 14. Privacy

- Companion app defaults to the user's own full node.
- If third-party backends are offered, use explicit consent, endpoint separation, Tor support where suitable, and no cross-account identifiers.
- Never upload xpubs, addresses, balances, device IDs, crash data, or firmware measurements without narrow disclosure and consent.
- No mandatory account, email, analytics, or cloud service for core wallet use.
- Customer/order databases are isolated, minimized, encrypted, access-logged, and deleted on a short published schedule.
- Firmware checks should be cacheable/anonymizable and must not reveal holdings.

## 15. Assurance and testing program

### Continuous test layers

1. Unit and known-answer cryptographic tests.
2. Property-based tests for parsers, policy, derivation, and state machines.
3. Coverage-guided and structure-aware fuzzing for every external byte.
4. Differential parsing/sighash/simulation tests against independent implementations.
5. Static analysis, dependency analysis, secret scanning, and unsafe-code review.
6. Sanitizers and fault-injection simulation in CI.
7. Hardware-in-the-loop power-loss, brownout, clock, temperature, and interrupted-update tests.
8. Side-channel leakage assessment and constant-time verification.
9. Professional voltage/clock/EM/laser fault injection and invasive analysis.
10. Red-team exercises targeting users, employees, build/release, suppliers, and recovery holders.
11. Recovery, inheritance, vendor-failure, and incident-response drills.
12. Large-scale usability studies measuring whether users catch malicious transactions.

### Independent review gates

- Architecture/threat-model review before schematic freeze.
- Cryptography and entropy review before prototype funding.
- Parser and protocol audits before testnet.
- Hardware lab review before manufacturing.
- Full product red team before any real-value beta.
- At least two independent audits of distinct scope before general availability.
- Public bug bounty starts before beta and remains funded.
- Publish audit reports, scope, commit hashes, unresolved findings, and remediation status.

### Suggested measurable release criteria

- 100% of external-input parsers continuously fuzzed; no known reachable memory-unsafe critical path.
- Reproducible builds confirmed by at least three independent parties for release candidates.
- Zero open critical/high audit findings; accepted medium risks documented with owner/deadline.
- Fault/side-channel lab cannot extract a usable secret under the published attacker budget, or the limitation is explicit and high-security threshold mode mitigates it.
- At least 95% of representative users reject seeded malicious transaction tests; exact target refined by research.
- Recovery succeeds across device loss and vendor-unavailable drills without production secret exposure.
- Release compromise drill demonstrates revocation, user notification, and safe migration.

## 16. Operational security

- Separate product, security, build, release, manufacturing, and support privileges.
- Hardware security keys for all privileged identities; no SMS fallback.
- Privileged workstations are dedicated, hardened, monitored, and cannot access arbitrary email/web content.
- Secrets are short-lived or HSM-held; inventory and rotate all external-service credentials.
- Two-person control for release, manufacturing changes, root certificates, and incident communications.
- Canary limits and staged rollout by device cohort.
- 24/7 security contact and signed security advisory channel.
- Incident playbooks for entropy failure, malicious update, stolen release key, supply-chain package, physical extraction, parser exploit, privacy breach, and chain emergency.
- Prearranged relationships with forensic firms, hardware labs, chain analytics, exchanges/stablecoin issuers, law enforcement, and legal counsel.
- Never hide a material vulnerability to protect the brand; publish what users need to act safely.

## 17. Compliance and external standards roadmap

Treat compliance as minimum evidence, not the security target.

- OWASP Web3 Wallet Security Verification Standard and Testing Guide: map every applicable requirement and publish gaps.
- NIST SP 800-90B concepts/validation for entropy; SP 800-57 for lifecycle/key management.
- FIPS 140-3/CMVP: consider for institutional cryptographic module claims.
- Common Criteria CC:2022 and an appropriate secure-element protection profile; define the exact target of evaluation.
- Secure development framework, vulnerability disclosure, SBOM, provenance, and applicable product-security law (including jurisdiction-specific update/support obligations).
- Independent privacy, export-control, sanctions, money-transmitter/custody, consumer-protection, accessibility, battery/shipping, radio, and electronic-waste counsel before market launch.

Legal classification changes materially if the company can recover keys, approve transactions, operate co-signers, custody assets, or control smart-account upgrades. Preserve non-custodial architecture unless the business explicitly accepts regulated custody obligations.

## 18. Delivery roadmap and gates

### Stage 0 — charter and adversary model (0–2 months)

Deliverables:

- Decide consumer vs institutional first customer; recommended: technically capable Bitcoin holders and small institutions.
- Publish security claims rubric and prohibited marketing claims.
- Write misuse cases, assets, trust boundaries, attacker budgets, recovery/liveness objectives, and privacy model.
- Create incident database schema and seed it with at least 100 wallet/custody incidents, each mapped to root cause and control.
- Form an external security advisory board with wallet cryptography, embedded hardware, side-channel, formal methods, Bitcoin protocol, usability, and incident-response expertise.

Exit gate: independent reviewers agree the threat model is testable and the scope is narrow enough.

### Stage 1 — executable specification (2–5 months)

Deliverables:

- Canonical Bitcoin transaction/PSBT model.
- Descriptor ownership/change algorithm.
- Display commitment and policy language.
- Recovery formats and ceremonies.
- Update manifest, security epoch, provenance, and attestation format.
- PQ cryptographic inventory and versioned algorithm interfaces.

Exit gate: property tests and model-based tests run without device hardware; cryptographic review signs off on composition.

### Stage 2 — software reference signer (4–8 months)

Deliverables:

- Memory-safe offline reference implementation on a development board.
- Watch-only coordinator connected to two independent Bitcoin nodes.
- PSBT import/export, trusted rendering, descriptor validation, fee/change policy.
- Deterministic emulator for fuzzing and formal/test harnesses.
- Reproducible hermetic build pipeline and public provenance.

Exit gate: parser audit, 30+ days continuous fuzzing without unresolved critical crashes, full vector conformance.

### Stage 3 — hardware alpha (7–13 months)

Deliverables:

- Secure-element/MCU prototype, display/input, power architecture, debug lifecycle.
- Entropy implementation and lab evaluation.
- Secure boot, update, rollback resistance, wipe, and tamper response.
- Manufacturing personalization design.
- Side-channel and fault-injection preassessment.

Exit gate: architecture review before PCB/enclosure freeze; no key extraction under agreed alpha lab budget.

### Stage 4 — adversarial beta (12–18 months)

Deliverables:

- Two independent external audits.
- Hardware red team and supply-chain review.
- Public bounty and transparent issue tracker/security advisories.
- 500+ participant usability/security study with malicious transaction scenarios.
- Recovery and vendor-failure drills.
- Small capped-value testnet/mainnet pilot with explicit risk disclosure.

Exit gate: all critical/high findings fixed and retested; measurable UX target achieved; reproducible builds independently confirmed.

### Stage 5 — Bitcoin general availability (18–24+ months)

Deliverables:

- Controlled manufacturing, signed provenance, support and incident operations.
- Published target of evaluation, audit corpus, threat model, and residual-risk register.
- Institutional multisig/policy pack only after consumer core stabilizes.
- Certification submissions where justified.

Exit gate: external launch review with authority to stop shipment.

### Stage 6 — institutional threshold and Ethereum research (parallel after core maturity)

- FROST/multisig comparative prototype with nonce and liveness analysis.
- Ethereum account-abstraction sandbox, formal policy contract, dual simulation, and semantic display study.
- ML-DSA/SLH-DSA target-hardware benchmarks and release-signing pilot.
- Chain-specific PQ migration prototypes on testnets only.

No dates should override an unmet security gate.

## 19. Team and governance

Minimum credible core team before production:

- Embedded security lead.
- Applied cryptographer.
- Bitcoin protocol engineer.
- Memory-safe systems engineers.
- Hardware/PCB and secure-element engineers.
- Side-channel/fault-injection specialist or retained laboratory.
- Formal methods engineer.
- Security UX researcher/designer.
- Build/release and supply-chain security engineer.
- Product security/incident response lead.
- Privacy and regulatory counsel.
- Independent advisory board with power to publish dissent and block release.

Security reporting must be independent of shipment revenue. Executive compensation should include remediation quality and incident transparency, not only launch date.

## 20. Decisions and rationale

| Decision | Why | Trade-off accepted |
|---|---|---|
| Bitcoin first | Smallest useful parser/protocol surface; mature offline standards | Smaller initial market and no DeFi |
| Offline signer + untrusted coordinator | Remote host compromise becomes survivable | More hardware and workflow friction |
| Trusted semantic display | Stops malicious front ends from turning signer into oracle | Requires substantial parser/UX work |
| Secure element plus open/reproducible firmware | Physical resistance and public verifiability cover different threats | Component NDA/certification complexity |
| 256-bit entropy | Eliminates realistic brute force while retaining interoperability | Does not solve seed theft or quantum-vulnerable chain signatures |
| Threshold option, not mandatory | Removes single points for high value without imposing complexity on everyone | More setup, liveness, and recovery risk |
| No blind signing | Directly addresses common drainer/UI attacks | Some DApps remain unusable |
| No wireless/network hardware | Reduces remote and protocol attack surface | Less convenience |
| Reproducible releases and transparency | Reduces trust in vendor/build pipeline | Slower releases and more engineering cost |
| PQ agility now, chain claims later | Standards can protect internal systems now; asset signatures need chain support | Cannot honestly advertise full PQ protection at launch |
| Independent implementation diversity for high value | A single firmware/parser flaw should not authorize loss | Higher procurement and operational cost |

## 21. Top unresolved research questions

1. Which secure element exposes sufficient reviewed primitives without making the firmware unverifiable or vendor-dependent?
2. Can the display/MCU/secure-element binding prove the exact displayed summary corresponds to the signed digest?
3. Which QR framing minimizes decoder complexity while supporting PSBT sizes safely?
4. Should standard recovery use BIP39 for compatibility or SLIP-0039 for threshold resilience, and how will interoperability be independently demonstrated?
5. Which anti-kleptographic nonce protocol is mature for each supported signature scheme?
6. What physical attacker cost will the product claim, and which accredited lab will reproduce it?
7. What is the safe upper bound for script/descriptor support in v1?
8. Can independent builds cover toolchain binaries through bootstrappable/reproducible techniques?
9. How will device attestation avoid becoming a tracking identifier?
10. What emergency migration is possible if a classical signature scheme becomes practically breakable before a chain upgrade?
11. Which finalized hybrid signature standard should protect release metadata and recovery artifacts?
12. How will institutional quorum policies resist colluding operators, compromised UIs, and denial of service simultaneously?

## 22. Immediate 30-day work plan

Week 1:

- Freeze v1 to Bitcoin-only offline signing.
- Write formal product security claims and non-claims.
- Define three user personas and maximum value/risk profile.
- Create the threat-model repository structure and incident database schema.
- Recruit two independent reviewers before implementation choices harden.

Week 2:

- Specify PSBT/descriptor allowlist and rejection behavior.
- Specify trusted-display fields and malicious transaction test corpus.
- Compare three secure-element families using certification scope, openness, PQ roadmap, side-channel history, lifecycle, availability, and unit economics.
- Draft entropy source/conditioning/health-test design for external review.

Week 3:

- Build a deterministic software-only transaction parser and renderer prototype.
- Add differential vectors from Bitcoin Core and at least one independent implementation.
- Start structure-aware fuzzing and publish coverage dashboards.
- Specify versioned transfer envelope and limits.

Week 4:

- Hold architecture attack workshop with outside cryptographer, hardware attacker, Bitcoin engineer, and UX researcher.
- Turn findings into release-blocking requirements with owners and verification method.
- Publish an initial security whitepaper and responsible-disclosure policy.
- Decide whether prototype evidence supports proceeding to hardware selection; do not order production tooling yet.

## 23. Research sources

### Standards and primary technical sources

- [NIST approval of FIPS 203, 204, and 205](https://www.nist.gov/news-events/news/2024/08/announcing-approval-three-federal-information-processing-standards-fips)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST post-quantum cryptography project](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography/Post-Quantum-Cryptography-Standardization)
- [NIST IR 8547: transition to PQC](https://csrc.nist.gov/pubs/ir/8547/ipd)
- [NIST SP 800-90B: entropy sources](https://csrc.nist.gov/pubs/sp/800/90/b/final)
- [NIST SP 800-57 key-management guidance](https://csrc.nist.gov/projects/key-management/key-management-guidelines)
- [NIST FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final)
- [GlobalPlatform Secure Element Protection Profile](https://globalplatform.org/specs-library/secure-element-protection-profile/)
- [OWASP Web3 Wallet Security project](https://owasp.org/www-project-web3-wallet-security/)
- [Bitcoin developer guide: wallets and offline signing](https://developer.bitcoin.org/devguide/wallets.html)
- [BIP32 hierarchical deterministic wallets](https://bips.dev/32/)
- [BIP174 Partially Signed Bitcoin Transactions](https://bips.dev/174/)
- [SLIP-0039 Shamir mnemonic shares](https://github.com/satoshilabs/slips/blob/master/slip-0039.md)
- [RFC 9591 FROST threshold signatures](https://datatracker.ietf.org/doc/html/rfc9591)
- [EIP-712 typed structured-data signing](https://eips.ethereum.org/EIPS/eip-712)
- [ERC-4337 account abstraction](https://eips.ethereum.org/EIPS/eip-4337)
- [Ethereum.org post-quantum roadmap](https://ethereum.org/roadmap/future-proofing/quantum-resistance/)
- [IETF composite ML-DSA draft tracker](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)

### Incident evidence and empirical context

- [FBI attribution of the 2025 Bybit theft](https://www.fbi.gov/investigate/cyber/alerts/2025/north-korea-responsible-for-1-5-billion-bybit-hack)
- [Ledger Connect Kit incident report](https://www.ledger.com/blog/security-incident-report)
- [Bitcoin.org Android RNG advisory](https://bitcoin.org/en/alert/2013-08-11-android)
- [Android Security team's SecureRandom analysis](https://android-developers.googleblog.com/2013/08/some-securerandom-thoughts.html)
- [Ledger Donjon: extracting seeds from hardware wallets](https://www.ledger.com/blog/extracting-seeds)
- [USENIX WOOT 2024: backdoored wallet leaking a seed through signatures](https://www.usenix.org/conference/woot24/presentation/scott)
- [Chainalysis: 2024 stolen-fund and private-key compromise analysis](https://www.chainalysis.com/blog/crypto-hacking-stolen-funds-2025/)
- [TRM Labs 2025 Crypto Crime Report](https://www.trmlabs.com/reports-and-whitepapers/2025-crypto-crime-report)

## 24. Final launch principle

The goal is not “the most secure wallet” as an untestable superlative. The goal is the most **evidence-backed, narrowly scoped, transparently evaluated signing system** the team can build. Every claim must identify its threat model, measurement, evidence, limits, and recovery consequence. If a feature cannot meet that standard, it does not ship in the high-security profile.

Detailed prevention, detection, containment, recovery, and release gates for compiler-external risks are mandatory in [`FOUNDATIONAL_SECURITY_CONTROLS.md`](FOUNDATIONAL_SECURITY_CONTROLS.md).
