# LWallet Foundational Security Controls

Status: mandatory engineering baseline  
Applies to: architecture, firmware, hardware, manufacturing, companion software, releases, and recovery

## Core rule

No single defense is trusted. Every catastrophic failure must require defeating at least two independent controls, and every control must have a defined verification method and release gate.

```text
Prevent -> Detect -> Contain -> Recover -> Prove
```

Security requirements are written before implementation. Each requirement must include:

- protected asset;
- attacker capability;
- invariant;
- preventive control;
- detection control;
- failure containment;
- recovery action;
- automated or independent verification;
- accountable owner;
- release-blocking severity.

## 1. Flawed cryptography

### Prevent

- Never design proprietary ciphers, hashes, signature schemes, KDFs, secret sharing, nonce algorithms, or hybrid PQ constructions.
- Maintain an approved-cryptography registry containing exact algorithm, parameter set, library, version, protocol purpose, key lifetime, security level, side-channel properties, and migration plan.
- Use chain-mandated signature algorithms only for blockchain authorization.
- Use NIST-standardized PQ algorithms only for approved internal purposes; do not claim chain-level quantum resistance without chain support.
- Require domain separation for every hash, MAC, signature, KDF, derivation, and transcript.
- Require canonical serialization before hashing or signing.
- Use deterministic nonces where the signature standard permits; add a reviewed anti-kleptographic nonce protocol where mature.
- Keep cryptographic APIs narrow: callers request a defined operation, never raw “sign arbitrary hash.”
- Cryptographic agility must be versioned and signed. An attacker cannot negotiate a weaker algorithm.

### Detect and prove

- Two independent cryptographers review the design before code is accepted.
- Use official known-answer tests and adversarial negative vectors.
- Differential-test against at least two independent implementations.
- Formally specify signature transcripts, derivation, recovery, and update verification.
- Run constant-time analysis and physical leakage testing on final hardware.
- Require a second independent audit after implementation, covering the exact release commit.

### Contain and recover

- Isolate cryptographic implementations behind small interfaces.
- Version stored keys and artifacts so migrations can run in parallel.
- Maintain an emergency key-rotation and asset-migration procedure.
- A cryptographic failure blocks release or triggers signed emergency guidance; it is never treated as an ordinary bug.

## 2. Weak entropy

### Prevent

- Enforce at least 256 bits of cryptographically secure root entropy. Users cannot select a weaker mode.
- Combine independent secure-element and MCU entropy sources through a reviewed domain-separated extractor.
- Perform startup and continuous health tests based on a documented physical entropy model.
- Optional dice/coin input may strengthen device entropy but never replaces device sources.
- Reject brain wallets, user-authored mnemonics, timestamps, PIN/password seeds, vanity generation, incomplete dice ceremonies, and application PRNGs.
- Production builds contain no deterministic RNG switch, debug seed, fallback constant, or “continue anyway” path.
- Key creation fails closed if any required entropy source or health test fails.

### Detect and prove

- Independent SP 800-90B-aligned entropy assessment of source, digitizer, conditioner, health tests, and min-entropy claim.
- Statistical testing during design and manufacturing, without treating statistical tests as proof of unpredictability.
- Hardware-in-the-loop tests for cold boot, brownout, rapid reboot, first boot, low voltage, temperature extremes, and clock faults.
- Test that repeated initialization across a large device sample produces no collisions or detectable source bias.
- Firmware tests prove production binaries cannot enter deterministic test mode.

### Contain and recover

- Record non-secret entropy-source version and health status in a local attested device report.
- Maintain a security-epoch mechanism that can reject affected firmware.
- If an entropy defect is discovered, stop wallet creation immediately and issue a signed migration tool that generates new keys and moves assets.

## 3. Malicious dependencies

### Prevent

- Minimize dependencies; prefer small, reviewed, `no_std` crates.
- Pin every dependency and toolchain by cryptographic digest.
- Vendor security-critical dependencies into the reviewed source tree.
- Disable build scripts, procedural macros, default features, and transitive features unless explicitly approved.
- Prohibit runtime downloads, dynamic plugins, CDN code, remote fonts, and unsigned assets in trusted components.
- Separate development tools from production dependency graphs.
- Maintain an SBOM with source, maintainer, license, review status, and reachable functionality.
- New dependencies require security ownership, code review, provenance review, and a removal plan.

### Detect and prove

- CI compares lockfile, dependency graph, feature graph, and generated code against the approved baseline.
- Run vulnerability, abandoned-package, typosquatting, license, secret, and provenance checks.
- Review the source diff for every dependency update; never merge based only on a version number or automated bot approval.
- Build with network access disabled and fail on undeclared inputs.
- Fuzz dependency entry points reachable from untrusted input.

### Contain and recover

- Dependency code runs behind minimal interfaces and least privilege.
- The offline signer has no network stack, package manager, shell, interpreter, or dynamic loader.
- Maintain reproducible rollback/migration paths for a compromised dependency without allowing firmware security-epoch downgrade.

## 4. Unsafe-code errors

### Prevent

- Stable Rust is mandatory for security-critical code.
- Every crate uses `#![deny(unsafe_code)]` unless it is an approved boundary crate.
- Unsafe code is confined to boot, register access, secure-element FFI, and reviewed cryptographic assembly.
- One unsafe module performs one narrow job and exposes a safe API with documented invariants.
- No raw pointers, unchecked indexing, uninitialized memory, transmute, or FFI inside parsers and policy code.
- Avoid heap allocation in secret handling and external-input parsing where practical.
- Use fixed-capacity buffers, checked arithmetic, explicit zeroization, and bounded recursion/state.

### Detect and prove

- CI fails when unsafe usage increases without an approved exception record.
- Generate an unsafe-code inventory with owner, rationale, invariants, reviewer, and test coverage.
- Two-person review is mandatory for unsafe and FFI changes.
- Run Miri where supported, sanitizers on host builds, static analysis, property tests, fuzzing, and hardware-in-the-loop tests.
- Validate C ABI sizes, alignment, ownership, lifetime, error values, and buffer boundaries on both sides of every FFI call.

### Contain and recover

- Place boundary crates in separate packages with no parsing or policy responsibility.
- Treat a memory-safety finding in a signing boundary as critical even without a demonstrated exploit.
- Wipe volatile secret material and reset into a safe state after invariant violations or panic.

## 5. Side-channel leakage

### Prevent

- Use constant-time, side-channel-reviewed cryptographic implementations.
- No secret-dependent branches, table indices, memory access, loop counts, error timing, or display behavior.
- Use secure-element hardware with a relevant current evaluation, while treating certification as partial evidence.
- Apply algorithm-appropriate masking/blinding, scalar randomization, and power/EM countermeasures.
- Keep keys inside the secure element; authenticate and encrypt sensitive inter-chip communication.
- Minimize secret lifetime in MCU registers and RAM; disable secret-bearing logs, dumps, debug, and telemetry.
- Do not expose signing operations as an unlimited physical oracle; rate-limit and require authorization.
- Use deterministic or anti-kleptographic nonce generation to prevent firmware from leaking keys through signatures.

### Detect and prove

- Measure timing across adversarial inputs and key classes.
- Perform TVLA-style leakage assessment plus key-recovery attempts; leakage detection alone is not sufficient.
- Independent laboratory tests power, EM, cache/timing, acoustic where relevant, and single/multiple trace attacks.
- Repeat assessment on production PCB, enclosure, power path, compiler, optimization settings, and firmware—not only a development board.
- Re-test after crypto, compiler, chip, layout, power, or manufacturing changes.

### Contain and recover

- High-value mode requires threshold authorization across independently implemented devices, so extraction of one signer cannot spend.
- Strong passphrases may provide defense-in-depth for stolen-device scenarios but never replace threshold custody.
- Publish the tested physical attacker budget and residual limitations.

## 6. Deceptive transaction displays

### Prevent

- Treat the host, companion app, backend, RPC response, token metadata, and transaction labels as malicious.
- The signer independently parses canonical transaction bytes and recomputes the exact signing digest.
- The trusted display is physically controlled by authenticated signer firmware.
- Bind the displayed semantic summary cryptographically to the signed digest.
- Never sign an arbitrary hash or opaque message.
- Show network, asset, full recipient, amount, fee, change, contract, method, authority granted, expiry, and material state changes.
- Determine Bitcoin change from the committed descriptor, not host labels.
- Resolve Ethereum semantics only from locally verified schemas and independent simulation; unsupported semantics fail closed.
- Prohibit blind signing, unlimited approvals, and partial address comparison in the high-security profile.
- Require verified address-book commitments or out-of-band recipient pairing for high-value transfers.

### Detect and prove

- Maintain a malicious-transaction corpus: changed recipient, fake change, fee theft, wrong network, proxy upgrade, delegatecall, multicall nesting, unlimited approval, replayable typed data, and poisoned address history.
- Differential-test parsing and sighash against independent chain implementations.
- Fuzz every transport and transaction parser with hard memory/time/depth bounds.
- Conduct adversarial usability studies; measure whether real users reject malicious requests under time pressure.
- A green indicator means policy compliance, never merely syntactic validity.

### Contain and recover

- Spending limits, allowlists, cooling periods, velocity limits, and threshold approval cap a deceived user's loss.
- Signed audit receipts allow independent reconstruction of what the signer displayed and approved without exposing secrets.
- Unknown or changed contract implementations require a new explicit trust ceremony.

## 7. Compromised builds and releases

### Prevent

- Use hermetic builds with no undeclared network access.
- Pin compiler, linker, dependencies, build container, configuration, and generated inputs by digest.
- Make production firmware bit-for-bit reproducible.
- Separate source approval, build, release approval, artifact publication, and website/CDN privileges.
- Release authorization requires threshold keys held in independent HSM/security domains.
- No developer laptop, CI administrator, or package-registry credential can release alone.
- Firmware manifests bind device model, hardware revision, version, security epoch, source commit, dependency lock digest, builder provenance, and payload digest.
- Immutable boot trust, measured boot, signed updates, and anti-rollback are mandatory.
- Production signing keys are never available to general CI jobs.

### Detect and prove

- Build every release on at least two independent infrastructures.
- Publish source, build instructions, SBOM, provenance, artifact digests, and transparency-log entry before broad rollout.
- Require at least three independent reproducibility confirmations for release candidates.
- Device displays firmware measurement/security epoch and verifies the entire boot chain.
- Monitor source control, build identity, package registry, DNS/CDN, signing systems, and external-service access.
- Conduct red-team exercises for stolen sessions, malicious maintainers, poisoned compilers, compromised CI actions, and departed employee access.

### Contain and recover

- Stage rollouts with canary cohorts and a delay for independent verification.
- Signed revocation metadata and emergency advisories are distributed through multiple independent channels.
- Security epochs prevent rollback to known-vulnerable firmware.
- A minimal recovery boot path can install verified firmware but cannot sign transactions.
- Maintain a practiced stolen-release-key and malicious-update incident plan, including asset migration guidance.

## 8. Hardware fault injection

### Prevent

- Select secure elements designed and evaluated for voltage, clock, EM, temperature, and optical fault resistance.
- Use independent voltage/clock monitors, brownout reset, watchdogs, sensors, glitch filtering, and redundant critical checks.
- Verify critical conditions twice using diverse code paths and compare results before signing, updating, unlocking, or changing counters.
- Authenticate firmware and data before use; verify again immediately before irreversible operations.
- Protect PIN counters, boot state, security epoch, and policy state against torn writes and replay.
- Use monotonic counters and authenticated storage with transactional updates.
- Disable production debug irreversibly; destroy manufacturing unlock material.
- Avoid exposing sensitive buses and test pads; authenticate inter-chip messages.
- On detected abnormal conditions, abort without producing a signature and reset to a safe state.

### Detect and prove

- Hardware-in-the-loop campaigns cover voltage/clock glitches, EM pulses, laser, thermal extremes, rapid resets, power interruption, memory disturbance, and malformed bus traffic.
- Test every critical branch: secure boot, PIN attempt counter, seed access, firmware verification, anti-rollback, transaction policy, and wipe.
- Use independent invasive and non-invasive laboratories on production-equivalent units.
- Fault testing must attempt complete key extraction or unauthorized signing, not merely demonstrate that the device resets.
- Repeat after silicon revision, PCB layout, enclosure, bootloader, compiler, and security-critical firmware changes.

### Contain and recover

- A successful fault against one signer cannot spend a high-value vault because threshold devices use independent hardware and implementations.
- Tamper/fault events increment protected state, impose cooldown, and can require recovery-based reauthorization.
- Publish the physical threat model and tested cost; never say “tamper-proof.”

## 9. Cross-cutting release gates

| Gate | Required evidence | Blocks release when |
|---|---|---|
| Cryptography | Design review, official vectors, differential tests, implementation audit | Unknown composition, custom primitive, unresolved high finding |
| Entropy | Source model, independent assessment, health/fault tests | Any fallback, weak option, unexplained correlation or failure |
| Dependencies | SBOM, pinned graph, reviewed diffs, hermetic build | Unreviewed reachable dependency or runtime download |
| Memory safety | Unsafe inventory, Miri/sanitizers/fuzzing, FFI review | New unjustified unsafe or reachable memory corruption |
| Side channels | Constant-time review and production-hardware lab report | Usable key leakage within published attacker budget |
| Transaction integrity | Differential parser tests and adversarial UX results | Opaque signing or display/digest mismatch |
| Build integrity | Reproducibility, provenance, threshold release proof | Unreproducible binary or single-party release path |
| Physical faults | Independent key-extraction/authorization campaign | Fault bypasses boot, counter, policy, or signing authorization |

## 10. Architecture acceptance test

Before writing production firmware, answer “yes” with evidence to all questions:

1. Can a fully compromised companion computer cause the signer to sign an undisplayed transaction?
2. Can one compromised dependency publish production firmware?
3. Can one employee or release key authorize an update?
4. Can entropy failure silently continue wallet generation?
5. Can any production interface request an arbitrary signature/hash?
6. Can one stolen device spend a high-value vault?
7. Can a faulted PIN counter or rollback state expose the seed?
8. Can an independent party reproduce the firmware and verify its source?
9. Can the product recover from a broken algorithm, key, update, or vendor disappearance?
10. Is every security claim linked to a reproducible test, audit, certificate scope, or published limitation?

Any “yes” to questions 1–7 or “no” to questions 8–10 blocks architecture approval.

## 11. Implementation order

1. Freeze threat model and security invariants.
2. Create approved cryptography and dependency registries.
3. Build the canonical transaction specification and hostile-input corpus.
4. Build a software-only Rust parser/policy/display model with no signing key.
5. Add property tests, differential tests, fuzzing, and formal models.
6. Design entropy and secure-element protocols; obtain external review.
7. Design reproducible build, secure boot, update, and release governance before hardware prototypes.
8. Prototype hardware and run early leakage/fault assessment before PCB freeze.
9. Integrate signing only after display-to-digest binding is verified.
10. Run independent audits, physical labs, supply-chain red team, recovery drills, and adversarial UX testing.
11. Ship only when every release gate has evidence and no unresolved critical/high finding remains.

## Final rule

The compiler is one control. LWallet security comes from a system in which cryptography, entropy, source dependencies, unsafe boundaries, physical leakage, user authorization, build provenance, and hardware behavior are each independently constrained and continuously attacked before adversaries get the opportunity.
