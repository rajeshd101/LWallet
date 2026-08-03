use sha2::{Digest, Sha256};

/// Signed firmware metadata consumed by immutable boot code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirmwareManifest<const SIGNATURE_BYTES: usize> {
    /// Hardware model identifier.
    pub hardware_model: u32,
    /// Firmware semantic version encoded by the release process.
    pub firmware_version: u32,
    /// Monotonic security epoch.
    pub security_epoch: u32,
    /// Minimum compatible bootloader version.
    pub minimum_bootloader: u32,
    /// SHA-256 of the firmware payload.
    pub payload_sha256: [u8; 32],
    /// SHA-256 of the source revision and dependency lock.
    pub source_sha256: [u8; 32],
    /// Release authorization bytes interpreted by the selected verifier.
    pub release_signature: [u8; SIGNATURE_BYTES],
}

impl<const SIGNATURE_BYTES: usize> FirmwareManifest<SIGNATURE_BYTES> {
    /// Computes the domain-separated signed message.
    #[must_use]
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"LWallet/firmware-manifest/v1\0");
        hasher.update(self.hardware_model.to_be_bytes());
        hasher.update(self.firmware_version.to_be_bytes());
        hasher.update(self.security_epoch.to_be_bytes());
        hasher.update(self.minimum_bootloader.to_be_bytes());
        hasher.update(self.payload_sha256);
        hasher.update(self.source_sha256);
        hasher.finalize().into()
    }
}

/// Cryptographic release-verifier boundary implemented by immutable boot code.
pub trait ReleaseVerifier<const SIGNATURE_BYTES: usize> {
    /// Returns true only for a valid threshold-authorized release signature.
    fn verify(&self, digest: &[u8; 32], signature: &[u8; SIGNATURE_BYTES]) -> bool;
}

/// Boot decision or exact rejection reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootDecision {
    /// Manifest is authorized and may boot.
    Allow,
    /// Firmware targets another hardware model.
    WrongHardware,
    /// Firmware requires a newer bootloader.
    BootloaderTooOld,
    /// Firmware attempts a security-epoch rollback.
    SecurityRollback,
    /// Installed payload does not match the manifest.
    PayloadMismatch,
    /// Release authorization is invalid.
    InvalidReleaseSignature,
}

/// Evaluates all fail-closed firmware checks.
#[must_use]
pub fn evaluate_firmware<const SIGNATURE_BYTES: usize>(
    manifest: &FirmwareManifest<SIGNATURE_BYTES>,
    installed_payload_sha256: [u8; 32],
    hardware_model: u32,
    bootloader_version: u32,
    minimum_security_epoch: u32,
    verifier: &impl ReleaseVerifier<SIGNATURE_BYTES>,
) -> BootDecision {
    if manifest.hardware_model != hardware_model {
        return BootDecision::WrongHardware;
    }
    if bootloader_version < manifest.minimum_bootloader {
        return BootDecision::BootloaderTooOld;
    }
    if manifest.security_epoch < minimum_security_epoch {
        return BootDecision::SecurityRollback;
    }
    if manifest.payload_sha256 != installed_payload_sha256 {
        return BootDecision::PayloadMismatch;
    }
    if !verifier.verify(&manifest.signing_digest(), &manifest.release_signature) {
        return BootDecision::InvalidReleaseSignature;
    }
    BootDecision::Allow
}

/// Privacy-preserving local record of one authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditReceipt {
    /// Request/session identifier.
    pub request_id: [u8; 16],
    /// Wallet-scoped policy identifier.
    pub policy_id: [u8; 32],
    /// Firmware measurement.
    pub firmware_sha256: [u8; 32],
    /// Transaction commitment.
    pub transaction_digest: [u8; 32],
    /// User-approved display commitment.
    pub display_commitment: [u8; 32],
    /// Protected user-presence counter.
    pub presence_counter: u64,
}

impl AuditReceipt {
    /// Computes a domain-separated digest for a separate receipt key.
    #[must_use]
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"LWallet/audit-receipt/v1\0");
        hasher.update(self.request_id);
        hasher.update(self.policy_id);
        hasher.update(self.firmware_sha256);
        hasher.update(self.transaction_digest);
        hasher.update(self.display_commitment);
        hasher.update(self.presence_counter.to_be_bytes());
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestVerifier(bool);

    impl ReleaseVerifier<64> for TestVerifier {
        fn verify(&self, _digest: &[u8; 32], _signature: &[u8; 64]) -> bool {
            self.0
        }
    }

    fn manifest() -> FirmwareManifest<64> {
        FirmwareManifest {
            hardware_model: 7,
            firmware_version: 2,
            security_epoch: 4,
            minimum_bootloader: 3,
            payload_sha256: [1; 32],
            source_sha256: [2; 32],
            release_signature: [3; 64],
        }
    }

    #[test]
    fn accepts_only_complete_valid_chain() {
        assert_eq!(
            evaluate_firmware(&manifest(), [1; 32], 7, 3, 4, &TestVerifier(true)),
            BootDecision::Allow
        );
    }

    #[test]
    fn rejects_security_rollback_before_signature_check() {
        assert_eq!(
            evaluate_firmware(&manifest(), [1; 32], 7, 3, 5, &TestVerifier(true)),
            BootDecision::SecurityRollback
        );
    }

    #[test]
    fn rejects_invalid_release_signature() {
        assert_eq!(
            evaluate_firmware(&manifest(), [1; 32], 7, 3, 4, &TestVerifier(false)),
            BootDecision::InvalidReleaseSignature
        );
    }
}
