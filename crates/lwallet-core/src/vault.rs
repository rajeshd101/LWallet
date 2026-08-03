use sha2::{Digest, Sha256};

use crate::OperationContext;

/// Current encrypted-vault format version.
pub const VAULT_FORMAT_VERSION: u16 = 1;

/// Authenticated metadata for an encrypted wallet vault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VaultHeader {
    /// Versioned format identifier.
    pub format_version: u16,
    /// Monotonic vault security epoch.
    pub security_epoch: u32,
    /// Commitment to the enrolled hardware root and boot policy.
    pub hardware_binding: [u8; 32],
    /// Wallet policy identifier.
    pub policy_id: [u8; 32],
    /// SHA-256 of the complete encrypted payload.
    pub ciphertext_sha256: [u8; 32],
    /// Authentication tag verified through the platform vault boundary.
    pub authentication_tag: [u8; 32],
}

impl VaultHeader {
    /// Computes domain-separated authenticated metadata.
    #[must_use]
    pub fn authentication_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"LWallet/encrypted-vault/v1\0");
        hasher.update(self.format_version.to_be_bytes());
        hasher.update(self.security_epoch.to_be_bytes());
        hasher.update(self.hardware_binding);
        hasher.update(self.policy_id);
        hasher.update(self.ciphertext_sha256);
        hasher.finalize().into()
    }
}

/// Hardware-backed vault-authentication boundary.
pub trait VaultAuthenticator {
    /// Verifies the vault tag using a non-exportable platform wrapping key.
    fn verify(&self, digest: &[u8; 32], tag: &[u8; 32]) -> bool;
}

/// Vault rejection reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultError {
    /// Vault format is unsupported.
    UnsupportedFormat,
    /// Vault is bound to different hardware or boot policy.
    HardwareBindingMismatch,
    /// Vault attempts to roll back protected state.
    SecurityRollback,
    /// Hardware-backed authentication failed.
    AuthenticationFailed,
}

/// Proof that an encrypted vault passed binding, rollback and authentication checks.
#[derive(Debug, Eq, PartialEq)]
pub struct VaultAuthorization {
    policy_id: [u8; 32],
    hardware_binding: [u8; 32],
    ciphertext_sha256: [u8; 32],
    security_epoch: u32,
    context: OperationContext,
}

impl VaultAuthorization {
    /// Returns the authenticated wallet policy identifier.
    #[must_use]
    pub const fn policy_id(&self) -> [u8; 32] {
        self.policy_id
    }

    /// Returns the operation context authenticated with this vault.
    #[must_use]
    pub const fn context(&self) -> &OperationContext {
        &self.context
    }

    /// Returns the authenticated hardware binding.
    #[must_use]
    pub const fn hardware_binding(&self) -> &[u8; 32] {
        &self.hardware_binding
    }

    /// Returns the authenticated ciphertext commitment.
    #[must_use]
    pub const fn ciphertext_sha256(&self) -> &[u8; 32] {
        &self.ciphertext_sha256
    }

    /// Returns the authenticated security epoch.
    #[must_use]
    pub const fn security_epoch(&self) -> u32 {
        self.security_epoch
    }
}

impl Drop for VaultAuthorization {
    fn drop(&mut self) {}
}

/// Evaluates an encrypted vault without exposing a bypass token.
///
/// # Errors
///
/// Returns [`VaultError`] when format, binding, epoch, or hardware-backed
/// authentication checks fail. Failure must keep the vault locked.
pub fn evaluate_vault(
    header: &VaultHeader,
    expected_hardware_binding: [u8; 32],
    minimum_security_epoch: u32,
    context: OperationContext,
    authenticator: &impl VaultAuthenticator,
) -> Result<VaultAuthorization, VaultError> {
    if header.format_version != VAULT_FORMAT_VERSION {
        return Err(VaultError::UnsupportedFormat);
    }
    if header.hardware_binding != expected_hardware_binding {
        return Err(VaultError::HardwareBindingMismatch);
    }
    if header.security_epoch < minimum_security_epoch {
        return Err(VaultError::SecurityRollback);
    }
    if header.policy_id != context.policy_id || header.hardware_binding != context.boot_measurement
    {
        return Err(VaultError::HardwareBindingMismatch);
    }
    if !authenticator.verify(&header.authentication_digest(), &header.authentication_tag) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(VaultAuthorization {
        policy_id: header.policy_id,
        hardware_binding: header.hardware_binding,
        ciphertext_sha256: header.ciphertext_sha256,
        security_epoch: header.security_epoch,
        context,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestAuthenticator(bool);

    impl VaultAuthenticator for TestAuthenticator {
        fn verify(&self, _digest: &[u8; 32], _tag: &[u8; 32]) -> bool {
            self.0
        }
    }

    fn header() -> VaultHeader {
        VaultHeader {
            format_version: VAULT_FORMAT_VERSION,
            security_epoch: 3,
            hardware_binding: [1; 32],
            policy_id: [2; 32],
            ciphertext_sha256: [3; 32],
            authentication_tag: [4; 32],
        }
    }

    fn context() -> OperationContext {
        OperationContext {
            session_id: [9; 16],
            policy_id: [2; 32],
            boot_measurement: [1; 32],
            authorization_counter: 7,
        }
    }

    #[test]
    fn valid_vault_yields_authorization() {
        let result = evaluate_vault(&header(), [1; 32], 3, context(), &TestAuthenticator(true));
        assert!(matches!(result, Ok(value) if value.policy_id() == [2; 32]));
    }

    #[test]
    fn hardware_binding_cannot_be_bypassed() {
        assert_eq!(
            evaluate_vault(&header(), [9; 32], 3, context(), &TestAuthenticator(true)),
            Err(VaultError::HardwareBindingMismatch)
        );
    }

    #[test]
    fn rollback_is_rejected() {
        assert_eq!(
            evaluate_vault(&header(), [1; 32], 4, context(), &TestAuthenticator(true)),
            Err(VaultError::SecurityRollback)
        );
    }

    #[test]
    fn invalid_authentication_is_rejected() {
        assert_eq!(
            evaluate_vault(&header(), [1; 32], 3, context(), &TestAuthenticator(false)),
            Err(VaultError::AuthenticationFailed)
        );
    }
}
