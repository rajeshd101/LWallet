use crate::{
    DisplayCommitment, HardwareAuthorization, QuorumAuthorization, RiskClassification,
    VaultAuthorization,
};

/// Signer session state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionState {
    /// No request is active.
    Empty,
    /// Canonical transaction and policy were approved for display.
    PolicyApproved,
    /// User has reviewed and physically approved the display commitment.
    UserApproved,
    /// A single secure-element command was emitted.
    CommandIssued,
    /// Session was aborted and cannot resume.
    Aborted,
}

/// Command accepted by the future secure-element gateway.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecureElementCommand {
    /// Unique session identifier.
    pub session_id: [u8; 16],
    /// Exact transaction digest authorized by policy.
    pub transaction_digest: [u8; 32],
    /// Exact display commitment approved by the user.
    pub display_commitment: [u8; 32],
    /// Committed wallet policy.
    pub policy_id: [u8; 32],
    /// Approved derivation-key identifier, not an arbitrary path.
    pub key_id: u32,
}

/// Policy-approved material loaded into one signer session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovedRequest {
    /// Unique session identifier.
    pub session_id: [u8; 16],
    /// Exact transaction digest.
    pub transaction_digest: [u8; 32],
    /// Exact display commitment.
    pub display_commitment: DisplayCommitment,
    /// Committed wallet policy identifier.
    pub policy_id: [u8; 32],
    /// Approved key identifier.
    pub key_id: u32,
}

/// Approval-state failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApprovalError {
    /// Operation is not allowed in the current state.
    InvalidState,
    /// User approved a different display commitment.
    CommitmentMismatch,
    /// Risk classification requires quorum authorization that is absent or mismatched.
    QuorumRequired,
}

/// Fail-closed authorization state machine.
#[derive(Debug, Eq, PartialEq)]
pub struct ApprovalSession {
    state: SessionState,
    session_id: [u8; 16],
    transaction_digest: [u8; 32],
    display_commitment: [u8; 32],
    policy_id: [u8; 32],
    key_id: u32,
}

impl ApprovalSession {
    /// Creates an empty session.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            state: SessionState::Empty,
            session_id: [0; 16],
            transaction_digest: [0; 32],
            display_commitment: [0; 32],
            policy_id: [0; 32],
            key_id: 0,
        }
    }

    /// Returns current state.
    #[must_use]
    pub const fn state(self) -> SessionState {
        self.state
    }

    /// Loads a policy-approved request.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::InvalidState`] if the session is not empty.
    pub fn load(
        &mut self,
        hardware: HardwareAuthorization,
        vault: VaultAuthorization,
        risk: RiskClassification,
        quorum: Option<QuorumAuthorization>,
        request: ApprovedRequest,
    ) -> Result<(), ApprovalError> {
        if self.state != SessionState::Empty {
            return Err(ApprovalError::InvalidState);
        }
        if vault.policy_id() != request.policy_id
            || hardware.context() != vault.context()
            || hardware.context().policy_id != request.policy_id
            || hardware.context().session_id != request.session_id
        {
            return Err(ApprovalError::InvalidState);
        }
        if risk.high_value {
            let quorum = quorum.ok_or(ApprovalError::QuorumRequired)?;
            if quorum.context() != hardware.context() || quorum.approvals() < risk.required_quorum {
                return Err(ApprovalError::QuorumRequired);
            }
        }
        drop(hardware);
        drop(vault);
        self.session_id = request.session_id;
        self.transaction_digest = request.transaction_digest;
        self.display_commitment = request.display_commitment.to_bytes();
        self.policy_id = request.policy_id;
        self.key_id = request.key_id;
        self.state = SessionState::PolicyApproved;
        Ok(())
    }

    /// Records physical approval of the exact display commitment.
    ///
    /// # Errors
    ///
    /// Returns an [`ApprovalError`] for invalid state or commitment mismatch.
    pub fn approve_display(&mut self, observed: [u8; 32]) -> Result<(), ApprovalError> {
        if self.state != SessionState::PolicyApproved {
            return Err(ApprovalError::InvalidState);
        }
        if observed != self.display_commitment {
            self.abort();
            return Err(ApprovalError::CommitmentMismatch);
        }
        self.state = SessionState::UserApproved;
        Ok(())
    }

    /// Emits exactly one typed command.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::InvalidState`] without exact user approval.
    pub fn issue_command(&mut self) -> Result<SecureElementCommand, ApprovalError> {
        if self.state != SessionState::UserApproved {
            return Err(ApprovalError::InvalidState);
        }
        self.state = SessionState::CommandIssued;
        Ok(SecureElementCommand {
            session_id: self.session_id,
            transaction_digest: self.transaction_digest,
            display_commitment: self.display_commitment,
            policy_id: self.policy_id,
            key_id: self.key_id,
        })
    }

    /// Aborts and clears all authorization material.
    pub fn abort(&mut self) {
        self.session_id.fill(0);
        self.transaction_digest.fill(0);
        self.display_commitment.fill(0);
        self.policy_id.fill(0);
        self.key_id = 0;
        self.state = SessionState::Aborted;
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        ApprovalSet, CapabilityState, HardwareEvidence, HardwarePlatform, HighValuePolicy, Network,
        OperationContext, Policy, QuorumPolicy, RiskClassification, RiskIndicators,
        TransactionSummary, VAULT_FORMAT_VERSION, VaultAuthenticator, VaultHeader, classify_risk,
        evaluate_hardware, evaluate_vault,
    };

    use super::*;

    fn commitment() -> DisplayCommitment {
        let policy = Policy {
            policy_id: [4; 32],
            network: Network::Bitcoin,
            max_fee_sat: 10,
            max_fee_rate_sat_vb: 10,
            max_external_outputs: 0,
            require_change: false,
        };
        let summary = TransactionSummary::<0>::new([1; 32], Network::Bitcoin, 10, 1, 1);
        match policy.authorize(summary) {
            Ok(authorization) => crate::compute_display_commitment(&authorization),
            Err(_) => crate::compute_display_commitment(
                &Policy {
                    max_fee_sat: u64::MAX,
                    ..policy
                }
                .authorize(TransactionSummary::<0>::new(
                    [1; 32],
                    Network::Bitcoin,
                    10,
                    0,
                    1,
                ))
                .unwrap_or_else(|_| unreachable!()),
            ),
        }
    }

    fn hardware() -> Option<HardwareAuthorization> {
        evaluate_hardware(
            HardwareEvidence {
                platform: HardwarePlatform::AppleSilicon,
                physical_machine: CapabilityState::Verified,
                hardware_root_healthy: CapabilityState::Verified,
                secure_boot: CapabilityState::Verified,
                measured_boot: CapabilityState::Verified,
                non_exportable_wrapping_key: CapabilityState::Verified,
                full_disk_encryption: CapabilityState::Verified,
                iommu: CapabilityState::Verified,
                hardware_rng: CapabilityState::Verified,
                memory_protection: CapabilityState::Verified,
                local_user_presence: CapabilityState::Verified,
                offline: CapabilityState::Verified,
                maintained: CapabilityState::Verified,
            },
            operation_context(),
        )
        .ok()
    }

    fn operation_context() -> OperationContext {
        OperationContext {
            session_id: [1; 16],
            policy_id: [4; 32],
            boot_measurement: [8; 32],
            authorization_counter: 1,
        }
    }

    struct TestVaultAuthenticator;

    impl VaultAuthenticator for TestVaultAuthenticator {
        fn verify(&self, _digest: &[u8; 32], _tag: &[u8; 32]) -> bool {
            true
        }
    }

    fn vault() -> Option<VaultAuthorization> {
        evaluate_vault(
            &VaultHeader {
                format_version: VAULT_FORMAT_VERSION,
                security_epoch: 1,
                hardware_binding: [8; 32],
                policy_id: [4; 32],
                ciphertext_sha256: [7; 32],
                authentication_tag: [6; 32],
            },
            [8; 32],
            1,
            operation_context(),
            &TestVaultAuthenticator,
        )
        .ok()
    }

    fn low_risk() -> Option<RiskClassification> {
        classify_risk(
            HighValuePolicy {
                absolute_threshold_sat: 1_000,
                balance_threshold_bps: 5_000,
                daily_threshold_sat: 1_000,
                required_quorum: 2,
            },
            1,
            1_000,
            0,
            RiskIndicators::default(),
        )
        .ok()
    }

    #[test]
    fn cannot_issue_before_user_approval() {
        let mut session = ApprovalSession::empty();
        let hardware = hardware();
        let vault = vault();
        let risk = low_risk();
        assert!(hardware.is_some() && vault.is_some() && risk.is_some());
        if let (Some(hardware), Some(vault), Some(risk)) = (hardware, vault, risk) {
            assert!(
                session
                    .load(
                        hardware,
                        vault,
                        risk,
                        None,
                        ApprovedRequest {
                            session_id: [1; 16],
                            transaction_digest: [2; 32],
                            display_commitment: commitment(),
                            policy_id: [4; 32],
                            key_id: 7,
                        }
                    )
                    .is_ok()
            );
        }
        assert_eq!(session.issue_command(), Err(ApprovalError::InvalidState));
    }

    #[test]
    fn mismatch_aborts_session() {
        let mut session = ApprovalSession::empty();
        let hardware = hardware();
        let vault = vault();
        let risk = low_risk();
        assert!(hardware.is_some() && vault.is_some() && risk.is_some());
        if let (Some(hardware), Some(vault), Some(risk)) = (hardware, vault, risk) {
            assert!(
                session
                    .load(
                        hardware,
                        vault,
                        risk,
                        None,
                        ApprovedRequest {
                            session_id: [1; 16],
                            transaction_digest: [2; 32],
                            display_commitment: commitment(),
                            policy_id: [4; 32],
                            key_id: 7,
                        }
                    )
                    .is_ok()
            );
        }
        assert_eq!(
            session.approve_display([9; 32]),
            Err(ApprovalError::CommitmentMismatch)
        );
        assert_eq!(session.state(), SessionState::Aborted);
    }

    #[test]
    fn command_can_only_be_issued_once() {
        let mut session = ApprovalSession::empty();
        let commitment = commitment();
        let hardware = hardware();
        let vault = vault();
        let risk = low_risk();
        assert!(hardware.is_some() && vault.is_some() && risk.is_some());
        if let (Some(hardware), Some(vault), Some(risk)) = (hardware, vault, risk) {
            assert!(
                session
                    .load(
                        hardware,
                        vault,
                        risk,
                        None,
                        ApprovedRequest {
                            session_id: [1; 16],
                            transaction_digest: [2; 32],
                            display_commitment: commitment,
                            policy_id: [4; 32],
                            key_id: 7,
                        },
                    )
                    .is_ok()
            );
        }
        assert!(session.approve_display(commitment.to_bytes()).is_ok());
        assert!(session.issue_command().is_ok());
        assert_eq!(session.issue_command(), Err(ApprovalError::InvalidState));
    }

    #[test]
    fn high_value_requires_bound_quorum() {
        let risk = classify_risk(
            HighValuePolicy {
                absolute_threshold_sat: 100,
                balance_threshold_bps: 500,
                daily_threshold_sat: 100,
                required_quorum: 2,
            },
            100,
            1_000,
            0,
            RiskIndicators::default(),
        );
        assert!(matches!(risk, Ok(value) if value.high_value));
        if let (Some(hardware), Some(vault), Ok(risk)) = (hardware(), vault(), risk) {
            let mut session = ApprovalSession::empty();
            assert_eq!(
                session.load(
                    hardware,
                    vault,
                    risk,
                    None,
                    ApprovedRequest {
                        session_id: [1; 16],
                        transaction_digest: [2; 32],
                        display_commitment: commitment(),
                        policy_id: [4; 32],
                        key_id: 7,
                    },
                ),
                Err(ApprovalError::QuorumRequired)
            );
        }

        let approvals = ApprovalSet::new(QuorumPolicy {
            threshold: 2,
            participants: 3,
        });
        assert!(approvals.is_ok());
        if let (Some(hardware), Some(vault), Ok(risk), Ok(mut approvals)) =
            (hardware(), vault(), risk, approvals)
        {
            assert!(approvals.approve(0).is_ok());
            assert!(approvals.approve(2).is_ok());
            let quorum = approvals.authorize(operation_context());
            assert!(quorum.is_ok());
            if let Ok(quorum) = quorum {
                let mut session = ApprovalSession::empty();
                assert!(
                    session
                        .load(
                            hardware,
                            vault,
                            risk,
                            Some(quorum),
                            ApprovedRequest {
                                session_id: [1; 16],
                                transaction_digest: [2; 32],
                                display_commitment: commitment(),
                                policy_id: [4; 32],
                                key_id: 7,
                            },
                        )
                        .is_ok()
                );
            }
        }
    }
}
