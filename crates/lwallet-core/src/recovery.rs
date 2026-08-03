use crate::OperationContext;

/// Recovery-share distribution policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryPolicy {
    /// Minimum distinct shares required.
    pub threshold: u8,
    /// Total shares issued.
    pub total: u8,
}

impl RecoveryPolicy {
    /// Validates a threshold/total configuration.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.threshold >= 2 && self.threshold <= self.total && self.total <= 16
    }
}

/// High-value signer quorum policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuorumPolicy {
    /// Minimum independent approvals.
    pub threshold: u8,
    /// Configured signer count.
    pub participants: u8,
}

/// Quorum update or validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuorumError {
    /// Threshold/participant values violate the product policy.
    InvalidPolicy,
    /// Signer identifier lies outside the configured set.
    UnknownSigner,
    /// Signer already approved.
    DuplicateApproval,
}

/// Fixed-capacity distinct-approval tracker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApprovalSet {
    policy: QuorumPolicy,
    approved_mask: u16,
    approvals: u8,
}

/// Single-use proof that the required distinct approvals were collected for an operation.
#[derive(Debug, Eq, PartialEq)]
pub struct QuorumAuthorization {
    context: OperationContext,
    approvals: u8,
}

impl QuorumAuthorization {
    /// Returns the operation context bound to the approval quorum.
    #[must_use]
    pub const fn context(&self) -> &OperationContext {
        &self.context
    }

    /// Returns the number of distinct approvals collected.
    #[must_use]
    pub const fn approvals(&self) -> u8 {
        self.approvals
    }
}

impl ApprovalSet {
    /// Creates an empty approval set.
    ///
    /// # Errors
    ///
    /// Returns [`QuorumError::InvalidPolicy`] unless at least two approvals are
    /// required and no more than 16 participants exist.
    pub const fn new(policy: QuorumPolicy) -> Result<Self, QuorumError> {
        if policy.threshold < 2
            || policy.threshold > policy.participants
            || policy.participants > 16
        {
            return Err(QuorumError::InvalidPolicy);
        }
        Ok(Self {
            policy,
            approved_mask: 0,
            approvals: 0,
        })
    }

    /// Records one distinct signer approval.
    ///
    /// # Errors
    ///
    /// Returns [`QuorumError`] for unknown or duplicate signer identifiers.
    pub fn approve(&mut self, signer: u8) -> Result<(), QuorumError> {
        if signer >= self.policy.participants {
            return Err(QuorumError::UnknownSigner);
        }
        let bit = 1_u16 << signer;
        if self.approved_mask & bit != 0 {
            return Err(QuorumError::DuplicateApproval);
        }
        self.approved_mask |= bit;
        self.approvals = self.approvals.saturating_add(1);
        Ok(())
    }

    /// Returns true after enough distinct signers approve.
    #[must_use]
    pub const fn authorized(self) -> bool {
        self.approvals >= self.policy.threshold
    }

    /// Consumes an authorized set and binds it to one operation.
    ///
    /// # Errors
    ///
    /// Returns [`QuorumError::InvalidPolicy`] until the threshold is met.
    pub const fn authorize(
        self,
        context: OperationContext,
    ) -> Result<QuorumAuthorization, QuorumError> {
        if !self.authorized() {
            return Err(QuorumError::InvalidPolicy);
        }
        Ok(QuorumAuthorization {
            context,
            approvals: self.approvals,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_requires_resilient_threshold() {
        assert!(
            !RecoveryPolicy {
                threshold: 1,
                total: 3
            }
            .is_valid()
        );
        assert!(
            RecoveryPolicy {
                threshold: 2,
                total: 3
            }
            .is_valid()
        );
    }

    #[test]
    fn two_distinct_signers_authorize_two_of_three() {
        let approvals = ApprovalSet::new(QuorumPolicy {
            threshold: 2,
            participants: 3,
        });
        assert!(approvals.is_ok());
        if let Ok(mut approvals) = approvals {
            assert!(approvals.approve(0).is_ok());
            assert!(!approvals.authorized());
            assert!(approvals.approve(2).is_ok());
            assert!(approvals.authorized());
        }
    }

    #[test]
    fn duplicate_does_not_count() {
        let approvals = ApprovalSet::new(QuorumPolicy {
            threshold: 2,
            participants: 3,
        });
        assert!(approvals.is_ok());
        if let Ok(mut approvals) = approvals {
            assert!(approvals.approve(1).is_ok());
            assert_eq!(approvals.approve(1), Err(QuorumError::DuplicateApproval));
            assert!(!approvals.authorized());
        }
    }
}
