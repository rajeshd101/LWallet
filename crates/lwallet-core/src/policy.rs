/// Supported Bitcoin network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    /// Bitcoin mainnet.
    Bitcoin,
    /// Public testnet.
    Testnet,
    /// Signet.
    Signet,
    /// Local regression test network.
    Regtest,
}

/// Classification derived locally by the offline wallet policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputKind {
    /// Value leaving the wallet.
    External,
    /// Value returning to a policy-owned script.
    Change,
}

/// Canonical output information required for authorization and display.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Output {
    /// Value in satoshis.
    pub amount_sat: u64,
    /// SHA-256 of the exact script pubkey.
    pub script_sha256: [u8; 32],
    /// Locally determined classification.
    pub kind: OutputKind,
}

/// Bounded transaction summary produced by the offline Bitcoin parser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionSummary<const OUTPUTS: usize> {
    /// Transaction identifier bytes.
    pub txid: [u8; 32],
    /// Network to which the policy is bound.
    pub network: Network,
    /// Sum of verified input UTXOs.
    pub input_total_sat: u64,
    /// Fee computed from inputs minus outputs.
    pub fee_sat: u64,
    /// Virtual transaction size.
    pub vbytes: u64,
    /// Number of populated entries in `outputs`.
    pub output_count: u16,
    outputs: [Option<Output>; OUTPUTS],
}

impl<const OUTPUTS: usize> TransactionSummary<OUTPUTS> {
    /// Constructs an empty bounded summary.
    #[must_use]
    pub const fn new(
        txid: [u8; 32],
        network: Network,
        input_total_sat: u64,
        fee_sat: u64,
        vbytes: u64,
    ) -> Self {
        Self {
            txid,
            network,
            input_total_sat,
            fee_sat,
            vbytes,
            output_count: 0,
            outputs: [None; OUTPUTS],
        }
    }

    /// Adds one output without allocation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::TooManyOutputs`] when capacity is exhausted, or
    /// [`PolicyError::ArithmeticOverflow`] if the bounded counter overflows.
    pub fn push_output(&mut self, output: Output) -> Result<(), PolicyError> {
        let index = usize::from(self.output_count);
        if index >= OUTPUTS {
            return Err(PolicyError::TooManyOutputs);
        }
        self.outputs[index] = Some(output);
        self.output_count = self
            .output_count
            .checked_add(1)
            .ok_or(PolicyError::ArithmeticOverflow)?;
        Ok(())
    }

    /// Iterates over populated outputs.
    pub fn outputs(&self) -> impl Iterator<Item = &Output> {
        self.outputs
            .iter()
            .take(usize::from(self.output_count))
            .flatten()
    }
}

/// Immutable authorization policy committed during wallet setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Stable cryptographic identifier of the full wallet policy.
    pub policy_id: [u8; 32],
    /// Required network.
    pub network: Network,
    /// Maximum fee in satoshis.
    pub max_fee_sat: u64,
    /// Maximum fee rate in satoshis per virtual byte.
    pub max_fee_rate_sat_vb: u64,
    /// Maximum number of outputs leaving the wallet.
    pub max_external_outputs: u16,
    /// Whether at least one change output is required.
    pub require_change: bool,
}

/// A policy-approved transaction, ready for display commitment and user review.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Authorization<const OUTPUTS: usize> {
    policy_id: [u8; 32],
    summary: TransactionSummary<OUTPUTS>,
}

impl<const OUTPUTS: usize> Authorization<OUTPUTS> {
    /// Returns the canonical transaction summary.
    #[must_use]
    pub const fn summary(&self) -> &TransactionSummary<OUTPUTS> {
        &self.summary
    }

    /// Returns the committed policy identifier.
    #[must_use]
    pub const fn policy_id(&self) -> &[u8; 32] {
        &self.policy_id
    }
}

/// Policy rejection reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    /// Transaction is for a different network.
    WrongNetwork,
    /// Fee exceeds the absolute maximum.
    FeeTooHigh,
    /// Fee rate exceeds the maximum.
    FeeRateTooHigh,
    /// Transaction contains too many external outputs.
    TooManyExternalOutputs,
    /// Policy requires change but none exists.
    MissingChange,
    /// Parser tried to exceed its configured output capacity.
    TooManyOutputs,
    /// Arithmetic overflow or invalid zero vsize occurred.
    ArithmeticOverflow,
}

impl Policy {
    /// Evaluates an offline-derived summary and returns an authorization only on success.
    ///
    /// # Errors
    ///
    /// Returns a [`PolicyError`] when the transaction violates any committed
    /// network, fee, output-count, or change requirement.
    pub fn authorize<const OUTPUTS: usize>(
        &self,
        summary: TransactionSummary<OUTPUTS>,
    ) -> Result<Authorization<OUTPUTS>, PolicyError> {
        if summary.network != self.network {
            return Err(PolicyError::WrongNetwork);
        }
        if summary.fee_sat > self.max_fee_sat {
            return Err(PolicyError::FeeTooHigh);
        }
        if summary.vbytes == 0 {
            return Err(PolicyError::ArithmeticOverflow);
        }
        let fee_rate = summary.fee_sat.div_ceil(summary.vbytes);
        if fee_rate > self.max_fee_rate_sat_vb {
            return Err(PolicyError::FeeRateTooHigh);
        }

        let mut external = 0_u16;
        let mut has_change = false;
        for output in summary.outputs() {
            match output.kind {
                OutputKind::External => {
                    external = external
                        .checked_add(1)
                        .ok_or(PolicyError::ArithmeticOverflow)?;
                }
                OutputKind::Change => has_change = true,
            }
        }
        if external > self.max_external_outputs {
            return Err(PolicyError::TooManyExternalOutputs);
        }
        if self.require_change && !has_change {
            return Err(PolicyError::MissingChange);
        }

        Ok(Authorization {
            policy_id: self.policy_id,
            summary,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            policy_id: [9; 32],
            network: Network::Bitcoin,
            max_fee_sat: 10_000,
            max_fee_rate_sat_vb: 100,
            max_external_outputs: 1,
            require_change: true,
        }
    }

    fn safe_summary() -> TransactionSummary<2> {
        let mut summary = TransactionSummary::new([1; 32], Network::Bitcoin, 100_000, 1_000, 200);
        assert!(
            summary
                .push_output(Output {
                    amount_sat: 50_000,
                    script_sha256: [2; 32],
                    kind: OutputKind::External
                })
                .is_ok()
        );
        assert!(
            summary
                .push_output(Output {
                    amount_sat: 49_000,
                    script_sha256: [3; 32],
                    kind: OutputKind::Change
                })
                .is_ok()
        );
        summary
    }

    #[test]
    fn authorizes_safe_summary() {
        assert!(policy().authorize(safe_summary()).is_ok());
    }

    #[test]
    fn rejects_network_mismatch() {
        let mut summary = safe_summary();
        summary.network = Network::Testnet;
        assert_eq!(policy().authorize(summary), Err(PolicyError::WrongNetwork));
    }

    #[test]
    fn rejects_fee_rate_above_limit() {
        let mut summary = safe_summary();
        summary.fee_sat = 9_999;
        summary.vbytes = 10;
        assert_eq!(
            policy().authorize(summary),
            Err(PolicyError::FeeRateTooHigh)
        );
    }

    #[test]
    fn rejects_missing_change() {
        let mut summary =
            TransactionSummary::<1>::new([1; 32], Network::Bitcoin, 100_000, 1_000, 200);
        assert!(
            summary
                .push_output(Output {
                    amount_sat: 99_000,
                    script_sha256: [2; 32],
                    kind: OutputKind::External
                })
                .is_ok()
        );
        assert_eq!(policy().authorize(summary), Err(PolicyError::MissingChange));
    }
}
