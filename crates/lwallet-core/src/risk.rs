/// One risk signal that forces high-value handling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RiskIndicator {
    /// Recipient is new or not independently verified.
    UnverifiedRecipient = 0,
    /// Transaction changes wallet ownership, policy, or recovery.
    PolicyChange = 1,
    /// Script or signing semantics are unusual.
    UnusualSemantics = 2,
    /// Hardware identity or security evidence changed.
    HardwareChanged = 3,
    /// Transaction risk could not be fully evaluated.
    UnknownRisk = 4,
    /// Fee behavior is abnormal even if below the hard policy maximum.
    AbnormalFee = 5,
}

/// Compact set of risk indicators.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RiskIndicators(u16);

impl RiskIndicators {
    /// Adds an indicator.
    pub fn insert(&mut self, indicator: RiskIndicator) {
        self.0 |= 1_u16 << indicator as u8;
    }

    /// Returns true when the indicator exists.
    #[must_use]
    pub const fn contains(self, indicator: RiskIndicator) -> bool {
        self.0 & (1_u16 << indicator as u8) != 0
    }

    /// Returns true when any indicator exists.
    #[must_use]
    pub const fn any(self) -> bool {
        self.0 != 0
    }
}

/// Deterministic high-value thresholds committed in wallet policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HighValuePolicy {
    /// Absolute transaction threshold in satoshis.
    pub absolute_threshold_sat: u64,
    /// Balance percentage threshold in basis points (500 = 5%).
    pub balance_threshold_bps: u16,
    /// Cumulative daily threshold in satoshis.
    pub daily_threshold_sat: u64,
    /// Required signer threshold after classification.
    pub required_quorum: u8,
}

/// Classification result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RiskClassification {
    /// High-value handling is mandatory.
    pub high_value: bool,
    /// Deterministic thresholds crossed by the amount.
    pub thresholds: ThresholdCrossings,
    /// Contextual indicators that forced escalation.
    pub indicators: RiskIndicators,
    /// Minimum distinct approvals required.
    pub required_quorum: u8,
}

/// A deterministic high-value threshold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ThresholdCrossing {
    /// Absolute transaction threshold.
    Absolute = 0,
    /// Percentage-of-wallet-balance threshold.
    BalancePercentage = 1,
    /// Cumulative daily threshold.
    DailyCumulative = 2,
}

/// Compact set of crossed deterministic thresholds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ThresholdCrossings(u8);

impl ThresholdCrossings {
    fn insert(&mut self, threshold: ThresholdCrossing) {
        self.0 |= 1_u8 << threshold as u8;
    }

    /// Returns true when a threshold was crossed.
    #[must_use]
    pub const fn contains(self, threshold: ThresholdCrossing) -> bool {
        self.0 & (1_u8 << threshold as u8) != 0
    }

    const fn any(self) -> bool {
        self.0 != 0
    }
}

/// Invalid risk-policy or arithmetic state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RiskError {
    /// Policy does not require at least 2-of-3 for high value.
    WeakQuorum,
    /// Percentage is zero or above 100%.
    InvalidBalancePercentage,
    /// Amount arithmetic overflowed and must fail closed.
    ArithmeticOverflow,
}

/// Classifies one transaction using offline deterministic inputs.
///
/// # Errors
///
/// Returns [`RiskError`] for weak configuration or arithmetic overflow. Callers
/// must treat every error as high value and must not continue with one signer.
pub fn classify_risk(
    policy: HighValuePolicy,
    amount_sat: u64,
    wallet_balance_sat: u64,
    daily_spent_sat: u64,
    indicators: RiskIndicators,
) -> Result<RiskClassification, RiskError> {
    if policy.required_quorum < 2 {
        return Err(RiskError::WeakQuorum);
    }
    if policy.balance_threshold_bps == 0 || policy.balance_threshold_bps > 10_000 {
        return Err(RiskError::InvalidBalancePercentage);
    }
    let absolute = amount_sat >= policy.absolute_threshold_sat;
    let scaled_amount = amount_sat
        .checked_mul(10_000)
        .ok_or(RiskError::ArithmeticOverflow)?;
    let scaled_balance = wallet_balance_sat
        .checked_mul(u64::from(policy.balance_threshold_bps))
        .ok_or(RiskError::ArithmeticOverflow)?;
    let balance = scaled_amount >= scaled_balance;
    let daily = daily_spent_sat
        .checked_add(amount_sat)
        .ok_or(RiskError::ArithmeticOverflow)?
        >= policy.daily_threshold_sat;
    let mut thresholds = ThresholdCrossings::default();
    if absolute {
        thresholds.insert(ThresholdCrossing::Absolute);
    }
    if balance {
        thresholds.insert(ThresholdCrossing::BalancePercentage);
    }
    if daily {
        thresholds.insert(ThresholdCrossing::DailyCumulative);
    }
    Ok(RiskClassification {
        high_value: thresholds.any() || indicators.any(),
        thresholds,
        indicators,
        required_quorum: policy.required_quorum,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: HighValuePolicy = HighValuePolicy {
        absolute_threshold_sat: 1_000_000,
        balance_threshold_bps: 500,
        daily_threshold_sat: 2_000_000,
        required_quorum: 2,
    };

    #[test]
    fn five_percent_of_balance_is_high_value() {
        let result = classify_risk(POLICY, 500_000, 10_000_000, 0, RiskIndicators::default());
        assert!(
            matches!(result, Ok(value) if value.high_value && value.thresholds.contains(ThresholdCrossing::BalancePercentage))
        );
    }

    #[test]
    fn unknown_risk_always_escalates() {
        let mut indicators = RiskIndicators::default();
        indicators.insert(RiskIndicator::UnknownRisk);
        let result = classify_risk(POLICY, 1, 10_000_000, 0, indicators);
        assert!(matches!(result, Ok(value) if value.high_value));
    }

    #[test]
    fn weak_quorum_is_rejected() {
        let policy = HighValuePolicy {
            required_quorum: 1,
            ..POLICY
        };
        assert_eq!(
            classify_risk(policy, 1, 10_000_000, 0, RiskIndicators::default()),
            Err(RiskError::WeakQuorum)
        );
    }
}
