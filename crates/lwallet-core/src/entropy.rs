use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// Health evidence attached to one entropy-source sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyHealth {
    /// Startup health tests passed.
    pub startup_passed: bool,
    /// Continuous health tests passed.
    pub continuous_passed: bool,
    /// Source is independent from the other required source.
    pub independence_reviewed: bool,
}

/// Entropy pipeline failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntropyError {
    /// A required source failed a health test.
    HealthFailure,
    /// Sources were not independently reviewed.
    IndependenceNotReviewed,
    /// Two required samples were identical.
    IdenticalSources,
}

/// Non-exportable-by-default 256-bit root entropy result.
pub struct RootEntropy([u8; 32]);

impl RootEntropy {
    /// Passes entropy to a one-time initialization callback without returning it.
    pub fn initialize_with<R>(mut self, initialize: impl FnOnce(&[u8; 32]) -> R) -> R {
        let result = initialize(&self.0);
        self.0.zeroize();
        result
    }
}

impl Drop for RootEntropy {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Combines two independently generated 256-bit samples.
///
/// This reference conditioner is not a substitute for an SP 800-90B entropy
/// assessment of the selected hardware sources.
///
/// # Errors
///
/// Returns [`EntropyError`] if health, independence, or basic catastrophic
/// repetition checks fail.
pub fn combine_entropy(
    source_a: [u8; 32],
    health_a: EntropyHealth,
    source_b: [u8; 32],
    health_b: EntropyHealth,
) -> Result<RootEntropy, EntropyError> {
    let source_a = Zeroizing::new(source_a);
    let source_b = Zeroizing::new(source_b);
    if !health_a.startup_passed
        || !health_a.continuous_passed
        || !health_b.startup_passed
        || !health_b.continuous_passed
    {
        return Err(EntropyError::HealthFailure);
    }
    if !health_a.independence_reviewed || !health_b.independence_reviewed {
        return Err(EntropyError::IndependenceNotReviewed);
    }
    if *source_a == *source_b {
        return Err(EntropyError::IdenticalSources);
    }
    let mut hasher = Sha512::new();
    hasher.update(b"LWallet/root-entropy/v1\0");
    hasher.update(*source_a);
    hasher.update(*source_b);
    let digest = hasher.finalize();
    let mut output = [0_u8; 32];
    output.copy_from_slice(&digest[..32]);
    Ok(RootEntropy(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEALTHY: EntropyHealth = EntropyHealth {
        startup_passed: true,
        continuous_passed: true,
        independence_reviewed: true,
    };

    #[test]
    fn healthy_independent_sources_combine() {
        let entropy = combine_entropy([1; 32], HEALTHY, [2; 32], HEALTHY);
        assert!(entropy.is_ok());
    }

    #[test]
    fn health_failure_is_fatal() {
        let unhealthy = EntropyHealth {
            continuous_passed: false,
            ..HEALTHY
        };
        assert!(matches!(
            combine_entropy([1; 32], unhealthy, [2; 32], HEALTHY),
            Err(EntropyError::HealthFailure)
        ));
    }

    #[test]
    fn identical_sources_are_rejected() {
        assert!(matches!(
            combine_entropy([1; 32], HEALTHY, [1; 32], HEALTHY),
            Err(EntropyError::IdenticalSources)
        ));
    }
}
