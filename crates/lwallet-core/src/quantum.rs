/// Exposure state of the Bitcoin authorization key for an unspent output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicKeyExposure {
    /// Only a 256-bit hash commitment is visible on chain.
    HiddenBehindSha256,
    /// The elliptic-curve public key is visible on chain or through published metadata.
    Exposed,
}

/// Consensus-level protection currently available to an output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsensusProtection {
    /// Bitcoin consensus requires a classical secp256k1 signature.
    ClassicalOnly,
    /// A hash-committed script protects against long exposure but not mempool exposure.
    LongExposureOnly,
    /// An activated and independently reviewed post-quantum signature is required.
    PostQuantumSignature,
}

/// Signature protection used for off-chain manifests, backups and recovery approvals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataProtection {
    /// Only a classical signature is required.
    ClassicalOnly,
    /// Independent classical, ML-DSA and SLH-DSA verification is required.
    HybridClassicalMlDsaSlhDsa,
}

/// Result of a conservative quantum-readiness evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuantumReadiness {
    /// Public-key recovery cannot be attempted before the output is spent.
    pub long_exposure_resistant: bool,
    /// Consensus verifies a post-quantum signature during the spending window.
    pub short_exposure_resistant: bool,
    /// Off-chain control-plane objects require algorithm-diverse signatures.
    pub metadata_hybrid: bool,
}

/// Evaluates quantum protections without claiming unavailable Bitcoin guarantees.
#[must_use]
pub const fn evaluate_quantum_readiness(
    exposure: PublicKeyExposure,
    consensus: ConsensusProtection,
    metadata: MetadataProtection,
) -> QuantumReadiness {
    QuantumReadiness {
        long_exposure_resistant: matches!(exposure, PublicKeyExposure::HiddenBehindSha256)
            && !matches!(consensus, ConsensusProtection::ClassicalOnly),
        short_exposure_resistant: matches!(consensus, ConsensusProtection::PostQuantumSignature),
        metadata_hybrid: matches!(metadata, MetadataProtection::HybridClassicalMlDsaSlhDsa),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_classical_key_is_not_claimed_as_fully_quantum_safe() {
        let readiness = evaluate_quantum_readiness(
            PublicKeyExposure::HiddenBehindSha256,
            ConsensusProtection::LongExposureOnly,
            MetadataProtection::HybridClassicalMlDsaSlhDsa,
        );
        assert!(readiness.long_exposure_resistant);
        assert!(!readiness.short_exposure_resistant);
        assert!(readiness.metadata_hybrid);
    }

    #[test]
    fn exposed_secp_key_fails_long_exposure_protection() {
        let readiness = evaluate_quantum_readiness(
            PublicKeyExposure::Exposed,
            ConsensusProtection::ClassicalOnly,
            MetadataProtection::ClassicalOnly,
        );
        assert!(!readiness.long_exposure_resistant);
        assert!(!readiness.short_exposure_resistant);
        assert!(!readiness.metadata_hybrid);
    }
}
