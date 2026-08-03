#![no_std]
#![forbid(unsafe_code)]
#![doc = "Memory-safe, `no_std` authorization core for `LWallet`."]

mod commitment;
mod entropy;
mod envelope;
mod framing;
mod lifecycle;
mod platform;
mod policy;
mod quantum;
mod recovery;
mod risk;
mod signer;
mod vault;

pub use commitment::{DisplayCommitment, compute_display_commitment};
pub use entropy::{EntropyError, EntropyHealth, RootEntropy, combine_entropy};
pub use envelope::{Direction, EnvelopeError, EnvelopeHeader};
pub use framing::{Frame, FrameError, FrameSet};
pub use lifecycle::{
    AuditReceipt, BootDecision, FirmwareManifest, ReleaseVerifier, evaluate_firmware,
};
pub use platform::{
    CapabilityState, HardwareAuthorization, HardwareEvidence, HardwarePlatform, HardwareRejection,
    OperationContext, evaluate_hardware,
};
pub use policy::{
    Authorization, Network, Output, OutputKind, Policy, PolicyError, TransactionSummary,
};
pub use quantum::{
    ConsensusProtection, MetadataProtection, PublicKeyExposure, QuantumReadiness,
    evaluate_quantum_readiness,
};
pub use recovery::{ApprovalSet, QuorumAuthorization, QuorumError, QuorumPolicy, RecoveryPolicy};
pub use risk::{
    HighValuePolicy, RiskClassification, RiskError, RiskIndicator, RiskIndicators,
    ThresholdCrossing, ThresholdCrossings, classify_risk,
};
pub use signer::{
    ApprovalError, ApprovalSession, ApprovedRequest, SecureElementCommand, SessionState,
};
pub use vault::{
    VAULT_FORMAT_VERSION, VaultAuthenticator, VaultAuthorization, VaultError, VaultHeader,
    evaluate_vault,
};
