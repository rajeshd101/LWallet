use sha2::{Digest, Sha256};

use crate::{Authorization, Network, OutputKind};

/// Domain separator for display commitments.
const DISPLAY_DOMAIN: &[u8] = b"LWallet/display-commitment/v1\0";

/// A SHA-256 commitment binding the transaction, policy and displayed fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisplayCommitment([u8; 32]);

impl DisplayCommitment {
    /// Returns the commitment bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// Computes the commitment the secure-element gateway must bind to approval.
#[must_use]
pub fn compute_display_commitment<const OUTPUTS: usize>(
    authorization: &Authorization<OUTPUTS>,
) -> DisplayCommitment {
    let summary = authorization.summary();
    let mut hasher = Sha256::new();
    hasher.update(DISPLAY_DOMAIN);
    hasher.update(authorization.policy_id());
    hasher.update(summary.txid);
    hasher.update([match summary.network {
        Network::Bitcoin => 0,
        Network::Testnet => 1,
        Network::Signet => 2,
        Network::Regtest => 3,
    }]);
    hasher.update(summary.input_total_sat.to_be_bytes());
    hasher.update(summary.fee_sat.to_be_bytes());
    hasher.update(summary.vbytes.to_be_bytes());
    hasher.update(summary.output_count.to_be_bytes());

    for output in summary.outputs() {
        hasher.update([match output.kind {
            OutputKind::External => 0,
            OutputKind::Change => 1,
        }]);
        hasher.update(output.amount_sat.to_be_bytes());
        hasher.update(output.script_sha256);
    }

    DisplayCommitment(hasher.finalize().into())
}
