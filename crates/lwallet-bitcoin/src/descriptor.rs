use std::str::FromStr;
use std::{error, fmt};

use bitcoin::NetworkKind;
use bitcoin::secp256k1::Secp256k1;
use lwallet_core::Network;
use miniscript::descriptor::{DescriptorPublicKey, XKeyNetwork, checksum};
use miniscript::{Descriptor, ForEachKey};
use sha2::{Digest, Sha256};

use crate::{MAX_POLICY_SCRIPTS, ScriptPolicy};

/// Descriptor enrollment or derivation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorPolicyError {
    /// Descriptor lacks the mandatory BIP 380 checksum.
    MissingChecksum,
    /// Descriptor checksum or syntax is invalid.
    InvalidDescriptor,
    /// Only native P2WSH descriptors are accepted for enrolled wallet branches.
    UnsupportedDescriptorType,
    /// Descriptor is not ranged with exactly one unhardened wildcard.
    NonRangedDescriptor,
    /// Every extended public key must include its master fingerprint and origin path.
    MissingKeyOrigin,
    /// Multipath descriptors are rejected to keep branch identity unambiguous.
    MultipathDescriptor,
    /// Extended-key network does not match the enrolled wallet network.
    WrongKeyNetwork,
    /// Derivation range is empty, invalid, or exceeds the fixed policy limit.
    InvalidRange,
    /// Descriptor failed Miniscript safety checks.
    UnsafeDescriptor,
    /// External and change branches derive an identical script.
    BranchCollision,
    /// Expected policy commitment does not match canonical descriptor material.
    PolicyIdMismatch,
}

impl fmt::Display for DescriptorPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl error::Error for DescriptorPolicyError {}

/// Authenticated, ranged descriptor policy for wallet ownership and change.
#[derive(Debug)]
pub struct DescriptorPolicy {
    network: Network,
    policy_id: [u8; 32],
    external: Descriptor<DescriptorPublicKey>,
    change: Descriptor<DescriptorPublicKey>,
    range_start: u32,
    range_end: u32,
}

impl DescriptorPolicy {
    /// Parses, validates and commits two checksummed native-P2WSH branches.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorPolicyError`] unless syntax, checksums, key origins,
    /// network, branch separation, range, safety and policy commitment all pass.
    pub fn new(
        expected_policy_id: [u8; 32],
        network: Network,
        external: &str,
        change: &str,
        range_start: u32,
        range_end: u32,
    ) -> Result<Self, DescriptorPolicyError> {
        validate_range(range_start, range_end)?;
        let external = parse_descriptor(external, network)?;
        let change = parse_descriptor(change, network)?;
        let policy_id = descriptor_policy_id(
            network,
            &external.to_string(),
            &change.to_string(),
            range_start,
            range_end,
        );
        if policy_id != expected_policy_id {
            return Err(DescriptorPolicyError::PolicyIdMismatch);
        }
        let policy = Self {
            network,
            policy_id,
            external,
            change,
            range_start,
            range_end,
        };
        policy.ensure_branches_do_not_collide()?;
        Ok(policy)
    }

    /// Builds the bounded script policy used by the PSBT analyzer.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorPolicyError`] when public derivation fails or branches collide.
    pub fn derive_script_policy(&self) -> Result<ScriptPolicy, DescriptorPolicyError> {
        let secp = Secp256k1::verification_only();
        let mut policy = ScriptPolicy::new(self.network, self.policy_id);
        for index in self.range_start..self.range_end {
            let external = self
                .external
                .derived_descriptor(&secp, index)
                .map_err(|_| DescriptorPolicyError::MultipathDescriptor)?
                .script_pubkey();
            let change = self
                .change
                .derived_descriptor(&secp, index)
                .map_err(|_| DescriptorPolicyError::MultipathDescriptor)?
                .script_pubkey();
            if external == change {
                return Err(DescriptorPolicyError::BranchCollision);
            }
            policy.add_owned_input_script(external);
            policy.add_owned_input_script(change.clone());
            policy.add_change_script(change);
        }
        Ok(policy)
    }

    /// Returns the canonical policy commitment.
    #[must_use]
    pub const fn policy_id(&self) -> [u8; 32] {
        self.policy_id
    }

    /// Derives one external receive script within the enrolled range.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorPolicyError::InvalidRange`] outside the enrolled range.
    pub fn external_script(&self, index: u32) -> Result<bitcoin::ScriptBuf, DescriptorPolicyError> {
        self.derive_branch_script(&self.external, index)
    }

    /// Derives one change script within the enrolled range.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorPolicyError::InvalidRange`] outside the enrolled range.
    pub fn change_script(&self, index: u32) -> Result<bitcoin::ScriptBuf, DescriptorPolicyError> {
        self.derive_branch_script(&self.change, index)
    }

    fn ensure_branches_do_not_collide(&self) -> Result<(), DescriptorPolicyError> {
        let secp = Secp256k1::verification_only();
        for index in self.range_start..self.range_end {
            let external = self
                .external
                .derived_descriptor(&secp, index)
                .map_err(|_| DescriptorPolicyError::MultipathDescriptor)?
                .script_pubkey();
            let change = self
                .change
                .derived_descriptor(&secp, index)
                .map_err(|_| DescriptorPolicyError::MultipathDescriptor)?
                .script_pubkey();
            if external == change {
                return Err(DescriptorPolicyError::BranchCollision);
            }
        }
        Ok(())
    }

    fn derive_branch_script(
        &self,
        descriptor: &Descriptor<DescriptorPublicKey>,
        index: u32,
    ) -> Result<bitcoin::ScriptBuf, DescriptorPolicyError> {
        if index < self.range_start || index >= self.range_end {
            return Err(DescriptorPolicyError::InvalidRange);
        }
        descriptor
            .derived_descriptor(&Secp256k1::verification_only(), index)
            .map(|descriptor| descriptor.script_pubkey())
            .map_err(|_| DescriptorPolicyError::MultipathDescriptor)
    }
}

/// Computes the stable commitment expected during descriptor enrollment.
#[must_use]
pub fn descriptor_policy_id(
    network: Network,
    canonical_external: &str,
    canonical_change: &str,
    range_start: u32,
    range_end: u32,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"LWallet/descriptor-policy/v1\0");
    hasher.update([network_byte(network)]);
    hasher.update(range_start.to_be_bytes());
    hasher.update(range_end.to_be_bytes());
    hash_len_prefixed(&mut hasher, canonical_external.as_bytes());
    hash_len_prefixed(&mut hasher, canonical_change.as_bytes());
    hasher.finalize().into()
}

fn parse_descriptor(
    value: &str,
    network: Network,
) -> Result<Descriptor<DescriptorPublicKey>, DescriptorPolicyError> {
    if value.len() < 10 || value.as_bytes().get(value.len() - 9) != Some(&b'#') {
        return Err(DescriptorPolicyError::MissingChecksum);
    }
    checksum::verify_checksum(value).map_err(|_| DescriptorPolicyError::InvalidDescriptor)?;
    let descriptor = Descriptor::<DescriptorPublicKey>::from_str(value)
        .map_err(|_| DescriptorPolicyError::InvalidDescriptor)?;
    if !matches!(descriptor, Descriptor::Wsh(_)) {
        return Err(DescriptorPolicyError::UnsupportedDescriptorType);
    }
    if !descriptor.has_wildcard() {
        return Err(DescriptorPolicyError::NonRangedDescriptor);
    }
    if !descriptor.for_each_key(key_has_origin) {
        return Err(DescriptorPolicyError::MissingKeyOrigin);
    }
    match descriptor.xkey_network() {
        XKeyNetwork::Single(actual) if actual == expected_key_network(network) => {}
        XKeyNetwork::Single(_) | XKeyNetwork::Mixed => {
            return Err(DescriptorPolicyError::WrongKeyNetwork);
        }
        XKeyNetwork::NoXKeys => return Err(DescriptorPolicyError::NonRangedDescriptor),
    }
    descriptor
        .sanity_check()
        .map_err(|_| DescriptorPolicyError::UnsafeDescriptor)?;
    descriptor
        .at_derivation_index(0)
        .map_err(|_| DescriptorPolicyError::MultipathDescriptor)?;
    Ok(descriptor)
}

fn key_has_origin(key: &DescriptorPublicKey) -> bool {
    match key {
        DescriptorPublicKey::XPub(key) => key.origin.is_some(),
        DescriptorPublicKey::MultiXPub(_) | DescriptorPublicKey::Single(_) => false,
    }
}

const fn expected_key_network(network: Network) -> NetworkKind {
    match network {
        Network::Bitcoin => NetworkKind::Main,
        Network::Testnet | Network::Signet | Network::Regtest => NetworkKind::Test,
    }
}

fn validate_range(start: u32, end: u32) -> Result<(), DescriptorPolicyError> {
    let count = end
        .checked_sub(start)
        .ok_or(DescriptorPolicyError::InvalidRange)?;
    if count == 0 || usize::try_from(count).map_or(true, |count| count > MAX_POLICY_SCRIPTS / 2) {
        return Err(DescriptorPolicyError::InvalidRange);
    }
    Ok(())
}

const fn network_byte(network: Network) -> u8 {
    match network {
        Network::Bitcoin => 0,
        Network::Testnet => 1,
        Network::Signet => 2,
        Network::Regtest => 3,
    }
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    hasher.update(length.to_be_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    const XPUB: &str = "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL";

    fn canonical(branch: u32) -> String {
        let raw = format!("wsh(pk([d34db33f/44'/0'/0']{XPUB}/{branch}/*))");
        match Descriptor::<DescriptorPublicKey>::from_str(&raw) {
            Ok(descriptor) => descriptor.to_string(),
            Err(_) => String::new(),
        }
    }

    #[test]
    fn derives_separate_authenticated_branches() {
        let external = canonical(0);
        let change = canonical(1);
        let id = descriptor_policy_id(Network::Bitcoin, &external, &change, 0, 20);
        let policy = DescriptorPolicy::new(id, Network::Bitcoin, &external, &change, 0, 20);
        assert!(policy.is_ok());
        if let Ok(policy) = policy {
            assert_ne!(policy.external_script(0), policy.change_script(0));
            assert!(policy.external_script(20).is_err());
            let scripts = policy.derive_script_policy();
            assert!(scripts.is_ok());
        }
    }

    #[test]
    fn rejects_missing_checksum_and_policy_mismatch() {
        let external = canonical(0);
        let change = canonical(1);
        let without_checksum = external.split('#').next().unwrap_or_default();
        assert_eq!(
            DescriptorPolicy::new([0; 32], Network::Bitcoin, without_checksum, &change, 0, 20)
                .err(),
            Some(DescriptorPolicyError::MissingChecksum)
        );
        assert_eq!(
            DescriptorPolicy::new([0; 32], Network::Bitcoin, &external, &change, 0, 20).err(),
            Some(DescriptorPolicyError::PolicyIdMismatch)
        );
    }
}
