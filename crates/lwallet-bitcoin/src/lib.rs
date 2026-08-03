#![forbid(unsafe_code)]
#![doc = "Bitcoin PSBT analysis for the offline `LWallet` domain."]

mod descriptor;

use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::{Address, Network as BitcoinNetwork, ScriptBuf, Transaction, TxOut};
use lwallet_core::{Network, Output, OutputKind, PolicyError, TransactionSummary};
use sha2::{Digest, Sha256};

pub use descriptor::{DescriptorPolicy, DescriptorPolicyError, descriptor_policy_id};

/// Maximum PSBT bytes accepted by the reference implementation.
pub const MAX_PSBT_BYTES: usize = 1_048_576;
/// Maximum input count accepted by the reference implementation.
pub const MAX_INPUTS: usize = 256;
/// Maximum scripts accepted from an enrolled wallet policy.
pub const MAX_POLICY_SCRIPTS: usize = 1_024;

/// A locally committed wallet script policy.
#[derive(Debug)]
pub struct ScriptPolicy {
    network: Network,
    policy_id: [u8; 32],
    owned_input_scripts: Vec<ScriptBuf>,
    change_scripts: Vec<ScriptBuf>,
}

impl ScriptPolicy {
    /// Creates an empty script policy for a network.
    #[must_use]
    pub const fn new(network: Network, policy_id: [u8; 32]) -> Self {
        Self {
            network,
            policy_id,
            owned_input_scripts: Vec::new(),
            change_scripts: Vec::new(),
        }
    }

    /// Adds a script permitted to fund an input.
    pub fn add_owned_input_script(&mut self, script: ScriptBuf) {
        if !self.owned_input_scripts.contains(&script) {
            self.owned_input_scripts.push(script);
        }
    }

    /// Adds a script recognized locally as change.
    pub fn add_change_script(&mut self, script: ScriptBuf) {
        if !self.change_scripts.contains(&script) {
            self.change_scripts.push(script);
        }
    }

    /// Returns the enrolled policy identifier.
    #[must_use]
    pub const fn policy_id(&self) -> [u8; 32] {
        self.policy_id
    }
}

/// PSBT analysis failure.
#[derive(Debug)]
pub enum AnalyzeError {
    /// PSBT exceeded the fixed protocol limit.
    TooLarge,
    /// PSBT decoding failed.
    InvalidPsbt(bitcoin::psbt::Error),
    /// PSBT input metadata count did not match transaction inputs.
    InputCountMismatch,
    /// PSBT output metadata count did not match transaction outputs.
    OutputCountMismatch,
    /// Transaction has no inputs.
    EmptyInputs,
    /// Transaction has no outputs.
    EmptyOutputs,
    /// A signing request contains a null/coinbase outpoint.
    CoinbaseInput(usize),
    /// Unknown, proprietary, pre-signed, or finalized PSBT data is not allowed.
    NonCanonicalPsbt,
    /// Enrolled script policy exceeds the bounded capacity.
    PolicyTooLarge,
    /// Transaction exceeds the bounded input count.
    TooManyInputs,
    /// Transaction repeats an input outpoint.
    DuplicateInput(usize),
    /// Input did not provide a verifiable UTXO.
    MissingUtxo(usize),
    /// Non-witness UTXO did not match the referenced transaction ID or output.
    InvalidNonWitnessUtxo(usize),
    /// Legacy input supplied only a witness UTXO and cannot be safely verified.
    MissingNonWitnessUtxo(usize),
    /// Witness and non-witness UTXO metadata disagree.
    ConflictingUtxo(usize),
    /// Sighash mode is outside the v1 allowlist.
    UnsupportedSighash(usize, u32),
    /// Input script is not owned by the committed wallet policy.
    UnownedInput(usize),
    /// Input value or output sum overflowed.
    ArithmeticOverflow,
    /// Outputs exceed inputs.
    NegativeFee,
    /// Output count exceeds the compile-time capacity.
    Policy(PolicyError),
    /// Output script cannot be rendered as a network-qualified Bitcoin address.
    UnsupportedOutputScript(usize),
    /// Wallet change must hide its public key behind a 256-bit P2WSH commitment.
    QuantumUnsafeChange(usize),
}

/// Human-verifiable output derived from the same canonical PSBT as the policy summary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutputReview {
    /// Network-qualified Bitcoin address.
    pub address: String,
    /// Output amount in satoshis.
    pub amount_sat: u64,
    /// Locally derived change classification.
    pub kind: OutputKind,
    /// Commitment to the complete script pubkey.
    pub script_sha256: [u8; 32],
}

impl From<PolicyError> for AnalyzeError {
    fn from(error: PolicyError) -> Self {
        Self::Policy(error)
    }
}

/// Parses and independently summarizes an unsigned PSBT.
///
/// # Errors
///
/// Returns an [`AnalyzeError`] for oversized or malformed PSBT data, missing
/// or inconsistent UTXOs, unowned inputs, invalid value arithmetic, or output
/// capacity exhaustion.
pub fn analyze_psbt<const OUTPUTS: usize>(
    bytes: &[u8],
    script_policy: &ScriptPolicy,
) -> Result<TransactionSummary<OUTPUTS>, AnalyzeError> {
    let psbt = parse_and_validate_psbt(bytes, script_policy)?;
    let mut input_total = 0_u64;
    for (index, (tx_input, psbt_input)) in
        psbt.unsigned_tx.input.iter().zip(&psbt.inputs).enumerate()
    {
        if tx_input.previous_output.is_null() {
            return Err(AnalyzeError::CoinbaseInput(index));
        }
        if psbt.unsigned_tx.input[..index]
            .iter()
            .any(|previous| previous.previous_output == tx_input.previous_output)
        {
            return Err(AnalyzeError::DuplicateInput(index));
        }
        if let Some(sighash) = psbt_input.sighash_type {
            let raw = sighash.to_u32();
            if raw != 0 && raw != 1 {
                return Err(AnalyzeError::UnsupportedSighash(index, raw));
            }
        }
        let utxo = resolve_utxo(
            index,
            tx_input.previous_output.vout,
            tx_input.previous_output.txid,
            psbt_input,
        )?;
        if !script_policy
            .owned_input_scripts
            .iter()
            .any(|script| script == &utxo.script_pubkey)
        {
            return Err(AnalyzeError::UnownedInput(index));
        }
        input_total = input_total
            .checked_add(utxo.value.to_sat())
            .ok_or(AnalyzeError::ArithmeticOverflow)?;
    }

    let output_total = psbt
        .unsigned_tx
        .output
        .iter()
        .try_fold(0_u64, |total, output| {
            total
                .checked_add(output.value.to_sat())
                .ok_or(AnalyzeError::ArithmeticOverflow)
        })?;
    let fee = input_total
        .checked_sub(output_total)
        .ok_or(AnalyzeError::NegativeFee)?;
    let vbytes = measured_vbytes(&psbt.unsigned_tx)?;
    let txid = psbt.unsigned_tx.compute_txid().to_byte_array();

    let mut summary =
        TransactionSummary::new(txid, script_policy.network, input_total, fee, vbytes);
    for (index, txout) in psbt.unsigned_tx.output.iter().enumerate() {
        let kind = if script_policy
            .change_scripts
            .iter()
            .any(|script| script == &txout.script_pubkey)
        {
            OutputKind::Change
        } else {
            OutputKind::External
        };
        if kind == OutputKind::Change && !txout.script_pubkey.is_p2wsh() {
            return Err(AnalyzeError::QuantumUnsafeChange(index));
        }
        summary.push_output(Output {
            amount_sat: txout.value.to_sat(),
            script_sha256: Sha256::digest(txout.script_pubkey.as_bytes()).into(),
            kind,
        })?;
    }
    Ok(summary)
}

fn parse_and_validate_psbt(
    bytes: &[u8],
    script_policy: &ScriptPolicy,
) -> Result<Psbt, AnalyzeError> {
    if bytes.len() > MAX_PSBT_BYTES {
        return Err(AnalyzeError::TooLarge);
    }
    if script_policy.owned_input_scripts.len() > MAX_POLICY_SCRIPTS
        || script_policy.change_scripts.len() > MAX_POLICY_SCRIPTS
    {
        return Err(AnalyzeError::PolicyTooLarge);
    }
    let psbt = Psbt::deserialize(bytes).map_err(AnalyzeError::InvalidPsbt)?;
    if psbt.unsigned_tx.input.is_empty() {
        return Err(AnalyzeError::EmptyInputs);
    }
    if psbt.unsigned_tx.output.is_empty() {
        return Err(AnalyzeError::EmptyOutputs);
    }
    if psbt.inputs.len() != psbt.unsigned_tx.input.len() {
        return Err(AnalyzeError::InputCountMismatch);
    }
    if psbt.outputs.len() != psbt.unsigned_tx.output.len() {
        return Err(AnalyzeError::OutputCountMismatch);
    }
    if !psbt.proprietary.is_empty()
        || !psbt.unknown.is_empty()
        || psbt.inputs.iter().any(|input| {
            !input.proprietary.is_empty()
                || !input.unknown.is_empty()
                || !input.partial_sigs.is_empty()
                || input.final_script_sig.is_some()
                || input.final_script_witness.is_some()
                || input.tap_key_sig.is_some()
                || !input.tap_script_sigs.is_empty()
        })
        || psbt
            .outputs
            .iter()
            .any(|output| !output.proprietary.is_empty() || !output.unknown.is_empty())
    {
        return Err(AnalyzeError::NonCanonicalPsbt);
    }
    if psbt.inputs.len() > MAX_INPUTS {
        return Err(AnalyzeError::TooManyInputs);
    }

    Ok(psbt)
}

/// Produces policy input and human-readable destinations from the same PSBT bytes.
///
/// # Errors
///
/// Returns [`AnalyzeError`] when transaction analysis fails or any destination
/// cannot be represented as a network-qualified Bitcoin address.
pub fn analyze_psbt_with_review<const OUTPUTS: usize>(
    bytes: &[u8],
    script_policy: &ScriptPolicy,
) -> Result<(TransactionSummary<OUTPUTS>, Vec<OutputReview>), AnalyzeError> {
    let summary = analyze_psbt(bytes, script_policy)?;
    let psbt = Psbt::deserialize(bytes).map_err(AnalyzeError::InvalidPsbt)?;
    let bitcoin_network = bitcoin_network(script_policy.network);
    let mut reviews = Vec::with_capacity(psbt.unsigned_tx.output.len());
    for (index, (txout, output)) in psbt
        .unsigned_tx
        .output
        .iter()
        .zip(summary.outputs())
        .enumerate()
    {
        let address = Address::from_script(&txout.script_pubkey, bitcoin_network)
            .map_err(|_| AnalyzeError::UnsupportedOutputScript(index))?;
        reviews.push(OutputReview {
            address: address.to_string(),
            amount_sat: output.amount_sat,
            kind: output.kind,
            script_sha256: output.script_sha256,
        });
    }
    Ok((summary, reviews))
}

fn resolve_utxo(
    index: usize,
    vout: u32,
    txid: bitcoin::Txid,
    input: &bitcoin::psbt::Input,
) -> Result<&TxOut, AnalyzeError> {
    if let Some(transaction) = &input.non_witness_utxo {
        if transaction.compute_txid() != txid {
            return Err(AnalyzeError::InvalidNonWitnessUtxo(index));
        }
        let txout = transaction
            .output
            .get(usize::try_from(vout).map_err(|_| AnalyzeError::InvalidNonWitnessUtxo(index))?)
            .ok_or(AnalyzeError::InvalidNonWitnessUtxo(index))?;
        if let Some(witness_utxo) = &input.witness_utxo
            && witness_utxo != txout
        {
            return Err(AnalyzeError::ConflictingUtxo(index));
        }
        return Ok(txout);
    }
    let witness_utxo = input
        .witness_utxo
        .as_ref()
        .ok_or(AnalyzeError::MissingUtxo(index))?;
    if !witness_utxo.script_pubkey.is_witness_program() {
        return Err(AnalyzeError::MissingNonWitnessUtxo(index));
    }
    Ok(witness_utxo)
}

fn measured_vbytes(transaction: &Transaction) -> Result<u64, AnalyzeError> {
    // The unsigned transaction has no final witnesses, so this is a
    // conservative lower-bound vsize. Dividing the fee by a lower bound yields
    // a conservative upper-bound fee rate for policy enforcement.
    u64::try_from(transaction.vsize()).map_err(|_| AnalyzeError::ArithmeticOverflow)
}

/// Converts rust-bitcoin's network type to the trusted core type.
#[must_use]
pub const fn core_network(network: BitcoinNetwork) -> Network {
    match network {
        BitcoinNetwork::Bitcoin => Network::Bitcoin,
        BitcoinNetwork::Testnet | BitcoinNetwork::Testnet4 => Network::Testnet,
        BitcoinNetwork::Signet => Network::Signet,
        BitcoinNetwork::Regtest => Network::Regtest,
    }
}

const fn bitcoin_network(network: Network) -> BitcoinNetwork {
    match network {
        Network::Bitcoin => BitcoinNetwork::Bitcoin,
        Network::Testnet => BitcoinNetwork::Testnet,
        Network::Signet => BitcoinNetwork::Signet,
        Network::Regtest => BitcoinNetwork::Regtest,
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, Sequence, TxIn, Txid, Witness};

    use super::*;

    fn script(byte: u8) -> ScriptBuf {
        let mut bytes = vec![byte; 34];
        bytes[0] = 0x00;
        bytes[1] = 0x20;
        ScriptBuf::from_bytes(bytes)
    }

    fn psbt_bytes(
        input_value: u64,
        outputs: &[(u64, ScriptBuf)],
        input_script: ScriptBuf,
    ) -> Vec<u8> {
        let transaction = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: outputs
                .iter()
                .map(|(amount, output_script)| TxOut {
                    value: Amount::from_sat(*amount),
                    script_pubkey: output_script.clone(),
                })
                .collect(),
        };
        let mut psbt = match Psbt::from_unsigned_tx(transaction) {
            Ok(value) => value,
            Err(error) => return error.to_string().into_bytes(),
        };
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(input_value),
            script_pubkey: input_script,
        });
        psbt.serialize()
    }

    #[test]
    fn classifies_change_only_from_local_policy() {
        let owned = script(1);
        let external = script(2);
        let change = script(3);
        let bytes = psbt_bytes(
            100_000,
            &[(50_000, external), (49_000, change.clone())],
            owned.clone(),
        );
        let mut policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
        policy.add_owned_input_script(owned);
        policy.add_change_script(change);

        let summary = analyze_psbt::<4>(&bytes, &policy);
        assert!(summary.is_ok());
        if let Ok(summary) = summary {
            let kinds: Vec<_> = summary.outputs().map(|output| output.kind).collect();
            assert_eq!(kinds, vec![OutputKind::External, OutputKind::Change]);
            assert_eq!(summary.fee_sat, 1_000);
        }
    }

    #[test]
    fn rejects_unowned_input() {
        let bytes = psbt_bytes(100_000, &[(99_000, script(2))], script(1));
        let mut policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
        policy.add_owned_input_script(script(9));
        assert!(matches!(
            analyze_psbt::<4>(&bytes, &policy),
            Err(AnalyzeError::UnownedInput(0))
        ));
    }

    #[test]
    fn rejects_outputs_above_inputs() {
        let owned = script(1);
        let bytes = psbt_bytes(100_000, &[(100_001, script(2))], owned.clone());
        let mut policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
        policy.add_owned_input_script(owned);
        assert!(matches!(
            analyze_psbt::<4>(&bytes, &policy),
            Err(AnalyzeError::NegativeFee)
        ));
    }

    #[test]
    fn rejects_output_capacity_overflow() {
        let owned = script(1);
        let bytes = psbt_bytes(
            100_000,
            &[
                (30_000, script(2)),
                (30_000, script(3)),
                (30_000, script(4)),
            ],
            owned.clone(),
        );
        let mut policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
        policy.add_owned_input_script(owned);
        assert!(matches!(
            analyze_psbt::<2>(&bytes, &policy),
            Err(AnalyzeError::Policy(PolicyError::TooManyOutputs))
        ));
    }

    #[test]
    fn rejects_invalid_psbt() {
        let policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
        assert!(matches!(
            analyze_psbt::<4>(b"not a psbt", &policy),
            Err(AnalyzeError::InvalidPsbt(_))
        ));
    }

    #[test]
    fn rejects_legacy_input_without_full_previous_transaction() {
        let legacy = ScriptBuf::from_bytes(vec![0x51]);
        let bytes = psbt_bytes(100_000, &[(99_000, script(2))], legacy.clone());
        let mut policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
        policy.add_owned_input_script(legacy);
        assert!(matches!(
            analyze_psbt::<4>(&bytes, &policy),
            Err(AnalyzeError::MissingNonWitnessUtxo(0))
        ));
    }

    #[test]
    fn rejects_non_all_sighash() -> Result<(), bitcoin::psbt::Error> {
        let owned = script(1);
        let transaction = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: script(2),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(transaction)?;
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: owned.clone(),
        });
        psbt.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(0x82));
        let mut policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
        policy.add_owned_input_script(owned);
        assert!(matches!(
            analyze_psbt::<4>(&psbt.serialize(), &policy),
            Err(AnalyzeError::UnsupportedSighash(0, 0x82))
        ));
        Ok(())
    }

    #[test]
    fn rejects_quantum_unsafe_change() {
        let owned = script(1);
        let mut unsafe_change = vec![3; 22];
        unsafe_change[0] = 0;
        unsafe_change[1] = 20;
        let unsafe_change = ScriptBuf::from_bytes(unsafe_change);
        let bytes = psbt_bytes(100_000, &[(99_000, unsafe_change.clone())], owned.clone());
        let mut policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
        policy.add_owned_input_script(owned);
        policy.add_change_script(unsafe_change);
        assert!(matches!(
            analyze_psbt::<4>(&bytes, &policy),
            Err(AnalyzeError::QuantumUnsafeChange(0))
        ));
    }

    #[test]
    fn bounded_malformed_corpus_never_panics() {
        let policy = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
        for length in 0..=4_096 {
            let bytes: Vec<u8> = (0..length)
                .map(|index| u8::try_from(index % 251).unwrap_or_default())
                .collect();
            let _result = analyze_psbt::<4>(&bytes, &policy);
        }
    }
}
