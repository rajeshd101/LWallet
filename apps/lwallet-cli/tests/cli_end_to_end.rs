#![forbid(unsafe_code)]
#![doc = "End-to-end tests against the compiled command-line artifact."]

use std::fs;
use std::process::Command;
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use lwallet_bitcoin::{DescriptorPolicy, descriptor_policy_id};
use lwallet_core::Network;
use miniscript::Descriptor;
use miniscript::descriptor::DescriptorPublicKey;

const XPUB: &str = "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL";

fn witness_script(byte: u8) -> ScriptBuf {
    let mut bytes = vec![byte; 34];
    bytes[0] = 0;
    bytes[1] = 32;
    ScriptBuf::from_bytes(bytes)
}

fn canonical_descriptor(branch: u32) -> Result<String, Box<dyn std::error::Error>> {
    let raw = format!("wsh(pk([d34db33f/44'/0'/0']{XPUB}/{branch}/*))");
    Ok(Descriptor::<DescriptorPublicKey>::from_str(&raw)?.to_string())
}

fn bytes_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}

#[test]
fn packaged_binary_inspects_psbt() -> Result<(), Box<dyn std::error::Error>> {
    let external_descriptor = canonical_descriptor(0)?;
    let change_descriptor = canonical_descriptor(1)?;
    let policy_id = descriptor_policy_id(
        Network::Bitcoin,
        &external_descriptor,
        &change_descriptor,
        0,
        20,
    );
    let descriptor_policy = DescriptorPolicy::new(
        policy_id,
        Network::Bitcoin,
        &external_descriptor,
        &change_descriptor,
        0,
        20,
    )?;
    let owned = descriptor_policy.external_script(0)?;
    let change = descriptor_policy.change_script(0)?;
    let transaction = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: witness_script(2),
            },
            TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: change.clone(),
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(transaction)?;
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: owned.clone(),
    });

    let path = std::env::temp_dir().join(format!("lwallet-e2e-{}.psbt", std::process::id()));
    fs::write(&path, psbt.serialize())?;
    let output = Command::new(env!("CARGO_BIN_EXE_lwallet-cli"))
        .args([
            "inspect",
            path.to_str().ok_or("non-UTF-8 temporary path")?,
            "--policy-id",
            &bytes_hex(&policy_id),
            "--external-descriptor",
            &external_descriptor,
            "--change-descriptor",
            &change_descriptor,
            "--range-start",
            "0",
            "--range-end",
            "20",
            "--max-fee-sat",
            "2000",
            "--max-fee-rate",
            "100",
        ])
        .output()?;
    fs::remove_file(path)?;

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("AUTHORIZED FOR DISPLAY — NOT SIGNED"));
    assert!(stdout.contains("fee: 1000 sat"));
    assert!(stdout.contains("display_commitment:"));
    Ok(())
}
