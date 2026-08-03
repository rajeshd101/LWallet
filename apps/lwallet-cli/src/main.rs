#![forbid(unsafe_code)]
#![doc = "Non-signing reference CLI for offline PSBT inspection."]

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("LWallet desktop applications support only macOS and Linux");

use std::env;
use std::fs;
use std::process::ExitCode;

use bitcoin::hex::FromHex;
use lwallet_bitcoin::{DescriptorPolicy, analyze_psbt_with_review};
use lwallet_core::{Network, OutputKind, Policy, compute_display_commitment};

const MAX_OUTPUTS: usize = 32;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or_else(usage)?;
    if command == "--help" || command == "-h" || command == "help" {
        println!("{}", usage());
        return Ok(());
    }
    if command == "--version" || command == "-V" || command == "version" {
        println!("lwallet-cli {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if command != "inspect" {
        return Err(usage());
    }
    let psbt_path = args.next().ok_or_else(usage)?;
    let mut network = Network::Bitcoin;
    let mut max_fee_sat = 100_000_u64;
    let mut max_fee_rate = 200_u64;
    let mut policy_id = None;
    let mut external_descriptor = None;
    let mut change_descriptor = None;
    let mut range_start = None;
    let mut range_end = None;

    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--network" => network = parse_network(&value)?,
            "--max-fee-sat" => max_fee_sat = parse_u64(&value, &flag)?,
            "--max-fee-rate" => max_fee_rate = parse_u64(&value, &flag)?,
            "--policy-id" => policy_id = Some(parse_32_bytes(&value, &flag)?),
            "--external-descriptor" => external_descriptor = Some(value),
            "--change-descriptor" => change_descriptor = Some(value),
            "--range-start" => range_start = Some(parse_u32(&value, &flag)?),
            "--range-end" => range_end = Some(parse_u32(&value, &flag)?),
            _ => return Err(format!("unknown flag: {flag}")),
        }
    }
    let policy_id = policy_id.ok_or_else(|| "--policy-id is mandatory".to_owned())?;
    let external_descriptor =
        external_descriptor.ok_or_else(|| "--external-descriptor is mandatory".to_owned())?;
    let change_descriptor =
        change_descriptor.ok_or_else(|| "--change-descriptor is mandatory".to_owned())?;
    let range_start = range_start.ok_or_else(|| "--range-start is mandatory".to_owned())?;
    let range_end = range_end.ok_or_else(|| "--range-end is mandatory".to_owned())?;

    let bytes =
        fs::read(&psbt_path).map_err(|error| format!("cannot read {psbt_path}: {error}"))?;
    let descriptor_policy = DescriptorPolicy::new(
        policy_id,
        network,
        &external_descriptor,
        &change_descriptor,
        range_start,
        range_end,
    )
    .map_err(|error| format!("descriptor policy rejected: {error:?}"))?;
    let script_policy = descriptor_policy
        .derive_script_policy()
        .map_err(|error| format!("descriptor derivation failed: {error:?}"))?;

    let (summary, reviews) = analyze_psbt_with_review::<MAX_OUTPUTS>(&bytes, &script_policy)
        .map_err(|error| format!("PSBT rejected: {error:?}"))?;
    let policy = Policy {
        policy_id: script_policy.policy_id(),
        network,
        max_fee_sat,
        max_fee_rate_sat_vb: max_fee_rate,
        max_external_outputs: 4,
        require_change: false,
    };
    let authorization = policy
        .authorize(summary)
        .map_err(|error| format!("policy rejected: {error:?}"))?;
    let commitment = compute_display_commitment(&authorization).to_bytes();

    println!("AUTHORIZED FOR DISPLAY — NOT SIGNED");
    println!("txid: {}", hex(&authorization.summary().txid));
    println!("inputs: {} sat", authorization.summary().input_total_sat);
    println!("fee: {} sat", authorization.summary().fee_sat);
    println!("vbytes: {}", authorization.summary().vbytes);
    for (index, output) in reviews.iter().enumerate() {
        let kind = match output.kind {
            OutputKind::External => "external",
            OutputKind::Change => "change",
        };
        println!(
            "output[{index}]: {} sat {kind} address={} script_sha256={}",
            output.amount_sat,
            output.address,
            hex(&output.script_sha256)
        );
    }
    println!("display_commitment: {}", hex(&commitment));
    Ok(())
}

fn usage() -> String {
    "LWallet offline PSBT inspector (non-signing)\n\nusage:\n  lwallet-cli inspect <binary.psbt> --policy-id <64-hex> --external-descriptor <checksummed-wsh> --change-descriptor <checksummed-wsh> --range-start N --range-end N [--network bitcoin|testnet|signet|regtest] [--max-fee-sat N] [--max-fee-rate N]\n  lwallet-cli --help\n  lwallet-cli --version".to_owned()
}

fn parse_network(value: &str) -> Result<Network, String> {
    match value {
        "bitcoin" => Ok(Network::Bitcoin),
        "testnet" => Ok(Network::Testnet),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        _ => Err(format!("unsupported network: {value}")),
    }
}

fn parse_u64(value: &str, flag: &str) -> Result<u64, String> {
    value
        .parse()
        .map_err(|_| format!("invalid integer for {flag}: {value}"))
}

fn parse_u32(value: &str, flag: &str) -> Result<u32, String> {
    value
        .parse()
        .map_err(|_| format!("invalid integer for {flag}: {value}"))
}

fn parse_32_bytes(value: &str, flag: &str) -> Result<[u8; 32], String> {
    let bytes =
        Vec::<u8>::from_hex(value).map_err(|error| format!("invalid hex for {flag}: {error}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{flag} must contain exactly 32 bytes"))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(DIGITS[usize::from(byte >> 4)]));
        output.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    output
}
