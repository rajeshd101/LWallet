#![doc = "End-to-end authorization-path tests for the non-signing emulator."]

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use lwallet_bitcoin::{ScriptPolicy, analyze_psbt};
use lwallet_core::{
    ApprovalSession, ApprovalSet, ApprovedRequest, AuditReceipt, CapabilityState, HardwareEvidence,
    HardwarePlatform, HighValuePolicy, Network, OperationContext, Policy, QuorumPolicy,
    RiskIndicators, VAULT_FORMAT_VERSION, VaultAuthenticator, VaultHeader, classify_risk,
    compute_display_commitment, evaluate_hardware, evaluate_vault,
};

struct TestVaultAuthenticator;

impl VaultAuthenticator for TestVaultAuthenticator {
    fn verify(&self, _digest: &[u8; 32], _tag: &[u8; 32]) -> bool {
        true
    }
}

fn verified_hardware()
-> Result<lwallet_core::HardwareAuthorization, lwallet_core::HardwareRejection> {
    evaluate_hardware(
        HardwareEvidence {
            platform: HardwarePlatform::AppleSilicon,
            physical_machine: CapabilityState::Verified,
            hardware_root_healthy: CapabilityState::Verified,
            secure_boot: CapabilityState::Verified,
            measured_boot: CapabilityState::Verified,
            non_exportable_wrapping_key: CapabilityState::Verified,
            full_disk_encryption: CapabilityState::Verified,
            iommu: CapabilityState::Verified,
            hardware_rng: CapabilityState::Verified,
            memory_protection: CapabilityState::Verified,
            local_user_presence: CapabilityState::Verified,
            offline: CapabilityState::Verified,
            maintained: CapabilityState::Verified,
        },
        operation_context(),
    )
}

fn operation_context() -> OperationContext {
    OperationContext {
        session_id: [5; 16],
        policy_id: [4; 32],
        boot_measurement: [8; 32],
        authorization_counter: 1,
    }
}

fn verified_vault(
    policy_id: [u8; 32],
) -> Result<lwallet_core::VaultAuthorization, lwallet_core::VaultError> {
    evaluate_vault(
        &VaultHeader {
            format_version: VAULT_FORMAT_VERSION,
            security_epoch: 1,
            hardware_binding: [8; 32],
            policy_id,
            ciphertext_sha256: [7; 32],
            authentication_tag: [6; 32],
        },
        [8; 32],
        1,
        operation_context(),
        &TestVaultAuthenticator,
    )
}

fn witness_script(byte: u8) -> ScriptBuf {
    let mut bytes = vec![byte; 34];
    bytes[0] = 0x00;
    bytes[1] = 0x20;
    ScriptBuf::from_bytes(bytes)
}

#[test]
#[allow(clippy::too_many_lines)]
fn psbt_to_quorum_authorization_flow() -> Result<(), bitcoin::psbt::Error> {
    let owned = witness_script(1);
    let external = witness_script(2);
    let change = witness_script(3);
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
                script_pubkey: external,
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

    let mut scripts = ScriptPolicy::new(Network::Bitcoin, [4; 32]);
    scripts.add_owned_input_script(owned);
    scripts.add_change_script(change);
    let summary = analyze_psbt::<4>(&psbt.serialize(), &scripts);
    assert!(summary.is_ok());
    if let Ok(summary) = summary {
        let policy = Policy {
            policy_id: [4; 32],
            network: Network::Bitcoin,
            max_fee_sat: 2_000,
            max_fee_rate_sat_vb: 100,
            max_external_outputs: 1,
            require_change: true,
        };
        let authorization = policy.authorize(summary);
        assert!(authorization.is_ok());
        if let Ok(authorization) = authorization {
            let display = compute_display_commitment(&authorization);
            let mut session = ApprovalSession::empty();
            let hardware = verified_hardware();
            assert!(hardware.is_ok());
            let vault = verified_vault(policy.policy_id);
            assert!(vault.is_ok());
            if let (Ok(hardware), Ok(vault)) = (hardware, vault) {
                let risk = classify_risk(
                    HighValuePolicy {
                        absolute_threshold_sat: 1_000_000,
                        balance_threshold_bps: 5_000,
                        daily_threshold_sat: 1_000_000,
                        required_quorum: 2,
                    },
                    50_000,
                    1_000_000,
                    0,
                    RiskIndicators::default(),
                );
                assert!(risk.is_ok());
                if let Ok(risk) = risk {
                    assert!(
                        session
                            .load(
                                hardware,
                                vault,
                                risk,
                                None,
                                ApprovedRequest {
                                    session_id: [5; 16],
                                    transaction_digest: authorization.summary().txid,
                                    display_commitment: display,
                                    policy_id: policy.policy_id,
                                    key_id: 0,
                                },
                            )
                            .is_ok()
                    );
                }
            }
            assert!(session.approve_display(display.to_bytes()).is_ok());
            let command = session.issue_command();
            assert!(command.is_ok());
            if let Ok(command) = command {
                let receipt = AuditReceipt {
                    request_id: command.session_id,
                    policy_id: command.policy_id,
                    firmware_sha256: [6; 32],
                    transaction_digest: command.transaction_digest,
                    display_commitment: command.display_commitment,
                    presence_counter: 1,
                };
                assert_ne!(receipt.signing_digest(), [0; 32]);
            }
        }
    }

    let approvals = ApprovalSet::new(QuorumPolicy {
        threshold: 2,
        participants: 3,
    });
    assert!(approvals.is_ok());
    if let Ok(mut approvals) = approvals {
        assert!(approvals.approve(0).is_ok());
        assert!(approvals.approve(2).is_ok());
        assert!(approvals.authorized());
    }
    Ok(())
}
