#![forbid(unsafe_code)]
#![doc = "Authenticated portable vault encryption with a hardware-rooted key boundary."]

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

mod bip39_passphrase;

pub use bip39_passphrase::{
    Bip39Error, derive_bip39_seed_for_creation, derive_bip39_seed_for_recovery,
};

const MAGIC: [u8; 4] = *b"LWVT";
const VERSION: u16 = 1;
const SUITE_XCHACHA20_POLY1305: u16 = 1;
const KDF_ARGON2ID_HKDF_SHA256: u16 = 1;
const ARGON_MEMORY_KIB: u32 = 65_536;
const ARGON_TIME_COST: u32 = 3;
const ARGON_LANES: u32 = 1;
const HEADER_LEN: usize = 184;
const MAX_CIPHERTEXT_BYTES: usize = 1_048_592;
const MIN_PASSPHRASE_BYTES: usize = 16;

/// Metadata authenticated with an encrypted vault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VaultMetadata {
    /// Unique wallet policy commitment.
    pub policy_id: [u8; 32],
    /// Commitment to hardware identity and approved measured-boot state.
    pub hardware_binding: [u8; 32],
    /// Monotonic security epoch protected by the hardware backend.
    pub security_epoch: u32,
    /// Random unique identifier for this vault lineage.
    pub vault_id: [u8; 16],
}

/// Strong random material required for one vault encryption.
pub struct VaultRandomness {
    salt: [u8; 32],
    nonce: [u8; 24],
}

impl VaultRandomness {
    /// Accepts independently generated random salt and nonce material.
    ///
    /// # Errors
    ///
    /// Rejects all-zero or repeated salt/nonce prefixes. The caller remains
    /// responsible for obtaining these bytes from the approved entropy pipeline.
    pub fn new(salt: [u8; 32], nonce: [u8; 24]) -> Result<Self, VaultError> {
        if salt == [0; 32] || nonce == [0; 24] || salt[..24] == nonce {
            return Err(VaultError::InvalidRandomness);
        }
        Ok(Self { salt, nonce })
    }
}

impl Drop for VaultRandomness {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.nonce.zeroize();
    }
}

/// Hardware boundary that derives a vault-specific wrapping key from a non-exportable root.
pub trait HardwareKeyDeriver {
    /// Derives 256 bits for the supplied domain-separated vault context.
    ///
    /// # Errors
    ///
    /// Returns [`HardwareKeyError`] unless current hardware identity, measured
    /// boot, local presence and monotonic state all match enrolled policy.
    fn derive_key(&self, context: &[u8; 32], output: &mut [u8; 32])
    -> Result<(), HardwareKeyError>;
}

/// Opaque failure from the hardware root boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HardwareKeyError;

/// Canonical encrypted vault.
pub struct EncryptedVault {
    metadata: VaultMetadata,
    salt: [u8; 32],
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

impl EncryptedVault {
    /// Returns authenticated metadata without exposing ciphertext internals.
    #[must_use]
    pub const fn metadata(&self) -> &VaultMetadata {
        &self.metadata
    }

    /// Encodes the vault in one canonical bounded binary format.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::TooLarge`] when the encoded length cannot be represented.
    pub fn encode(&self) -> Result<Vec<u8>, VaultError> {
        let ciphertext_len =
            u32::try_from(self.ciphertext.len()).map_err(|_| VaultError::TooLarge)?;
        let mut output = Vec::with_capacity(HEADER_LEN + self.ciphertext.len());
        output.extend_from_slice(&canonical_header(
            self.metadata,
            self.salt,
            self.nonce,
            ciphertext_len,
        ));
        output.extend_from_slice(&self.ciphertext);
        Ok(output)
    }

    /// Parses a canonical encrypted vault without decrypting it.
    ///
    /// # Errors
    ///
    /// Rejects malformed, unsupported, non-canonical, truncated or oversized input.
    pub fn decode(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() < HEADER_LEN || bytes.len() > HEADER_LEN + MAX_CIPHERTEXT_BYTES {
            return Err(VaultError::InvalidFormat);
        }
        if bytes[..4] != MAGIC {
            return Err(VaultError::InvalidFormat);
        }
        if read_u16(bytes, 4) != VERSION
            || read_u16(bytes, 6) != SUITE_XCHACHA20_POLY1305
            || read_u16(bytes, 8) != KDF_ARGON2ID_HKDF_SHA256
            || read_u16(bytes, 10) != 0
            || read_u32(bytes, 12) != ARGON_MEMORY_KIB
            || read_u32(bytes, 16) != ARGON_TIME_COST
            || read_u32(bytes, 20) != ARGON_LANES
            || bytes[28..40] != [0; 12]
        {
            return Err(VaultError::UnsupportedParameters);
        }
        let ciphertext_len =
            usize::try_from(read_u32(bytes, 24)).map_err(|_| VaultError::InvalidFormat)?;
        if ciphertext_len > MAX_CIPHERTEXT_BYTES || HEADER_LEN + ciphertext_len != bytes.len() {
            return Err(VaultError::InvalidFormat);
        }
        let metadata = VaultMetadata {
            policy_id: copy_array(&bytes[96..128]),
            hardware_binding: copy_array(&bytes[128..160]),
            security_epoch: read_u32(bytes, 160),
            vault_id: copy_array(&bytes[168..184]),
        };
        if bytes[164..168] != [0; 4] {
            return Err(VaultError::InvalidFormat);
        }
        let salt = copy_array(&bytes[40..72]);
        let nonce = copy_array(&bytes[72..96]);
        VaultRandomness::new(salt, nonce)?;
        Ok(Self {
            metadata,
            salt,
            nonce,
            ciphertext: bytes[HEADER_LEN..].to_vec(),
        })
    }
}

impl Drop for EncryptedVault {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.nonce.zeroize();
        self.ciphertext.zeroize();
    }
}

/// Vault encryption/decryption failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VaultError {
    /// Plaintext, ciphertext or encoded size exceeds the fixed bound.
    TooLarge,
    /// Passphrase is absent or below the mandatory byte-length floor.
    WeakPassphrase,
    /// Salt or nonce material fails catastrophic checks.
    InvalidRandomness,
    /// Hardware-rooted derivation failed.
    HardwareUnavailable,
    /// Argon2 or HKDF derivation failed.
    KeyDerivationFailed,
    /// AEAD authentication or encryption failed.
    AuthenticationFailed,
    /// Binary input is malformed or non-canonical.
    InvalidFormat,
    /// Cipher suite, KDF parameters or reserved fields are unsupported.
    UnsupportedParameters,
    /// Vault belongs to another wallet or hardware binding.
    BindingMismatch,
    /// Vault security epoch is older than protected monotonic state.
    SecurityRollback,
}

/// Encrypts a bounded vault using passphrase hardening and a hardware-derived key.
///
/// # Errors
///
/// Fails closed for weak inputs, unavailable hardware, KDF failure or AEAD failure.
#[allow(clippy::needless_pass_by_value)]
pub fn seal(
    plaintext: &[u8],
    passphrase: &[u8],
    metadata: VaultMetadata,
    randomness: VaultRandomness,
    hardware: &impl HardwareKeyDeriver,
) -> Result<EncryptedVault, VaultError> {
    if plaintext.is_empty() || plaintext.len() > MAX_CIPHERTEXT_BYTES - 16 {
        return Err(VaultError::TooLarge);
    }
    validate_passphrase(passphrase)?;
    let ciphertext_len = u32::try_from(plaintext.len() + 16).map_err(|_| VaultError::TooLarge)?;
    let header = canonical_header(metadata, randomness.salt, randomness.nonce, ciphertext_len);
    let key = derive_encryption_key(passphrase, &metadata, &randomness.salt, hardware)?;
    let aead_key = Key::try_from(&key[..]).map_err(|_| VaultError::KeyDerivationFailed)?;
    let nonce =
        XNonce::try_from(&randomness.nonce[..]).map_err(|_| VaultError::InvalidRandomness)?;
    let cipher = XChaCha20Poly1305::new(&aead_key);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(EncryptedVault {
        metadata,
        salt: randomness.salt,
        nonce: randomness.nonce,
        ciphertext,
    })
}

/// Authenticates and decrypts a vault after binding and rollback checks.
///
/// # Errors
///
/// Returns one fail-closed [`VaultError`] for binding, rollback, hardware, KDF
/// or AEAD authentication failure.
pub fn open(
    vault: &EncryptedVault,
    passphrase: &[u8],
    expected_policy_id: [u8; 32],
    expected_hardware_binding: [u8; 32],
    minimum_security_epoch: u32,
    hardware: &impl HardwareKeyDeriver,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if vault.metadata.policy_id != expected_policy_id
        || vault.metadata.hardware_binding != expected_hardware_binding
    {
        return Err(VaultError::BindingMismatch);
    }
    if vault.metadata.security_epoch < minimum_security_epoch {
        return Err(VaultError::SecurityRollback);
    }
    validate_passphrase(passphrase)?;
    let ciphertext_len = u32::try_from(vault.ciphertext.len()).map_err(|_| VaultError::TooLarge)?;
    let header = canonical_header(vault.metadata, vault.salt, vault.nonce, ciphertext_len);
    let key = derive_encryption_key(passphrase, &vault.metadata, &vault.salt, hardware)?;
    let aead_key = Key::try_from(&key[..]).map_err(|_| VaultError::KeyDerivationFailed)?;
    let nonce = XNonce::try_from(&vault.nonce[..]).map_err(|_| VaultError::InvalidFormat)?;
    let cipher = XChaCha20Poly1305::new(&aead_key);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &vault.ciphertext,
                aad: &header,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| VaultError::AuthenticationFailed)
}

fn derive_encryption_key(
    passphrase: &[u8],
    metadata: &VaultMetadata,
    salt: &[u8; 32],
    hardware: &impl HardwareKeyDeriver,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let context = hardware_context(metadata);
    let mut hardware_key = Zeroizing::new([0; 32]);
    hardware
        .derive_key(&context, &mut hardware_key)
        .map_err(|_| VaultError::HardwareUnavailable)?;
    let params = Params::new(ARGON_MEMORY_KIB, ARGON_TIME_COST, ARGON_LANES, Some(32))
        .map_err(|_| VaultError::KeyDerivationFailed)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut password_key = Zeroizing::new([0; 32]);
    argon
        .hash_password_into(passphrase, salt, &mut password_key[..])
        .map_err(|_| VaultError::KeyDerivationFailed)?;
    let mut ikm = Zeroizing::new([0; 64]);
    ikm[..32].copy_from_slice(&hardware_key[..]);
    ikm[32..].copy_from_slice(&password_key[..]);
    let hkdf = Hkdf::<Sha256>::new(Some(salt), &ikm[..]);
    let mut key = Zeroizing::new([0; 32]);
    hkdf.expand(b"LWallet/vault-encryption-key/v1\0", &mut key[..])
        .map_err(|_| VaultError::KeyDerivationFailed)?;
    Ok(key)
}

fn validate_passphrase(passphrase: &[u8]) -> Result<(), VaultError> {
    if passphrase.len() < MIN_PASSPHRASE_BYTES {
        return Err(VaultError::WeakPassphrase);
    }
    Ok(())
}

fn hardware_context(metadata: &VaultMetadata) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"LWallet/hardware-vault-derivation/v1\0");
    hasher.update(metadata.policy_id);
    hasher.update(metadata.hardware_binding);
    hasher.update(metadata.security_epoch.to_be_bytes());
    hasher.update(metadata.vault_id);
    hasher.finalize().into()
}

fn canonical_header(
    metadata: VaultMetadata,
    salt: [u8; 32],
    nonce: [u8; 24],
    ciphertext_len: u32,
) -> [u8; HEADER_LEN] {
    let mut header = [0; HEADER_LEN];
    header[..4].copy_from_slice(&MAGIC);
    header[4..6].copy_from_slice(&VERSION.to_be_bytes());
    header[6..8].copy_from_slice(&SUITE_XCHACHA20_POLY1305.to_be_bytes());
    header[8..10].copy_from_slice(&KDF_ARGON2ID_HKDF_SHA256.to_be_bytes());
    header[12..16].copy_from_slice(&ARGON_MEMORY_KIB.to_be_bytes());
    header[16..20].copy_from_slice(&ARGON_TIME_COST.to_be_bytes());
    header[20..24].copy_from_slice(&ARGON_LANES.to_be_bytes());
    header[24..28].copy_from_slice(&ciphertext_len.to_be_bytes());
    header[40..72].copy_from_slice(&salt);
    header[72..96].copy_from_slice(&nonce);
    header[96..128].copy_from_slice(&metadata.policy_id);
    header[128..160].copy_from_slice(&metadata.hardware_binding);
    header[160..164].copy_from_slice(&metadata.security_epoch.to_be_bytes());
    header[168..184].copy_from_slice(&metadata.vault_id);
    header
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(copy_array(&bytes[offset..offset + 2]))
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(copy_array(&bytes[offset..offset + 4]))
}

fn copy_array<const SIZE: usize>(bytes: &[u8]) -> [u8; SIZE] {
    let mut output = [0; SIZE];
    output.copy_from_slice(bytes);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestHardware;

    impl HardwareKeyDeriver for TestHardware {
        fn derive_key(
            &self,
            context: &[u8; 32],
            output: &mut [u8; 32],
        ) -> Result<(), HardwareKeyError> {
            *output = Sha256::digest([b"test hardware".as_slice(), context].concat()).into();
            Ok(())
        }
    }

    const METADATA: VaultMetadata = VaultMetadata {
        policy_id: [1; 32],
        hardware_binding: [2; 32],
        security_epoch: 7,
        vault_id: [3; 16],
    };

    fn randomness() -> Result<VaultRandomness, VaultError> {
        VaultRandomness::new([4; 32], [5; 24])
    }

    #[test]
    fn round_trip_and_canonical_encoding() {
        let randomness = randomness();
        assert!(randomness.is_ok());
        if let Ok(randomness) = randomness {
            let vault = seal(
                b"descriptor and recovery material",
                b"correct horse battery staple",
                METADATA,
                randomness,
                &TestHardware,
            );
            assert!(vault.is_ok());
            if let Ok(vault) = vault {
                let encoded = vault.encode();
                assert!(encoded.is_ok());
                if let Ok(encoded) = encoded {
                    let decoded = EncryptedVault::decode(&encoded);
                    assert!(decoded.is_ok());
                    if let Ok(decoded) = decoded {
                        let plaintext = open(
                            &decoded,
                            b"correct horse battery staple",
                            [1; 32],
                            [2; 32],
                            7,
                            &TestHardware,
                        );
                        assert!(
                            matches!(plaintext, Ok(value) if value.as_slice() == b"descriptor and recovery material")
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn tampering_wrong_password_and_rollback_fail() {
        let randomness = randomness();
        assert!(randomness.is_ok());
        if let Ok(randomness) = randomness {
            let vault = seal(
                b"secret",
                b"correct horse battery staple",
                METADATA,
                randomness,
                &TestHardware,
            );
            assert!(vault.is_ok());
            if let Ok(vault) = vault {
                assert!(matches!(
                    open(
                        &vault,
                        b"incorrect password material",
                        [1; 32],
                        [2; 32],
                        7,
                        &TestHardware,
                    ),
                    Err(VaultError::AuthenticationFailed)
                ));
                assert!(matches!(
                    open(
                        &vault,
                        b"correct horse battery staple",
                        [1; 32],
                        [2; 32],
                        8,
                        &TestHardware,
                    ),
                    Err(VaultError::SecurityRollback)
                ));
                let encoded = vault.encode();
                assert!(encoded.is_ok());
                if let Ok(mut encoded) = encoded {
                    let last = encoded.len().saturating_sub(1);
                    encoded[last] ^= 1;
                    let decoded = EncryptedVault::decode(&encoded);
                    assert!(decoded.is_ok());
                    if let Ok(decoded) = decoded {
                        assert!(matches!(
                            open(
                                &decoded,
                                b"correct horse battery staple",
                                [1; 32],
                                [2; 32],
                                7,
                                &TestHardware,
                            ),
                            Err(VaultError::AuthenticationFailed)
                        ));
                    }
                }
            }
        }
    }
}
