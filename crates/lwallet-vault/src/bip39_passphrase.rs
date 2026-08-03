//! BIP39 mnemonic passphrase derivation boundary.

use std::borrow::Cow;

use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

const REQUIRED_WORDS: usize = 24;

/// Failure while validating a BIP39 mnemonic or its passphrase confirmation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bip39Error {
    /// The mnemonic is not valid English BIP39, including its checksum.
    InvalidMnemonic,
    /// `LWallet` requires a 24-word mnemonic carrying 256 bits of entropy.
    InvalidWordCount,
    /// The two independently entered passphrases differ after BIP39 NFKD normalization.
    PassphraseConfirmationMismatch,
}

/// Validates a 24-word mnemonic and two passphrase entries, then derives its BIP39 seed.
///
/// The optional passphrase is commonly called the "25th word", but BIP39 permits
/// any UTF-8 string, including spaces or an empty string. Both the mnemonic and
/// passphrase are normalized according to BIP39 before PBKDF2-HMAC-SHA512.
///
/// # Errors
///
/// Rejects an invalid mnemonic, any word count other than 24, or passphrase
/// entries that differ after normalization.
pub fn derive_bip39_seed_for_creation(
    mnemonic: &str,
    passphrase: &str,
    passphrase_confirmation: &str,
) -> Result<Zeroizing<[u8; 64]>, Bip39Error> {
    let normalized_passphrase = normalize_secret(passphrase);
    let normalized_confirmation = normalize_secret(passphrase_confirmation);
    if normalized_passphrase.as_bytes() != normalized_confirmation.as_bytes() {
        return Err(Bip39Error::PassphraseConfirmationMismatch);
    }
    derive(mnemonic, &normalized_passphrase)
}

/// Validates a 24-word mnemonic and derives its BIP39 seed for recovery.
///
/// Every passphrase, including a typo, maps to a different valid wallet. Callers
/// must verify a known address or descriptor before accepting recovered state.
///
/// # Errors
///
/// Rejects an invalid mnemonic or any word count other than 24.
pub fn derive_bip39_seed_for_recovery(
    mnemonic: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 64]>, Bip39Error> {
    let normalized_passphrase = normalize_secret(passphrase);
    derive(mnemonic, &normalized_passphrase)
}

fn derive(mnemonic: &str, normalized_passphrase: &str) -> Result<Zeroizing<[u8; 64]>, Bip39Error> {
    let mnemonic =
        Mnemonic::parse_in(Language::English, mnemonic).map_err(|_| Bip39Error::InvalidMnemonic)?;
    if mnemonic.word_count() != REQUIRED_WORDS {
        return Err(Bip39Error::InvalidWordCount);
    }
    Ok(Zeroizing::new(
        mnemonic.to_seed_normalized(normalized_passphrase),
    ))
}

fn normalize_secret(secret: &str) -> Zeroizing<String> {
    let mut normalized = Cow::Owned(secret.to_owned());
    Mnemonic::normalize_utf8_cow(&mut normalized);
    Zeroizing::new(normalized.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn supports_optional_passphrase_and_confirmation() {
        let protected = derive_bip39_seed_for_creation(MNEMONIC_24, "TREZOR", "TREZOR");
        let empty = derive_bip39_seed_for_creation(MNEMONIC_24, "", "");
        assert!(protected.is_ok());
        assert!(empty.is_ok());
        assert!(matches!((protected, empty), (Ok(a), Ok(b)) if *a != *b));
    }

    #[test]
    fn matches_official_256_bit_trezor_vector() {
        let expected = [
            0xbd, 0xa8, 0x54, 0x46, 0xc6, 0x84, 0x13, 0x70, 0x70, 0x90, 0xa5, 0x20, 0x22, 0xed,
            0xd2, 0x6a, 0x1c, 0x94, 0x62, 0x29, 0x50, 0x29, 0xf2, 0xe6, 0x0c, 0xd7, 0xc4, 0xf2,
            0xbb, 0xd3, 0x09, 0x71, 0x70, 0xaf, 0x7a, 0x4d, 0x73, 0x24, 0x5c, 0xaf, 0xa9, 0xc3,
            0xcc, 0xa8, 0xd5, 0x61, 0xa7, 0xc3, 0xde, 0x6f, 0x5d, 0x4a, 0x10, 0xbe, 0x8e, 0xd2,
            0xa5, 0xe6, 0x08, 0xd6, 0x8f, 0x92, 0xfc, 0xc8,
        ];
        let seed = derive_bip39_seed_for_recovery(MNEMONIC_24, "TREZOR");
        assert!(matches!(seed, Ok(actual) if *actual == expected));
    }

    #[test]
    fn applies_nfkd_and_rejects_confirmation_mismatch() {
        let composed = derive_bip39_seed_for_creation(MNEMONIC_24, "caf\u{e9}", "cafe\u{301}");
        assert!(composed.is_ok());
        assert_eq!(
            derive_bip39_seed_for_creation(MNEMONIC_24, "correct", "incorrect"),
            Err(Bip39Error::PassphraseConfirmationMismatch)
        );
    }

    #[test]
    fn rejects_non_24_word_mnemonics() {
        let mnemonic_12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert_eq!(
            derive_bip39_seed_for_recovery(mnemonic_12, ""),
            Err(Bip39Error::InvalidWordCount)
        );
        assert_eq!(
            derive_bip39_seed_for_recovery("not a valid mnemonic", ""),
            Err(Bip39Error::InvalidMnemonic)
        );
    }
}
