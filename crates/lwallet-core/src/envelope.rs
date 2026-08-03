/// Wire-format magic for all `LWallet` transfer envelopes.
const MAGIC: [u8; 4] = *b"LWLT";
/// Current envelope version.
const VERSION: u8 = 1;
/// Encoded header size.
pub const HEADER_LEN: usize = 96;

/// Direction of an offline transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Direction {
    /// Unsigned request entering the offline device.
    Request = 1,
    /// Signed response leaving the offline device.
    Response = 2,
}

/// A fixed-size, canonical transfer header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnvelopeHeader {
    direction: Direction,
    network_id: u32,
    policy_id: [u8; 32],
    request_id: [u8; 16],
    payload_len: u32,
    payload_sha256: [u8; 32],
}

/// Envelope parsing failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvelopeError {
    /// Header length is not exact.
    InvalidLength,
    /// Magic does not identify `LWallet` data.
    InvalidMagic,
    /// Version is unknown.
    UnsupportedVersion,
    /// Direction byte is invalid.
    InvalidDirection,
    /// Reserved bytes are not zero.
    NonCanonicalReserved,
    /// Payload exceeds the caller's configured bound.
    PayloadTooLarge,
}

impl EnvelopeHeader {
    /// Constructs a validated header.
    #[must_use]
    pub const fn new(
        direction: Direction,
        network_id: u32,
        policy_id: [u8; 32],
        request_id: [u8; 16],
        payload_len: u32,
        payload_sha256: [u8; 32],
    ) -> Self {
        Self {
            direction,
            network_id,
            policy_id,
            request_id,
            payload_len,
            payload_sha256,
        }
    }

    /// Encodes the header canonically.
    #[must_use]
    pub fn encode(self) -> [u8; HEADER_LEN] {
        let mut out = [0_u8; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC);
        out[4] = VERSION;
        out[5] = self.direction as u8;
        // bytes 6..8 are reserved and remain zero
        out[8..12].copy_from_slice(&self.network_id.to_be_bytes());
        out[12..44].copy_from_slice(&self.policy_id);
        out[44..60].copy_from_slice(&self.request_id);
        out[60..64].copy_from_slice(&self.payload_len.to_be_bytes());
        out[64..96].copy_from_slice(&self.payload_sha256);
        out
    }

    /// Parses an exact canonical header and applies a payload bound.
    ///
    /// # Errors
    ///
    /// Returns an [`EnvelopeError`] for a malformed, non-canonical,
    /// unsupported, or oversized header.
    pub fn decode(bytes: &[u8], max_payload_len: u32) -> Result<Self, EnvelopeError> {
        if bytes.len() != HEADER_LEN {
            return Err(EnvelopeError::InvalidLength);
        }
        if bytes[0..4] != MAGIC {
            return Err(EnvelopeError::InvalidMagic);
        }
        if bytes[4] != VERSION {
            return Err(EnvelopeError::UnsupportedVersion);
        }
        if bytes[6..8] != [0, 0] {
            return Err(EnvelopeError::NonCanonicalReserved);
        }
        let direction = match bytes[5] {
            1 => Direction::Request,
            2 => Direction::Response,
            _ => return Err(EnvelopeError::InvalidDirection),
        };
        let network_id = u32::from_be_bytes(copy_array::<4>(&bytes[8..12]));
        let policy_id = copy_array::<32>(&bytes[12..44]);
        let request_id = copy_array::<16>(&bytes[44..60]);
        let payload_len = u32::from_be_bytes(copy_array::<4>(&bytes[60..64]));
        if payload_len > max_payload_len {
            return Err(EnvelopeError::PayloadTooLarge);
        }
        let payload_sha256 = copy_array::<32>(&bytes[64..96]);

        Ok(Self::new(
            direction,
            network_id,
            policy_id,
            request_id,
            payload_len,
            payload_sha256,
        ))
    }

    /// Returns the declared payload length.
    #[must_use]
    pub const fn payload_len(self) -> u32 {
        self.payload_len
    }

    /// Returns the direction.
    #[must_use]
    pub const fn direction(self) -> Direction {
        self.direction
    }
}

fn copy_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0_u8; N];
    out.copy_from_slice(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_canonical_header() {
        let header = EnvelopeHeader::new(Direction::Request, 7, [3; 32], [4; 16], 99, [5; 32]);
        let decoded = EnvelopeHeader::decode(&header.encode(), 100);
        assert!(decoded.is_ok());
        let decoded = decoded.unwrap_or(header);
        assert_eq!(decoded.direction(), Direction::Request);
        assert_eq!(decoded.payload_len(), 99);
    }

    #[test]
    fn rejects_nonzero_reserved_bytes() {
        let mut bytes =
            EnvelopeHeader::new(Direction::Request, 0, [0; 32], [0; 16], 0, [0; 32]).encode();
        bytes[6] = 1;
        assert_eq!(
            EnvelopeHeader::decode(&bytes, 0),
            Err(EnvelopeError::NonCanonicalReserved)
        );
    }

    #[test]
    fn rejects_oversized_payload() {
        let bytes =
            EnvelopeHeader::new(Direction::Request, 0, [0; 32], [0; 16], 11, [0; 32]).encode();
        assert_eq!(
            EnvelopeHeader::decode(&bytes, 10),
            Err(EnvelopeError::PayloadTooLarge)
        );
    }
}
