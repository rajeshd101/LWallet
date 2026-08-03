use sha2::{Digest, Sha256};

/// Maximum frame payload supported by the protocol.
pub const MAX_FRAME_PAYLOAD: usize = 512;

/// One bounded transport frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame {
    /// Request identifier shared by every frame in a set.
    pub request_id: [u8; 16],
    /// Zero-based frame index.
    pub index: u16,
    /// Total number of frames.
    pub total: u16,
    /// Number of populated payload bytes.
    pub payload_len: u16,
    /// Payload storage.
    payload: [u8; MAX_FRAME_PAYLOAD],
    /// SHA-256 of frame metadata and populated payload.
    pub digest: [u8; 32],
}

/// Framing and assembly failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    /// Frame payload is empty or too large.
    InvalidPayloadLength,
    /// Frame count is zero or above the configured capacity.
    InvalidFrameCount,
    /// Frame index lies outside the declared set.
    InvalidFrameIndex,
    /// Frame digest is incorrect.
    InvalidDigest,
    /// Frame belongs to another request.
    RequestMismatch,
    /// Frame count changed during assembly.
    FrameCountMismatch,
    /// The same index was received more than once.
    DuplicateFrame,
    /// Assembled payload exceeds capacity.
    PayloadTooLarge,
    /// Assembly is incomplete.
    Incomplete,
}

impl Frame {
    /// Constructs a frame and computes its digest.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError`] when payload or index metadata is invalid.
    pub fn new(
        request_id: [u8; 16],
        index: u16,
        total: u16,
        payload: &[u8],
    ) -> Result<Self, FrameError> {
        if payload.is_empty() || payload.len() > MAX_FRAME_PAYLOAD {
            return Err(FrameError::InvalidPayloadLength);
        }
        if total == 0 || index >= total {
            return Err(FrameError::InvalidFrameIndex);
        }
        let payload_len =
            u16::try_from(payload.len()).map_err(|_| FrameError::InvalidPayloadLength)?;
        let mut storage = [0_u8; MAX_FRAME_PAYLOAD];
        storage[..payload.len()].copy_from_slice(payload);
        let digest = frame_digest(request_id, index, total, payload_len, payload);
        Ok(Self {
            request_id,
            index,
            total,
            payload_len,
            payload: storage,
            digest,
        })
    }

    /// Returns the populated payload.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload[..usize::from(self.payload_len)]
    }

    /// Verifies the frame's complete digest.
    #[must_use]
    pub fn verify(&self) -> bool {
        self.digest
            == frame_digest(
                self.request_id,
                self.index,
                self.total,
                self.payload_len,
                self.payload(),
            )
    }
}

/// Fixed-capacity frame assembler.
#[derive(Debug)]
pub struct FrameSet<const FRAMES: usize, const BYTES: usize> {
    request_id: Option<[u8; 16]>,
    total: Option<u16>,
    received: [bool; FRAMES],
    lengths: [u16; FRAMES],
    data: [[u8; MAX_FRAME_PAYLOAD]; FRAMES],
}

impl<const FRAMES: usize, const BYTES: usize> Default for FrameSet<FRAMES, BYTES> {
    fn default() -> Self {
        Self {
            request_id: None,
            total: None,
            received: [false; FRAMES],
            lengths: [0; FRAMES],
            data: [[0; MAX_FRAME_PAYLOAD]; FRAMES],
        }
    }
}

impl<const FRAMES: usize, const BYTES: usize> FrameSet<FRAMES, BYTES> {
    /// Adds one verified frame.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError`] for invalid integrity, inconsistent set metadata,
    /// duplicates, or capacity violations.
    pub fn push(&mut self, frame: &Frame) -> Result<(), FrameError> {
        if !frame.verify() {
            return Err(FrameError::InvalidDigest);
        }
        if usize::from(frame.total) > FRAMES {
            return Err(FrameError::InvalidFrameCount);
        }
        if let Some(request_id) = self.request_id {
            if request_id != frame.request_id {
                return Err(FrameError::RequestMismatch);
            }
        } else {
            self.request_id = Some(frame.request_id);
        }
        if let Some(total) = self.total {
            if total != frame.total {
                return Err(FrameError::FrameCountMismatch);
            }
        } else {
            self.total = Some(frame.total);
        }
        let index = usize::from(frame.index);
        if self.received[index] {
            return Err(FrameError::DuplicateFrame);
        }
        let current = self
            .lengths
            .iter()
            .try_fold(0_usize, |sum, length| sum.checked_add(usize::from(*length)))
            .ok_or(FrameError::PayloadTooLarge)?;
        if current
            .checked_add(frame.payload().len())
            .ok_or(FrameError::PayloadTooLarge)?
            > BYTES
        {
            return Err(FrameError::PayloadTooLarge);
        }
        self.data[index][..frame.payload().len()].copy_from_slice(frame.payload());
        self.lengths[index] = frame.payload_len;
        self.received[index] = true;
        Ok(())
    }

    /// Copies the complete payload into a caller-owned buffer.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError::Incomplete`] until every declared frame exists or
    /// [`FrameError::PayloadTooLarge`] if the output buffer is insufficient.
    pub fn assemble(&self, output: &mut [u8]) -> Result<usize, FrameError> {
        let total = self.total.ok_or(FrameError::Incomplete)?;
        let total = usize::from(total);
        if !self.received[..total].iter().all(|received| *received) {
            return Err(FrameError::Incomplete);
        }
        let required = self.lengths[..total]
            .iter()
            .try_fold(0_usize, |sum, length| sum.checked_add(usize::from(*length)))
            .ok_or(FrameError::PayloadTooLarge)?;
        if required > output.len() || required > BYTES {
            return Err(FrameError::PayloadTooLarge);
        }
        let mut offset = 0;
        for index in 0..total {
            let length = usize::from(self.lengths[index]);
            output[offset..offset + length].copy_from_slice(&self.data[index][..length]);
            offset += length;
        }
        Ok(required)
    }
}

fn frame_digest(
    request_id: [u8; 16],
    index: u16,
    total: u16,
    payload_len: u16,
    payload: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"LWallet/frame/v1\0");
    hasher.update(request_id);
    hasher.update(index.to_be_bytes());
    hasher.update(total.to_be_bytes());
    hasher.update(payload_len.to_be_bytes());
    hasher.update(payload);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_out_of_order_frames() {
        let first = Frame::new([1; 16], 0, 2, b"hello ");
        let second = Frame::new([1; 16], 1, 2, b"wallet");
        assert!(first.is_ok() && second.is_ok());
        let mut set = FrameSet::<2, 32>::default();
        if let (Ok(first), Ok(second)) = (first, second) {
            assert!(set.push(&second).is_ok());
            assert!(set.push(&first).is_ok());
            let mut output = [0_u8; 32];
            assert_eq!(set.assemble(&mut output), Ok(12));
            assert_eq!(&output[..12], b"hello wallet");
        }
    }

    #[test]
    fn rejects_duplicate_frame() {
        let frame = Frame::new([1; 16], 0, 1, b"x");
        assert!(frame.is_ok());
        if let Ok(frame) = frame {
            let mut set = FrameSet::<1, 8>::default();
            assert!(set.push(&frame).is_ok());
            assert_eq!(set.push(&frame), Err(FrameError::DuplicateFrame));
        }
    }

    #[test]
    fn incomplete_set_cannot_assemble() {
        let frame = Frame::new([1; 16], 0, 2, b"x");
        assert!(frame.is_ok());
        if let Ok(frame) = frame {
            let mut set = FrameSet::<2, 8>::default();
            assert!(set.push(&frame).is_ok());
            assert_eq!(set.assemble(&mut [0; 8]), Err(FrameError::Incomplete));
        }
    }
}
