//! Allocation-free Ethernet frame validation and bounded descriptor-ring state.

pub const ETHERNET_HEADER_BYTES: usize = 14;
pub const ETHERNET_MTU: usize = 1500;
/// Header plus MTU, excluding the FCS inserted/stripped by the e1000 device.
pub const MAX_ETHERNET_FRAME_BYTES: usize = ETHERNET_HEADER_BYTES + ETHERNET_MTU;
#[cfg(any(test, northstar_e1000_test))]
pub const MIN_ETHERNET_FRAME_BYTES: usize = 60;
pub const E1000_RING_DESCRIPTORS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    TruncatedHeader,
    Oversize,
    DestinationBufferTooSmall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EthernetHeader {
    pub destination: [u8; 6],
    pub source: [u8; 6],
    pub ether_type: u16,
}

/// Validate an Ethernet frame without its FCS and decode its fixed 14-byte header.
pub fn parse_ethernet_header(frame: &[u8]) -> Result<EthernetHeader, FrameError> {
    if frame.len() < ETHERNET_HEADER_BYTES {
        return Err(FrameError::TruncatedHeader);
    }
    if frame.len() > MAX_ETHERNET_FRAME_BYTES {
        return Err(FrameError::Oversize);
    }
    let mut destination = [0u8; 6];
    let mut source = [0u8; 6];
    destination.copy_from_slice(&frame[..6]);
    source.copy_from_slice(&frame[6..12]);
    Ok(EthernetHeader {
        destination,
        source,
        ether_type: u16::from_be_bytes([frame[12], frame[13]]),
    })
}

#[cfg(any(test, northstar_e1000_test))]
/// Copy a validated frame into a caller-provided bounded buffer.
pub fn copy_ethernet_frame(frame: &[u8], output: &mut [u8]) -> Result<usize, FrameError> {
    parse_ethernet_header(frame)?;
    if output.len() < frame.len() {
        return Err(FrameError::DestinationBufferTooSmall);
    }
    output[..frame.len()].copy_from_slice(frame);
    Ok(frame.len())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RingError {
    ZeroCapacity,
    Full,
    IndexOutOfRange,
    NotInFlight,
}

/// Fixed-size model for TX descriptor ownership. A descriptor remains busy until
/// hardware reports completion and the driver calls `complete` for that index.
pub struct TxRingState<const N: usize> {
    busy: [bool; N],
    next: usize,
}

impl<const N: usize> TxRingState<N> {
    pub const fn new() -> Self {
        Self {
            busy: [false; N],
            next: 0,
        }
    }

    #[cfg(any(test, northstar_e1000_test))]
    pub const fn capacity(&self) -> usize {
        N
    }

    pub const fn next_index(&self) -> Option<usize> {
        if N == 0 {
            None
        } else {
            Some(self.next)
        }
    }

    pub fn is_busy(&self, index: usize) -> Result<bool, RingError> {
        if N == 0 {
            return Err(RingError::ZeroCapacity);
        }
        self.busy
            .get(index)
            .copied()
            .ok_or(RingError::IndexOutOfRange)
    }

    /// Reserve exactly the next in-order descriptor and advance with wraparound.
    pub fn reserve(&mut self) -> Result<usize, RingError> {
        if N == 0 {
            return Err(RingError::ZeroCapacity);
        }
        let index = self.next;
        if self.busy[index] {
            return Err(RingError::Full);
        }
        self.busy[index] = true;
        self.next = if index + 1 == N { 0 } else { index + 1 };
        Ok(index)
    }

    /// Return a completed descriptor to software ownership.
    pub fn complete(&mut self, index: usize) -> Result<(), RingError> {
        if N == 0 {
            return Err(RingError::ZeroCapacity);
        }
        let Some(busy) = self.busy.get_mut(index) else {
            return Err(RingError::IndexOutOfRange);
        };
        if !*busy {
            return Err(RingError::NotInFlight);
        }
        *busy = false;
        Ok(())
    }
}

impl<const N: usize> Default for TxRingState<N> {
    fn default() -> Self {
        Self::new()
    }
}
