//! Zero-dependency IEEE 802.3 CRC-32 checksum used by RAL control framing and SPSC ring guards.

/// Compile-time generated standard IEEE 802.3 CRC-32 lookup table (reflected polynomial `0xEDB88320`).
const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = build_crc32_table();

/// Incremental IEEE CRC-32 hasher that supports scatter/gather slices without allocation.
#[derive(Debug, Clone)]
pub struct Crc32Hasher {
    state: u32,
}

impl Default for Crc32Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32Hasher {
    /// Creates a new CRC-32 hasher initialized to the standard seed.
    #[inline]
    pub const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    /// Feeds a byte slice into the running checksum.
    #[inline]
    pub fn update(&mut self, bytes: &[u8]) {
        let mut crc = self.state;
        for &b in bytes {
            let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
            crc = (crc >> 8) ^ CRC32_TABLE[idx];
        }
        self.state = crc;
    }

    /// Finalizes and returns the IEEE CRC-32 checksum.
    #[inline]
    pub const fn finalize(&self) -> u32 {
        !self.state
    }
}

/// Computes the IEEE CRC-32 checksum of a single contiguous byte slice.
#[inline]
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut hasher = Crc32Hasher::new();
    hasher.update(bytes);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_check_value_matches_ieee_802_3() {
        // Standard CRC-32 test vector for "123456789" is 0xCBF43926.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn incremental_matches_one_shot() {
        let mut h = Crc32Hasher::new();
        h.update(b"1234");
        h.update(b"567");
        h.update(b"89");
        assert_eq!(h.finalize(), crc32(b"123456789"));
    }
}
