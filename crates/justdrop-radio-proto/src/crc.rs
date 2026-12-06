//! Zero-dependency IEEE 802.3 CRC-32 checksum used by RAL control framing and SPSC ring guards.

/// Compile-time generated Slice-by-4 IEEE 802.3 CRC-32 lookup tables (reflected polynomial `0xEDB88320`).
const fn build_crc32_tables() -> [[u32; 256]; 4] {
    let mut tables = [[0u32; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 4 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
}

static CRC32_TABLES: [[u32; 256]; 4] = build_crc32_tables();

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

    /// Feeds a byte slice into the running checksum using Slice-by-4 lookup.
    #[inline]
    pub fn update(&mut self, bytes: &[u8]) {
        let mut crc = self.state;
        let mut chunks = bytes.chunks_exact(4);
        for chunk in &mut chunks {
            let word = crc ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            crc = CRC32_TABLES[3][(word & 0xFF) as usize]
                ^ CRC32_TABLES[2][((word >> 8) & 0xFF) as usize]
                ^ CRC32_TABLES[1][((word >> 16) & 0xFF) as usize]
                ^ CRC32_TABLES[0][((word >> 24) & 0xFF) as usize];
        }
        for &b in chunks.remainder() {
            crc = (crc >> 8) ^ CRC32_TABLES[0][((crc ^ (b as u32)) & 0xFF) as usize];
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

    fn crc32_bytewise_ref(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc = (crc >> 8) ^ CRC32_TABLES[0][((crc ^ (b as u32)) & 0xFF) as usize];
        }
        !crc
    }

    #[test]
    fn standard_check_value_matches_ieee_802_3() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn incremental_and_slice_by_4_match_bytewise_reference() {
        let mut h = Crc32Hasher::new();
        for part in [&b"1234"[..], &b"567"[..], &b"89"[..]] {
            h.update(part);
        }
        assert_eq!(h.finalize(), crc32(b"123456789"));

        let data: Vec<u8> = (0..=131u8).map(|i| i.wrapping_mul(73) ^ 0xA5).collect();
        for len in 0..=data.len() {
            assert_eq!(crc32(&data[..len]), crc32_bytewise_ref(&data[..len]));
        }
        for split in 0..=data.len() {
            let mut inc = Crc32Hasher::new();
            inc.update(&data[..split]);
            inc.update(&data[split..]);
            assert_eq!(inc.finalize(), crc32_bytewise_ref(&data));
        }
    }
}
