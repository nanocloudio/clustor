//! Fixed-size collections for no_std modules.

/// Simple CRC32C implementation (Castagnoli polynomial).
/// Used by the WAL for frame integrity. Not hardware-accelerated;
/// sufficient for module-level validation.
pub struct Crc32c {
    state: u32,
}

impl Default for Crc32c {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32c {
    pub const fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    pub fn reset(&mut self) {
        self.state = 0xFFFF_FFFF;
    }

    /// Update CRC with `data`. Uses the nibble-table approach (32-entry table)
    /// for compact code size.
    pub fn update(&mut self, data: &[u8]) {
        // Castagnoli CRC32C nibble table.
        const TABLE: [u32; 16] = [
            0x0000_0000,
            0x105E_C76F,
            0x20BD_8EDE,
            0x30E3_49B1,
            0x417B_1DBC,
            0x5125_DAD3,
            0x61C6_9362,
            0x7198_540D,
            0x82F6_3B78,
            0x92A8_FC17,
            0xA24B_B5A6,
            0xB215_72C9,
            0xC38D_26C4,
            0xD3D3_E1AB,
            0xE330_A81A,
            0xF36E_6F75,
        ];
        let mut crc = self.state;
        for &b in data {
            crc = (crc >> 4) ^ TABLE[((crc ^ b as u32) & 0x0F) as usize];
            crc = (crc >> 4) ^ TABLE[((crc ^ (b as u32 >> 4)) & 0x0F) as usize];
        }
        self.state = crc;
    }

    pub fn finalize(&self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}
