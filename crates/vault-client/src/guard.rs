//! Memory-hygiene wrappers: no `Clone`, redacted `Debug`, zeroize on drop.

use std::fmt;
use std::ops::{Deref, DerefMut};

use zeroize::Zeroizing;

/// Bytes that must never appear in logs and are wiped on drop.
pub struct SensitiveBytes(Zeroizing<Vec<u8>>);

impl SensitiveBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Pre-sized buffer for `serde_json::to_writer`: no reallocation means no
    /// stale plaintext copy is left in the heap while serializing.
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(capacity)))
    }

    pub fn push(&mut self, byte: u8) {
        self.0.push(byte);
    }

    pub fn zeroize_now(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

impl Deref for SensitiveBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SensitiveBytes {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl std::io::Write for SensitiveBytes {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl fmt::Debug for SensitiveBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SensitiveBytes(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn pre_sized_buffer_is_wiped_on_demand() {
        let mut buffer = SensitiveBytes::with_capacity(64);
        buffer.write_all(b"{\"secret\":\"value\"}").unwrap();
        assert!(!buffer.is_empty());
        buffer.zeroize_now();
        assert!(buffer.is_empty());
    }
}
