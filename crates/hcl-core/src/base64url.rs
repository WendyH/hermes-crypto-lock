//! Strict base64url (RFC 4648 §5, no padding) used by every binary protocol field.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Base64Error {
    #[error("invalid base64url value")]
    Invalid,
    #[error("expected {expected} bytes, got {actual}")]
    WrongLength { expected: usize, actual: usize },
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode(value: &str) -> Result<Vec<u8>, Base64Error> {
    // Padding is not part of the protocol: reject it explicitly before the
    // engine gets a chance to be lenient.
    if value.contains('=') || value.contains('+') || value.contains('/') {
        return Err(Base64Error::Invalid);
    }
    URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .map_err(|_| Base64Error::Invalid)
}

pub fn decode_array<const N: usize>(value: &str) -> Result<[u8; N], Base64Error> {
    let bytes = decode(value)?;
    if bytes.len() != N {
        return Err(Base64Error::WrongLength {
            expected: N,
            actual: bytes.len(),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_without_padding() {
        let encoded = encode(&[0xfb, 0xff, 0x00]);
        assert_eq!(encoded, "-_8A");
        assert_eq!(decode(&encoded).unwrap(), vec![0xfb, 0xff, 0x00]);
        assert_eq!(decode_array::<3>(&encoded).unwrap(), [0xfb, 0xff, 0x00]);
    }

    #[test]
    fn rejects_padding_and_standard_alphabet() {
        assert_eq!(decode("-_8A=="), Err(Base64Error::Invalid));
        assert_eq!(decode("+/8A"), Err(Base64Error::Invalid));
    }
}
