//! 0x-prefixed hex, strict on the way in.

/// Bytes as lowercase hex with a 0x prefix.
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 + 2 * bytes.len());
    out.push_str("0x");
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}

/// Parses 0x-prefixed hex. Anything else is an error, never a shorter value:
/// a truncated hash must not be signed.
pub fn decode(name: &str, value: &str) -> Result<Vec<u8>, String> {
    let digits = value
        .strip_prefix("0x")
        .ok_or_else(|| format!("{name} must start with 0x"))?
        .as_bytes();
    if digits.len() % 2 != 0 {
        return Err(format!("{name} must have an even number of hex digits"));
    }
    digits
        .chunks_exact(2)
        .map(|pair| Ok(nibble(name, pair[0])? << 4 | nibble(name, pair[1])?))
        .collect()
}

/// `decode`, requiring exactly 32 bytes.
pub fn decode32(name: &str, value: &str) -> Result<[u8; 32], String> {
    let bytes = decode(name, value)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| format!("{name} must be 32 bytes, got {}", bytes.len()))
}

fn nibble(name: &str, digit: u8) -> Result<u8, String> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        b'A'..=b'F' => Ok(digit - b'A' + 10),
        _ => Err(format!("{name} has a character that is not a hex digit")),
    }
}
