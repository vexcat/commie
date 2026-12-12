//! GUIDs, kept as lowercase strings without braces.

pub const IUNKNOWN: &str = "00000000-0000-0000-c000-000000000046";
pub const IDISPATCH: &str = "00020400-0000-0000-c000-000000000046";
pub const IINSPECTABLE: &str = "af86e2e0-b12d-4c6a-9c5a-d7aa65101e90";

/// A GUID's 16 bytes in memory order.
pub fn format(b: &[u8]) -> String {
    let d1 = u32::from_le_bytes(b[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(b[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(b[6..8].try_into().unwrap());
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// The GUID `s` spells, braced or bare.
pub fn parse(s: &str) -> Option<String> {
    let t = s.trim().trim_start_matches('{').trim_end_matches('}');
    let ok = t.len() == 36 && t.char_indices().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() });
    ok.then(|| t.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses() {
        assert_eq!(super::parse("{00000000-0000-0000-C000-000000000046}").as_deref(), Some(super::IUNKNOWN));
        assert_eq!(super::parse("{00000000-0000-0000-C000}"), None);
    }
}
