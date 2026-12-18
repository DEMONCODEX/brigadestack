//! Random identifiers in the shapes the Python CLI generates.

/// `uuid4().hex`: 32 lowercase hex digits with the UUID version and variant bits set.
pub fn uuid4_hex() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the operating system random source is available");
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `claiming.generate_claim_id()`.
pub fn generate_claim_id() -> String {
    format!("claim-{}", uuid4_hex())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_hex_is_a_version_4_uuid() {
        let first = uuid4_hex();
        assert_eq!(first.len(), 32);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        );
        assert_eq!(&first[12..13], "4");
        assert!(matches!(&first[16..17], "8" | "9" | "a" | "b"));
        assert_ne!(first, uuid4_hex());
        assert!(generate_claim_id().starts_with("claim-"));
    }
}
