//! Internal managed-front schema handshake for proxied lazy families.
//!
//! Python keeps route authorization and request validation. When an authorized
//! handler reaches a lazy `ensure_schema` in managed Rust mode without a prior
//! ensured mark, it raises an internal signal and returns
//! [`REQUIRED_HEADER`] naming the reviewed family instead of executing DDL.
//! The front ensures that family through the audited shared writer, refreshes
//! the maintenance schema gate, and retries the buffered request once with
//! [`ENSURED_HEADER`]. The Python handshake trusts that mark only over the
//! keyed managed loopback connection, verifies the family objects are present,
//! and skips local DDL. Client-supplied values for either internal header are
//! never trusted; standalone Python and direct callers keep existing DDL.
use crate::schema::lazy;

/// Internal request header from the managed Rust front to its Python child.
/// The front strips any client-supplied value before setting its own.
pub const ENSURED_HEADER: &str = "x-brigade-schema-ensured";

/// Internal response header from the Python child asking the managed front to
/// create one lazy family and retry the authorized request.
pub const REQUIRED_HEADER: &str = "x-brigade-schema-required";

/// Parse one exact family name from the Python child's internal signal.
/// Unknown, combined, or malformed values are refused rather than trusted.
pub fn parse_required_header(value: &str) -> Option<&'static str> {
    let mut parts = value.split(',');
    let family = parts.next()?.trim();
    if parts.next().is_some() {
        return None;
    }
    lazy::family_names()
        .into_iter()
        .find(|known| *known == family)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_header_accepts_only_exact_reviewed_families() {
        let names = lazy::family_names();
        assert!(!names.is_empty());
        for family in &names {
            assert_eq!(parse_required_header(family), Some(*family));
            assert_eq!(parse_required_header(&format!(" {family} ")), Some(*family));
        }
        for invalid in [
            "",
            "unknown",
            "fleet_mcp_reports,work_edges",
            "fleet_mcp_reports,",
            "../fleet_mcp_reports",
            "fleet_mcp_reports extra",
        ] {
            assert_eq!(parse_required_header(invalid), None, "{invalid}");
        }
    }
}
