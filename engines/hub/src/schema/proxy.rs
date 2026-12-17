//! Lazy-family routing for requests the managed front forwards to Python.
//!
//! The Rust front owns schema creation for the reviewed lazy families even
//! while their routes stay proxied. Before forwarding a matched request it
//! ensures the family in the audited shared writer transaction and marks the
//! upstream request with [`ENSURED_HEADER`]. Python's managed schema-ownership
//! handshake trusts that header only on the keyed loopback upstream, verifies
//! the family objects exist read-only, and skips its local `ensure_schema`
//! DDL for that request. Unmatched or unclassified requests carry no mark, so
//! Python retains its existing on-demand DDL there (and standalone Python
//! never sees the managed handshake at all).
use crate::policy_write;

/// Internal request header from the managed Rust front to its Python child.
/// The front strips any client-supplied value before setting its own.
pub const ENSURED_HEADER: &str = "x-brigade-schema-ensured";

/// Every lazy family a proxied request can need, in catalog order. Kept in
/// sync with `lazy-v51.json` by the unit test below.
pub const KNOWN_FAMILIES: [&str; 8] = [
    "fleet_mcp_reports",
    "fleet_model_inventory",
    "fleet_node_projects",
    "fleet_policy_migration",
    "fleet_project_boards",
    "fleet_skills_review",
    "fleet_t3_observations",
    "work_edges",
];

/// The lazy families a proxied request must have ensured before Python handles
/// it. Empty for unknown paths, methods, and bodies that do not reach a lazy
/// family's on-demand schema call.
pub fn required_families(method: &str, path: &str, body: &[u8]) -> Vec<&'static str> {
    match method {
        "GET" => match path {
            "/deck/mcp" => vec!["fleet_mcp_reports"],
            "/deck/skills" | "/deck/skills/plan" => vec!["fleet_skills_review"],
            "/deck/policy" | "/deck/repos" => vec!["fleet_model_inventory"],
            "/policy/inventory" => vec!["fleet_model_inventory"],
            _ => Vec::new(),
        },
        "POST" => {
            // Python's Worklore dispatcher splits the path into non-empty
            // segments, so /work//edges and /work/edges/ are the same route.
            let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
            if segments == ["work", "edges"] {
                return vec!["work_edges"];
            }
            match path {
                "/mcp/report" => vec!["fleet_mcp_reports"],
                "/skills/report" | "/deck/skills" => vec!["fleet_skills_review"],
                "/projects/board" => vec!["fleet_project_boards"],
                "/deck/policy" | "/deck/pr-rules" => vec!["fleet_model_inventory"],
                "/policy" => policy_action_families(body),
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

fn policy_action_families(body: &[u8]) -> Vec<&'static str> {
    match policy_write::policy_action(body).as_deref() {
        Some("projects-observe") => vec!["fleet_node_projects"],
        Some("t3-observe") => vec!["fleet_t3_observations"],
        Some("inventory-ingest") => vec!["fleet_model_inventory"],
        _ => Vec::new(),
    }
}

/// Whether `header` is a valid Rust-front ensured-family list. Unknown tokens
/// or malformed values are ignored rather than trusted.
pub fn parse_ensured_header(value: &str) -> Vec<&'static str> {
    let mut families = Vec::new();
    for token in value.split(',').take(16) {
        let token = token.trim();
        if let Some(family) = KNOWN_FAMILIES.iter().find(|known| **known == token) {
            if !families.contains(family) {
                families.push(*family);
            }
        }
    }
    families
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::lazy;

    #[test]
    fn family_list_matches_the_lazy_catalog() {
        let catalog = lazy::family_names();
        let mut ours = KNOWN_FAMILIES.to_vec();
        let mut theirs = catalog.clone();
        ours.sort_unstable();
        theirs.sort_unstable();
        assert_eq!(ours, theirs);
    }

    #[test]
    fn every_proxied_first_use_route_maps_to_its_family() {
        let cases: [(&str, &str, &str, &[&str]); 26] = [
            ("GET", "/deck/mcp", "", &["fleet_mcp_reports"]),
            ("POST", "/mcp/report", "{}", &["fleet_mcp_reports"]),
            ("GET", "/deck/skills", "", &["fleet_skills_review"]),
            ("GET", "/deck/skills/plan", "", &["fleet_skills_review"]),
            ("POST", "/deck/skills", "csrf=x", &["fleet_skills_review"]),
            ("POST", "/skills/report", "{}", &["fleet_skills_review"]),
            ("POST", "/projects/board", "{}", &["fleet_project_boards"]),
            ("GET", "/deck/policy", "", &["fleet_model_inventory"]),
            ("POST", "/deck/policy", "csrf=x", &["fleet_model_inventory"]),
            (
                "POST",
                "/deck/pr-rules",
                "csrf=x",
                &["fleet_model_inventory"],
            ),
            ("GET", "/deck/repos", "", &["fleet_model_inventory"]),
            ("GET", "/policy/inventory", "", &["fleet_model_inventory"]),
            (
                "POST",
                "/policy",
                r#"{"action":"inventory-ingest"}"#,
                &["fleet_model_inventory"],
            ),
            (
                "POST",
                "/policy",
                r#"{"action":"projects-observe"}"#,
                &["fleet_node_projects"],
            ),
            (
                "POST",
                "/policy",
                r#"{"action":"t3-observe"}"#,
                &["fleet_t3_observations"],
            ),
            ("POST", "/work/edges", "{}", &["work_edges"]),
            ("POST", "/work//edges", "{}", &["work_edges"]),
            ("POST", "/work/edges/", "{}", &["work_edges"]),
            ("POST", "/work///edges/", "{}", &["work_edges"]),
            ("POST", "/work/edges/extra", "{}", &[]),
            ("POST", "/work/edges/%65", "{}", &[]),
            ("GET", "/unknown", "", &[]),
            ("POST", "/unknown", "{}", &[]),
            ("POST", "/policy", r#"{"action":"save"}"#, &[]),
            ("GET", "/work/edges", "", &[]),
            ("PUT", "/mcp/report", "{}", &[]),
        ];
        for (method, path, body, expected) in cases {
            assert_eq!(
                required_families(method, path, body.as_bytes()),
                expected,
                "{method} {path} {body}"
            );
        }
    }

    #[test]
    fn policy_action_matches_python_trimming_and_lenient_json() {
        assert_eq!(
            required_families("POST", "/policy", br#"{"action":" inventory-ingest "}"#),
            vec!["fleet_model_inventory"]
        );
        assert_eq!(
            required_families(
                "POST",
                "/policy",
                br#"{"action":"save","action":"projects-observe"}"#
            ),
            vec!["fleet_node_projects"]
        );
        assert_eq!(
            required_families(
                "POST",
                "/policy",
                br#"{"action":"inventory-ingest","x":NaN}"#
            ),
            vec!["fleet_model_inventory"]
        );
        assert_eq!(
            required_families(
                "POST",
                "/policy",
                br#"{"action":"t3-observe","note":"\ud800"}"#
            ),
            vec!["fleet_t3_observations"]
        );
        for invalid in [
            b"".as_slice(),
            b"{",
            br#"{"action":1}"#,
            br#"{"action":""}"#,
            br#"{"action":"inventory-ingest""#,
            br#"{"action":"inventory-ingest"} trailing"#,
            br#"{"action":"preview"}"#,
        ] {
            assert!(
                required_families("POST", "/policy", invalid).is_empty(),
                "{}",
                String::from_utf8_lossy(invalid)
            );
        }
    }

    #[test]
    fn ensured_header_accepts_only_known_families() {
        assert_eq!(
            parse_ensured_header("fleet_model_inventory, work_edges, nope"),
            vec!["fleet_model_inventory", "work_edges"]
        );
        assert!(parse_ensured_header("").is_empty());
        assert!(parse_ensured_header("../../etc/passwd").is_empty());
    }
}
