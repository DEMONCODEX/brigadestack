//! Native validation for `fleet_dot.validate_ownership_report`, reusing the
//! phase-3 `prepared_handoff` report validator so ownership writes share the
//! same bounded allowlist, byte fence, repo/host policy and normalization.

use super::WErr;
use super::prepared_handoff;
use crate::policy::PyValue;

/// `fleet_dot.validate_ownership_report` normalized envelope. Every
/// `DotReportError` maps to Python ownership's fixed field-bound refusal.
pub(super) fn validate_ownership_report(raw: &PyValue) -> Result<PyValue, WErr> {
    prepared_handoff::ownership_report(raw)
        .map_err(|_| WErr::field_bound("invalid bounded ownership report"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> PyValue {
        crate::policy_write::parse_body(raw.as_bytes()).unwrap()
    }

    #[test]
    fn normalizes_ownership_report_like_python() {
        let report = parse(
            r#"{"version":1,"provider":"dot","session_id":"session-1","agent_label":"agent-1","sequence":1,"observed_at":"2026-01-01T02:00:00+02:00","repo_identity":"github.com/example/repo","task":"task","evidence_refs":["https://example.com/x","receipt-1"]}"#,
        );
        let normalized = validate_ownership_report(&report).unwrap();
        assert_eq!(
            normalized.get("observed_at").and_then(PyValue::as_str),
            Some("2026-01-01T00:00:00+00:00")
        );
        assert_eq!(
            normalized
                .get("evidence_verification")
                .and_then(PyValue::as_str),
            Some("reported-unverified")
        );
        assert_eq!(
            normalized
                .get("provider_lifecycle")
                .and_then(PyValue::as_str),
            Some("unobserved")
        );
        let json = normalized.to_json();
        assert!(json.starts_with(
            r#"{"version": 1, "provider": "dot", "agent_label": "agent-1", "sequence": 1, "source": "explicit-metadata", "source_scope": "explicit-session", "coverage": "explicitly-reported-sessions", "observed_at": "2026-01-01T00:00:00+00:00", "session_id": "session-1", "repo_identity": "github.com/example/repo", "task": "task", "evidence_refs": ["https://example.com/x", "receipt-1"], "evidence_verification": "reported-unverified", "provider_lifecycle": "unobserved"}"#
        ));
    }

    #[test]
    fn refuses_report_hosts_credentials_and_forbidden_fields() {
        let valid = r#"{"version":1,"provider":"dot","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00Z","task":"t"}"#;
        assert!(validate_ownership_report(&parse(valid)).is_ok());
        for raw in [
            r#"{"version":1,"provider":"dot","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00","task":"t"}"#,
            r#"{"version":1,"provider":"dot","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00Z","task":"token: secret"}"#,
            r#"{"version":1,"provider":"dot","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00Z","repo_identity":"example/repo"}"#,
            r#"{"version":1,"provider":"other","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00Z"}"#,
            r#"{"version":1,"provider":"dot","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00Z","work_id":"wl-1"}"#,
            r#"{"version":1,"provider":"dot","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00Z","evidence_refs":["https://localhost/x"]}"#,
            r#"{"version":1,"provider":"dot","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00Z","evidence_refs":["https://127.0.0.1/x"]}"#,
            r#"{"version":1,"provider":"dot","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00Z","evidence_refs":["https://[2001:db8::1]/x"]}"#,
        ] {
            assert!(validate_ownership_report(&parse(raw)).is_err(), "{raw}");
        }
        for url in ["https://8.8.8.8/x", "https://[2001:4860:4860::8888]/x"] {
            let raw = format!(
                r#"{{"version":1,"provider":"dot","session_id":"s","agent_label":"a","sequence":0,"observed_at":"2026-01-01T00:00:00Z","evidence_refs":["{url}"]}}"#
            );
            assert!(validate_ownership_report(&parse(&raw)).is_ok(), "{url}");
        }
    }
}
