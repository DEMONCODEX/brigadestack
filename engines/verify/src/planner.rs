//! Incremental planner: the union of dynamic coverage edges (primary),
//! static code-graph edges (gap-fill), explicit path ownership (policy), and
//! unobserved nodeids (always selected). RFC section 3.4.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Normalize a repo-relative path for comparison: forward slashes, no
/// surrounding whitespace, and lexical collapsing of empty, `.`, and
/// resolvable `..` segments (`src//foo.py`, `./src/foo.py`, and
/// `a/../src/foo.py` all normalize to `src/foo.py`). A leading `..` that
/// cannot be resolved stays, so paths outside the repo never match an
/// in-repo edge. Absolute paths keep their leading `/` and likewise never
/// match repo-relative edges; inputs are expected to be repo-relative.
pub fn normalize_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let absolute = replaced.starts_with('/');
    let mut out: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if matches!(out.last(), Some(&last) if last != "..") {
                    out.pop();
                } else {
                    out.push("..");
                }
            }
            other => out.push(other),
        }
    }
    let joined = out.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

fn normalize_all(paths: &[String]) -> BTreeSet<String> {
    paths
        .iter()
        .map(|p| normalize_path(p))
        .filter(|p| !p.is_empty())
        .collect()
}

/// One observed edge set for a nodeid: files it touched (dynamic) or files
/// statically attributed to it (static). Accepts `touched` or `files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub nodeid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touched: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

impl Edge {
    pub fn new(nodeid: impl Into<String>, files: Vec<String>) -> Self {
        Self {
            nodeid: nodeid.into(),
            touched: Vec::new(),
            files,
        }
    }

    /// All files this edge claims, normalized.
    pub fn all_files(&self) -> BTreeSet<String> {
        let mut out = normalize_all(&self.touched);
        out.extend(normalize_all(&self.files));
        out
    }
}

/// Explicit path ownership (RFC 3.4 source 3): a change under `prefix`
/// selects the listed nodeids, plus known nodeids under `nodeid_prefixes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipRule {
    pub prefix: String,
    #[serde(default)]
    pub nodeids: Vec<String>,
    #[serde(default)]
    pub nodeid_prefixes: Vec<String>,
}

/// Why a nodeid was selected. Serialized lowercase for stable JSON output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionSource {
    Dynamic,
    Ownership,
    Static,
    ChangedFile,
    Unobserved,
}

impl SelectionSource {
    fn label(self) -> &'static str {
        match self {
            Self::Dynamic => "dynamic",
            Self::Ownership => "ownership",
            Self::Static => "static",
            Self::ChangedFile => "changed_file",
            Self::Unobserved => "unobserved",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Selection {
    pub nodeid: String,
    pub sources: Vec<SelectionSource>,
    pub matched_files: Vec<String>,
}

/// Everything the planner needs. All collections default to empty so a
/// partial input is valid; an empty changed set selects only unobserved and
/// ownership-free nodeids nothing else (by design: no change, no work,
/// except unobserved nodeids which are always selected when known).
#[derive(Debug, Clone, Default)]
pub struct PlanInput {
    pub changed_files: Vec<String>,
    pub dynamic_edges: Vec<Edge>,
    pub static_edges: Vec<Edge>,
    /// Test files from a code-graph `affected` report
    /// (`affected_tests[].file_path`). Mapped to nodeids by file part.
    pub static_affected_files: Vec<String>,
    /// Every nodeid the caller knows about (collection output). Nodeids with
    /// no dynamic or static observation are always selected.
    pub known_nodeids: Vec<String>,
    pub ownership: Vec<OwnershipRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub changed_files: Vec<String>,
    pub selected: Vec<Selection>,
    /// Counts per source label, for shadow reporting.
    pub source_counts: BTreeMap<String, usize>,
}

struct Acc {
    sources: BTreeSet<SelectionSource>,
    matched: BTreeSet<String>,
}

impl Acc {
    fn add(&mut self, source: SelectionSource, files: impl IntoIterator<Item = String>) {
        self.sources.insert(source);
        self.matched.extend(files);
    }

    fn add_refs(&mut self, source: SelectionSource, files: &[String]) {
        self.sources.insert(source);
        self.matched.extend(files.iter().cloned());
    }
}

/// File part of a nodeid: the segment before the first `::`. For Python
/// nodeids this is the test file path; for other runners it may not be a
/// path at all, in which case it simply never matches a changed file.
/// Ownership nodeid-prefix match with a segment boundary: `tests/test_hub`
/// matches `tests/test_hub::x` and `tests/test_hub/x`, but not
/// `tests/test_hub_extra.py::x`. A prefix already ending in `::` or `/`
/// matches by plain prefix.
fn nodeid_prefix_matches(nodeid: &str, prefix: &str) -> bool {
    if nodeid == prefix {
        return true;
    }
    if prefix.ends_with("::") || prefix.ends_with('/') {
        return nodeid.starts_with(prefix);
    }
    nodeid.starts_with(&format!("{prefix}::")) || nodeid.starts_with(&format!("{prefix}/"))
}

fn nodeid_file_part(nodeid: &str) -> String {
    normalize_path(nodeid.split("::").next().unwrap_or(nodeid))
}

/// Compute the incremental plan. Pure and deterministic: output is sorted by
/// nodeid, matched files are sorted, and duplicate inputs collapse.
pub fn plan(input: &PlanInput) -> Plan {
    let changed: BTreeSet<String> = normalize_all(&input.changed_files);
    let known: BTreeSet<String> = input
        .known_nodeids
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    let static_affected: BTreeSet<String> = normalize_all(&input.static_affected_files);

    let mut acc: BTreeMap<String, Acc> = BTreeMap::new();
    let mut observed: BTreeSet<String> = BTreeSet::new();

    let mut apply_edges =
        |edges: &[Edge], source: SelectionSource, acc: &mut BTreeMap<String, Acc>| {
            for edge in edges {
                let nodeid = edge.nodeid.trim().to_string();
                if nodeid.is_empty() {
                    continue;
                }
                let files = edge.all_files();
                if !files.is_empty() {
                    observed.insert(nodeid.clone());
                }
                let hits: Vec<String> = files.intersection(&changed).cloned().collect();
                if !hits.is_empty() {
                    acc.entry(nodeid)
                        .or_insert_with(empty_acc)
                        .add(source, hits);
                }
            }
        };
    apply_edges(&input.dynamic_edges, SelectionSource::Dynamic, &mut acc);
    apply_edges(&input.static_edges, SelectionSource::Static, &mut acc);

    // Static file-level attribution and changed test files both map through
    // the nodeid file part. Candidates: every known nodeid, plus any nodeid
    // already in the union inputs.
    let mut candidates: BTreeSet<String> = known.clone();
    for e in input.dynamic_edges.iter().chain(&input.static_edges) {
        candidates.insert(e.nodeid.trim().to_string());
    }
    for nodeid in &candidates {
        if nodeid.is_empty() {
            continue;
        }
        let file_part = nodeid_file_part(nodeid);
        if static_affected.contains(&file_part) {
            acc.entry(nodeid.clone())
                .or_insert_with(empty_acc)
                .add(SelectionSource::Static, [file_part.clone()]);
            observed.insert(nodeid.clone());
        }
        if changed.contains(&file_part) {
            acc.entry(nodeid.clone())
                .or_insert_with(empty_acc)
                .add(SelectionSource::ChangedFile, [file_part]);
        }
    }

    // Explicit ownership: policy, not inference.
    for rule in &input.ownership {
        let prefix = normalize_path(&rule.prefix)
            .trim_end_matches('/')
            .to_string();
        if prefix.is_empty() {
            continue;
        }
        let owned_hit = changed
            .iter()
            .any(|c| c == &prefix || c.starts_with(&format!("{prefix}/")));
        if !owned_hit {
            continue;
        }
        let matched: Vec<String> = changed
            .iter()
            .filter(|c| *c == &prefix || c.starts_with(&format!("{prefix}/")))
            .cloned()
            .collect();
        for nodeid in rule.nodeids.iter().map(|n| n.trim().to_string()) {
            if !nodeid.is_empty() {
                acc.entry(nodeid)
                    .or_insert_with(empty_acc)
                    .add_refs(SelectionSource::Ownership, &matched);
            }
        }
        for pfx in &rule.nodeid_prefixes {
            let pfx = pfx.trim();
            if pfx.is_empty() {
                continue;
            }
            for nodeid in &known {
                if nodeid_prefix_matches(nodeid, pfx) {
                    acc.entry(nodeid.clone())
                        .or_insert_with(empty_acc)
                        .add_refs(SelectionSource::Ownership, &matched);
                }
            }
        }
    }

    // Unobserved known nodeids are always selected (RFC 3.4: bias toward
    // selecting, never away). A nodeid observed only via the static
    // file-part mapping above counts as observed.
    for nodeid in &known {
        if !observed.contains(nodeid) && !acc.contains_key(nodeid) {
            acc.entry(nodeid.clone())
                .or_insert_with(empty_acc)
                .sources
                .insert(SelectionSource::Unobserved);
        }
    }

    let mut source_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut selected = Vec::with_capacity(acc.len());
    for (nodeid, a) in acc {
        for s in &a.sources {
            *source_counts.entry(s.label().to_string()).or_insert(0) += 1;
        }
        selected.push(Selection {
            nodeid,
            sources: a.sources.into_iter().collect(),
            matched_files: a.matched.into_iter().collect(),
        });
    }
    selected.sort_by(|a, b| a.nodeid.cmp(&b.nodeid));

    Plan {
        changed_files: changed.into_iter().collect(),
        selected,
        source_counts,
    }
}

fn empty_acc() -> Acc {
    Acc {
        sources: BTreeSet::new(),
        matched: BTreeSet::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(p: &Plan) -> Vec<&str> {
        p.selected.iter().map(|s| s.nodeid.as_str()).collect()
    }

    #[test]
    fn dynamic_intersection_selects_and_normalizes_paths() {
        let p = plan(&PlanInput {
            changed_files: vec!["src\\foo.py".into(), "./src/foo.py".into()],
            dynamic_edges: vec![
                Edge::new("tests/test_a.py::test_x", vec![]),
                Edge {
                    nodeid: "tests/test_a.py::test_y".into(),
                    touched: vec!["src/foo.py".into()],
                    files: vec![],
                },
            ],
            ..Default::default()
        });
        assert_eq!(ids(&p), vec!["tests/test_a.py::test_y"]);
        assert_eq!(p.selected[0].sources, vec![SelectionSource::Dynamic]);
        assert_eq!(p.changed_files, vec!["src/foo.py"]);
    }

    #[test]
    fn static_union_and_code_graph_file_mapping() {
        let p = plan(&PlanInput {
            changed_files: vec!["src/bar.py".into()],
            static_edges: vec![Edge::new("crate::tests::unit", vec!["src/bar.py".into()])],
            static_affected_files: vec!["tests/test_b.py".into()],
            known_nodeids: vec![
                "tests/test_b.py::test_z".into(),
                "tests/test_b.py::test_w".into(),
            ],
            ..Default::default()
        });
        assert!(ids(&p).contains(&"crate::tests::unit"));
        assert!(ids(&p).contains(&"tests/test_b.py::test_z"));
        let z = p
            .selected
            .iter()
            .find(|s| s.nodeid.contains("test_z"))
            .unwrap();
        assert_eq!(z.sources, vec![SelectionSource::Static]);
    }

    #[test]
    fn ownership_and_changed_test_file() {
        let p = plan(&PlanInput {
            changed_files: vec!["engines/hub/src/lib.rs".into(), "tests/test_c.py".into()],
            known_nodeids: vec![
                "tests/test_c.py::test_new".into(),
                "tests/test_hub.py::test_hub".into(),
            ],
            ownership: vec![OwnershipRule {
                prefix: "engines/".into(),
                nodeids: vec![],
                nodeid_prefixes: vec!["tests/test_hub.py".into()],
            }],
            ..Default::default()
        });
        let hub = p
            .selected
            .iter()
            .find(|s| s.nodeid.contains("test_hub"))
            .unwrap();
        assert!(hub.sources.contains(&SelectionSource::Ownership));
        let c = p
            .selected
            .iter()
            .find(|s| s.nodeid.contains("test_new"))
            .unwrap();
        assert!(c.sources.contains(&SelectionSource::ChangedFile));
    }

    #[test]
    fn unobserved_known_nodeids_are_always_selected() {
        let p = plan(&PlanInput {
            changed_files: vec!["src/unrelated.py".into()],
            dynamic_edges: vec![Edge::new(
                "tests/test_obs.py::test_o",
                vec!["src/other.py".into()],
            )],
            known_nodeids: vec![
                "tests/test_obs.py::test_o".into(),
                "tests/test_new.py::test_n".into(),
            ],
            ..Default::default()
        });
        assert_eq!(ids(&p), vec!["tests/test_new.py::test_n"]);
        assert_eq!(p.selected[0].sources, vec![SelectionSource::Unobserved]);
    }

    #[test]
    fn normalization_collapses_redundant_segments() {
        assert_eq!(normalize_path("src//foo.py"), "src/foo.py");
        assert_eq!(normalize_path("./src/./foo.py"), "src/foo.py");
        assert_eq!(normalize_path("a/b/../foo.py"), "a/foo.py");
        assert_eq!(normalize_path("../outside.py"), "../outside.py");
        assert_eq!(normalize_path("/abs/foo.py"), "/abs/foo.py");
        assert_eq!(normalize_path("src\\foo.py"), "src/foo.py");
    }

    #[test]
    fn ownership_prefixes_trim_and_respect_boundaries() {
        let p = plan(&PlanInput {
            changed_files: vec!["engines/x.rs".into()],
            known_nodeids: vec![
                "tests/test_hub.py::test_a".into(),
                "tests/test_hub_extra.py::test_b".into(),
            ],
            ownership: vec![OwnershipRule {
                prefix: "engines/".into(),
                nodeids: vec![],
                nodeid_prefixes: vec![" tests/test_hub.py ".into(), "".into()],
            }],
            ..Default::default()
        });
        let selected = ids(&p);
        assert!(
            selected.contains(&"tests/test_hub.py::test_a"),
            "{selected:?}"
        );
        // The extra file is only selected as unobserved (no edges), never
        // through the trimmed ownership prefix.
        let extra = p
            .selected
            .iter()
            .find(|s| s.nodeid == "tests/test_hub_extra.py::test_b")
            .unwrap();
        assert_eq!(extra.sources, vec![SelectionSource::Unobserved]);
        assert!(!selected.contains(&""));
    }

    #[test]
    fn empty_change_selects_nothing_without_known_nodeids() {
        let p = plan(&PlanInput::default());
        assert!(p.selected.is_empty());
        assert!(p.source_counts.is_empty());
    }

    #[test]
    fn sources_merge_and_output_is_sorted() {
        let p = plan(&PlanInput {
            changed_files: vec!["src/foo.py".into()],
            dynamic_edges: vec![Edge {
                nodeid: "b::test".into(),
                touched: vec!["src/foo.py".into()],
                files: vec![],
            }],
            static_edges: vec![Edge::new("b::test", vec!["src/foo.py".into()])],
            known_nodeids: vec!["a::test".into()],
            ..Default::default()
        });
        assert_eq!(ids(&p), vec!["a::test", "b::test"]);
        let b = p.selected.iter().find(|s| s.nodeid == "b::test").unwrap();
        assert_eq!(
            b.sources,
            vec![SelectionSource::Dynamic, SelectionSource::Static]
        );
    }
}
