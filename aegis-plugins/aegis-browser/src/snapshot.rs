use crate::BrowserError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AxNode {
    pub role: String,
    pub name: String,
    pub value: Option<String>,
    pub selector_hint: Option<String>,
    pub interactive: bool,
    pub children: Vec<AxNode>,
}

impl AxNode {
    pub fn new(role: impl Into<String>, name: impl Into<String>, interactive: bool) -> Self {
        Self {
            role: role.into(),
            name: name.into(),
            value: None,
            selector_hint: None,
            interactive,
            children: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SnapshotOptions {
    pub interactive_only: bool,
    pub compact: bool,
    pub max_depth: usize,
}

impl Default for SnapshotOptions {
    fn default() -> Self {
        Self {
            interactive_only: true,
            compact: true,
            max_depth: 12,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompactSnapshot {
    pub epoch: u64,
    pub origin: String,
    pub refs: BTreeMap<String, String>,
    pub lines: Vec<String>,
}

impl CompactSnapshot {
    pub fn render(&self) -> String {
        self.lines.join("\n")
    }

    /// Reject stale or post-navigation `@eN` references fail-closed.
    pub fn resolve_ref(&self, expected_epoch: u64, ref_id: &str) -> Result<&str, BrowserError> {
        if expected_epoch != self.epoch {
            return Err(BrowserError::Driver(format!(
                "STALE_SNAPSHOT_ID_ERROR: expected epoch {}, current epoch {}",
                expected_epoch, self.epoch
            )));
        }
        self.refs
            .get(ref_id)
            .map(String::as_str)
            .ok_or_else(|| BrowserError::Driver(format!("UNKNOWN_SNAPSHOT_REF: {ref_id}")))
    }
}

fn is_interactive_role(role: &str) -> bool {
    matches!(
        role.to_ascii_lowercase().as_str(),
        "button"
            | "link"
            | "textbox"
            | "searchbox"
            | "combobox"
            | "listbox"
            | "option"
            | "checkbox"
            | "radio"
            | "switch"
            | "slider"
            | "tab"
            | "menuitem"
            | "menuitemradio"
    )
}

fn is_structural_wrapper(node: &AxNode) -> bool {
    let role = node.role.to_ascii_lowercase();
    matches!(role.as_str(), "generic" | "none" | "presentation" | "group")
        && node.name.trim().is_empty()
}

pub fn format_compact_snapshot(
    root: &AxNode,
    origin: impl Into<String>,
    epoch: u64,
    opts: &SnapshotOptions,
) -> CompactSnapshot {
    let mut lines = Vec::new();
    let mut refs = BTreeMap::new();
    let mut next_ref = 1usize;

    fn walk(
        node: &AxNode,
        depth: usize,
        parent_name: Option<&str>,
        opts: &SnapshotOptions,
        lines: &mut Vec<String>,
        refs: &mut BTreeMap<String, String>,
        next_ref: &mut usize,
    ) {
        if depth > opts.max_depth {
            return;
        }
        let role_lower = node.role.to_ascii_lowercase();
        let trimmed_name = node.name.trim();

        // Deduplicate redundant StaticText children matching parent's accessible name.
        if role_lower == "statictext"
            && parent_name
                .map(|p| p.trim().eq_ignore_ascii_case(trimmed_name))
                .unwrap_or(false)
        {
            return;
        }

        if opts.compact && is_structural_wrapper(node) {
            for child in &node.children {
                walk(child, depth, parent_name, opts, lines, refs, next_ref);
            }
            return;
        }

        let interactive = node.interactive || is_interactive_role(&role_lower);
        let include = if opts.interactive_only {
            interactive
        } else {
            interactive || !trimmed_name.is_empty() || node.value.is_some()
        };

        if include {
            let indent = "  ".repeat(depth.min(8));
            let clean_name = trimmed_name.replace(['\r', '\n'], " ");
            if interactive {
                let ref_id = format!("@e{}", *next_ref);
                *next_ref += 1;
                let target = node
                    .selector_hint
                    .clone()
                    .unwrap_or_else(|| format!("{role_lower}[name=\"{clean_name}\"]"));
                refs.insert(ref_id.clone(), target);
                let val_part = node
                    .value
                    .as_deref()
                    .map(|v| format!(" value=\"{}\"", v.replace(['\r', '\n'], " ")))
                    .unwrap_or_default();
                lines.push(format!(
                    "{indent}- {role_lower} \"{clean_name}\" [ref={ref_id}]{val_part}"
                ));
            } else {
                lines.push(format!("{indent}- {role_lower} \"{clean_name}\""));
            }
        }

        let next_parent = if trimmed_name.is_empty() {
            parent_name
        } else {
            Some(trimmed_name)
        };
        for child in &node.children {
            walk(
                child,
                depth + usize::from(include),
                next_parent,
                opts,
                lines,
                refs,
                next_ref,
            );
        }
    }

    walk(root, 0, None, opts, &mut lines, &mut refs, &mut next_ref);
    CompactSnapshot {
        epoch,
        origin: origin.into(),
        refs,
        lines,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SnapshotDiffLine {
    Unchanged(String),
    Removed(String),
    Added(String),
}

/// Deterministic line-level LCS diff between consecutive snapshots.
pub fn diff_snapshot_lines(before: &[String], after: &[String]) -> Vec<SnapshotDiffLine> {
    let n = before.len();
    let m = after.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if before[i] == after[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if before[i] == after[j] {
            out.push(SnapshotDiffLine::Unchanged(before[i].clone()));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push(SnapshotDiffLine::Removed(before[i].clone()));
            i += 1;
        } else {
            out.push(SnapshotDiffLine::Added(after[j].clone()));
            j += 1;
        }
    }
    while i < n {
        out.push(SnapshotDiffLine::Removed(before[i].clone()));
        i += 1;
    }
    while j < m {
        out.push(SnapshotDiffLine::Added(after[j].clone()));
        j += 1;
    }
    out
}
