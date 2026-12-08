use crate::BrowserError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

pub const MAX_GLOBAL_DEPTH: usize = 16;
pub const MAX_COMPONENTS: usize = 256;
pub const MAX_EXPRESSION_TEMPLATE_LENGTH: usize = 10_000;
pub const MAX_PAYLOAD_BYTES: usize = 262_144;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct A2uiCatalogPolicy {
    pub allowed_catalogs: BTreeSet<String>,
    pub allowed_components: BTreeSet<String>,
}

impl Default for A2uiCatalogPolicy {
    fn default() -> Self {
        let mut catalogs = BTreeSet::new();
        catalogs.insert("aegis-workbench-v1".to_string());
        let components = [
            "Alert",
            "Badge",
            "Button",
            "Card",
            "Checkbox",
            "Input",
            "List",
            "Metric",
            "Modal",
            "Select",
            "Stack",
            "Table",
            "Tabs",
            "Text",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        Self {
            allowed_catalogs: catalogs,
            allowed_components: components,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct A2uiAccessibility {
    pub label: String,
    pub role: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct A2uiComponent {
    pub id: String,
    pub kind: String,
    pub props: Value,
    pub accessibility: Option<A2uiAccessibility>,
    pub children: Vec<A2uiComponent>,
}

/// Bounded A2UI v1.0 declarative surface proposal ("LLM proposes; Rust validates").
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct A2uiEnvelope {
    pub schema_version: String,
    pub catalog_id: String,
    pub surface_id: String,
    pub root: A2uiComponent,
}

fn is_interactive_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Button" | "Checkbox" | "Input" | "Modal" | "Select" | "Tabs"
    )
}

fn validate_json_depth_and_strings(value: &Value, depth: usize) -> Result<(), BrowserError> {
    if depth > MAX_GLOBAL_DEPTH {
        return Err(BrowserError::InvalidOption(format!(
            "A2UI payload exceeded MAX_GLOBAL_DEPTH ({MAX_GLOBAL_DEPTH})"
        )));
    }
    match value {
        Value::String(s) => {
            if s.len() > MAX_EXPRESSION_TEMPLATE_LENGTH {
                return Err(BrowserError::InvalidOption(format!(
                    "A2UI string exceeds MAX_EXPRESSION_TEMPLATE_LENGTH ({MAX_EXPRESSION_TEMPLATE_LENGTH})"
                )));
            }
            let lower = s.trim_start().to_ascii_lowercase();
            if lower.starts_with("javascript:")
                || lower.starts_with("vbscript:")
                || lower.starts_with("data:text/html")
            {
                return Err(BrowserError::InvalidOption(
                    "A2UI props rejected disallowed script/data URI".to_string(),
                ));
            }
            Ok(())
        }
        Value::Array(arr) => {
            for item in arr {
                validate_json_depth_and_strings(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k.eq_ignore_ascii_case("dangerouslySetInnerHTML")
                    || k.eq_ignore_ascii_case("innerHTML")
                {
                    return Err(BrowserError::InvalidOption(
                        "A2UI props rejected raw HTML injection key".to_string(),
                    ));
                }
                validate_json_depth_and_strings(v, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn validate_a2ui_envelope(
    envelope: &A2uiEnvelope,
    policy: &A2uiCatalogPolicy,
) -> Result<usize, BrowserError> {
    if envelope.schema_version != "a2ui-v1.0" {
        return Err(BrowserError::InvalidOption(format!(
            "unsupported A2UI schema_version '{}'",
            envelope.schema_version
        )));
    }
    if envelope.surface_id.trim().is_empty() || envelope.surface_id.len() > 128 {
        return Err(BrowserError::InvalidOption(
            "invalid A2UI surface_id".to_string(),
        ));
    }
    if !policy.allowed_catalogs.contains(&envelope.catalog_id) {
        return Err(BrowserError::InvalidOption(format!(
            "untrusted A2UI catalog_id '{}'",
            envelope.catalog_id
        )));
    }
    let encoded_len = serde_json::to_vec(envelope)
        .map_err(|e| BrowserError::Serde(e.to_string()))?
        .len();
    if encoded_len > MAX_PAYLOAD_BYTES {
        return Err(BrowserError::InvalidOption(format!(
            "A2UI envelope size {encoded_len} exceeds MAX_PAYLOAD_BYTES ({MAX_PAYLOAD_BYTES})"
        )));
    }

    let mut count = 0usize;
    let mut seen_ids = BTreeSet::new();

    fn walk(
        comp: &A2uiComponent,
        depth: usize,
        policy: &A2uiCatalogPolicy,
        count: &mut usize,
        seen_ids: &mut BTreeSet<String>,
    ) -> Result<(), BrowserError> {
        if depth > MAX_GLOBAL_DEPTH {
            return Err(BrowserError::InvalidOption(format!(
                "A2UI component depth exceeded MAX_GLOBAL_DEPTH ({MAX_GLOBAL_DEPTH})"
            )));
        }
        *count += 1;
        if *count > MAX_COMPONENTS {
            return Err(BrowserError::InvalidOption(format!(
                "A2UI component count exceeded MAX_COMPONENTS ({MAX_COMPONENTS})"
            )));
        }
        if comp.id.trim().is_empty() || !seen_ids.insert(comp.id.clone()) {
            return Err(BrowserError::InvalidOption(format!(
                "duplicate or empty A2UI component id '{}'",
                comp.id
            )));
        }
        if !policy.allowed_components.contains(&comp.kind) {
            return Err(BrowserError::InvalidOption(format!(
                "disallowed A2UI component kind '{}'",
                comp.kind
            )));
        }
        if is_interactive_kind(&comp.kind) {
            let label = comp
                .accessibility
                .as_ref()
                .map(|a| a.label.trim())
                .unwrap_or("");
            if label.is_empty() {
                return Err(BrowserError::InvalidOption(format!(
                    "interactive A2UI component '{}' ('{}') missing accessibility.label",
                    comp.id, comp.kind
                )));
            }
        }
        validate_json_depth_and_strings(&comp.props, depth + 1)?;
        for child in &comp.children {
            walk(child, depth + 1, policy, count, seen_ids)?;
        }
        Ok(())
    }

    walk(&envelope.root, 1, policy, &mut count, &mut seen_ids)?;
    Ok(count)
}
