//! Runtime coverage artifact ingester (`llvm-cov` JSON, `coverage.py` JSON, V8/Istanbul JSON, LCOV).

use crate::model::{ExtractedFile, PackedEdgeMeta, Provenance, RelKind, ResolvedEdge, SymKind};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Dynamic coverage ingest summary.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DynamicCoverageReport {
    pub files_matched: usize,
    pub symbols_covered: usize,
    pub total_hits: u64,
}

/// Parse `llvm-cov --json`, `coverage.py` JSON, V8/Istanbul JSON, or LCOV bytes into `DYNAMIC_COVERED` edges.
pub fn ingest_coverage_artifact(
    bytes: &[u8],
    files: &[ExtractedFile],
    file_sym_offsets: &[u32],
) -> (Vec<ResolvedEdge>, DynamicCoverageReport) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (Vec::new(), DynamicCoverageReport::default());
    };
    let mut covered_lines_by_path: BTreeMap<String, BTreeMap<u32, u64>> = BTreeMap::new();

    if let Ok(json) = serde_json::from_str::<Value>(text) {
        parse_coverage_json(&json, &mut covered_lines_by_path);
    } else {
        parse_lcov(text, &mut covered_lines_by_path);
    }

    if covered_lines_by_path.is_empty() {
        return (Vec::new(), DynamicCoverageReport::default());
    }

    let mut report = DynamicCoverageReport::default();
    let mut edges = Vec::new();
    let mut seen: BTreeSet<u32> = BTreeSet::new();

    for (file_idx, file) in files.iter().enumerate() {
        let matched_lines = find_matching_path_lines(&covered_lines_by_path, &file.rel_path);
        let Some(line_hits) = matched_lines else {
            continue;
        };
        report.files_matched += 1;
        let base_gid = file_sym_offsets[file_idx];
        let file_gid = base_gid;

        for sym in &file.symbols {
            if sym.kind == SymKind::File {
                continue;
            }
            let hits: u64 = line_hits
                .range(sym.start_line..=sym.end_line)
                .map(|(_, &c)| c)
                .sum();
            if hits > 0 {
                let sym_gid = base_gid + sym.local_idx as u32;
                if seen.insert(sym_gid) {
                    let hit_bucket = (hits.min(u16::MAX as u64)) as u16;
                    edges.push(ResolvedEdge {
                        src_sym_id: sym_gid,
                        dst_sym_id: file_gid,
                        meta: PackedEdgeMeta::pack(
                            RelKind::DynamicCovered,
                            Provenance::DynamicCovered,
                            1.0,
                            hit_bucket,
                        ),
                    });
                    report.symbols_covered += 1;
                    report.total_hits = report.total_hits.saturating_add(hits);
                }
            }
        }
    }

    (edges, report)
}

fn find_matching_path_lines<'a>(
    map: &'a BTreeMap<String, BTreeMap<u32, u64>>,
    rel_path: &str,
) -> Option<&'a BTreeMap<u32, u64>> {
    let norm_rel = rel_path.replace('\\', "/");
    if let Some(exact) = map.get(&norm_rel) {
        return Some(exact);
    }
    let suffix = format!("/{norm_rel}");
    map.iter()
        .find(|(k, _)| k.ends_with(&suffix) || k.as_str() == norm_rel)
        .map(|(_, v)| v)
}

fn parse_coverage_json(root: &Value, out: &mut BTreeMap<String, BTreeMap<u32, u64>>) {
    // 1. llvm-cov JSON: `data[].files[].{filename, segments}`
    if let Some(data) = root.get("data").and_then(Value::as_array) {
        for entry in data {
            if let Some(files) = entry.get("files").and_then(Value::as_array) {
                for f in files {
                    let Some(fname) = f.get("filename").and_then(Value::as_str) else {
                        continue;
                    };
                    let norm = fname.replace('\\', "/");
                    let map = out.entry(norm).or_default();
                    if let Some(segs) = f.get("segments").and_then(Value::as_array) {
                        for seg in segs {
                            if let Some(arr) = seg.as_array()
                                && arr.len() >= 4 {
                                    let line = arr[0].as_u64().unwrap_or(0) as u32;
                                    let count = arr[2].as_u64().unwrap_or(0);
                                    let has_count = arr[3].as_bool().unwrap_or(false);
                                    if has_count && count > 0 && line > 0 {
                                        *map.entry(line).or_insert(0) += count;
                                    }
                                }
                        }
                    }
                }
            }
        }
        return;
    }

    // 2. coverage.py JSON: `files.<path>.executed_lines`
    if let Some(files_obj) = root.get("files").and_then(Value::as_object) {
        for (path, fobj) in files_obj {
            let norm = path.replace('\\', "/");
            let map = out.entry(norm).or_default();
            if let Some(lines) = fobj.get("executed_lines").and_then(Value::as_array) {
                for l in lines {
                    if let Some(line_no) = l.as_u64().and_then(|v| u32::try_from(v).ok())
                        && line_no > 0 {
                            *map.entry(line_no).or_insert(0) += 1;
                        }
                }
            }
        }
        return;
    }

    // 3. Istanbul / V8 JSON: `{ "<path>": { "fnMap": ..., "f": ..., "statementMap": ..., "s": ... } }`
    if let Some(obj) = root.as_object() {
        for (path, fobj) in obj {
            let norm = path.replace('\\', "/");
            if let (Some(fn_map), Some(fn_hits)) = (
                fobj.get("fnMap").and_then(Value::as_object),
                fobj.get("f").and_then(Value::as_object),
            ) {
                let map = out.entry(norm).or_default();
                for (id, hit_val) in fn_hits {
                    let hits = hit_val.as_u64().unwrap_or(0);
                    if hits > 0
                        && let Some(line) = fn_map
                            .get(id)
                            .and_then(|m| m.get("loc"))
                            .and_then(|l| l.get("start"))
                            .and_then(|s| s.get("line"))
                            .and_then(Value::as_u64)
                        {
                            *map.entry(line as u32).or_insert(0) += hits;
                        }
                }
            }
        }
    }
}

fn parse_lcov(text: &str, out: &mut BTreeMap<String, BTreeMap<u32, u64>>) {
    let mut current_file: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(sf) = line.strip_prefix("SF:") {
            current_file = Some(sf.trim().replace('\\', "/"));
        } else if line == "end_of_record" {
            current_file = None;
        } else if let Some(da) = line.strip_prefix("DA:")
            && let Some(ref file) = current_file {
                let mut parts = da.split(',');
                if let (Some(l_str), Some(c_str)) = (parts.next(), parts.next())
                    && let (Ok(l), Ok(c)) = (l_str.parse::<u32>(), c_str.parse::<u64>())
                        && l > 0 && c > 0 {
                            *out.entry(file.clone()).or_default().entry(l).or_insert(0) += c;
                        }
            }
    }
}
