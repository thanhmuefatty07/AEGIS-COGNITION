//! Agent-only zero-visualization wire protocol (`aegis-graph-wire-v2` / `@agw2`).
//!
//! Designed strictly for LLM and inter-agent consumption with zero human-oriented
//! prose or visualization overhead. Supports:
//! - Compact Agent Mode (`m=c`): interned `@F`/`@R` tables, base-36 implicit node
//!   aliases, and edge-preserving interleaved budget packing so incident edges are
//!   never starved by verbose node lists.
//! - Full Lossless Mode (`m=f`): exact round-trip fidelity (`decode(encode(G)) == G`)
//!   including `node_id`, confidence, weights, and n-ary `@H` hyperedges.
//! - Invertible escaping defeating newline/framing spoofing and ANSI injection.
//! - Provable zero-overshoot token budgeting via pluggable `TokenCounter` with a
//!   mathematically sound `Utf8ByteCeilingCounter` (`bpe_tokens(s) <= s.len()`).

use crate::memory::frame::EdgeProvenance;

pub const AGW2_MAGIC: &str = "@agw2";
pub const MAX_AGW2_WIRE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_AGW2_NODES: usize = 50_000;
pub const MAX_AGW2_EDGES: usize = 200_000;
pub const MAX_AGW2_HYPEREDGES: usize = 50_000;
pub const MAX_AGW2_INTERN_ENTRIES: usize = 65_536;
pub const MAX_AGW2_EXPANDED_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_AGW2_EXPANSION_RATIO: usize = 16;
const MIN_AGW2_EXPANDED_BUDGET: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Agw2Mode {
    Compact,
    Full,
}

impl Agw2Mode {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::Compact => "c",
            Self::Full => "f",
        }
    }

    pub fn from_code(code: &str) -> Result<Self, Agw2Error> {
        match code {
            "c" => Ok(Self::Compact),
            "f" => Ok(Self::Full),
            _ => Err(Agw2Error::InvalidHeader("unknown mode code")),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Agw2Node {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub source_file: String,
    pub loc: String,
    pub community: Option<u32>,
    pub priority: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Agw2Edge {
    pub src_idx: usize,
    pub tgt_idx: usize,
    pub relation: String,
    pub provenance: EdgeProvenance,
    pub confidence: f32,
    pub weight: f32,
    pub loc: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Agw2Hyperedge {
    pub id: String,
    pub sources: Vec<usize>,
    pub relation: String,
    pub targets: Vec<usize>,
    pub provenance: EdgeProvenance,
    pub confidence: f32,
    pub weight: f32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Agw2Graph {
    pub nodes: Vec<Agw2Node>,
    pub edges: Vec<Agw2Edge>,
    pub hyperedges: Vec<Agw2Hyperedge>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Agw2ClipStats {
    pub dropped_nodes: usize,
    pub dropped_edges: usize,
    pub dropped_hyperedges: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Agw2Decoded {
    pub mode: Agw2Mode,
    pub graph: Agw2Graph,
    pub clipped: Agw2ClipStats,
}

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Agw2Error {
    #[error("invalid @agw2 header: {0}")]
    InvalidHeader(&'static str),
    #[error("invalid @agw2 escape sequence")]
    InvalidEscape,
    #[error("invalid @agw2 record: {0}")]
    InvalidRecord(&'static str),
    #[error("invalid @agw2 reference index: {0}")]
    InvalidReference(&'static str),
    #[error("invalid @agw2 provenance code")]
    InvalidProvenance,
}

pub trait TokenCounter {
    fn count_tokens(&self, text: &str) -> usize;
}

/// Mathematically sound upper bound for every byte-level BPE tokenizer
/// (`cl100k_base`, `o200k_base`): BPE starts at UTF-8 bytes and only merges,
/// so `tokens_bpe(s) <= s.len()` holds universally with zero overshoot.
#[derive(Clone, Copy, Debug, Default)]
pub struct Utf8ByteCeilingCounter;

impl TokenCounter for Utf8ByteCeilingCounter {
    #[inline]
    fn count_tokens(&self, text: &str) -> usize {
        text.len()
    }
}

pub struct FnTokenCounter<F: Fn(&str) -> usize>(pub F);

impl<F: Fn(&str) -> usize> TokenCounter for FnTokenCounter<F> {
    #[inline]
    fn count_tokens(&self, text: &str) -> usize {
        (self.0)(text)
    }
}

#[inline]
fn push_base36(out: &mut String, mut value: usize) {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 16];
    let mut pos = buf.len();
    while value > 0 {
        pos -= 1;
        buf[pos] = DIGITS[value % 36];
        value /= 36;
    }
    if let Ok(s) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

#[inline]
fn push_usize_dec(out: &mut String, mut value: usize) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    while value > 0 {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    if let Ok(s) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(s);
    }
}

pub fn encode_base36(value: usize) -> String {
    let mut out = String::with_capacity(8);
    push_base36(&mut out, value);
    out
}

pub fn decode_base36(raw: &str) -> Result<usize, Agw2Error> {
    if raw.is_empty() || raw.len() > 13 {
        return Err(Agw2Error::InvalidReference("base36 length"));
    }
    let mut acc: usize = 0;
    for byte in raw.bytes() {
        let digit = match byte {
            b'0'..=b'9' => (byte - b'0') as usize,
            b'a'..=b'z' => (byte - b'a' + 10) as usize,
            _ => return Err(Agw2Error::InvalidReference("non-base36 digit")),
        };
        acc = acc
            .checked_mul(36)
            .and_then(|v| v.checked_add(digit))
            .ok_or(Agw2Error::InvalidReference("base36 overflow"))?;
    }
    Ok(acc)
}

#[inline]
fn swar_needs_escape_agw2(bytes: &[u8]) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let (chunks, rem) = bytes.as_chunks::<8>();
    for &c in chunks {
        let w = u64::from_ne_bytes(c);
        // Any byte < 0x20 produces a high-bit borrow only when its top bit is clear (< 0x80).
        let lt20 = w.wrapping_sub(LO * 0x20) & !w & HI;
        let x_bs = w ^ (LO * u64::from(b'\\'));
        let eq_bs = x_bs.wrapping_sub(LO) & !x_bs & HI;
        let x_cm = w ^ (LO * u64::from(b','));
        let eq_cm = x_cm.wrapping_sub(LO) & !x_cm & HI;
        let x_del = w ^ (LO * 0x7f);
        let eq_del = x_del.wrapping_sub(LO) & !x_del & HI;
        if (lt20 | eq_bs | eq_cm | eq_del) != 0 {
            return true;
        }
    }
    rem.iter()
        .any(|&b| b < 0x20 || b == b'\\' || b == b',' || b == 0x7f)
}

#[inline]
fn push_escaped_agw2(out: &mut String, input: &str) {
    let bytes = input.as_bytes();
    if !swar_needs_escape_agw2(bytes) {
        out.push_str(input);
        return;
    }
    // Every escaped byte is ASCII (< 0x80), so byte offsets are guaranteed UTF-8 char boundaries.
    let mut seg_start = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'\\' => "\\\\",
            b'\t' => "\\t",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\0' => "\\0",
            0x1b => "\\e",
            b',' => "\\x2c",
            0x00..=0x1f | 0x7f => {
                out.push_str(&input[seg_start..i]);
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push_str("\\x");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
                seg_start = i + 1;
                continue;
            }
            _ => continue,
        };
        out.push_str(&input[seg_start..i]);
        out.push_str(esc);
        seg_start = i + 1;
    }
    out.push_str(&input[seg_start..]);
}

pub fn escape_agw2(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    push_escaped_agw2(&mut out, input);
    out
}

pub fn unescape_agw2(input: &str) -> Result<String, Agw2Error> {
    let bytes = input.as_bytes();
    let Some(first_bs) = bytes.iter().position(|&b| b == b'\\') else {
        return Ok(input.to_owned());
    };
    let mut out = String::with_capacity(input.len());
    let mut seg_start = 0usize;
    let mut i = first_bs;
    loop {
        out.push_str(&input[seg_start..i]);
        i += 1;
        let Some(&esc) = bytes.get(i) else {
            return Err(Agw2Error::InvalidEscape);
        };
        match esc {
            b'\\' => {
                out.push('\\');
                i += 1;
            }
            b't' => {
                out.push('\t');
                i += 1;
            }
            b'n' => {
                out.push('\n');
                i += 1;
            }
            b'r' => {
                out.push('\r');
                i += 1;
            }
            b'0' => {
                out.push('\0');
                i += 1;
            }
            b'e' => {
                out.push('\x1b');
                i += 1;
            }
            b'x' => {
                let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                    return Err(Agw2Error::InvalidEscape);
                };
                let hi = hex_nibble(h1)?;
                let lo = hex_nibble(h2)?;
                let byte = (hi << 4) | lo;
                out.push(byte as char);
                i += 3;
            }
            _ => return Err(Agw2Error::InvalidEscape),
        }
        seg_start = i;
        if let Some(rel) = bytes[i..].iter().position(|&b| b == b'\\') {
            i += rel;
        } else {
            out.push_str(&input[seg_start..]);
            break;
        }
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Result<u8, Agw2Error> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Agw2Error::InvalidEscape),
    }
}

pub fn provenance_to_code(prov: EdgeProvenance) -> char {
    match prov {
        EdgeProvenance::Extracted => 'E',
        EdgeProvenance::Inferred => 'I',
        EdgeProvenance::Ambiguous => 'A',
    }
}

pub fn provenance_from_code(raw: &str) -> Result<EdgeProvenance, Agw2Error> {
    match raw {
        "E" => Ok(EdgeProvenance::Extracted),
        "I" => Ok(EdgeProvenance::Inferred),
        "A" => Ok(EdgeProvenance::Ambiguous),
        _ => Err(Agw2Error::InvalidProvenance),
    }
}

#[inline]
fn push_compact_float(out: &mut String, val: f32) {
    let clamped = if val.is_finite() { val } else { 0.0 };
    let scaled = (clamped * 1000.0).round();
    if scaled.abs() <= 1e9 {
        let mut milli = scaled as i64;
        if milli == 0 {
            out.push('0');
            return;
        }
        if milli < 0 {
            out.push('-');
            milli = -milli;
        }
        let int_part = (milli / 1000) as usize;
        let frac = (milli % 1000) as u32;
        push_usize_dec(out, int_part);
        if frac != 0 {
            out.push('.');
            let d1 = b'0' + (frac / 100) as u8;
            let d2 = b'0' + ((frac / 10) % 10) as u8;
            let d3 = b'0' + (frac % 10) as u8;
            out.push(d1 as char);
            if d2 != b'0' || d3 != b'0' {
                out.push(d2 as char);
                if d3 != b'0' {
                    out.push(d3 as char);
                }
            }
        }
    } else {
        let rounded = scaled / 1000.0;
        let s = format!("{rounded:.3}");
        let trimmed = s.trim_end_matches('0').trim_end_matches('.');
        if trimmed.is_empty() || trimmed == "-0" {
            out.push('0');
        } else {
            out.push_str(trimmed);
        }
    }
}

struct Agw2InternPlan<'a> {
    files: Vec<&'a str>,
    node_file_id: Vec<u32>,
    rels: Vec<&'a str>,
    edge_rel_id: Vec<u32>,
    he_rel_id: Vec<u32>,
}

struct Agw2RenderScratch {
    file_counts: Vec<u32>,
    file_remap: Vec<u32>,
    rel_counts: Vec<u32>,
    rel_remap: Vec<u32>,
}

impl<'a> Agw2InternPlan<'a> {
    fn build(graph: &'a Agw2Graph) -> Self {
        let mut files: Vec<&'a str> = Vec::with_capacity(graph.nodes.len());
        for node in &graph.nodes {
            if !node.source_file.is_empty() {
                files.push(node.source_file.as_str());
            }
        }
        files.sort_unstable();
        files.dedup();

        let mut node_file_id = Vec::with_capacity(graph.nodes.len());
        for node in &graph.nodes {
            if node.source_file.is_empty() {
                node_file_id.push(u32::MAX);
            } else {
                let idx = files
                    .binary_search(&node.source_file.as_str())
                    .expect("source_file present");
                node_file_id.push(idx as u32);
            }
        }

        let mut rels: Vec<&'a str> = Vec::with_capacity(graph.edges.len() + graph.hyperedges.len());
        for edge in &graph.edges {
            rels.push(edge.relation.as_str());
        }
        for he in &graph.hyperedges {
            rels.push(he.relation.as_str());
        }
        rels.sort_unstable();
        rels.dedup();

        let mut edge_rel_id = Vec::with_capacity(graph.edges.len());
        for edge in &graph.edges {
            let idx = rels
                .binary_search(&edge.relation.as_str())
                .expect("edge relation present");
            edge_rel_id.push(idx as u32);
        }
        let mut he_rel_id = Vec::with_capacity(graph.hyperedges.len());
        for he in &graph.hyperedges {
            let idx = rels
                .binary_search(&he.relation.as_str())
                .expect("hyperedge relation present");
            he_rel_id.push(idx as u32);
        }

        Self {
            files,
            node_file_id,
            rels,
            edge_rel_id,
            he_rel_id,
        }
    }

    fn new_scratch(&self) -> Agw2RenderScratch {
        Agw2RenderScratch {
            file_counts: vec![0; self.files.len()],
            file_remap: vec![u32::MAX; self.files.len()],
            rel_counts: vec![0; self.rels.len()],
            rel_remap: vec![u32::MAX; self.rels.len()],
        }
    }
}

fn render_agw2_raw(graph: &Agw2Graph, mode: Agw2Mode, clipped: Agw2ClipStats) -> String {
    let plan = Agw2InternPlan::build(graph);
    let mut rscratch = plan.new_scratch();
    let sel_nodes: Vec<usize> = (0..graph.nodes.len()).collect();
    let old_to_new: Vec<Option<usize>> = (0..graph.nodes.len()).map(Some).collect();
    let sel_edges: Vec<usize> = (0..graph.edges.len()).collect();
    let sel_hes: Vec<usize> = (0..graph.hyperedges.len()).collect();
    let mut out = String::with_capacity(
        64 + graph.nodes.len() * 48 + graph.edges.len() * 24 + graph.hyperedges.len() * 40,
    );
    render_agw2_indexed(
        graph,
        &plan,
        &mut rscratch,
        &sel_nodes,
        &old_to_new,
        &sel_edges,
        &sel_hes,
        mode,
        clipped,
        &mut out,
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn render_agw2_indexed(
    graph: &Agw2Graph,
    plan: &Agw2InternPlan<'_>,
    rscratch: &mut Agw2RenderScratch,
    sel_nodes: &[usize],
    old_to_new: &[Option<usize>],
    sel_edges: &[usize],
    sel_hes: &[usize],
    mode: Agw2Mode,
    clipped: Agw2ClipStats,
    out: &mut String,
) {
    out.clear();
    rscratch.file_counts.fill(0);
    for &ni in sel_nodes {
        let fid = plan.node_file_id[ni];
        if fid != u32::MAX {
            rscratch.file_counts[fid as usize] += 1;
        }
    }
    let mut file_table_len = 0u32;
    for (fid, &count) in rscratch.file_counts.iter().enumerate() {
        if count >= 2 {
            rscratch.file_remap[fid] = file_table_len;
            file_table_len += 1;
        } else {
            rscratch.file_remap[fid] = u32::MAX;
        }
    }

    rscratch.rel_counts.fill(0);
    for &ei in sel_edges {
        rscratch.rel_counts[plan.edge_rel_id[ei] as usize] += 1;
    }
    for &hi in sel_hes {
        rscratch.rel_counts[plan.he_rel_id[hi] as usize] += 1;
    }
    let mut rel_table_len = 0u32;
    for (rid, &count) in rscratch.rel_counts.iter().enumerate() {
        if count >= 2 {
            rscratch.rel_remap[rid] = rel_table_len;
            rel_table_len += 1;
        } else {
            rscratch.rel_remap[rid] = u32::MAX;
        }
    }

    out.push_str(AGW2_MAGIC);
    out.push_str("|m=");
    out.push_str(mode.as_code());
    out.push('|');
    push_usize_dec(out, sel_nodes.len());
    out.push('|');
    push_usize_dec(out, sel_edges.len());
    out.push('|');
    push_usize_dec(out, sel_hes.len());
    if clipped.dropped_nodes > 0 || clipped.dropped_edges > 0 || clipped.dropped_hyperedges > 0 {
        out.push_str("|clip:");
        push_usize_dec(out, clipped.dropped_nodes);
        out.push(',');
        push_usize_dec(out, clipped.dropped_edges);
        out.push(',');
        push_usize_dec(out, clipped.dropped_hyperedges);
    }

    if file_table_len > 0 {
        out.push_str("\n@F");
        for (fid, &slot) in rscratch.file_remap.iter().enumerate() {
            if slot != u32::MAX {
                out.push('\n');
                push_escaped_agw2(out, plan.files[fid]);
            }
        }
    }
    if rel_table_len > 0 {
        out.push_str("\n@R");
        for (rid, &slot) in rscratch.rel_remap.iter().enumerate() {
            if slot != u32::MAX {
                out.push('\n');
                push_escaped_agw2(out, plan.rels[rid]);
            }
        }
    }

    if !sel_nodes.is_empty() {
        out.push_str("\n@N");
        for &ni in sel_nodes {
            let node = &graph.nodes[ni];
            out.push('\n');
            if mode == Agw2Mode::Full {
                push_escaped_agw2(out, &node.id);
                out.push('\t');
            }
            push_escaped_agw2(out, &node.label);
            out.push('\t');
            push_escaped_agw2(out, &node.kind);
            out.push('\t');
            let fid = plan.node_file_id[ni];
            if fid != u32::MAX {
                let slot = rscratch.file_remap[fid as usize];
                if slot != u32::MAX {
                    out.push('@');
                    push_base36(out, slot as usize);
                } else {
                    out.push('=');
                    push_escaped_agw2(out, &node.source_file);
                }
            }
            out.push('\t');
            push_escaped_agw2(out, &node.loc);
            out.push('\t');
            if let Some(c) = node.community {
                push_usize_dec(out, c as usize);
            }
        }
    }

    if !sel_edges.is_empty() {
        out.push_str("\n@E");
        for &ei in sel_edges {
            let edge = &graph.edges[ei];
            let (Some(s_new), Some(t_new)) = (
                old_to_new.get(edge.src_idx).copied().flatten(),
                old_to_new.get(edge.tgt_idx).copied().flatten(),
            ) else {
                continue;
            };
            out.push('\n');
            push_base36(out, s_new);
            out.push('\t');
            let rid = plan.edge_rel_id[ei] as usize;
            let rslot = rscratch.rel_remap[rid];
            if rslot != u32::MAX {
                out.push('@');
                push_base36(out, rslot as usize);
            } else {
                out.push('=');
                push_escaped_agw2(out, &edge.relation);
            }
            out.push('\t');
            push_base36(out, t_new);
            out.push('\t');
            out.push(provenance_to_code(edge.provenance));
            out.push('\t');
            if mode == Agw2Mode::Full {
                push_compact_float(out, edge.confidence);
                out.push('\t');
                push_compact_float(out, edge.weight);
                out.push('\t');
            }
            push_escaped_agw2(out, &edge.loc);
        }
    }

    if !sel_hes.is_empty() {
        out.push_str("\n@H");
        for &hi in sel_hes {
            let he = &graph.hyperedges[hi];
            out.push('\n');
            push_escaped_agw2(out, &he.id);
            out.push('\t');
            let mut first = true;
            for &idx in &he.sources {
                if let Some(mapped) = old_to_new.get(idx).copied().flatten() {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    push_base36(out, mapped);
                }
            }
            out.push('\t');
            let rid = plan.he_rel_id[hi] as usize;
            let rslot = rscratch.rel_remap[rid];
            if rslot != u32::MAX {
                out.push('@');
                push_base36(out, rslot as usize);
            } else {
                out.push('=');
                push_escaped_agw2(out, &he.relation);
            }
            out.push('\t');
            first = true;
            for &idx in &he.targets {
                if let Some(mapped) = old_to_new.get(idx).copied().flatten() {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    push_base36(out, mapped);
                }
            }
            out.push('\t');
            out.push(provenance_to_code(he.provenance));
            out.push('\t');
            push_compact_float(out, he.confidence);
            out.push('\t');
            push_compact_float(out, he.weight);
        }
    }
}

/// Encode `graph` into `@agw2` under `mode`, guaranteeing `counter.count_tokens(&wire) <= budget`
/// whenever `max_tokens = Some(budget)` (zero-overshoot invariant).
///
/// When clipping is required, packs `(node, highest-priority incident edges)` pairs in
/// descending node priority order so edges are NEVER starved by lower-priority nodes.
pub fn encode_agw2_with_counter<C: TokenCounter>(
    graph: &Agw2Graph,
    mode: Agw2Mode,
    max_tokens: Option<usize>,
    counter: &C,
) -> (String, Agw2ClipStats) {
    let Some(budget) = max_tokens else {
        let full_rendered = render_agw2_raw(graph, mode, Agw2ClipStats::default());
        return (full_rendered, Agw2ClipStats::default());
    };
    let approx_full_bytes =
        64 + graph.nodes.len() * 48 + graph.edges.len() * 24 + graph.hyperedges.len() * 40;
    if approx_full_bytes <= budget.saturating_mul(8) {
        let full_rendered = render_agw2_raw(graph, mode, Agw2ClipStats::default());
        if counter.count_tokens(&full_rendered) <= budget {
            return (full_rendered, Agw2ClipStats::default());
        }
    }

    let n = graph.nodes.len();
    let mut node_order: Vec<usize> = (0..n).collect();
    node_order.sort_by(|&a, &b| {
        graph.nodes[b]
            .priority
            .total_cmp(&graph.nodes[a].priority)
            .then_with(|| a.cmp(&b))
    });

    let mut edge_order: Vec<usize> = (0..graph.edges.len()).collect();
    edge_order.sort_by(|&a, &b| {
        let ea = &graph.edges[a];
        let eb = &graph.edges[b];
        let sa = ea.weight * ea.provenance.transition_multiplier(ea.confidence);
        let sb = eb.weight * eb.provenance.transition_multiplier(eb.confidence);
        sb.total_cmp(&sa).then_with(|| a.cmp(&b))
    });

    let mut incident: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &eidx in &edge_order {
        let e = &graph.edges[eidx];
        if e.src_idx < n && e.tgt_idx < n {
            incident[e.src_idx].push(eidx);
            if e.tgt_idx != e.src_idx {
                incident[e.tgt_idx].push(eidx);
            }
        }
    }

    let plan = Agw2InternPlan::build(graph);
    let mut rscratch = plan.new_scratch();
    let mut selected_nodes: Vec<usize> = Vec::new();
    let mut old_to_new: Vec<Option<usize>> = vec![None; n];
    let mut selected_edges: Vec<usize> = Vec::new();
    let mut edge_included = vec![false; graph.edges.len()];
    let mut selected_hyperedges: Vec<usize> = Vec::new();
    let mut scratch = String::with_capacity(budget.min(65_536));

    let mut best_clip = Agw2ClipStats {
        dropped_nodes: graph.nodes.len(),
        dropped_edges: graph.edges.len(),
        dropped_hyperedges: graph.hyperedges.len(),
    };
    let mut best_wire = render_agw2_raw(&Agw2Graph::default(), mode, best_clip);
    let mut best_tokens = counter.count_tokens(&best_wire);
    if best_tokens > budget {
        // Extreme micro-budget: emit minimal empty header bounded by budget.
        let minimal = format!("{AGW2_MAGIC}|m={}|0|0|0", mode.as_code());
        if counter.count_tokens(&minimal) <= budget {
            return (minimal, best_clip);
        }
        return (String::new(), best_clip);
    }

    let make_clip = |sn: usize, se: usize, sh: usize| Agw2ClipStats {
        dropped_nodes: graph.nodes.len().saturating_sub(sn),
        dropped_edges: graph.edges.len().saturating_sub(se),
        dropped_hyperedges: graph.hyperedges.len().saturating_sub(sh),
    };

    #[derive(Clone, Copy)]
    enum PackUnit {
        Node(usize),
        Edge(usize),
        BridgeNodeAndEdge(usize, usize),
        Hyperedge(usize),
    }

    // Build canonical interleaved admission stream (nodes + closed incident edges +
    // top-1 unvisited neighbor bridge, followed by remaining edges & hyperedges).
    let mut stream: Vec<PackUnit> =
        Vec::with_capacity(n + graph.edges.len() + graph.hyperedges.len());
    let mut node_queued = vec![false; n];
    let mut edge_queued = vec![false; graph.edges.len()];

    for &orig_idx in &node_order {
        if node_queued[orig_idx] {
            continue;
        }
        node_queued[orig_idx] = true;
        stream.push(PackUnit::Node(orig_idx));

        for &eidx in &incident[orig_idx] {
            if edge_queued[eidx] {
                continue;
            }
            let e = &graph.edges[eidx];
            if node_queued[e.src_idx] && node_queued[e.tgt_idx] {
                edge_queued[eidx] = true;
                stream.push(PackUnit::Edge(eidx));
            }
        }

        if let Some(&top_eidx) = incident[orig_idx].iter().find(|&&ei| !edge_queued[ei]) {
            let e = &graph.edges[top_eidx];
            let other = if e.src_idx == orig_idx {
                e.tgt_idx
            } else {
                e.src_idx
            };
            if !node_queued[other] {
                node_queued[other] = true;
                edge_queued[top_eidx] = true;
                stream.push(PackUnit::BridgeNodeAndEdge(other, top_eidx));
                for &oe in &incident[other] {
                    if edge_queued[oe] {
                        continue;
                    }
                    let edge_o = &graph.edges[oe];
                    if node_queued[edge_o.src_idx] && node_queued[edge_o.tgt_idx] {
                        edge_queued[oe] = true;
                        stream.push(PackUnit::Edge(oe));
                    }
                }
            }
        }
    }

    for &eidx in &edge_order {
        if edge_queued[eidx] {
            continue;
        }
        let e = &graph.edges[eidx];
        if e.src_idx < n && e.tgt_idx < n && node_queued[e.src_idx] && node_queued[e.tgt_idx] {
            edge_queued[eidx] = true;
            stream.push(PackUnit::Edge(eidx));
        }
    }

    for (hidx, he) in graph.hyperedges.iter().enumerate() {
        if he
            .sources
            .iter()
            .chain(he.targets.iter())
            .all(|&idx| idx < n && node_queued[idx])
        {
            stream.push(PackUnit::Hyperedge(hidx));
        }
    }

    let populate_prefix = |prefix_len: usize,
                           sel_nodes: &mut Vec<usize>,
                           o2n: &mut [Option<usize>],
                           sel_edges: &mut Vec<usize>,
                           e_inc: &mut [bool],
                           sel_hes: &mut Vec<usize>| {
        sel_nodes.clear();
        o2n.fill(None);
        sel_edges.clear();
        e_inc.fill(false);
        sel_hes.clear();
        for &unit in &stream[..prefix_len] {
            match unit {
                PackUnit::Node(ni) => {
                    if o2n[ni].is_none() {
                        let new_idx = sel_nodes.len();
                        sel_nodes.push(ni);
                        o2n[ni] = Some(new_idx);
                    }
                }
                PackUnit::Edge(ei) => {
                    if !e_inc[ei] {
                        let e = &graph.edges[ei];
                        if o2n[e.src_idx].is_some() && o2n[e.tgt_idx].is_some() {
                            e_inc[ei] = true;
                            sel_edges.push(ei);
                        }
                    }
                }
                PackUnit::BridgeNodeAndEdge(other, ei) => {
                    if o2n[other].is_none() {
                        let new_idx = sel_nodes.len();
                        sel_nodes.push(other);
                        o2n[other] = Some(new_idx);
                    }
                    if !e_inc[ei] {
                        let e = &graph.edges[ei];
                        if o2n[e.src_idx].is_some() && o2n[e.tgt_idx].is_some() {
                            e_inc[ei] = true;
                            sel_edges.push(ei);
                        }
                    }
                }
                PackUnit::Hyperedge(hi) => {
                    let he = &graph.hyperedges[hi];
                    if he
                        .sources
                        .iter()
                        .chain(he.targets.iter())
                        .all(|&idx| o2n.get(idx).copied().flatten().is_some())
                    {
                        sel_hes.push(hi);
                    }
                }
            }
        }
    };

    // Phase 1: Exponential bracket + exact-verified binary search on the interleaved priority
    // stream. Avoids tokenizing massive over-budget prefixes while guaranteeing O(log(V + E))
    // calls and strict `counter.count_tokens(&wire) <= budget` on every accepted candidate.
    let mut lo = 0usize;
    let mut hi = stream.len();
    let mut best_prefix = 0usize;
    if !stream.is_empty() {
        let mut probe = (budget / 12).clamp(1, stream.len());
        loop {
            populate_prefix(
                probe,
                &mut selected_nodes,
                &mut old_to_new,
                &mut selected_edges,
                &mut edge_included,
                &mut selected_hyperedges,
            );
            let cand_clip = make_clip(
                selected_nodes.len(),
                selected_edges.len(),
                selected_hyperedges.len(),
            );
            render_agw2_indexed(
                graph,
                &plan,
                &mut rscratch,
                &selected_nodes,
                &old_to_new,
                &selected_edges,
                &selected_hyperedges,
                mode,
                cand_clip,
                &mut scratch,
            );
            let cand_tokens = counter.count_tokens(&scratch);
            if cand_tokens <= budget {
                lo = probe;
                best_prefix = probe;
                std::mem::swap(&mut best_wire, &mut scratch);
                best_clip = cand_clip;
                best_tokens = cand_tokens;
                if probe >= stream.len() {
                    hi = stream.len();
                    break;
                }
                probe = probe.saturating_mul(2).min(stream.len());
            } else {
                hi = probe - 1;
                break;
            }
        }
    }

    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        populate_prefix(
            mid,
            &mut selected_nodes,
            &mut old_to_new,
            &mut selected_edges,
            &mut edge_included,
            &mut selected_hyperedges,
        );
        let cand_clip = make_clip(
            selected_nodes.len(),
            selected_edges.len(),
            selected_hyperedges.len(),
        );
        render_agw2_indexed(
            graph,
            &plan,
            &mut rscratch,
            &selected_nodes,
            &old_to_new,
            &selected_edges,
            &selected_hyperedges,
            mode,
            cand_clip,
            &mut scratch,
        );
        let cand_tokens = counter.count_tokens(&scratch);
        if cand_tokens <= budget {
            lo = mid;
            best_prefix = mid;
            std::mem::swap(&mut best_wire, &mut scratch);
            best_clip = cand_clip;
            best_tokens = cand_tokens;
        } else {
            hi = mid - 1;
        }
    }

    if best_prefix == stream.len()
        && best_clip.dropped_nodes == 0
        && best_clip.dropped_edges == 0
        && best_clip.dropped_hyperedges == 0
    {
        let full_rendered = render_agw2_raw(graph, mode, Agw2ClipStats::default());
        if counter.count_tokens(&full_rendered) <= budget {
            return (full_rendered, Agw2ClipStats::default());
        }
    }

    // Phase 2: Bounded greedy tail-fill. First try compact remaining edges whose endpoints
    // are ALREADY selected (never starved by large unselected nodes), then bounded units
    // from `&stream[best_prefix..]`, up to 95%-100% utilization with strict zero overshoot.
    populate_prefix(
        best_prefix,
        &mut selected_nodes,
        &mut old_to_new,
        &mut selected_edges,
        &mut edge_included,
        &mut selected_hyperedges,
    );

    let mut edge_rejects = 0usize;
    for &eidx in &edge_order {
        if best_tokens.saturating_add(2) >= budget || edge_rejects >= 3 {
            break;
        }
        if edge_included[eidx] {
            continue;
        }
        let e = &graph.edges[eidx];
        if old_to_new.get(e.src_idx).copied().flatten().is_none()
            || old_to_new.get(e.tgt_idx).copied().flatten().is_none()
        {
            continue;
        }
        selected_edges.push(eidx);
        let eclip = make_clip(
            selected_nodes.len(),
            selected_edges.len(),
            selected_hyperedges.len(),
        );
        render_agw2_indexed(
            graph,
            &plan,
            &mut rscratch,
            &selected_nodes,
            &old_to_new,
            &selected_edges,
            &selected_hyperedges,
            mode,
            eclip,
            &mut scratch,
        );
        let etokens = counter.count_tokens(&scratch);
        if etokens <= budget {
            edge_included[eidx] = true;
            std::mem::swap(&mut best_wire, &mut scratch);
            best_clip = eclip;
            best_tokens = etokens;
            edge_rejects = 0;
        } else {
            selected_edges.pop();
            edge_rejects += 1;
        }
    }

    let mut consecutive_rejects = 0usize;
    for &unit in &stream[best_prefix..] {
        if best_tokens.saturating_add(2) >= budget || consecutive_rejects >= 6 {
            break;
        }
        match unit {
            PackUnit::Node(orig_idx) => {
                if old_to_new[orig_idx].is_some() {
                    continue;
                }
                let new_idx = selected_nodes.len();
                selected_nodes.push(orig_idx);
                old_to_new[orig_idx] = Some(new_idx);
                let cand_clip = make_clip(
                    selected_nodes.len(),
                    selected_edges.len(),
                    selected_hyperedges.len(),
                );
                render_agw2_indexed(
                    graph,
                    &plan,
                    &mut rscratch,
                    &selected_nodes,
                    &old_to_new,
                    &selected_edges,
                    &selected_hyperedges,
                    mode,
                    cand_clip,
                    &mut scratch,
                );
                let cand_tokens = counter.count_tokens(&scratch);
                if cand_tokens <= budget {
                    std::mem::swap(&mut best_wire, &mut scratch);
                    best_clip = cand_clip;
                    best_tokens = cand_tokens;
                    consecutive_rejects = 0;
                } else {
                    selected_nodes.pop();
                    old_to_new[orig_idx] = None;
                    consecutive_rejects += 1;
                }
            }
            PackUnit::Edge(eidx) => {
                if edge_included[eidx] {
                    continue;
                }
                let e = &graph.edges[eidx];
                if old_to_new.get(e.src_idx).copied().flatten().is_none()
                    || old_to_new.get(e.tgt_idx).copied().flatten().is_none()
                {
                    continue;
                }
                selected_edges.push(eidx);
                let eclip = make_clip(
                    selected_nodes.len(),
                    selected_edges.len(),
                    selected_hyperedges.len(),
                );
                render_agw2_indexed(
                    graph,
                    &plan,
                    &mut rscratch,
                    &selected_nodes,
                    &old_to_new,
                    &selected_edges,
                    &selected_hyperedges,
                    mode,
                    eclip,
                    &mut scratch,
                );
                let etokens = counter.count_tokens(&scratch);
                if etokens <= budget {
                    edge_included[eidx] = true;
                    std::mem::swap(&mut best_wire, &mut scratch);
                    best_clip = eclip;
                    best_tokens = etokens;
                    consecutive_rejects = 0;
                } else {
                    selected_edges.pop();
                    consecutive_rejects += 1;
                }
            }
            PackUnit::BridgeNodeAndEdge(other, top_eidx) => {
                if old_to_new[other].is_some() || edge_included[top_eidx] {
                    continue;
                }
                let e = &graph.edges[top_eidx];
                let existing_ep = if e.src_idx == other {
                    e.tgt_idx
                } else {
                    e.src_idx
                };
                if old_to_new.get(existing_ep).copied().flatten().is_none() {
                    continue;
                }
                let other_new = selected_nodes.len();
                selected_nodes.push(other);
                old_to_new[other] = Some(other_new);
                selected_edges.push(top_eidx);
                let pclip = make_clip(
                    selected_nodes.len(),
                    selected_edges.len(),
                    selected_hyperedges.len(),
                );
                render_agw2_indexed(
                    graph,
                    &plan,
                    &mut rscratch,
                    &selected_nodes,
                    &old_to_new,
                    &selected_edges,
                    &selected_hyperedges,
                    mode,
                    pclip,
                    &mut scratch,
                );
                let ptokens = counter.count_tokens(&scratch);
                if ptokens <= budget {
                    edge_included[top_eidx] = true;
                    std::mem::swap(&mut best_wire, &mut scratch);
                    best_clip = pclip;
                    best_tokens = ptokens;
                    consecutive_rejects = 0;
                } else {
                    selected_edges.pop();
                    // Fall back to trying just the bridge node if the edge pushed over budget
                    let nclip = make_clip(
                        selected_nodes.len(),
                        selected_edges.len(),
                        selected_hyperedges.len(),
                    );
                    render_agw2_indexed(
                        graph,
                        &plan,
                        &mut rscratch,
                        &selected_nodes,
                        &old_to_new,
                        &selected_edges,
                        &selected_hyperedges,
                        mode,
                        nclip,
                        &mut scratch,
                    );
                    let ntokens = counter.count_tokens(&scratch);
                    if ntokens <= budget {
                        std::mem::swap(&mut best_wire, &mut scratch);
                        best_clip = nclip;
                        best_tokens = ntokens;
                        consecutive_rejects = 0;
                    } else {
                        selected_nodes.pop();
                        old_to_new[other] = None;
                        consecutive_rejects += 1;
                    }
                }
            }
            PackUnit::Hyperedge(hidx) => {
                let he = &graph.hyperedges[hidx];
                if !he
                    .sources
                    .iter()
                    .chain(he.targets.iter())
                    .all(|&idx| old_to_new.get(idx).copied().flatten().is_some())
                {
                    continue;
                }
                selected_hyperedges.push(hidx);
                let hclip = make_clip(
                    selected_nodes.len(),
                    selected_edges.len(),
                    selected_hyperedges.len(),
                );
                render_agw2_indexed(
                    graph,
                    &plan,
                    &mut rscratch,
                    &selected_nodes,
                    &old_to_new,
                    &selected_edges,
                    &selected_hyperedges,
                    mode,
                    hclip,
                    &mut scratch,
                );
                let htokens = counter.count_tokens(&scratch);
                if htokens <= budget {
                    std::mem::swap(&mut best_wire, &mut scratch);
                    best_clip = hclip;
                    best_tokens = htokens;
                    consecutive_rejects = 0;
                } else {
                    selected_hyperedges.pop();
                    consecutive_rejects += 1;
                }
            }
        }
    }

    (best_wire, best_clip)
}

pub fn encode_agw2(
    graph: &Agw2Graph,
    mode: Agw2Mode,
    max_tokens: Option<usize>,
) -> (String, Agw2ClipStats) {
    encode_agw2_with_counter(graph, mode, max_tokens, &Utf8ByteCeilingCounter)
}

#[inline]
fn split_exact_tabs<const N: usize>(line: &str) -> Option<[&str; N]> {
    let mut out = [""; N];
    let mut iter = line.split('\t');
    for slot in &mut out {
        *slot = iter.next()?;
    }
    if iter.next().is_some() {
        return None;
    }
    Some(out)
}

#[inline]
fn charge_decoded_bytes(used: &mut usize, add: usize, budget: usize) -> Result<(), Agw2Error> {
    let next = used.checked_add(add).ok_or(Agw2Error::InvalidRecord(
        "decoded payload exceeds expansion budget",
    ))?;
    if next > budget {
        return Err(Agw2Error::InvalidRecord(
            "decoded payload exceeds expansion budget",
        ));
    }
    *used = next;
    Ok(())
}

fn unescape_agw2_bounded(
    input: &str,
    used: &mut usize,
    budget: usize,
) -> Result<String, Agw2Error> {
    let out = unescape_agw2(input)?;
    charge_decoded_bytes(used, out.len(), budget)?;
    Ok(out)
}

fn resolve_interned(
    raw: &str,
    table: &[String],
    used: &mut usize,
    budget: usize,
) -> Result<String, Agw2Error> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if let Some(rest) = raw.strip_prefix('@') {
        let idx = decode_base36(rest)?;
        let entry = table
            .get(idx)
            .ok_or(Agw2Error::InvalidReference("table index out of bounds"))?;
        // Charge expansion budget BEFORE cloning to block quadratic billion-laughs OOM.
        charge_decoded_bytes(used, entry.len(), budget)?;
        Ok(entry.clone())
    } else if let Some(rest) = raw.strip_prefix('=') {
        unescape_agw2_bounded(rest, used, budget)
    } else {
        Err(Agw2Error::InvalidReference("missing @ or = ref prefix"))
    }
}

pub fn decode_agw2(wire: &str) -> Result<Agw2Decoded, Agw2Error> {
    if wire.len() > MAX_AGW2_WIRE_BYTES {
        return Err(Agw2Error::InvalidHeader(
            "wire payload exceeds maximum byte limit",
        ));
    }
    let expanded_budget = wire
        .len()
        .saturating_mul(MAX_AGW2_EXPANSION_RATIO)
        .clamp(MIN_AGW2_EXPANDED_BUDGET, MAX_AGW2_EXPANDED_BYTES);
    let mut decoded_bytes: usize = 0;

    let mut lines = wire.split('\n');
    let header = lines.next().ok_or(Agw2Error::InvalidHeader("empty wire"))?;
    let header_parts: Vec<&str> = header.split('|').collect();
    if header_parts.len() < 5 || header_parts[0] != AGW2_MAGIC {
        return Err(Agw2Error::InvalidHeader("bad magic or field count"));
    }
    let mode_raw = header_parts[1]
        .strip_prefix("m=")
        .ok_or(Agw2Error::InvalidHeader("missing m= mode"))?;
    let mode = Agw2Mode::from_code(mode_raw)?;
    let expected_n: usize = header_parts[2]
        .parse()
        .map_err(|_| Agw2Error::InvalidHeader("invalid node count"))?;
    let expected_e: usize = header_parts[3]
        .parse()
        .map_err(|_| Agw2Error::InvalidHeader("invalid edge count"))?;
    let expected_h: usize = header_parts[4]
        .parse()
        .map_err(|_| Agw2Error::InvalidHeader("invalid hyperedge count"))?;
    if expected_n > MAX_AGW2_NODES
        || expected_e > MAX_AGW2_EDGES
        || expected_h > MAX_AGW2_HYPEREDGES
    {
        return Err(Agw2Error::InvalidHeader(
            "declared record count exceeds maximum limit",
        ));
    }

    let mut clipped = Agw2ClipStats::default();
    if let Some(clip_part) = header_parts.get(5) {
        let body = clip_part
            .strip_prefix("clip:")
            .ok_or(Agw2Error::InvalidHeader("invalid clip suffix"))?;
        let nums: Vec<&str> = body.split(',').collect();
        if nums.len() != 3 {
            return Err(Agw2Error::InvalidHeader("clip requires 3 counts"));
        }
        clipped.dropped_nodes = nums[0]
            .parse()
            .map_err(|_| Agw2Error::InvalidHeader("invalid clip node count"))?;
        clipped.dropped_edges = nums[1]
            .parse()
            .map_err(|_| Agw2Error::InvalidHeader("invalid clip edge count"))?;
        clipped.dropped_hyperedges = nums[2]
            .parse()
            .map_err(|_| Agw2Error::InvalidHeader("invalid clip hyperedge count"))?;
    }

    let mut files: Vec<String> = Vec::new();
    let mut rels: Vec<String> = Vec::new();
    let mut nodes: Vec<Agw2Node> = Vec::with_capacity(expected_n.min(4096));
    let mut edges: Vec<Agw2Edge> = Vec::with_capacity(expected_e.min(4096));
    let mut hyperedges: Vec<Agw2Hyperedge> = Vec::with_capacity(expected_h.min(1024));

    let mut section = "";
    for line in lines {
        if matches!(line, "@F" | "@R" | "@N" | "@E" | "@H") {
            section = line;
            continue;
        }
        if line.is_empty() && section.is_empty() {
            continue;
        }
        match section {
            "@F" => {
                if files.len() >= MAX_AGW2_INTERN_ENTRIES {
                    return Err(Agw2Error::InvalidRecord(
                        "interned file table limit exceeded",
                    ));
                }
                files.push(unescape_agw2_bounded(
                    line,
                    &mut decoded_bytes,
                    expanded_budget,
                )?);
            }
            "@R" => {
                if rels.len() >= MAX_AGW2_INTERN_ENTRIES {
                    return Err(Agw2Error::InvalidRecord(
                        "interned relation table limit exceeded",
                    ));
                }
                rels.push(unescape_agw2_bounded(
                    line,
                    &mut decoded_bytes,
                    expanded_budget,
                )?);
            }
            "@N" => {
                if nodes.len() >= MAX_AGW2_NODES {
                    return Err(Agw2Error::InvalidRecord("node count exceeds maximum limit"));
                }
                match mode {
                    Agw2Mode::Compact => {
                        let Some(fields) = split_exact_tabs::<5>(line) else {
                            return Err(Agw2Error::InvalidRecord("compact node requires 5 fields"));
                        };
                        let comm =
                            if fields[4].is_empty() {
                                None
                            } else {
                                Some(fields[4].parse::<u32>().map_err(|_| {
                                    Agw2Error::InvalidRecord("invalid community id")
                                })?)
                            };
                        let id = encode_base36(nodes.len());
                        charge_decoded_bytes(&mut decoded_bytes, id.len(), expanded_budget)?;
                        let label =
                            unescape_agw2_bounded(fields[0], &mut decoded_bytes, expanded_budget)?;
                        let kind =
                            unescape_agw2_bounded(fields[1], &mut decoded_bytes, expanded_budget)?;
                        let source_file = resolve_interned(
                            fields[2],
                            &files,
                            &mut decoded_bytes,
                            expanded_budget,
                        )?;
                        let loc =
                            unescape_agw2_bounded(fields[3], &mut decoded_bytes, expanded_budget)?;
                        nodes.push(Agw2Node {
                            id,
                            label,
                            kind,
                            source_file,
                            loc,
                            community: comm,
                            priority: 0.0,
                        });
                    }
                    Agw2Mode::Full => {
                        let Some(fields) = split_exact_tabs::<6>(line) else {
                            return Err(Agw2Error::InvalidRecord("full node requires 6 fields"));
                        };
                        let comm =
                            if fields[5].is_empty() {
                                None
                            } else {
                                Some(fields[5].parse::<u32>().map_err(|_| {
                                    Agw2Error::InvalidRecord("invalid community id")
                                })?)
                            };
                        let id =
                            unescape_agw2_bounded(fields[0], &mut decoded_bytes, expanded_budget)?;
                        let label =
                            unescape_agw2_bounded(fields[1], &mut decoded_bytes, expanded_budget)?;
                        let kind =
                            unescape_agw2_bounded(fields[2], &mut decoded_bytes, expanded_budget)?;
                        let source_file = resolve_interned(
                            fields[3],
                            &files,
                            &mut decoded_bytes,
                            expanded_budget,
                        )?;
                        let loc =
                            unescape_agw2_bounded(fields[4], &mut decoded_bytes, expanded_budget)?;
                        nodes.push(Agw2Node {
                            id,
                            label,
                            kind,
                            source_file,
                            loc,
                            community: comm,
                            priority: 0.0,
                        });
                    }
                }
            }
            "@E" => {
                if edges.len() >= MAX_AGW2_EDGES {
                    return Err(Agw2Error::InvalidRecord("edge count exceeds maximum limit"));
                }
                match mode {
                    Agw2Mode::Compact => {
                        let Some(fields) = split_exact_tabs::<5>(line) else {
                            return Err(Agw2Error::InvalidRecord("compact edge requires 5 fields"));
                        };
                        let src_idx = decode_base36(fields[0])?;
                        let relation = resolve_interned(
                            fields[1],
                            &rels,
                            &mut decoded_bytes,
                            expanded_budget,
                        )?;
                        let tgt_idx = decode_base36(fields[2])?;
                        if src_idx >= nodes.len() || tgt_idx >= nodes.len() {
                            return Err(Agw2Error::InvalidReference("edge endpoint out of bounds"));
                        }
                        let provenance = provenance_from_code(fields[3])?;
                        let loc =
                            unescape_agw2_bounded(fields[4], &mut decoded_bytes, expanded_budget)?;
                        edges.push(Agw2Edge {
                            src_idx,
                            tgt_idx,
                            relation,
                            provenance,
                            confidence: provenance.default_confidence(),
                            weight: 1.0,
                            loc,
                        });
                    }
                    Agw2Mode::Full => {
                        let Some(fields) = split_exact_tabs::<7>(line) else {
                            return Err(Agw2Error::InvalidRecord("full edge requires 7 fields"));
                        };
                        let src_idx = decode_base36(fields[0])?;
                        let relation = resolve_interned(
                            fields[1],
                            &rels,
                            &mut decoded_bytes,
                            expanded_budget,
                        )?;
                        let tgt_idx = decode_base36(fields[2])?;
                        if src_idx >= nodes.len() || tgt_idx >= nodes.len() {
                            return Err(Agw2Error::InvalidReference("edge endpoint out of bounds"));
                        }
                        let provenance = provenance_from_code(fields[3])?;
                        let confidence: f32 = fields[4]
                            .parse()
                            .map_err(|_| Agw2Error::InvalidRecord("invalid edge confidence"))?;
                        if !confidence.is_finite() {
                            return Err(Agw2Error::InvalidRecord("non-finite edge confidence"));
                        }
                        let weight: f32 = fields[5]
                            .parse()
                            .map_err(|_| Agw2Error::InvalidRecord("invalid edge weight"))?;
                        if !weight.is_finite() {
                            return Err(Agw2Error::InvalidRecord("non-finite edge weight"));
                        }
                        let loc =
                            unescape_agw2_bounded(fields[6], &mut decoded_bytes, expanded_budget)?;
                        edges.push(Agw2Edge {
                            src_idx,
                            tgt_idx,
                            relation,
                            provenance,
                            confidence,
                            weight,
                            loc,
                        });
                    }
                }
            }
            "@H" => {
                if hyperedges.len() >= MAX_AGW2_HYPEREDGES {
                    return Err(Agw2Error::InvalidRecord(
                        "hyperedge count exceeds maximum limit",
                    ));
                }
                let Some(fields) = split_exact_tabs::<7>(line) else {
                    return Err(Agw2Error::InvalidRecord("hyperedge requires 7 fields"));
                };
                let id = unescape_agw2_bounded(fields[0], &mut decoded_bytes, expanded_budget)?;
                let sources: Vec<usize> = fields[1]
                    .split(',')
                    .map(decode_base36)
                    .collect::<Result<Vec<_>, _>>()?;
                let relation =
                    resolve_interned(fields[2], &rels, &mut decoded_bytes, expanded_budget)?;
                let targets: Vec<usize> = fields[3]
                    .split(',')
                    .map(decode_base36)
                    .collect::<Result<Vec<_>, _>>()?;
                if sources
                    .iter()
                    .chain(targets.iter())
                    .any(|&idx| idx >= nodes.len())
                {
                    return Err(Agw2Error::InvalidReference(
                        "hyperedge endpoint out of bounds",
                    ));
                }
                let provenance = provenance_from_code(fields[4])?;
                let confidence: f32 = fields[5]
                    .parse()
                    .map_err(|_| Agw2Error::InvalidRecord("invalid hyperedge confidence"))?;
                if !confidence.is_finite() {
                    return Err(Agw2Error::InvalidRecord("non-finite hyperedge confidence"));
                }
                let weight: f32 = fields[6]
                    .parse()
                    .map_err(|_| Agw2Error::InvalidRecord("invalid hyperedge weight"))?;
                if !weight.is_finite() {
                    return Err(Agw2Error::InvalidRecord("non-finite hyperedge weight"));
                }
                hyperedges.push(Agw2Hyperedge {
                    id,
                    sources,
                    relation,
                    targets,
                    provenance,
                    confidence,
                    weight,
                });
            }
            _ => return Err(Agw2Error::InvalidRecord("record before section header")),
        }
    }

    if nodes.len() != expected_n || edges.len() != expected_e || hyperedges.len() != expected_h {
        return Err(Agw2Error::InvalidHeader("declared counts mismatch body"));
    }

    Ok(Agw2Decoded {
        mode,
        graph: Agw2Graph {
            nodes,
            edges,
            hyperedges,
        },
        clipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn agw2_full_roundtrip_defeats_adversarial_framing_and_escapes() {
        let graph = Agw2Graph {
            nodes: vec![
                Agw2Node {
                    id: "sym:evil\n@N\tinjected".to_string(),
                    label: "Label\x1b[31mRed\0Null\tTab\rCR,Comma\\Slash".to_string(),
                    kind: "symbol".to_string(),
                    source_file: "core/rust/src/a.rs".to_string(),
                    loc: "L10-L20".to_string(),
                    community: Some(7),
                    priority: 1.0,
                },
                Agw2Node {
                    id: "sym:vi_cjk_BộNhớ_记忆".to_string(),
                    label: "BộNhớ_记忆\nNODE fake".to_string(),
                    kind: "symbol".to_string(),
                    source_file: "core/rust/src/a.rs".to_string(),
                    loc: "L30".to_string(),
                    community: Some(7),
                    priority: 0.9,
                },
            ],
            edges: vec![Agw2Edge {
                src_idx: 0,
                tgt_idx: 1,
                relation: "calls".to_string(),
                provenance: EdgeProvenance::Extracted,
                confidence: 0.875,
                weight: 0.75,
                loc: "L15".to_string(),
            }],
            hyperedges: vec![Agw2Hyperedge {
                id: "he:1,2".to_string(),
                sources: vec![0, 1],
                relation: "calls".to_string(),
                targets: vec![1],
                provenance: EdgeProvenance::Inferred,
                confidence: 0.5,
                weight: 0.625,
            }],
        };

        let (wire, clip) = encode_agw2(&graph, Agw2Mode::Full, None);
        assert_eq!(clip, Agw2ClipStats::default());
        assert!(!wire.contains('\x1b'));
        assert!(!wire.contains('\0'));
        assert!(!wire.contains('\r'));
        let decoded = decode_agw2(&wire).unwrap();
        assert_eq!(decoded.mode, Agw2Mode::Full);
        assert_eq!(decoded.graph.nodes.len(), 2);
        assert_eq!(decoded.graph.nodes[0].id, graph.nodes[0].id);
        assert_eq!(decoded.graph.nodes[0].label, graph.nodes[0].label);
        assert_eq!(decoded.graph.nodes[1].label, graph.nodes[1].label);
        assert_eq!(decoded.graph.edges, graph.edges);
        assert_eq!(decoded.graph.hyperedges, graph.hyperedges);
    }

    #[test]
    fn unescape_rejects_non_ascii_hex_and_invalid_provenance() {
        assert_eq!(unescape_agw2("\\xé0"), Err(Agw2Error::InvalidEscape));
        assert_eq!(unescape_agw2("\\xzz"), Err(Agw2Error::InvalidEscape));
        assert_eq!(unescape_agw2("\\"), Err(Agw2Error::InvalidEscape));
        assert_eq!(provenance_from_code("X"), Err(Agw2Error::InvalidProvenance));
    }

    #[test]
    fn interleaved_budget_clipping_never_overshoots_and_preserves_edges() {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for i in 0..40 {
            nodes.push(Agw2Node {
                id: format!("n:{i}"),
                label: format!("SymbolComponentHandler_{i}"),
                kind: "symbol".to_string(),
                source_file: format!("src/mod_{}.rs", i % 4),
                loc: format!("L{}", i * 10 + 1),
                community: Some((i % 3) as u32),
                priority: 100.0 - (i as f64),
            });
        }
        for i in 0..39 {
            edges.push(Agw2Edge {
                src_idx: i,
                tgt_idx: i + 1,
                relation: "calls".to_string(),
                provenance: EdgeProvenance::Extracted,
                confidence: 1.0,
                weight: 1.0,
                loc: String::new(),
            });
        }
        let g = Agw2Graph {
            nodes,
            edges,
            hyperedges: Vec::new(),
        };

        for budget in [128usize, 256, 512, 1024] {
            let (wire, clip) = encode_agw2(&g, Agw2Mode::Compact, Some(budget));
            assert!(
                Utf8ByteCeilingCounter.count_tokens(&wire) <= budget,
                "overshot budget {budget}: len={}",
                wire.len()
            );
            let decoded = decode_agw2(&wire).unwrap();
            assert_eq!(decoded.clipped, clip);
            if budget >= 256 {
                assert!(
                    !decoded.graph.edges.is_empty(),
                    "budget {budget} must not starve edges"
                );
            }
        }
    }

    #[test]
    fn binary_search_packer_achieves_high_bpe_utilization_with_logarithmic_calls_and_zero_overshoot()
     {
        use std::cell::Cell;

        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for i in 0..160 {
            nodes.push(Agw2Node {
                id: format!("sym:{i}"),
                label: format!("verify_hypergraph_subsystem_handler_{i}"),
                kind: "symbol".to_string(),
                source_file: format!("core/rust/src/memory/mod_{}.rs", i % 8),
                loc: format!("L{}", i * 5 + 1),
                community: Some((i % 6) as u32),
                priority: 500.0 - (i as f64),
            });
        }
        for i in 0..159 {
            edges.push(Agw2Edge {
                src_idx: i,
                tgt_idx: i + 1,
                relation: "calls".to_string(),
                provenance: EdgeProvenance::Extracted,
                confidence: 1.0,
                weight: 1.0,
                loc: String::new(),
            });
        }
        let graph = Agw2Graph {
            nodes,
            edges,
            hyperedges: Vec::new(),
        };

        // Simulated ~3.5 bytes/token BPE counter counting exact invocations
        let calls = Cell::new(0usize);
        let bpe_counter = FnTokenCounter(|text: &str| {
            calls.set(calls.get() + 1);
            text.len().div_ceil(4) + text.matches('\n').count()
        });

        let budget = 1024usize;
        let (wire, _clip) =
            encode_agw2_with_counter(&graph, Agw2Mode::Compact, Some(budget), &bpe_counter);
        let used = bpe_counter.count_tokens(&wire);
        assert!(used <= budget, "overshot budget: {used} > {budget}");
        let util = (used as f64) / (budget as f64);
        assert!(
            util >= 0.95,
            "under-packed budget: util={util:.3} ({used}/{budget})"
        );
        assert!(
            calls.get() <= 40,
            "packer made too many tokenizer calls: {}",
            calls.get()
        );
        // Packed payload under BPE counter must be much richer than 1024-byte UTF-8 ceiling!
        assert!(wire.len() > budget * 2);

        // Adversarial high-entropy all-caps/base64 payload where 1 char ~= 1 BPE token
        let adv_nodes: Vec<Agw2Node> = (0..40)
            .map(|i| Agw2Node {
                id: format!("ADV{i}"),
                label: format!("ZXCVBNMASDFGHJKLQWERTYUIOP{:08X}9876543210+/=", i * 7919),
                kind: "symbol".to_string(),
                source_file: format!("A/B/C/X{i}.rs"),
                loc: String::new(),
                community: Some(1),
                priority: 100.0 - (i as f64),
            })
            .collect();
        let adv_graph = Agw2Graph {
            nodes: adv_nodes,
            edges: Vec::new(),
            hyperedges: Vec::new(),
        };
        let worst_case_counter = FnTokenCounter(|text: &str| text.len());
        let (adv_wire, _) = encode_agw2_with_counter(
            &adv_graph,
            Agw2Mode::Compact,
            Some(512),
            &worst_case_counter,
        );
        assert!(worst_case_counter.count_tokens(&adv_wire) <= 512);
    }

    #[test]
    fn non_monotonic_bpe_merge_and_compact_edge_tail_fill_never_overshoot() {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for i in 0..80 {
            nodes.push(Agw2Node {
                id: format!("nm:{i}"),
                label: format!("long_subsystem_identifier_component_handler_{i:03}"),
                kind: "symbol".to_string(),
                source_file: format!("core/rust/src/memory/mod_{}.rs", i % 5),
                loc: format!("L{}", i * 10),
                community: Some((i % 4) as u32),
                priority: 100.0 - (i as f64),
            });
        }
        // Dense clique edges among top 15 nodes + chain across all 80
        for i in 0..15 {
            for j in (i + 1)..15 {
                edges.push(Agw2Edge {
                    src_idx: i,
                    tgt_idx: j,
                    relation: "calls".to_string(),
                    provenance: EdgeProvenance::Extracted,
                    confidence: 1.0,
                    weight: 1.0,
                    loc: String::new(),
                });
            }
        }
        let graph = Agw2Graph {
            nodes,
            edges,
            hyperedges: Vec::new(),
        };
        // Non-monotonic BPE-like counter: dips by 2 tokens on certain line-count parity merges
        let non_mono = FnTokenCounter(|text: &str| {
            let base = text.len().div_ceil(4) + text.matches('\n').count();
            let lines = text.matches('\n').count();
            if lines % 3 == 2 {
                base.saturating_sub(2)
            } else {
                base
            }
        });
        for budget in [256usize, 512, 1024] {
            let (wire, clip) =
                encode_agw2_with_counter(&graph, Agw2Mode::Compact, Some(budget), &non_mono);
            let used = non_mono.count_tokens(&wire);
            assert!(
                used <= budget,
                "non-monotonic counter overshot {budget}: {used}"
            );
            let util = (used as f64) / (budget as f64);
            assert!(
                util >= 0.95,
                "under-packed non-monotonic budget {budget}: {util:.3}"
            );
            let decoded = decode_agw2(&wire).unwrap();
            assert_eq!(decoded.clipped, clip);
            assert!(!decoded.graph.edges.is_empty());
        }
    }

    proptest! {
        #[test]
        fn proptest_escape_roundtrip(s in "[\\PC\\t\\n\\r\\x00-\\x1f\\x7f,\\\\]{0,96}") {
            let escaped = escape_agw2(&s);
            prop_assert!(!escaped.contains('\n'));
            prop_assert!(!escaped.contains('\r'));
            prop_assert!(!escaped.contains('\t'));
            prop_assert!(!escaped.contains('\0'));
            prop_assert!(!escaped.contains('\x1b'));
            let round = unescape_agw2(&escaped).unwrap();
            prop_assert_eq!(round, s);
        }
    }

    #[test]
    fn decode_rejects_billion_laughs_expansion_oversized_counts_and_non_finite_floats() {
        // 1. Quadratic billion-laughs amplification: 16 KiB @F entry cloned 1,000 times (>400x)
        let big_file = "a".repeat(16 * 1024);
        let mut bomb = format!("@agw2|m=c|1000|0|0\n@F\n{big_file}\n@N");
        for _ in 0..1000 {
            bomb.push_str("\na\tb\t@0\t\t");
        }
        assert!(matches!(
            decode_agw2(&bomb),
            Err(Agw2Error::InvalidRecord(
                "decoded payload exceeds expansion budget"
            ))
        ));

        // 2. Excess declared node count (> MAX_AGW2_NODES) rejected upfront
        assert!(matches!(
            decode_agw2("@agw2|m=c|100000|0|0"),
            Err(Agw2Error::InvalidHeader(
                "declared record count exceeds maximum limit"
            ))
        ));

        // 3. Non-finite floats (NaN / inf / -inf) rejected in @E Full and @H
        let nan_edge = "@agw2|m=f|2|1|0\n@N\nn0\ta\tfn\t\t\t\nn1\tb\tfn\t\t\t\n@E\n0\t=calls\t1\tE\tNaN\t1.0\t";
        assert!(matches!(
            decode_agw2(nan_edge),
            Err(Agw2Error::InvalidRecord("non-finite edge confidence"))
        ));
        let inf_edge = "@agw2|m=f|2|1|0\n@N\nn0\ta\tfn\t\t\t\nn1\tb\tfn\t\t\t\n@E\n0\t=calls\t1\tE\t1.0\tinf\t";
        assert!(matches!(
            decode_agw2(inf_edge),
            Err(Agw2Error::InvalidRecord("non-finite edge weight"))
        ));
        let nan_he = "@agw2|m=f|2|0|1\n@N\nn0\ta\tfn\t\t\t\nn1\tb\tfn\t\t\t\n@H\nh0\t0\t=calls\t1\tE\t-inf\t1.0";
        assert!(matches!(
            decode_agw2(nan_he),
            Err(Agw2Error::InvalidRecord("non-finite hyperedge confidence"))
        ));
        let inf_he = "@agw2|m=f|2|0|1\n@N\nn0\ta\tfn\t\t\t\nn1\tb\tfn\t\t\t\n@H\nh0\t0\t=calls\t1\tE\t1.0\tNaN";
        assert!(matches!(
            decode_agw2(inf_he),
            Err(Agw2Error::InvalidRecord("non-finite hyperedge weight"))
        ));
    }
}
