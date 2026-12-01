//! Hand-written zero-`protoc` SCIP binary protobuf wire ingester -> `COMPILER_PROVEN` edges.
//!
//! Decodes `scip.Index` messages directly from protobuf wire format (varint,
//! length-delimited, packed `int32` ranges) with strict bounds and recursion
//! limits, zero external protobuf codegen, and zero unsafe code.

use crate::model::{ExtractedFile, PackedEdgeMeta, Provenance, RelKind, ResolvedEdge};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const MAX_SCIP_BYTES: usize = 128 * 1024 * 1024;
const MAX_NESTING_DEPTH: usize = 8;

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_BYTES: u8 = 2;
const WIRE_I32: u8 = 5;

const ROLE_DEFINITION: u32 = 1 << 0;
const ROLE_IMPORT: u32 = 1 << 1;

#[derive(Debug, Error)]
pub enum ScipError {
    #[error("SCIP payload exceeds max byte bound ({0})")]
    TooLarge(usize),
    #[error("malformed SCIP protobuf wire stream: {0}")]
    MalformedWire(&'static str),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScipRelationship {
    pub symbol: String,
    pub is_reference: bool,
    pub is_implementation: bool,
    pub is_type_definition: bool,
    pub is_definition: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScipSymbolInfo {
    pub symbol: String,
    pub documentation: Vec<String>,
    pub relationships: Vec<ScipRelationship>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScipOccurrence {
    pub range: Vec<i32>,
    pub symbol: String,
    pub symbol_roles: u32,
}

impl ScipOccurrence {
    pub fn start_line_1based(&self) -> Option<u32> {
        self.range
            .first()
            .and_then(|&line| u32::try_from(line).ok())
            .map(|l| l.saturating_add(1))
    }

    pub fn is_definition(&self) -> bool {
        (self.symbol_roles & ROLE_DEFINITION) != 0
    }

    pub fn is_import(&self) -> bool {
        (self.symbol_roles & ROLE_IMPORT) != 0
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScipDocument {
    pub relative_path: String,
    pub language: String,
    pub occurrences: Vec<ScipOccurrence>,
    pub symbols: Vec<ScipSymbolInfo>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScipIndex {
    pub documents: Vec<ScipDocument>,
    pub external_symbols: Vec<ScipSymbolInfo>,
}

/// Summary of SCIP edges merged into the graph.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScipIngestReport {
    pub documents_processed: usize,
    pub definitions_matched: usize,
    pub compiler_proven_edges_added: usize,
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64, ScipError> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = *self
                .buf
                .get(self.pos)
                .ok_or(ScipError::MalformedWire("truncated varint"))?;
            self.pos += 1;
            out |= u64::from(b & 0x7F) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(ScipError::MalformedWire("overlong varint"))
    }

    fn read_tag(&mut self) -> Result<(u32, u8), ScipError> {
        let raw = self.read_varint()?;
        let wire = (raw & 0x07) as u8;
        let field =
            u32::try_from(raw >> 3).map_err(|_| ScipError::MalformedWire("field overflow"))?;
        if field == 0 {
            return Err(ScipError::MalformedWire("zero field number"));
        }
        Ok((field, wire))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], ScipError> {
        let len_u64 = self.read_varint()?;
        let len =
            usize::try_from(len_u64).map_err(|_| ScipError::MalformedWire("length overflow"))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ScipError::MalformedWire("slice overflow"))?;
        if end > self.buf.len() {
            return Err(ScipError::MalformedWire("truncated length-delimited field"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_string(&mut self) -> Result<String, ScipError> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes.to_vec()).map_err(|_| ScipError::MalformedWire("invalid utf8"))
    }

    fn skip_field(&mut self, wire: u8) -> Result<(), ScipError> {
        match wire {
            WIRE_VARINT => {
                self.read_varint()?;
                Ok(())
            }
            WIRE_I64 => {
                if self.pos + 8 > self.buf.len() {
                    return Err(ScipError::MalformedWire("truncated fixed64"));
                }
                self.pos += 8;
                Ok(())
            }
            WIRE_BYTES => {
                self.read_bytes()?;
                Ok(())
            }
            WIRE_I32 => {
                if self.pos + 4 > self.buf.len() {
                    return Err(ScipError::MalformedWire("truncated fixed32"));
                }
                self.pos += 4;
                Ok(())
            }
            _ => Err(ScipError::MalformedWire("unsupported wire type")),
        }
    }
}

/// Decode raw binary `index.scip` bytes using hand-written protobuf wire parsing.
pub fn decode_scip_index(bytes: &[u8]) -> Result<ScipIndex, ScipError> {
    if bytes.len() > MAX_SCIP_BYTES {
        return Err(ScipError::TooLarge(bytes.len()));
    }
    let mut reader = WireReader::new(bytes);
    let mut index = ScipIndex::default();
    while !reader.is_eof() {
        let (field, wire) = reader.read_tag()?;
        match (field, wire) {
            (2, WIRE_BYTES) => {
                let slice = reader.read_bytes()?;
                index.documents.push(decode_document(slice, 1)?);
            }
            (3, WIRE_BYTES) => {
                let slice = reader.read_bytes()?;
                index.external_symbols.push(decode_symbol_info(slice, 1)?);
            }
            _ => reader.skip_field(wire)?,
        }
    }
    Ok(index)
}

fn decode_document(bytes: &[u8], depth: usize) -> Result<ScipDocument, ScipError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ScipError::MalformedWire("nesting limit"));
    }
    let mut reader = WireReader::new(bytes);
    let mut doc = ScipDocument::default();
    while !reader.is_eof() {
        let (field, wire) = reader.read_tag()?;
        match (field, wire) {
            (1, WIRE_BYTES) => doc.relative_path = reader.read_string()?,
            (2, WIRE_BYTES) => {
                let slice = reader.read_bytes()?;
                doc.occurrences.push(decode_occurrence(slice, depth + 1)?);
            }
            (3, WIRE_BYTES) => {
                let slice = reader.read_bytes()?;
                doc.symbols.push(decode_symbol_info(slice, depth + 1)?);
            }
            (4, WIRE_BYTES) => doc.language = reader.read_string()?,
            _ => reader.skip_field(wire)?,
        }
    }
    Ok(doc)
}

fn decode_occurrence(bytes: &[u8], depth: usize) -> Result<ScipOccurrence, ScipError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ScipError::MalformedWire("nesting limit"));
    }
    let mut reader = WireReader::new(bytes);
    let mut occ = ScipOccurrence::default();
    while !reader.is_eof() {
        let (field, wire) = reader.read_tag()?;
        match (field, wire) {
            (1, WIRE_BYTES) => {
                let packed = reader.read_bytes()?;
                let mut pr = WireReader::new(packed);
                while !pr.is_eof() {
                    occ.range.push(pr.read_varint()? as i32);
                }
            }
            (1, WIRE_VARINT) => occ.range.push(reader.read_varint()? as i32),
            (2, WIRE_BYTES) => occ.symbol = reader.read_string()?,
            (3, WIRE_VARINT) => occ.symbol_roles = reader.read_varint()? as u32,
            _ => reader.skip_field(wire)?,
        }
    }
    Ok(occ)
}

fn decode_symbol_info(bytes: &[u8], depth: usize) -> Result<ScipSymbolInfo, ScipError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ScipError::MalformedWire("nesting limit"));
    }
    let mut reader = WireReader::new(bytes);
    let mut info = ScipSymbolInfo::default();
    while !reader.is_eof() {
        let (field, wire) = reader.read_tag()?;
        match (field, wire) {
            (1, WIRE_BYTES) => info.symbol = reader.read_string()?,
            (3, WIRE_BYTES) => info.documentation.push(reader.read_string()?),
            (4, WIRE_BYTES) => {
                let slice = reader.read_bytes()?;
                info.relationships
                    .push(decode_relationship(slice, depth + 1)?);
            }
            _ => reader.skip_field(wire)?,
        }
    }
    Ok(info)
}

fn decode_relationship(bytes: &[u8], depth: usize) -> Result<ScipRelationship, ScipError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(ScipError::MalformedWire("nesting limit"));
    }
    let mut reader = WireReader::new(bytes);
    let mut rel = ScipRelationship::default();
    while !reader.is_eof() {
        let (field, wire) = reader.read_tag()?;
        match (field, wire) {
            (1, WIRE_BYTES) => rel.symbol = reader.read_string()?,
            (2, WIRE_VARINT) => rel.is_reference = reader.read_varint()? != 0,
            (3, WIRE_VARINT) => rel.is_implementation = reader.read_varint()? != 0,
            (4, WIRE_VARINT) => rel.is_type_definition = reader.read_varint()? != 0,
            (5, WIRE_VARINT) => rel.is_definition = reader.read_varint()? != 0,
            _ => reader.skip_field(wire)?,
        }
    }
    Ok(rel)
}

/// Encode a `ScipIndex` into valid protobuf wire bytes (used for tests and round-trips).
pub fn encode_scip_index(index: &ScipIndex) -> Vec<u8> {
    let mut out = Vec::new();
    for doc in &index.documents {
        let mut doc_buf = Vec::new();
        if !doc.relative_path.is_empty() {
            write_bytes_field(&mut doc_buf, 1, doc.relative_path.as_bytes());
        }
        for occ in &doc.occurrences {
            let mut occ_buf = Vec::new();
            if !occ.range.is_empty() {
                let mut packed = Vec::new();
                for &v in &occ.range {
                    write_varint(&mut packed, u64::from(v as u32));
                }
                write_bytes_field(&mut occ_buf, 1, &packed);
            }
            if !occ.symbol.is_empty() {
                write_bytes_field(&mut occ_buf, 2, occ.symbol.as_bytes());
            }
            if occ.symbol_roles != 0 {
                write_varint_field(&mut occ_buf, 3, u64::from(occ.symbol_roles));
            }
            write_bytes_field(&mut doc_buf, 2, &occ_buf);
        }
        for sym in &doc.symbols {
            let sym_buf = encode_symbol_info(sym);
            write_bytes_field(&mut doc_buf, 3, &sym_buf);
        }
        if !doc.language.is_empty() {
            write_bytes_field(&mut doc_buf, 4, doc.language.as_bytes());
        }
        write_bytes_field(&mut out, 2, &doc_buf);
    }
    for sym in &index.external_symbols {
        let sym_buf = encode_symbol_info(sym);
        write_bytes_field(&mut out, 3, &sym_buf);
    }
    out
}

fn encode_symbol_info(sym: &ScipSymbolInfo) -> Vec<u8> {
    let mut buf = Vec::new();
    if !sym.symbol.is_empty() {
        write_bytes_field(&mut buf, 1, sym.symbol.as_bytes());
    }
    for doc in &sym.documentation {
        write_bytes_field(&mut buf, 3, doc.as_bytes());
    }
    for rel in &sym.relationships {
        let mut rbuf = Vec::new();
        if !rel.symbol.is_empty() {
            write_bytes_field(&mut rbuf, 1, rel.symbol.as_bytes());
        }
        if rel.is_reference {
            write_varint_field(&mut rbuf, 2, 1);
        }
        if rel.is_implementation {
            write_varint_field(&mut rbuf, 3, 1);
        }
        if rel.is_type_definition {
            write_varint_field(&mut rbuf, 4, 1);
        }
        if rel.is_definition {
            write_varint_field(&mut rbuf, 5, 1);
        }
        write_bytes_field(&mut buf, 4, &rbuf);
    }
    buf
}

fn write_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7F) as u8;
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn write_varint_field(out: &mut Vec<u8>, field: u32, val: u64) {
    write_varint(out, u64::from(field) << 3 | u64::from(WIRE_VARINT));
    write_varint(out, val);
}

fn write_bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    write_varint(out, u64::from(field) << 3 | u64::from(WIRE_BYTES));
    write_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Overlay SCIP `Index` onto extracted symbols, producing `COMPILER_PROVEN` edges.
pub fn resolve_scip_edges(
    index: &ScipIndex,
    files: &[ExtractedFile],
    file_sym_offsets: &[u32],
) -> (Vec<ResolvedEdge>, ScipIngestReport) {
    let mut path_to_file_idx: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, file) in files.iter().enumerate() {
        path_to_file_idx.insert(file.rel_path.replace('\\', "/"), idx);
    }

    let mut scip_sym_to_gid: BTreeMap<String, u32> = BTreeMap::new();
    let mut report = ScipIngestReport {
        documents_processed: index.documents.len(),
        ..ScipIngestReport::default()
    };

    // Pass 1: Bind SCIP symbol strings to graph sym_ids via Definition occurrence span overlap.
    for doc in &index.documents {
        let norm_path = doc.relative_path.replace('\\', "/");
        let Some(&file_idx) = path_to_file_idx.get(&norm_path) else {
            continue;
        };
        let file = &files[file_idx];
        let base_gid = file_sym_offsets[file_idx];
        for occ in &doc.occurrences {
            if !occ.is_definition() || occ.symbol.is_empty() {
                continue;
            }
            let Some(line) = occ.start_line_1based() else {
                continue;
            };
            if let Some(sym) = find_enclosing_symbol(file, line) {
                scip_sym_to_gid
                    .entry(occ.symbol.clone())
                    .or_insert(base_gid + sym.local_idx as u32);
                report.definitions_matched += 1;
            }
        }
    }

    // Pass 2: Emit COMPILER_PROVEN edges from occurrences (Calls/Imports/References) and SymbolInformation relationships.
    let mut seen: BTreeSet<(u32, u32, u8)> = BTreeSet::new();
    let mut edges = Vec::new();

    for doc in &index.documents {
        let norm_path = doc.relative_path.replace('\\', "/");
        let Some(&file_idx) = path_to_file_idx.get(&norm_path) else {
            continue;
        };
        let file = &files[file_idx];
        let base_gid = file_sym_offsets[file_idx];
        let file_gid = base_gid;

        for sym_info in &doc.symbols {
            let Some(&src_gid) = scip_sym_to_gid.get(&sym_info.symbol) else {
                continue;
            };
            for rel in &sym_info.relationships {
                let Some(&dst_gid) = scip_sym_to_gid.get(&rel.symbol) else {
                    continue;
                };
                if src_gid == dst_gid {
                    continue;
                }
                let kind = if rel.is_implementation {
                    RelKind::Implements
                } else if rel.is_type_definition {
                    RelKind::References
                } else {
                    RelKind::Calls
                };
                if seen.insert((src_gid, dst_gid, kind.code())) {
                    edges.push(ResolvedEdge {
                        src_sym_id: src_gid,
                        dst_sym_id: dst_gid,
                        meta: PackedEdgeMeta::pack(kind, Provenance::CompilerProven, 1.0, 0),
                    });
                }
            }
        }

        for occ in &doc.occurrences {
            if occ.is_definition() || occ.symbol.is_empty() {
                continue;
            }
            let Some(&dst_gid) = scip_sym_to_gid.get(&occ.symbol) else {
                continue;
            };
            let Some(line) = occ.start_line_1based() else {
                continue;
            };
            let src_gid = find_enclosing_symbol(file, line)
                .map(|s| base_gid + s.local_idx as u32)
                .unwrap_or(file_gid);
            if src_gid == dst_gid {
                continue;
            }
            let kind = if occ.is_import() {
                RelKind::Imports
            } else {
                RelKind::Calls
            };
            if seen.insert((src_gid, dst_gid, kind.code())) {
                edges.push(ResolvedEdge {
                    src_sym_id: src_gid,
                    dst_sym_id: dst_gid,
                    meta: PackedEdgeMeta::pack(kind, Provenance::CompilerProven, 1.0, 0),
                });
            }
        }
    }

    report.compiler_proven_edges_added = edges.len();
    (edges, report)
}

fn find_enclosing_symbol(
    file: &ExtractedFile,
    line: u32,
) -> Option<&crate::model::ExtractedSymbol> {
    file.symbols
        .iter()
        .filter(|s| {
            s.kind != crate::model::SymKind::File && s.start_line <= line && line <= s.end_line
        })
        .min_by_key(|s| (s.end_line.saturating_sub(s.start_line), s.start_line))
}
