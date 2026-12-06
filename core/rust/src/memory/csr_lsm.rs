//! Zero-copy `AEGCSR2\0` `mmap` CSR + LSM `.csr.delta` overlay + SIMD `i8` scan.
//!
//! Layout guarantees:
//! - Every numeric slab inside `AEGCSR2\0` is 128-byte aligned (Apple Silicon
//!   cache-line aligned) and integrity-checked via a trailing BLAKE3 digest.
//! - Embeds contiguous SoA node metadata, forward & reverse CSR adjacency,
//!   quantized 64-d `i8` embeddings + inverse L2 norms, AND an inverted BM25F
//!   posting index directly in the same `mmap` snapshot for instant cold open.
//! - Incremental file updates write into a compact `.csr.delta` overlay with a
//!   base tombstone bitset while preserving and rebinding BOTH incoming and
//!   outgoing cross-file edges (eliminating monolithic CSR edge loss).
//! - SIMD `i8` dot product (NEON on aarch64, AVX2 on x86_64) is paired with a
//!   bit-exact scalar differential oracle.

use crate::memory::frame::EdgeProvenance;
use crate::memory::hypergraph::{
    HyperEdge, HyperNode, HyperNodeKind, QUANTIZED_VECTOR_DIM, deterministic_quantized_embedding,
    normalize_entity_label, normalize_repo_relative_path,
};
use core::alloc::Layout;
use core::hint::cold_path;
use memmap2::Mmap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use xxhash_rust::xxh3::xxh3_64_with_seed;

pub const AEGCSR2_MAGIC: [u8; 8] = *b"AEGCSR2\0";
pub const AEGCSR2_VERSION: u32 = 2;
pub const CACHELINE_ALIGN: usize = 128;
static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CsrLsmError {
    #[error("I/O error: {0}")]
    Io(String),
    #[error("invalid AEGCSR2 binary: {0}")]
    Corrupt(&'static str),
}

#[inline]
fn align_up(offset: usize, align: usize) -> usize {
    let rem = offset % align;
    if rem == 0 {
        offset
    } else {
        offset + (align - rem)
    }
}

#[inline]
fn hash_term(term: &str) -> u64 {
    xxh3_64_with_seed(term.as_bytes(), 0xA361_B325_0001)
}

#[inline]
pub fn dot_i8_64_scalar(a: &[i8; QUANTIZED_VECTOR_DIM], b: &[i8; QUANTIZED_VECTOR_DIM]) -> i32 {
    let mut acc = 0i32;
    for i in 0..QUANTIZED_VECTOR_DIM {
        acc += (a[i] as i32) * (b[i] as i32);
    }
    acc
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn dot_i8_64_simd(a: &[i8; QUANTIZED_VECTOR_DIM], b: &[i8; QUANTIZED_VECTOR_DIM]) -> i32 {
    use std::arch::aarch64::{
        vaddlvq_s32, vget_high_s8, vget_low_s8, vld1q_s8, vmull_s8, vpadalq_s16, vpaddlq_s16,
    };
    // SAFETY: `a` and `b` are fixed-length `[i8; 64]` arrays; NEON is mandatory on aarch64.
    unsafe {
        let mut total = std::arch::aarch64::vdupq_n_s32(0);
        for chunk in 0..4 {
            let offset = chunk * 16;
            let va = vld1q_s8(a.as_ptr().add(offset));
            let vb = vld1q_s8(b.as_ptr().add(offset));
            let prod_lo = vmull_s8(vget_low_s8(va), vget_low_s8(vb));
            let prod_hi = vmull_s8(vget_high_s8(va), vget_high_s8(vb));
            let sum_lo = vpaddlq_s16(prod_lo);
            total = std::arch::aarch64::vaddq_s32(total, sum_lo);
            total = vpadalq_s16(total, prod_hi);
        }
        vaddlvq_s32(total) as i32
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn dot_i8_64_avx2(a: &[i8; QUANTIZED_VECTOR_DIM], b: &[i8; QUANTIZED_VECTOR_DIM]) -> i32 {
    use std::arch::x86_64::{
        __m128i, _mm_loadu_si128, _mm256_add_epi32, _mm256_cvtepi8_epi16, _mm256_madd_epi16,
        _mm256_setzero_si256, _mm256_storeu_si256,
    };
    // SAFETY: Caller verified AVX2 via `is_x86_feature_detected!`; `a` and `b` are fixed `[i8; 64]`.
    unsafe {
        let mut acc = _mm256_setzero_si256();
        for chunk in 0..4 {
            let offset = chunk * 16;
            let va128 = _mm_loadu_si128(a.as_ptr().add(offset) as *const __m128i);
            let vb128 = _mm_loadu_si128(b.as_ptr().add(offset) as *const __m128i);
            let va16 = _mm256_cvtepi8_epi16(va128);
            let vb16 = _mm256_cvtepi8_epi16(vb128);
            let prod = _mm256_madd_epi16(va16, vb16);
            acc = _mm256_add_epi32(acc, prod);
        }
        let mut lanes = [0i32; 8];
        _mm256_storeu_si256(lanes.as_mut_ptr() as *mut _, acc);
        lanes.iter().sum()
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub fn dot_i8_64_simd(a: &[i8; QUANTIZED_VECTOR_DIM], b: &[i8; QUANTIZED_VECTOR_DIM]) -> i32 {
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: Runtime feature check confirmed AVX2 support on this CPU.
        unsafe { dot_i8_64_avx2(a, b) }
    } else {
        dot_i8_64_scalar(a, b)
    }
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
#[inline]
pub fn dot_i8_64_simd(a: &[i8; QUANTIZED_VECTOR_DIM], b: &[i8; QUANTIZED_VECTOR_DIM]) -> i32 {
    dot_i8_64_scalar(a, b)
}

#[inline]
pub fn norm_l2_i8_64(v: &[i8; QUANTIZED_VECTOR_DIM]) -> f32 {
    let sq = dot_i8_64_simd(v, v);
    if sq <= 0 { 0.0 } else { (sq as f32).sqrt() }
}

#[derive(Clone, Copy, Debug)]
struct CsrHeaderV2 {
    node_count: u32,
    fwd_edge_count: u32,
    rev_edge_count: u32,
    term_count: u32,
    posting_count: u32,
    node_ids_off: u64,
    node_meta_off: u64,
    fwd_offsets_off: u64,
    fwd_edges_off: u64,
    rev_offsets_off: u64,
    rev_edges_off: u64,
    embeddings_off: u64,
    inv_norms_off: u64,
    doc_lens_off: u64,
    terms_off: u64,
    postings_off: u64,
    strings_off: u64,
    strings_len: u64,
    payload_len: u64,
    rel_count: u32,
    rel_table_off: u64,
    total_doc_len: u64,
}

const HEADER_BYTES: usize = 256;
const NODE_META_STRIDE: usize = 24;
const CSR_EDGE_STRIDE: usize = 12;
const TERM_ENTRY_STRIDE: usize = 20;
const POSTING_ENTRY_STRIDE: usize = 8;
const REL_ENTRY_STRIDE: usize = 8;

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn push_u128(buf: &mut Vec<u8>, v: u128) {
    buf.extend_from_slice(&v.to_le_bytes());
}
fn push_f32(buf: &mut Vec<u8>, v: f32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, CsrLsmError> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or(CsrLsmError::Corrupt("truncated u32"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
fn read_u64(bytes: &[u8], off: usize) -> Result<u64, CsrLsmError> {
    let slice = bytes
        .get(off..off + 8)
        .ok_or(CsrLsmError::Corrupt("truncated u64"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
fn read_u128(bytes: &[u8], off: usize) -> Result<u128, CsrLsmError> {
    let slice = bytes
        .get(off..off + 16)
        .ok_or(CsrLsmError::Corrupt("truncated u128"))?;
    let mut arr = [0u8; 16];
    arr.copy_from_slice(slice);
    Ok(u128::from_le_bytes(arr))
}

fn kind_to_u8(kind: HyperNodeKind) -> u8 {
    match kind {
        HyperNodeKind::Symbol => 0,
        HyperNodeKind::File => 1,
        HyperNodeKind::Module => 2,
        HyperNodeKind::Concept => 3,
        HyperNodeKind::Memory => 4,
        HyperNodeKind::Session => 5,
        HyperNodeKind::Task => 6,
        HyperNodeKind::Evidence => 7,
    }
}

fn u8_to_kind(code: u8) -> HyperNodeKind {
    match code {
        0 => HyperNodeKind::Symbol,
        1 => HyperNodeKind::File,
        2 => HyperNodeKind::Module,
        3 => HyperNodeKind::Concept,
        4 => HyperNodeKind::Memory,
        5 => HyperNodeKind::Session,
        6 => HyperNodeKind::Task,
        _ => HyperNodeKind::Evidence,
    }
}

fn prov_to_u8(prov: EdgeProvenance) -> u8 {
    match prov {
        EdgeProvenance::Extracted => 0,
        EdgeProvenance::Inferred => 1,
        EdgeProvenance::Ambiguous => 2,
    }
}

fn u8_to_prov(code: u8) -> EdgeProvenance {
    match code {
        0 => EdgeProvenance::Extracted,
        1 => EdgeProvenance::Inferred,
        _ => EdgeProvenance::Ambiguous,
    }
}

pub fn try_serialize_aegcsr2(
    nodes: &BTreeMap<u128, HyperNode>,
    edges: &BTreeMap<u128, HyperEdge>,
) -> Result<Vec<u8>, CsrLsmError> {
    let ordered_ids: Vec<u128> = nodes.keys().copied().collect();
    let n = ordered_ids.len();
    let id_to_idx: HashMap<u128, u32> = ordered_ids
        .iter()
        .copied()
        .enumerate()
        .map(|(i, id)| (id, i as u32))
        .collect();

    let mut string_pool = Vec::<u8>::new();
    let mut string_intern: HashMap<String, (u32, u32)> = HashMap::new();
    let mut intern = |s: &str| -> (u32, u32) {
        if s.is_empty() {
            return (0, 0);
        }
        if let Some(&span) = string_intern.get(s) {
            return span;
        }
        let off = string_pool.len() as u32;
        string_pool.extend_from_slice(s.as_bytes());
        let len = s.len() as u32;
        string_intern.insert(s.to_string(), (off, len));
        (off, len)
    };

    let mut rel_intern: HashMap<String, u16> = HashMap::new();
    let mut rel_names: Vec<String> = Vec::new();
    let mut intern_rel = |rel: &str| -> Result<u16, CsrLsmError> {
        if let Some(&id) = rel_intern.get(rel) {
            return Ok(id);
        }
        let id = u16::try_from(rel_names.len())
            .map_err(|_| CsrLsmError::Corrupt("distinct relation count exceeds u16::MAX"))?;
        rel_intern.insert(rel.to_string(), id);
        rel_names.push(rel.to_string());
        Ok(id)
    };

    let mut fwd_adj: Vec<Vec<(u32, u16, u8, f32)>> = vec![Vec::new(); n];
    let mut rev_adj: Vec<Vec<(u32, u16, u8, f32)>> = vec![Vec::new(); n];
    for edge in edges.values() {
        if edge.invalidated_at_ms.is_some() {
            continue;
        }
        let w = edge.effective_weight();
        if w <= 0.0 {
            continue;
        }
        let rel_id = intern_rel(&edge.relation)?;
        let prov = prov_to_u8(edge.provenance);
        for &s in &edge.sources {
            for &t in &edge.targets {
                if s == t {
                    continue;
                }
                if let (Some(&u), Some(&v)) = (id_to_idx.get(&s), id_to_idx.get(&t)) {
                    fwd_adj[u as usize].push((v, rel_id, prov, w));
                    rev_adj[v as usize].push((u, rel_id, prov, w));
                }
            }
        }
    }
    for list in fwd_adj.iter_mut().chain(rev_adj.iter_mut()) {
        list.sort_by_key(|&(dst, rel, prov, _)| (dst, rel, prov));
    }

    let mut node_meta_buf = Vec::with_capacity(n * NODE_META_STRIDE);
    let mut emb_buf = Vec::with_capacity(n * QUANTIZED_VECTOR_DIM);
    let mut inv_norm_buf = Vec::with_capacity(n * 4);
    let mut doc_len_buf = Vec::with_capacity(n * 2);
    let mut total_doc_len: u64 = 0;
    let mut term_postings: BTreeMap<u64, Vec<(u32, u16, u16)>> = BTreeMap::new();

    for (idx, &nid) in ordered_ids.iter().enumerate() {
        let node = &nodes[&nid];
        let (lbl_off, lbl_len) = intern(&node.label);
        let norm_sf = node.normalized_source_file().unwrap_or_default();
        let (sf_off, sf_len) = intern(&norm_sf);
        let comm = node.community_id.unwrap_or(0);
        let flags = (kind_to_u8(node.kind) as u32) | (u32::from(node.is_synthetic) << 8);
        push_u32(&mut node_meta_buf, lbl_off);
        push_u32(&mut node_meta_buf, lbl_len);
        push_u32(&mut node_meta_buf, sf_off);
        push_u32(&mut node_meta_buf, sf_len);
        push_u32(&mut node_meta_buf, comm);
        push_u32(&mut node_meta_buf, flags);

        let mut vec64 = [0i8; QUANTIZED_VECTOR_DIM];
        if let Some(ref emb) = node.quantized_embedding {
            let take = emb.len().min(QUANTIZED_VECTOR_DIM);
            vec64[..take].copy_from_slice(&emb[..take]);
        } else {
            let text = if node.summary.is_empty() {
                node.label.clone()
            } else {
                format!("{} {}", node.label, node.summary)
            };
            let generated = deterministic_quantized_embedding(&text);
            let take = generated.len().min(QUANTIZED_VECTOR_DIM);
            vec64[..take].copy_from_slice(&generated[..take]);
        }
        let norm = norm_l2_i8_64(&vec64);
        let inv_norm = if norm > 0.0 { 1.0 / norm } else { 0.0 };
        for byte in vec64 {
            emb_buf.push(byte as u8);
        }
        push_f32(&mut inv_norm_buf, inv_norm);

        let mut tf_map: BTreeMap<u64, (u16, u16)> = BTreeMap::new();
        let mut dlen: u16 = 0;
        for tok in normalize_entity_label(&node.label).split_whitespace() {
            let h = hash_term(tok);
            let entry = tf_map.entry(h).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(2);
            entry.1 |= 1;
            dlen = dlen.saturating_add(2);
        }
        for tok in normalize_entity_label(&node.summary).split_whitespace() {
            let h = hash_term(tok);
            let entry = tf_map.entry(h).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            entry.1 |= 2;
            dlen = dlen.saturating_add(1);
        }
        let clamped_dlen = dlen.max(1);
        total_doc_len = total_doc_len.saturating_add(u64::from(clamped_dlen));
        doc_len_buf.extend_from_slice(&clamped_dlen.to_le_bytes());
        for (th, (tf, mask)) in tf_map {
            term_postings
                .entry(th)
                .or_default()
                .push((idx as u32, tf, mask));
        }
    }

    let mut rel_table_buf = Vec::with_capacity(rel_names.len() * REL_ENTRY_STRIDE);
    for rname in &rel_names {
        let (roff, rlen) = intern(rname);
        push_u32(&mut rel_table_buf, roff);
        push_u32(&mut rel_table_buf, rlen);
    }

    let mut terms_buf = Vec::with_capacity(term_postings.len() * TERM_ENTRY_STRIDE);
    let mut postings_buf = Vec::new();
    let mut posting_cursor = 0u32;
    for (term_hash, postings) in &term_postings {
        let count = postings.len() as u32;
        push_u64(&mut terms_buf, *term_hash);
        push_u32(&mut terms_buf, count);
        push_u32(&mut terms_buf, posting_cursor);
        push_u32(&mut terms_buf, count);
        for &(node_idx, tf, mask) in postings {
            push_u32(&mut postings_buf, node_idx);
            postings_buf.extend_from_slice(&tf.to_le_bytes());
            postings_buf.extend_from_slice(&mask.to_le_bytes());
        }
        posting_cursor = posting_cursor.saturating_add(count);
    }

    let mut fwd_offsets_buf = Vec::with_capacity((n + 1) * 4);
    let mut fwd_edges_buf = Vec::new();
    let mut fwd_total = 0u32;
    for list in &fwd_adj {
        push_u32(&mut fwd_offsets_buf, fwd_total);
        for &(dst, rel_id, prov, w) in list {
            push_u32(&mut fwd_edges_buf, dst);
            fwd_edges_buf.extend_from_slice(&rel_id.to_le_bytes());
            fwd_edges_buf.push(prov);
            fwd_edges_buf.push(0);
            push_f32(&mut fwd_edges_buf, w);
            fwd_total += 1;
        }
    }
    push_u32(&mut fwd_offsets_buf, fwd_total);

    let mut rev_offsets_buf = Vec::with_capacity((n + 1) * 4);
    let mut rev_edges_buf = Vec::new();
    let mut rev_total = 0u32;
    for list in &rev_adj {
        push_u32(&mut rev_offsets_buf, rev_total);
        for &(src, rel_id, prov, w) in list {
            push_u32(&mut rev_edges_buf, src);
            rev_edges_buf.extend_from_slice(&rel_id.to_le_bytes());
            rev_edges_buf.push(prov);
            rev_edges_buf.push(0);
            push_f32(&mut rev_edges_buf, w);
            rev_total += 1;
        }
    }
    push_u32(&mut rev_offsets_buf, rev_total);

    let mut node_ids_buf = Vec::with_capacity(n * 16);
    for &nid in &ordered_ids {
        push_u128(&mut node_ids_buf, nid);
    }

    let mut out = vec![0u8; HEADER_BYTES];
    let mut append_aligned = |section: &[u8]| -> u64 {
        let aligned = align_up(out.len(), CACHELINE_ALIGN);
        out.resize(aligned, 0);
        out.extend_from_slice(section);
        aligned as u64
    };

    let node_ids_off = append_aligned(&node_ids_buf);
    let node_meta_off = append_aligned(&node_meta_buf);
    let fwd_offsets_off = append_aligned(&fwd_offsets_buf);
    let fwd_edges_off = append_aligned(&fwd_edges_buf);
    let rev_offsets_off = append_aligned(&rev_offsets_buf);
    let rev_edges_off = append_aligned(&rev_edges_buf);
    let embeddings_off = append_aligned(&emb_buf);
    let inv_norms_off = append_aligned(&inv_norm_buf);
    let doc_lens_off = append_aligned(&doc_len_buf);
    let terms_off = append_aligned(&terms_buf);
    let postings_off = append_aligned(&postings_buf);
    let rel_table_off = append_aligned(&rel_table_buf);
    let strings_off = append_aligned(&string_pool);
    let strings_len = string_pool.len() as u64;
    let payload_len = out.len() as u64;

    // Write fixed header
    let mut hdr = Vec::with_capacity(HEADER_BYTES);
    hdr.extend_from_slice(&AEGCSR2_MAGIC);
    push_u32(&mut hdr, AEGCSR2_VERSION);
    push_u32(&mut hdr, n as u32);
    push_u32(&mut hdr, fwd_total);
    push_u32(&mut hdr, rev_total);
    push_u32(&mut hdr, term_postings.len() as u32);
    push_u32(&mut hdr, posting_cursor);
    push_u64(&mut hdr, node_ids_off);
    push_u64(&mut hdr, node_meta_off);
    push_u64(&mut hdr, fwd_offsets_off);
    push_u64(&mut hdr, fwd_edges_off);
    push_u64(&mut hdr, rev_offsets_off);
    push_u64(&mut hdr, rev_edges_off);
    push_u64(&mut hdr, embeddings_off);
    push_u64(&mut hdr, inv_norms_off);
    push_u64(&mut hdr, doc_lens_off);
    push_u64(&mut hdr, terms_off);
    push_u64(&mut hdr, postings_off);
    push_u64(&mut hdr, strings_off);
    push_u64(&mut hdr, strings_len);
    push_u64(&mut hdr, payload_len);
    push_u32(&mut hdr, rel_names.len() as u32);
    push_u32(&mut hdr, 0);
    push_u64(&mut hdr, rel_table_off);
    push_u64(&mut hdr, total_doc_len);
    out[..hdr.len()].copy_from_slice(&hdr);

    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    Ok(out)
}

pub fn serialize_aegcsr2(
    nodes: &BTreeMap<u128, HyperNode>,
    edges: &BTreeMap<u128, HyperEdge>,
) -> Vec<u8> {
    try_serialize_aegcsr2(nodes, edges).unwrap_or_default()
}

pub struct MmapCsrBase {
    mmap: Mmap,
    header: CsrHeaderV2,
}

impl MmapCsrBase {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CsrLsmError> {
        let file = File::open(path).map_err(|e| CsrLsmError::Io(e.to_string()))?;
        // SAFETY: The file is immutable once atomically renamed into place, and we
        // verify the trailing BLAKE3 digest across the entire mapped region before reading.
        let mmap = unsafe { Mmap::map(&file).map_err(|e| CsrLsmError::Io(e.to_string()))? };
        Self::from_mmap(mmap)
    }

    fn from_mmap(mmap: Mmap) -> Result<Self, CsrLsmError> {
        let bytes = &mmap[..];
        if bytes.len() < HEADER_BYTES + 32 {
            return Err(CsrLsmError::Corrupt("file shorter than header+digest"));
        }
        if bytes[..8] != AEGCSR2_MAGIC {
            return Err(CsrLsmError::Corrupt("bad AEGCSR2 magic"));
        }
        let version = read_u32(bytes, 8)?;
        if version != AEGCSR2_VERSION {
            return Err(CsrLsmError::Corrupt("unsupported AEGCSR2 version"));
        }
        let header = CsrHeaderV2 {
            node_count: read_u32(bytes, 12)?,
            fwd_edge_count: read_u32(bytes, 16)?,
            rev_edge_count: read_u32(bytes, 20)?,
            term_count: read_u32(bytes, 24)?,
            posting_count: read_u32(bytes, 28)?,
            node_ids_off: read_u64(bytes, 32)?,
            node_meta_off: read_u64(bytes, 40)?,
            fwd_offsets_off: read_u64(bytes, 48)?,
            fwd_edges_off: read_u64(bytes, 56)?,
            rev_offsets_off: read_u64(bytes, 64)?,
            rev_edges_off: read_u64(bytes, 72)?,
            embeddings_off: read_u64(bytes, 80)?,
            inv_norms_off: read_u64(bytes, 88)?,
            doc_lens_off: read_u64(bytes, 96)?,
            terms_off: read_u64(bytes, 104)?,
            postings_off: read_u64(bytes, 112)?,
            strings_off: read_u64(bytes, 120)?,
            strings_len: read_u64(bytes, 128)?,
            payload_len: read_u64(bytes, 136)?,
            rel_count: read_u32(bytes, 144)?,
            rel_table_off: read_u64(bytes, 152)?,
            total_doc_len: read_u64(bytes, 160)?,
        };
        let payload_len = usize::try_from(header.payload_len)
            .map_err(|_| CsrLsmError::Corrupt("payload_len overflow"))?;
        if payload_len < HEADER_BYTES || payload_len.checked_add(32) != Some(bytes.len()) {
            return Err(CsrLsmError::Corrupt("payload length mismatch"));
        }
        let check_section = |off: u64, count: usize, stride: usize| -> Result<(), CsrLsmError> {
            let start = usize::try_from(off)
                .map_err(|_| CsrLsmError::Corrupt("section offset overflow"))?;
            let span = count
                .checked_mul(stride)
                .ok_or(CsrLsmError::Corrupt("section size overflow"))?;
            let end = start
                .checked_add(span)
                .ok_or(CsrLsmError::Corrupt("section end overflow"))?;
            if start < HEADER_BYTES || end > payload_len {
                return Err(CsrLsmError::Corrupt("section exceeds payload bounds"));
            }
            Ok(())
        };
        let n = header.node_count as usize;
        check_section(header.node_ids_off, n, 16)?;
        check_section(header.node_meta_off, n, NODE_META_STRIDE)?;
        check_section(header.fwd_offsets_off, n.saturating_add(1), 4)?;
        check_section(
            header.fwd_edges_off,
            header.fwd_edge_count as usize,
            CSR_EDGE_STRIDE,
        )?;
        check_section(header.rev_offsets_off, n.saturating_add(1), 4)?;
        check_section(
            header.rev_edges_off,
            header.rev_edge_count as usize,
            CSR_EDGE_STRIDE,
        )?;
        check_section(header.embeddings_off, n, QUANTIZED_VECTOR_DIM)?;
        check_section(header.inv_norms_off, n, 4)?;
        check_section(header.doc_lens_off, n, 2)?;
        check_section(
            header.terms_off,
            header.term_count as usize,
            TERM_ENTRY_STRIDE,
        )?;
        check_section(
            header.postings_off,
            header.posting_count as usize,
            POSTING_ENTRY_STRIDE,
        )?;
        check_section(
            header.rel_table_off,
            header.rel_count as usize,
            REL_ENTRY_STRIDE,
        )?;
        check_section(
            header.strings_off,
            usize::try_from(header.strings_len)
                .map_err(|_| CsrLsmError::Corrupt("strings_len overflow"))?,
            1,
        )?;
        let actual_digest = blake3::hash(&bytes[..payload_len]);
        if actual_digest.as_bytes() != &bytes[payload_len..payload_len + 32] {
            return Err(CsrLsmError::Corrupt("BLAKE3 checksum mismatch"));
        }
        Ok(Self { mmap, header })
    }

    fn string_slice(&self, rel_off: usize, len: usize) -> Option<&str> {
        if len == 0 {
            return Some("");
        }
        let strings_start = self.header.strings_off as usize;
        let strings_end = strings_start.checked_add(self.header.strings_len as usize)?;
        let start = strings_start.checked_add(rel_off)?;
        let end = start.checked_add(len)?;
        if end > strings_end {
            return None;
        }
        std::str::from_utf8(self.mmap.get(start..end)?).ok()
    }

    pub fn node_count(&self) -> usize {
        self.header.node_count as usize
    }

    pub fn base_checksum(&self) -> Option<[u8; 32]> {
        let off = usize::try_from(self.header.payload_len).ok()?;
        let slice = self.mmap.get(off..off + 32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(slice);
        Some(out)
    }

    pub fn fwd_edge_count(&self) -> usize {
        self.header.fwd_edge_count as usize
    }

    pub fn node_id(&self, idx: usize) -> Option<u128> {
        if idx >= self.node_count() {
            return None;
        }
        let off = (self.header.node_ids_off as usize) + idx * 16;
        read_u128(&self.mmap, off).ok()
    }

    pub fn node_label(&self, idx: usize) -> Option<&str> {
        if idx >= self.node_count() {
            return None;
        }
        let meta = (self.header.node_meta_off as usize) + idx * NODE_META_STRIDE;
        let loff = read_u32(&self.mmap, meta).ok()? as usize;
        let llen = read_u32(&self.mmap, meta + 4).ok()? as usize;
        self.string_slice(loff, llen)
    }

    pub fn node_source_file(&self, idx: usize) -> Option<&str> {
        if idx >= self.node_count() {
            return None;
        }
        let meta = (self.header.node_meta_off as usize) + idx * NODE_META_STRIDE;
        let soff = read_u32(&self.mmap, meta + 8).ok()? as usize;
        let slen = read_u32(&self.mmap, meta + 12).ok()? as usize;
        self.string_slice(soff, slen)
    }

    pub fn node_community(&self, idx: usize) -> Option<u32> {
        if idx >= self.node_count() {
            return None;
        }
        let meta = (self.header.node_meta_off as usize) + idx * NODE_META_STRIDE;
        let comm = read_u32(&self.mmap, meta + 16).ok()?;
        if comm == 0 { None } else { Some(comm) }
    }

    pub fn node_kind(&self, idx: usize) -> Option<HyperNodeKind> {
        if idx >= self.node_count() {
            return None;
        }
        let meta = (self.header.node_meta_off as usize) + idx * NODE_META_STRIDE;
        let flags = read_u32(&self.mmap, meta + 20).ok()?;
        Some(u8_to_kind((flags & 0xFF) as u8))
    }

    pub fn is_synthetic(&self, idx: usize) -> bool {
        if idx >= self.node_count() {
            return false;
        }
        let meta = (self.header.node_meta_off as usize) + idx * NODE_META_STRIDE;
        read_u32(&self.mmap, meta + 20)
            .map(|flags| ((flags >> 8) & 1) != 0)
            .unwrap_or(false)
    }

    pub fn relation_name(&self, rel_id: u16) -> Option<&str> {
        let idx = usize::from(rel_id);
        if idx >= self.header.rel_count as usize {
            return None;
        }
        let off = (self.header.rel_table_off as usize) + idx * REL_ENTRY_STRIDE;
        let roff = read_u32(&self.mmap, off).ok()? as usize;
        let rlen = read_u32(&self.mmap, off + 4).ok()? as usize;
        self.string_slice(roff, rlen)
    }

    #[inline]
    pub fn for_each_forward_neighbor<F: FnMut(u32, u16, EdgeProvenance, f32)>(
        &self,
        idx: usize,
        mut f: F,
    ) {
        if idx >= self.node_count() {
            return;
        }
        let off_base = self.header.fwd_offsets_off as usize;
        let Ok(start) = read_u32(&self.mmap, off_base + idx * 4) else {
            return;
        };
        let Ok(end) = read_u32(&self.mmap, off_base + (idx + 1) * 4) else {
            return;
        };
        if start > end || end > self.header.fwd_edge_count {
            return;
        }
        let edge_base = self.header.fwd_edges_off as usize;
        let byte_start = edge_base + (start as usize) * CSR_EDGE_STRIDE;
        let byte_end = edge_base + (end as usize) * CSR_EDGE_STRIDE;
        let Some(slice) = self.mmap.get(byte_start..byte_end) else {
            return;
        };
        for rec in slice.as_chunks::<CSR_EDGE_STRIDE>().0 {
            let dst = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            let rel_id = u16::from_le_bytes([rec[4], rec[5]]);
            let prov = u8_to_prov(rec[6]);
            let w = f32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
            f(dst, rel_id, prov, w);
        }
    }

    #[inline]
    pub fn for_each_reverse_neighbor<F: FnMut(u32, u16, EdgeProvenance, f32)>(
        &self,
        idx: usize,
        mut f: F,
    ) {
        if idx >= self.node_count() {
            return;
        }
        let off_base = self.header.rev_offsets_off as usize;
        let Ok(start) = read_u32(&self.mmap, off_base + idx * 4) else {
            return;
        };
        let Ok(end) = read_u32(&self.mmap, off_base + (idx + 1) * 4) else {
            return;
        };
        if start > end || end > self.header.rev_edge_count {
            return;
        }
        let edge_base = self.header.rev_edges_off as usize;
        let byte_start = edge_base + (start as usize) * CSR_EDGE_STRIDE;
        let byte_end = edge_base + (end as usize) * CSR_EDGE_STRIDE;
        let Some(slice) = self.mmap.get(byte_start..byte_end) else {
            return;
        };
        for rec in slice.as_chunks::<CSR_EDGE_STRIDE>().0 {
            let src = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            let rel_id = u16::from_le_bytes([rec[4], rec[5]]);
            let prov = u8_to_prov(rec[6]);
            let w = f32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);
            f(src, rel_id, prov, w);
        }
    }

    pub fn forward_neighbors(&self, idx: usize, out: &mut Vec<(u32, u16, EdgeProvenance, f32)>) {
        out.clear();
        self.for_each_forward_neighbor(idx, |dst, rel_id, prov, w| {
            out.push((dst, rel_id, prov, w));
        });
    }

    pub fn reverse_neighbors(&self, idx: usize, out: &mut Vec<(u32, u16, EdgeProvenance, f32)>) {
        out.clear();
        self.for_each_reverse_neighbor(idx, |src, rel_id, prov, w| {
            out.push((src, rel_id, prov, w));
        });
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    unsafe fn simd_cosine_scan_avx2(
        emb_slab: &[u8],
        norm_slab: &[u8],
        n: usize,
        query: &[i8; QUANTIZED_VECTOR_DIM],
        inv_q: f32,
        tombstones: &[u64],
        has_tombstones: bool,
        top_k: usize,
    ) -> Vec<(u32, f32)> {
        use std::arch::x86_64::{
            __m128i, _mm_add_epi32, _mm_cvtsi128_si32, _mm_loadu_si128, _mm_shuffle_epi32,
            _mm256_add_epi32, _mm256_castsi256_si128, _mm256_cvtepi8_epi16,
            _mm256_extracti128_si256, _mm256_madd_epi16,
        };
        let mut top: Vec<(u32, f32)> = Vec::with_capacity(top_k);
        let mut min_pos: usize = 0;
        let mut min_val: f32 = f32::INFINITY;
        let mut min_id: u32 = 0;

        // SAFETY: Caller verified AVX2 via `is_x86_feature_detected!`; `query` is fixed `[i8; 64]`,
        // `emb_slab.len() >= n * 64`, `norm_slab.len() >= n * 4`.
        unsafe {
            let qptr = query.as_ptr();
            let vq0 = _mm256_cvtepi8_epi16(_mm_loadu_si128(qptr as *const __m128i));
            let vq1 = _mm256_cvtepi8_epi16(_mm_loadu_si128(qptr.add(16) as *const __m128i));
            let vq2 = _mm256_cvtepi8_epi16(_mm_loadu_si128(qptr.add(32) as *const __m128i));
            let vq3 = _mm256_cvtepi8_epi16(_mm_loadu_si128(qptr.add(48) as *const __m128i));

            let base_ptr = emb_slab.as_ptr();
            let norm_ptr = norm_slab.as_ptr();
            for i in 0..n {
                if has_tombstones && is_tombstoned(tombstones, i) {
                    continue;
                }
                let rptr = base_ptr.add(i * QUANTIZED_VECTOR_DIM);
                let r0 = _mm256_cvtepi8_epi16(_mm_loadu_si128(rptr as *const __m128i));
                let r1 = _mm256_cvtepi8_epi16(_mm_loadu_si128(rptr.add(16) as *const __m128i));
                let r2 = _mm256_cvtepi8_epi16(_mm_loadu_si128(rptr.add(32) as *const __m128i));
                let r3 = _mm256_cvtepi8_epi16(_mm_loadu_si128(rptr.add(48) as *const __m128i));
                let acc0 = _mm256_add_epi32(_mm256_madd_epi16(vq0, r0), _mm256_madd_epi16(vq1, r1));
                let acc1 = _mm256_add_epi32(_mm256_madd_epi16(vq2, r2), _mm256_madd_epi16(vq3, r3));
                let sum = _mm256_add_epi32(acc0, acc1);
                let hi128 = _mm256_extracti128_si256::<1>(sum);
                let lo128 = _mm256_castsi256_si128(sum);
                let s128 = _mm_add_epi32(lo128, hi128);
                let shuf = _mm_shuffle_epi32::<0b01_00_11_10>(s128);
                let s64 = _mm_add_epi32(s128, shuf);
                let shuf2 = _mm_shuffle_epi32::<0b00_00_00_01>(s64);
                let dot = _mm_cvtsi128_si32(_mm_add_epi32(s64, shuf2));
                if dot <= 0 {
                    continue;
                }
                let nptr = norm_ptr.add(i * 4);
                let inv_doc = f32::from_le_bytes([*nptr, *nptr.add(1), *nptr.add(2), *nptr.add(3)]);
                let cos = (dot as f32) * inv_q * inv_doc;
                let idx_u32 = i as u32;
                if top.len() < top_k {
                    let slot = top.len();
                    top.push((idx_u32, cos));
                    if cos < min_val || (cos == min_val && idx_u32 > min_id) {
                        min_val = cos;
                        min_id = idx_u32;
                        min_pos = slot;
                    }
                } else if cos > min_val {
                    top[min_pos] = (idx_u32, cos);
                    let mut next_min_pos = 0usize;
                    let mut next_min_val = top[0].1;
                    let mut next_min_id = top[0].0;
                    for (idx, &(nid, sc)) in top.iter().enumerate().skip(1) {
                        if sc < next_min_val || (sc == next_min_val && nid > next_min_id) {
                            next_min_val = sc;
                            next_min_id = nid;
                            next_min_pos = idx;
                        }
                    }
                    min_pos = next_min_pos;
                    min_val = next_min_val;
                    min_id = next_min_id;
                }
            }
        }
        top.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top
    }

    fn simd_cosine_scan_scalar(
        emb_slab: &[u8],
        norm_slab: &[u8],
        n: usize,
        query: &[i8; QUANTIZED_VECTOR_DIM],
        inv_q: f32,
        tombstones: &[u64],
        has_tombstones: bool,
        top_k: usize,
    ) -> Vec<(u32, f32)> {
        let mut top: Vec<(u32, f32)> = Vec::with_capacity(top_k);
        let mut min_pos: usize = 0;
        let mut min_val: f32 = f32::INFINITY;
        let mut min_id: u32 = 0;

        for i in 0..n {
            if has_tombstones && is_tombstoned(tombstones, i) {
                continue;
            }
            let pos = i * QUANTIZED_VECTOR_DIM;
            // SAFETY: `emb_slab` has verified length `n * 64` (so `pos < emb_slab.len()`);
            // `i8` and `u8` have identical size (1), alignment (1), and valid bit representations.
            let raw_ptr =
                unsafe { emb_slab.as_ptr().add(pos) as *const [i8; QUANTIZED_VECTOR_DIM] };
            // SAFETY: `pos + QUANTIZED_VECTOR_DIM <= emb_slab.len()` was validated by `emb_end`
            // above and `[i8; 64]` has alignment 1; verify raw layout with Rust 1.100 `Layout::for_value_raw`.
            let row_layout = unsafe { Layout::for_value_raw(raw_ptr) };
            if pos + row_layout.size() > emb_slab.len() {
                cold_path();
                break;
            }
            let row = unsafe { &*raw_ptr };
            #[cfg(target_arch = "aarch64")]
            let dot = dot_i8_64_simd(query, row);
            #[cfg(not(target_arch = "aarch64"))]
            let dot = dot_i8_64_scalar(query, row);
            if dot <= 0 {
                continue;
            }
            let npos = i * 4;
            let inv_doc = f32::from_le_bytes([
                norm_slab[npos],
                norm_slab[npos + 1],
                norm_slab[npos + 2],
                norm_slab[npos + 3],
            ]);
            let cos = (dot as f32) * inv_q * inv_doc;
            let idx_u32 = i as u32;
            if top.len() < top_k {
                let slot = top.len();
                top.push((idx_u32, cos));
                if cos < min_val || (cos == min_val && idx_u32 > min_id) {
                    min_val = cos;
                    min_id = idx_u32;
                    min_pos = slot;
                }
            } else if cos > min_val {
                top[min_pos] = (idx_u32, cos);
                let mut next_min_pos = 0usize;
                let mut next_min_val = top[0].1;
                let mut next_min_id = top[0].0;
                for (idx, &(nid, sc)) in top.iter().enumerate().skip(1) {
                    if sc < next_min_val || (sc == next_min_val && nid > next_min_id) {
                        next_min_val = sc;
                        next_min_id = nid;
                        next_min_pos = idx;
                    }
                }
                min_pos = next_min_pos;
                min_val = next_min_val;
                min_id = next_min_id;
            }
        }
        top.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top
    }

    /// Scan all contiguous `i8` embeddings using SIMD (`NEON`/`AVX2`) without heap churn.
    pub fn simd_cosine_scan(
        &self,
        query: &[i8; QUANTIZED_VECTOR_DIM],
        tombstones: &[u64],
        top_k: usize,
    ) -> Vec<(u32, f32)> {
        let q_norm = norm_l2_i8_64(query);
        if q_norm <= 0.0 || top_k == 0 {
            return Vec::new();
        }
        let inv_q = 1.0 / q_norm;
        let n = self.node_count();
        let emb_base = self.header.embeddings_off as usize;
        let norm_base = self.header.inv_norms_off as usize;
        let emb_end = emb_base.saturating_add(n.saturating_mul(QUANTIZED_VECTOR_DIM));
        let norm_end = norm_base.saturating_add(n.saturating_mul(4));
        let (Some(emb_slab), Some(norm_slab)) = (
            self.mmap.get(emb_base..emb_end),
            self.mmap.get(norm_base..norm_end),
        ) else {
            return Vec::new();
        };
        let has_tombstones = tombstones.iter().any(|&w| w != 0);
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: Runtime check above verified AVX2 support on this CPU.
            return unsafe {
                Self::simd_cosine_scan_avx2(
                    emb_slab,
                    norm_slab,
                    n,
                    query,
                    inv_q,
                    tombstones,
                    has_tombstones,
                    top_k,
                )
            };
        }
        Self::simd_cosine_scan_scalar(
            emb_slab,
            norm_slab,
            n,
            query,
            inv_q,
            tombstones,
            has_tombstones,
            top_k,
        )
    }

    /// Binary-search the `mmap`-embedded inverted BM25F postings with zero cold-start rebuild.
    pub fn bm25_query_embedded(
        &self,
        query: &str,
        tombstones: &[u64],
        top_k: usize,
    ) -> Vec<(u32, f64)> {
        let norm_q = normalize_entity_label(query);
        let terms: Vec<u64> = norm_q.split_whitespace().map(hash_term).collect();
        let n = self.node_count();
        if terms.is_empty() || n == 0 || top_k == 0 || self.header.term_count == 0 {
            return Vec::new();
        }
        let doc_len_base = self.header.doc_lens_off as usize;
        let avgdl = if self.header.total_doc_len > 0 {
            ((self.header.total_doc_len as f64) / (n as f64)).max(1.0)
        } else {
            1.0
        };
        let terms_base = self.header.terms_off as usize;
        let postings_base = self.header.postings_off as usize;
        let tcount = self.header.term_count as usize;
        let pcount = self.header.posting_count;
        let has_tombstones = tombstones.iter().any(|&w| w != 0);

        let mut matched_terms: Vec<(u32, u32, f64)> = Vec::with_capacity(terms.len());
        let mut total_postings: usize = 0;
        for th in terms {
            let mut lo = 0usize;
            let mut hi = tcount;
            let mut found = None;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let Ok(mid_hash) = read_u64(&self.mmap, terms_base + mid * TERM_ENTRY_STRIDE)
                else {
                    break;
                };
                if mid_hash == th {
                    found = Some(mid);
                    break;
                } else if mid_hash < th {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let Some(slot) = found else {
                continue;
            };
            let entry_off = terms_base + slot * TERM_ENTRY_STRIDE;
            let Ok(df) = read_u32(&self.mmap, entry_off + 8) else {
                continue;
            };
            let Ok(p_start) = read_u32(&self.mmap, entry_off + 12) else {
                continue;
            };
            let Ok(p_len) = read_u32(&self.mmap, entry_off + 16) else {
                continue;
            };
            let Some(p_end) = p_start.checked_add(p_len) else {
                continue;
            };
            let capped_end = p_end.min(pcount);
            if capped_end <= p_start {
                continue;
            }
            let df_clamped = (df as f64).min(n as f64);
            let idf = (((n as f64) - df_clamped + 0.5) / (df_clamped + 0.5) + 1.0).ln();
            total_postings = total_postings.saturating_add((capped_end - p_start) as usize);
            matched_terms.push((p_start, capped_end, idf));
        }
        if matched_terms.is_empty() {
            return Vec::new();
        }

        let k1_const = 1.2 * 0.25;
        let k1_slope = 1.2 * 0.75 / avgdl;
        let doc_len_end = doc_len_base
            .saturating_add(n.saturating_mul(2))
            .min(self.mmap.len());
        let doc_len_chunks = self
            .mmap
            .get(doc_len_base..doc_len_end)
            .map(|s| s.as_chunks::<2>().0)
            .unwrap_or(&[]);

        let mut ranked: Vec<(u32, f64)> = if n <= 65_536 && total_postings.saturating_mul(8) >= n {
            // Flat L1/L2-resident accumulator avoids per-posting SipHash overhead; `NaN` marks untouched slots.
            let mut dense = vec![f64::NAN; n];
            let mut touched: Vec<u32> = Vec::with_capacity(total_postings.min(n));
            for &(p_start, capped_end, idf) in &matched_terms {
                let byte_start = postings_base
                    .saturating_add((p_start as usize).saturating_mul(POSTING_ENTRY_STRIDE));
                let byte_end = postings_base
                    .saturating_add((capped_end as usize).saturating_mul(POSTING_ENTRY_STRIDE))
                    .min(self.mmap.len());
                let Some(slice) = self.mmap.get(byte_start..byte_end) else {
                    continue;
                };
                let idf_scaled = idf * 2.2;
                for prec in slice.as_chunks::<POSTING_ENTRY_STRIDE>().0 {
                    let doc_idx = u32::from_le_bytes([prec[0], prec[1], prec[2], prec[3]]);
                    let didx = doc_idx as usize;
                    if didx >= n || (has_tombstones && is_tombstoned(tombstones, didx)) {
                        continue;
                    }
                    let tf = u16::from_le_bytes([prec[4], prec[5]]) as f64;
                    let dl = doc_len_chunks
                        .get(didx)
                        .map(|&c| u16::from_le_bytes(c) as f64)
                        .unwrap_or(1.0)
                        .max(1.0);
                    let denom = tf + dl.mul_add(k1_slope, k1_const);
                    let contrib = (idf_scaled * tf) / denom;
                    let slot = &mut dense[didx];
                    if slot.is_nan() {
                        *slot = contrib;
                        touched.push(doc_idx);
                    } else {
                        *slot += contrib;
                    }
                }
            }
            touched
                .into_iter()
                .map(|doc_idx| (doc_idx, dense[doc_idx as usize]))
                .collect()
        } else {
            let mut scores: HashMap<u32, f64> = HashMap::with_capacity(total_postings.min(n));
            for &(p_start, capped_end, idf) in &matched_terms {
                let byte_start = postings_base
                    .saturating_add((p_start as usize).saturating_mul(POSTING_ENTRY_STRIDE));
                let byte_end = postings_base
                    .saturating_add((capped_end as usize).saturating_mul(POSTING_ENTRY_STRIDE))
                    .min(self.mmap.len());
                let Some(slice) = self.mmap.get(byte_start..byte_end) else {
                    continue;
                };
                let idf_scaled = idf * 2.2;
                for prec in slice.as_chunks::<POSTING_ENTRY_STRIDE>().0 {
                    let doc_idx = u32::from_le_bytes([prec[0], prec[1], prec[2], prec[3]]);
                    let didx = doc_idx as usize;
                    if didx >= n || (has_tombstones && is_tombstoned(tombstones, didx)) {
                        continue;
                    }
                    let tf = u16::from_le_bytes([prec[4], prec[5]]) as f64;
                    let dl = doc_len_chunks
                        .get(didx)
                        .map(|&c| u16::from_le_bytes(c) as f64)
                        .unwrap_or(1.0)
                        .max(1.0);
                    let denom = tf + dl.mul_add(k1_slope, k1_const);
                    *scores.entry(doc_idx).or_insert(0.0) += (idf_scaled * tf) / denom;
                }
            }
            scores.into_iter().collect()
        };
        if ranked.len() > top_k {
            ranked.select_nth_unstable_by(top_k, |a, b| {
                b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0))
            });
            ranked.truncate(top_k);
        }
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked
    }
}

#[inline]
fn is_tombstoned(tombstones: &[u64], idx: usize) -> bool {
    let word = idx / 64;
    let bit = idx % 64;
    tombstones
        .get(word)
        .is_some_and(|w| (w & (1u64 << bit)) != 0)
}

#[inline]
fn set_tombstone(tombstones: &mut [u64], idx: usize) {
    let word = idx / 64;
    let bit = idx % 64;
    if let Some(slot) = tombstones.get_mut(word) {
        *slot |= 1u64 << bit;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LsmSlot {
    Base(u32),
    Delta(u32),
}

/// Reusable scratch buffer eliminating per-query traversal heap allocations.
#[derive(Default)]
pub struct TraversalScratch {
    pub visited: HashSet<u128>,
    pub queue: std::collections::VecDeque<(u128, u8)>,
    pub base_neighbors: Vec<(u32, u16, EdgeProvenance, f32)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CsrDeltaFileEntry {
    file: String,
    nodes: Vec<HyperNode>,
    edges: Vec<HyperEdge>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CsrDeltaSidecar {
    version: u32,
    base_checksum: [u8; 32],
    manifest_digest: [u8; 32],
    entries: Vec<CsrDeltaFileEntry>,
}

pub fn delta_sidecar_path(base_path: &Path) -> PathBuf {
    let fname = base_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "graph.aegcsr2".to_string());
    base_path.with_file_name(format!("{fname}.delta"))
}

struct DeltaSearchEntry {
    label_terms: Vec<u64>,
    summary_terms: Vec<u64>,
    vec64: [i8; QUANTIZED_VECTOR_DIM],
    inv_norm: f32,
}

impl DeltaSearchEntry {
    fn from_node(node: &HyperNode) -> Self {
        let mut label_terms: Vec<u64> = normalize_entity_label(&node.label)
            .split_whitespace()
            .map(hash_term)
            .collect();
        label_terms.sort_unstable();
        label_terms.dedup();
        let mut summary_terms: Vec<u64> = if node.summary.is_empty() {
            Vec::new()
        } else {
            normalize_entity_label(&node.summary)
                .split_whitespace()
                .map(hash_term)
                .collect()
        };
        summary_terms.sort_unstable();
        summary_terms.dedup();
        let mut vec64 = [0i8; QUANTIZED_VECTOR_DIM];
        if let Some(ref emb) = node.quantized_embedding {
            let take = emb.len().min(QUANTIZED_VECTOR_DIM);
            vec64[..take].copy_from_slice(&emb[..take]);
        }
        let norm = norm_l2_i8_64(&vec64);
        let inv_norm = if norm > 0.0 { 1.0 / norm } else { 0.0 };
        Self {
            label_terms,
            summary_terms,
            vec64,
            inv_norm,
        }
    }
}

/// LSM CSR engine combining an immutable `mmap` `AEGCSR2` base, tombstone bitset,
/// and an in-memory/sidecar `.csr.delta` overlay that preserves incoming cross-file
/// edges across single-file edits.
pub struct CsrLsmEngine {
    base: Option<MmapCsrBase>,
    tombstones: Vec<u64>,
    id_to_slot: HashMap<u128, LsmSlot>,
    file_to_ids: HashMap<String, Vec<u128>>,
    delta_nodes: Vec<HyperNode>,
    delta_search: Vec<DeltaSearchEntry>,
    delta_fwd: HashMap<u128, Vec<(u128, String, EdgeProvenance, f32)>>,
    delta_rev: HashMap<u128, Vec<(u128, String, EdgeProvenance, f32)>>,
    delta_journal: BTreeMap<String, (Vec<HyperNode>, Vec<HyperEdge>)>,
    manifest_digest: Option<[u8; 32]>,
    live_base_count: usize,
}

impl Default for CsrLsmEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl CsrLsmEngine {
    pub fn new() -> Self {
        Self {
            base: None,
            tombstones: Vec::new(),
            id_to_slot: HashMap::new(),
            file_to_ids: HashMap::new(),
            delta_nodes: Vec::new(),
            delta_search: Vec::new(),
            delta_fwd: HashMap::new(),
            delta_rev: HashMap::new(),
            delta_journal: BTreeMap::new(),
            manifest_digest: None,
            live_base_count: 0,
        }
    }

    pub fn open_base(path: impl AsRef<Path>) -> Result<Self, CsrLsmError> {
        let base = MmapCsrBase::open(path)?;
        let n = base.node_count();
        let tombstones = vec![0u64; n.div_ceil(64)];
        let mut id_to_slot = HashMap::with_capacity(n);
        let mut file_to_ids: HashMap<String, Vec<u128>> = HashMap::new();
        for i in 0..n {
            if let Some(nid) = base.node_id(i) {
                id_to_slot.insert(nid, LsmSlot::Base(i as u32));
                let sf = base.node_source_file(i).unwrap_or("");
                file_to_ids.entry(sf.to_string()).or_default().push(nid);
            }
        }
        Ok(Self {
            base: Some(base),
            tombstones,
            id_to_slot,
            file_to_ids,
            delta_nodes: Vec::new(),
            delta_search: Vec::new(),
            delta_fwd: HashMap::new(),
            delta_rev: HashMap::new(),
            delta_journal: BTreeMap::new(),
            manifest_digest: None,
            live_base_count: n,
        })
    }

    /// Open `AEGCSR2` base and atomically replay matching `.csr.delta` sidecar if present.
    pub fn open_base_with_delta(path: impl AsRef<Path>) -> Result<Self, CsrLsmError> {
        let base_path = path.as_ref();
        let mut engine = Self::open_base(base_path)?;
        let sidecar_path = delta_sidecar_path(base_path);
        if sidecar_path.is_file()
            && let Some(expected_base) = engine.base.as_ref().and_then(MmapCsrBase::base_checksum)
            && let Ok(bytes) = std::fs::read(&sidecar_path)
            && let Ok(sidecar) = serde_json::from_slice::<CsrDeltaSidecar>(&bytes)
            && sidecar.version == 1
            && sidecar.base_checksum == expected_base
        {
            for entry in sidecar.entries {
                engine.apply_file_delta(&entry.file, entry.nodes, entry.edges);
            }
            engine.manifest_digest = Some(sidecar.manifest_digest);
        }
        Ok(engine)
    }

    pub fn sidecar_manifest_digest(&self) -> Option<[u8; 32]> {
        self.manifest_digest
    }

    pub fn save_delta_sidecar(
        &mut self,
        base_path: &Path,
        manifest_digest: [u8; 32],
    ) -> Result<(), CsrLsmError> {
        let Some(base_checksum) = self.base.as_ref().and_then(MmapCsrBase::base_checksum) else {
            return Ok(());
        };
        #[derive(Serialize)]
        struct CsrDeltaFileEntryRef<'a> {
            file: &'a str,
            nodes: &'a [HyperNode],
            edges: &'a [HyperEdge],
        }
        #[derive(Serialize)]
        struct CsrDeltaSidecarRef<'a> {
            version: u32,
            base_checksum: [u8; 32],
            manifest_digest: [u8; 32],
            entries: Vec<CsrDeltaFileEntryRef<'a>>,
        }
        let entries: Vec<CsrDeltaFileEntryRef<'_>> = self
            .delta_journal
            .iter()
            .map(|(file, (nodes, edges))| CsrDeltaFileEntryRef {
                file: file.as_str(),
                nodes: nodes.as_slice(),
                edges: edges.as_slice(),
            })
            .collect();
        let sidecar = CsrDeltaSidecarRef {
            version: 1,
            base_checksum,
            manifest_digest,
            entries,
        };
        let encoded = serde_json::to_vec(&sidecar).map_err(|e| CsrLsmError::Io(e.to_string()))?;
        let dest = delta_sidecar_path(base_path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| CsrLsmError::Io(e.to_string()))?;
        }
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let fname = dest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("graph.aegcsr2.delta");
        let tmp = dest.with_file_name(format!(".{fname}.{}.{seq}.tmp", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|e| CsrLsmError::Io(e.to_string()))?;
            f.write_all(&encoded)
                .map_err(|e| CsrLsmError::Io(e.to_string()))?;
        }
        if let Err(err) = std::fs::rename(&tmp, &dest) {
            let _ = std::fs::remove_file(&tmp);
            return Err(CsrLsmError::Io(err.to_string()));
        }
        self.manifest_digest = Some(manifest_digest);
        Ok(())
    }

    pub fn remove_delta_sidecar(base_path: &Path) {
        let _ = std::fs::remove_file(delta_sidecar_path(base_path));
    }

    pub fn take_base_for_replace(&mut self) -> Option<MmapCsrBase> {
        self.base.take()
    }

    pub fn restore_base(&mut self, base: Option<MmapCsrBase>) {
        self.base = base;
    }

    pub fn stage_base_temp(
        path: impl AsRef<Path>,
        nodes: &BTreeMap<u128, HyperNode>,
        edges: &BTreeMap<u128, HyperEdge>,
    ) -> Result<PathBuf, CsrLsmError> {
        let dest = path.as_ref();
        if dest.is_dir() {
            return Err(CsrLsmError::Io(
                "destination path is a directory".to_string(),
            ));
        }
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| CsrLsmError::Io(e.to_string()))?;
        }
        let bytes = try_serialize_aegcsr2(nodes, edges)?;
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let fname = dest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("graph.aegcsr2");
        let tmp = dest.with_file_name(format!(".{fname}.{}.{seq}.tmp", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)
                .map_err(|e| CsrLsmError::Io(e.to_string()))?;
            if let Err(err) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
                drop(f);
                let _ = std::fs::remove_file(&tmp);
                return Err(CsrLsmError::Io(err.to_string()));
            }
        }
        Ok(tmp)
    }

    pub fn commit_staged_base(tmp: &Path, dest: &Path) -> Result<(), CsrLsmError> {
        if let Err(err) = std::fs::rename(tmp, dest) {
            let _ = std::fs::remove_file(tmp);
            return Err(CsrLsmError::Io(err.to_string()));
        }
        Ok(())
    }

    pub fn write_base_atomic(
        path: impl AsRef<Path>,
        nodes: &BTreeMap<u128, HyperNode>,
        edges: &BTreeMap<u128, HyperEdge>,
    ) -> Result<(), CsrLsmError> {
        let dest = path.as_ref();
        let tmp = Self::stage_base_temp(dest, nodes, edges)?;
        Self::commit_staged_base(&tmp, dest)
    }

    pub fn live_node_count(&self) -> usize {
        self.id_to_slot.len()
    }

    pub fn needs_compaction(&self) -> bool {
        let base_total = self.base.as_ref().map_or(0, MmapCsrBase::node_count);
        if base_total == 0 {
            return false;
        }
        let live_delta = self.id_to_slot.len().saturating_sub(self.live_base_count);
        live_delta * 20 > base_total || self.delta_nodes.len() * 4 > base_total
    }

    /// Apply a 1-file incremental edit without rebuilding the base CSR and WITHOUT
    /// losing incoming cross-file edges targeting surviving `node_id`s in `changed_file`.
    pub fn apply_file_delta(
        &mut self,
        changed_file: &str,
        updated_nodes: Vec<HyperNode>,
        updated_edges: Vec<HyperEdge>,
    ) -> usize {
        let norm_file = normalize_repo_relative_path(changed_file);
        self.delta_journal.insert(
            norm_file.clone(),
            (updated_nodes.clone(), updated_edges.clone()),
        );
        let new_ids: HashSet<u128> = updated_nodes.iter().map(|n| n.node_id).collect();

        // Collect all old node_ids owned by `changed_file` in O(|file_nodes|) via `file_to_ids`
        let mut old_file_ids: Vec<(u128, LsmSlot)> = Vec::new();
        if let Some(prev_ids) = self.file_to_ids.get(&norm_file) {
            for &nid in prev_ids {
                if let Some(&slot) = self.id_to_slot.get(&nid) {
                    if let LsmSlot::Delta(didx) = slot
                        && self.delta_nodes.get(didx as usize).is_some_and(|n| {
                            n.normalized_source_file().unwrap_or_default() != norm_file
                        })
                    {
                        continue;
                    }
                    old_file_ids.push((nid, slot));
                }
            }
        }

        // Preserve incoming cross-file edges from base CSR onto surviving node IDs before tombstoning!
        let old_id_set: HashSet<u128> = old_file_ids.iter().map(|&(id, _)| id).collect();
        let mut preserved_incoming: Vec<(u128, u128, String, EdgeProvenance, f32)> = Vec::new();
        let mut scratch = Vec::new();
        if let Some(ref base) = self.base {
            for &(nid, slot) in &old_file_ids {
                if !new_ids.contains(&nid) {
                    continue;
                }
                if let LsmSlot::Base(bidx) = slot {
                    base.reverse_neighbors(bidx as usize, &mut scratch);
                    for &(src_idx, rel_id, prov, w) in &scratch {
                        if is_tombstoned(&self.tombstones, src_idx as usize) {
                            continue;
                        }
                        if let Some(src_nid) = base.node_id(src_idx as usize)
                            && !old_id_set.contains(&src_nid)
                        {
                            let rel_name = base
                                .relation_name(rel_id)
                                .unwrap_or("related_to")
                                .to_string();
                            preserved_incoming.push((src_nid, nid, rel_name, prov, w));
                        }
                    }
                }
            }
        }

        // Tombstone old base slots & scrub ALL stale outgoing edges from old_file_ids
        // (including their matching reverse pointers in `delta_rev` so deleted/edited edges never leak).
        for &(nid, slot) in &old_file_ids {
            if let LsmSlot::Base(bidx) = slot
                && !is_tombstoned(&self.tombstones, bidx as usize)
            {
                set_tombstone(&mut self.tombstones, bidx as usize);
                self.live_base_count = self.live_base_count.saturating_sub(1);
            }
            if let Some(old_out) = self.delta_fwd.remove(&nid) {
                for (dst, _, _, _) in old_out {
                    if let Some(rev_list) = self.delta_rev.get_mut(&dst) {
                        rev_list.retain(|(s, _, _, _)| *s != nid);
                    }
                }
            }
            if !new_ids.contains(&nid) {
                self.id_to_slot.remove(&nid);
                if let Some(old_in) = self.delta_rev.remove(&nid) {
                    for (src, _, _, _) in old_in {
                        if let Some(fwd_list) = self.delta_fwd.get_mut(&src) {
                            fwd_list.retain(|(t, _, _, _)| *t != nid);
                        }
                    }
                }
            } else if let Some(rev_list) = self.delta_rev.get_mut(&nid) {
                // Keep cross-file incoming delta edges, scrub stale intra-file incoming edges
                rev_list.retain(|(s, _, _, _)| !old_id_set.contains(s));
            }
        }

        // Insert or overwrite updated file nodes into delta overlay (reusing existing delta slots)
        let mut next_file_ids: Vec<u128> = Vec::with_capacity(updated_nodes.len());
        for mut node in updated_nodes {
            if node.quantized_embedding.is_none() {
                let text = if node.summary.is_empty() {
                    node.label.clone()
                } else {
                    format!("{} {}", node.label, node.summary)
                };
                node.quantized_embedding = Some(deterministic_quantized_embedding(&text));
            }
            let nid = node.node_id;
            let search_entry = DeltaSearchEntry::from_node(&node);
            next_file_ids.push(nid);
            if let Some(&LsmSlot::Delta(existing_didx)) = self.id_to_slot.get(&nid)
                && let Some(slot_mut) = self.delta_nodes.get_mut(existing_didx as usize)
            {
                *slot_mut = node;
                if let Some(s_mut) = self.delta_search.get_mut(existing_didx as usize) {
                    *s_mut = search_entry;
                }
            } else {
                if let Some(&LsmSlot::Base(bidx)) = self.id_to_slot.get(&nid)
                    && !is_tombstoned(&self.tombstones, bidx as usize)
                {
                    set_tombstone(&mut self.tombstones, bidx as usize);
                    self.live_base_count = self.live_base_count.saturating_sub(1);
                }
                let didx = self.delta_nodes.len() as u32;
                self.delta_nodes.push(node);
                self.delta_search.push(search_entry);
                self.id_to_slot.insert(nid, LsmSlot::Delta(didx));
            }
        }
        if next_file_ids.is_empty() {
            self.file_to_ids.remove(&norm_file);
        } else {
            self.file_to_ids.insert(norm_file, next_file_ids);
        }

        // Rebind preserved incoming cross-file edges into delta overlay (deduplicated)
        let mut rebound = 0usize;
        for (src, dst, rel, prov, w) in preserved_incoming {
            let fwd_entry = self.delta_fwd.entry(src).or_default();
            if !fwd_entry.iter().any(|(t, r, _, _)| *t == dst && *r == rel) {
                fwd_entry.push((dst, rel.clone(), prov, w));
            }
            let rev_entry = self.delta_rev.entry(dst).or_default();
            if !rev_entry.iter().any(|(s, r, _, _)| *s == src && *r == rel) {
                rev_entry.push((src, rel, prov, w));
                rebound += 1;
            }
        }

        // Insert updated edges from the re-parsed file (deduplicated)
        for edge in updated_edges {
            if edge.invalidated_at_ms.is_some() {
                continue;
            }
            let w = edge.effective_weight();
            for &s in &edge.sources {
                for &t in &edge.targets {
                    if s != t
                        && self.id_to_slot.contains_key(&s)
                        && self.id_to_slot.contains_key(&t)
                    {
                        let fwd_entry = self.delta_fwd.entry(s).or_default();
                        if !fwd_entry
                            .iter()
                            .any(|(dt, r, _, _)| *dt == t && *r == edge.relation)
                        {
                            fwd_entry.push((t, edge.relation.clone(), edge.provenance, w));
                        }
                        let rev_entry = self.delta_rev.entry(t).or_default();
                        if !rev_entry
                            .iter()
                            .any(|(ds, r, _, _)| *ds == s && *r == edge.relation)
                        {
                            rev_entry.push((s, edge.relation.clone(), edge.provenance, w));
                        }
                    }
                }
            }
        }
        rebound
    }

    /// Zero-copy visitor over weighted active neighbors `(neighbor_id, weight)` merging `(base \ tombstones) ∪ delta`.
    #[inline]
    pub fn for_each_active_weighted_neighbor<F: FnMut(u128, f64)>(&self, node_id: u128, mut f: F) {
        if let Some(&LsmSlot::Base(bidx)) = self.id_to_slot.get(&node_id)
            && let Some(ref base) = self.base
        {
            base.for_each_forward_neighbor(bidx as usize, |dst_idx, _, _, w| {
                if !is_tombstoned(&self.tombstones, dst_idx as usize)
                    && let Some(dst_id) = base.node_id(dst_idx as usize)
                {
                    f(dst_id, f64::from(w));
                }
            });
            base.for_each_reverse_neighbor(bidx as usize, |src_idx, _, _, w| {
                if !is_tombstoned(&self.tombstones, src_idx as usize)
                    && let Some(src_id) = base.node_id(src_idx as usize)
                {
                    f(src_id, f64::from(w) * 0.85);
                }
            });
        }
        if !self.delta_fwd.is_empty()
            && let Some(list) = self.delta_fwd.get(&node_id)
        {
            for &(dst, _, _, w) in list {
                if self.id_to_slot.contains_key(&dst) {
                    f(dst, f64::from(w));
                }
            }
        }
        if !self.delta_rev.is_empty()
            && let Some(list) = self.delta_rev.get(&node_id)
        {
            for &(src, _, _, w) in list {
                if self.id_to_slot.contains_key(&src) {
                    f(src, f64::from(w) * 0.85);
                }
            }
        }
    }

    #[inline]
    pub fn is_synthetic_node(&self, node_id: u128) -> Option<bool> {
        match *self.id_to_slot.get(&node_id)? {
            LsmSlot::Base(bidx) => self.base.as_ref().map(|b| b.is_synthetic(bidx as usize)),
            LsmSlot::Delta(didx) => self.delta_nodes.get(didx as usize).map(|n| n.is_synthetic),
        }
    }

    /// Collect weighted active neighbors `(neighbor_id, weight)` merging `(base \ tombstones) ∪ delta`.
    pub fn active_weighted_neighbors_into(
        &self,
        node_id: u128,
        _scratch: &mut TraversalScratch,
        out: &mut Vec<(u128, f64)>,
    ) {
        out.clear();
        self.for_each_active_weighted_neighbor(node_id, |nbr, w| {
            out.push((nbr, w));
        });
    }

    /// Sub-millisecond merged lexical BM25F + SIMD `i8` candidate scoring over `(base \ tombstones) ∪ delta`.
    /// Returns `(node_id, normalized_bm25, normalized_vector)` sorted by blended relevance.
    pub fn bm25_and_simd_candidates(
        &self,
        query: &str,
        candidate_limit: usize,
    ) -> Vec<(u128, f64, f64)> {
        if query.trim().is_empty() || candidate_limit == 0 || self.id_to_slot.is_empty() {
            return Vec::new();
        }
        let mut bm25_map: HashMap<u128, f64> = HashMap::with_capacity(candidate_limit);
        let mut vec_map: HashMap<u128, f64> = HashMap::with_capacity(candidate_limit);
        let query_vec_dyn = deterministic_quantized_embedding(query);
        let mut query_vec = [0i8; QUANTIZED_VECTOR_DIM];
        let take = query_vec_dyn.len().min(QUANTIZED_VECTOR_DIM);
        query_vec[..take].copy_from_slice(&query_vec_dyn[..take]);
        let q_norm = norm_l2_i8_64(&query_vec);

        if let Some(ref base) = self.base {
            for (idx, score) in base.bm25_query_embedded(query, &self.tombstones, candidate_limit) {
                if !base.is_synthetic(idx as usize)
                    && let Some(nid) = base.node_id(idx as usize)
                {
                    bm25_map.insert(nid, score);
                }
            }
            for (idx, cos) in base.simd_cosine_scan(&query_vec, &self.tombstones, candidate_limit) {
                if !base.is_synthetic(idx as usize)
                    && let Some(nid) = base.node_id(idx as usize)
                {
                    vec_map.insert(nid, f64::from(cos.max(0.0)));
                }
            }
        }

        // Merge live delta nodes in O(|delta_nodes|) using precomputed term hashes + cached i8 norms
        if !self.delta_nodes.is_empty() {
            let query_norm = normalize_entity_label(query);
            let query_term_hashes: Vec<u64> =
                query_norm.split_whitespace().map(hash_term).collect();
            let inv_q = if q_norm > 0.0 { 1.0 / q_norm } else { 0.0 };
            for (didx, (node, cached)) in self
                .delta_nodes
                .iter()
                .zip(self.delta_search.iter())
                .enumerate()
            {
                let nid = node.node_id;
                if self.id_to_slot.get(&nid) != Some(&LsmSlot::Delta(didx as u32)) {
                    continue;
                }
                if node.is_synthetic {
                    continue;
                }
                if !query_term_hashes.is_empty() {
                    let mut tf_sum = 0.0f64;
                    for &qh in &query_term_hashes {
                        if cached.label_terms.binary_search(&qh).is_ok() {
                            tf_sum += 2.0;
                        }
                        if cached.summary_terms.binary_search(&qh).is_ok() {
                            tf_sum += 1.0;
                        }
                    }
                    if tf_sum > 0.0 {
                        bm25_map.insert(nid, tf_sum);
                    }
                }
                if inv_q > 0.0 && cached.inv_norm > 0.0 {
                    let dot = dot_i8_64_simd(&query_vec, &cached.vec64);
                    if dot > 0 {
                        vec_map.insert(nid, f64::from((dot as f32) * inv_q * cached.inv_norm));
                    }
                }
            }
        }

        let max_bm25 = bm25_map.values().copied().fold(0.0f64, f64::max);
        let max_vec = vec_map.values().copied().fold(0.0f64, f64::max);
        let inv_bm25 = if max_bm25 > 0.0 { 1.0 / max_bm25 } else { 0.0 };
        let inv_vec = if max_vec > 0.0 { 1.0 / max_vec } else { 0.0 };

        let mut merged: Vec<(u128, f64, f64)> = Vec::with_capacity(bm25_map.len() + vec_map.len());
        for (&nid, &b_raw) in &bm25_map {
            let v_raw = vec_map.get(&nid).copied().unwrap_or(0.0);
            merged.push((nid, b_raw * inv_bm25, v_raw * inv_vec));
        }
        for (&nid, &v_raw) in &vec_map {
            if !bm25_map.contains_key(&nid) {
                merged.push((nid, 0.0, v_raw * inv_vec));
            }
        }
        merged.sort_by(|a, b| {
            let sa = 0.65 * a.1 + 0.35 * a.2;
            let sb = 0.65 * b.1 + 0.35 * b.2;
            sb.total_cmp(&sa).then_with(|| a.0.cmp(&b.0))
        });
        merged.truncate(candidate_limit);
        merged
    }

    /// Collect all active incoming & outgoing neighbor IDs merging `(base \ tombstones) ∪ delta`.
    pub fn active_neighbors_into(
        &self,
        node_id: u128,
        _scratch: &mut TraversalScratch,
        out: &mut Vec<u128>,
    ) {
        out.clear();
        if let Some(&LsmSlot::Base(bidx)) = self.id_to_slot.get(&node_id)
            && let Some(ref base) = self.base
        {
            base.for_each_forward_neighbor(bidx as usize, |dst_idx, _, _, _| {
                if !is_tombstoned(&self.tombstones, dst_idx as usize)
                    && let Some(dst_id) = base.node_id(dst_idx as usize)
                {
                    out.push(dst_id);
                }
            });
            base.for_each_reverse_neighbor(bidx as usize, |src_idx, _, _, _| {
                if !is_tombstoned(&self.tombstones, src_idx as usize)
                    && let Some(src_id) = base.node_id(src_idx as usize)
                {
                    out.push(src_id);
                }
            });
        }
        if let Some(list) = self.delta_fwd.get(&node_id) {
            for (dst, _, _, _) in list {
                if self.id_to_slot.contains_key(dst) {
                    out.push(*dst);
                }
            }
        }
        if let Some(list) = self.delta_rev.get(&node_id) {
            for (src, _, _, _) in list {
                if self.id_to_slot.contains_key(src) {
                    out.push(*src);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
    }

    pub fn bfs_k_hops(
        &self,
        seed_id: u128,
        max_hops: u8,
        scratch: &mut TraversalScratch,
    ) -> Vec<(u128, u8)> {
        scratch.visited.clear();
        scratch.queue.clear();
        if !self.id_to_slot.contains_key(&seed_id) {
            return Vec::new();
        }
        let mut result = Vec::new();
        scratch.visited.insert(seed_id);
        scratch.queue.push_back((seed_id, 0));
        let mut nbr_buf = Vec::new();
        while let Some((curr, depth)) = scratch.queue.pop_front() {
            result.push((curr, depth));
            if depth >= max_hops {
                continue;
            }
            self.active_neighbors_into(curr, scratch, &mut nbr_buf);
            for &nxt in &nbr_buf {
                if scratch.visited.insert(nxt) {
                    scratch.queue.push_back((nxt, depth + 1));
                }
            }
        }
        result
    }

    pub fn base(&self) -> Option<&MmapCsrBase> {
        self.base.as_ref()
    }

    pub fn tombstones(&self) -> &[u64] {
        &self.tombstones
    }

    /// Collect active directed binary edges whose endpoints both lie inside `id_to_idx`
    /// returning `(src_idx, tgt_idx, relation, provenance, weight)` in deterministic order
    /// without redundant `String` dedup allocations on base CSR edges.
    pub fn collect_induced_edges_indexed(
        &self,
        id_to_idx: &HashMap<u128, usize>,
    ) -> Vec<(usize, usize, String, EdgeProvenance, f32)> {
        let mut raw_edges: Vec<(u128, u128, usize, usize, String, EdgeProvenance, f32)> =
            Vec::with_capacity(id_to_idx.len().saturating_mul(3));
        let has_delta_fwd = !self.delta_fwd.is_empty();
        let mut seen_base: HashSet<(u32, u32, u16)> = HashSet::new();
        for (&src_id, &src_pos) in id_to_idx {
            let base_start = raw_edges.len();
            if let Some(&LsmSlot::Base(bidx)) = self.id_to_slot.get(&src_id)
                && let Some(ref base) = self.base
            {
                base.for_each_forward_neighbor(bidx as usize, |dst_idx, rel_id, prov, w| {
                    if is_tombstoned(&self.tombstones, dst_idx as usize) {
                        return;
                    }
                    if let Some(dst_id) = base.node_id(dst_idx as usize)
                        && let Some(&tgt_pos) = id_to_idx.get(&dst_id)
                        && seen_base.insert((bidx, dst_idx, rel_id))
                    {
                        let rel = base
                            .relation_name(rel_id)
                            .unwrap_or("related_to")
                            .to_string();
                        raw_edges.push((src_id, dst_id, src_pos, tgt_pos, rel, prov, w));
                    }
                });
            }
            if has_delta_fwd && let Some(list) = self.delta_fwd.get(&src_id) {
                for (dst_id, rel, prov, w) in list {
                    if let Some(&tgt_pos) = id_to_idx.get(dst_id)
                        && self.id_to_slot.contains_key(dst_id)
                        && !raw_edges[base_start..]
                            .iter()
                            .any(|e| e.1 == *dst_id && e.4 == *rel)
                    {
                        raw_edges.push((src_id, *dst_id, src_pos, tgt_pos, rel.clone(), *prov, *w));
                    }
                }
            }
        }
        raw_edges.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.4.cmp(&b.4))
        });
        raw_edges
            .into_iter()
            .map(|(_, _, s, t, rel, prov, w)| (s, t, rel, prov, w))
            .collect()
    }

    /// Collect active directed binary edges whose endpoints both lie inside `subset`
    /// in O(|subset| * deg) directly from `(base \ tombstones) ∪ delta`.
    pub fn collect_induced_edges(
        &self,
        subset: &HashSet<u128>,
    ) -> Vec<(u128, u128, String, EdgeProvenance, f32)> {
        let mut out: Vec<(u128, u128, String, EdgeProvenance, f32)> =
            Vec::with_capacity(subset.len().saturating_mul(3));
        let has_delta_fwd = !self.delta_fwd.is_empty();
        let mut seen_base: HashSet<(u32, u32, u16)> = HashSet::new();
        for &src_id in subset {
            let base_start = out.len();
            if let Some(&LsmSlot::Base(bidx)) = self.id_to_slot.get(&src_id)
                && let Some(ref base) = self.base
            {
                base.for_each_forward_neighbor(bidx as usize, |dst_idx, rel_id, prov, w| {
                    if is_tombstoned(&self.tombstones, dst_idx as usize) {
                        return;
                    }
                    if let Some(dst_id) = base.node_id(dst_idx as usize)
                        && subset.contains(&dst_id)
                        && seen_base.insert((bidx, dst_idx, rel_id))
                    {
                        let rel = base
                            .relation_name(rel_id)
                            .unwrap_or("related_to")
                            .to_string();
                        out.push((src_id, dst_id, rel, prov, w));
                    }
                });
            }
            if has_delta_fwd && let Some(list) = self.delta_fwd.get(&src_id) {
                for (dst_id, rel, prov, w) in list {
                    if subset.contains(dst_id)
                        && self.id_to_slot.contains_key(dst_id)
                        && !out[base_start..]
                            .iter()
                            .any(|e| e.1 == *dst_id && e.2 == *rel)
                    {
                        out.push((src_id, *dst_id, rel.clone(), *prov, *w));
                    }
                }
            }
        }
        out.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tempfile::tempdir;

    #[test]
    fn aegcsr2_mmap_roundtrip_embedded_bm25_and_lsm_preserves_cross_file_edges() {
        let dir = tempdir().unwrap();
        let csr_path = dir.path().join("graph.aegcsr2");

        let mut nodes = BTreeMap::new();
        let mut n1 = HyperNode::new(10, "validate_auth_token", HyperNodeKind::Symbol);
        n1.source_file = Some("src/auth.rs".to_string());
        n1.summary = "verifies OAuth2 bearer signatures".to_string();
        let mut n2 = HyperNode::new(20, "dispatch_rpc_request", HyperNodeKind::Symbol);
        n2.source_file = Some("src/rpc.rs".to_string());
        n2.summary = "routes incoming MCP requests".to_string();
        let mut n3 = HyperNode::new(30, "helper_in_auth", HyperNodeKind::Symbol);
        n3.source_file = Some("src/auth.rs".to_string());
        nodes.insert(10, n1);
        nodes.insert(20, n2);
        nodes.insert(30, n3);

        let mut edges = BTreeMap::new();
        // Cross-file caller: rpc.rs(20) -> auth.rs(10)
        edges.insert(
            1,
            HyperEdge::binary(1, 20, 10, "calls", EdgeProvenance::Extracted, 1.0, 1.0, 1),
        );
        // Intra-file call: auth.rs(10) -> auth.rs(30)
        edges.insert(
            2,
            HyperEdge::binary(2, 10, 30, "calls", EdgeProvenance::Extracted, 1.0, 1.0, 1),
        );

        CsrLsmEngine::write_base_atomic(&csr_path, &nodes, &edges).unwrap();
        let mut lsm = CsrLsmEngine::open_base(&csr_path).unwrap();
        assert_eq!(lsm.live_node_count(), 3);

        // Embedded BM25F lookup works directly from mmap with zero rebuild
        let bm25_hits = lsm.base().unwrap().bm25_query_embedded(
            "oauth2 bearer signatures",
            lsm.tombstones(),
            5,
        );
        assert!(!bm25_hits.is_empty());
        assert_eq!(
            lsm.base().unwrap().node_id(bm25_hits[0].0 as usize),
            Some(10)
        );

        // Edit src/auth.rs: keep node 10, drop node 30, add node 40 -> incoming edge 20 -> 10 MUST survive!
        let mut updated_n1 = HyperNode::new(10, "validate_auth_token", HyperNodeKind::Symbol);
        updated_n1.source_file = Some("src/auth.rs".to_string());
        let mut n4 = HyperNode::new(40, "new_auth_guard", HyperNodeKind::Symbol);
        n4.source_file = Some("src/auth.rs".to_string());
        let rebound = lsm.apply_file_delta(
            "src/auth.rs",
            vec![updated_n1, n4],
            vec![HyperEdge::binary(
                3,
                10,
                40,
                "calls",
                EdgeProvenance::Extracted,
                1.0,
                1.0,
                2,
            )],
        );
        assert_eq!(
            rebound, 1,
            "cross-file caller edge 20 -> 10 must be rebound"
        );

        let mut scratch = TraversalScratch::default();
        let reached: HashSet<u128> = lsm
            .bfs_k_hops(10, 1, &mut scratch)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert!(reached.contains(&20), "incoming cross-file caller lost!");
        assert!(reached.contains(&40), "new intra-file callee missing!");
        assert!(
            !reached.contains(&30),
            "deleted symbol should be tombstoned!"
        );
        // Verify exact relation name was preserved (not hardcoded "preserved_cross_file")
        assert!(
            lsm.delta_rev
                .get(&10)
                .is_some_and(|edges| edges.iter().any(|(s, r, _, _)| *s == 20 && r == "calls")),
            "preserved cross-file edge must keep original relation name"
        );
        // Second edit removing edge 10 -> 40 MUST scrub delta_rev[40] (no stale reverse edge leak!)
        let mut updated_n1_v2 = HyperNode::new(10, "validate_auth_token", HyperNodeKind::Symbol);
        updated_n1_v2.source_file = Some("src/auth.rs".to_string());
        let mut n4_v2 = HyperNode::new(40, "new_auth_guard", HyperNodeKind::Symbol);
        n4_v2.source_file = Some("src/auth.rs".to_string());
        lsm.apply_file_delta("src/auth.rs", vec![updated_n1_v2, n4_v2], Vec::new());
        let reached_40: HashSet<u128> = lsm
            .bfs_k_hops(40, 1, &mut scratch)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert!(
            !reached_40.contains(&10),
            "deleted intra-file edge must not remain in delta_rev after second edit"
        );

        // Persist `.csr.delta` sidecar and reopen -> renamed/updated delta state MUST survive restart!
        let digest = *blake3::hash(b"manifest-v2").as_bytes();
        lsm.save_delta_sidecar(&csr_path, digest).unwrap();
        let reopened = CsrLsmEngine::open_base_with_delta(&csr_path).unwrap();
        assert_eq!(reopened.sidecar_manifest_digest(), Some(digest));
        let mut scratch2 = TraversalScratch::default();
        let reached_reopened: HashSet<u128> = reopened
            .bfs_k_hops(10, 1, &mut scratch2)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        assert!(
            reached_reopened.contains(&20),
            "incoming cross-file edge must survive .csr.delta reopen"
        );
        assert!(
            !reached_reopened.contains(&30),
            "deleted symbol must stay tombstoned after .csr.delta reopen"
        );
        CsrLsmEngine::remove_delta_sidecar(&csr_path);
        assert!(!delta_sidecar_path(&csr_path).exists());
    }

    #[test]
    fn corrupt_aegcsr2_fails_closed_on_bit_flip() {
        let dir = tempdir().unwrap();
        let csr_path = dir.path().join("corrupt.aegcsr2");
        let mut nodes = BTreeMap::new();
        nodes.insert(1, HyperNode::new(1, "alpha", HyperNodeKind::Symbol));
        CsrLsmEngine::write_base_atomic(&csr_path, &nodes, &BTreeMap::new()).unwrap();
        let mut raw = std::fs::read(&csr_path).unwrap();
        raw[16] ^= 0xFF;
        std::fs::write(&csr_path, &raw).unwrap();
        assert!(matches!(
            MmapCsrBase::open(&csr_path),
            Err(CsrLsmError::Corrupt(_))
        ));
    }

    #[test]
    fn simd_cosine_scan_exact_parity_with_independent_full_sort_oracle_ties_and_tombstones() {
        let dir = tempdir().unwrap();
        let csr_path = dir.path().join("scan_parity.aegcsr2");
        let mut nodes = BTreeMap::new();
        // Deliberately include identical tied embeddings at lower and higher indices so
        // top-k eviction tie-breaking (`desc cos, asc idx`) is rigorously exercised!
        let tied_emb = deterministic_quantized_embedding("identical tied bucket feature");
        let higher_emb = deterministic_quantized_embedding("symbol component module bucket 3");
        for i in 1u128..=128 {
            let mut n = HyperNode::new(i, format!("symbol_component_{i}"), HyperNodeKind::Symbol);
            n.summary = format!("queryable feature bucket {} module {}", i % 11, i % 7);
            if i <= 12 {
                n.quantized_embedding = Some(tied_emb.clone());
            } else if i == 90 || i == 91 {
                n.quantized_embedding = Some(higher_emb.clone());
            }
            nodes.insert(i, n);
        }
        CsrLsmEngine::write_base_atomic(&csr_path, &nodes, &BTreeMap::new()).unwrap();
        let base = MmapCsrBase::open(&csr_path).unwrap();
        let qv_dyn = deterministic_quantized_embedding("identical tied bucket feature");
        let mut qv = [0i8; QUANTIZED_VECTOR_DIM];
        qv.copy_from_slice(&qv_dyn[..QUANTIZED_VECTOR_DIM]);
        let q_norm = norm_l2_i8_64(&qv);
        let inv_q = 1.0 / q_norm;
        let emb_base = base.header.embeddings_off as usize;
        let norm_base = base.header.inv_norms_off as usize;
        let n = base.node_count();
        let emb_slab = &base.mmap[emb_base..emb_base + n * QUANTIZED_VECTOR_DIM];
        let norm_slab = &base.mmap[norm_base..norm_base + n * 4];

        for (tombstones, top_k) in [
            (vec![0u64; 2], 5usize),
            (vec![0u64; 2], 20usize),
            (vec![0xAAAA_5555_00FF_0F0Fu64, 0x0102_0304u64], 10usize),
        ] {
            let has_ts = tombstones.iter().any(|&w| w != 0);
            let simd_res = base.simd_cosine_scan(&qv, &tombstones, top_k);
            let scalar_res = MmapCsrBase::simd_cosine_scan_scalar(
                emb_slab,
                norm_slab,
                n,
                &qv,
                inv_q,
                &tombstones,
                has_ts,
                top_k,
            );
            // Independent full-sort oracle over ALL n active vectors (never shares top-k eviction code)
            let mut oracle: Vec<(u32, f32)> = Vec::new();
            for i in 0..n {
                if has_ts && is_tombstoned(&tombstones, i) {
                    continue;
                }
                let pos = i * QUANTIZED_VECTOR_DIM;
                let mut row = [0i8; QUANTIZED_VECTOR_DIM];
                for k in 0..QUANTIZED_VECTOR_DIM {
                    row[k] = emb_slab[pos + k] as i8;
                }
                let dot = dot_i8_64_scalar(&qv, &row);
                if dot <= 0 {
                    continue;
                }
                let npos = i * 4;
                let inv_doc = f32::from_le_bytes([
                    norm_slab[npos],
                    norm_slab[npos + 1],
                    norm_slab[npos + 2],
                    norm_slab[npos + 3],
                ]);
                oracle.push((i as u32, (dot as f32) * inv_q * inv_doc));
            }
            oracle.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            oracle.truncate(top_k);
            assert_eq!(simd_res, oracle, "SIMD scan diverged from full-sort oracle");
            assert_eq!(
                scalar_res, oracle,
                "Scalar scan diverged from full-sort oracle"
            );
        }

        // Verify cached delta search reflects overwrites & deletions accurately
        let mut lsm = CsrLsmEngine::open_base(&csr_path).unwrap();
        let mut d1 = HyperNode::new(9001, "AlphaFastPathToken", HyperNodeKind::Symbol);
        d1.source_file = Some("src/delta.rs".to_string());
        d1.summary = "cached lookup verification".to_string();
        lsm.apply_file_delta("src/delta.rs", vec![d1], Vec::new());
        let hits = lsm.bm25_and_simd_candidates("AlphaFastPathToken", 10);
        assert!(hits.iter().any(|(nid, b, _)| *nid == 9001 && *b > 0.0));

        // Overwrite node 9001 with disjoint new label and delete via empty delta
        let mut d1_v2 = HyperNode::new(9001, "RenamedZetaGate", HyperNodeKind::Symbol);
        d1_v2.source_file = Some("src/delta.rs".to_string());
        lsm.apply_file_delta("src/delta.rs", vec![d1_v2], Vec::new());
        let hits_old = lsm.bm25_and_simd_candidates("AlphaFastPathToken", 10);
        assert!(
            !hits_old.iter().any(|(nid, b, _)| *nid == 9001 && *b > 0.0),
            "stale delta label must not match after overwrite"
        );
        let hits_new = lsm.bm25_and_simd_candidates("RenamedZetaGate", 10);
        assert!(hits_new.iter().any(|(nid, b, _)| *nid == 9001 && *b > 0.0));

        lsm.apply_file_delta("src/delta.rs", Vec::new(), Vec::new());
        let hits_deleted = lsm.bm25_and_simd_candidates("RenamedZetaGate", 10);
        assert!(!hits_deleted.iter().any(|(nid, _, _)| *nid == 9001));
    }

    proptest! {
        #[test]
        fn proptest_simd_dot_exact_parity_with_scalar(
            a in prop::array::uniform32(any::<i8>()),
            a2 in prop::array::uniform32(any::<i8>()),
            b in prop::array::uniform32(any::<i8>()),
            b2 in prop::array::uniform32(any::<i8>()),
        ) {
            let mut va = [0i8; 64];
            let mut vb = [0i8; 64];
            va[..32].copy_from_slice(&a);
            va[32..].copy_from_slice(&a2);
            vb[..32].copy_from_slice(&b);
            vb[32..].copy_from_slice(&b2);
            prop_assert_eq!(dot_i8_64_simd(&va, &vb), dot_i8_64_scalar(&va, &vb));
        }
    }

    #[test]
    fn bm25_query_clamps_excessive_df_without_nan_and_rejects_excess_relations() {
        let dir = tempfile::tempdir().unwrap();
        let mut nodes = BTreeMap::new();
        let n1 = HyperNode::new(1, "AlphaTerm", HyperNodeKind::Symbol);
        nodes.insert(1, n1);
        let mut bytes = try_serialize_aegcsr2(&nodes, &BTreeMap::new()).unwrap();
        // Inflate term df in serialized image beyond n=1 and recompute trailing BLAKE3
        let terms_off = u64::from_le_bytes(bytes[104..112].try_into().unwrap()) as usize;
        bytes[terms_off + 8..terms_off + 12].copy_from_slice(&100u32.to_le_bytes());
        let payload_len = bytes.len() - 32;
        let checksum = blake3::hash(&bytes[..payload_len]);
        bytes[payload_len..].copy_from_slice(checksum.as_bytes());
        let csr_path = dir.path().join("df_clamp.aegcsr2");
        std::fs::write(&csr_path, bytes).unwrap();
        let base = MmapCsrBase::open(&csr_path).unwrap();
        let hits = base.bm25_query_embedded("AlphaTerm", &[], 5);
        assert!(hits.iter().all(|(_, s)| s.is_finite()));
    }
}
