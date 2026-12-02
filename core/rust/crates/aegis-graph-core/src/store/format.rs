//! 64B-aligned little-endian binary `.aegis/graph.csr` layout & builder.

use crate::model::{Lang, ResolvedEdge, SymKind};
use std::collections::HashMap;
use xxhash_rust::xxh3::xxh3_64_with_seed;

pub const CSR_MAGIC: [u8; 4] = *b"AEGS";
pub const CSR_VERSION: u32 = 1;
pub const HEADER_BYTES: usize = 192; // 3 * 64B cache lines
pub const FILE_ENTRY_BYTES: usize = 40;
pub const SYM_ENTRY_BYTES: usize = 48;
pub const IDENT_BUCKET_BYTES: usize = 16;
pub const TRAILER_BLAKE3_BYTES: usize = 32;
pub const IDENT_HASH_SEED: u64 = 0xAE61_51D3_0001;

pub const fn align_up_64(n: usize) -> usize {
    (n + 63) & !63
}

/// Decoded 64B-aligned binary CSR header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphHeader {
    pub magic: [u8; 4],
    pub format_version: u32,
    pub epoch: u64,
    pub merkle_root: [u8; 32],
    pub file_count: u32,
    pub sym_count: u32,
    pub fwd_edge_count: u32,
    pub rev_edge_count: u32,
    pub ident_bucket_count: u32,
    pub ident_item_count: u32,
    pub sec_files_off: u64,
    pub sec_syms_off: u64,
    pub sec_fwd_offsets_off: u64,
    pub sec_fwd_targets_off: u64,
    pub sec_fwd_meta_off: u64,
    pub sec_rev_offsets_off: u64,
    pub sec_rev_targets_off: u64,
    pub sec_rev_meta_off: u64,
    pub sec_ident_ht_off: u64,
    pub sec_ident_items_off: u64,
    pub sec_arena_off: u64,
    pub arena_len: u64,
}

impl GraphHeader {
    pub fn to_bytes(&self) -> [u8; HEADER_BYTES] {
        let mut buf = [0u8; HEADER_BYTES];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4..8].copy_from_slice(&self.format_version.to_le_bytes());
        buf[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        buf[16..48].copy_from_slice(&self.merkle_root);
        buf[48..52].copy_from_slice(&self.file_count.to_le_bytes());
        buf[52..56].copy_from_slice(&self.sym_count.to_le_bytes());
        buf[56..60].copy_from_slice(&self.fwd_edge_count.to_le_bytes());
        buf[60..64].copy_from_slice(&self.rev_edge_count.to_le_bytes());
        buf[64..68].copy_from_slice(&self.ident_bucket_count.to_le_bytes());
        buf[68..72].copy_from_slice(&self.ident_item_count.to_le_bytes());
        buf[72..80].copy_from_slice(&self.sec_files_off.to_le_bytes());
        buf[80..88].copy_from_slice(&self.sec_syms_off.to_le_bytes());
        buf[88..96].copy_from_slice(&self.sec_fwd_offsets_off.to_le_bytes());
        buf[96..104].copy_from_slice(&self.sec_fwd_targets_off.to_le_bytes());
        buf[104..112].copy_from_slice(&self.sec_fwd_meta_off.to_le_bytes());
        buf[112..120].copy_from_slice(&self.sec_rev_offsets_off.to_le_bytes());
        buf[120..128].copy_from_slice(&self.sec_rev_targets_off.to_le_bytes());
        buf[128..136].copy_from_slice(&self.sec_rev_meta_off.to_le_bytes());
        buf[136..144].copy_from_slice(&self.sec_ident_ht_off.to_le_bytes());
        buf[144..152].copy_from_slice(&self.sec_ident_items_off.to_le_bytes());
        buf[152..160].copy_from_slice(&self.sec_arena_off.to_le_bytes());
        buf[160..168].copy_from_slice(&self.arena_len.to_le_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < HEADER_BYTES {
            return None;
        }
        let magic: [u8; 4] = buf[0..4].try_into().ok()?;
        let format_version = read_u32(buf, 4)?;
        if magic != CSR_MAGIC || format_version != CSR_VERSION {
            return None;
        }
        Some(Self {
            magic,
            format_version,
            epoch: read_u64(buf, 8)?,
            merkle_root: buf[16..48].try_into().ok()?,
            file_count: read_u32(buf, 48)?,
            sym_count: read_u32(buf, 52)?,
            fwd_edge_count: read_u32(buf, 56)?,
            rev_edge_count: read_u32(buf, 60)?,
            ident_bucket_count: read_u32(buf, 64)?,
            ident_item_count: read_u32(buf, 68)?,
            sec_files_off: read_u64(buf, 72)?,
            sec_syms_off: read_u64(buf, 80)?,
            sec_fwd_offsets_off: read_u64(buf, 88)?,
            sec_fwd_targets_off: read_u64(buf, 96)?,
            sec_fwd_meta_off: read_u64(buf, 104)?,
            sec_rev_offsets_off: read_u64(buf, 112)?,
            sec_rev_targets_off: read_u64(buf, 120)?,
            sec_rev_meta_off: read_u64(buf, 128)?,
            sec_ident_ht_off: read_u64(buf, 136)?,
            sec_ident_items_off: read_u64(buf, 144)?,
            sec_arena_off: read_u64(buf, 152)?,
            arena_len: read_u64(buf, 160)?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct FileBuildRecord {
    pub rel_path: String,
    pub lang: Lang,
    pub flags: u8,
    pub blake3_hash: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct SymBuildRecord {
    pub file_id: u32,
    pub parent_sym_id: u32,
    pub short_name: String,
    pub qualname: String,
    pub signature: String,
    pub start_line: u32,
    pub end_line: u32,
    pub kind: SymKind,
    pub lang: Lang,
    pub flags: u16,
    pub community_id: u32,
    pub ast_hash: u64,
}

struct ArenaInterner<'a> {
    buf: Vec<u8>,
    map: HashMap<&'a str, (u32, u16)>,
}

impl<'a> ArenaInterner<'a> {
    fn with_capacity(entries: usize) -> Self {
        Self {
            buf: Vec::with_capacity(entries.saturating_mul(24)),
            map: HashMap::with_capacity(entries),
        }
    }

    fn intern(&mut self, s: &'a str) -> (u32, u16) {
        if let Some(&existing) = self.map.get(s) {
            return existing;
        }
        let max_len = (s.len()).min(u16::MAX as usize);
        let mut clipped_len = max_len;
        while clipped_len > 0 && !s.is_char_boundary(clipped_len) {
            clipped_len -= 1;
        }
        let slice = &s[..clipped_len];
        let off = self.buf.len() as u32;
        let len = clipped_len as u16;
        self.buf.extend_from_slice(slice.as_bytes());
        self.map.insert(slice, (off, len));
        (off, len)
    }
}

/// Pack files, symbols, and resolved edges into a 64B-aligned binary CSR image with trailing BLAKE3 digest.
pub fn build_csr_bytes(
    epoch: u64,
    merkle_root: [u8; 32],
    files: &[FileBuildRecord],
    syms: &[SymBuildRecord],
    edges: &[ResolvedEdge],
) -> Vec<u8> {
    let mut arena = ArenaInterner::with_capacity(files.len() + syms.len() * 2);
    let mut file_slices = Vec::with_capacity(files.len());
    for f in files {
        file_slices.push(arena.intern(&f.rel_path));
    }
    let mut sym_slices = Vec::with_capacity(syms.len());
    for s in syms {
        let q = arena.intern(&s.qualname);
        let sig = arena.intern(&s.signature);
        sym_slices.push((q, sig));
    }

    let n_syms = syms.len();
    // 2-pass flat counting sort replaces `2 * n_syms` per-vertex heap `Vec` allocations.
    let mut fwd_counts = vec![0u32; n_syms];
    let mut rev_counts = vec![0u32; n_syms];
    let mut valid_edges = 0usize;
    for e in edges {
        let s = e.src_sym_id as usize;
        let d = e.dst_sym_id as usize;
        if s < n_syms && d < n_syms && s != d {
            fwd_counts[s] += 1;
            rev_counts[d] += 1;
            valid_edges += 1;
        }
    }
    let mut fwd_raw_off = Vec::with_capacity(n_syms + 1);
    let mut rev_raw_off = Vec::with_capacity(n_syms + 1);
    let (mut fc, mut rc) = (0usize, 0usize);
    for i in 0..n_syms {
        fwd_raw_off.push(fc);
        let f_add = fwd_counts[i] as usize;
        fwd_counts[i] = fc as u32;
        fc += f_add;
        rev_raw_off.push(rc);
        let r_add = rev_counts[i] as usize;
        rev_counts[i] = rc as u32;
        rc += r_add;
    }
    fwd_raw_off.push(fc);
    rev_raw_off.push(rc);

    let mut fwd_pairs = vec![(0u32, 0u32); valid_edges];
    let mut rev_pairs = vec![(0u32, 0u32); valid_edges];
    for e in edges {
        let s = e.src_sym_id as usize;
        let d = e.dst_sym_id as usize;
        if s < n_syms && d < n_syms && s != d {
            let fi = fwd_counts[s] as usize;
            fwd_counts[s] += 1;
            fwd_pairs[fi] = (e.dst_sym_id, e.meta.0);
            let ri = rev_counts[d] as usize;
            rev_counts[d] += 1;
            rev_pairs[ri] = (e.src_sym_id, e.meta.0);
        }
    }

    let mut fwd_offsets = Vec::with_capacity(n_syms + 1);
    let mut fwd_targets = Vec::with_capacity(valid_edges);
    let mut fwd_meta = Vec::with_capacity(valid_edges);
    for u in 0..n_syms {
        fwd_offsets.push(fwd_targets.len() as u32);
        let slice = &mut fwd_pairs[fwd_raw_off[u]..fwd_raw_off[u + 1]];
        if slice.len() > 1 {
            slice.sort_unstable();
        }
        let mut prev: Option<(u32, u32)> = None;
        for &pair in slice.iter() {
            if prev != Some(pair) {
                fwd_targets.push(pair.0);
                fwd_meta.push(pair.1);
                prev = Some(pair);
            }
        }
    }
    fwd_offsets.push(fwd_targets.len() as u32);

    let mut rev_offsets = Vec::with_capacity(n_syms + 1);
    let mut rev_targets = Vec::with_capacity(valid_edges);
    let mut rev_meta = Vec::with_capacity(valid_edges);
    for u in 0..n_syms {
        rev_offsets.push(rev_targets.len() as u32);
        let slice = &mut rev_pairs[rev_raw_off[u]..rev_raw_off[u + 1]];
        if slice.len() > 1 {
            slice.sort_unstable();
        }
        let mut prev: Option<(u32, u32)> = None;
        for &pair in slice.iter() {
            if prev != Some(pair) {
                rev_targets.push(pair.0);
                rev_meta.push(pair.1);
                prev = Some(pair);
            }
        }
    }
    rev_offsets.push(rev_targets.len() as u32);

    // Build open-addressed xxh3_64 identifier hash table -> packed sym_id lists (flat sort, zero BTreeMap)
    let mut ident_pairs: Vec<(u64, u32)> = Vec::with_capacity(syms.len());
    let mut lower_buf = String::with_capacity(64);
    for (idx, s) in syms.iter().enumerate() {
        if s.short_name.is_empty() {
            continue;
        }
        lower_buf.clear();
        lower_buf.push_str(&s.short_name);
        lower_buf.make_ascii_lowercase();
        let h = ident_hash(&lower_buf);
        ident_pairs.push((h, idx as u32));
    }
    ident_pairs.sort_unstable();

    let mut ident_items = Vec::with_capacity(ident_pairs.len());
    let mut ident_groups: Vec<(u64, u32, u32)> = Vec::with_capacity(ident_pairs.len());
    let mut pos = 0usize;
    while pos < ident_pairs.len() {
        let h = ident_pairs[pos].0;
        let start = ident_items.len() as u32;
        while pos < ident_pairs.len() && ident_pairs[pos].0 == h {
            ident_items.push(ident_pairs[pos].1);
            pos += 1;
        }
        let len = (ident_items.len() as u32) - start;
        ident_groups.push((h, start, len));
    }

    let bucket_count = (ident_groups.len() * 2).max(16).next_power_of_two();
    let mut ident_ht = vec![(0u64, 0u32, 0u32); bucket_count];
    let mask = bucket_count - 1;
    for (h, start, len) in ident_groups {
        let mut slot = (h as usize) & mask;
        while ident_ht[slot].2 != 0 {
            slot = (slot + 1) & mask;
        }
        ident_ht[slot] = (h, start, len);
    }

    // Compute 64B-aligned section offsets
    let sec_files_off = align_up_64(HEADER_BYTES);
    let sec_syms_off = align_up_64(sec_files_off + files.len() * FILE_ENTRY_BYTES);
    let sec_fwd_offsets_off = align_up_64(sec_syms_off + syms.len() * SYM_ENTRY_BYTES);
    let sec_fwd_targets_off = align_up_64(sec_fwd_offsets_off + fwd_offsets.len() * 4);
    let sec_fwd_meta_off = align_up_64(sec_fwd_targets_off + fwd_targets.len() * 4);
    let sec_rev_offsets_off = align_up_64(sec_fwd_meta_off + fwd_meta.len() * 4);
    let sec_rev_targets_off = align_up_64(sec_rev_offsets_off + rev_offsets.len() * 4);
    let sec_rev_meta_off = align_up_64(sec_rev_targets_off + rev_targets.len() * 4);
    let sec_ident_ht_off = align_up_64(sec_rev_meta_off + rev_meta.len() * 4);
    let sec_ident_items_off = align_up_64(sec_ident_ht_off + ident_ht.len() * IDENT_BUCKET_BYTES);
    let sec_arena_off = align_up_64(sec_ident_items_off + ident_items.len() * 4);
    let arena_len = arena.buf.len();
    let body_end = align_up_64(sec_arena_off + arena_len);
    let total_len = body_end + TRAILER_BLAKE3_BYTES;

    let header = GraphHeader {
        magic: CSR_MAGIC,
        format_version: CSR_VERSION,
        epoch,
        merkle_root,
        file_count: files.len() as u32,
        sym_count: syms.len() as u32,
        fwd_edge_count: fwd_targets.len() as u32,
        rev_edge_count: rev_targets.len() as u32,
        ident_bucket_count: ident_ht.len() as u32,
        ident_item_count: ident_items.len() as u32,
        sec_files_off: sec_files_off as u64,
        sec_syms_off: sec_syms_off as u64,
        sec_fwd_offsets_off: sec_fwd_offsets_off as u64,
        sec_fwd_targets_off: sec_fwd_targets_off as u64,
        sec_fwd_meta_off: sec_fwd_meta_off as u64,
        sec_rev_offsets_off: sec_rev_offsets_off as u64,
        sec_rev_targets_off: sec_rev_targets_off as u64,
        sec_rev_meta_off: sec_rev_meta_off as u64,
        sec_ident_ht_off: sec_ident_ht_off as u64,
        sec_ident_items_off: sec_ident_items_off as u64,
        sec_arena_off: sec_arena_off as u64,
        arena_len: arena_len as u64,
    };

    let mut out = vec![0u8; total_len];
    out[0..HEADER_BYTES].copy_from_slice(&header.to_bytes());

    for (i, f) in files.iter().enumerate() {
        let base = sec_files_off + i * FILE_ENTRY_BYTES;
        let (poff, plen) = file_slices[i];
        out[base..base + 32].copy_from_slice(&f.blake3_hash);
        out[base + 32..base + 36].copy_from_slice(&poff.to_le_bytes());
        out[base + 36..base + 38].copy_from_slice(&plen.to_le_bytes());
        out[base + 38] = f.lang.as_u8();
        out[base + 39] = f.flags;
    }

    for (i, s) in syms.iter().enumerate() {
        let base = sec_syms_off + i * SYM_ENTRY_BYTES;
        let ((qoff, qlen), (soff, slen)) = sym_slices[i];
        out[base..base + 8].copy_from_slice(&s.ast_hash.to_le_bytes());
        out[base + 8..base + 12].copy_from_slice(&s.file_id.to_le_bytes());
        out[base + 12..base + 16].copy_from_slice(&s.parent_sym_id.to_le_bytes());
        out[base + 16..base + 20].copy_from_slice(&qoff.to_le_bytes());
        out[base + 20..base + 24].copy_from_slice(&soff.to_le_bytes());
        out[base + 24..base + 28].copy_from_slice(&s.start_line.to_le_bytes());
        out[base + 28..base + 32].copy_from_slice(&s.end_line.to_le_bytes());
        out[base + 32..base + 36].copy_from_slice(&s.community_id.to_le_bytes());
        out[base + 36..base + 38].copy_from_slice(&qlen.to_le_bytes());
        out[base + 38..base + 40].copy_from_slice(&slen.to_le_bytes());
        out[base + 40..base + 42].copy_from_slice(&s.flags.to_le_bytes());
        out[base + 42] = s.kind.as_u8();
        out[base + 43] = s.lang.as_u8();
    }

    write_u32_slice(&mut out, sec_fwd_offsets_off, &fwd_offsets);
    write_u32_slice(&mut out, sec_fwd_targets_off, &fwd_targets);
    write_u32_slice(&mut out, sec_fwd_meta_off, &fwd_meta);
    write_u32_slice(&mut out, sec_rev_offsets_off, &rev_offsets);
    write_u32_slice(&mut out, sec_rev_targets_off, &rev_targets);
    write_u32_slice(&mut out, sec_rev_meta_off, &rev_meta);

    for (i, &(h, start, count)) in ident_ht.iter().enumerate() {
        let base = sec_ident_ht_off + i * IDENT_BUCKET_BYTES;
        out[base..base + 8].copy_from_slice(&h.to_le_bytes());
        out[base + 8..base + 12].copy_from_slice(&start.to_le_bytes());
        out[base + 12..base + 16].copy_from_slice(&count.to_le_bytes());
    }
    write_u32_slice(&mut out, sec_ident_items_off, &ident_items);
    out[sec_arena_off..sec_arena_off + arena_len].copy_from_slice(&arena.buf);

    let digest = blake3::hash(&out[..body_end]);
    out[body_end..total_len].copy_from_slice(digest.as_bytes());
    out
}

pub fn ident_hash(lower_ident: &str) -> u64 {
    let h = xxh3_64_with_seed(lower_ident.as_bytes(), IDENT_HASH_SEED);
    if h == 0 { 1 } else { h }
}

fn write_u32_slice(out: &mut [u8], off: usize, vals: &[u32]) {
    let dst = &mut out[off..off + vals.len() * 4];
    for (chunk, &v) in dst.as_chunks_mut::<4>().0.iter_mut().zip(vals.iter()) {
        *chunk = v.to_le_bytes();
    }
}

pub(crate) fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

pub(crate) fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes(slice.try_into().ok()?))
}

pub(crate) fn read_u64(buf: &[u8], off: usize) -> Option<u64> {
    let slice = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}
