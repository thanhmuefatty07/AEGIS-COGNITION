//! Zero-copy `memmap2` reader over 64B-aligned `.aegis/graph.csr` snapshots.

use crate::model::{Lang, PackedEdgeMeta, SymKind};
use crate::store::format::{
    FILE_ENTRY_BYTES, GraphHeader, HEADER_BYTES, IDENT_BUCKET_BYTES, SYM_ENTRY_BYTES,
    TRAILER_BLAKE3_BYTES, ident_hash, read_u16, read_u32, read_u64,
};
use memmap2::Mmap;
use std::fs::File;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CsrError {
    #[error("CSR image is truncated or corrupt")]
    CorruptImage,
    #[error("CSR BLAKE3 integrity check failed")]
    ChecksumMismatch,
    #[error("CSR I/O error: {0}")]
    Io(#[from] std::io::Error),
}

enum CsrBacking {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl CsrBacking {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Mmap(m) => m,
            Self::Owned(v) => v,
        }
    }
}

/// Zero-copy view of one indexed file record.
#[derive(Clone, Copy, Debug)]
pub struct FileView<'a> {
    pub file_id: u32,
    pub rel_path: &'a str,
    pub lang: Lang,
    pub flags: u8,
    pub blake3_hash: &'a [u8; 32],
}

/// Zero-copy view of one indexed symbol record.
#[derive(Clone, Copy, Debug)]
pub struct SymView<'a> {
    pub sym_id: u32,
    pub file_id: u32,
    pub parent_sym_id: Option<u32>,
    pub qualname: &'a str,
    pub signature: &'a str,
    pub start_line: u32,
    pub end_line: u32,
    pub kind: SymKind,
    pub lang: Lang,
    pub flags: u16,
    pub community_id: u32,
    pub ast_hash: u64,
}

/// Read-only `memmap2` or owned-buffer dual forward+reverse CSR store.
pub struct MmapCsr {
    backing: CsrBacking,
    header: GraphHeader,
}

impl MmapCsr {
    /// Open and integrity-verify a `.aegis/graph.csr` file via `memmap2::Mmap`.
    pub fn open_mmap(path: &Path) -> Result<Self, CsrError> {
        let file = File::open(path)?;
        // SAFETY: The file is opened read-only and we verify full-file length and BLAKE3 digest
        // before exposing any slices; atomic compaction uses epoch-stamped files on write.
        let mmap = unsafe { Mmap::map(&file)? };
        Self::validate_and_wrap(CsrBacking::Mmap(mmap))
    }

    /// Wrap an in-memory CSR byte buffer after full header & BLAKE3 validation.
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self, CsrError> {
        Self::validate_and_wrap(CsrBacking::Owned(bytes))
    }

    fn validate_and_wrap(backing: CsrBacking) -> Result<Self, CsrError> {
        let bytes = backing.as_slice();
        if bytes.len() < HEADER_BYTES + TRAILER_BLAKE3_BYTES {
            return Err(CsrError::CorruptImage);
        }
        let body_len = bytes.len() - TRAILER_BLAKE3_BYTES;
        let expected_hash = &bytes[body_len..];
        let actual_hash = blake3::hash(&bytes[..body_len]);
        if actual_hash.as_bytes() != expected_hash {
            return Err(CsrError::ChecksumMismatch);
        }

        let header = GraphHeader::from_bytes(bytes).ok_or(CsrError::CorruptImage)?;
        validate_section_bounds(&header, body_len)?;
        Ok(Self { backing, header })
    }

    pub fn header(&self) -> &GraphHeader {
        &self.header
    }

    pub fn byte_len(&self) -> usize {
        self.backing.as_slice().len()
    }

    pub fn file(&self, file_id: u32) -> Option<FileView<'_>> {
        if file_id >= self.header.file_count {
            return None;
        }
        let bytes = self.backing.as_slice();
        let base = self.header.sec_files_off as usize + (file_id as usize) * FILE_ENTRY_BYTES;
        let blake3_hash: &[u8; 32] = bytes.get(base..base + 32)?.try_into().ok()?;
        let poff = read_u32(bytes, base + 32)?;
        let plen = read_u16(bytes, base + 36)?;
        let lang = Lang::from_u8(*bytes.get(base + 38)?);
        let flags = *bytes.get(base + 39)?;
        let rel_path = self.arena_str(poff, plen)?;
        Some(FileView {
            file_id,
            rel_path,
            lang,
            flags,
            blake3_hash,
        })
    }

    pub fn sym(&self, sym_id: u32) -> Option<SymView<'_>> {
        if sym_id >= self.header.sym_count {
            return None;
        }
        let bytes = self.backing.as_slice();
        let base = self.header.sec_syms_off as usize + (sym_id as usize) * SYM_ENTRY_BYTES;
        let ast_hash = read_u64(bytes, base)?;
        let file_id = read_u32(bytes, base + 8)?;
        let raw_parent = read_u32(bytes, base + 12)?;
        let parent_sym_id = if raw_parent == u32::MAX {
            None
        } else {
            Some(raw_parent)
        };
        let qoff = read_u32(bytes, base + 16)?;
        let soff = read_u32(bytes, base + 20)?;
        let start_line = read_u32(bytes, base + 24)?;
        let end_line = read_u32(bytes, base + 28)?;
        let community_id = read_u32(bytes, base + 32)?;
        let qlen = read_u16(bytes, base + 36)?;
        let slen = read_u16(bytes, base + 38)?;
        let flags = read_u16(bytes, base + 40)?;
        let kind = SymKind::from_u8(*bytes.get(base + 42)?);
        let lang = Lang::from_u8(*bytes.get(base + 43)?);
        let qualname = self.arena_str(qoff, qlen)?;
        let signature = self.arena_str(soff, slen)?;
        Some(SymView {
            sym_id,
            file_id,
            parent_sym_id,
            qualname,
            signature,
            start_line,
            end_line,
            kind,
            lang,
            flags,
            community_id,
            ast_hash,
        })
    }

    #[inline]
    pub fn sym_kind(&self, sym_id: u32) -> Option<SymKind> {
        if sym_id >= self.header.sym_count {
            return None;
        }
        let bytes = self.backing.as_slice();
        let base = self.header.sec_syms_off as usize + (sym_id as usize) * SYM_ENTRY_BYTES;
        Some(SymKind::from_u8(*bytes.get(base + 42)?))
    }

    /// Zero-allocation visitor over forward CSR edges for `sym_id`.
    #[inline]
    pub fn for_each_fwd_edge<F: FnMut(u32, PackedEdgeMeta)>(&self, sym_id: u32, f: F) {
        self.visit_csr_row(
            sym_id,
            self.header.sec_fwd_offsets_off as usize,
            self.header.sec_fwd_targets_off as usize,
            self.header.sec_fwd_meta_off as usize,
            self.header.fwd_edge_count,
            f,
        );
    }

    /// Zero-allocation visitor over reverse CSR edges for `sym_id`.
    #[inline]
    pub fn for_each_rev_edge<F: FnMut(u32, PackedEdgeMeta)>(&self, sym_id: u32, f: F) {
        self.visit_csr_row(
            sym_id,
            self.header.sec_rev_offsets_off as usize,
            self.header.sec_rev_targets_off as usize,
            self.header.sec_rev_meta_off as usize,
            self.header.rev_edge_count,
            f,
        );
    }

    pub fn fwd_edges(&self, sym_id: u32) -> Vec<(u32, PackedEdgeMeta)> {
        self.read_csr_row(
            sym_id,
            self.header.sec_fwd_offsets_off as usize,
            self.header.sec_fwd_targets_off as usize,
            self.header.sec_fwd_meta_off as usize,
            self.header.fwd_edge_count,
        )
    }

    pub fn rev_edges(&self, sym_id: u32) -> Vec<(u32, PackedEdgeMeta)> {
        self.read_csr_row(
            sym_id,
            self.header.sec_rev_offsets_off as usize,
            self.header.sec_rev_targets_off as usize,
            self.header.sec_rev_meta_off as usize,
            self.header.rev_edge_count,
        )
    }

    #[inline]
    fn visit_csr_row<F: FnMut(u32, PackedEdgeMeta)>(
        &self,
        sym_id: u32,
        off_base: usize,
        tgt_base: usize,
        meta_base: usize,
        edge_cap: u32,
        mut f: F,
    ) {
        if sym_id >= self.header.sym_count {
            return;
        }
        let bytes = self.backing.as_slice();
        let off_pos = off_base + (sym_id as usize) * 4;
        let Some(off_pair) = bytes.get(off_pos..off_pos + 8) else {
            return;
        };
        let start = u32::from_le_bytes([off_pair[0], off_pair[1], off_pair[2], off_pair[3]]);
        let end = u32::from_le_bytes([off_pair[4], off_pair[5], off_pair[6], off_pair[7]]);
        if start >= end || end > edge_cap {
            return;
        }
        let byte_start = (start as usize) * 4;
        let byte_end = (end as usize) * 4;
        let (Some(tgt_slice), Some(meta_slice)) = (
            bytes.get(tgt_base + byte_start..tgt_base + byte_end),
            bytes.get(meta_base + byte_start..meta_base + byte_end),
        ) else {
            return;
        };
        for (&t_bytes, &m_bytes) in tgt_slice
            .as_chunks::<4>()
            .0
            .iter()
            .zip(meta_slice.as_chunks::<4>().0.iter())
        {
            f(
                u32::from_le_bytes(t_bytes),
                PackedEdgeMeta(u32::from_le_bytes(m_bytes)),
            );
        }
    }

    fn read_csr_row(
        &self,
        sym_id: u32,
        off_base: usize,
        tgt_base: usize,
        meta_base: usize,
        edge_cap: u32,
    ) -> Vec<(u32, PackedEdgeMeta)> {
        if sym_id >= self.header.sym_count {
            return Vec::new();
        }
        let bytes = self.backing.as_slice();
        let off_pos = off_base + (sym_id as usize) * 4;
        let Some(off_pair) = bytes.get(off_pos..off_pos + 8) else {
            return Vec::new();
        };
        let start = u32::from_le_bytes([off_pair[0], off_pair[1], off_pair[2], off_pair[3]]);
        let end = u32::from_le_bytes([off_pair[4], off_pair[5], off_pair[6], off_pair[7]]);
        if start >= end || end > edge_cap {
            return Vec::new();
        }
        let mut out = Vec::with_capacity((end - start) as usize);
        self.visit_csr_row(sym_id, off_base, tgt_base, meta_base, edge_cap, |t, m| {
            out.push((t, m));
        });
        out
    }

    /// O(1) open-addressed `xxh3_64` identifier lookup against base CSR.
    pub fn lookup_ident(&self, short_name: &str) -> Vec<u32> {
        let lower = short_name.to_ascii_lowercase();
        if lower.is_empty() || self.header.ident_bucket_count == 0 {
            return Vec::new();
        }
        let bytes = self.backing.as_slice();
        let ht_off = self.header.sec_ident_ht_off as usize;
        let items_off = self.header.sec_ident_items_off as usize;
        let buckets = self.header.ident_bucket_count as usize;
        let mask = buckets - 1;
        let target_hash = ident_hash(&lower);

        let mut slot = (target_hash as usize) & mask;
        for _ in 0..buckets {
            let b_off = ht_off + slot * IDENT_BUCKET_BYTES;
            let h = read_u64(bytes, b_off).unwrap_or(0);
            let start = read_u32(bytes, b_off + 8).unwrap_or(0);
            let count = read_u32(bytes, b_off + 12).unwrap_or(0);
            if count == 0 {
                return Vec::new();
            }
            if h == target_hash {
                let mut matched = Vec::new();
                for i in 0..count {
                    if let Some(sid) = read_u32(bytes, items_off + ((start + i) as usize) * 4)
                        && let Some(sv) = self.sym(sid)
                    {
                        let short = sv.qualname.rsplit(['.', ':']).next().unwrap_or(sv.qualname);
                        if short.eq_ignore_ascii_case(&lower) {
                            matched.push(sid);
                        }
                    }
                }
                return matched;
            }
            slot = (slot + 1) & mask;
        }
        Vec::new()
    }

    fn arena_str(&self, off: u32, len: u16) -> Option<&str> {
        let start = (self.header.sec_arena_off as usize).checked_add(off as usize)?;
        let end = start.checked_add(len as usize)?;
        let arena_end =
            (self.header.sec_arena_off as usize).checked_add(self.header.arena_len as usize)?;
        if end > arena_end {
            return None;
        }
        std::str::from_utf8(self.backing.as_slice().get(start..end)?).ok()
    }
}

fn validate_section_bounds(h: &GraphHeader, body_len: usize) -> Result<(), CsrError> {
    let check_range = |off: u64, bytes: usize| -> Result<(), CsrError> {
        if !off.is_multiple_of(64) {
            return Err(CsrError::CorruptImage);
        }
        let end = (off as usize)
            .checked_add(bytes)
            .ok_or(CsrError::CorruptImage)?;
        if end > body_len {
            return Err(CsrError::CorruptImage);
        }
        Ok(())
    };
    let n_syms = h.sym_count as usize;
    check_range(h.sec_files_off, (h.file_count as usize) * FILE_ENTRY_BYTES)?;
    check_range(h.sec_syms_off, n_syms * SYM_ENTRY_BYTES)?;
    check_range(h.sec_fwd_offsets_off, (n_syms + 1) * 4)?;
    check_range(h.sec_fwd_targets_off, (h.fwd_edge_count as usize) * 4)?;
    check_range(h.sec_fwd_meta_off, (h.fwd_edge_count as usize) * 4)?;
    check_range(h.sec_rev_offsets_off, (n_syms + 1) * 4)?;
    check_range(h.sec_rev_targets_off, (h.rev_edge_count as usize) * 4)?;
    check_range(h.sec_rev_meta_off, (h.rev_edge_count as usize) * 4)?;
    check_range(
        h.sec_ident_ht_off,
        (h.ident_bucket_count as usize) * IDENT_BUCKET_BYTES,
    )?;
    check_range(h.sec_ident_items_off, (h.ident_item_count as usize) * 4)?;
    check_range(h.sec_arena_off, h.arena_len as usize)?;
    if h.ident_bucket_count == 0 || !h.ident_bucket_count.is_power_of_two() {
        return Err(CsrError::CorruptImage);
    }
    Ok(())
}
