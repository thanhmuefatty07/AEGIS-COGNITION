//! Zero-copy `memmap2` reader over 64B-aligned `.aegis/graph.csr` snapshots.

use crate::model::{Lang, PackedEdgeMeta, SymKind, derive_short_name};
use crate::store::format::{
    FILE_ENTRY_BYTES, GraphHeader, HEADER_BYTES, IDENT_BUCKET_BYTES, SYM_ENTRY_BYTES,
    TRAILER_BLAKE3_BYTES, ident_hash, read_u16, read_u32, read_u64,
};
use memmap2::Mmap;
use std::alloc::Layout;
use std::fs::File;
use std::hint::cold_path;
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
    /// Open and integrity-verify a `.aegis/graph.csr` file via `memmap2::Mmap`,
    /// refusing symlinks and Windows reparse points.
    pub fn open_mmap(path: &Path) -> Result<Self, CsrError> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CsrError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to mmap non-regular file or symlink",
            )));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(CsrError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing to mmap Windows reparse point",
                )));
            }
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = opts.open(path)?;
        Self::open_mmap_file(file)
    }

    /// Integrity-verify and mmap an already-opened regular CSR file descriptor/handle.
    pub fn open_mmap_file(file: File) -> Result<Self, CsrError> {
        let meta = file.metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(CsrError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing to mmap non-regular file handle",
            )));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(CsrError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing to mmap Windows reparse point handle",
                )));
            }
        }
        // SAFETY: The file handle is verified read-only regular non-reparse and we validate full
        // length, BLAKE3 digest, and all internal table bounds before exposing any slices.
        let mmap = unsafe { Mmap::map(&file)? };
        Self::validate_and_wrap(CsrBacking::Mmap(mmap))
    }

    /// Wrap an in-memory CSR byte buffer after full header & BLAKE3 validation.
    pub fn from_vec(bytes: Vec<u8>) -> Result<Self, CsrError> {
        Self::validate_and_wrap(CsrBacking::Owned(bytes))
    }

    fn validate_and_wrap(backing: CsrBacking) -> Result<Self, CsrError> {
        let bytes = backing.as_slice();
        let raw_ptr: *const [u8] = bytes as *const [u8];
        // SAFETY: `raw_ptr` is derived from a valid live `&[u8]` slice; `for_value_raw`
        // inspects slice pointer metadata only.
        let layout = unsafe { Layout::for_value_raw(raw_ptr) };
        if layout.size() < HEADER_BYTES + TRAILER_BLAKE3_BYTES {
            cold_path();
            return Err(CsrError::CorruptImage);
        }
        let body_len = bytes.len() - TRAILER_BLAKE3_BYTES;
        let expected_hash = &bytes[body_len..];
        let actual_hash = blake3::hash(&bytes[..body_len]);
        if actual_hash.as_bytes() != expected_hash {
            cold_path();
            return Err(CsrError::ChecksumMismatch);
        }

        let header = GraphHeader::from_bytes(bytes).ok_or_else(|| {
            cold_path();
            CsrError::CorruptImage
        })?;
        validate_section_bounds(&header, bytes, body_len)?;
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
                let Some(end) = start.checked_add(count) else {
                    return Vec::new();
                };
                if end > self.header.ident_item_count {
                    return Vec::new();
                }
                let Some(byte_start) = (start as usize)
                    .checked_mul(4)
                    .and_then(|o| items_off.checked_add(o))
                else {
                    return Vec::new();
                };
                let Some(byte_end) = (end as usize)
                    .checked_mul(4)
                    .and_then(|o| items_off.checked_add(o))
                else {
                    return Vec::new();
                };
                let Some(item_slice) = bytes.get(byte_start..byte_end) else {
                    return Vec::new();
                };
                let mut matched = Vec::new();
                for chunk in item_slice.as_chunks::<4>().0 {
                    let sid = u32::from_le_bytes(*chunk);
                    if let Some(sv) = self.sym(sid) {
                        let short = derive_short_name(sv.kind, sv.qualname);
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

fn validate_section_bounds(h: &GraphHeader, bytes: &[u8], body_len: usize) -> Result<(), CsrError> {
    let check_range =
        |off: u64, count: usize, elem_size: usize| -> Result<(usize, usize), CsrError> {
            if off < HEADER_BYTES as u64 || !off.is_multiple_of(64) {
                cold_path();
                return Err(CsrError::CorruptImage);
            }
            let start = usize::try_from(off).map_err(|_| {
                cold_path();
                CsrError::CorruptImage
            })?;
            let byte_len = count.checked_mul(elem_size).ok_or_else(|| {
                cold_path();
                CsrError::CorruptImage
            })?;
            let end = start.checked_add(byte_len).ok_or_else(|| {
                cold_path();
                CsrError::CorruptImage
            })?;
            if end > body_len {
                cold_path();
                return Err(CsrError::CorruptImage);
            }
            Ok((start, end))
        };
    if h.sym_count == u32::MAX {
        cold_path();
        return Err(CsrError::CorruptImage);
    }
    let n_syms = h.sym_count as usize;
    let n_offsets = n_syms.checked_add(1).ok_or(CsrError::CorruptImage)?;
    let arena_len = usize::try_from(h.arena_len).map_err(|_| CsrError::CorruptImage)?;
    let (files_start, files_end) =
        check_range(h.sec_files_off, h.file_count as usize, FILE_ENTRY_BYTES)?;
    let (syms_start, syms_end) = check_range(h.sec_syms_off, n_syms, SYM_ENTRY_BYTES)?;
    let (fwd_off_start, fwd_off_end) = check_range(h.sec_fwd_offsets_off, n_offsets, 4)?;
    check_range(h.sec_fwd_targets_off, h.fwd_edge_count as usize, 4)?;
    check_range(h.sec_fwd_meta_off, h.fwd_edge_count as usize, 4)?;
    let (rev_off_start, rev_off_end) = check_range(h.sec_rev_offsets_off, n_offsets, 4)?;
    check_range(h.sec_rev_targets_off, h.rev_edge_count as usize, 4)?;
    check_range(h.sec_rev_meta_off, h.rev_edge_count as usize, 4)?;
    let (ht_start, ht_end) = check_range(
        h.sec_ident_ht_off,
        h.ident_bucket_count as usize,
        IDENT_BUCKET_BYTES,
    )?;
    check_range(h.sec_ident_items_off, h.ident_item_count as usize, 4)?;
    check_range(h.sec_arena_off, arena_len, 1)?;
    if h.ident_bucket_count == 0 || !h.ident_bucket_count.is_power_of_two() {
        return Err(CsrError::CorruptImage);
    }

    // Validate every ident_ht bucket (start, count) stays within ident_item_count (blocks u32 overflow & spin DoS).
    let ht_slice = bytes.get(ht_start..ht_end).ok_or(CsrError::CorruptImage)?;
    for bucket in ht_slice.as_chunks::<IDENT_BUCKET_BYTES>().0 {
        let start = u32::from_le_bytes([bucket[8], bucket[9], bucket[10], bucket[11]]);
        let count = u32::from_le_bytes([bucket[12], bucket[13], bucket[14], bucket[15]]);
        if count > 0 {
            let end = start.checked_add(count).ok_or(CsrError::CorruptImage)?;
            if end > h.ident_item_count {
                return Err(CsrError::CorruptImage);
            }
        }
    }

    // Validate monotone CSR offset tables bounded by edge counts.
    let validate_offsets = |start: usize, end: usize, edge_cap: u32| -> Result<(), CsrError> {
        let slice = bytes.get(start..end).ok_or(CsrError::CorruptImage)?;
        let mut prev = 0u32;
        for chunk in slice.as_chunks::<4>().0 {
            let cur = u32::from_le_bytes(*chunk);
            if cur < prev || cur > edge_cap {
                return Err(CsrError::CorruptImage);
            }
            prev = cur;
        }
        Ok(())
    };
    validate_offsets(fwd_off_start, fwd_off_end, h.fwd_edge_count)?;
    validate_offsets(rev_off_start, rev_off_end, h.rev_edge_count)?;

    // Validate file arena slices and symbol line spans / arena slices.
    let files_slice = bytes
        .get(files_start..files_end)
        .ok_or(CsrError::CorruptImage)?;
    for entry in files_slice.as_chunks::<FILE_ENTRY_BYTES>().0 {
        let poff = u32::from_le_bytes([entry[32], entry[33], entry[34], entry[35]]) as usize;
        let plen = u16::from_le_bytes([entry[36], entry[37]]) as usize;
        let end = poff.checked_add(plen).ok_or(CsrError::CorruptImage)?;
        if end > arena_len {
            return Err(CsrError::CorruptImage);
        }
    }

    let syms_slice = bytes
        .get(syms_start..syms_end)
        .ok_or(CsrError::CorruptImage)?;
    for entry in syms_slice.as_chunks::<SYM_ENTRY_BYTES>().0 {
        let file_id = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
        if file_id >= h.file_count {
            cold_path();
            return Err(CsrError::CorruptImage);
        }
        let qoff = u32::from_le_bytes([entry[16], entry[17], entry[18], entry[19]]) as usize;
        let soff = u32::from_le_bytes([entry[20], entry[21], entry[22], entry[23]]) as usize;
        let start_line = u32::from_le_bytes([entry[24], entry[25], entry[26], entry[27]]);
        let end_line = u32::from_le_bytes([entry[28], entry[29], entry[30], entry[31]]);
        let qlen = u16::from_le_bytes([entry[36], entry[37]]) as usize;
        let slen = u16::from_le_bytes([entry[38], entry[39]]) as usize;
        if start_line > end_line {
            return Err(CsrError::CorruptImage);
        }
        if qoff.checked_add(qlen).is_none_or(|e| e > arena_len)
            || soff.checked_add(slen).is_none_or(|e| e > arena_len)
        {
            return Err(CsrError::CorruptImage);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Lang, SymKind};
    use crate::store::format::{FileBuildRecord, SymBuildRecord, build_csr_bytes};

    fn resign_csr(buf: &mut [u8]) {
        let body_len = buf.len() - TRAILER_BLAKE3_BYTES;
        let digest = blake3::hash(&buf[..body_len]);
        buf[body_len..].copy_from_slice(digest.as_bytes());
    }

    fn minimal_csr_bytes() -> Vec<u8> {
        let files = vec![FileBuildRecord {
            rel_path: "src/lib.rs".to_owned(),
            lang: Lang::Rust,
            flags: 0,
            blake3_hash: *blake3::hash(b"fn foo() {}\n").as_bytes(),
        }];
        let syms = vec![SymBuildRecord {
            file_id: 0,
            parent_sym_id: u32::MAX,
            short_name: "foo".to_owned(),
            qualname: "foo".to_owned(),
            signature: "fn foo()".to_owned(),
            start_line: 1,
            end_line: 1,
            kind: SymKind::Fn,
            lang: Lang::Rust,
            flags: 0,
            community_id: 0,
            ast_hash: 1,
        }];
        build_csr_bytes(1, [1u8; 32], &files, &syms, &[])
    }

    #[test]
    fn rejects_crafted_ident_ht_overflow_and_massive_count_dos() {
        let base = minimal_csr_bytes();
        let hdr = GraphHeader::from_bytes(&base).expect("valid header");
        let ht_off = hdr.sec_ident_ht_off as usize;
        let target_h = ident_hash("foo");
        let mask = (hdr.ident_bucket_count as usize) - 1;
        let slot = (target_h as usize) & mask;
        let b_off = ht_off + slot * IDENT_BUCKET_BYTES;

        // 1. Massive count = u32::MAX (4.29B-iteration DoS attempt)
        let mut dos = base.clone();
        dos[b_off + 8..b_off + 12].copy_from_slice(&0u32.to_le_bytes());
        dos[b_off + 12..b_off + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        resign_csr(&mut dos);
        assert!(matches!(
            MmapCsr::from_vec(dos),
            Err(CsrError::CorruptImage)
        ));

        // 2. u32 addition overflow: start = u32::MAX, count = 2
        let mut overflow = base.clone();
        overflow[b_off + 8..b_off + 12].copy_from_slice(&u32::MAX.to_le_bytes());
        overflow[b_off + 12..b_off + 16].copy_from_slice(&2u32.to_le_bytes());
        resign_csr(&mut overflow);
        assert!(matches!(
            MmapCsr::from_vec(overflow),
            Err(CsrError::CorruptImage)
        ));
    }

    #[test]
    fn rejects_inverted_sym_line_spans_and_non_monotone_csr_offsets() {
        let base = minimal_csr_bytes();
        let hdr = GraphHeader::from_bytes(&base).expect("valid header");

        // 1. Inverted symbol span: start_line = 50, end_line = 10
        let mut bad_span = base.clone();
        let sym_off = hdr.sec_syms_off as usize;
        bad_span[sym_off + 24..sym_off + 28].copy_from_slice(&50u32.to_le_bytes());
        bad_span[sym_off + 28..sym_off + 32].copy_from_slice(&10u32.to_le_bytes());
        resign_csr(&mut bad_span);
        assert!(matches!(
            MmapCsr::from_vec(bad_span),
            Err(CsrError::CorruptImage)
        ));

        // 2. CSR offset exceeding edge_count
        let mut bad_off = base;
        let fwd_off = hdr.sec_fwd_offsets_off as usize;
        bad_off[fwd_off + 4..fwd_off + 8].copy_from_slice(&99u32.to_le_bytes());
        resign_csr(&mut bad_off);
        assert!(matches!(
            MmapCsr::from_vec(bad_off),
            Err(CsrError::CorruptImage)
        ));
    }

    #[test]
    fn rejects_nonzero_sym_file_id_when_file_count_is_zero() {
        // S3A-GC-06: file_count == 0 must not bypass `file_id >= h.file_count` check
        let syms = vec![SymBuildRecord {
            file_id: 42,
            parent_sym_id: u32::MAX,
            short_name: "orphan".to_owned(),
            qualname: "orphan".to_owned(),
            signature: "fn orphan()".to_owned(),
            start_line: 1,
            end_line: 1,
            kind: SymKind::Fn,
            lang: Lang::Rust,
            flags: 0,
            community_id: 0,
            ast_hash: 1,
        }];
        let crafted = build_csr_bytes(1, [2u8; 32], &[], &syms, &[]);
        assert!(matches!(
            MmapCsr::from_vec(crafted),
            Err(CsrError::CorruptImage)
        ));
    }
}
