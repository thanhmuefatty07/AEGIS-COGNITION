//! Multi-language AST extraction frontends and scoped intra-language resolution.

pub mod resolver;
pub mod scip;
pub mod treesitter;

use crate::model::{ExtractedFile, Lang};
use crate::security::WalkedFile;
use rayon::prelude::*;

/// Pluggable language extraction contract.
pub trait LanguageExtractor: Send + Sync {
    fn extract(
        &self,
        rel_path: &str,
        lang: Lang,
        blake3_hash: [u8; 32],
        text: &str,
    ) -> ExtractedFile;
}

/// Default Tier-1 extractor combining in-process C-ABI tree-sitter with structural fallbacks.
pub struct Tier1Extractor;

impl LanguageExtractor for Tier1Extractor {
    fn extract(
        &self,
        rel_path: &str,
        lang: Lang,
        blake3_hash: [u8; 32],
        text: &str,
    ) -> ExtractedFile {
        treesitter::extract_file(rel_path, lang, blake3_hash, text)
    }
}

/// Extract symbols, imports, calls, and seam hints in parallel across walked files.
pub fn extract_files_parallel(files: &[WalkedFile]) -> Vec<ExtractedFile> {
    let extractor = Tier1Extractor;
    if files.len() >= 16 {
        files
            .par_iter()
            .map(|f| extractor.extract(&f.rel_path, f.lang, f.blake3_hash, &f.text))
            .collect()
    } else {
        files
            .iter()
            .map(|f| extractor.extract(&f.rel_path, f.lang, f.blake3_hash, &f.text))
            .collect()
    }
}
