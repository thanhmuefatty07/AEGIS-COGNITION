//! Core domain model, packed edge metadata, and surface signal definitions.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Supported source and configuration languages.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum Lang {
    Python = 1,
    Rust = 2,
    TypeScript = 3,
    Tsx = 4,
    JavaScript = 5,
    Go = 6,
    C = 7,
    Cpp = 8,
    Java = 9,
    CSharp = 10,
    Json = 11,
    Bash = 12,
    Ruby = 13,
    Php = 14,
    Sql = 15,
    Proto = 16,
    Yaml = 17,
    Toml = 18,
    Markdown = 19,
    Generic = 20,
}

impl Lang {
    /// Detect language from file extension or basename.
    pub fn from_path(rel_path: &str) -> Option<Self> {
        let lower = rel_path.to_ascii_lowercase();
        if let Some((_, ext)) = lower.rsplit_once('.') {
            return match ext {
                "py" | "pyi" => Some(Self::Python),
                "rs" => Some(Self::Rust),
                "ts" | "mts" | "cts" => Some(Self::TypeScript),
                "tsx" => Some(Self::Tsx),
                "js" | "jsx" | "mjs" | "cjs" => Some(Self::JavaScript),
                "go" => Some(Self::Go),
                "c" | "h" => Some(Self::C),
                "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(Self::Cpp),
                "java" => Some(Self::Java),
                "cs" => Some(Self::CSharp),
                "json" => Some(Self::Json),
                "sh" | "bash" | "zsh" => Some(Self::Bash),
                "rb" => Some(Self::Ruby),
                "php" => Some(Self::Php),
                "sql" => Some(Self::Sql),
                "proto" => Some(Self::Proto),
                "yml" | "yaml" => Some(Self::Yaml),
                "toml" => Some(Self::Toml),
                "md" | "mdx" => Some(Self::Markdown),
                "kt" | "kts" | "swift" | "dart" | "zig" | "lua" | "tf" | "hcl" => {
                    Some(Self::Generic)
                }
                _ => None,
            };
        }
        None
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Python,
            2 => Self::Rust,
            3 => Self::TypeScript,
            4 => Self::Tsx,
            5 => Self::JavaScript,
            6 => Self::Go,
            7 => Self::C,
            8 => Self::Cpp,
            9 => Self::Java,
            10 => Self::CSharp,
            11 => Self::Json,
            12 => Self::Bash,
            13 => Self::Ruby,
            14 => Self::Php,
            15 => Self::Sql,
            16 => Self::Proto,
            17 => Self::Yaml,
            18 => Self::Toml,
            19 => Self::Markdown,
            _ => Self::Generic,
        }
    }

    /// Intra-language resolution family (prevents cross-language symbol pollution).
    pub const fn family(self) -> u8 {
        match self {
            Self::TypeScript | Self::Tsx | Self::JavaScript => 3,
            Self::C | Self::Cpp => 7,
            _ => self as u8,
        }
    }

    pub const fn short_name(self) -> &'static str {
        match self {
            Self::Python => "py",
            Self::Rust => "rs",
            Self::TypeScript => "ts",
            Self::Tsx => "tsx",
            Self::JavaScript => "js",
            Self::Go => "go",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Java => "java",
            Self::CSharp => "cs",
            Self::Json => "json",
            Self::Bash => "sh",
            Self::Ruby => "rb",
            Self::Php => "php",
            Self::Sql => "sql",
            Self::Proto => "proto",
            Self::Yaml => "yaml",
            Self::Toml => "toml",
            Self::Markdown => "md",
            Self::Generic => "src",
        }
    }
}

/// Structural symbol categories.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum SymKind {
    File = 0,
    Module = 1,
    Class = 2,
    Struct = 3,
    Enum = 4,
    Trait = 5,
    Interface = 6,
    Fn = 7,
    Method = 8,
    Test = 9,
    Endpoint = 10,
    Table = 11,
    Const = 12,
    Memory = 13,
    Section = 14,
}

impl SymKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::File,
            1 => Self::Module,
            2 => Self::Class,
            3 => Self::Struct,
            4 => Self::Enum,
            5 => Self::Trait,
            6 => Self::Interface,
            7 => Self::Fn,
            8 => Self::Method,
            9 => Self::Test,
            10 => Self::Endpoint,
            11 => Self::Table,
            12 => Self::Const,
            13 => Self::Memory,
            14 => Self::Section,
            _ => Self::Memory,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Module => "mod",
            Self::Class => "class",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::Interface => "iface",
            Self::Fn => "fn",
            Self::Method => "method",
            Self::Test => "test",
            Self::Endpoint => "endpoint",
            Self::Table => "table",
            Self::Const => "const",
            Self::Memory => "mem",
            Self::Section => "sec",
        }
    }
}

/// Derive canonical short symbol name from `(kind, qualname)` without splitting Markdown titles
/// or `env:` / manifest prefixes on `.` or `:`.
#[inline]
pub fn derive_short_name(kind: SymKind, qualname: &str) -> &str {
    match kind {
        SymKind::Section => qualname
            .split_once('#')
            .map_or(qualname, |(_, title)| title),
        SymKind::File => qualname.rsplit('/').next().unwrap_or(qualname),
        _ => {
            let after_ns = qualname.rsplit("::").next().unwrap_or(qualname);
            if let Some(rest) = after_ns
                .strip_prefix("cargo:")
                .or_else(|| after_ns.strip_prefix("pypi:"))
                .or_else(|| after_ns.strip_prefix("npm:"))
            {
                rest
            } else {
                let tail = after_ns.rsplit('.').next().unwrap_or(after_ns);
                if tail.starts_with("env:") {
                    tail
                } else {
                    tail.rsplit(':').next().unwrap_or(tail)
                }
            }
        }
    }
}

/// Typed relation edges stored in forward and reverse CSR arrays.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum RelKind {
    Defines = 0,
    HasMethod = 1,
    Calls = 2,
    Imports = 3,
    Inherits = 4,
    Implements = 5,
    Pyo3Seam = 6,
    TauriIpcSeam = 7,
    RpcSeam = 8,
    McpSeam = 9,
    HttpSeam = 10,
    FfiSeam = 11,
    SqlSeam = 12,
    TestedBy = 13,
    DynamicCovered = 14,
    References = 15,
    RelatedMemory = 16,
    DependsOn = 17,
    RequiresEnv = 18,
    DispatchesTo = 19,
}

impl RelKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Defines,
            1 => Self::HasMethod,
            2 => Self::Calls,
            3 => Self::Imports,
            4 => Self::Inherits,
            5 => Self::Implements,
            6 => Self::Pyo3Seam,
            7 => Self::TauriIpcSeam,
            8 => Self::RpcSeam,
            9 => Self::McpSeam,
            10 => Self::HttpSeam,
            11 => Self::FfiSeam,
            12 => Self::SqlSeam,
            13 => Self::TestedBy,
            14 => Self::DynamicCovered,
            15 => Self::References,
            16 => Self::RelatedMemory,
            17 => Self::DependsOn,
            18 => Self::RequiresEnv,
            19 => Self::DispatchesTo,
            _ => Self::RelatedMemory,
        }
    }

    pub const fn is_seam(self) -> bool {
        matches!(
            self,
            Self::Pyo3Seam
                | Self::TauriIpcSeam
                | Self::RpcSeam
                | Self::McpSeam
                | Self::HttpSeam
                | Self::FfiSeam
                | Self::SqlSeam
        )
    }

    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Defines => "def",
            Self::HasMethod => "has",
            Self::Calls => "",
            Self::Imports => "imp",
            Self::Inherits => "inh",
            Self::Implements => "impl",
            Self::Pyo3Seam => ":p",
            Self::TauriIpcSeam => ":t",
            Self::RpcSeam => ":r",
            Self::McpSeam => ":m",
            Self::HttpSeam => ":h",
            Self::FfiSeam => ":f",
            Self::SqlSeam => ":q",
            Self::TestedBy => ":T",
            Self::DynamicCovered => ":D",
            Self::References => "ref",
            Self::RelatedMemory => "mem",
            Self::DependsOn => "dep",
            Self::RequiresEnv => "env",
            Self::DispatchesTo => "disp",
        }
    }

    pub const fn seam_name(self) -> Option<&'static str> {
        match self {
            Self::Pyo3Seam => Some("pyo3"),
            Self::TauriIpcSeam => Some("tauri"),
            Self::RpcSeam => Some("rpc"),
            Self::McpSeam => Some("mcp"),
            Self::HttpSeam => Some("http"),
            Self::FfiSeam => Some("ffi"),
            Self::SqlSeam => Some("sql"),
            _ => None,
        }
    }

    pub const fn base_weight(self) -> f32 {
        match self {
            Self::Pyo3Seam
            | Self::TauriIpcSeam
            | Self::RpcSeam
            | Self::McpSeam
            | Self::HttpSeam
            | Self::FfiSeam
            | Self::SqlSeam => 1.0,
            Self::Calls | Self::Implements | Self::Inherits | Self::HasMethod => 0.95,
            Self::Imports
            | Self::Defines
            | Self::References
            | Self::DependsOn
            | Self::DispatchesTo => 0.85,
            Self::TestedBy | Self::DynamicCovered => 0.80,
            Self::RequiresEnv => 0.75,
            Self::RelatedMemory => 0.70,
        }
    }
}

/// Edge provenance levels matching the 2-bit CSR field.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[repr(u8)]
pub enum Provenance {
    CompilerProven = 0,
    Extracted = 1,
    Inferred = 2,
    DynamicCovered = 3,
}

impl Provenance {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Self {
        match code & 0x03 {
            0 => Self::CompilerProven,
            1 => Self::Extracted,
            2 => Self::Inferred,
            _ => Self::DynamicCovered,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::CompilerProven => "COMPILER_PROVEN",
            Self::Extracted => "EXTRACTED",
            Self::Inferred => "INFERRED",
            Self::DynamicCovered => "DYNAMIC_COVERED",
        }
    }

    pub const fn multiplier(self) -> f32 {
        match self {
            Self::CompilerProven => 1.0,
            Self::DynamicCovered => 0.98,
            Self::Extracted => 0.92,
            Self::Inferred => 0.65,
        }
    }
}

/// Packed 4-byte edge metadata stored directly alongside CSR targets.
/// Layout: `[rel_kind: 6b | provenance: 2b | confidence_q8: 8b | flags: 16b]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct PackedEdgeMeta(pub u32);

impl PackedEdgeMeta {
    pub fn pack(rel: RelKind, prov: Provenance, confidence: f32, flags: u16) -> Self {
        let rel_bits = u32::from(rel.code() & 0x3F);
        let prov_bits = u32::from(prov.code() & 0x03) << 6;
        let q8 = (confidence.clamp(0.0, 1.0) * 255.0).round() as u32;
        let conf_bits = (q8 & 0xFF) << 8;
        let flag_bits = u32::from(flags) << 16;
        Self(rel_bits | prov_bits | conf_bits | flag_bits)
    }

    pub fn rel_kind(self) -> RelKind {
        RelKind::from_code((self.0 & 0x3F) as u8)
    }

    pub fn provenance(self) -> Provenance {
        Provenance::from_code(((self.0 >> 6) & 0x03) as u8)
    }

    pub fn confidence(self) -> f32 {
        ((self.0 >> 8) & 0xFF) as f32 / 255.0
    }

    pub fn flags(self) -> u16 {
        (self.0 >> 16) as u16
    }

    pub fn effective_weight(self) -> f32 {
        let base = self.rel_kind().base_weight();
        let mult = self.provenance().multiplier();
        (base * mult * self.confidence().max(0.1)).clamp(0.05, 1.0)
    }
}

/// Symbol bitflags for seams, visibility, and security-surface classification.
pub mod sym_flags {
    pub const PUBLIC: u16 = 1 << 0;
    pub const ASYNC: u16 = 1 << 1;
    pub const IS_TEST: u16 = 1 << 2;
    pub const PYO3_EXPORT: u16 = 1 << 3;
    pub const TAURI_CMD: u16 = 1 << 4;
    pub const MCP_TOOL: u16 = 1 << 5;
    pub const HTTP_ROUTE: u16 = 1 << 6;
    pub const RPC_HANDLER: u16 = 1 << 7;
    pub const FFI_EXTERN: u16 = 1 << 8;
    pub const SQL_ENTITY: u16 = 1 << 9;
    pub const UNSAFE_BLOCK: u16 = 1 << 10;
    pub const PROCESS_EXEC: u16 = 1 << 11;
    pub const FS_IO: u16 = 1 << 12;
    pub const CRYPTO_AUTH: u16 = 1 << 13;
}

/// Derive canonical `@surf:*` security-surface signal tags from symbol flags and extras.
pub fn surface_tags(flags: u16, extra: &[String]) -> Vec<String> {
    let mut tags: BTreeSet<String> = BTreeSet::new();
    if flags & sym_flags::PYO3_EXPORT != 0 {
        tags.insert("@surf:pyo3_ffi".to_owned());
    }
    if flags & sym_flags::TAURI_CMD != 0 {
        tags.insert("@surf:tauri_ipc".to_owned());
    }
    if flags & sym_flags::MCP_TOOL != 0 {
        tags.insert("@surf:mcp_tool".to_owned());
    }
    if flags & sym_flags::HTTP_ROUTE != 0 {
        tags.insert("@surf:http_route".to_owned());
    }
    if flags & sym_flags::RPC_HANDLER != 0 {
        tags.insert("@surf:rpc_endpoint".to_owned());
    }
    if flags & sym_flags::FFI_EXTERN != 0 {
        tags.insert("@surf:extern_ffi".to_owned());
    }
    if flags & sym_flags::SQL_ENTITY != 0 {
        tags.insert("@surf:sql_query".to_owned());
    }
    if flags & sym_flags::UNSAFE_BLOCK != 0 {
        tags.insert("@surf:unsafe_block".to_owned());
    }
    if flags & sym_flags::PROCESS_EXEC != 0 {
        tags.insert("@surf:process_exec".to_owned());
    }
    if flags & sym_flags::FS_IO != 0 {
        tags.insert("@surf:fs_io".to_owned());
    }
    if flags & sym_flags::CRYPTO_AUTH != 0 {
        tags.insert("@surf:crypto_auth".to_owned());
    }
    for item in extra {
        if item.starts_with("@surf:") {
            tags.insert(item.clone());
        } else if !item.trim().is_empty() {
            tags.insert(format!("@surf:{}", item.trim()));
        }
    }
    tags.into_iter().collect()
}

/// Extracted symbol before CSR packing.
#[derive(Clone, Debug)]
pub struct ExtractedSymbol {
    pub local_idx: usize,
    pub parent_local_idx: Option<usize>,
    pub name: String,
    pub qualname: String,
    pub signature: String,
    pub start_line: u32,
    pub end_line: u32,
    pub kind: SymKind,
    pub lang: Lang,
    pub flags: u16,
    pub ast_hash: u64,
    pub base_names: Vec<String>,
    pub surface_hints: Vec<String>,
}

/// Call site discovered inside a symbol body.
#[derive(Clone, Debug)]
pub struct ExtractedCallSite {
    pub caller_local_idx: usize,
    pub callee_name: String,
    pub receiver_hint: Option<String>,
    pub line: u32,
    pub is_self_or_this: bool,
}

/// Kind of symbol binding introduced by an import statement.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ImportBindingKind {
    /// Named import (`import { orig as local } from "./m"`, `const { orig: local } = require("./m")`).
    Named,
    /// Default import (`import local from "./m"`, `const local = require("./m")`).
    Default,
    /// Namespace import (`import * as local from "./m"`).
    Namespace,
}

/// Local identifier binding introduced by an import statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractedImportBinding {
    pub local_name: String,
    /// Original exported name (`None` for `Default` / `Namespace`).
    pub imported_name: Option<String>,
    pub kind: ImportBindingKind,
}

/// Import statement discovered in a source file.
#[derive(Clone, Debug)]
pub struct ExtractedImport {
    pub raw_module: String,
    pub imported_names: Vec<String>,
    pub bindings: Vec<ExtractedImportBinding>,
    pub line: u32,
}

/// Export or re-export declaration discovered in a source file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractedExport {
    /// Publicly exported name (`"default"` for default exports, `"*"` for wildcard re-exports).
    pub exported_name: String,
    /// Local symbol name (or original name in `reexport_module`, `"default"`, or `"*"`).
    pub local_name: String,
    /// Direct symbol `local_idx` when wrapping an inline/anonymous declaration.
    pub target_local_idx: Option<usize>,
    /// Source module specifier for re-exports (`export { a as b } from "./x"`, `export * from "./x"`).
    pub reexport_module: Option<String>,
    /// True for namespace re-exports (`export * as ns from "./x"`).
    pub is_namespace: bool,
}

/// Local destructuring or alias binding from an identifier/member chain
/// (e.g. `const { group, indent: ind } = builders;` or `const { group } = doc.builders;`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractedLocalAlias {
    pub local_name: String,
    pub source_chain: String,
    pub property: Option<String>,
}

/// Seam directive or registration detected in AST/source.
#[derive(Clone, Debug)]
pub struct ExtractedSeamMarker {
    pub kind: SeamMarkerKind,
    pub key: String,
    pub owner_local_idx: usize,
    pub role: SeamRole,
    pub line: u32,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SeamMarkerKind {
    Pyo3,
    TauriCmd,
    RpcMethod,
    McpTool,
    HttpRoute,
    ExternC,
    SqlTable,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SeamRole {
    Provider,
    Consumer,
}

/// Non-call identifier reference discovered inside a symbol body (used for rare-symbol fallback).
#[derive(Clone, Debug)]
pub struct ExtractedLiteralRef {
    pub caller_local_idx: usize,
    pub ident: String,
    pub line: u32,
}

/// Complete extraction record for one file.
#[derive(Clone, Debug)]
pub struct ExtractedFile {
    pub rel_path: String,
    pub lang: Lang,
    pub blake3_hash: [u8; 32],
    pub line_count: u32,
    pub is_test_file: bool,
    pub symbols: Vec<ExtractedSymbol>,
    pub imports: Vec<ExtractedImport>,
    pub exports: Vec<ExtractedExport>,
    pub local_aliases: Vec<ExtractedLocalAlias>,
    pub calls: Vec<ExtractedCallSite>,
    pub seams: Vec<ExtractedSeamMarker>,
    pub literal_refs: Vec<ExtractedLiteralRef>,
}

/// Resolved edge between two graph symbols.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolvedEdge {
    pub src_sym_id: u32,
    pub dst_sym_id: u32,
    pub meta: PackedEdgeMeta,
}

/// Exact verified span hydrated from disk under containment checks.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HydratedSpan {
    pub sym_handle: String,
    pub sym_id: u32,
    pub qualname: String,
    pub relative_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub file_blake3: String,
    pub text: String,
    pub truncated: bool,
}

/// Bounded, line-numbered Markdown section slice (`<= 8000` chars) hydrated under containment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SectionSlice {
    pub section_handle: String,
    pub sym_id: u32,
    pub title: String,
    pub relative_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub file_blake3: String,
    pub text: String,
    pub truncated: bool,
}

/// Engine runtime status summary.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GraphStatus {
    pub epoch: u64,
    pub merkle_root: String,
    pub file_count: usize,
    pub symbol_count: usize,
    pub edge_count: usize,
    pub overlay_tombstoned_syms: usize,
    pub overlay_added_syms: usize,
    pub scip_edges: usize,
    pub dynamic_coverage_edges: usize,
    pub community_count: usize,
}
