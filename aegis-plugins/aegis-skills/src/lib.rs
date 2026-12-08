use pulldown_cmark::{Event, HeadingLevel, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SkillError {
    #[error("invalid skill")]
    InvalidSkill,
    #[error("skill exceeds token budget")]
    TokenBudgetExceeded,
    #[error("skill not found")]
    NotFound,
    #[error("skill lock verification failed: {0}")]
    LockMismatch(String),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub version: String,
    pub content: String,
    pub content_hash: [u8; 32],
}

#[derive(Clone, Debug, Default)]
pub struct SkillsRegistry {
    skills: BTreeMap<String, Skill>,
}

impl Skill {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        version: impl Into<String>,
        content: impl Into<String>,
    ) -> Result<Self, SkillError> {
        let content = content.into();
        if content.trim().is_empty() {
            return Err(SkillError::InvalidSkill);
        }
        if estimate_tokens(&content) > 2_000 {
            return Err(SkillError::TokenBudgetExceeded);
        }
        let mut skill = Self {
            name: name.into(),
            description: description.into(),
            version: version.into(),
            content,
            content_hash: [0; 32],
        };
        if skill.name.trim().is_empty() || skill.version.trim().is_empty() {
            return Err(SkillError::InvalidSkill);
        }
        skill.content_hash = skill.compute_hash();
        Ok(skill)
    }

    pub fn headings(&self) -> Vec<String> {
        Parser::new(&self.content)
            .filter_map(|event| match event {
                Event::Text(text) => Some(text.to_string()),
                _ => None,
            })
            .collect()
    }

    pub fn compute_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"aegis-skill-v1");
        hasher.update(self.name.as_bytes());
        hasher.update(self.version.as_bytes());
        hasher.update(self.content.as_bytes());
        *hasher.finalize().as_bytes()
    }
}

impl SkillsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_builtin_skills() -> Result<Self, SkillError> {
        let mut registry = Self::new();
        for skill in builtin_skills()? {
            registry.register(skill)?;
        }
        Ok(registry)
    }

    pub fn register(&mut self, skill: Skill) -> Result<(), SkillError> {
        if skill.content_hash != skill.compute_hash() {
            return Err(SkillError::InvalidSkill);
        }
        self.skills.insert(skill.name.clone(), skill);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Result<&Skill, SkillError> {
        self.skills.get(name).ok_or(SkillError::NotFound)
    }

    pub fn select_for_task(&self, task: &str, max_skills: usize) -> Vec<&Skill> {
        let task = task.to_ascii_lowercase();
        let mut scored = self
            .skills
            .values()
            .map(|skill| {
                let haystack = format!("{} {} {}", skill.name, skill.description, skill.content)
                    .to_ascii_lowercase();
                let score = task
                    .split_whitespace()
                    .filter(|term| haystack.contains(term))
                    .count();
                (score, skill)
            })
            .filter(|(score, _)| *score > 0)
            .collect::<Vec<_>>();
        scored.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then_with(|| left.1.name.cmp(&right.1.name))
        });
        scored
            .into_iter()
            .take(max_skills)
            .map(|(_, skill)| skill)
            .collect()
    }
}

pub fn estimate_tokens(content: &str) -> usize {
    content.split_whitespace().count()
}

pub fn builtin_skills() -> Result<Vec<Skill>, SkillError> {
    Ok(vec![
        Skill::new(
            "search-sdk-skill",
            "Compose search primitives",
            "0.1.0",
            include_str!("../skills/search-sdk-skill/SKILL.md"),
        )?,
        Skill::new(
            "browser-skill",
            "Automate browser tasks",
            "0.1.0",
            include_str!("../skills/browser-skill/SKILL.md"),
        )?,
        Skill::new(
            "sandbox-skill",
            "Write restricted sandbox code",
            "0.1.0",
            include_str!("../skills/sandbox-skill/SKILL.md"),
        )?,
        Skill::new(
            "research-skill",
            "Run deep research loops",
            "0.1.0",
            include_str!("../skills/research-skill/SKILL.md"),
        )?,
        Skill::new(
            "evidence-retrieval-skill",
            "Use HotEvidenceIndex candidates",
            "0.1.0",
            include_str!("../skills/evidence-retrieval-skill/SKILL.md"),
        )?,
        Skill::new(
            "design-agent-skill",
            "Autonomous UI/UX design routing, DESIGN.md memory, a11y, and critique",
            "0.1.0",
            include_str!("../skills/design-agent-skill/SKILL.md"),
        )?,
    ])
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Compute a lowercase FIPS 180-4 SHA-256 hex digest without adding external crate dependencies.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for chunk in blocks {
        let mut w = [0u32; 64];
        let (words, _) = chunk.as_chunks::<4>();
        for (idx, word) in words.iter().enumerate() {
            w[idx] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (dst, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *dst = dst.wrapping_add(add);
        }
    }

    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for word in state {
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SkillLockEntry {
    pub source: String,
    pub commit: String,
    pub skill_path: String,
    pub computed_hash: String,
}

/// Deterministic schema-v2 skill lockfile aligned with `skills-lock.json` pinning.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SkillsLockfile {
    pub schema_version: u32,
    pub skills: BTreeMap<String, SkillLockEntry>,
}

impl Default for SkillsLockfile {
    fn default() -> Self {
        Self {
            schema_version: 2,
            skills: BTreeMap::new(),
        }
    }
}

impl SkillsLockfile {
    pub fn record_skill(
        &mut self,
        skill: &Skill,
        source: impl Into<String>,
        commit: impl Into<String>,
        skill_path: impl Into<String>,
    ) {
        self.skills.insert(
            skill.name.clone(),
            SkillLockEntry {
                source: source.into(),
                commit: commit.into(),
                skill_path: skill_path.into(),
                computed_hash: sha256_hex(skill.content.as_bytes()),
            },
        );
    }

    /// Fail-closed verification: both schema version == 2, entry existence, and SHA-256 must match.
    pub fn verify_skill(&self, skill: &Skill) -> Result<(), SkillError> {
        if self.schema_version != 2 {
            return Err(SkillError::LockMismatch(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        let entry = self.skills.get(&skill.name).ok_or_else(|| {
            SkillError::LockMismatch(format!("missing lock entry for '{}'", skill.name))
        })?;
        let actual = sha256_hex(skill.content.as_bytes());
        if !actual.eq_ignore_ascii_case(entry.computed_hash.trim()) {
            return Err(SkillError::LockMismatch(format!(
                "sha256 mismatch for '{}'",
                skill.name
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Bm25RouteMatch {
    pub name: String,
    pub score: f64,
    pub content_sha256: String,
    pub estimated_tokens: usize,
}

/// External Okapi BM25 skill router with SHA-256 mirror deduplication and stub filtering.
#[derive(Clone, Debug)]
pub struct Bm25SkillRouter {
    docs: Vec<(Skill, Vec<String>, String)>,
    seen_hashes: BTreeSet<String>,
    doc_freq: BTreeMap<String, usize>,
    avg_doc_len: f64,
    min_words: usize,
}

impl Default for Bm25SkillRouter {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Bm25SkillRouter {
    pub fn new(min_words: usize) -> Self {
        Self {
            docs: Vec::new(),
            seen_hashes: BTreeSet::new(),
            doc_freq: BTreeMap::new(),
            avg_doc_len: 0.0,
            min_words,
        }
    }

    pub fn len(&self) -> usize {
        self.docs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }

    /// Register a skill, returning `Ok(true)` if indexed or `Ok(false)` if deduplicated/stub-filtered.
    pub fn add_skill(&mut self, skill: Skill) -> Result<bool, SkillError> {
        if skill.content_hash != skill.compute_hash() {
            return Err(SkillError::InvalidSkill);
        }
        if estimate_tokens(&skill.content) < self.min_words {
            return Ok(false);
        }
        let digest = sha256_hex(skill.content.trim().as_bytes());
        if !self.seen_hashes.insert(digest.clone()) {
            return Ok(false);
        }
        let haystack = format!("{} {} {}", skill.name, skill.description, skill.content);
        let terms = tokenize_terms(&haystack);
        let unique: BTreeSet<&str> = terms.iter().map(String::as_str).collect();
        for term in unique {
            *self.doc_freq.entry(term.to_string()).or_insert(0) += 1;
        }
        self.docs.push((skill, terms, digest));
        let total_len: usize = self.docs.iter().map(|(_, t, _)| t.len()).sum();
        self.avg_doc_len = total_len as f64 / self.docs.len() as f64;
        Ok(true)
    }

    pub fn route(&self, query: &str, top_k: usize) -> Vec<Bm25RouteMatch> {
        if top_k == 0 || self.docs.is_empty() {
            return Vec::new();
        }
        let query_terms = tokenize_terms(query);
        if query_terms.is_empty() {
            return Vec::new();
        }
        let n = self.docs.len() as f64;
        let avg_dl = self.avg_doc_len.max(1.0);
        let k1 = 1.2_f64;
        let b = 0.75_f64;

        let mut scored: Vec<Bm25RouteMatch> = self
            .docs
            .iter()
            .filter_map(|(skill, doc_terms, digest)| {
                let dl = doc_terms.len().max(1) as f64;
                let mut tf_map: BTreeMap<&str, usize> = BTreeMap::new();
                for t in doc_terms {
                    *tf_map.entry(t.as_str()).or_insert(0) += 1;
                }
                let mut score = 0.0_f64;
                for qt in &query_terms {
                    let tf = *tf_map.get(qt.as_str()).unwrap_or(&0) as f64;
                    if tf == 0.0 {
                        continue;
                    }
                    let df = *self.doc_freq.get(qt).unwrap_or(&0) as f64;
                    let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                    let denom = tf + k1 * (1.0 - b + b * (dl / avg_dl));
                    score += idf * ((tf * (k1 + 1.0)) / denom);
                }
                if score > 0.0 {
                    Some(Bm25RouteMatch {
                        name: skill.name.clone(),
                        score,
                        content_sha256: digest.clone(),
                        estimated_tokens: estimate_tokens(&skill.content),
                    })
                } else {
                    None
                }
            })
            .collect();

        scored.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.name.cmp(&b.name))
        });
        scored.truncate(top_k);
        scored
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SkillSectionSlice {
    pub heading: String,
    pub body: String,
    pub estimated_tokens: usize,
    pub score: usize,
}

/// Split Markdown into heading sections and progressively pack top query-matching sections within `max_tokens`.
pub fn slice_markdown_sections(
    content: &str,
    query: &str,
    max_tokens: usize,
) -> Vec<SkillSectionSlice> {
    if max_tokens == 0 || content.trim().is_empty() {
        return Vec::new();
    }
    let query_terms: BTreeSet<String> = tokenize_terms(query).into_iter().collect();

    let mut sections: Vec<(String, String)> = Vec::new();
    let mut cur_heading = String::from("Overview");
    let mut cur_body = String::new();
    let mut in_heading = false;
    let mut pending_heading = String::new();

    for event in Parser::new(content) {
        match event {
            Event::Start(Tag::Heading {
                level: HeadingLevel::H1 | HeadingLevel::H2 | HeadingLevel::H3,
                ..
            }) => {
                if !cur_body.trim().is_empty() {
                    sections.push((cur_heading.clone(), cur_body.trim().to_string()));
                    cur_body.clear();
                }
                pending_heading.clear();
                in_heading = true;
            }
            Event::End(TagEnd::Heading(
                HeadingLevel::H1 | HeadingLevel::H2 | HeadingLevel::H3,
            )) => {
                in_heading = false;
                if !pending_heading.trim().is_empty() {
                    cur_heading = pending_heading.trim().to_string();
                }
            }
            Event::Text(t) | Event::Code(t) => {
                if in_heading {
                    if !pending_heading.is_empty() {
                        pending_heading.push(' ');
                    }
                    pending_heading.push_str(&t);
                } else {
                    cur_body.push_str(&t);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if !in_heading {
                    cur_body.push('\n');
                }
            }
            Event::End(TagEnd::Paragraph | TagEnd::Item | TagEnd::CodeBlock)
                if !in_heading && !cur_body.ends_with('\n') =>
            {
                cur_body.push('\n');
            }
            _ => {}
        }
    }
    if !cur_body.trim().is_empty() {
        sections.push((cur_heading, cur_body.trim().to_string()));
    }

    let mut scored: Vec<(usize, SkillSectionSlice)> = sections
        .into_iter()
        .enumerate()
        .map(|(idx, (heading, body))| {
            let section_terms = tokenize_terms(&format!("{heading} {body}"));
            let hits = section_terms
                .iter()
                .filter(|t| query_terms.contains(*t))
                .count()
                + usize::from(idx == 0);
            let tokens = estimate_tokens(&heading) + estimate_tokens(&body);
            (
                idx,
                SkillSectionSlice {
                    heading,
                    body,
                    estimated_tokens: tokens.max(1),
                    score: hits,
                },
            )
        })
        .collect();

    scored.sort_by(|(idx_a, a), (idx_b, b)| {
        b.score
            .cmp(&a.score)
            .then_with(|| idx_a.cmp(idx_b))
    });

    let mut out = Vec::new();
    let mut used = 0usize;
    for (_, slice) in scored {
        if used + slice.estimated_tokens <= max_tokens {
            used += slice.estimated_tokens;
            out.push(slice);
        } else if out.is_empty() {
            // Keep first highest-signal section clamped to budget.
            let heading_tokens = estimate_tokens(&slice.heading);
            let allow_body = max_tokens.saturating_sub(heading_tokens);
            let truncated: Vec<&str> = slice.body.split_whitespace().take(allow_body).collect();
            let clamped_body = truncated.join(" ");
            let clamped_tokens = (heading_tokens + truncated.len()).min(max_tokens);
            out.push(SkillSectionSlice {
                heading: slice.heading,
                body: clamped_body,
                estimated_tokens: clamped_tokens,
                score: slice.score,
            });
            break;
        }
    }
    out
}

fn tokenize_terms(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| s.len() >= 2)
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_are_under_budget_and_selectable() {
        let registry = SkillsRegistry::with_builtin_skills().unwrap();
        assert_eq!(registry.skills.len(), 6);
        let selected = registry.select_for_task("browser research evidence", 3);
        assert!(!selected.is_empty());
        assert!(
            selected
                .iter()
                .all(|skill| estimate_tokens(&skill.content) < 2_000)
        );
        assert!(registry.get("design-agent-skill").is_ok());
    }

    #[test]
    fn lockfile_and_sha256_verify_or_fail_closed() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let skill = Skill::new("demo", "desc", "1.0.0", "# Demo\nSafe rule").unwrap();
        let mut lock = SkillsLockfile::default();
        lock.record_skill(&skill, "local", "abc123", "skills/demo/SKILL.md");
        assert!(lock.verify_skill(&skill).is_ok());

        let tampered = Skill::new("demo", "desc", "1.0.0", "# Demo\nTampered").unwrap();
        assert!(matches!(
            lock.verify_skill(&tampered),
            Err(SkillError::LockMismatch(_))
        ));
    }

    #[test]
    fn bm25_router_dedups_mirrors_and_section_slicer_caps_budget() {
        let mut router = Bm25SkillRouter::new(4);
        let a11y = Skill::new(
            "a11y-audit",
            "WCAG 2.2 AA accessibility focus trap",
            "1.0.0",
            "# Focus Trap\nEnsure modal dialog traps focus and closes on Escape.",
        )
        .unwrap();
        let mirror = Skill::new(
            "a11y-mirror",
            "Duplicate mirror",
            "1.0.0",
            "# Focus Trap\nEnsure modal dialog traps focus and closes on Escape.",
        )
        .unwrap();
        let stub = Skill::new("tiny-stub", "stub", "1.0.0", "short").unwrap();

        assert!(router.add_skill(a11y).unwrap());
        assert!(!router.add_skill(mirror).unwrap());
        assert!(!router.add_skill(stub).unwrap());
        assert_eq!(router.len(), 1);

        let hits = router.route("focus trap modal escape", 3);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "a11y-audit");

        let long_md = "# Intro\nOverview text here.\n## Modal Focus\nTrap tab focus inside dialog modal and restore trigger focus.\n## Animations\nKeep motion short.";
        let slices = slice_markdown_sections(long_md, "modal focus trap", 16);
        let total: usize = slices.iter().map(|s| s.estimated_tokens).sum();
        assert!(!slices.is_empty());
        assert!(total <= 16);
        assert_eq!(slices[0].heading, "Modal Focus");
    }
}
