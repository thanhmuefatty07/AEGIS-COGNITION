//! Bi-temporal validity, experiential `reflect` scoring, and automatic `ast_hash` staleness invalidation.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const HALF_LIFE_DEFAULT_DAYS: f64 = 30.0;
pub const MIN_REFLECT_CORROBORATION: u32 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReflectDisposition {
    NeutralUnverified,
    Corroborated,
    Contested,
    Deprecated,
    StaleCodeFingerprint,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReflectVerdict {
    pub sym_id: u32,
    pub disposition: ReflectDisposition,
    pub effective_score: f32,
    pub decayed_boost: f32,
    pub corroboration_count: u32,
    pub contradiction_count: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReflectRecord {
    pub supporting_outcomes: u32,
    pub contradicting_outcomes: u32,
    pub last_reflected_at_ms: u64,
    pub recorded_ast_hash: Option<u64>,
    #[serde(default)]
    pub stale: bool,
}

/// Bi-temporal store tracking experiential reflect outcomes keyed by `sym_id`.
#[derive(Clone, Debug, Default)]
pub struct BiTemporalReflectStore {
    records: BTreeMap<u32, ReflectRecord>,
}

impl BiTemporalReflectStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_outcome(
        &mut self,
        sym_id: u32,
        supporting: bool,
        observed_at_ms: u64,
        current_ast_hash: Option<u64>,
    ) -> ReflectVerdict {
        let entry = self.records.entry(sym_id).or_insert(ReflectRecord {
            supporting_outcomes: 0,
            contradicting_outcomes: 0,
            last_reflected_at_ms: observed_at_ms.max(1),
            recorded_ast_hash: current_ast_hash,
            stale: false,
        });
        if supporting {
            entry.supporting_outcomes = entry.supporting_outcomes.saturating_add(1);
        } else {
            entry.contradicting_outcomes = entry.contradicting_outcomes.saturating_add(1);
        }
        entry.last_reflected_at_ms = entry.last_reflected_at_ms.max(observed_at_ms);
        if current_ast_hash.is_some() {
            entry.recorded_ast_hash = current_ast_hash;
            entry.stale = false;
        }
        self.evaluate(sym_id, observed_at_ms, current_ast_hash)
    }

    pub fn invalidate_if_ast_changed(&mut self, sym_id: u32, new_ast_hash: u64) -> bool {
        if let Some(rec) = self.records.get_mut(&sym_id)
            && rec.recorded_ast_hash.is_some_and(|h| h != new_ast_hash)
        {
            rec.stale = true;
            return true;
        }
        false
    }

    /// Migrate a reflect record after symbol re-indexing, flagging staleness if its AST hash changed.
    pub fn transfer_with_ast_check(
        &mut self,
        old_sym_id: u32,
        new_sym_id: u32,
        new_ast_hash: u64,
    ) -> bool {
        let Some(mut rec) = self.records.remove(&old_sym_id) else {
            return false;
        };
        let changed = rec.recorded_ast_hash.is_some_and(|h| h != new_ast_hash);
        if changed {
            rec.stale = true;
        }
        self.records.insert(new_sym_id, rec);
        changed
    }

    /// Atomically remap all stored reflect records after CSR compaction renumbers `sym_id`s,
    /// dropping any tombstoned symbols absent from `old_to_new`.
    pub fn remap_sym_ids(&mut self, old_to_new: &BTreeMap<u32, u32>) {
        let prev = std::mem::take(&mut self.records);
        for (old_sid, rec) in prev {
            if let Some(&new_sid) = old_to_new.get(&old_sid) {
                self.records.insert(new_sid, rec);
            }
        }
    }

    pub fn evaluate(
        &self,
        sym_id: u32,
        now_ms: u64,
        current_ast_hash: Option<u64>,
    ) -> ReflectVerdict {
        let base = 0.75f32;
        let Some(rec) = self.records.get(&sym_id) else {
            return ReflectVerdict {
                sym_id,
                disposition: ReflectDisposition::NeutralUnverified,
                effective_score: base,
                decayed_boost: 0.0,
                corroboration_count: 0,
                contradiction_count: 0,
            };
        };
        if rec.stale
            || matches!(
                (current_ast_hash, rec.recorded_ast_hash),
                (Some(cur), Some(old)) if cur != old
            )
        {
            return ReflectVerdict {
                sym_id,
                disposition: ReflectDisposition::StaleCodeFingerprint,
                effective_score: (base * 0.25).clamp(0.0, 0.25),
                decayed_boost: 0.0,
                corroboration_count: rec.supporting_outcomes,
                contradiction_count: rec.contradicting_outcomes,
            };
        }
        let elapsed_days = (now_ms.saturating_sub(rec.last_reflected_at_ms) as f64) / 86_400_000.0;
        let decay = (-std::f64::consts::LN_2 * (elapsed_days / HALF_LIFE_DEFAULT_DAYS)).exp();

        if rec.supporting_outcomes > 0 && rec.contradicting_outcomes > 0 {
            let ratio = rec.supporting_outcomes as f64
                / (rec.supporting_outcomes + rec.contradicting_outcomes) as f64;
            let score = ((base as f64) * (0.40 + 0.35 * ratio)).clamp(0.0, 0.70) as f32;
            return ReflectVerdict {
                sym_id,
                disposition: ReflectDisposition::Contested,
                effective_score: score,
                decayed_boost: 0.0,
                corroboration_count: rec.supporting_outcomes,
                contradiction_count: rec.contradicting_outcomes,
            };
        }

        if rec.contradicting_outcomes > 0 {
            let raw_pen = 1.0 - (-0.45 * rec.contradicting_outcomes as f64).exp();
            let pen = (raw_pen * decay) as f32;
            let score = (base * (1.0 - 0.85 * pen)).clamp(0.0, 1.0);
            return ReflectVerdict {
                sym_id,
                disposition: ReflectDisposition::Deprecated,
                effective_score: score,
                decayed_boost: -pen,
                corroboration_count: 0,
                contradiction_count: rec.contradicting_outcomes,
            };
        }

        if rec.supporting_outcomes < MIN_REFLECT_CORROBORATION {
            return ReflectVerdict {
                sym_id,
                disposition: ReflectDisposition::NeutralUnverified,
                effective_score: base,
                decayed_boost: 0.0,
                corroboration_count: rec.supporting_outcomes,
                contradiction_count: 0,
            };
        }

        let raw_boost = (1.0 - (-0.30 * (rec.supporting_outcomes - 1) as f64).exp()).min(0.50);
        let decayed_boost = (raw_boost * decay) as f32;
        let effective_score = (base + (1.0 - base) * decayed_boost).clamp(0.0, 1.0);
        ReflectVerdict {
            sym_id,
            disposition: ReflectDisposition::Corroborated,
            effective_score,
            decayed_boost,
            corroboration_count: rec.supporting_outcomes,
            contradiction_count: 0,
        }
    }
}
