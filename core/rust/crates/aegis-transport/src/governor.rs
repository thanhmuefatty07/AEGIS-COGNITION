//! Persisted SQLite WAL regulatory airtime & minor-currency tariff governor.
//!
//! Enforces fail-closed legal radio & billing ceilings across process restarts:
//! - Vietnam MIC `VN_MIC_AS923_2`: <= 14 dBm (25 mW ERP) Tier 1, 1% duty cycle (`36,000 ms/hr`)
//! - US FCC `US_FCC_915`: <= 400 ms/20s per-channel dwell, hard-blocking SF11/SF12 @ 125 kHz
//! - EU ETSI `EU_ETSI_868`: Band K (0.1% / 14 dBm), Band L/M (1% / 14 dBm), Band Q (10% / 27 dBm)
//! - FCC Part 97 Amateur (`US_FCC_PART97_AMATEUR` / 144–148, 420–450 MHz): blocks encryption
//! - SDR TX interlock: RX-only default unless `LAB_COAX_ONLY` + `coax_interlock_confirmed`
//! - Minor-currency SMS/SBD tariff ceilings

use crate::adapter::RegulatoryProfile;
use crate::error::TransportError;
use parking_lot_or_std::Mutex;
use rusqlite::{Connection, params};
use std::path::Path;

mod parking_lot_or_std {
    pub use std::sync::Mutex;
}

/// Policy configuration bound to a `PersistedTransportGovernor` connection key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GovernorPolicy {
    pub connection_id: String,
    pub transport_class: String,
    pub regulatory_profile: RegulatoryProfile,
    pub max_tx_power_dbm: i32,
    pub duty_cycle_ppm: u32,
    pub dwell_time_ms_cap: u32,
    pub tariff_cap_minor_units: Option<u64>,
    pub tier2_declaration_id: Option<String>,
    pub coax_interlock_confirmed: bool,
}

/// Thread-safe SQLite WAL-persisted airtime and tariff governor.
pub struct PersistedTransportGovernor {
    conn: Mutex<Connection>,
}

impl PersistedTransportGovernor {
    /// Opens (or creates) a SQLite WAL governor database (`":memory:"` supported for ephemeral runs).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TransportError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS governor_airtime_ledger (
                 entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 connection_id TEXT NOT NULL,
                 subband_key TEXT NOT NULL,
                 tx_started_at_ms INTEGER NOT NULL,
                 airtime_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS governor_airtime_idx
                 ON governor_airtime_ledger(connection_id, subband_key, tx_started_at_ms);
             CREATE TABLE IF NOT EXISTS governor_tariff_ledger (
                 entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 connection_id TEXT NOT NULL,
                 recorded_at_ms INTEGER NOT NULL,
                 cost_minor_units INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS governor_tariff_idx
                 ON governor_tariff_ledger(connection_id, recorded_at_ms);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_in_memory() -> Result<Self, TransportError> {
        Self::open(":memory:")
    }

    fn resolve_window(
        policy: &GovernorPolicy,
        freq_khz: u32,
        sf: u8,
        bw_khz: u32,
        tx_power_dbm: i32,
        airtime_ms: u64,
    ) -> Result<(String, u64, Option<u64>), TransportError> {
        if matches!(policy.transport_class.as_str(), "sms" | "sbd")
            && policy.tariff_cap_minor_units.is_none()
        {
            return Err(TransportError::RegulatoryBlocked(
                "metered sms/sbd connections require tariff_cap_minor_units".to_string(),
            ));
        }
        match policy.regulatory_profile {
            RegulatoryProfile::VnMicAs923_2 => {
                if freq_khz != 0 && !(920_000..=923_000).contains(&freq_khz) {
                    return Err(TransportError::RegulatoryBlocked(format!(
                        "VN_MIC_AS923_2 requires 920000..=923000 kHz (got {freq_khz})"
                    )));
                }
                let tier2 = policy
                    .tier2_declaration_id
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let legal_cap = if tier2 { 25 } else { 14 };
                if policy.max_tx_power_dbm > legal_cap || tx_power_dbm > legal_cap {
                    return Err(TransportError::RegulatoryBlocked(format!(
                        "VN_MIC_AS923_2 {} hard-caps TX power at <= {legal_cap} dBm",
                        if tier2 { "Tier 2" } else { "Tier 1" }
                    )));
                }
                if policy.duty_cycle_ppm == 0 || policy.duty_cycle_ppm > 10_000 {
                    return Err(TransportError::RegulatoryBlocked(
                        "VN_MIC_AS923_2 enforces <= 1% (10000 ppm) duty cycle".to_string(),
                    ));
                }
                let cap_ms =
                    (3_600_000u64 * u64::from(policy.duty_cycle_ppm.min(10_000))) / 1_000_000;
                Ok(("AS923_2".to_string(), 3_600_000, Some(cap_ms)))
            }
            RegulatoryProfile::UsFcc915 => {
                if freq_khz != 0 && !(902_000..=928_000).contains(&freq_khz) {
                    return Err(TransportError::RegulatoryBlocked(format!(
                        "US_FCC_915 requires 902000..=928000 kHz (got {freq_khz})"
                    )));
                }
                if policy.max_tx_power_dbm > 30 || tx_power_dbm > 30 {
                    return Err(TransportError::RegulatoryBlocked(
                        "US_FCC_915 caps conducted TX power at <= 30 dBm".to_string(),
                    ));
                }
                if bw_khz <= 125 && sf >= 11 {
                    return Err(TransportError::RegulatoryBlocked(
                        "US_FCC_915 hard-blocks SF11/SF12 @ 125 kHz".to_string(),
                    ));
                }
                let dwell_cap = u64::from(policy.dwell_time_ms_cap.min(400));
                if airtime_ms > dwell_cap {
                    return Err(TransportError::RegulatoryBlocked(format!(
                        "US_FCC_915 packet airtime {airtime_ms} ms > {dwell_cap} ms dwell limit"
                    )));
                }
                Ok((format!("FCC_CH_{freq_khz}"), 20_000, Some(dwell_cap)))
            }
            RegulatoryProfile::EuEtsi868 => {
                if (863_000..=865_000).contains(&freq_khz) {
                    if tx_power_dbm > 14 {
                        return Err(TransportError::RegulatoryBlocked(format!(
                            "EU_ETSI_868 Band K (863-865 MHz) caps TX power at <= 14 dBm (got {tx_power_dbm} dBm)"
                        )));
                    }
                    let cap_ms =
                        (3_600_000u64 * u64::from(policy.duty_cycle_ppm.min(1_000))) / 1_000_000;
                    Ok(("ETSI_BAND_K".to_string(), 3_600_000, Some(cap_ms)))
                } else if (865_001..=868_600).contains(&freq_khz) {
                    if tx_power_dbm > 14 {
                        return Err(TransportError::RegulatoryBlocked(format!(
                            "EU_ETSI_868 Band L/M (865-868.6 MHz) caps TX power at <= 14 dBm (got {tx_power_dbm} dBm)"
                        )));
                    }
                    let cap_ms =
                        (3_600_000u64 * u64::from(policy.duty_cycle_ppm.min(10_000))) / 1_000_000;
                    Ok(("ETSI_BAND_L".to_string(), 3_600_000, Some(cap_ms)))
                } else if (869_400..=869_650).contains(&freq_khz) {
                    if tx_power_dbm > 27 {
                        return Err(TransportError::RegulatoryBlocked(format!(
                            "EU_ETSI_868 Band Q (869.4-869.65 MHz) caps TX power at <= 27 dBm (got {tx_power_dbm} dBm)"
                        )));
                    }
                    let cap_ms =
                        (3_600_000u64 * u64::from(policy.duty_cycle_ppm.min(100_000))) / 1_000_000;
                    Ok(("ETSI_BAND_Q".to_string(), 3_600_000, Some(cap_ms)))
                } else {
                    Err(TransportError::RegulatoryBlocked(format!(
                        "EU_ETSI_868 frequency {freq_khz} kHz outside Bands K/L/M/Q"
                    )))
                }
            }
            _ => Ok((
                policy.regulatory_profile.as_str().to_string(),
                3_600_000,
                None,
            )),
        }
    }

    /// Validates regulatory compliance and atomically debits rolling airtime & tariff budgets.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_and_charge(
        &self,
        policy: &GovernorPolicy,
        freq_khz: u32,
        sf: u8,
        bw_khz: u32,
        tx_power_dbm: i32,
        encrypted: bool,
        airtime_ms: u64,
        cost_minor_units: u64,
        now_ms: u64,
    ) -> Result<Option<u64>, TransportError> {
        let is_amateur = policy.regulatory_profile == RegulatoryProfile::UsFccPart97Amateur
            || (144_000..=148_000).contains(&freq_khz)
            || (420_000..=450_000).contains(&freq_khz);
        if is_amateur && encrypted {
            return Err(TransportError::RegulatoryBlocked(
                "FCC Part 97 prohibits encrypted/obscured messages on amateur bands".to_string(),
            ));
        }
        if policy.transport_class == "sdr"
            && (policy.regulatory_profile != RegulatoryProfile::LabCoaxOnly
                || !policy.coax_interlock_confirmed
                || tx_power_dbm > 15)
        {
            return Err(TransportError::SdrTxInterlockDenied(
                "SDR TX requires LAB_COAX_ONLY + coax_interlock_confirmed + <= 15 dBm",
            ));
        }
        if tx_power_dbm > policy.max_tx_power_dbm {
            return Err(TransportError::RegulatoryBlocked(format!(
                "TX power {tx_power_dbm} dBm exceeds cap {} dBm",
                policy.max_tx_power_dbm
            )));
        }

        let (subband_key, window_ms, cap_opt) =
            Self::resolve_window(policy, freq_khz, sf, bw_khz, tx_power_dbm, airtime_ms)?;

        let mut guard = self
            .conn
            .lock()
            .map_err(|_| TransportError::Unavailable("governor mutex poisoned".to_string()))?;
        let tx = guard.transaction()?;

        let remaining_airtime = if let Some(cap_ms) = cap_opt {
            let cutoff = i64::try_from(now_ms.saturating_sub(window_ms)).unwrap_or(0);
            let used_i64: i64 = tx.query_row(
                "SELECT COALESCE(SUM(airtime_ms), 0)
                 FROM governor_airtime_ledger
                 WHERE connection_id = ?1 AND subband_key = ?2 AND tx_started_at_ms >= ?3",
                params![policy.connection_id, subband_key, cutoff],
                |row| row.get(0),
            )?;
            let used = u64::try_from(used_i64).unwrap_or(u64::MAX);
            if used.saturating_add(airtime_ms) > cap_ms {
                return Err(TransportError::BudgetExhausted(format!(
                    "{} budget exhausted: used {used} + req {airtime_ms} > cap {cap_ms} ms",
                    subband_key
                )));
            }
            if airtime_ms > 0 {
                tx.execute(
                    "INSERT INTO governor_airtime_ledger (connection_id, subband_key, tx_started_at_ms, airtime_ms)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![
                        policy.connection_id,
                        subband_key,
                        i64::try_from(now_ms).unwrap_or(i64::MAX),
                        i64::try_from(airtime_ms).unwrap_or(i64::MAX),
                    ],
                )?;
            }
            Some(cap_ms - (used + airtime_ms))
        } else {
            None
        };

        if let Some(cap_minor) = policy.tariff_cap_minor_units {
            let used_i64: i64 = tx.query_row(
                "SELECT COALESCE(SUM(cost_minor_units), 0)
                 FROM governor_tariff_ledger WHERE connection_id = ?1",
                params![policy.connection_id],
                |row| row.get(0),
            )?;
            let used = u64::try_from(used_i64).unwrap_or(u64::MAX);
            if used.saturating_add(cost_minor_units) > cap_minor {
                return Err(TransportError::BudgetExhausted(format!(
                    "tariff budget exceeded: used {used} + req {cost_minor_units} > cap {cap_minor}"
                )));
            }
            if cost_minor_units > 0 {
                tx.execute(
                    "INSERT INTO governor_tariff_ledger (connection_id, recorded_at_ms, cost_minor_units)
                     VALUES (?1, ?2, ?3)",
                    params![
                        policy.connection_id,
                        i64::try_from(now_ms).unwrap_or(i64::MAX),
                        i64::try_from(cost_minor_units).unwrap_or(i64::MAX),
                    ],
                )?;
            }
        }

        tx.commit()?;
        Ok(remaining_airtime)
    }

    pub fn remaining_airtime_ms(
        &self,
        policy: &GovernorPolicy,
        freq_khz: u32,
        now_ms: u64,
    ) -> Result<Option<u64>, TransportError> {
        let (subband_key, window_ms, cap_opt) =
            Self::resolve_window(policy, freq_khz, 7, 125, policy.max_tx_power_dbm, 0)?;
        let Some(cap_ms) = cap_opt else {
            return Ok(None);
        };
        let guard = self
            .conn
            .lock()
            .map_err(|_| TransportError::Unavailable("governor mutex poisoned".to_string()))?;
        let cutoff = i64::try_from(now_ms.saturating_sub(window_ms)).unwrap_or(0);
        let used_i64: i64 = guard.query_row(
            "SELECT COALESCE(SUM(airtime_ms), 0)
             FROM governor_airtime_ledger
             WHERE connection_id = ?1 AND subband_key = ?2 AND tx_started_at_ms >= ?3",
            params![policy.connection_id, subband_key, cutoff],
            |row| row.get(0),
        )?;
        let used = u64::try_from(used_i64).unwrap_or(u64::MAX);
        Ok(Some(cap_ms.saturating_sub(used)))
    }
}
