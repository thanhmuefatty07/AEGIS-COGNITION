//! Clean-room pure-Rust multi-provider OAuth token keeper core, RFC 9110 `Retry-After`
//! parser, monotonic `CancellationToken`, single-flight & cross-process advisory locking,
//! atomic `0o600` private JSON store with `.bak` & quarantine recovery, RFC 7636 PKCE S256
//! & loopback callback validator, RFC 8628 Device Flow poll-backoff state machine, and
//! hardened OpenSSH remote projection command builder.

use parking_lot::{Condvar, Mutex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const GENERIC_BACKOFF_SECONDS: f64 = 900.0;
pub const ROTATED_TOKEN_BACKOFF_SECONDS: f64 = 3600.0;
pub const PROACTIVE_REFRESH_LEAD_SECONDS: f64 = 900.0;
pub const MAX_REFRESHES_PER_PROVIDER_PER_CYCLE: usize = 3;
pub const MAX_RETRY_AFTER_SECONDS: f64 = 86_400.0;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, thiserror::Error)]
#[error("{message}")]
pub struct AuthKeeperError {
    pub code: String,
    pub message: String,
    pub retry_after_seconds: Option<f64>,
}

impl AuthKeeperError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retry_after_seconds: None,
        }
    }

    pub fn with_retry_after(
        code: impl Into<String>,
        message: impl Into<String>,
        retry_after_seconds: f64,
    ) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retry_after_seconds: Some(retry_after_seconds),
        }
    }
}

/// FIPS 180-4 SHA-256 digest with zero external dependencies.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |h: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    let (chunks, rem) = data.as_chunks::<64>();
    for block in chunks {
        compress(&mut h, block);
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        compress(&mut h, &tail);
        tail = [0u8; 64];
    }
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, &tail);

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// RFC 4648 Section 5 Base64url encoding without `=` padding.
pub fn base64url_encode_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    if rem.len() == 1 {
        let n = (rem[0] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
    } else if rem.len() == 2 {
        let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

/// Constant-time byte-slice equality preventing timing side channels on OAuth `state` / PKCE.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    // Prevent compiler short-circuit optimizations on the accumulated difference.
    std::hint::black_box(diff) == 0
}

/// RFC 7636 PKCE S256 code challenge (`BASE64URL-NO-PAD(SHA-256(ASCII(verifier)))`).
pub fn pkce_s256_challenge(verifier: &str) -> Result<String, AuthKeeperError> {
    if verifier.len() < 43 || verifier.len() > 128 {
        return Err(AuthKeeperError::new(
            "invalid_pkce_verifier",
            "PKCE code_verifier length must be within [43, 128] characters (RFC 7636)",
        ));
    }
    if !verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(AuthKeeperError::new(
            "invalid_pkce_verifier",
            "PKCE code_verifier must contain only RFC 7636 unreserved ASCII characters",
        ));
    }
    Ok(base64url_encode_no_pad(&sha256(verifier.as_bytes())))
}

pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    match pkce_s256_challenge(verifier) {
        Ok(actual) => constant_time_eq(actual.as_bytes(), expected_challenge.as_bytes()),
        Err(_) => false,
    }
}

/// Injective length-prefixed UTF-8 framing (`SEC-L0-008` / `SEC-SDK-013` parity with
/// `core/python/aegis/oauth_keeper.py`):
/// `b"aegis-oauth-secret-ref-v2:" || len(pk_utf8): || pk_utf8 || len(aid_utf8): || aid_utf8`
pub fn account_digest(provider_kind: &str, account_id: &str) -> String {
    let pk = provider_kind.as_bytes();
    let aid = account_id.as_bytes();
    let pk_len = pk.len().to_string();
    let aid_len = aid.len().to_string();
    let mut input =
        Vec::with_capacity(26 + pk_len.len() + 1 + pk.len() + aid_len.len() + 1 + aid.len());
    input.extend_from_slice(b"aegis-oauth-secret-ref-v2:");
    input.extend_from_slice(pk_len.as_bytes());
    input.push(b':');
    input.extend_from_slice(pk);
    input.extend_from_slice(aid_len.as_bytes());
    input.push(b':');
    input.extend_from_slice(aid);
    sha256_hex(&input)[..24].to_string()
}

pub fn secret_ref(provider_kind: &str, account_id: &str) -> String {
    format!(
        "os-keyring:oauth-keeper:{}",
        account_digest(provider_kind, account_id)
    )
}

fn unix_now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn unix_now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn parse_month(raw: &str) -> Option<u32> {
    match raw.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Exact Gregorian days since 1970-01-01 (Howard Hinnant civil-date algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn is_all_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn parse_hms(raw: &str) -> Option<(u32, u32, u32)> {
    let mut parts = raw.split(':');
    let h_raw = parts.next()?;
    let m_raw = parts.next()?;
    let s_raw = parts.next()?;
    if parts.next().is_some()
        || !is_all_ascii_digits(h_raw)
        || !is_all_ascii_digits(m_raw)
        || !is_all_ascii_digits(s_raw)
    {
        return None;
    }
    let h: u32 = h_raw.parse().ok()?;
    let m: u32 = m_raw.parse().ok()?;
    let s: u32 = s_raw.parse().ok()?;
    if h > 23 || m > 59 || s > 60 {
        return None;
    }
    Some((h, m, s.min(59)))
}

fn parse_tz_offset_secs(tz: &str) -> Option<i64> {
    let upper = tz.trim().to_ascii_uppercase();
    match upper.as_str() {
        "GMT" | "UTC" | "UT" | "Z" => return Some(0),
        "EST" => return Some(-5 * 3600),
        "EDT" => return Some(-4 * 3600),
        "CST" => return Some(-6 * 3600),
        "CDT" => return Some(-5 * 3600),
        "MST" => return Some(-7 * 3600),
        "MDT" => return Some(-6 * 3600),
        "PST" => return Some(-8 * 3600),
        "PDT" => return Some(-7 * 3600),
        _ => {}
    }
    let bytes = upper.as_bytes();
    if bytes.len() == 5 && (bytes[0] == b'+' || bytes[0] == b'-') {
        let sign: i64 = if bytes[0] == b'+' { 1 } else { -1 };
        let hh_s = std::str::from_utf8(&bytes[1..3]).ok()?;
        let mm_s = std::str::from_utf8(&bytes[3..5]).ok()?;
        if !is_all_ascii_digits(hh_s) || !is_all_ascii_digits(mm_s) {
            return None;
        }
        let hh: i64 = hh_s.parse().ok()?;
        let mm: i64 = mm_s.parse().ok()?;
        if hh <= 23 && mm <= 59 {
            return Some(sign * (hh * 3600 + mm * 60));
        }
    }
    None
}

fn expand_two_digit_year(raw: &str) -> Option<i64> {
    if !is_all_ascii_digits(raw) {
        return None;
    }
    let val: i64 = raw.parse().ok()?;
    if raw.len() == 4 {
        Some(val)
    } else if raw.len() == 2 {
        if val >= 50 {
            Some(1900 + val)
        } else {
            Some(2000 + val)
        }
    } else {
        None
    }
}

fn parse_day_token(raw: &str) -> Option<u32> {
    if !is_all_ascii_digits(raw) || raw.len() > 2 {
        return None;
    }
    raw.parse().ok()
}

fn parse_http_date_unix(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (year, month, day, h, m, s, tz_offset) = if let Some((_, rest)) = trimmed.split_once(',') {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() == 5 {
            // IMF-fixdate / RFC 1123 / RFC 2822: `06 Nov 1994 08:49:37 GMT`
            let day = parse_day_token(tokens[0])?;
            let month = parse_month(tokens[1])?;
            let year = expand_two_digit_year(tokens[2])?;
            let (h, m, s) = parse_hms(tokens[3])?;
            let tz_offset = parse_tz_offset_secs(tokens[4])?;
            (year, month, day, h, m, s, tz_offset)
        } else if tokens.len() == 3 {
            // Obsolete RFC 850: `06-Nov-94 08:49:37 GMT`
            let dmy: Vec<&str> = tokens[0].split('-').collect();
            if dmy.len() != 3 {
                return None;
            }
            let day = parse_day_token(dmy[0])?;
            let month = parse_month(dmy[1])?;
            let year = expand_two_digit_year(dmy[2])?;
            let (h, m, s) = parse_hms(tokens[1])?;
            let tz_offset = parse_tz_offset_secs(tokens[2])?;
            (year, month, day, h, m, s, tz_offset)
        } else {
            return None;
        }
    } else {
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() == 5 {
            // Either ANSI C `asctime()` (`Sun Nov  6 08:49:37 1994`, always UTC)
            // or comma-less RFC 1123 (`06 Nov 1994 08:49:37 GMT`).
            if let Some(month) = parse_month(tokens[1])
                && tokens[0].chars().all(|c| c.is_ascii_alphabetic())
            {
                let day = parse_day_token(tokens[2])?;
                let (h, m, s) = parse_hms(tokens[3])?;
                let year = expand_two_digit_year(tokens[4])?;
                (year, month, day, h, m, s, 0)
            } else {
                let day = parse_day_token(tokens[0])?;
                let month = parse_month(tokens[1])?;
                let year = expand_two_digit_year(tokens[2])?;
                let (h, m, s) = parse_hms(tokens[3])?;
                let tz_offset = parse_tz_offset_secs(tokens[4])?;
                (year, month, day, h, m, s, tz_offset)
            }
        } else {
            return None;
        }
    };

    let dim = days_in_month(year, month);
    if day == 0 || day > dim {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s) - tz_offset;
    Some(secs as f64)
}

/// Parse RFC 9110 `Retry-After` (delta-seconds or IMF-fixdate / RFC 850 / asctime HTTP-date)
/// without artificial sub-second caps. Naive `asctime()` dates are strictly interpreted as UTC.
pub fn parse_retry_after(header_value: Option<&str>, now_unix_secs: Option<f64>) -> Option<f64> {
    let raw = header_value?.trim();
    if raw.is_empty() {
        return None;
    }

    let is_unsigned_decimal = {
        let mut seen_dot = false;
        let mut has_digit = false;
        let mut valid = true;
        for b in raw.bytes() {
            if b.is_ascii_digit() {
                has_digit = true;
            } else if b == b'.' && !seen_dot && has_digit {
                seen_dot = true;
            } else {
                valid = false;
                break;
            }
        }
        valid && has_digit && !raw.ends_with('.')
    };

    if is_unsigned_decimal {
        let delta: f64 = raw.parse().ok()?;
        if !delta.is_finite() {
            return None;
        }
        return Some(delta.clamp(0.0, MAX_RETRY_AFTER_SECONDS));
    }

    let target_ts = parse_http_date_unix(raw)?;
    let now_ts = now_unix_secs.unwrap_or_else(unix_now_secs);
    if !now_ts.is_finite() {
        return None;
    }
    Some((target_ts - now_ts).clamp(0.0, MAX_RETRY_AFTER_SECONDS))
}

#[derive(Debug)]
struct CancelState {
    generation: u64,
    cancelled: bool,
}

/// Thread-safe monotonic cancellation fence with condvar wakeups.
#[derive(Clone, Debug)]
pub struct CancellationToken {
    inner: Arc<(Mutex<CancelState>, Condvar)>,
}

impl CancellationToken {
    pub fn new(generation: u64) -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(CancelState {
                    generation,
                    cancelled: false,
                }),
                Condvar::new(),
            )),
        }
    }

    pub fn generation(&self) -> u64 {
        self.inner.0.lock().generation
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.0.lock().cancelled
    }

    pub fn cancel(&self) -> u64 {
        let mut state = self.inner.0.lock();
        state.generation = state.generation.saturating_add(1);
        state.cancelled = true;
        let next_gen = state.generation;
        self.inner.1.notify_all();
        next_gen
    }

    pub fn reset_for_new_attempt(&self) -> u64 {
        let mut state = self.inner.0.lock();
        state.generation = state.generation.saturating_add(1);
        state.cancelled = false;
        state.generation
    }

    pub fn is_stale(&self, observed_generation: u64) -> bool {
        let state = self.inner.0.lock();
        state.cancelled || state.generation != observed_generation
    }

    /// Block up to `seconds`; returns `true` immediately if cancelled.
    pub fn wait_or_cancel(&self, seconds: f64) -> bool {
        const MAX_WAIT_SECS: f64 = 31_536_000.0;
        let wait_secs = if seconds.is_finite() && seconds > 0.0 {
            seconds.min(MAX_WAIT_SECS)
        } else {
            0.0
        };
        let mut state = self.inner.0.lock();
        if state.cancelled {
            return true;
        }
        if wait_secs == 0.0 {
            return false;
        }
        let duration = Duration::from_secs_f64(wait_secs);
        let Some(deadline) = Instant::now().checked_add(duration) else {
            return state.cancelled;
        };
        while !state.cancelled {
            let now = Instant::now();
            if now >= deadline {
                return state.cancelled;
            }
            let remaining = deadline.saturating_duration_since(now);
            let wait_res = self.inner.1.wait_for(&mut state, remaining);
            if wait_res.timed_out() {
                return state.cancelled;
            }
        }
        true
    }
}

/// Leak-free RAII in-process per-key single-flight lock registry.
#[derive(Clone, Debug, Default)]
pub struct InFlightRegistry {
    inner: Arc<(Mutex<HashSet<String>>, Condvar)>,
}

pub struct InFlightGuard {
    inner: Arc<(Mutex<HashSet<String>>, Condvar)>,
    key: Option<String>,
}

impl InFlightRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn acquire(&self, key: impl Into<String>) -> InFlightGuard {
        let key_str = key.into();
        let mut active = self.inner.0.lock();
        while active.contains(&key_str) {
            self.inner.1.wait(&mut active);
        }
        active.insert(key_str.clone());
        InFlightGuard {
            inner: Arc::clone(&self.inner),
            key: Some(key_str),
        }
    }

    pub fn active_count(&self) -> usize {
        self.inner.0.lock().len()
    }
}

impl InFlightGuard {
    pub fn release(&mut self) {
        if let Some(key) = self.key.take() {
            let mut active = self.inner.0.lock();
            active.remove(&key);
            self.inner.1.notify_all();
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn reject_symlink_path(path: &Path) -> Result<(), AuthKeeperError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(AuthKeeperError::new(
            "symlink_forbidden",
            "Refusing to follow symlink for private auth state",
        ));
    }
    Ok(())
}

const MAX_AUTH_STATE_FILE_BYTES: u64 = 1024 * 1024;

fn read_regular_file_nofollow_result(path: &Path) -> Result<Vec<u8>, bool> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Err(false);
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(false);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let Ok(file) = opts.open(path) else {
        return Err(false);
    };
    let Ok(opened_meta) = file.metadata() else {
        return Err(false);
    };
    if !opened_meta.is_file() || opened_meta.file_type().is_symlink() {
        return Err(false);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (opened_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(false);
        }
    }
    if opened_meta.len() > MAX_AUTH_STATE_FILE_BYTES {
        return Err(true);
    }
    use std::io::Read as _;
    let mut buf = Vec::with_capacity(opened_meta.len().min(MAX_AUTH_STATE_FILE_BYTES) as usize);
    let mut limited = file.take(MAX_AUTH_STATE_FILE_BYTES + 1);
    if limited.read_to_end(&mut buf).is_err() {
        return Err(false);
    }
    if (buf.len() as u64) > MAX_AUTH_STATE_FILE_BYTES {
        return Err(true);
    }
    Ok(buf)
}

fn read_regular_file_nofollow(path: &Path) -> Option<Vec<u8>> {
    read_regular_file_nofollow_result(path).ok()
}

/// Portable cross-process exclusive advisory file lock (`flock` on Unix, `LockFileEx` on Windows).
pub struct CrossProcessFileLock {
    file: Option<File>,
}

impl CrossProcessFileLock {
    pub fn acquire(lock_path: &Path, timeout_seconds: f64) -> Result<Self, AuthKeeperError> {
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                AuthKeeperError::new(
                    "lock_io_error",
                    format!("Failed to create lock directory: {e}"),
                )
            })?;
            #[cfg(unix)]
            if parent.file_name().is_some_and(|n| n == ".locks") {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }

        reject_symlink_path(lock_path)?;

        let mut opts = OpenOptions::new();
        opts.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = opts.open(lock_path).map_err(|e| {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return AuthKeeperError::new(
                    "symlink_forbidden",
                    "Refusing to follow symlink for private auth state",
                );
            }
            AuthKeeperError::new("lock_io_error", format!("Failed to open lock file: {e}"))
        })?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            let meta = file.metadata().map_err(|e| {
                AuthKeeperError::new("lock_io_error", format!("Failed to stat lock file: {e}"))
            })?;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(AuthKeeperError::new(
                    "symlink_forbidden",
                    "Refusing to follow reparse point for private auth state",
                ));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }

        let bounded_timeout = if timeout_seconds.is_finite() {
            timeout_seconds.clamp(0.1, MAX_RETRY_AFTER_SECONDS)
        } else {
            30.0
        };
        let deadline = Instant::now()
            .checked_add(Duration::from_secs_f64(bounded_timeout))
            .unwrap_or_else(Instant::now);

        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { file: Some(file) }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(AuthKeeperError::new(
                            "lock_timeout",
                            "Timed out acquiring cross-process token lock",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TryLockError::Error(err)) => {
                    return Err(AuthKeeperError::new(
                        "lock_io_error",
                        format!("Cross-process file lock failed: {err}"),
                    ));
                }
            }
        }
    }

    pub fn release(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = file.unlock();
        }
    }
}

impl Drop for CrossProcessFileLock {
    fn drop(&mut self) {
        self.release();
    }
}

fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

fn backup_path_for(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state.json".to_string());
    target.with_file_name(format!("{name}.bak"))
}

fn write_bytes_private_atomic(target: &Path, encoded: &[u8]) -> Result<(), AuthKeeperError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent).map_err(|e| {
            AuthKeeperError::new("io_error", format!("Failed to create parent dir: {e}"))
        })?;
    }
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());

    let pid = std::process::id();
    let mut tmp_path = PathBuf::new();
    let mut tmp_file = None;
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp_path = candidate;
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(AuthKeeperError::new(
                    "io_error",
                    format!("Failed to create atomic temp file: {e}"),
                ));
            }
        }
    }
    let mut file = tmp_file.ok_or_else(|| {
        AuthKeeperError::new("io_error", "Failed to allocate unique atomic temp filename")
    })?;

    let write_res: Result<(), std::io::Error> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(encoded)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(AuthKeeperError::new(
            "io_error",
            format!("Failed to write private JSON atomically: {err}"),
        ));
    }

    let mut last_err = None;
    for attempt in 0..5 {
        match std::fs::rename(&tmp_path, target) {
            Ok(()) => {
                last_err = None;
                break;
            }
            Err(err) => {
                last_err = Some(err);
                if cfg!(windows) && attempt < 4 {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                break;
            }
        }
    }
    if let Some(err) = last_err {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(AuthKeeperError::new(
            "io_error",
            format!("Atomic replace failed: {err}"),
        ));
    }

    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Write a JSON object atomically with `0o600` permissions, `fsync`, `.bak` preservation,
/// atomic `rename`, and POSIX parent-directory `fsync`.
pub fn atomic_write_private_json(
    target: &Path,
    payload: &serde_json::Value,
) -> Result<(), AuthKeeperError> {
    if !payload.is_object() {
        return Err(AuthKeeperError::new(
            "invalid_payload",
            "Private JSON payload must be a JSON object",
        ));
    }
    reject_symlink_path(target)?;
    let bak_path = backup_path_for(target);
    reject_symlink_path(&bak_path)?;

    let canonical = canonicalize_json(payload);
    let encoded = serde_json::to_vec(&canonical).map_err(|e| {
        AuthKeeperError::new("serialization_error", format!("JSON encode failed: {e}"))
    })?;

    // Preserve previous valid JSON object into `.bak` before replacing target (never following symlinks).
    if let Some(existing_bytes) = read_regular_file_nofollow(target)
        && let Ok(existing_val) = serde_json::from_slice::<serde_json::Value>(&existing_bytes)
        && existing_val.is_object()
    {
        let _ = write_bytes_private_atomic(&bak_path, &existing_bytes);
    }

    write_bytes_private_atomic(target, &encoded)
}

/// Move a corrupt metadata/state file aside instead of silently deleting forensic evidence.
pub fn quarantine_corrupt_file(path: &Path) -> Option<PathBuf> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let stamp = unix_now_ms();
    let name = path.file_name()?.to_string_lossy();
    let mut candidate = path.with_file_name(format!("{name}.corrupt.{stamp}"));
    if candidate.exists() {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        candidate = path.with_file_name(format!("{name}.corrupt.{stamp}.{seq}"));
    }
    std::fs::rename(path, &candidate).ok().map(|()| candidate)
}

fn try_read_json_object(path: &Path) -> Result<serde_json::Map<String, serde_json::Value>, bool> {
    let bytes = read_regular_file_nofollow_result(path)?;
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        return Err(true);
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return Err(true);
    };
    match val {
        serde_json::Value::Object(map) => Ok(map),
        _ => Err(true),
    }
}

/// Read a private JSON object safely; on verified corruption, quarantine the corrupt primary file
/// and automatically recover from a verified `.bak` snapshot when present (never following symlinks
/// and never quarantining on transient I/O / permission errors).
pub fn read_private_json_or_quarantine(path: &Path) -> serde_json::Map<String, serde_json::Value> {
    match try_read_json_object(path) {
        Ok(map) => return map,
        Err(false) => return serde_json::Map::new(),
        Err(true) => {}
    }

    let _ = quarantine_corrupt_file(path);
    let bak_path = backup_path_for(path);
    if let Ok(bak_meta) = std::fs::symlink_metadata(&bak_path)
        && !bak_meta.file_type().is_symlink()
        && bak_meta.file_type().is_file()
    {
        match try_read_json_object(&bak_path) {
            Ok(recovered) => {
                let val = serde_json::Value::Object(recovered.clone());
                if let Ok(encoded) = serde_json::to_vec(&canonicalize_json(&val)) {
                    let _ = write_bytes_private_atomic(path, &encoded);
                }
                return recovered;
            }
            Err(true) => {
                let _ = quarantine_corrupt_file(&bak_path);
            }
            Err(false) => {}
        }
    }
    serde_json::Map::new()
}

fn percent_decode_form(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extract and validate an OAuth authorization code from a pasted loopback callback URL.
pub fn parse_manual_callback_url(
    callback_url: &str,
    expected_state: &str,
    expected_issuer: Option<&str>,
    require_issuer: bool,
) -> Result<String, AuthKeeperError> {
    let trimmed = callback_url.trim();
    if trimmed.is_empty() {
        return Err(AuthKeeperError::new(
            "invalid_callback",
            "Callback URL is required",
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(AuthKeeperError::new(
            "invalid_callback",
            "Callback URL must not contain control characters",
        ));
    }
    let Some((scheme_raw, after_scheme)) = trimmed.split_once("://") else {
        return Err(AuthKeeperError::new(
            "invalid_callback",
            "Callback URL must target a loopback host",
        ));
    };
    if !scheme_raw.eq_ignore_ascii_case("http") {
        return Err(AuthKeeperError::new(
            "invalid_callback",
            "Callback URL must target a loopback host",
        ));
    }

    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(AuthKeeperError::new(
            "invalid_callback",
            "Callback URL must target a loopback host",
        ));
    }

    let host_lower = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_bracket)) = rest.split_once(']') else {
            return Err(AuthKeeperError::new(
                "invalid_callback",
                "Callback URL must target a loopback host",
            ));
        };
        if let Some(port_str) = after_bracket.strip_prefix(':') {
            if !is_all_ascii_digits(port_str) || port_str.parse::<u16>().ok().is_none_or(|p| p == 0)
            {
                return Err(AuthKeeperError::new(
                    "invalid_callback",
                    "Callback URL must target a loopback host",
                ));
            }
        } else if !after_bracket.is_empty() {
            return Err(AuthKeeperError::new(
                "invalid_callback",
                "Callback URL must target a loopback host",
            ));
        }
        ipv6_host.to_ascii_lowercase()
    } else {
        let (host_part, port_part) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if let Some(p) = port_part
            && (!is_all_ascii_digits(p) || p.parse::<u16>().ok().is_none_or(|port| port == 0))
        {
            return Err(AuthKeeperError::new(
                "invalid_callback",
                "Callback URL must target a loopback host",
            ));
        }
        host_part.to_ascii_lowercase()
    };

    if !matches!(host_lower.as_str(), "127.0.0.1" | "::1" | "localhost") {
        return Err(AuthKeeperError::new(
            "invalid_callback",
            "Callback URL must target a loopback host",
        ));
    }

    let rest_after_authority = &after_scheme[authority_end..];
    let without_fragment = rest_after_authority
        .split_once('#')
        .map(|(head, _)| head)
        .unwrap_or(rest_after_authority);
    let query_str = without_fragment
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or("");

    let mut first_error: Option<String> = None;
    let mut first_state: Option<String> = None;
    let mut first_iss: Option<String> = None;
    let mut first_code: Option<String> = None;

    for pair in query_str.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => continue,
        };
        let key = percent_decode_form(k_raw);
        let val = percent_decode_form(v_raw);
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "error" if first_error.is_none() => first_error = Some(val),
            "state" if first_state.is_none() => first_state = Some(val),
            "iss" if first_iss.is_none() => first_iss = Some(val),
            "code" if first_code.is_none() => first_code = Some(val),
            _ => {}
        }
    }

    if let Some(err) = first_error {
        return Err(AuthKeeperError::new(
            err.clone(),
            format!("Authorization server denied sign-in: {err}"),
        ));
    }
    let Some(state) = first_state else {
        return Err(AuthKeeperError::new(
            "state_mismatch",
            "OAuth callback state mismatch",
        ));
    };
    if !constant_time_eq(state.as_bytes(), expected_state.as_bytes()) {
        return Err(AuthKeeperError::new(
            "state_mismatch",
            "OAuth callback state mismatch",
        ));
    }
    if require_issuer && first_iss.is_none() {
        return Err(AuthKeeperError::new(
            "issuer_mismatch",
            "OAuth callback missing required issuer",
        ));
    }
    if let (Some(iss), Some(expected_iss)) = (first_iss.as_deref(), expected_issuer)
        && iss != expected_iss
    {
        return Err(AuthKeeperError::new(
            "issuer_mismatch",
            "OAuth callback issuer mismatch",
        ));
    }
    let Some(code) = first_code else {
        return Err(AuthKeeperError::new(
            "missing_code",
            "OAuth callback missing authorization code",
        ));
    };
    if code.is_empty() || code.len() > 4096 {
        return Err(AuthKeeperError::new(
            "missing_code",
            "OAuth callback missing authorization code",
        ));
    }
    Ok(code)
}

fn is_valid_ssh_remote_target(target: &str) -> bool {
    if target.is_empty() || target.len() > 253 || target.starts_with('-') {
        return false;
    }
    let (user_opt, host) = match target.split_once('@') {
        Some((u, h)) => {
            if h.contains('@') {
                return false;
            }
            (Some(u), h)
        }
        None => (None, target),
    };
    if let Some(user) = user_opt
        && (user.is_empty()
            || user.starts_with('-')
            || !user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    {
        return false;
    }
    if host.is_empty() || host.starts_with('-') {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        !inner.is_empty()
            && inner.contains(':')
            && inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
    } else {
        host.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    }
}

pub fn build_ssh_port_forward_hint(
    port: u16,
    remote_host: &str,
) -> Result<String, AuthKeeperError> {
    if port == 0 {
        return Err(AuthKeeperError::new(
            "invalid_port",
            "port must be in [1, 65535]",
        ));
    }
    let host_clean = remote_host.trim();
    if !is_valid_ssh_remote_target(host_clean) {
        return Err(AuthKeeperError::new(
            "invalid_remote_host",
            "remote_host contains invalid characters",
        ));
    }
    Ok(format!("ssh -N -L {port}:127.0.0.1:{port} {host_clean}"))
}

/// Token freshness check with short-TTL anti-refresh-storm guard.
pub fn is_token_fresh(
    expires_at: f64,
    minted_at: Option<f64>,
    now: f64,
    proactive_lead: f64,
) -> bool {
    if !expires_at.is_finite() || !now.is_finite() || expires_at <= now {
        return false;
    }
    let mut effective_lead = if proactive_lead.is_finite() && proactive_lead >= 0.0 {
        proactive_lead
    } else {
        PROACTIVE_REFRESH_LEAD_SECONDS
    };
    if let Some(minted) = minted_at
        && minted.is_finite()
    {
        let lifetime = expires_at - minted;
        if lifetime > 0.0 && lifetime <= effective_lead {
            effective_lead = lifetime * 0.25;
        }
    }
    expires_at > now + effective_lead
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PreRefreshDecision {
    AbsorbFromPeer,
    InCooldown {
        code: String,
        remaining_seconds: f64,
    },
    MissingRefreshToken,
    NeedsUpstreamRefresh,
}

pub fn evaluate_pre_refresh_state(
    token_expires_at: f64,
    token_generation: u64,
    initial_generation: u64,
    has_refresh_token: bool,
    minted_at: Option<f64>,
    cooldown_until: Option<f64>,
    failure_tier: Option<&str>,
    now: f64,
    proactive_lead: f64,
    force_refresh: bool,
) -> PreRefreshDecision {
    if token_generation > initial_generation && token_expires_at > now {
        return PreRefreshDecision::AbsorbFromPeer;
    }
    if !force_refresh && is_token_fresh(token_expires_at, minted_at, now, proactive_lead) {
        return PreRefreshDecision::AbsorbFromPeer;
    }
    if let Some(cool) = cooldown_until
        && cool.is_finite()
        && cool > now
    {
        return PreRefreshDecision::InCooldown {
            code: failure_tier
                .filter(|s| !s.is_empty())
                .unwrap_or("cooldown")
                .to_string(),
            remaining_seconds: cool - now,
        };
    }
    if !has_refresh_token {
        return PreRefreshDecision::MissingRefreshToken;
    }
    PreRefreshDecision::NeedsUpstreamRefresh
}

pub fn extract_oauth_error_code(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let val: serde_json::Value = serde_json::from_str(text).ok()?;
    let err = val.as_object()?.get("error")?.as_str()?;
    Some(err.trim().to_string())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RefreshResponseDecision {
    Refreshed {
        access_token: String,
        refresh_token: String,
        expires_at: f64,
        token_generation: u64,
        minted_at: f64,
    },
    Backoff {
        failure_tier: String,
        error_code: String,
        message: String,
        retry_after_seconds: f64,
        cooldown_until: f64,
    },
}

pub fn classify_refresh_response(
    status: u16,
    retry_after_header: Option<&str>,
    body: &[u8],
    now: f64,
    generic_backoff_s: f64,
    rotated_backoff_s: f64,
    current_generation: u64,
    current_refresh_token: &str,
) -> RefreshResponseDecision {
    if status == 429 || status == 503 {
        let retry_s = parse_retry_after(retry_after_header, Some(now)).unwrap_or(0.0);
        let backoff_s = generic_backoff_s.max(retry_s);
        return RefreshResponseDecision::Backoff {
            failure_tier: "rate_limited".to_string(),
            error_code: "rate_limited".to_string(),
            message: format!("Upstream token endpoint rate limited ({status})"),
            retry_after_seconds: backoff_s,
            cooldown_until: now + backoff_s,
        };
    }

    if status >= 400 {
        let err_code = extract_oauth_error_code(body)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("http_{status}"));
        if matches!(err_code.as_str(), "invalid_grant" | "rotated_token") {
            return RefreshResponseDecision::Backoff {
                failure_tier: "rotated_token".to_string(),
                error_code: "invalid_grant".to_string(),
                message: "Refresh token was revoked or already rotated; re-authentication required"
                    .to_string(),
                retry_after_seconds: rotated_backoff_s,
                cooldown_until: now + rotated_backoff_s,
            };
        }
        return RefreshResponseDecision::Backoff {
            failure_tier: "generic".to_string(),
            error_code: err_code.clone(),
            message: format!("OAuth token refresh failed ({err_code})"),
            retry_after_seconds: generic_backoff_s,
            cooldown_until: now + generic_backoff_s,
        };
    }

    let parsed = std::str::from_utf8(body)
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let Some(val) = parsed else {
        return RefreshResponseDecision::Backoff {
            failure_tier: "generic".to_string(),
            error_code: "invalid_response".to_string(),
            message: "Token endpoint returned invalid JSON".to_string(),
            retry_after_seconds: generic_backoff_s,
            cooldown_until: now + generic_backoff_s,
        };
    };

    let obj = val.as_object();
    let new_access = obj
        .and_then(|m| m.get("access_token"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty());
    let Some(new_access) = new_access else {
        return RefreshResponseDecision::Backoff {
            failure_tier: "generic".to_string(),
            error_code: "invalid_response".to_string(),
            message: "Token endpoint omitted access_token".to_string(),
            retry_after_seconds: generic_backoff_s,
            cooldown_until: now + generic_backoff_s,
        };
    };

    let effective_refresh = obj
        .and_then(|m| m.get("refresh_token"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(current_refresh_token)
        .to_string();

    let lifetime = obj
        .and_then(|m| m.get("expires_in"))
        .and_then(|v| v.as_f64())
        .filter(|&v| v.is_finite() && v > 0.0)
        .map(|v| v.clamp(1.0, 365.0 * 86_400.0))
        .unwrap_or(3600.0);

    RefreshResponseDecision::Refreshed {
        access_token: new_access.to_string(),
        refresh_token: effective_refresh,
        expires_at: now + lifetime,
        token_generation: current_generation.saturating_add(1),
        minted_at: now,
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceAuthorizationPrompt {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_in: u64,
    pub interval: u64,
}

fn validate_device_verification_uri(uri: &str, field: &str) -> Result<String, AuthKeeperError> {
    let trimmed = uri.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(AuthKeeperError::new(
            "invalid_verification_uri",
            format!("{field} must be a single-line HTTPS URL without control characters"),
        ));
    }
    if trimmed.len() <= 8
        || !trimmed
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        return Err(AuthKeeperError::new(
            "invalid_verification_uri",
            format!("{field} must use strict https:// scheme"),
        ));
    }
    let after_scheme = &trimmed[8..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.starts_with('.') {
        return Err(AuthKeeperError::new(
            "invalid_verification_uri",
            format!("{field} has invalid HTTPS authority"),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_device_code_field(
    val: &str,
    field: &str,
    max_len: usize,
    ascii_printable_only: bool,
) -> Result<String, AuthKeeperError> {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.chars().any(|ch| {
            ch.is_control() || (ascii_printable_only && !(ch.is_ascii_graphic() || ch == ' '))
        })
    {
        return Err(AuthKeeperError::new(
            "invalid_response",
            format!("Device authorization response {field} contains invalid or control characters"),
        ));
    }
    Ok(trimmed.to_string())
}

/// Parse and validate an RFC 8628 Device Authorization Endpoint HTTP response.
pub fn validate_device_auth_prompt(
    status: u16,
    body: &[u8],
) -> Result<DeviceAuthorizationPrompt, AuthKeeperError> {
    if status >= 400 {
        let code = extract_oauth_error_code(body)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("http_{status}"));
        return Err(AuthKeeperError::new(
            code.clone(),
            format!("Device authorization request failed ({code})"),
        ));
    }
    let text = std::str::from_utf8(body).map_err(|_| {
        AuthKeeperError::new(
            "invalid_response",
            "Device authorization endpoint returned invalid JSON",
        )
    })?;
    let val: serde_json::Value = serde_json::from_str(text).map_err(|_| {
        AuthKeeperError::new(
            "invalid_response",
            "Device authorization endpoint returned invalid JSON",
        )
    })?;
    let Some(obj) = val.as_object() else {
        return Err(AuthKeeperError::new(
            "invalid_response",
            "Device authorization response must be a JSON object",
        ));
    };

    let req_str = |key: &str| -> Result<String, AuthKeeperError> {
        obj.get(key)
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                AuthKeeperError::new(
                    "invalid_response",
                    format!("Device authorization response missing {key}"),
                )
            })
    };

    let device_code =
        validate_device_code_field(&req_str("device_code")?, "device_code", 4096, false)?;
    let user_code = validate_device_code_field(&req_str("user_code")?, "user_code", 128, true)?;
    let verification_uri =
        validate_device_verification_uri(&req_str("verification_uri")?, "verification_uri")?;
    let verification_uri_complete = match obj.get("verification_uri_complete") {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(
            validate_device_verification_uri(s, "verification_uri_complete")?,
        ),
        Some(serde_json::Value::Null) | None => None,
        Some(_) => {
            return Err(AuthKeeperError::new(
                "invalid_verification_uri",
                "verification_uri_complete must be a valid https:// URL string",
            ));
        }
    };
    let json_i64 = |key: &str, default_val: i64| -> i64 {
        obj.get(key)
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_f64().filter(|f| f.is_finite()).map(|f| f as i64))
            })
            .unwrap_or(default_val)
    };
    let expires_in = json_i64("expires_in", 600).clamp(30, 86_400) as u64;
    let interval = json_i64("interval", 5).clamp(1, 300) as u64;

    Ok(DeviceAuthorizationPrompt {
        device_code,
        user_code,
        verification_uri,
        verification_uri_complete,
        expires_in,
        interval,
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DevicePollDecision {
    Complete {
        access_token: String,
        refresh_token: Option<String>,
        expires_in: f64,
    },
    Wait {
        sleep_seconds: f64,
        next_interval: f64,
    },
    Error {
        code: String,
        message: String,
    },
}

/// RFC 8628 Section 3.5 Device Access Token Poll-Backoff State Machine step.
pub fn device_flow_poll_step(
    status: u16,
    body: &[u8],
    current_interval_s: f64,
    now_mono_s: f64,
    deadline_mono_s: f64,
    is_cancelled: bool,
) -> DevicePollDecision {
    if is_cancelled {
        return DevicePollDecision::Error {
            code: "cancelled".to_string(),
            message: "Device authorization cancelled".to_string(),
        };
    }
    if !now_mono_s.is_finite() || !deadline_mono_s.is_finite() || now_mono_s >= deadline_mono_s {
        return DevicePollDecision::Error {
            code: "expired_token".to_string(),
            message: "Device code expired".to_string(),
        };
    }

    if status == 200 {
        let parsed = std::str::from_utf8(body)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
        let Some(val) = parsed else {
            return DevicePollDecision::Error {
                code: "invalid_response".to_string(),
                message: "Device token endpoint returned invalid JSON".to_string(),
            };
        };
        let Some(obj) = val.as_object() else {
            return DevicePollDecision::Error {
                code: "invalid_response".to_string(),
                message: "Device token response must be a JSON object".to_string(),
            };
        };
        let Some(access_token) = obj
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        else {
            return DevicePollDecision::Error {
                code: "invalid_response".to_string(),
                message: "Device token response missing access_token".to_string(),
            };
        };
        let refresh_token = obj
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let expires_in = obj
            .get("expires_in")
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite())
            .unwrap_or(3600.0)
            .max(60.0);
        return DevicePollDecision::Complete {
            access_token: access_token.to_string(),
            refresh_token,
            expires_in,
        };
    }

    let err = extract_oauth_error_code(body)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("http_{status}"));
    let safe_interval = if current_interval_s.is_finite() && current_interval_s >= 1.0 {
        current_interval_s
    } else {
        5.0
    };
    match err.as_str() {
        "authorization_pending" => DevicePollDecision::Wait {
            sleep_seconds: safe_interval,
            next_interval: safe_interval,
        },
        "slow_down" => {
            let next = safe_interval + 5.0;
            DevicePollDecision::Wait {
                sleep_seconds: next,
                next_interval: next,
            }
        }
        "access_denied" | "expired_token" => DevicePollDecision::Error {
            code: err.clone(),
            message: format!("Device authorization failed: {err}"),
        },
        _ => DevicePollDecision::Error {
            code: err.clone(),
            message: format!("Device token polling error: {err}"),
        },
    }
}

/// Validate CLI-delegated credential sync (zero secrets in argv, monotonic generation guard).
pub fn validate_cli_delegated_sync(
    cli_binary: &str,
    login_args: &[String],
    token_value: &str,
    managed_namespace: &str,
    token_generation: i64,
    previous_generation: i64,
) -> Result<String, AuthKeeperError> {
    if cli_binary.trim().is_empty() || cli_binary.contains('\0') {
        return Err(AuthKeeperError::new(
            "invalid_cli_binary",
            "CLI binary path is invalid",
        ));
    }
    if token_value.is_empty() || token_value.contains('\0') {
        return Err(AuthKeeperError::new(
            "invalid_token",
            "Delegated token value is invalid",
        ));
    }
    if cli_binary.contains(token_value) {
        return Err(AuthKeeperError::new(
            "secret_in_argv",
            "Secrets must never be placed in CLI argv",
        ));
    }
    if token_generation <= previous_generation {
        return Err(AuthKeeperError::new(
            "superseded",
            "Stale token_generation rejected by supersession guard",
        ));
    }
    if managed_namespace.is_empty()
        || !managed_namespace
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(AuthKeeperError::new(
            "invalid_namespace",
            "Invalid managed_namespace",
        ));
    }
    for arg in login_args {
        if arg.contains(token_value) {
            return Err(AuthKeeperError::new(
                "secret_in_argv",
                "Secrets must never be placed in CLI argv",
            ));
        }
    }
    Ok(format!(
        "aegis-managed:{managed_namespace}:gen-{token_generation}"
    ))
}

/// POSIX single-quoting matching Python `shlex.quote`.
pub fn shlex_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let is_safe = s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
            )
    });
    if is_safe {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn is_valid_ssh_target(target: &str) -> bool {
    let mut bytes = target.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b':' | b'-'))
}

fn is_valid_artifact_name(name: &str) -> bool {
    if name == "." || name == ".." {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Build hardened OpenSSH argv + atomic remote projection script with monotonic
/// `MY_GEN <= CUR_GEN` supersession guard, pre/post SHA-256 verification, and `umask 077`.
pub fn build_hardened_ssh_projection_command(
    ssh_target: &str,
    remote_dir: &str,
    artifact_name: &str,
    token_generation: i64,
    payload_sha256: &str,
    strict_host_key_checking: &str,
    identity_file: Option<&str>,
) -> Result<(Vec<String>, String), AuthKeeperError> {
    if !is_valid_ssh_target(ssh_target) {
        return Err(AuthKeeperError::new(
            "invalid_ssh_target",
            "Invalid SSH target identifier",
        ));
    }
    if remote_dir.trim().is_empty() || remote_dir.chars().any(|c| matches!(c, '\0' | '\n' | '\r')) {
        return Err(AuthKeeperError::new(
            "invalid_remote_dir",
            "Invalid remote directory path",
        ));
    }
    if !is_valid_artifact_name(artifact_name) {
        return Err(AuthKeeperError::new(
            "invalid_artifact_name",
            "Invalid remote artifact filename",
        ));
    }
    if !is_valid_sha256_hex(payload_sha256) {
        return Err(AuthKeeperError::new(
            "invalid_digest",
            "payload_sha256 must be 64 lowercase hex characters",
        ));
    }
    if token_generation < 1 {
        return Err(AuthKeeperError::new(
            "invalid_generation",
            "token_generation must be positive",
        ));
    }
    if !matches!(strict_host_key_checking, "yes" | "accept-new") {
        return Err(AuthKeeperError::new(
            "insecure_ssh",
            "StrictHostKeyChecking=no is strictly forbidden",
        ));
    }
    if let Some(id_file) = identity_file
        && (id_file.trim().is_empty()
            || id_file.starts_with('-')
            || id_file.chars().any(|c| matches!(c, '\0' | '\n' | '\r')))
    {
        return Err(AuthKeeperError::new(
            "invalid_identity_file",
            "Invalid SSH identity_file path",
        ));
    }

    let mut ssh_argv: Vec<String> = vec![
        "ssh".to_string(),
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "NumberOfPasswordPrompts=0".to_string(),
        "-o".to_string(),
        "ClearAllForwardings=yes".to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=12".to_string(),
        "-o".to_string(),
        format!("StrictHostKeyChecking={strict_host_key_checking}"),
    ];
    if let Some(id_file) = identity_file
        && !id_file.is_empty()
    {
        ssh_argv.push("-i".to_string());
        ssh_argv.push(id_file.to_string());
    }
    ssh_argv.push("--".to_string());
    ssh_argv.push(ssh_target.to_string());

    let q_dir = shlex_quote(remote_dir);
    let q_name = shlex_quote(artifact_name);
    let q_sha = shlex_quote(payload_sha256);

    let remote_script = format!(
        concat!(
            "set -eu; umask 077; ",
            "aegis_sha256() {{ if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$1\" | awk '{{print $1}}'; ",
            "else shasum -a 256 \"$1\" | awk '{{print $1}}'; fi; }}; ",
            "DEST_DIR={q_dir}; ",
            "case \"$DEST_DIR\" in \"~\") DEST_DIR=\"$HOME\" ;; \"~/\"*) DEST_DIR=\"$HOME/${{DEST_DIR#??}}\" ;; esac; ",
            "DEST_FILE=\"$DEST_DIR/\"{q_name}; GEN_FILE=\"$DEST_FILE.gen\"; ",
            "LOCK_DIR=\"$DEST_DIR/.aegis_proj.lock\"; ",
            "mkdir -p \"$DEST_DIR\"; chmod 700 \"$DEST_DIR\"; ",
            "TMP_DIR=$(mktemp -d \"$DEST_DIR/.aegis_proj.XXXXXX\"); ",
            "GOT_LOCK=0; ",
            "trap 'rm -rf \"$TMP_DIR\"; if [ \"$GOT_LOCK\" -eq 1 ]; then rmdir \"$LOCK_DIR\" 2>/dev/null || true; fi' EXIT INT TERM; ",
            "cat > \"$TMP_DIR/payload\"; chmod 600 \"$TMP_DIR/payload\"; ",
            "PRE_SHA=$(aegis_sha256 \"$TMP_DIR/payload\"); ",
            "if [ \"$PRE_SHA\" != {q_sha} ]; then exit 42; fi; ",
            "ATTEMPTS=0; while ! mkdir \"$LOCK_DIR\" 2>/dev/null; do ",
            "  ATTEMPTS=$((ATTEMPTS + 1)); if [ \"$ATTEMPTS\" -ge 200 ]; then exit 45; fi; sleep 0.05; ",
            "done; GOT_LOCK=1; ",
            "CUR_GEN=0; if [ -f \"$GEN_FILE\" ]; then ",
            "  RAW_GEN=$(tr -dc '0-9' < \"$GEN_FILE\"); CUR_GEN=${{RAW_GEN:-0}}; ",
            "fi; ",
            "MY_GEN={token_generation}; ",
            "if [ \"$MY_GEN\" -le \"$CUR_GEN\" ]; then ",
            "  if [ -f \"$DEST_FILE\" ]; then ",
            "    EXIST_SHA=$(aegis_sha256 \"$DEST_FILE\"); ",
            "    if [ \"$EXIST_SHA\" = {q_sha} ]; then exit 0; fi; ",
            "  fi; ",
            "  exit 43; ",
            "fi; ",
            "python3 -c 'import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)' \"$TMP_DIR/payload\" 2>/dev/null || true; ",
            "mv -f \"$TMP_DIR/payload\" \"$DEST_FILE\"; ",
            "POST_SHA=$(aegis_sha256 \"$DEST_FILE\"); ",
            "if [ \"$POST_SHA\" != {q_sha} ]; then exit 44; fi; ",
            "printf '%s\\n' \"$MY_GEN\" > \"$TMP_DIR/gen\"; ",
            "python3 -c 'import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)' \"$TMP_DIR/gen\" 2>/dev/null || true; ",
            "mv -f \"$TMP_DIR/gen\" \"$GEN_FILE\"; ",
            "python3 -c 'import os,sys; fd=os.open(sys.argv[1],os.O_RDONLY); os.fsync(fd); os.close(fd)' \"$DEST_DIR\" 2>/dev/null || true"
        ),
        q_dir = q_dir,
        q_name = q_name,
        q_sha = q_sha,
        token_generation = token_generation
    );

    ssh_argv.push(remote_script.clone());
    Ok((ssh_argv, remote_script))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tempfile::tempdir;

    #[test]
    fn sha256_matches_nist_fips_180_4_and_rfc7636_pkce_appendix_b() {
        // NIST FIPS 180-4 test vectors
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // RFC 7636 Appendix B official test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256_challenge(verifier).unwrap(), expected_challenge);
        assert!(verify_pkce_s256(verifier, expected_challenge));
        assert!(!verify_pkce_s256(verifier, "wrong_challenge"));

        // Invalid verifier length or chars fail closed
        assert!(pkce_s256_challenge("too_short").is_err());
        assert!(pkce_s256_challenge(&"a".repeat(129)).is_err());
        assert!(pkce_s256_challenge(&format!("{} space", "a".repeat(40))).is_err());
    }

    #[test]
    fn rfc9110_retry_after_handles_delta_imf_rfc850_asctime_and_bounds() {
        assert_eq!(parse_retry_after(Some("120"), Some(1000.0)), Some(120.0));
        assert_eq!(parse_retry_after(Some("0.75"), Some(1000.0)), Some(0.75));
        assert_eq!(
            parse_retry_after(Some("999999"), Some(1000.0)),
            Some(MAX_RETRY_AFTER_SECONDS)
        );
        assert_eq!(parse_retry_after(Some("-5"), Some(1000.0)), None);
        assert_eq!(parse_retry_after(Some("   "), Some(1000.0)), None);
        assert_eq!(parse_retry_after(None, Some(1000.0)), None);

        // IMF-fixdate: Sun, 06 Nov 1994 08:49:37 GMT == 784111777
        assert_eq!(
            parse_retry_after(Some("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_717.0)),
            Some(60.0)
        );
        // Obsolete RFC 850: Sunday, 06-Nov-94 08:49:37 GMT == 784111777
        assert_eq!(
            parse_retry_after(Some("Sunday, 06-Nov-94 08:49:37 GMT"), Some(784_111_717.0)),
            Some(60.0)
        );
        // Obsolete ANSI C asctime() (naive MUST be UTC): Sun Nov  6 08:49:37 1994 == 784111777
        assert_eq!(
            parse_retry_after(Some("Sun Nov  6 08:49:37 1994"), Some(784_111_717.0)),
            Some(60.0)
        );
        // Leap day 2024-02-29 valid, 2023-02-29 rejected
        assert!(parse_retry_after(Some("Thu, 29 Feb 2024 00:00:00 GMT"), Some(0.0)).is_some());
        assert_eq!(
            parse_retry_after(Some("Wed, 29 Feb 2023 00:00:00 GMT"), Some(0.0)),
            None
        );
        // Past date clamps cleanly to 0.0
        assert_eq!(
            parse_retry_after(Some("Sun, 06 Nov 1994 08:49:37 GMT"), Some(900_000_000.0)),
            Some(0.0)
        );
    }

    #[test]
    fn cancellation_token_is_monotonic_and_wakes_waiter_immediately() {
        let token = CancellationToken::new(1);
        assert_eq!(token.generation(), 1);
        assert!(!token.is_cancelled());
        assert!(!token.is_stale(1));

        let t2 = token.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            t2.cancel()
        });
        let started = Instant::now();
        assert!(token.wait_or_cancel(5.0));
        assert!(started.elapsed() < Duration::from_secs(2));
        let gen2 = handle.join().unwrap();
        assert_eq!(gen2, 2);
        assert!(token.is_cancelled());
        assert!(token.is_stale(1));
        assert!(token.is_stale(2));

        let gen3 = token.reset_for_new_attempt();
        assert_eq!(gen3, 3);
        assert!(!token.is_cancelled());
        assert!(token.is_stale(2));
        assert!(!token.is_stale(3));
    }

    #[test]
    fn inflight_registry_serializes_same_key_and_releases_memory() {
        let reg = InFlightRegistry::new();
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();
        for _ in 0..8 {
            let r = reg.clone();
            let a = Arc::clone(&active);
            let m = Arc::clone(&max_active);
            threads.push(std::thread::spawn(move || {
                let _guard = r.acquire("openai:acct-1");
                let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                m.fetch_max(cur, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
                a.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for th in threads {
            th.join().unwrap();
        }
        assert_eq!(max_active.load(Ordering::SeqCst), 1);
        assert_eq!(reg.active_count(), 0);
    }

    #[test]
    fn cross_process_lock_blocks_concurrent_holder_and_times_out() {
        let dir = tempdir().unwrap();
        let lock_path = dir.path().join(".locks").join("token.lock");
        let mut guard1 = CrossProcessFileLock::acquire(&lock_path, 2.0).unwrap();

        let err = CrossProcessFileLock::acquire(&lock_path, 0.1)
            .err()
            .unwrap();
        assert_eq!(err.code, "lock_timeout");

        guard1.release();
        let _guard2 = CrossProcessFileLock::acquire(&lock_path, 1.0).unwrap();
    }

    #[test]
    fn atomic_private_json_supports_bak_recovery_and_corrupt_quarantine() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("meta_state.json");

        // Corrupt file with no .bak quarantines and returns empty object
        let solo_corrupt = dir.path().join("solo.json");
        std::fs::write(&solo_corrupt, "{truncated").unwrap();
        let solo_map = read_private_json_or_quarantine(&solo_corrupt);
        assert!(solo_map.is_empty());
        assert!(!solo_corrupt.exists());
        let quarantined: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("solo.json.corrupt.")
            })
            .collect();
        assert_eq!(quarantined.len(), 1);

        // Two atomic writes create .bak of generation 1 while primary holds generation 2
        atomic_write_private_json(&state_path, &serde_json::json!({"gen": 1, "ok": true})).unwrap();
        atomic_write_private_json(&state_path, &serde_json::json!({"gen": 2, "ok": true})).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Corrupt primary; reader quarantines primary and recovers verified `.bak` (gen 1)!
        std::fs::write(&state_path, "{{corrupted_primary").unwrap();
        let recovered = read_private_json_or_quarantine(&state_path);
        assert_eq!(recovered.get("gen").and_then(|v| v.as_i64()), Some(1));
        assert!(state_path.is_file());
        let reread = read_private_json_or_quarantine(&state_path);
        assert_eq!(reread.get("gen").and_then(|v| v.as_i64()), Some(1));
    }

    #[test]
    fn callback_url_validation_device_flow_refresh_and_ssh_projection_invariants() {
        let code = parse_manual_callback_url(
            "http://127.0.0.1:43210/cb?code=authcode99&state=st123&iss=https%3A%2F%2Fauth.example.test",
            "st123",
            Some("https://auth.example.test"),
            true,
        )
        .unwrap();
        assert_eq!(code, "authcode99");

        // IPv6 loopback accepted; external host & bad state rejected fail-closed
        let code_v6 = parse_manual_callback_url(
            "http://[::1]:8080/cb?code=v6code&state=st123",
            "st123",
            None,
            false,
        )
        .unwrap();
        assert_eq!(code_v6, "v6code");
        assert_eq!(
            parse_manual_callback_url(
                "https://evil.test/cb?code=x&state=st123",
                "st123",
                None,
                false
            )
            .unwrap_err()
            .code,
            "invalid_callback"
        );
        assert_eq!(
            parse_manual_callback_url(
                "http://127.0.0.1/cb?code=x&state=wrong",
                "st123",
                None,
                false
            )
            .unwrap_err()
            .code,
            "state_mismatch"
        );

        assert_eq!(
            build_ssh_port_forward_hint(43210, "worker-host.example.invalid").unwrap(),
            "ssh -N -L 43210:127.0.0.1:43210 worker-host.example.invalid"
        );
        assert!(build_ssh_port_forward_hint(0, "worker-host.example.invalid").is_err());
        assert!(build_ssh_port_forward_hint(43210, "-oProxyCommand=sh").is_err());

        // Short-TTL anti-storm freshness check
        assert!(is_token_fresh(1300.0, Some(1000.0), 1005.0, 900.0));
        assert!(!is_token_fresh(1300.0, Some(1000.0), 1250.0, 900.0));

        // RFC 8628 Device Flow poll state machine
        let step1 = device_flow_poll_step(
            400,
            br#"{"error":"authorization_pending"}"#,
            2.0,
            10.0,
            300.0,
            false,
        );
        assert_eq!(
            step1,
            DevicePollDecision::Wait {
                sleep_seconds: 2.0,
                next_interval: 2.0
            }
        );
        let step2 =
            device_flow_poll_step(400, br#"{"error":"slow_down"}"#, 2.0, 12.0, 300.0, false);
        assert_eq!(
            step2,
            DevicePollDecision::Wait {
                sleep_seconds: 7.0,
                next_interval: 7.0
            }
        );
        let step3 = device_flow_poll_step(
            200,
            br#"{"access_token":"tok1","refresh_token":"rt1","expires_in":3600}"#,
            7.0,
            20.0,
            300.0,
            false,
        );
        assert!(matches!(step3, DevicePollDecision::Complete { .. }));

        // Hardened OpenSSH projection command + injection defense
        let digest = sha256_hex(b"payload");
        let (argv, script) = build_hardened_ssh_projection_command(
            "worker-host.example.invalid",
            "~/.aegis/projected",
            "profile.meta",
            5,
            &digest,
            "yes",
            None,
        )
        .unwrap();
        assert!(argv.contains(&"BatchMode=yes".to_string()));
        assert!(argv.contains(&"StrictHostKeyChecking=yes".to_string()));
        assert!(script.contains("MY_GEN=5"));
        assert!(script.contains("umask 077"));
        assert!(
            build_hardened_ssh_projection_command(
                "worker-host.example.invalid",
                "~/.aegis/projected",
                "profile.meta",
                5,
                &digest,
                "no",
                None
            )
            .is_err()
        );
        assert!(
            build_hardened_ssh_projection_command(
                "-oProxyCommand=sh",
                "~/.aegis/projected",
                "profile.meta",
                5,
                &digest,
                "yes",
                None
            )
            .is_err()
        );
    }

    #[test]
    fn adversarial_boundary_inputs_never_panic_and_fail_closed() {
        // Signed digits in HTTP-date MUST be rejected (no `-5` -> 1995 or `+6` bypass)
        assert_eq!(
            parse_retry_after(Some("Sun, +6 Nov 1994 08:49:37 GMT"), Some(0.0)),
            None
        );
        assert_eq!(
            parse_retry_after(Some("Sun, 06 Nov -5 08:49:37 GMT"), Some(0.0)),
            None
        );
        assert_eq!(
            parse_retry_after(Some("Sun, 06 Nov 1994 +8:+9:+7 GMT"), Some(0.0)),
            None
        );

        // Huge finite f64 timeouts MUST clamp safely without panicking
        let tok = CancellationToken::new(1);
        tok.cancel();
        assert!(tok.wait_or_cancel(1e30));
        assert!(tok.wait_or_cancel(f64::MAX));
        assert!(tok.wait_or_cancel(f64::NAN));
        let dir = tempdir().unwrap();
        let lock_path = dir.path().join(".locks").join("huge.lock");
        let mut lk = CrossProcessFileLock::acquire(&lock_path, 1e30).unwrap();
        lk.release();

        // Callback URL rejects control characters and port 0
        assert_eq!(
            parse_manual_callback_url("http://127.0.0.1:0/cb?code=c1&state=st", "st", None, false)
                .unwrap_err()
                .code,
            "invalid_callback"
        );
        assert_eq!(
            parse_manual_callback_url(
                "http://127.0.0.1:8080/cb?code=c1\r\n&state=st",
                "st",
                None,
                false
            )
            .unwrap_err()
            .code,
            "invalid_callback"
        );

        // CLI sync rejects empty cli_binary or secret leaked in cli_binary
        assert_eq!(
            validate_cli_delegated_sync("", &[], "tok123", "ns", 2, 1)
                .unwrap_err()
                .code,
            "invalid_cli_binary"
        );
        assert_eq!(
            validate_cli_delegated_sync("cmd-tok123", &[], "tok123", "ns", 2, 1)
                .unwrap_err()
                .code,
            "secret_in_argv"
        );

        // Device flow accepts float expires_in/interval and fails closed on NaN clock
        let prompt = validate_device_auth_prompt(
            200,
            br#"{"device_code":"dc","user_code":"uc","verification_uri":"https://auth.example.test","expires_in":300.0,"interval":3.0}"#,
        )
        .unwrap();
        assert_eq!(prompt.expires_in, 300);
        assert_eq!(prompt.interval, 3);
        let nan_step = device_flow_poll_step(200, b"{}", 5.0, f64::NAN, 100.0, false);
        assert!(matches!(
            nan_step,
            DevicePollDecision::Error { ref code, .. } if code == "expired_token"
        ));

        // Directory is never quarantined or read as private JSON
        let sub_dir = dir.path().join("not_a_file");
        std::fs::create_dir(&sub_dir).unwrap();
        assert!(quarantine_corrupt_file(&sub_dir).is_none());
        assert!(read_private_json_or_quarantine(&sub_dir).is_empty());
        assert!(sub_dir.is_dir());

        // SEC-L0-008 regressions:
        // 1. SSH hint strict allowlist rejects `;`, subshells, redirects, globs, control chars.
        for bad_host in [
            "host;id",
            "host$(id)",
            "host(1)",
            "host>out",
            "host<in",
            "host*glob",
            "host#comment",
            "host\x1b[31m",
            "-oProxyCommand=id",
            "user@host;id",
            "-user@host",
        ] {
            assert!(
                build_ssh_port_forward_hint(8080, bad_host).is_err(),
                "SSH hint must reject {bad_host:?}"
            );
        }
        assert!(build_ssh_port_forward_hint(8080, "alice@worker-1.example.test").is_ok());
        assert!(build_ssh_port_forward_hint(8080, "alice@[2001:db8::1]").is_ok());

        // 2. Device auth prompt rejects non-HTTPS schemes & ANSI ESC control sequences.
        for bad_body in [
            br#"{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"javascript:alert(1)"}"#.as_slice(),
            br#"{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"file:///etc/passwd"}"#.as_slice(),
            br#"{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"http://auth.example.test"}"#.as_slice(),
            br#"{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"https://auth.example.test","verification_uri_complete":"javascript:alert(1)"}"#.as_slice(),
            br#"{"device_code":"dc","user_code":"\u001b[31mFAKE","verification_uri":"https://auth.example.test"}"#.as_slice(),
        ] {
            assert!(
                validate_device_auth_prompt(200, bad_body).is_err(),
                "device auth prompt must fail closed on {:?}",
                String::from_utf8_lossy(bad_body)
            );
        }

        // 3. secret_ref length-prefixed framing prevents cross-provider delimiter collisions.
        assert_ne!(secret_ref("a:b", "c"), secret_ref("a", "b:c"));
        assert!(secret_ref("a:b", "c").starts_with("os-keyring:oauth-keeper:"));
    }

    #[cfg(unix)]
    #[test]
    fn posix_symlink_refusal_and_real_shell_ssh_projection_script_execution() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::process::{Command, Stdio};

        let dir = tempdir().unwrap();
        let victim = dir.path().join("victim.json");
        std::fs::write(&victim, r#"{"secret":"do_not_touch"}"#).unwrap();

        // 1. Symlink refusal on atomic write, read, and file lock
        let sym_target = dir.path().join("meta_sym.json");
        symlink(&victim, &sym_target).unwrap();
        assert_eq!(
            atomic_write_private_json(&sym_target, &serde_json::json!({"k": 1}))
                .unwrap_err()
                .code,
            "symlink_forbidden"
        );
        assert!(read_private_json_or_quarantine(&sym_target).is_empty());
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            r#"{"secret":"do_not_touch"}"#
        );

        let sym_lock = dir.path().join("lock_sym.lock");
        symlink(&victim, &sym_lock).unwrap();
        assert_eq!(
            CrossProcessFileLock::acquire(&sym_lock, 1.0)
                .err()
                .unwrap()
                .code,
            "symlink_forbidden"
        );

        // 2. Execute generated SSH projection remote_script against real `/bin/sh` with `~/` expansion!
        let fake_home = dir.path().join("home_root");
        std::fs::create_dir_all(&fake_home).unwrap();
        let payload_gen5 = b"{\"generation\":5,\"status\":\"active\"}\n";
        let sha_gen5 = sha256_hex(payload_gen5);
        let (_, script_gen5) = build_hardened_ssh_projection_command(
            "worker-host.example.invalid",
            "~/.aegis/projected",
            "profile.meta",
            5,
            &sha_gen5,
            "yes",
            None,
        )
        .unwrap();

        let run_sh = |script: &str, stdin_bytes: &[u8]| -> i32 {
            let mut child = Command::new("/bin/sh")
                .arg("-c")
                .arg(script)
                .env("HOME", &fake_home)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(stdin_bytes)
                .unwrap();
            let out = child.wait_with_output().unwrap();
            out.status.code().unwrap_or(-1)
        };

        // Valid gen 5 succeeds (exit 0) and expands `~/` into `$HOME/.aegis/projected/profile.meta` with 0600!
        assert_eq!(run_sh(&script_gen5, payload_gen5), 0);
        let dest_file = fake_home.join(".aegis/projected/profile.meta");
        assert_eq!(std::fs::read(&dest_file).unwrap(), payload_gen5);
        assert_eq!(
            std::fs::metadata(&dest_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(fake_home.join(".aegis/projected"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        // Tampered payload rejected before lock/rename (exit 42)
        assert_eq!(run_sh(&script_gen5, b"corrupted"), 42);

        // Idempotent replay of same gen 5 + same SHA returns 0
        assert_eq!(run_sh(&script_gen5, payload_gen5), 0);

        // Stale gen 4 with DIFFERENT payload rejected by monotonic `MY_GEN <= CUR_GEN` guard (exit 43)
        let payload_gen4 = b"{\"generation\":4,\"status\":\"stale\"}\n";
        let sha_gen4 = sha256_hex(payload_gen4);
        let (_, script_gen4) = build_hardened_ssh_projection_command(
            "worker-host.example.invalid",
            "~/.aegis/projected",
            "profile.meta",
            4,
            &sha_gen4,
            "yes",
            None,
        )
        .unwrap();
        assert_eq!(run_sh(&script_gen4, payload_gen4), 43);
        // Existing gen 5 payload MUST remain intact
        assert_eq!(std::fs::read(&dest_file).unwrap(), payload_gen5);
    }

    #[test]
    fn device_auth_prompt_rejects_multibyte_utf8_uri_without_panicking() {
        let body =
            "{\"device_code\":\"dc1\",\"user_code\":\"ABCD\",\"verification_uri\":\"aéééé\"}"
                .as_bytes();
        let err = validate_device_auth_prompt(200, body).expect_err("must reject non-https URI");
        assert_eq!(err.code, "invalid_verification_uri");
    }

    #[test]
    fn refresh_response_clamps_extreme_expires_in_and_device_interval() {
        let decision = classify_refresh_response(
            200,
            None,
            br#"{"access_token":"tok","expires_in":1.7976931348623157e308}"#,
            1_700_000_000.0,
            900.0,
            3600.0,
            1,
            "rt",
        );
        match decision {
            RefreshResponseDecision::Refreshed { expires_at, .. } => {
                assert!(expires_at.is_finite());
            }
            other => panic!("expected Refreshed, got {other:?}"),
        }
        let body = serde_json::json!({
            "device_code": "dc1",
            "user_code": "ABCD",
            "verification_uri": "https://auth.example.com/device",
            "interval": 999999,
            "expires_in": 9999999
        })
        .to_string();
        let prompt = validate_device_auth_prompt(200, body.as_bytes()).unwrap();
        assert_eq!(prompt.interval, 300);
        assert_eq!(prompt.expires_in, 86_400);
    }
}
