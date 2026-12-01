//! Deterministic Stage 0 (`SIMULATED`) RF channel physics & Gilbert-Elliott burst erasure model.
//!
//! Provides exact Semtech AN1200.13 LoRa Time-on-Air calculations and a deterministic
//! 2-state Markov (Good/Bad) Gilbert-Elliott channel erasure simulator for LoRa SF7–SF12,
//! SMS PDU, and Iridium SBD verification in `#![no_std]`.

/// Deterministic `SplitMix64` PRNG for reproducible Stage 0 (`SIMULATED`) channel tests.
#[derive(Clone, Debug)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    /// Creates a deterministic PRNG seeded with `seed`.
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advances and returns the next pseudo-random `u64`.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns a uniform probability draw in `[0, 1_000_000)` parts-per-million.
    #[inline]
    pub fn next_ppm(&mut self) -> u32 {
        (self.next_u64() % 1_000_000) as u32
    }
}

/// 2-state Gilbert-Elliott channel erasure simulator (Good state vs Burst-Bad state).
#[derive(Clone, Debug)]
pub struct GilbertElliottChannel {
    /// Transition probability `G -> B` in ppm (`0..=1_000_000`).
    pub p_g_to_b_ppm: u32,
    /// Recovery probability `B -> G` in ppm (`0..=1_000_000`).
    pub p_b_to_g_ppm: u32,
    /// Erasure/byte-drop probability in Good state in ppm.
    pub loss_good_ppm: u32,
    /// Erasure/byte-drop probability in Bad state in ppm.
    pub loss_bad_ppm: u32,
    in_bad_state: bool,
    rng: DeterministicRng,
}

impl GilbertElliottChannel {
    /// Constructs a Gilbert-Elliott channel with explicit ppm parameters and PRNG seed.
    pub const fn new(
        p_g_to_b_ppm: u32,
        p_b_to_g_ppm: u32,
        loss_good_ppm: u32,
        loss_bad_ppm: u32,
        seed: u64,
    ) -> Self {
        Self {
            p_g_to_b_ppm,
            p_b_to_g_ppm,
            loss_good_ppm,
            loss_bad_ppm,
            in_bad_state: false,
            rng: DeterministicRng::new(seed),
        }
    }

    /// Preset for virtual LoRa RF link (~10% bursty erasure).
    pub const fn lora_urban(seed: u64) -> Self {
        Self::new(40_000, 360_000, 20_000, 750_000, seed)
    }

    /// Preset for virtual Cellular SMS / Iridium SBD (~15% packet erasure).
    pub const fn sat_or_sms_intermittent(seed: u64) -> Self {
        Self::new(60_000, 340_000, 30_000, 800_000, seed)
    }

    /// Steps the Markov chain once and returns `true` iff the current symbol/packet is erased.
    pub fn next_erased(&mut self) -> bool {
        let trans = self.rng.next_ppm();
        if self.in_bad_state {
            if trans < self.p_b_to_g_ppm {
                self.in_bad_state = false;
            }
        } else if trans < self.p_g_to_b_ppm {
            self.in_bad_state = true;
        }
        let loss_prob = if self.in_bad_state {
            self.loss_bad_ppm
        } else {
            self.loss_good_ppm
        };
        self.rng.next_ppm() < loss_prob
    }

    /// Corrupts up to `max_corrupt_bytes` in `frame` deterministically using Markov burst draws.
    pub fn corrupt_frame_bytes(&mut self, frame: &mut [u8], max_corrupt_bytes: usize) -> usize {
        let mut corrupted = 0usize;
        for byte in frame.iter_mut() {
            if self.next_erased() && corrupted < max_corrupt_bytes {
                let mask = ((self.rng.next_u64() & 0xFF) as u8) | 0x01;
                *byte ^= mask;
                corrupted += 1;
            }
        }
        corrupted
    }
}

/// Semtech AN1200.13 exact LoRa Time-on-Air in microseconds (`CR = 4/5`, `preamble = 8`, `CRC = 1`, `IH = 0`).
pub fn lora_time_on_air_us(sf: u8, bw_hz: u32, payload_bytes: usize) -> Option<u64> {
    if !(7..=12).contains(&sf) || bw_hz == 0 {
        return None;
    }
    let sf_u32 = u32::from(sf);
    let symbols_per_sec_num = 1u64 << sf;
    // T_sym in microseconds = (2^SF * 1_000_000) / bw_hz
    let t_sym_us_x100 = (symbols_per_sec_num * 100_000_000) / u64::from(bw_hz);
    let t_preamble_us_x100 = (t_sym_us_x100 * 1225) / 100; // (8 + 4.25) * T_sym

    let de = if bw_hz <= 125_000 && sf >= 11 {
        1i64
    } else {
        0i64
    };
    let pl = payload_bytes as i64;
    let sf_i = i64::from(sf_u32);
    let num = 8 * pl - 4 * sf_i + 28 + 16; // IH=0, CRC=1
    let denom = 4 * (sf_i - 2 * de);
    let ceil_div = if num <= 0 {
        0
    } else {
        (num + denom - 1) / denom
    };
    let n_payload = 8 + ceil_div * 5; // CR = 4/5 -> (CR + 4) = 5 with CR=1
    let total_us = (t_preamble_us_x100 + (n_payload as u64) * t_sym_us_x100) / 100;
    Some(total_us)
}
