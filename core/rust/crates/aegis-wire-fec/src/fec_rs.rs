//! Pure `#![no_std]` systematic GF(256) Reed-Solomon FEC (`RS(n, k)` up to 255B).
//!
//! Uses primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`, generator `alpha = 2`)
//! with compile-time lookup tables (~512 B Flash, zero heap allocations).
//! Supports both:
//! - Intra-packet byte error & erasure correction (`rs_encode`, `rs_decode_in_place`):
//!   corrects `e` byte errors + `s` known erasures whenever `2*e + s <= nsym`.
//! - Inter-packet systematic MDS erasure coding (`rs_erasure_encode_shards`,
//!   `rs_erasure_reconstruct_shards`): splits `k` data shards + `m` repair shards (`k + m <= 255`)
//!   recovering exact original data from any `k` received shards.

use crate::error::WireError;

/// Maximum codeword size in GF(2^8).
pub const RS_MAX_CODEWORD_BYTES: usize = 255;
/// Maximum supported parity symbol count per codeword.
pub const RS_MAX_NSYM: usize = 128;

const GF_PRIMITIVE_POLY: u16 = 0x11D;

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

const fn build_gf_tables() -> GfTables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_PRIMITIVE_POLY;
        }
        i += 1;
    }
    let mut j = 255usize;
    while j < 512 {
        exp[j] = exp[j - 255];
        j += 1;
    }
    GfTables { exp, log }
}

const GF: GfTables = build_gf_tables();

/// Multiplies two elements in GF(2^8).
#[inline]
pub const fn gf256_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.exp[GF.log[a as usize] as usize + GF.log[b as usize] as usize]
    }
}

/// Divides `a` by `b` in GF(2^8). Panics if `b == 0`.
#[inline]
pub const fn gf256_div(a: u8, b: u8) -> u8 {
    assert!(b != 0, "division by zero in GF(256)");
    if a == 0 {
        0
    } else {
        GF.exp[(GF.log[a as usize] as usize + 255 - GF.log[b as usize] as usize) % 255]
    }
}

/// Raises `a` to integer power `power` in GF(2^8).
#[inline]
pub const fn gf256_pow(a: u8, power: usize) -> u8 {
    if power == 0 {
        1
    } else if a == 0 {
        0
    } else {
        GF.exp[(GF.log[a as usize] as usize * (power % 255)) % 255]
    }
}

/// Multiplicative inverse in GF(2^8). Panics if `a == 0`.
#[inline]
pub const fn gf256_inv(a: u8) -> u8 {
    assert!(a != 0, "multiplicative inverse of zero in GF(256)");
    GF.exp[255 - GF.log[a as usize] as usize]
}

fn poly_mul(p: &[u8], q: &[u8], out: &mut [u8]) -> usize {
    let out_len = p.len() + q.len() - 1;
    for b in &mut out[..out_len] {
        *b = 0;
    }
    for (i, &pi) in p.iter().enumerate() {
        if pi == 0 {
            continue;
        }
        for (j, &qj) in q.iter().enumerate() {
            out[i + j] ^= gf256_mul(pi, qj);
        }
    }
    out_len
}

fn poly_eval_asc(poly: &[u8], x: u8) -> u8 {
    // Evaluate sum_{j} poly[j] * x^j via Horner from highest degree.
    let mut y = 0u8;
    for &c in poly.iter().rev() {
        y = gf256_mul(y, x) ^ c;
    }
    y
}

fn poly_eval_desc(poly: &[u8], x: u8) -> u8 {
    let mut y = 0u8;
    for &c in poly {
        y = gf256_mul(y, x) ^ c;
    }
    y
}

fn rs_generator_poly(nsym: usize, gen_out: &mut [u8; RS_MAX_NSYM + 1]) -> usize {
    // Descending degree: gen[0]*x^nsym + ... + gen[nsym]
    gen_out[0] = 1;
    let mut cur_len = 1usize;
    let mut tmp = [0u8; RS_MAX_NSYM + 1];
    for i in 0..nsym {
        let factor = [1u8, gf256_pow(2, i)];
        let next_len = poly_mul(&gen_out[..cur_len], &factor, &mut tmp);
        gen_out[..next_len].copy_from_slice(&tmp[..next_len]);
        cur_len = next_len;
    }
    cur_len
}

/// Encodes `msg` into `out` (`msg.len() + nsym <= 255`), producing `[msg | parity]`.
pub fn rs_encode(msg: &[u8], nsym: usize, out: &mut [u8]) -> Result<usize, WireError> {
    if nsym == 0 || nsym > RS_MAX_NSYM || msg.is_empty() || msg.len() + nsym > RS_MAX_CODEWORD_BYTES
    {
        return Err(WireError::InvalidFecParameters);
    }
    let total = msg.len() + nsym;
    if out.len() < total {
        return Err(WireError::BufferTooSmall);
    }
    let mut gen_poly = [0u8; RS_MAX_NSYM + 1];
    let gen_len = rs_generator_poly(nsym, &mut gen_poly);

    let mut work = [0u8; RS_MAX_CODEWORD_BYTES];
    work[..msg.len()].copy_from_slice(msg);
    for b in &mut work[msg.len()..total] {
        *b = 0;
    }
    for i in 0..msg.len() {
        let coef = work[i];
        if coef != 0 {
            for j in 1..gen_len {
                work[i + j] ^= gf256_mul(gen_poly[j], coef);
            }
        }
    }
    out[..msg.len()].copy_from_slice(msg);
    out[msg.len()..total].copy_from_slice(&work[msg.len()..total]);
    Ok(total)
}

/// Decodes and repairs an `RS(n, k)` codeword in place (`n = cw.len() <= 255`).
///
/// `erasures` lists known 0-based erased byte indices inside `0..cw.len()`.
/// Returns the total number of repaired symbols (errored + erased).
pub fn rs_decode_in_place(
    cw: &mut [u8],
    nsym: usize,
    erasures: &[usize],
) -> Result<usize, WireError> {
    let n = cw.len();
    if nsym == 0 || nsym > RS_MAX_NSYM || n <= nsym || n > RS_MAX_CODEWORD_BYTES {
        return Err(WireError::InvalidFecParameters);
    }
    if erasures.len() > nsym {
        return Err(WireError::FecUncorrectable);
    }

    // Validate erasure indices and deduplicate cleanly in fixed stack bitmap.
    let mut seen_erasure = [false; RS_MAX_CODEWORD_BYTES];
    let mut unique_erasures = [0usize; RS_MAX_NSYM];
    let mut e_count = 0usize;
    for &pos in erasures {
        if pos >= n {
            return Err(WireError::InvalidFecParameters);
        }
        if !seen_erasure[pos] {
            seen_erasure[pos] = true;
            unique_erasures[e_count] = pos;
            e_count += 1;
        }
    }

    // Zero erased positions before syndrome calculation so any garbage in erased slots cannot poison S_j.
    for &pos in &unique_erasures[..e_count] {
        cw[pos] = 0;
    }

    let mut synd = [0u8; RS_MAX_NSYM];
    let mut all_zero = true;
    for (j, slot) in synd[..nsym].iter_mut().enumerate() {
        let val = poly_eval_desc(cw, gf256_pow(2, j));
        *slot = val;
        if val != 0 {
            all_zero = false;
        }
    }
    if all_zero {
        return Ok(0);
    }

    // Build ascending erasure locator polynomial: prod (1 + X_p * z) where X_p = 2^(n - 1 - pos).
    let mut erase_loc = [0u8; RS_MAX_NSYM + 2];
    erase_loc[0] = 1;
    let mut erase_loc_len = 1usize;
    let mut tmp = [0u8; RS_MAX_NSYM + 2];
    for &pos in &unique_erasures[..e_count] {
        let x_p = gf256_pow(2, n - 1 - pos);
        let factor = [1u8, x_p];
        let next_len = poly_mul(&erase_loc[..erase_loc_len], &factor, &mut tmp);
        erase_loc[..next_len].copy_from_slice(&tmp[..next_len]);
        erase_loc_len = next_len;
    }

    // Unified Berlekamp-Massey initialized with erasure locator.
    let mut err_loc = [0u8; RS_MAX_NSYM + 2];
    let mut old_loc = [0u8; RS_MAX_NSYM + 2];
    err_loc[..erase_loc_len].copy_from_slice(&erase_loc[..erase_loc_len]);
    old_loc[..erase_loc_len].copy_from_slice(&erase_loc[..erase_loc_len]);
    let mut err_loc_len = erase_loc_len;
    let mut old_loc_len = erase_loc_len;
    let mut l: usize = 0;

    for i in 0..(nsym - e_count) {
        let k = i + e_count;
        let mut delta = synd[k];
        for j in 1..err_loc_len {
            if j <= k {
                delta ^= gf256_mul(err_loc[j], synd[k - j]);
            }
        }
        // Shift old_loc *= z
        if old_loc_len + 1 > old_loc.len() {
            return Err(WireError::FecUncorrectable);
        }
        for idx in (0..old_loc_len).rev() {
            old_loc[idx + 1] = old_loc[idx];
        }
        old_loc[0] = 0;
        old_loc_len += 1;

        if delta != 0 {
            let mut t = [0u8; RS_MAX_NSYM + 2];
            let t_len = err_loc_len.max(old_loc_len);
            t[..err_loc_len].copy_from_slice(&err_loc[..err_loc_len]);
            for j in 0..old_loc_len {
                t[j] ^= gf256_mul(old_loc[j], delta);
            }
            if 2 * l <= i {
                l = i + 1 - l;
                let inv_delta = gf256_inv(delta);
                for j in 0..err_loc_len {
                    old_loc[j] = gf256_mul(err_loc[j], inv_delta);
                }
                old_loc_len = err_loc_len;
            }
            err_loc[..t_len].copy_from_slice(&t[..t_len]);
            err_loc_len = t_len;
        }
    }

    // Trim trailing zero coefficients on err_loc.
    while err_loc_len > 1 && err_loc[err_loc_len - 1] == 0 {
        err_loc_len -= 1;
    }
    let total_deg = err_loc_len - 1;
    if total_deg < e_count {
        return Err(WireError::FecUncorrectable);
    }
    let err_count = total_deg - e_count;
    if 2 * err_count + e_count > nsym {
        return Err(WireError::FecUncorrectable);
    }

    // Chien search across positions p = 0..n where z_p = X_p^-1 = 2^(-(n - 1 - p)).
    let mut err_pos = [0usize; RS_MAX_NSYM];
    let mut found = 0usize;
    for p in 0..n {
        let power = n - 1 - p;
        let x_p = gf256_pow(2, power);
        let z_p = gf256_inv(x_p);
        if poly_eval_asc(&err_loc[..err_loc_len], z_p) == 0 {
            if found >= RS_MAX_NSYM {
                return Err(WireError::FecUncorrectable);
            }
            err_pos[found] = p;
            found += 1;
        }
    }
    if found != total_deg {
        return Err(WireError::FecUncorrectable);
    }

    // Compute Omega(z) = (S(z) * Lambda(z)) mod z^nsym
    let mut omega = [0u8; RS_MAX_NSYM];
    for k in 0..nsym {
        let mut acc = 0u8;
        for j in 0..err_loc_len {
            if j <= k {
                acc ^= gf256_mul(err_loc[j], synd[k - j]);
            }
        }
        omega[k] = acc;
    }

    // Forney evaluation at each located root z_p = X_p^-1:
    // magnitude = Omega(z_p) / (z_p * Lambda'(z_p))
    // In GF(2^m), z * Lambda'(z) = sum_{j odd} Lambda[j] * z^j.
    let mut fixed = 0usize;
    for &p in &err_pos[..found] {
        let x_p = gf256_pow(2, n - 1 - p);
        let z_p = gf256_inv(x_p);
        let num = poly_eval_asc(&omega[..nsym], z_p);
        let mut denom = 0u8;
        let mut z_pow = z_p;
        let z_sq = gf256_mul(z_p, z_p);
        let mut j = 1usize;
        while j < err_loc_len {
            denom ^= gf256_mul(err_loc[j], z_pow);
            z_pow = gf256_mul(z_pow, z_sq);
            j += 2;
        }
        if denom == 0 {
            return Err(WireError::FecUncorrectable);
        }
        let mag = gf256_div(num, denom);
        if mag != 0 {
            cw[p] ^= mag;
            fixed += 1;
        }
    }

    // Final fail-closed syndrome verification: all syndromes must vanish after repair.
    for j in 0..nsym {
        if poly_eval_desc(cw, gf256_pow(2, j)) != 0 {
            return Err(WireError::FecUncorrectable);
        }
    }

    Ok(fixed.max(e_count))
}

/// Generates `parity_shards` systematic GF(256) MDS erasure parity shards from `data_shards`
/// (`k = data_shards.len()`, `m = parity_shards.len()`, `k + m <= 255`, equal shard length).
///
/// Uses a Cauchy matrix `C[r][c] = 1 / ((k + r) ^ c)` over GF(2^8), which is guaranteed
/// invertible for every `k x k` submatrix when `k + m <= 255`.
pub fn rs_erasure_encode_shards(
    data_shards: &[&[u8]],
    parity_shards: &mut [&mut [u8]],
) -> Result<(), WireError> {
    let k = data_shards.len();
    let m = parity_shards.len();
    if k == 0 || m == 0 || k + m > 255 {
        return Err(WireError::InvalidFecParameters);
    }
    let shard_len = data_shards[0].len();
    if shard_len == 0 {
        return Err(WireError::InvalidFecParameters);
    }
    if data_shards.iter().any(|s| s.len() != shard_len)
        || parity_shards.iter().any(|s| s.len() != shard_len)
    {
        return Err(WireError::InvalidFecParameters);
    }

    for (r, parity) in parity_shards.iter_mut().enumerate() {
        for b in parity.iter_mut() {
            *b = 0;
        }
        let x_r = (k + r) as u8;
        for (c, data) in data_shards.iter().enumerate() {
            let y_c = c as u8;
            let coef = gf256_inv(x_r ^ y_c);
            for idx in 0..shard_len {
                parity[idx] ^= gf256_mul(coef, data[idx]);
            }
        }
    }
    Ok(())
}

/// Reconstructs all `k` original data shards from any `>= k` present shards
/// (indexed `0..k+m`, where `0..k` are systematic data shards and `k..k+m` are parity shards).
///
/// `shards[i]` is `Some(&[u8])` if received or `None` if erased.
/// Recovered data shards are written into `out_data[0..k]`.
pub fn rs_erasure_reconstruct_shards(
    k: usize,
    m: usize,
    shards: &[Option<&[u8]>],
    out_data: &mut [&mut [u8]],
) -> Result<(), WireError> {
    if k == 0 || m == 0 || k + m > 255 || shards.len() != k + m || out_data.len() != k {
        return Err(WireError::InvalidFecParameters);
    }
    let shard_len = out_data[0].len();
    if shard_len == 0 || out_data.iter().any(|s| s.len() != shard_len) {
        return Err(WireError::InvalidFecParameters);
    }

    // Collect first `k` valid received shard indices.
    let mut avail = [0usize; 255];
    let mut count = 0usize;
    for (idx, maybe_shard) in shards.iter().enumerate() {
        if let Some(bytes) = maybe_shard {
            if bytes.len() != shard_len {
                return Err(WireError::InvalidFecParameters);
            }
            if count < k {
                avail[count] = idx;
                count += 1;
            }
        }
    }
    if count < k {
        return Err(WireError::FecUncorrectable);
    }

    // Fast path: all k systematic data shards present.
    if avail[..k].iter().all(|&idx| idx < k) {
        for (c, dst) in out_data.iter_mut().enumerate() {
            dst.copy_from_slice(shards[c].expect("systematic present"));
        }
        return Ok(());
    }

    // Build k x k encoding matrix M where row i corresponds to shard index `avail[i]`,
    // and invert M in place via Gauss-Jordan over GF(2^8) using fixed stack buffers.
    // Max k supported on stack without alloc: 64 shards (16 KiB+ payload at 255B/shard).
    if k > 64 {
        return Err(WireError::InvalidFecParameters);
    }
    let mut mat = [[0u8; 64]; 64];
    let mut inv = [[0u8; 64]; 64];
    for r in 0..k {
        let shard_idx = avail[r];
        inv[r][r] = 1;
        if shard_idx < k {
            mat[r][shard_idx] = 1;
        } else {
            let x_r = shard_idx as u8;
            for (c, cell) in mat[r].iter_mut().enumerate().take(k) {
                *cell = gf256_inv(x_r ^ (c as u8));
            }
        }
    }

    for col in 0..k {
        let mut pivot_row = col;
        while pivot_row < k && mat[pivot_row][col] == 0 {
            pivot_row += 1;
        }
        if pivot_row == k {
            return Err(WireError::FecUncorrectable);
        }
        if pivot_row != col {
            mat.swap(col, pivot_row);
            inv.swap(col, pivot_row);
        }
        let inv_pivot = gf256_inv(mat[col][col]);
        for j in 0..k {
            mat[col][j] = gf256_mul(mat[col][j], inv_pivot);
            inv[col][j] = gf256_mul(inv[col][j], inv_pivot);
        }
        for row in 0..k {
            if row == col {
                continue;
            }
            let factor = mat[row][col];
            if factor != 0 {
                for j in 0..k {
                    mat[row][j] ^= gf256_mul(factor, mat[col][j]);
                    inv[row][j] ^= gf256_mul(factor, inv[col][j]);
                }
            }
        }
    }

    for (c, dst) in out_data.iter_mut().enumerate() {
        for b in dst.iter_mut() {
            *b = 0;
        }
        for r in 0..k {
            let coef = inv[c][r];
            if coef == 0 {
                continue;
            }
            let src = shards[avail[r]].expect("checked");
            for idx in 0..shard_len {
                dst[idx] ^= gf256_mul(coef, src[idx]);
            }
        }
    }

    Ok(())
}
