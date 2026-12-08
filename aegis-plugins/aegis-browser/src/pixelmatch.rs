use crate::BrowserError;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PixelmatchOptions {
    /// Perceptual HyAB/OKLab threshold in `(0.0, 1.0]`. Lower is stricter. Default `0.1`.
    pub threshold: f64,
    /// If false, anti-aliased edge pixels are excluded from the diff count.
    pub include_aa: bool,
    /// Dimming alpha in `[0.0, 1.0]` applied to matching pixels in optional output buffer.
    pub alpha: f64,
    /// Sliding window dimension (e.g. `16` for 16x16 local-defect check; `0` disables window scan).
    pub window_size: usize,
}

impl Default for PixelmatchOptions {
    fn default() -> Self {
        Self {
            threshold: 0.1,
            include_aa: false,
            alpha: 0.1,
            window_size: 16,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PixelmatchReport {
    pub width: usize,
    pub height: usize,
    pub total_pixels: usize,
    pub compared_pixels: usize,
    pub total_diff_pixels: usize,
    pub max_window_diff: usize,
    pub diff_ratio: f64,
}

#[inline]
fn srgb_to_linear(c: u8) -> f64 {
    let v = f64::from(c) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

#[inline]
fn rgb_to_oklab(r: u8, g: u8, b: u8, a: u8) -> (f64, f64, f64) {
    let af = f64::from(a) / 255.0;
    // Composite over white background when semi-transparent, matching perceptual diff semantics.
    let lr = srgb_to_linear(r) * af + (1.0 - af);
    let lg = srgb_to_linear(g) * af + (1.0 - af);
    let lb = srgb_to_linear(b) * af + (1.0 - af);

    let l = 0.412_221_470_8 * lr + 0.536_332_536_3 * lg + 0.051_445_992_9 * lb;
    let m = 0.211_903_498_2 * lr + 0.680_699_545_1 * lg + 0.107_396_956_6 * lb;
    let s = 0.088_302_461_9 * lr + 0.281_718_837_6 * lg + 0.629_978_700_5 * lb;

    let l_ = l.cbrt();
    let m_ = m.cbrt();
    let s_ = s.cbrt();

    let ok_l = 0.210_454_255_3 * l_ + 0.793_617_785 * m_ - 0.004_072_046_8 * s_;
    let ok_a = 1.977_998_495_1 * l_ - 2.428_592_205 * m_ + 0.450_593_709_9 * s_;
    let ok_b = 0.025_904_037_1 * l_ + 0.782_771_766_2 * m_ - 0.808_675_766 * s_;
    (ok_l, ok_a, ok_b)
}

#[inline]
fn oklab_hyab_delta(img1: &[u8], img2: &[u8], pos: usize) -> f64 {
    let (l1, a1, b1) = rgb_to_oklab(img1[pos], img1[pos + 1], img1[pos + 2], img1[pos + 3]);
    let (l2, a2, b2) = rgb_to_oklab(img2[pos], img2[pos + 1], img2[pos + 2], img2[pos + 3]);
    let dl = l1 - l2;
    let da = a1 - a2;
    let db = b1 - b2;
    let d_chroma = (da * da + db * db).sqrt();
    let signed = dl.abs() + d_chroma;
    if l1 >= l2 { signed } else { -signed }
}

#[inline]
fn luma_at(img: &[u8], pos: usize) -> f64 {
    let a = f64::from(img[pos + 3]) / 255.0;
    let y = 0.298_895_31 * f64::from(img[pos])
        + 0.586_622_47 * f64::from(img[pos + 1])
        + 0.114_482_23 * f64::from(img[pos + 2]);
    255.0 + (y - 255.0) * a
}

fn has_many_siblings(img: &[u8], x1: usize, y1: usize, width: usize, height: usize) -> bool {
    let x0 = x1.saturating_sub(1);
    let y0 = y1.saturating_sub(1);
    let x2 = (x1 + 1).min(width - 1);
    let y2 = (y1 + 1).min(height - 1);
    let center = (y1 * width + x1) * 4;
    let mut zeroes = usize::from(x1 == x0 || x1 == x2 || y1 == y0 || y1 == y2);
    for y in y0..=y2 {
        for x in x0..=x2 {
            if x == x1 && y == y1 {
                continue;
            }
            let pos = (y * width + x) * 4;
            if img[center] == img[pos]
                && img[center + 1] == img[pos + 1]
                && img[center + 2] == img[pos + 2]
                && img[center + 3] == img[pos + 3]
            {
                zeroes += 1;
                if zeroes > 2 {
                    return true;
                }
            }
        }
    }
    false
}

/// Vysniauskas 2009 anti-aliased edge classifier in 3x3 neighborhood.
fn is_antialiased(
    img1: &[u8],
    x1: usize,
    y1: usize,
    width: usize,
    height: usize,
    img2: &[u8],
) -> bool {
    let x0 = x1.saturating_sub(1);
    let y0 = y1.saturating_sub(1);
    let x2 = (x1 + 1).min(width - 1);
    let y2 = (y1 + 1).min(height - 1);
    let center_luma = luma_at(img1, (y1 * width + x1) * 4);
    let mut zeroes = usize::from(x1 == x0 || x1 == x2 || y1 == y0 || y1 == y2);
    let mut min_delta = 0.0_f64;
    let mut max_delta = 0.0_f64;
    let mut min_pos = (0usize, 0usize);
    let mut max_pos = (0usize, 0usize);

    for y in y0..=y2 {
        for x in x0..=x2 {
            if x == x1 && y == y1 {
                continue;
            }
            let pos = (y * width + x) * 4;
            let delta = luma_at(img1, pos) - center_luma;
            if delta == 0.0 {
                zeroes += 1;
                if zeroes > 2 {
                    return false;
                }
            } else if delta < min_delta {
                min_delta = delta;
                min_pos = (x, y);
            } else if delta > max_delta {
                max_delta = delta;
                max_pos = (x, y);
            }
        }
    }
    if min_delta == 0.0 || max_delta == 0.0 {
        return false;
    }
    (has_many_siblings(img1, min_pos.0, min_pos.1, width, height)
        && has_many_siblings(img2, min_pos.0, min_pos.1, width, height))
        || (has_many_siblings(img1, max_pos.0, max_pos.1, width, height)
            && has_many_siblings(img2, max_pos.0, max_pos.1, width, height))
}

/// Compare two equal-sized RGBA buffers using OKLab + HyAB + AA suppression + N×N window max-diff.
pub fn pixelmatch_rgba(
    img1: &[u8],
    img2: &[u8],
    width: usize,
    height: usize,
    options: &PixelmatchOptions,
    ignore_mask: Option<&[u8]>,
    mut output_rgba: Option<&mut [u8]>,
) -> Result<PixelmatchReport, BrowserError> {
    if width == 0 || height == 0 {
        return Err(BrowserError::InvalidOption(
            "image dimensions must be non-zero".to_string(),
        ));
    }
    if !options.threshold.is_finite() || options.threshold < 0.0 {
        return Err(BrowserError::InvalidOption(
            "threshold must be finite and non-negative".to_string(),
        ));
    }
    let total_pixels = width
        .checked_mul(height)
        .ok_or_else(|| BrowserError::InvalidOption("image pixel count overflow".to_string()))?;
    let expected_len = total_pixels
        .checked_mul(4)
        .ok_or_else(|| BrowserError::InvalidOption("image byte length overflow".to_string()))?;

    if img1.len() != expected_len || img2.len() != expected_len {
        return Err(BrowserError::InvalidOption(format!(
            "RGBA length mismatch: expected {expected_len}, got {} and {}",
            img1.len(),
            img2.len()
        )));
    }
    if let Some(mask) = ignore_mask
        && mask.len() != total_pixels
    {
        return Err(BrowserError::InvalidOption(format!(
            "ignore_mask length {} != pixel count {total_pixels}",
            mask.len()
        )));
    }
    if let Some(ref out) = output_rgba
        && out.len() != expected_len
    {
        return Err(BrowserError::InvalidOption(format!(
            "output_rgba length {} != expected {expected_len}",
            out.len()
        )));
    }

    // Scale OKLab HyAB distance (~[0, 1.5]) conservatively to threshold * 0.45.
    let max_delta = options.threshold * 0.45;
    let mut diff_grid = vec![0u8; total_pixels];
    let mut total_diff_pixels = 0usize;
    let mut compared_pixels = 0usize;

    for y in 0..height {
        for x in 0..width {
            let idx = y * width + x;
            let pos = idx * 4;
            if ignore_mask.map(|m| m[idx] != 0).unwrap_or(false) {
                if let Some(ref mut out) = output_rgba {
                    out[pos] = 64;
                    out[pos + 1] = 64;
                    out[pos + 2] = 96;
                    out[pos + 3] = 255;
                }
                continue;
            }
            compared_pixels += 1;

            let identical = img1[pos..pos + 4] == img2[pos..pos + 4];
            if identical {
                if let Some(ref mut out) = output_rgba {
                    let gray = ((0.299 * f64::from(img1[pos])
                        + 0.587 * f64::from(img1[pos + 1])
                        + 0.114 * f64::from(img1[pos + 2]))
                        * options.alpha) as u8;
                    out[pos] = gray;
                    out[pos + 1] = gray;
                    out[pos + 2] = gray;
                    out[pos + 3] = 255;
                }
                continue;
            }

            let delta = oklab_hyab_delta(img1, img2, pos);
            if delta.abs() > max_delta {
                let aa = !options.include_aa
                    && (is_antialiased(img1, x, y, width, height, img2)
                        || is_antialiased(img2, x, y, width, height, img1));
                if !aa {
                    diff_grid[idx] = 1;
                    total_diff_pixels += 1;
                    if let Some(ref mut out) = output_rgba {
                        if delta < 0.0 {
                            out[pos] = 255;
                            out[pos + 1] = 170;
                            out[pos + 2] = 0;
                        } else {
                            out[pos] = 255;
                            out[pos + 1] = 0;
                            out[pos + 2] = 0;
                        }
                        out[pos + 3] = 255;
                    }
                    continue;
                } else if let Some(ref mut out) = output_rgba {
                    out[pos] = 255;
                    out[pos + 1] = 255;
                    out[pos + 2] = 0;
                    out[pos + 3] = 255;
                    continue;
                }
            }
            if let Some(ref mut out) = output_rgba {
                let gray = (luma_at(img1, pos) * options.alpha).clamp(0.0, 255.0) as u8;
                out[pos] = gray;
                out[pos + 1] = gray;
                out[pos + 2] = gray;
                out[pos + 3] = 255;
            }
        }
    }

    let max_window_diff = if options.window_size == 0 || total_diff_pixels == 0 {
        total_diff_pixels.min(usize::from(options.window_size > 0) * total_diff_pixels)
    } else {
        let win = options.window_size.min(width).min(height).max(1);
        // 2D prefix sums give exact O(W*H) local-window max diff regardless of window size.
        let stride = width + 1;
        let mut prefix = vec![0usize; (width + 1) * (height + 1)];
        for y in 0..height {
            let mut row_acc = 0usize;
            for x in 0..width {
                row_acc += usize::from(diff_grid[y * width + x]);
                prefix[(y + 1) * stride + (x + 1)] = prefix[y * stride + (x + 1)] + row_acc;
            }
        }
        let mut worst = 0usize;
        for y in 0..=(height - win) {
            for x in 0..=(width - win) {
                let count = prefix[(y + win) * stride + (x + win)] + prefix[y * stride + x]
                    - prefix[(y + win) * stride + x]
                    - prefix[y * stride + (x + win)];
                if count > worst {
                    worst = count;
                }
            }
        }
        worst
    };

    let diff_ratio = if compared_pixels == 0 {
        0.0
    } else {
        total_diff_pixels as f64 / compared_pixels as f64
    };

    Ok(PixelmatchReport {
        width,
        height,
        total_pixels,
        compared_pixels,
        total_diff_pixels,
        max_window_diff,
        diff_ratio,
    })
}
