//! Named numeric conversions that can lose information.
//!
//! Each helper is the one place a given lossy `as` cast is allowed. Integer
//! conversions do not need a helper: call sites use `TryFrom` and say what
//! happens when the value does not fit.
//!
//! Float to integer helpers saturate, which is what `as` does: NaN becomes
//! zero, and values outside the target range clamp to its bounds.

/// Converts to `f64`. Values above 2^53 round to the nearest `f64`.
#[inline]
#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "callers want an approximate float, such as a metric value or a ratio"
)]
pub const fn u64_to_f64(value: u64) -> f64 {
    value as f64
}

/// Converts to `f64`. Values above 2^53 round to the nearest `f64`.
#[inline]
#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "callers want an approximate float, such as a metric value or a ratio"
)]
pub const fn usize_to_f64(value: usize) -> f64 {
    value as f64
}

/// Converts to `f64`. Magnitudes above 2^53 round to the nearest `f64`.
#[inline]
#[must_use]
#[expect(
    clippy::cast_precision_loss,
    reason = "callers want an approximate float, such as a metric value or a ratio"
)]
pub const fn i64_to_f64(value: i64) -> f64 {
    value as f64
}

/// Converts to `u64`, truncating toward zero. NaN and negatives become 0;
/// values above `u64::MAX` become `u64::MAX`.
#[inline]
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "`as` saturates float to integer casts, which is the documented behaviour"
)]
pub const fn f64_to_u64_saturating(value: f64) -> u64 {
    value as u64
}

/// Converts to `u32`, truncating toward zero. NaN and negatives become 0;
/// values above `u32::MAX` become `u32::MAX`.
#[inline]
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "`as` saturates float to integer casts, which is the documented behaviour"
)]
pub const fn f64_to_u32_saturating(value: f64) -> u32 {
    value as u32
}

/// Converts to `usize`, truncating toward zero. NaN and negatives become 0;
/// values above `usize::MAX` become `usize::MAX`.
#[inline]
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "`as` saturates float to integer casts, which is the documented behaviour"
)]
pub const fn f64_to_usize_saturating(value: f64) -> usize {
    value as usize
}

/// Converts to `i64`, truncating toward zero. NaN becomes 0; values outside
/// the `i64` range clamp to its bounds.
#[inline]
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "`as` saturates float to integer casts, which is the documented behaviour"
)]
pub const fn f64_to_i64_saturating(value: f64) -> i64 {
    value as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_to_integer_saturates() {
        assert_eq!(f64_to_u64_saturating(f64::NAN), 0);
        assert_eq!(f64_to_u64_saturating(-1.5), 0);
        assert_eq!(f64_to_u64_saturating(1e30), u64::MAX);
        assert_eq!(f64_to_u64_saturating(2.9), 2);
        assert_eq!(f64_to_u32_saturating(1e12), u32::MAX);
        assert_eq!(f64_to_usize_saturating(-0.0), 0);
        assert_eq!(f64_to_i64_saturating(-1e30), i64::MIN);
        assert_eq!(f64_to_i64_saturating(f64::NAN), 0);
    }

    #[test]
    fn integer_to_float_is_exact_below_two_to_the_53() {
        assert_eq!(u64_to_f64(1 << 53), 9_007_199_254_740_992.0);
        assert_eq!(usize_to_f64(42), 42.0);
        assert_eq!(i64_to_f64(-7), -7.0);
    }
}
