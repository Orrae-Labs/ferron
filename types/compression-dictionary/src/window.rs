//! Compression window sizes that every conforming client can decode.

/// Smallest Zstandard window log (`ZSTD_WINDOWLOG_MIN`).
const ZSTD_MIN_WINDOW_LOG: u32 = 10;
/// Smallest and largest Brotli window log (RFC 7932 section 9.1). 24 also
/// keeps the window within the 16 MB that RFC 9842 section 4 allows.
const BROTLI_WINDOW_LOG: std::ops::RangeInclusive<u8> = 10..=24;

/// RFC 9842 section 5 sizes the `dcz` window limit in "MB" without saying
/// whether that is 10^6 or 2^20 bytes. The window must be strictly below the
/// limit, which gives the same caps (2^22 and 2^26) under either reading.
const DCZ_MIN_LIMIT: u64 = 8_000_000;
const DCZ_MAX_LIMIT: u64 = 128_000_000;

/// The Zstandard window log for a `dcz` delta.
///
/// The window covers the dictionary plus the content where possible, so
/// the whole dictionary stays reachable. It never reaches the limit in RFC
/// 9842 section 5: the window "MUST be lower than" the larger of 8 MB and
/// 1.25 times the dictionary size, capped at 128 MB. When the dictionary
/// and content are larger than that, the window is cut to fit and the
/// start of the dictionary becomes unreachable; the output is still valid.
#[must_use]
pub fn zstd_window_log(dictionary_len: u64, content_len: u64) -> u32 {
    let limit = dictionary_len
        .saturating_add(dictionary_len / 4)
        .clamp(DCZ_MIN_LIMIT, DCZ_MAX_LIMIT);
    // The largest power of two strictly below `limit`.
    let largest_allowed = (limit - 1).ilog2();
    ceil_log2(dictionary_len.saturating_add(content_len))
        .clamp(ZSTD_MIN_WINDOW_LOG, largest_allowed)
}

/// The Brotli window log (`lgwin`) for a `dcb` delta: the smallest from 10
/// to 24 that covers the dictionary plus the content, or 24 when none
/// does. A `u8`, so it converts to the encoder's `i32` without a check.
#[must_use]
pub fn brotli_window_log(dictionary_len: u64, content_len: u64) -> u8 {
    let total = dictionary_len.saturating_add(content_len);
    let largest = *BROTLI_WINDOW_LOG.end();
    BROTLI_WINDOW_LOG
        .into_iter()
        .find(|&window_log| total <= 1_u64 << window_log)
        .unwrap_or(largest)
}

/// The smallest `n` with `2^n >= value`; 0 for 0 and 1.
const fn ceil_log2(value: u64) -> u32 {
    match value.checked_next_power_of_two() {
        Some(power) => power.trailing_zeros(),
        None => u64::BITS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn small_inputs_get_the_minimum_window() {
        assert_eq!(zstd_window_log(0, 0), 10);
        assert_eq!(zstd_window_log(100, 100), 10);
        assert_eq!(brotli_window_log(0, 0), 10);
    }

    #[test]
    fn window_covers_dictionary_plus_content() {
        // 300 KiB + 300 KiB = 600 KiB needs 2^20.
        assert_eq!(zstd_window_log(300 * 1024, 300 * 1024), 20);
        assert_eq!(brotli_window_log(300 * 1024, 300 * 1024), 20);
        // Exactly a power of two fits without rounding up.
        assert_eq!(zstd_window_log(MIB / 2, MIB / 2), 20);
        assert_eq!(brotli_window_log(MIB / 2, MIB / 2), 20);
        // One byte more needs the next power of two.
        assert_eq!(brotli_window_log(MIB / 2, MIB / 2 + 1), 21);
    }

    #[test]
    fn zstd_window_stays_below_eight_decimal_megabytes() {
        // 2^23 = 8,388,608 is not below 8,000,000, so 22 is the cap for a
        // small dictionary however large the content is.
        assert_eq!(zstd_window_log(1024, 100 * MIB), 22);
    }

    #[test]
    fn zstd_window_grows_with_a_large_dictionary() {
        // 1.25 x 20 MiB = 26,214,400; the largest power of two below it is
        // 2^24.
        assert_eq!(zstd_window_log(20 * MIB, 20 * MIB), 24);
        // A dictionary over 128 MB is capped at 2^26 (2^27 = 134,217,728 is
        // not below 128,000,000).
        assert_eq!(zstd_window_log(200 * MIB, 200 * MIB), 26);
    }

    #[test]
    fn zstd_window_is_strictly_below_a_power_of_two_limit() {
        // 26,843,546 + 26,843,546 / 4 = 33,554,432 = 2^25 exactly. The
        // window "MUST be lower than" the limit, so 2^24.
        assert_eq!(26_843_546 + 26_843_546 / 4, 1_u64 << 25);
        assert_eq!(zstd_window_log(26_843_546, 26_843_546), 24);
    }

    #[test]
    fn brotli_window_is_capped_at_24() {
        assert_eq!(brotli_window_log(20 * MIB, 20 * MIB), 24);
        assert_eq!(brotli_window_log(u64::MAX, u64::MAX), 24);
    }
}
