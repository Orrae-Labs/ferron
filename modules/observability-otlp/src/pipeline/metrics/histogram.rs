use std::borrow::Cow;

use crate::proto::opentelemetry::proto::common::v1::KeyValue;
use crate::proto::opentelemetry::proto::metrics::v1::{
    exponential_histogram_data_point::Buckets, ExponentialHistogramDataPoint, HistogramDataPoint,
};

use super::bin;

/// Scale limits, bucket limit, and the binning formulas live in
/// [`super::bin`]; this module re-exports the bounds it is configured with.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use super::bin::EXPO_MAX_SIZE;
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub use super::bin::{EXPO_MAX_SCALE, EXPO_MIN_SCALE};

/// The default upper bounds of the buckets; the final bucket has no upper bound.
pub(super) const DEFAULT_EXPLICIT_BOUNDS: &[f64] = &[
    0.0, 5.0, 10.0, 25.0, 50.0, 75.0, 100.0, 250.0, 500.0, 750.0, 1000.0, 2500.0, 5000.0, 7500.0,
    10000.0,
];

/// A histogram aggregated into fixed, explicit buckets.
#[derive(Debug)]
pub(super) struct ExplicitHistogram {
    count: u64,
    min: f64,
    max: f64,
    sum: f64,
    bucket_counts: Vec<u64>,
    buckets: Cow<'static, [f64]>,
}

impl ExplicitHistogram {
    #[inline]
    #[must_use]
    pub(super) fn new() -> Self {
        Self::with_buckets(DEFAULT_EXPLICIT_BOUNDS.into())
    }

    #[inline]
    #[must_use]
    pub(super) fn with_buckets(buckets: Cow<'static, [f64]>) -> Self {
        Self {
            count: 0,
            min: f64::MAX,
            max: f64::MIN,
            sum: 0.0,
            bucket_counts: vec![0; buckets.len() + 1],
            buckets,
        }
    }

    /// Record one measurement into the bucket that holds it. NaN and infinite
    /// measurements are dropped: they cannot be assigned to a bucket, and they
    /// would corrupt the count, sum, and min/max (mirroring
    /// [`ExpoHistogram::record`]).
    #[inline]
    pub(super) fn record(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        self.count += 1;
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
        self.sum += value;
        let index = self.buckets.partition_point(|bound| value > *bound);
        // `bucket_counts` has one slot more than `buckets`, and
        // `partition_point` returns at most `buckets.len()`.
        if let Some(bucket_count) = self.bucket_counts.get_mut(index) {
            *bucket_count += 1;
        }
    }

    /// Export the histogram as an OTLP data point.
    #[inline]
    #[must_use]
    pub(super) fn to_proto(
        &self,
        attributes: Vec<KeyValue>,
        start_time_unix_nano: u64,
        time_unix_nano: u64,
        exemplars: Vec<crate::proto::opentelemetry::proto::metrics::v1::Exemplar>,
    ) -> HistogramDataPoint {
        HistogramDataPoint {
            attributes,
            start_time_unix_nano,
            time_unix_nano,
            count: self.count,
            sum: Some(self.sum),
            min: Some(self.min),
            max: Some(self.max),
            explicit_bounds: self.buckets.to_vec(),
            bucket_counts: self.bucket_counts.clone(),
            flags: 0,
            exemplars,
        }
    }
}

impl Default for ExplicitHistogram {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// A measurement that cannot fit even at the minimum scale is silently
/// dropped (parity with the SDK, which logs a debug message instead).
#[derive(Debug)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct ExpoHistogram {
    max_size: i32,
    count: u64,
    min: f64,
    max: f64,
    sum: f64,
    scale: i8,
    positive: ExpoBuckets,
    negative: ExpoBuckets,
    zero_count: u64,
}

impl ExpoHistogram {
    #[inline]
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn new() -> Self {
        Self {
            max_size: EXPO_MAX_SIZE,
            count: 0,
            min: f64::MAX,
            max: f64::MIN,
            sum: 0.0,
            scale: EXPO_MAX_SCALE,
            positive: ExpoBuckets::default(),
            negative: ExpoBuckets::default(),
            zero_count: 0,
        }
    }

    /// Rescale to a smaller scale (fewer buckets; `delta` bucket rows are
    /// merged). Used when a range of bins no longer fits and to honor the
    /// "downscale" semantic of cumulative histograms.
    #[inline]
    fn downscale(&mut self, delta: u32) {
        if delta == 0 {
            return;
        }
        // Callers check that the new scale stays at or above
        // `EXPO_MIN_SCALE`, so `delta` fits in `i8` and the subtraction does
        // not saturate.
        self.scale = self
            .scale
            .saturating_sub(i8::try_from(delta).unwrap_or(i8::MAX));
        self.positive.downscale(delta);
        self.negative.downscale(delta);
    }

    /// Record one measurement into the histogram, resizing the buckets if
    /// needed.
    ///
    /// NaN and infinite measurements are dropped: they cannot be assigned to
    /// a bucket, and they would corrupt the count, sum, and min/max. A
    /// finite measurement that cannot fit even at the minimum scale is
    /// silently dropped too. Neither kind affects the count, sum, or
    /// min/max.
    #[inline]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn record(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        let abs = value.abs();
        if abs == 0.0 {
            self.zero_count += 1;
        } else {
            let value_negative = value < 0.0;
            let mut bin = self.get_bin(abs);

            let bucket = if value_negative {
                &self.negative
            } else {
                &self.positive
            };
            let delta = bin::scale_delta(
                self.max_size,
                bin,
                bucket.offset,
                // At most `max_size` buckets are kept, so the length fits.
                i32::try_from(bucket.counts.len()).unwrap_or(i32::MAX),
            );
            if delta > 0 {
                let fits = i8::try_from(delta)
                    .ok()
                    .and_then(|delta| self.scale.checked_sub(delta))
                    .is_some_and(|scale| scale >= EXPO_MIN_SCALE);
                if !fits {
                    // The measurement cannot fit even at the minimum scale;
                    // drop it.
                    return;
                }
                self.downscale(delta);
                bin = bin::get_bin(abs, self.scale);
            }

            if value_negative {
                self.negative.record(bin);
            } else {
                self.positive.record(bin);
            }
        }

        self.count += 1;
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
        self.sum += value;
    }

    /// The index of the bucket `value` belongs to at a given scale.
    #[inline]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    #[must_use]
    pub fn get_bin(&self, value: f64) -> i32 {
        bin::get_bin(value, self.scale)
    }

    /// Export the histogram as an OTLP data point.
    #[inline]
    #[must_use]
    #[cfg_attr(
        not(feature = "fuzz"),
        expect(
            unreachable_pub,
            reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
        )
    )]
    pub fn to_proto(
        &self,
        attributes: Vec<KeyValue>,
        start_time_unix_nano: u64,
        time_unix_nano: u64,
        exemplars: Vec<crate::proto::opentelemetry::proto::metrics::v1::Exemplar>,
    ) -> ExponentialHistogramDataPoint {
        ExponentialHistogramDataPoint {
            attributes,
            start_time_unix_nano,
            time_unix_nano,
            count: self.count,
            sum: Some(self.sum),
            scale: i32::from(self.scale),
            zero_count: self.zero_count,
            positive: Some(self.positive.to_proto()),
            negative: Some(self.negative.to_proto()),
            flags: 0,
            exemplars,
            min: Some(self.min),
            max: Some(self.max),
            zero_threshold: 0.0,
        }
    }
}

impl Default for ExpoHistogram {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

/// A set of buckets of an exponential histogram.
#[derive(Debug, Default)]
pub(super) struct ExpoBuckets {
    /// Index of the first bucket in `counts`.
    offset: i32,
    /// Bucket counts, bucket `i` of the histogram lives at `offset + i`.
    counts: Vec<u64>,
}

impl ExpoBuckets {
    /// Increment the count for the given bin, expanding the counts if needed.
    #[inline]
    pub(super) fn record(&mut self, bin: i32) {
        if self.counts.is_empty() {
            self.counts = vec![1];
            self.offset = bin;
            return;
        }

        // The callers keep the window within `max_size` buckets (see
        // `bin::scale_delta`), so these distances are small and non-negative
        // and the conversions to `usize` cannot fail.
        if bin < self.offset {
            // Before the current start: prepend zero buckets.
            let Ok(shift) = usize::try_from(i64::from(self.offset) - i64::from(bin)) else {
                return;
            };
            let mut new_counts = vec![0; shift];
            new_counts.append(&mut self.counts);
            if let Some(first) = new_counts.first_mut() {
                *first = 1;
            }
            self.counts = new_counts;
            self.offset = bin;
            return;
        }

        let Ok(index) = usize::try_from(i64::from(bin) - i64::from(self.offset)) else {
            return;
        };
        if let Some(count) = self.counts.get_mut(index) {
            // Inside the current range.
            *count += 1;
            return;
        }
        // After the current end: append zero buckets and set the count.
        self.counts.resize(index + 1, 0);
        if let Some(count) = self.counts.get_mut(index) {
            *count = 1;
        }
    }

    /// Shrink the buckets by a factor of `2^delta`, summing the merged
    /// counts.
    #[inline]
    pub(super) fn downscale(&mut self, delta: u32) {
        if self.counts.len() <= 1 || delta < 1 {
            self.offset >>= delta;
            return;
        }
        let steps: i32 = 1 << delta;
        // Position of the first bucket inside its merged group, in 0..steps.
        let first_position = self.offset.rem_euclid(steps);
        // Both values are in 0..2^30 (the scale range bounds `delta`), so
        // they fit in `usize`.
        let (Ok(steps), Ok(first_position)) =
            (usize::try_from(steps), usize::try_from(first_position))
        else {
            self.offset >>= delta;
            return;
        };
        let mut merged_counts: Vec<u64> = Vec::new();
        for (index, &count) in self.counts.iter().enumerate() {
            let target = (index + first_position) / steps;
            if target >= merged_counts.len() {
                merged_counts.resize(target + 1, 0);
            }
            if let Some(merged) = merged_counts.get_mut(target) {
                *merged += count;
            }
        }
        self.counts = merged_counts;
        self.offset >>= delta;
    }

    #[inline]
    pub(super) fn to_proto(&self) -> Buckets {
        Buckets {
            offset: self.offset,
            bucket_counts: self.counts.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_indexes_follow_the_otlp_mapping() {
        // At scale 0 the buckets are unit-width powers of two: bucket -2 =
        // (0.25, 0.5], bucket -1 = (0.5, 1], bucket 0 = (1, 2], bucket 1 =
        // (2, 4].
        assert_eq!(bin::get_bin(1.0, 0), -1);
        assert_eq!(bin::get_bin(2.0, 0), 0);
        assert_eq!(bin::get_bin(0.5, 0), -2);
        assert_eq!(bin::get_bin(3.0, 0), 1);
        assert_eq!(bin::get_bin(1.5, 0), 0);
        // At the maximum scale, 1 maps to bucket -1 and 2 to bucket 2^20 - 1.
        assert_eq!(bin::get_bin(1.0, EXPO_MAX_SCALE), -1);
        assert_eq!(bin::get_bin(2.0, EXPO_MAX_SCALE), (1 << 20) - 1);
        assert_eq!(bin::get_bin(0.5, EXPO_MAX_SCALE), -1_048_577);
    }

    #[test]
    fn buckets_prepend_append_and_downscale() {
        // Append: bucket 0 = 1, append bucket 2 -> counts [1, 0, 1].
        let mut buckets = ExpoBuckets::default();
        buckets.record(0);
        buckets.record(2);
        assert_eq!(buckets.offset, 0);
        assert_eq!(buckets.counts, vec![1, 0, 1]);
        // Prepend: bucket -1 shifts everything right.
        buckets.record(-1);
        assert_eq!(buckets.offset, -1);
        assert_eq!(buckets.counts, vec![1, 1, 0, 1]);
        // Downscale merges adjacent bins into the half as many buckets.
        let mut buckets = ExpoBuckets::default();
        for bin in 0..4 {
            buckets.record(bin);
        }
        assert_eq!(buckets.counts, vec![1, 1, 1, 1]);
        buckets.downscale(1);
        assert_eq!(buckets.offset, 0);
        assert_eq!(buckets.counts, vec![2, 2]);
    }

    #[test]
    fn recorded_values_are_accounted_for_exactly() {
        // A spread of extreme magnitudes forces several downscales; every
        // recorded value must still be accounted for exactly once.
        let mut hist = ExpoHistogram::new();
        for value in [
            1.0,
            2.0,
            0.5,
            -1.0,
            f64::MAX,
            -f64::MAX,
            f64::MIN_POSITIVE,
            0.0,
            -0.0,
        ] {
            hist.record(value);
        }
        let point = hist.to_proto(vec![], 0, 0, vec![]);
        let positive: u64 = point.positive.as_ref().unwrap().bucket_counts.iter().sum();
        let negative: u64 = point.negative.as_ref().unwrap().bucket_counts.iter().sum();
        assert_eq!(point.count, 9, "count must cover every recorded value");
        assert_eq!(point.zero_count, 2, "both zero representations count");
        assert_eq!(positive, 5);
        assert_eq!(negative, 2);
        assert_eq!(point.sum, Some(f64::MIN_POSITIVE), "sum drifts");
        assert_eq!(point.min, Some(-f64::MAX));
        assert_eq!(point.max, Some(f64::MAX));
    }

    #[test]
    fn non_finite_values_are_dropped() {
        let mut histogram = ExpoHistogram::new();
        histogram.record(f64::NAN);
        histogram.record(f64::INFINITY);
        histogram.record(f64::NEG_INFINITY);
        assert_eq!(histogram.count, 0, "dropped values must not count");
        assert_eq!(histogram.sum, 0.0);
        assert_eq!(histogram.min, f64::MAX, "min must stay untouched");
        assert_eq!(histogram.max, f64::MIN, "max must stay untouched");
        let point = histogram.to_proto(vec![], 0, 0, vec![]);
        assert_eq!(point.count, 0);
        assert_eq!(point.zero_count, 0);
        let positive: u64 = point.positive.unwrap().bucket_counts.iter().sum();
        assert_eq!(positive, 0);

        // Finite measurements still record normally afterwards.
        histogram.record(1.0);
        let point = histogram.to_proto(vec![], 0, 0, vec![]);
        assert_eq!(point.count, 1);
        assert_eq!(point.sum, Some(1.0));
        assert_eq!(point.min, Some(1.0));
        assert_eq!(point.max, Some(1.0));
    }

    #[test]
    fn explicit_histogram_drops_non_finite_values() {
        let mut histogram = ExplicitHistogram::new();
        histogram.record(f64::NAN);
        histogram.record(f64::INFINITY);
        histogram.record(f64::NEG_INFINITY);
        assert_eq!(histogram.count, 0, "dropped values must not count");
        assert_eq!(histogram.sum, 0.0);
        assert_eq!(histogram.min, f64::MAX, "min must stay untouched");
        assert_eq!(histogram.max, f64::MIN, "max must stay untouched");
        let point = histogram.to_proto(vec![], 0, 0, vec![]);
        assert_eq!(point.count, 0);
        assert_eq!(point.bucket_counts.iter().sum::<u64>(), 0);

        // Finite measurements still record normally afterwards.
        histogram.record(5.0);
        histogram.record(f64::NAN);
        let point = histogram.to_proto(vec![], 0, 0, vec![]);
        assert_eq!(point.count, 1);
        assert_eq!(point.sum, Some(5.0));
        assert_eq!(point.min, Some(5.0));
        assert_eq!(point.max, Some(5.0));
        assert_eq!(point.bucket_counts.iter().sum::<u64>(), 1);
    }

    #[test]
    fn subnormal_and_min_normal_values_map_and_record() {
        // The smallest subnormal is 2^-1074 (bits 0x1): it must reach the
        // right bucket and be accounted for exactly once per record.
        let smallest_subnormal = f64::from_bits(1);
        assert_eq!(bin::get_bin(smallest_subnormal, 0), -1075);
        assert_eq!(
            bin::get_bin(smallest_subnormal, EXPO_MAX_SCALE),
            -((1074 << 20) + 1),
            "scale 20 bin for 2^-1074"
        );
        // The smallest normal (2^-1022) is the upper edge of bucket -1023.
        assert_eq!(bin::get_bin(f64::MIN_POSITIVE, 0), -1023);

        let mut histogram = ExpoHistogram::new();
        for _ in 0..4 {
            histogram.record(smallest_subnormal);
        }
        let point = histogram.to_proto(vec![], 0, 0, vec![]);
        let positive: u64 = point.positive.unwrap().bucket_counts.iter().sum();
        assert_eq!(point.count, 4);
        assert_eq!(positive, 4);
        assert_eq!(point.sum, Some(4.0 * smallest_subnormal));
        assert_eq!(point.min, Some(smallest_subnormal));
        assert_eq!(point.max, Some(smallest_subnormal));
    }
}
