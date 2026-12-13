use std::error::Error;

use ferron_core::config::ServerConfigurationBlock;

use super::types::{CircuitBreakerConfig, RetryBudgetConfig};
use super::{first_duration, first_flag, first_float, first_number, first_positive_u64, first_str};
use crate::types::health::{ExpectedStatusCodes, HealthCheckMethod, UpstreamHealthCheckConfig};

#[inline]
pub(super) fn parse_expected_status(
    s: &str,
) -> Result<ExpectedStatusCodes, Box<dyn Error + Send + Sync>> {
    let s = s.trim();

    if s == "2xx" {
        return Ok(ExpectedStatusCodes::Successful);
    }
    if s == "2xx,3xx" || s == "3xx,2xx" {
        return Ok(ExpectedStatusCodes::SuccessfulOrRedirect);
    }

    if let Some((start_str, end_str)) = s.split_once('-') {
        if let (Ok(start), Ok(end)) = (
            start_str.trim().parse::<u16>(),
            end_str.trim().parse::<u16>(),
        ) {
            if start <= end && start >= 100 && end < 600 {
                return Ok(ExpectedStatusCodes::Range(start, end));
            }
        }
    }

    if s.contains(',') {
        let mut codes = Vec::new();
        for part in s.split(',') {
            let code: u16 = part.trim().parse()?;
            codes.push(code);
        }
        if let [code] = codes.as_slice() {
            return Ok(ExpectedStatusCodes::Specific(*code));
        }
        return Ok(ExpectedStatusCodes::Any(codes));
    }

    let code: u16 = s.parse()?;
    Ok(ExpectedStatusCodes::Specific(code))
}

/// Parses an `active_check` sub-block. Unknown directives are ignored.
///
/// # Errors
///
/// Returns an error for an unknown `method` or an invalid `expect_status`.
#[inline]
pub(super) fn parse_active_health_check(
    block: &ServerConfigurationBlock,
    health_check_config: &mut UpstreamHealthCheckConfig,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    for (name, entries) in block.directives.iter() {
        match name.as_str() {
            "uri" => {
                if let Some(uri) = first_str(entries) {
                    health_check_config.uri = uri.to_string();
                }
            }
            "method" => {
                if let Some(method) = first_str(entries) {
                    health_check_config.method = match method.to_uppercase().as_str() {
                        "GET" => HealthCheckMethod::Get,
                        "HEAD" => HealthCheckMethod::Head,
                        _ => {
                            return Err(format!(
                                "Invalid health_check_method: {method}, must be GET or HEAD"
                            )
                            .into())
                        }
                    };
                }
            }
            "interval" => {
                if let Some(interval) = first_duration(entries) {
                    health_check_config.interval = interval;
                }
            }
            "timeout" => {
                if let Some(timeout) = first_duration(entries) {
                    health_check_config.timeout = timeout;
                }
            }
            "expect_status" => {
                if let Some(expected) = first_str(entries) {
                    health_check_config.expect_status = parse_expected_status(expected)?;
                }
            }
            "response_time_threshold" => {
                if let Some(threshold) = first_duration(entries) {
                    health_check_config.response_time_threshold = Some(threshold);
                }
            }
            "body_match" => {
                if let Some(body_match) = first_str(entries) {
                    health_check_config.body_match = Some(body_match.to_string());
                }
            }
            "consecutive_fails" => {
                if let Some(count) = first_positive_u64(entries) {
                    health_check_config.consecutive_fails = count;
                }
            }
            "consecutive_passes" => {
                if let Some(count) = first_positive_u64(entries) {
                    health_check_config.consecutive_passes = count;
                }
            }
            "no_verification" => {
                if let Some(flag) = first_flag(entries) {
                    health_check_config.no_verification = flag;
                }
            }
            _ => {}
        }
    }

    Ok(())
}

/// Parses a `retry_budget` sub-block. Out-of-range values are ignored.
#[inline]
pub(super) fn parse_retry_budget(
    block: &ServerConfigurationBlock,
    retry_budget_config: &mut RetryBudgetConfig,
) {
    for (name, entries) in block.directives.iter() {
        match name.as_str() {
            "max_retry_rate" => {
                // An integer is a percentage; a float is a fraction.
                let rate = first_number(entries)
                    .map(|percent| ferron_core::cast::i64_to_f64(percent) / 100.0)
                    .or_else(|| first_float(entries));
                if let Some(rate) = rate {
                    if (0.0..=1.0).contains(&rate) {
                        retry_budget_config.max_retry_rate = rate;
                    }
                }
            }
            "max_tokens" => {
                if let Some(tokens) = first_positive_u64(entries) {
                    retry_budget_config.max_tokens = tokens;
                }
            }
            "refill_rate" => {
                let rate = first_number(entries)
                    .map(ferron_core::cast::i64_to_f64)
                    .or_else(|| first_float(entries));
                if let Some(rate) = rate {
                    if rate >= 0.0 {
                        retry_budget_config.refill_rate = rate;
                    }
                }
            }
            _ => {}
        }
    }
}

/// Parses a `circuit_breaker` sub-block. Out-of-range values are ignored.
#[inline]
pub(super) fn parse_circuit_breaker(
    block: &ServerConfigurationBlock,
    circuit_breaker_config: &mut CircuitBreakerConfig,
) {
    for (name, entries) in block.directives.iter() {
        match name.as_str() {
            "max_fails" => {
                if let Some(count) = first_positive_u64(entries) {
                    circuit_breaker_config.max_fails = count;
                }
            }
            "window" => {
                if let Some(window) = first_duration(entries) {
                    circuit_breaker_config.window = window;
                }
            }
            "open_duration" => {
                if let Some(duration) = first_duration(entries) {
                    circuit_breaker_config.open_duration = duration;
                }
            }
            "consecutive_passes" => {
                if let Some(count) = first_positive_u64(entries) {
                    circuit_breaker_config.consecutive_passes = count;
                }
            }
            "record_5xx" => {
                if let Some(flag) = first_flag(entries) {
                    circuit_breaker_config.record_5xx = flag;
                }
            }
            "latency_threshold" => {
                if let Some(threshold) = first_duration(entries) {
                    circuit_breaker_config.latency_threshold = Some(threshold);
                }
            }
            "flapping_transitions" => {
                if let Some(count) = first_positive_u64(entries) {
                    circuit_breaker_config.flapping_transitions = count;
                }
            }
            "flapping_window" => {
                if let Some(window) = first_duration(entries) {
                    circuit_breaker_config.flapping_window = window;
                }
            }
            "slow_start" => {
                if let Some(duration) = first_duration(entries) {
                    circuit_breaker_config.slow_start_duration = duration;
                }
            }
            _ => {}
        }
    }
}
