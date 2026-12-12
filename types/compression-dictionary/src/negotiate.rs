//! Request-side checks that decide whether a dictionary-compressed
//! response may be sent at all.

use crate::coding::DictionaryCoding;

/// The dictionary codings a client accepts, best first.
///
/// Only explicit `dcb` and `dcz` entries count. RFC 9842 section 6.1 has a
/// client list them exactly when it also sends `Available-Dictionary`, so a
/// bare `*` is not taken as consent. An entry with `q=0`, or with a weight
/// that is not valid under RFC 9110 section 12.4.2, is not accepted. Ties
/// go to the coding the server prefers: Zstandard, then Brotli.
#[must_use]
pub fn accepted_dictionary_codings(accept_encoding: &str) -> Vec<DictionaryCoding> {
    let mut accepted: Vec<(u16, DictionaryCoding)> = accept_encoding
        .split(',')
        .filter_map(|member| {
            let mut parts = member.split(';');
            let coding = DictionaryCoding::from_token(parts.next()?.trim())?;
            let weight = parts.try_fold(1000_u16, |weight, parameter| {
                let (name, value) = parameter.split_once('=')?;
                if name.trim().eq_ignore_ascii_case("q") {
                    parse_weight(value.trim())
                } else {
                    Some(weight)
                }
            })?;
            (weight > 0).then_some((weight, coding))
        })
        .collect();
    // A coding listed twice keeps its best weight.
    accepted.sort_by(|(left_weight, left), (right_weight, right)| {
        right_weight
            .cmp(left_weight)
            .then_with(|| preference_rank(*left).cmp(&preference_rank(*right)))
    });
    let mut codings: Vec<DictionaryCoding> = Vec::new();
    for (_weight, coding) in accepted {
        if !codings.contains(&coding) {
            codings.push(coding);
        }
    }
    codings
}

/// The server's preference when a client gives two codings the same
/// weight, lowest first. Zstandard comes first, as `zstd` does for
/// ordinary precompressed files.
const fn preference_rank(coding: DictionaryCoding) -> u8 {
    match coding {
        DictionaryCoding::Zstandard => 0,
        DictionaryCoding::Brotli => 1,
    }
}

/// Parses an RFC 9110 section 12.4.2 `weight` value into thousandths:
/// `0`, `0.`, up to three decimals, or `1` with optional zero decimals.
fn parse_weight(text: &str) -> Option<u16> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let thousandths = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0_u16, |total, digit| total * 10 + u16::from(digit - b'0'));
    match whole {
        "0" => Some(thousandths),
        "1" if thousandths == 0 => Some(1000),
        _ => None,
    }
}

/// `Sec-Fetch-*` and `Origin` request headers, as RFC 9842 section 9.3.3
/// uses them. Every field `None` means a request with none of these
/// headers, which the check allows, so there is no `Default`.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "used by the offer module, a sibling; `pub` would trip unreachable_pub"
)]
pub(crate) struct FetchMetadata<'a> {
    pub(crate) sec_fetch_site: Option<&'a [u8]>,
    pub(crate) sec_fetch_mode: Option<&'a [u8]>,
    pub(crate) origin: Option<&'a [u8]>,
}

impl FetchMetadata<'_> {
    /// The algorithm in RFC 9842 section 9.3.3. `false` means the request is
    /// cross-origin in a way that makes dictionary compression unsafe.
    ///
    /// `access_control_allow_origin` is the response's header, when the
    /// caller knows it. A caller that cannot know it passes `None`, which
    /// refuses every cross-origin `cors` request.
    #[must_use]
    pub(crate) fn allows_dictionary_compression(
        &self,
        access_control_allow_origin: Option<&[u8]>,
    ) -> bool {
        let Some(site) = self.sec_fetch_site else {
            return true;
        };
        if site == b"same-origin" {
            return true;
        }
        let Some(mode) = self.sec_fetch_mode else {
            return true;
        };
        match mode {
            b"navigate" | b"same-origin" => true,
            b"cors" => match (access_control_allow_origin, self.origin) {
                (Some(b"*"), Some(_)) => true,
                (Some(allowed), Some(origin)) => allowed == origin,
                (None, _) | (_, None) => false,
            },
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DictionaryCoding::{Brotli, Zstandard};

    #[test]
    fn rfc_example_accepts_both_preferring_zstandard() {
        // RFC 9842 section 6.1 example.
        assert_eq!(
            accepted_dictionary_codings("gzip, deflate, br, zstd, dcb, dcz"),
            [Zstandard, Brotli]
        );
    }

    #[test]
    fn client_weights_win_over_server_preference() {
        assert_eq!(
            accepted_dictionary_codings("dcz;q=0.5, dcb"),
            [Brotli, Zstandard]
        );
        assert_eq!(
            accepted_dictionary_codings("dcz;q=0.501, dcb;q=0.5"),
            [Zstandard, Brotli]
        );
    }

    #[test]
    fn q_zero_and_invalid_weights_refuse() {
        assert_eq!(accepted_dictionary_codings("dcz;q=0, dcb"), [Brotli]);
        assert_eq!(accepted_dictionary_codings("dcz;q=0.000"), []);
        assert_eq!(accepted_dictionary_codings("dcz;q=1.5"), []);
        assert_eq!(accepted_dictionary_codings("dcz;q=0.1234"), []);
        assert_eq!(accepted_dictionary_codings("dcz;q=abc"), []);
        assert_eq!(accepted_dictionary_codings("dcz;q="), []);
        assert_eq!(accepted_dictionary_codings("dcz;q"), []);
    }

    #[test]
    fn valid_weight_forms_are_accepted() {
        for weight in ["1", "1.", "1.0", "1.000", "0.001", "0.5", "0."] {
            let header = format!("dcz;q={weight}");
            let expected: &[DictionaryCoding] = if weight == "0." { &[] } else { &[Zstandard] };
            assert_eq!(accepted_dictionary_codings(&header), expected, "{header}");
        }
    }

    #[test]
    fn tokens_are_case_insensitive_and_spaces_are_ignored() {
        assert_eq!(
            accepted_dictionary_codings("  DCZ ; Q=0.9 ,Dcb"),
            [Brotli, Zstandard]
        );
    }

    #[test]
    fn wildcard_and_other_codings_do_not_count() {
        assert_eq!(accepted_dictionary_codings("*"), []);
        assert_eq!(accepted_dictionary_codings("gzip, br, zstd"), []);
        assert_eq!(accepted_dictionary_codings(""), []);
    }

    #[test]
    fn a_repeated_coding_appears_once() {
        assert_eq!(
            accepted_dictionary_codings("dcz;q=0.1, dcz;q=0.9, dcb;q=0.5"),
            [Zstandard, Brotli]
        );
    }

    fn metadata<'a>(
        site: Option<&'a str>,
        mode: Option<&'a str>,
        origin: Option<&'a str>,
    ) -> FetchMetadata<'a> {
        FetchMetadata {
            sec_fetch_site: site.map(str::as_bytes),
            sec_fetch_mode: mode.map(str::as_bytes),
            origin: origin.map(str::as_bytes),
        }
    }

    #[test]
    fn section_9_3_3_allows_same_origin_and_navigation() {
        assert!(metadata(None, None, None).allows_dictionary_compression(None));
        assert!(
            metadata(Some("same-origin"), Some("cors"), None).allows_dictionary_compression(None)
        );
        assert!(metadata(Some("cross-site"), None, None).allows_dictionary_compression(None));
        assert!(
            metadata(Some("cross-site"), Some("navigate"), None)
                .allows_dictionary_compression(None)
        );
        assert!(
            metadata(Some("same-site"), Some("same-origin"), None)
                .allows_dictionary_compression(None)
        );
    }

    #[test]
    fn section_9_3_3_cors_needs_a_matching_allow_origin() {
        let request = metadata(Some("cross-site"), Some("cors"), Some("https://a.example"));
        assert!(!request.allows_dictionary_compression(None));
        assert!(request.allows_dictionary_compression(Some(b"*")));
        assert!(request.allows_dictionary_compression(Some(b"https://a.example")));
        assert!(!request.allows_dictionary_compression(Some(b"https://b.example")));
        // No Origin request header.
        let without_origin = metadata(Some("cross-site"), Some("cors"), None);
        assert!(!without_origin.allows_dictionary_compression(Some(b"*")));
    }

    #[test]
    fn section_9_3_3_refuses_other_cross_origin_modes() {
        for mode in ["no-cors", "websocket", "unknown"] {
            assert!(
                !metadata(Some("cross-site"), Some(mode), None)
                    .allows_dictionary_compression(Some(b"*")),
                "{mode}"
            );
        }
    }
}
