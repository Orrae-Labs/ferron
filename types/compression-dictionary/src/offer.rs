//! Reading a client's dictionary offer (RFC 9842 section 2.2) from request
//! headers, and deciding whether a dictionary-compressed response may be
//! sent for it.

use http::header::{self, HeaderMap, HeaderName, HeaderValue};

use crate::negotiate::FetchMetadata;
use crate::{DictionaryCoding, DictionaryHash, accepted_dictionary_codings};

/// `Available-Dictionary` (RFC 9842 section 2.2).
pub const AVAILABLE_DICTIONARY: HeaderName = HeaderName::from_static("available-dictionary");
/// `Use-As-Dictionary` (RFC 9842 section 2.1).
pub const USE_AS_DICTIONARY: HeaderName = HeaderName::from_static("use-as-dictionary");
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const SEC_FETCH_MODE: HeaderName = HeaderName::from_static("sec-fetch-mode");

/// Why an offered dictionary cannot be used for this request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferRefusal {
    /// The connection is not HTTPS (RFC 9842 section 8).
    Insecure,
    /// `Available-Dictionary` is repeated, or is not a SHA-256 sf-binary.
    Malformed,
    /// RFC 9842 section 9.3.3 refuses the request.
    CrossOrigin,
    /// `Accept-Encoding` lists neither `dcb` nor `dcz` with a weight above 0.
    EncodingNotAccepted,
}

impl OfferRefusal {
    /// Every refusal, in declaration order.
    pub const ALL: [Self; 4] = {
        // Exhaustive on purpose: a new variant fails to compile here
        // until it is named, next to the array it must join.
        match Self::Insecure {
            Self::Insecure | Self::Malformed | Self::CrossOrigin | Self::EncodingNotAccepted => {}
        }
        [
            Self::Insecure,
            Self::Malformed,
            Self::CrossOrigin,
            Self::EncodingNotAccepted,
        ]
    };

    /// The value written to access logs and spans.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insecure => "insecure",
            Self::Malformed => "malformed",
            Self::CrossOrigin => "cross_origin",
            Self::EncodingNotAccepted => "encoding_not_accepted",
        }
    }
}

/// An offer whose headers are well formed, before the cross-origin check
/// of RFC 9842 section 9.3.3. That check needs the response's
/// `Access-Control-Allow-Origin`, which a caller may only know later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UncheckedOffer {
    offer: DictionaryOffer,
    sec_fetch_site: Option<HeaderValue>,
    sec_fetch_mode: Option<HeaderValue>,
    origin: Option<HeaderValue>,
}

/// An offer that passed every check: a dictionary-compressed response may
/// be sent if the server has the dictionary with [`hash`](Self::hash).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DictionaryOffer {
    hash: DictionaryHash,
    codings: Vec<DictionaryCoding>,
}

impl DictionaryOffer {
    /// An offer of the dictionary `hash` in `codings`, best first. `None`
    /// when `codings` is empty, since an offer accepts at least one coding.
    #[must_use]
    pub fn new(hash: DictionaryHash, codings: Vec<DictionaryCoding>) -> Option<Self> {
        if codings.is_empty() {
            None
        } else {
            Some(Self { hash, codings })
        }
    }

    /// The dictionary the client holds.
    #[must_use]
    pub const fn hash(&self) -> &DictionaryHash {
        &self.hash
    }

    /// Accepted codings, best first. Never empty.
    #[must_use]
    pub const fn codings(&self) -> &[DictionaryCoding] {
        self.codings.as_slice()
    }
}

/// Reads the request headers that decide whether a dictionary-compressed
/// response may be sent.
///
/// Returns `None` when the request has no `Available-Dictionary`, so there
/// is nothing to log.
#[must_use]
pub fn read_offer(
    headers: &HeaderMap,
    encrypted: bool,
) -> Option<Result<UncheckedOffer, OfferRefusal>> {
    let mut offered = headers.get_all(AVAILABLE_DICTIONARY).iter();
    let first = offered.next()?;
    Some(checked_offer(
        headers,
        encrypted,
        first.as_bytes(),
        offered.next().is_some(),
    ))
}

fn checked_offer(
    headers: &HeaderMap,
    encrypted: bool,
    offered: &[u8],
    repeated: bool,
) -> Result<UncheckedOffer, OfferRefusal> {
    if !encrypted {
        return Err(OfferRefusal::Insecure);
    }
    if repeated {
        return Err(OfferRefusal::Malformed);
    }
    let hash =
        DictionaryHash::from_available_dictionary(offered).map_err(|_| OfferRefusal::Malformed)?;
    let accept_encoding = headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    let offer = DictionaryOffer::new(hash, accepted_dictionary_codings(&accept_encoding))
        .ok_or(OfferRefusal::EncodingNotAccepted)?;
    Ok(UncheckedOffer {
        offer,
        sec_fetch_site: headers.get(SEC_FETCH_SITE).cloned(),
        sec_fetch_mode: headers.get(SEC_FETCH_MODE).cloned(),
        origin: headers.get(header::ORIGIN).cloned(),
    })
}

impl UncheckedOffer {
    /// Applies RFC 9842 section 9.3.3 with the response's
    /// `Access-Control-Allow-Origin`. A caller that cannot know the
    /// response passes `None`, which refuses every cross-origin `cors`
    /// request.
    ///
    /// # Errors
    ///
    /// [`OfferRefusal::CrossOrigin`] when section 9.3.3 refuses the request.
    pub fn check_origin(
        self,
        access_control_allow_origin: Option<&HeaderValue>,
    ) -> Result<DictionaryOffer, OfferRefusal> {
        let metadata = FetchMetadata {
            sec_fetch_site: self.sec_fetch_site.as_ref().map(HeaderValue::as_bytes),
            sec_fetch_mode: self.sec_fetch_mode.as_ref().map(HeaderValue::as_bytes),
            origin: self.origin.as_ref().map(HeaderValue::as_bytes),
        };
        if !metadata
            .allows_dictionary_compression(access_control_allow_origin.map(HeaderValue::as_bytes))
        {
            return Err(OfferRefusal::CrossOrigin);
        }
        Ok(self.offer)
    }

    /// The dictionary the client holds.
    #[must_use]
    pub const fn hash(&self) -> &DictionaryHash {
        self.offer.hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9842 section 2.2 example value and its hash in hex.
    const RFC_OFFER: &str = ":pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4=:";
    const RFC_HEX: &str = "a591a6d40bf420404a011733cfb7b190d62c65bf0bcda32b57b277d9ad9f146e";

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn rfc_hash() -> DictionaryHash {
        RFC_HEX.parse().unwrap()
    }

    fn offer(
        pairs: &[(&str, &str)],
        encrypted: bool,
    ) -> Option<Result<DictionaryOffer, OfferRefusal>> {
        read_offer(&headers(pairs), encrypted)
            .map(|unchecked| unchecked.and_then(|offer| offer.check_origin(None)))
    }

    #[test]
    fn a_request_without_a_dictionary_is_not_logged() {
        assert_eq!(offer(&[("accept-encoding", "dcz")], true), None);
    }

    #[test]
    fn a_same_origin_https_request_is_an_offer() {
        let request = [
            ("available-dictionary", RFC_OFFER),
            ("accept-encoding", "gzip, br, zstd, dcb, dcz"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
        ];
        assert_eq!(
            offer(&request, true),
            Some(Ok(DictionaryOffer::new(
                rfc_hash(),
                vec![DictionaryCoding::Zstandard, DictionaryCoding::Brotli]
            )
            .unwrap()))
        );
    }

    #[test]
    fn an_offer_needs_a_coding() {
        assert_eq!(DictionaryOffer::new(rfc_hash(), Vec::new()), None);
        // Control: one coding is enough.
        assert_eq!(
            DictionaryOffer::new(rfc_hash(), vec![DictionaryCoding::Brotli])
                .map(|offer| offer.codings().to_vec()),
            Some(vec![DictionaryCoding::Brotli])
        );
    }

    #[test]
    fn accept_encoding_lines_are_combined() {
        let request = [
            ("available-dictionary", RFC_OFFER),
            ("accept-encoding", "gzip"),
            ("accept-encoding", "dcb"),
        ];
        assert_eq!(
            offer(&request, true),
            Some(Ok(DictionaryOffer::new(
                rfc_hash(),
                vec![DictionaryCoding::Brotli]
            )
            .unwrap()))
        );
    }

    #[test]
    fn each_refusal_has_its_reason() {
        let valid = [
            ("available-dictionary", RFC_OFFER),
            ("accept-encoding", "dcz"),
        ];
        assert_eq!(offer(&valid, false), Some(Err(OfferRefusal::Insecure)));
        let cases: [(&[(&str, &str)], OfferRefusal); 5] = [
            (
                &[
                    ("available-dictionary", RFC_OFFER),
                    ("available-dictionary", RFC_OFFER),
                    ("accept-encoding", "dcz"),
                ],
                OfferRefusal::Malformed,
            ),
            (
                &[
                    ("available-dictionary", ":AAAA:"),
                    ("accept-encoding", "dcz"),
                ],
                OfferRefusal::Malformed,
            ),
            (
                &[
                    ("available-dictionary", RFC_OFFER),
                    ("accept-encoding", "dcz"),
                    ("sec-fetch-site", "cross-site"),
                    ("sec-fetch-mode", "cors"),
                    ("origin", "https://other.example"),
                ],
                OfferRefusal::CrossOrigin,
            ),
            (
                &[
                    ("available-dictionary", RFC_OFFER),
                    ("accept-encoding", "dcz;q=0, br"),
                ],
                OfferRefusal::EncodingNotAccepted,
            ),
            (
                &[("available-dictionary", RFC_OFFER)],
                OfferRefusal::EncodingNotAccepted,
            ),
        ];
        for (request, reason) in cases {
            assert_eq!(offer(request, true), Some(Err(reason)), "{request:?}");
        }
        assert!(matches!(offer(&valid, true), Some(Ok(_))));
    }

    #[test]
    fn a_cors_request_passes_when_the_response_allows_its_origin() {
        // RFC 9842 section 9.3.3: a cross-origin `cors` request may get a
        // dictionary response when `Access-Control-Allow-Origin` is `*` or
        // equals the request's `Origin`.
        let request = headers(&[
            ("available-dictionary", RFC_OFFER),
            ("accept-encoding", "dcz"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "cors"),
            ("origin", "https://a.example"),
        ]);
        let unchecked = || read_offer(&request, true).unwrap().unwrap();
        let allowed = [
            HeaderValue::from_static("*"),
            HeaderValue::from_static("https://a.example"),
        ];
        for allow_origin in &allowed {
            assert_eq!(
                unchecked().check_origin(Some(allow_origin)),
                Ok(DictionaryOffer::new(rfc_hash(), vec![DictionaryCoding::Zstandard]).unwrap()),
                "{allow_origin:?}"
            );
        }
        let other = HeaderValue::from_static("https://b.example");
        assert_eq!(
            unchecked().check_origin(Some(&other)),
            Err(OfferRefusal::CrossOrigin)
        );
        assert_eq!(
            unchecked().check_origin(None),
            Err(OfferRefusal::CrossOrigin)
        );
    }

    #[test]
    fn refusals_have_their_log_values() {
        // Access logs carry these values; changing one breaks log queries.
        for (refusal, value) in [
            (OfferRefusal::Insecure, "insecure"),
            (OfferRefusal::Malformed, "malformed"),
            (OfferRefusal::CrossOrigin, "cross_origin"),
            (OfferRefusal::EncodingNotAccepted, "encoding_not_accepted"),
        ] {
            assert_eq!(refusal.as_str(), value);
        }
    }
}
