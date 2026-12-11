//! Request-side decisions for configured compression dictionaries: which
//! dictionaries apply to a request, serving a dictionary at its URL, and
//! whether a response may be compressed against one.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use ferron_compression_dictionary::{
    read_offer, DictionaryCoding, OfferRefusal, UncheckedOffer, USE_AS_DICTIONARY,
};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, Empty, Full};

use ferron_http::HttpContext;

use crate::dictionary::ConfiguredDictionary;

/// Browsers keep a dictionary for as long as the response stays fresh.
/// The URL holds the content hash, so the response never changes.
/// `private`: the dictionary may be served after authentication, so a
/// shared cache must not answer later requests with it.
const DICTIONARY_CACHE_CONTROL: HeaderValue =
    HeaderValue::from_static("private, max-age=31536000, immutable");

/// The configured dictionaries whose pattern matches a request, and what
/// the request offered.
#[derive(Debug)]
pub(super) struct DictionaryRequest {
    /// Never empty.
    matching: Vec<Arc<ConfiguredDictionary>>,
    offer: Option<Result<UncheckedOffer, OfferRefusal>>,
}

impl DictionaryRequest {
    /// The request facts for an HTTPS request on `path`. `None` when no
    /// configured pattern matches the path, or the request is not HTTPS:
    /// RFC 9842 section 8 limits dictionaries to secure contexts, so plain
    /// HTTP responses get no `Link` header and no `Vary` change.
    pub(super) fn new(
        configured: &[Arc<ConfiguredDictionary>],
        path: &str,
        headers: &HeaderMap,
        encrypted: bool,
    ) -> Option<Self> {
        if !encrypted {
            return None;
        }
        let matching: Vec<_> = configured
            .iter()
            .filter(|dictionary| dictionary.pattern.matches(path))
            .cloned()
            .collect();
        if matching.is_empty() {
            return None;
        }
        Some(Self {
            matching,
            offer: read_offer(headers, encrypted),
        })
    }

    /// `Link` values that tell the browser where to fetch each matching
    /// dictionary.
    pub(super) fn links(&self) -> impl Iterator<Item = &HeaderValue> {
        self.matching.iter().map(|dictionary| &dictionary.link)
    }

    /// Decides whether the response may be compressed against a
    /// dictionary the client holds. `None` when the request offered none.
    pub(super) fn delta(
        self,
        access_control_allow_origin: Option<&HeaderValue>,
    ) -> Option<Result<Delta, DeltaSkip>> {
        let unchecked = match self.offer? {
            Ok(unchecked) => unchecked,
            Err(refusal) => return Some(Err(DeltaSkip::Offer(refusal))),
        };
        let Some(dictionary) = self
            .matching
            .into_iter()
            .find(|dictionary| dictionary.dictionary.hash == *unchecked.hash())
        else {
            return Some(Err(DeltaSkip::UnknownDictionary));
        };
        Some(
            unchecked
                .check_origin(access_control_allow_origin)
                .map_err(DeltaSkip::Offer)
                .and_then(|offer| {
                    let coding = offer
                        .codings
                        .first()
                        .copied()
                        .ok_or(DeltaSkip::Offer(OfferRefusal::EncodingNotAccepted))?;
                    Ok(Delta { dictionary, coding })
                }),
        )
    }

    /// The offered hash, when the offer was well formed.
    pub(super) fn offered_hash(&self) -> Option<String> {
        match &self.offer {
            Some(Ok(unchecked)) => Some(unchecked.hash().to_string()),
            Some(Err(_)) | None => None,
        }
    }
}

/// A response to compress against `dictionary` with `coding`.
#[derive(Debug)]
pub(super) struct Delta {
    pub(super) dictionary: Arc<ConfiguredDictionary>,
    pub(super) coding: DictionaryCoding,
}

/// Why a request that offered a dictionary got no delta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeltaSkip {
    /// The request headers rule out a dictionary-compressed response.
    Offer(OfferRefusal),
    /// The offered hash is not one of the dictionaries configured for
    /// this path.
    UnknownDictionary,
}

impl DeltaSkip {
    /// The value written to access logs and spans.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Offer(refusal) => refusal.as_str(),
            Self::UnknownDictionary => "unknown_dictionary",
        }
    }
}

/// The path a request was made for, before any rewrite.
pub(super) fn request_path<'a, B>(ctx: &'a HttpContext, request: &'a http::Request<B>) -> &'a str {
    ctx.original_uri
        .as_ref()
        .map_or_else(|| request.uri().path(), http::Uri::path)
}

/// Whether `path` is the URL one of `configured` is served at.
pub(super) fn is_dictionary_url(configured: &[Arc<ConfiguredDictionary>], path: &str) -> bool {
    configured.iter().any(|dictionary| dictionary.url == path)
}

/// The dictionary response for a `GET` or `HEAD` on a dictionary's URL
/// over HTTPS, or `None` when the request is for something else.
pub(super) fn dictionary_response(
    configured: &[Arc<ConfiguredDictionary>],
    method: &Method,
    path: &str,
    encrypted: bool,
) -> Option<Response<UnsyncBoxBody<Bytes, io::Error>>> {
    if !encrypted || !(method == Method::GET || method == Method::HEAD) {
        return None;
    }
    let dictionary = configured
        .iter()
        .find(|dictionary| dictionary.url == path)?;
    let content = &dictionary.dictionary.content;
    let body = if method == Method::HEAD {
        Empty::new().map_err(|never| match never {}).boxed_unsync()
    } else {
        Full::new(content.clone())
            .map_err(|never| match never {})
            .boxed_unsync()
    };
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(content.len()));
    headers.insert(header::CACHE_CONTROL, DICTIONARY_CACHE_CONTROL);
    headers.insert(USE_AS_DICTIONARY, dictionary.use_as_dictionary.clone());
    Some(response)
}

#[cfg(test)]
mod tests {
    use ferron_compression_dictionary::{DictionaryHash, MatchPattern};
    use http::header::HeaderName;

    use super::*;
    use crate::dictionary::{dictionary_url, LoadedDictionary};

    const CONTENT: &[u8] = b"<html><head><title>Template</title></head><body>";

    fn configured(pattern: &str, content: &'static [u8]) -> Arc<ConfiguredDictionary> {
        let pattern = MatchPattern::parse(pattern).unwrap();
        let hash = DictionaryHash::of_content(content);
        let url = dictionary_url(&pattern, &hash);
        Arc::new(ConfiguredDictionary {
            link: HeaderValue::try_from(format!("<{url}>; rel=\"compression-dictionary\""))
                .unwrap(),
            use_as_dictionary: HeaderValue::try_from(pattern.use_as_dictionary_value()).unwrap(),
            dictionary: Arc::new(LoadedDictionary {
                content: Bytes::from_static(content),
                hash,
            }),
            pattern,
            url,
        })
    }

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

    /// The `Available-Dictionary` value for `content`.
    fn offer_for(content: &[u8]) -> String {
        use base64::Engine as _;
        let hash = DictionaryHash::of_content(content);
        format!(
            ":{}:",
            base64::engine::general_purpose::STANDARD.encode(hash.as_bytes())
        )
    }

    #[test]
    fn only_matching_patterns_over_https_apply() {
        let dictionaries = [
            configured("/articles/*", CONTENT),
            configured("/blog/*", CONTENT),
        ];
        let request = DictionaryRequest::new(&dictionaries, "/articles/1", &HeaderMap::new(), true)
            .expect("one pattern matches");
        let links: Vec<_> = request.links().collect();
        assert_eq!(links, [&dictionaries[0].link]);
        assert!(
            DictionaryRequest::new(&dictionaries, "/shop/1", &HeaderMap::new(), true).is_none()
        );
        // RFC 9842 section 8: nothing over plain HTTP.
        assert!(
            DictionaryRequest::new(&dictionaries, "/articles/1", &HeaderMap::new(), false)
                .is_none()
        );
    }

    #[test]
    fn a_held_dictionary_gives_dcz_on_an_equal_weight_tie() {
        let dictionaries = [configured("/articles/*", CONTENT)];
        let request_headers = headers(&[
            ("available-dictionary", &offer_for(CONTENT)),
            ("accept-encoding", "gzip, br, zstd, dcb, dcz"),
        ]);
        let request =
            DictionaryRequest::new(&dictionaries, "/articles/1", &request_headers, true).unwrap();
        assert_eq!(
            request.offered_hash(),
            Some(DictionaryHash::of_content(CONTENT).to_string())
        );
        let delta = request.delta(None).unwrap().unwrap();
        assert!(Arc::ptr_eq(&delta.dictionary, &dictionaries[0]));
        assert_eq!(delta.coding, DictionaryCoding::Zstandard);
    }

    #[test]
    fn a_different_dictionary_is_unknown() {
        let dictionaries = [configured("/articles/*", CONTENT)];
        let request_headers = headers(&[
            ("available-dictionary", &offer_for(b"another dictionary")),
            ("accept-encoding", "dcz"),
        ]);
        let request =
            DictionaryRequest::new(&dictionaries, "/articles/1", &request_headers, true).unwrap();
        assert_eq!(
            request.delta(None).map(|delta| delta.map(|_| ())),
            Some(Err(DeltaSkip::UnknownDictionary))
        );
    }

    #[test]
    fn the_response_allow_origin_decides_cross_origin_cors() {
        // RFC 9842 section 9.3.3, with the response header the dynamic
        // stage can see.
        let dictionaries = [configured("/api/*", CONTENT)];
        let request_headers = headers(&[
            ("available-dictionary", &offer_for(CONTENT)),
            ("accept-encoding", "dcb"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "cors"),
            ("origin", "https://app.example"),
        ]);
        let request =
            || DictionaryRequest::new(&dictionaries, "/api/items", &request_headers, true).unwrap();
        let allowed = HeaderValue::from_static("https://app.example");
        assert_eq!(
            request()
                .delta(Some(&allowed))
                .map(|delta| delta.map(|delta| delta.coding)),
            Some(Ok(DictionaryCoding::Brotli))
        );
        let other = HeaderValue::from_static("https://other.example");
        assert_eq!(
            request().delta(Some(&other)).map(|delta| delta.map(|_| ())),
            Some(Err(DeltaSkip::Offer(OfferRefusal::CrossOrigin)))
        );
        assert_eq!(
            request().delta(None).map(|delta| delta.map(|_| ())),
            Some(Err(DeltaSkip::Offer(OfferRefusal::CrossOrigin)))
        );
    }

    #[test]
    fn no_offer_means_nothing_to_decide() {
        let dictionaries = [configured("/articles/*", CONTENT)];
        let request =
            DictionaryRequest::new(&dictionaries, "/articles/1", &HeaderMap::new(), true).unwrap();
        assert_eq!(request.offered_hash(), None);
        assert!(request.delta(None).is_none());
    }

    #[test]
    fn skip_reasons_have_distinct_log_values() {
        let reasons = [
            DeltaSkip::Offer(OfferRefusal::Insecure),
            DeltaSkip::Offer(OfferRefusal::Malformed),
            DeltaSkip::Offer(OfferRefusal::CrossOrigin),
            DeltaSkip::Offer(OfferRefusal::EncodingNotAccepted),
            DeltaSkip::UnknownDictionary,
        ];
        let mut values: Vec<&str> = reasons.iter().map(|reason| reason.as_str()).collect();
        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), 5);
    }

    #[test]
    fn the_dictionary_is_served_at_its_url_over_https() {
        let dictionaries = [configured("/articles/*", CONTENT)];
        let url = dictionaries[0].url.clone();
        assert!(
            url.starts_with(&format!(
                "/articles/.dictionary/{}-",
                DictionaryHash::of_content(CONTENT)
            )),
            "{url}"
        );
        let response = dictionary_response(&dictionaries, &Method::GET, &url, true).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Shared caches must not keep it: it may be served after
        // authentication (RFC 9111 section 5.2.2.7).
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "private, max-age=31536000, immutable"
        );
        // RFC 9842 section 2.1: the dictionary response names its pattern.
        assert_eq!(
            response.headers().get(USE_AS_DICTIONARY).unwrap(),
            r#"match="/articles/*""#
        );
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            &CONTENT.len().to_string()
        );
        let body = futures_executor::block_on(response.into_body().collect())
            .unwrap()
            .to_bytes();
        assert_eq!(body.as_ref(), CONTENT);

        let head = dictionary_response(&dictionaries, &Method::HEAD, &url, true).unwrap();
        let head_body = futures_executor::block_on(head.into_body().collect())
            .unwrap()
            .to_bytes();
        assert!(head_body.is_empty());

        assert!(dictionary_response(&dictionaries, &Method::POST, &url, true).is_none());
        assert!(dictionary_response(&dictionaries, &Method::GET, &url, false).is_none());
        assert!(dictionary_response(&dictionaries, &Method::GET, "/articles/1", true).is_none());
    }

    #[test]
    fn one_file_under_two_patterns_is_served_at_two_urls() {
        let dictionaries = [
            configured("/pages/a*", CONTENT),
            configured("/pages/b*", CONTENT),
        ];
        assert_ne!(dictionaries[0].url, dictionaries[1].url);
        for (dictionary, pattern) in dictionaries.iter().zip(["/pages/a*", "/pages/b*"]) {
            assert!(
                dictionary.url.starts_with("/pages/.dictionary/"),
                "{}",
                dictionary.url
            );
            let response =
                dictionary_response(&dictionaries, &Method::GET, &dictionary.url, true).unwrap();
            // The dictionary a `Link` from a `/pages/b...` page leads to must
            // be usable there.
            assert_eq!(
                response.headers().get(USE_AS_DICTIONARY).unwrap(),
                &format!("match=\"{pattern}\""),
            );
        }
    }
}
