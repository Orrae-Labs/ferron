use super::*;
use rustc_hash::FxHashMap;
#[test]
fn builds_distinct_public_and_private_keys() {
    let vary = VaryRule::default();
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let public = build_entry_key(
        "https://example.com/test",
        CacheScope::Public,
        None,
        &vary,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    let private = build_entry_key(
        "https://example.com/test",
        CacheScope::Private,
        Some("user=1"),
        &vary,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    assert_ne!(public, private);
}

#[test]
fn lookup_returns_matching_public_entry() {
    let store = CacheStore::new(4);
    let base_key = "https://example.com/page";
    let vary = VaryRule {
        header_names: vec![HeaderName::from_static("accept-language")],
        cookie_names: vec!["currency".to_string()],
        value: Some("mobile".to_string()),
        no_vary: false,
    };
    let headers = request_headers(&[(&HeaderName::from_static("accept-language"), "en-US")]);
    let cookies = request_cookies(&[("currency", "USD")]);

    let entry = stored_entry(base_key, CacheScope::Public, "cached-body", vary);
    let (stats, len) =
        store.insert_with_request(entry, None, &headers, &cookies, &FxHashMap::default());
    assert_eq!(stats.size_evictions, 0);
    assert_eq!(len, 1);

    let LookupOutcome {
        entry: lookup,
        stats: _,
        items: len,
        had_expired,
    } = store.lookup(base_key, &headers, &cookies, None, &FxHashMap::default());
    let (lookup, _key, _hit) = lookup.expect("expected cache hit");
    //assert_eq!(stats.expired_evictions, 0);
    assert_eq!(len, 1);
    assert!(!had_expired);
    assert_eq!(lookup.scope, CacheScope::Public);
    assert_eq!(lookup.status, StatusCode::OK);
    assert_eq!(lookup.body, Some(Bytes::from_static(b"cached-body")));
    assert!(lookup.age <= Duration::from_secs(1));
}

#[test]
fn lookup_prefers_private_entry_for_matching_private_key() {
    let store = CacheStore::new(4);
    let base_key = "https://example.com/account";
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let public = stored_entry(base_key, CacheScope::Public, "public", VaryRule::default());
    store.insert_with_request(public, None, &headers, &cookies, &FxHashMap::default());

    let private = stored_entry(
        base_key,
        CacheScope::Private,
        "private",
        VaryRule::default(),
    );
    store.insert_with_request(
        private,
        Some("user=1"),
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        base_key,
        &headers,
        &cookies,
        Some("user=1"),
        &FxHashMap::default(),
    );
    let (lookup, _, _) = lookup.expect("expected private cache hit");
    assert_eq!(lookup.scope, CacheScope::Private);
    assert_eq!(lookup.body, Some(Bytes::from_static(b"private")));

    let LookupOutcome { entry: lookup, .. } =
        store.lookup(base_key, &headers, &cookies, None, &FxHashMap::default());
    let (lookup, _, _) = lookup.expect("expected public cache hit");
    assert_eq!(lookup.scope, CacheScope::Public);
    assert_eq!(lookup.body, Some(Bytes::from_static(b"public")));
}

#[test]
fn insert_evicts_least_recently_used_entry_at_capacity() {
    let store = CacheStore::new(2);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    store.insert_with_request(
        stored_entry(
            "https://example.com/a",
            CacheScope::Public,
            "a",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    store.insert_with_request(
        stored_entry(
            "https://example.com/b",
            CacheScope::Public,
            "b",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        "https://example.com/a",
        &headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    assert!(lookup.is_some(), "expected a to become most recently used");

    let (stats, len) = store.insert_with_request(
        stored_entry(
            "https://example.com/c",
            CacheScope::Public,
            "c",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    assert_eq!(stats.size_evictions, 1);
    assert_eq!(len, 2);

    assert!(store
        .lookup(
            "https://example.com/b",
            &headers,
            &cookies,
            None,
            &FxHashMap::default()
        )
        .entry
        .is_none());
    assert!(store
        .lookup(
            "https://example.com/a",
            &headers,
            &cookies,
            None,
            &FxHashMap::default()
        )
        .entry
        .is_some());
    assert!(store
        .lookup(
            "https://example.com/c",
            &headers,
            &cookies,
            None,
            &FxHashMap::default()
        )
        .entry
        .is_some());
}

#[test]
fn variant_map_per_base_is_bounded_and_evicts_oldest() {
    let store = CacheStore::new(1024);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();
    let base_key = "https://example.com/resource";

    for index in 0..(super::MAX_VARIANTS_PER_BASE + 20) {
        let vary = VaryRule {
            header_names: Vec::new(),
            cookie_names: vec![format!("variant_{index}")],
            value: None,
            no_vary: false,
        };
        store.insert_with_request(
            stored_entry(base_key, CacheScope::Public, "body", vary),
            None,
            &headers,
            &cookies,
            &FxHashMap::default(),
        );
    }

    let variants = store
        .variants_by_base
        .get(base_key)
        .map(|variants| variants.len())
        .unwrap_or(0);
    assert_eq!(variants, super::MAX_VARIANTS_PER_BASE);

    // The oldest variants were evicted, so their entries are unreachable.
    let oldest = StoredVariant {
        scope: CacheScope::Public,
        vary: VaryRule {
            header_names: Vec::new(),
            cookie_names: vec!["variant_0".to_string()],
            value: None,
            no_vary: false,
        },
    };
    let evicted = store
        .variants_by_base
        .get(base_key)
        .is_some_and(|variants| !variants.value().contains(&oldest));
    assert!(evicted, "oldest variant should be evicted");
}

#[test]
fn set_max_entries_trims_entries_to_capacity() {
    let store = CacheStore::new(3);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    store.insert_with_request(
        stored_entry(
            "https://example.com/a",
            CacheScope::Public,
            "a",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    store.insert_with_request(
        stored_entry(
            "https://example.com/b",
            CacheScope::Public,
            "b",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );
    store.insert_with_request(
        stored_entry(
            "https://example.com/c",
            CacheScope::Public,
            "c",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    store.set_max_entries(1);

    assert_eq!(store.len(), 1);
    let survivors = [
        store
            .lookup(
                "https://example.com/a",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            )
            .entry
            .is_some(),
        store
            .lookup(
                "https://example.com/b",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            )
            .entry
            .is_some(),
        store
            .lookup(
                "https://example.com/c",
                &headers,
                &cookies,
                None,
                &FxHashMap::default(),
            )
            .entry
            .is_some(),
    ];
    assert_eq!(
        survivors.into_iter().filter(|survived| *survived).count(),
        1
    );
}

#[test]
fn purge_respects_scope_selectors_and_private_key() {
    let store = CacheStore::new(8);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let mut public = stored_entry(
        "https://example.com/listing",
        CacheScope::Public,
        "public",
        VaryRule::default(),
    );
    public.tags = vec![ScopedTag {
        scope: CacheScope::Public,
        name: "listing".to_string(),
    }];
    public.purge_url = "/listing".to_string();
    store.insert_with_request(public, None, &headers, &cookies, &FxHashMap::default());

    let mut private_user_1 = stored_entry(
        "https://example.com/account",
        CacheScope::Private,
        "user-1",
        VaryRule::default(),
    );
    private_user_1.tags = vec![ScopedTag {
        scope: CacheScope::Private,
        name: "account".to_string(),
    }];
    private_user_1.purge_url = "/account".to_string();
    store.insert_with_request(
        private_user_1,
        Some("user=1"),
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    let mut private_user_2 = stored_entry(
        "https://example.com/account-2",
        CacheScope::Private,
        "user-2",
        VaryRule::default(),
    );
    private_user_2.tags = vec![ScopedTag {
        scope: CacheScope::Private,
        name: "account".to_string(),
    }];
    private_user_2.purge_url = "/account".to_string();
    store.insert_with_request(
        private_user_2,
        Some("user=2"),
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    let operations = vec![
        PurgeOperation {
            scope: CacheScope::Public,
            selectors: vec![PurgeSelector::Url("/listing".to_string())],
            stale: false,
        },
        PurgeOperation {
            scope: CacheScope::Private,
            selectors: vec![PurgeSelector::Tag("account".to_string())],
            stale: false,
        },
    ];

    let (stats, len) = store.purge(&operations, Some("user=1"), None);
    assert_eq!(stats.purged, 2);
    assert_eq!(len, 1);
    assert!(store
        .lookup(
            "https://example.com/listing",
            &headers,
            &cookies,
            None,
            &FxHashMap::default()
        )
        .entry
        .is_none());
    assert!(store
        .lookup(
            "https://example.com/account",
            &headers,
            &cookies,
            Some("user=1"),
            &FxHashMap::default(),
        )
        .entry
        .is_none());
    let remaining = store
        .lookup(
            "https://example.com/account-2",
            &headers,
            &cookies,
            Some("user=2"),
            &FxHashMap::default(),
        )
        .entry
        .expect("expected unmatched private entry to remain");
    assert_eq!(remaining.0.body, Some(Bytes::from_static(b"user-2")));
}

#[test]
fn zero_capacity_store_skips_insert() {
    let store = CacheStore::new(0);
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    let (stats, len) = store.insert_with_request(
        stored_entry(
            "https://example.com/a",
            CacheScope::Public,
            "a",
            VaryRule::default(),
        ),
        None,
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    assert_eq!(stats.size_evictions, 0);
    assert_eq!(len, 0);
    assert_eq!(store.len(), 0);
}

#[test]
fn strip_store_headers_removes_hop_by_hop_and_age() {
    let mut headers = HeaderMap::new();
    headers.insert(AGE, HeaderValue::from_static("60"));
    headers.insert(COOKIE, HeaderValue::from_static("a=b"));
    headers.insert(CONNECTION, HeaderValue::from_static("X-Custom"));
    headers.insert(
        "X-Custom".parse::<HeaderName>().unwrap(),
        HeaderValue::from_static("1"),
    );
    headers.insert(
        HeaderName::from_static("keep-alive"),
        HeaderValue::from_static("timeout=5"),
    );
    headers.insert(
        PROXY_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=test"),
    );
    headers.insert(PROXY_AUTHORIZATION, HeaderValue::from_static("Basic abc"));
    headers.insert(TE, HeaderValue::from_static("trailers"));
    headers.insert(TRAILER, HeaderValue::from_static("X-Checksum"));
    headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));

    strip_store_headers(&mut headers);

    assert!(!headers.contains_key(AGE));
    assert!(headers.contains_key(COOKIE));
    assert!(!headers.contains_key(CONNECTION));
    assert!(!headers.contains_key("X-Custom"));
    assert!(!headers.contains_key("keep-alive"));
    assert!(!headers.contains_key(PROXY_AUTHENTICATE));
    assert!(!headers.contains_key(PROXY_AUTHORIZATION));
    assert!(!headers.contains_key(TE));
    assert!(!headers.contains_key(TRAILER));
    assert!(!headers.contains_key(TRANSFER_ENCODING));
    assert!(!headers.contains_key(UPGRADE));
}

#[test]
fn strip_store_headers_always_removes_set_cookie() {
    let mut headers = HeaderMap::new();
    headers.insert(SET_COOKIE, HeaderValue::from_static("session=abc"));
    strip_store_headers(&mut headers);
    assert!(!headers.contains_key(SET_COOKIE));
}

#[test]
fn stored_entry_keeps_lsc_cookies_but_drops_origin_set_cookie() {
    let store = CacheStore::new(4);
    let base_key = "https://example.com/private";
    let headers = HeaderMap::new();
    let cookies = AHashMap::default();

    // Origin sends a session cookie plus LSCache cookie metadata.
    let mut upstream_headers = HeaderMap::new();
    upstream_headers.insert(SET_COOKIE, HeaderValue::from_static("session=abc"));
    upstream_headers.insert(
        HeaderName::from_static("lsc-cookie"),
        HeaderValue::from_static("lsc_session=xyz"),
    );
    let lsc_cookies = crate::lscache::collect_lsc_cookies(&upstream_headers);
    strip_store_headers(&mut upstream_headers);

    let mut entry = stored_entry(
        base_key,
        CacheScope::Private,
        "cached-body",
        VaryRule::default(),
    );
    entry.headers = std::sync::Arc::new(upstream_headers);
    entry.lsc_cookies = std::sync::Arc::new(lsc_cookies);
    store.insert_with_request(
        entry,
        Some("user=1"),
        &headers,
        &cookies,
        &FxHashMap::default(),
    );

    let LookupOutcome { entry: lookup, .. } = store.lookup(
        base_key,
        &headers,
        &cookies,
        Some("user=1"),
        &FxHashMap::default(),
    );
    let (lookup, _, _) = lookup.expect("expected private cache hit");
    assert!(!lookup.headers.contains_key(SET_COOKIE));
    assert_eq!(lookup.lsc_cookies.len(), 1);
    assert_eq!(lookup.lsc_cookies[0].to_str().unwrap(), "lsc_session=xyz");
}

#[test]
fn had_expired_when_variants_exist_but_no_request_matches() {
    let store = CacheStore::new(4);
    let vary = VaryRule {
        header_names: vec![HeaderName::from_static("accept-language")],
        cookie_names: Vec::new(),
        value: None,
        no_vary: false,
    };
    let en_headers = request_headers(&[(&HeaderName::from_static("accept-language"), "en-US")]);
    let fr_headers = request_headers(&[(&HeaderName::from_static("accept-language"), "fr-FR")]);
    let cookies = AHashMap::default();

    store.insert_with_request(
        stored_entry("https://example.com/vary", CacheScope::Public, "en", vary),
        None,
        &en_headers,
        &cookies,
        &FxHashMap::default(),
    );

    // A request whose headers match no stored variant still reports the base
    // as expired-so-fetch, because variants exist for it.
    let LookupOutcome { had_expired, .. } = store.lookup(
        "https://example.com/vary",
        &fr_headers,
        &cookies,
        None,
        &FxHashMap::default(),
    );
    assert!(had_expired);
}

const ACCEPT_ENCODING_WITH_DICTIONARY: &str = "gzip, br, zstd, dcb, dcz";
const ACCEPT_ENCODING_WITHOUT_DICTIONARY: &str = "gzip, br, zstd";
const FIRST_HASH: &str = ":pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4=:";
const SECOND_HASH: &str = ":Ws0LCPQgfOMJoeXzeQgGEvgsrEDQhxXc4h6p51C3sbQ=:";

fn dictionary_request(available_dictionary: Option<&str>) -> HeaderMap {
    let accept_encoding = HeaderName::from_static("accept-encoding");
    let available_dictionary_name = HeaderName::from_static("available-dictionary");
    available_dictionary.map_or_else(
        || request_headers(&[(&accept_encoding, ACCEPT_ENCODING_WITHOUT_DICTIONARY)]),
        |hash| {
            request_headers(&[
                (&accept_encoding, ACCEPT_ENCODING_WITH_DICTIONARY),
                (&available_dictionary_name, hash),
            ])
        },
    )
}

fn vary_on(names: &[&'static str]) -> VaryRule {
    VaryRule {
        header_names: names.iter().copied().map(HeaderName::from_static).collect(),
        cookie_names: Vec::new(),
        value: None,
        no_vary: false,
    }
}

fn cached_body(store: &CacheStore, base_key: &str, headers: &HeaderMap) -> Option<Bytes> {
    store
        .lookup(
            base_key,
            headers,
            &AHashMap::default(),
            None,
            &FxHashMap::default(),
        )
        .entry
        .and_then(|(entry, _key, _hit)| entry.body)
}

// An RFC 9842 origin answers the same URL two ways: a full response with
// `Vary: Accept-Encoding` for a client without a dictionary, and a delta with
// `Vary: Accept-Encoding, Available-Dictionary` for one with a dictionary.
// Both variants live under one base key; each request must reach only its own.
#[test]
fn full_response_and_dictionary_delta_variants_do_not_cross() {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();

    store.insert_with_request(
        stored_entry(
            base_key,
            CacheScope::Public,
            "full-response",
            vary_on(&["accept-encoding"]),
        ),
        None,
        &dictionary_request(None),
        &cookies,
        &variables,
    );
    store.insert_with_request(
        stored_entry(
            base_key,
            CacheScope::Public,
            "delta-against-first",
            vary_on(&["accept-encoding", "available-dictionary"]),
        ),
        None,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        &variables,
    );

    assert_eq!(
        cached_body(&store, base_key, &dictionary_request(None)),
        Some(Bytes::from_static(b"full-response")),
        "a client without a dictionary gets the full response"
    );
    assert_eq!(
        cached_body(&store, base_key, &dictionary_request(Some(FIRST_HASH))),
        Some(Bytes::from_static(b"delta-against-first")),
        "a client with the first dictionary gets its delta"
    );
    // The second client advertises `dcb, dcz`, so the full-response variant
    // (keyed on the shorter `Accept-Encoding`) does not match either. A miss
    // is correct: the origin decides what that client gets.
    assert_eq!(
        cached_body(&store, base_key, &dictionary_request(Some(SECOND_HASH))),
        None,
        "a client with another dictionary gets neither cached variant"
    );
}

// The stale-while-revalidate route returns from a separate branch of the
// lookup. It must apply the same `Available-Dictionary` rule.
#[test]
fn stale_dictionary_delta_is_served_only_for_the_same_available_dictionary() {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    let mut entry = stored_entry(
        base_key,
        CacheScope::Public,
        "delta-against-first",
        vary_on(&["accept-encoding", "available-dictionary"]),
    );
    // The store reads the clock itself, so the entry is made stale by
    // backdating it: expired 1 second ago, inside a 60-second
    // stale-while-revalidate window. The test holds while it runs in under
    // 59 seconds.
    entry.ttl = Duration::ZERO;
    entry.created_at = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("the monotonic clock is more than one second past its origin");
    entry.stale_while_revalidate = Some(Duration::from_secs(60));
    store.insert_with_request(
        entry,
        None,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        &variables,
    );

    let same = store.lookup(
        base_key,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        None,
        &variables,
    );
    let (same_entry, _key, hit) = same
        .entry
        .expect("stale delta is served for the same dictionary");
    assert!(matches!(hit, LookupHit::StaleWhileRevalidate));
    assert_eq!(
        same_entry.body,
        Some(Bytes::from_static(b"delta-against-first"))
    );

    let other = store.lookup(
        base_key,
        &dictionary_request(Some(SECOND_HASH)),
        &cookies,
        None,
        &variables,
    );
    assert!(
        other.entry.is_none(),
        "a stale delta against one dictionary must not be served for another"
    );
}

// RFC 9842 section 6.2: a response compressed against a dictionary carries
// `Vary: Accept-Encoding, Available-Dictionary`. A cached delta must only be
// served to a request that offers the same dictionary hash, in either scope.
fn assert_delta_served_only_for_same_dictionary(scope: CacheScope, private_key: Option<&str>) {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let accept_encoding = HeaderName::from_static("accept-encoding");
    let vary = vary_on(&["accept-encoding", "available-dictionary"]);
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    let with_first_dictionary = dictionary_request(Some(FIRST_HASH));
    let with_second_dictionary = dictionary_request(Some(SECOND_HASH));
    // Deliberately non-conformant (RFC 9842 section 6.1 forbids advertising
    // `dcb`/`dcz` without `Available-Dictionary`): keeping `Accept-Encoding`
    // equal to the stored request isolates `Available-Dictionary` as the only
    // key dimension that differs. Do not "fix" it.
    let without_dictionary =
        request_headers(&[(&accept_encoding, ACCEPT_ENCODING_WITH_DICTIONARY)]);

    let (_stats, stored_count) = store.insert_with_request(
        stored_entry(base_key, scope, "delta-against-first", vary),
        private_key,
        &with_first_dictionary,
        &cookies,
        &variables,
    );
    assert_eq!(stored_count, 1, "the delta must be stored");

    let first = store.lookup(
        base_key,
        &with_first_dictionary,
        &cookies,
        private_key,
        &variables,
    );
    let (first_entry, _key, _hit) = first.entry.expect("same dictionary hits");
    assert_eq!(first_entry.scope, scope);
    assert_eq!(
        first_entry.body,
        Some(Bytes::from_static(b"delta-against-first"))
    );

    let second = store.lookup(
        base_key,
        &with_second_dictionary,
        &cookies,
        private_key,
        &variables,
    );
    assert!(
        second.entry.is_none(),
        "a delta against one dictionary must not be served for another"
    );

    let none = store.lookup(
        base_key,
        &without_dictionary,
        &cookies,
        private_key,
        &variables,
    );
    assert!(
        none.entry.is_none(),
        "a delta must not be served to a client that offered no dictionary"
    );
}

#[test]
fn public_dictionary_delta_is_served_only_for_the_same_available_dictionary() {
    assert_delta_served_only_for_same_dictionary(CacheScope::Public, None);
}

#[test]
fn private_dictionary_delta_is_served_only_for_the_same_available_dictionary() {
    assert_delta_served_only_for_same_dictionary(CacheScope::Private, Some("user=1"));
}

// On a miss for a URL that already has stored variants, the cache stage
// coalesces concurrent requests on the key from `primary_candidate_key`.
// Requests that offer different dictionaries must get separate in-flight
// slots, or one would wait on a fetch whose response it cannot use
// (RFC 9842 section 6.2). This checks the key; the stage's use of it is
// covered only by the sequential e2e tests, not by a concurrent one.
#[test]
fn dictionary_requests_get_distinct_inflight_keys() {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    let entry = stored_entry(
        base_key,
        CacheScope::Public,
        "delta-against-first",
        vary_on(&["accept-encoding", "available-dictionary"]),
    );
    store.insert_with_request(
        entry,
        None,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        &variables,
    );

    let first_key = store
        .primary_candidate_key(
            base_key,
            &dictionary_request(Some(FIRST_HASH)),
            &cookies,
            None,
            &variables,
        )
        .expect("the stored variant gives a candidate key");
    let second_key = store
        .primary_candidate_key(
            base_key,
            &dictionary_request(Some(SECOND_HASH)),
            &cookies,
            None,
            &variables,
        )
        .expect("the stored variant gives a candidate key");
    assert_ne!(first_key, second_key);

    let (first_is_leader, _first_notify) = store.begin_fetch(&first_key);
    let (second_is_leader, _second_notify) = store.begin_fetch(&second_key);
    assert!(first_is_leader);
    assert!(
        second_is_leader,
        "a request with another dictionary must not wait on the first fetch"
    );
    assert_eq!(store.active_locks(), 2);

    // Control: a second request with the same dictionary does coalesce.
    let (first_again_is_leader, _first_again_notify) = store.begin_fetch(&first_key);
    assert!(!first_again_is_leader);
    assert_eq!(store.active_locks(), 2);
}

// A 304 from the backend refreshes the stored delta's headers
// (RFC 9111 section 4.3.4). The refreshed entry keeps its `dcz` coding and
// body, and takes the new freshness lifetime.
#[test]
fn revalidated_dictionary_delta_keeps_its_coding() {
    let store = CacheStore::new(8);
    let base_key = "https://example.com/app.js";
    let cookies = AHashMap::default();
    let variables = FxHashMap::default();
    let mut entry = stored_entry(
        base_key,
        CacheScope::Public,
        "delta-against-first",
        vary_on(&["accept-encoding", "available-dictionary"]),
    );
    Arc::make_mut(&mut entry.headers)
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("dcz"));
    store.insert_with_request(
        entry,
        None,
        &dictionary_request(Some(FIRST_HASH)),
        &cookies,
        &variables,
    );
    let (_, first_key, _) = store
        .lookup(
            base_key,
            &dictionary_request(Some(FIRST_HASH)),
            &cookies,
            None,
            &variables,
        )
        .entry
        .expect("the delta is cached for the first dictionary");

    // A 304 should not carry Content-Encoding (RFC 9110 section 15.4.5).
    let mut not_modified = HeaderMap::new();
    not_modified.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120"),
    );
    let refreshed = store
        .update_entry_headers_by_key(&first_key, not_modified, false)
        .expect("the entry exists to refresh");
    assert_eq!(
        refreshed.get(header::CONTENT_ENCODING),
        Some(&HeaderValue::from_static("dcz"))
    );

    let (same_entry, _, _) = store
        .lookup(
            base_key,
            &dictionary_request(Some(FIRST_HASH)),
            &cookies,
            None,
            &variables,
        )
        .entry
        .expect("the refreshed delta is served for the same dictionary");
    assert_eq!(same_entry.ttl, Duration::from_secs(120));
    assert_eq!(
        same_entry.body,
        Some(Bytes::from_static(b"delta-against-first"))
    );
}
