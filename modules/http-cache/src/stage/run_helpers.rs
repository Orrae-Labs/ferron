use bytes::Bytes;
use ferron_observability::{Event, LogEvent, LogLevel};
use http::header;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use rustc_hash::FxHashMap;
use std::sync::Arc;

use ahash::AHashMap;
use ferron_core::pipeline::{PipelineError, StageOutcome};
use ferron_http::{HttpContext, HttpResponse};

use crate::config::{CacheConfig, CacheZoneId};
use crate::lscache::{
    LiteSpeedCacheControl, PurgeOperation, PurgeSelector, ScopedTag, collect_lsc_cookies,
    parse_litespeed_cache_control, parse_litespeed_purge, parse_litespeed_tags,
    parse_litespeed_vary,
};
use crate::policy::{
    CacheScope, RequestCachePolicy, ResponseCacheDecision, evaluate_response_policy,
    parse_request_policy, satisfies_freshness_constraints,
};
use crate::store::{
    CacheStore, LookupEntry, LookupHit, LookupOutcome, StoreStats, StoredEntry, VaryRule,
    merge_revalidation_headers,
};

use super::helpers::{
    client_conditionals_indicate_not_modified, propagation_secret_verified, purge_allowed,
    resolve_zone_id,
};
use super::key::{build_base_key, build_private_cache_key, build_vary_rule, parse_cookies};
use super::outcome::{
    CacheOutcome, emit_eviction_metrics, emit_request_metric, emit_singleflight_metrics,
    emit_store_metric, report,
};
use super::purge::{PURGE_SOURCE_HEADER, purge};
use super::response_helpers::{
    CACHE_STATUS_HEADER, CacheHeaderState, CollectBodyOutcome, annotate_response_headers,
    append_lsc_cookies_as_set_cookie, collect_body_with_limit, response_from_parts,
    response_from_streaming_parts, strip_internal_headers,
};
use super::served::{ServedState, serve, serve_not_modified};
use super::{HttpCacheStage, InflightGuard, LookupResult, RequestState, RequestStateKey};

const LOG_TARGET: &str = "ferron-http-cache";

/// Body type of the responses this stage builds and forwards.
type Body = UnsyncBoxBody<Bytes, std::io::Error>;

/// The upstream response as the inverse pass sees it; `None` body for a
/// builtin error page.
type UpstreamResponse = Response<Option<Body>>;

/// What the forward pass reads from the request before it is handed on.
struct ForwardRequest {
    method: Method,
    path: String,
    purge_url: String,
    request_headers: HeaderMap,
    request_cookies: AHashMap<String, String>,
    request_policy: RequestCachePolicy,
    has_authorization: bool,
    base_key: String,
    private_key: Option<String>,
    head_only: bool,
}

impl ForwardRequest {
    /// Reads the request from `ctx`, or `None` when there is no request.
    fn read(ctx: &HttpContext, config: &CacheConfig) -> Option<Self> {
        let request = ctx.req.as_ref()?;
        let request_headers = request.headers().clone();
        let request_cookies = parse_cookies(&request_headers);
        let request_policy = if config.ignore_request_cache_control {
            RequestCachePolicy {
                allow_lookup: true,
                allow_store: true,
                reason: "eligible",
                ..Default::default()
            }
        } else {
            parse_request_policy(&request_headers)
        };
        let purge_url = request.uri().path_and_query().map_or_else(
            || request.uri().path().to_owned(),
            |value| value.as_str().to_owned(),
        );
        let base_key = build_base_key(
            ctx.encrypted,
            &request_headers,
            ctx.original_uri.as_ref(),
            request.uri(),
        );
        let private_key = build_private_cache_key(
            &request_cookies,
            ctx.auth_user.as_deref(),
            &config.vary_cookies,
        );
        Some(Self {
            method: request.method().clone(),
            path: request.uri().path().to_owned(),
            purge_url,
            has_authorization: request_headers.contains_key(header::AUTHORIZATION),
            request_headers,
            request_cookies,
            request_policy,
            base_key,
            private_key,
            head_only: request.method() == Method::HEAD,
        })
    }

    /// Whether the request may be answered from the cache at all.
    fn is_lookup_eligible(&self) -> bool {
        matches!(&self.method, &Method::GET | &Method::HEAD)
            && !self.request_headers.contains_key(header::RANGE)
            && !self.request_headers.contains_key(header::UPGRADE)
            && self.request_policy.allow_lookup
    }
}

/// The per-request values every forward-pass helper needs.
#[derive(Clone, Copy)]
struct Forward<'a> {
    config: &'a CacheConfig,
    zone_id: &'a CacheZoneId,
    store: &'a Arc<CacheStore>,
    request: &'a ForwardRequest,
}

impl<'a> Forward<'a> {
    fn lookup(self, variables: &FxHashMap<String, String>) -> LookupOutcome {
        self.store.lookup(
            &self.request.base_key,
            &self.request.request_headers,
            &self.request.request_cookies,
            self.request.private_key.as_deref(),
            variables,
        )
    }

    fn outcome(self, result: &'static str) -> CacheOutcome<'a> {
        CacheOutcome::new(result, self.zone_id, &self.request.base_key)
    }
}

/// Forward pass of the cache pipeline stage.
#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn run_forward(
    stage: &HttpCacheStage,
    ctx: &mut HttpContext,
) -> Result<StageOutcome, PipelineError> {
    let config = stage.get_config(ctx);

    if !config.enabled {
        return Ok(StageOutcome::Continue);
    }

    let zone_id = resolve_zone_id(ctx.hostname.as_deref(), &config, &ctx.configuration);
    let store = stage.get_or_create_zone(&zone_id, &ctx.configuration).await;

    let Some(request) = ForwardRequest::read(ctx, &config) else {
        return Ok(StageOutcome::Continue);
    };
    let fwd = Forward {
        config: &config,
        zone_id: &zone_id,
        store: &store,
        request: &request,
    };

    // With PURGE disabled the request falls through to a 405 from the
    // downstream stages.
    if request.method == "PURGE" && config.purge_method {
        handle_purge_request(ctx, fwd)?;
        return Ok(StageOutcome::Stop);
    }

    let Some(lookup_result) = look_up(ctx, fwd).await? else {
        return Ok(StageOutcome::Stop);
    };

    if request.request_policy.only_if_cached && !matches!(lookup_result, LookupResult::Hit) {
        reject_only_if_cached(ctx, fwd);
        return Ok(StageOutcome::Stop);
    }

    let outcome = match &lookup_result {
        LookupResult::Hit
        | LookupResult::StaleWhileRevalidate {
            inflight_key: None, ..
        } => StageOutcome::Stop,
        LookupResult::StaleWhileRevalidate {
            inflight_key: Some(_),
            ..
        }
        | LookupResult::Revalidate { .. }
        | LookupResult::Miss { .. }
        | LookupResult::Bypass => StageOutcome::Continue,
    };

    let inflight_guard = inflight_guard(&lookup_result, &store);

    if let LookupResult::Revalidate { ref entry, .. } = lookup_result {
        add_revalidation_conditionals(ctx, entry);
    }

    match outcome {
        StageOutcome::Continue => report_forward_outcome(ctx, fwd, &lookup_result),
        StageOutcome::Stop => {}
    }

    let ForwardRequest {
        purge_url,
        request_headers,
        request_cookies,
        request_policy,
        has_authorization,
        base_key,
        private_key,
        head_only,
        ..
    } = request;
    ctx.extensions.insert::<RequestStateKey>(RequestState {
        config,
        zone_id,
        base_key,
        request_headers,
        request_cookies,
        request_variables: ctx.variables.clone(),
        private_key,
        purge_url,
        request_policy,
        has_authorization,
        head_only,
        lookup_result,
        store,
        _inflight_guard: inflight_guard,
    });

    Ok(outcome)
}

/// Answers a `PURGE` request (purging is enabled): rejects it with 403 or
/// purges the request path and answers 200.
fn handle_purge_request(ctx: &mut HttpContext, fwd: Forward<'_>) -> Result<(), PipelineError> {
    let request = fwd.request;
    let purge_url = request.purge_url.as_str();
    let is_propagated = request
        .request_headers
        .get(&PURGE_SOURCE_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("propagation"));

    // A propagation claim must prove knowledge of the shared
    // secret. Without this, any client could tag a PURGE as
    // propagated and bypass the normal authorization (B#9).
    if is_propagated
        && !propagation_secret_verified(
            &request.request_headers,
            fwd.config.purge_propagation.shared_secret.as_deref(),
        )
    {
        ctx.res = Some(HttpResponse::BuiltinError(403, None));
        report(
            ctx,
            &CacheOutcome {
                detail: Some("propagation-secret-mismatch"),
                ..CacheOutcome::new("purge_rejected", fwd.zone_id, purge_url)
            },
        );
        return Ok(());
    }

    if !is_propagated && !local_purge_permitted(ctx, fwd.config) {
        ctx.res = Some(HttpResponse::BuiltinError(403, None));
        report(
            ctx,
            &CacheOutcome::new("purge_rejected", fwd.zone_id, purge_url),
        );
        return Ok(());
    }

    let purge_ops: Vec<PurgeOperation> = [CacheScope::Public, CacheScope::Private]
        .iter()
        .map(|scope| PurgeOperation {
            scope: *scope,
            selectors: vec![PurgeSelector::UrlPath(request.path.clone())],
            stale: false,
        })
        .collect();
    purge(
        ctx,
        fwd.zone_id,
        fwd.store,
        &purge_ops,
        None,
        request
            .request_headers
            .get(header::HOST)
            .and_then(|host| host.to_str().ok()),
        (!is_propagated).then_some(&fwd.config.purge_propagation),
    );

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(
            Full::new(Bytes::from_static(b"Purged"))
                .map_err(|never: std::convert::Infallible| match never {})
                .boxed_unsync(),
        )
        .map_err(|error| PipelineError::custom(error.to_string()))?;
    ctx.res = Some(HttpResponse::Custom(response));
    report(ctx, &CacheOutcome::new("purge", fwd.zone_id, purge_url));
    Ok(())
}

/// Whether a non-propagated purge may run.
///
/// Non-propagated purges require an allow-listed IP or an authenticated user
/// with a `basic_auth` block in scope. A `basic_auth` block must be in scope
/// for this request: an authenticated user from a foreign host's
/// `basic_auth` must not be able to purge this host's cache.
fn local_purge_permitted(ctx: &HttpContext, config: &CacheConfig) -> bool {
    let has_basic_auth_in_scope = !ctx
        .configuration
        .get_entries("basic_auth", false)
        .is_empty();
    // Without a client IP (e.g. Unix socket listeners) a non-propagated
    // purge cannot be allow-listed; deny it.
    ctx.remote_address.is_some_and(|address| {
        purge_allowed(
            address.ip().to_canonical(),
            &config.purge_allowed_ips,
            has_basic_auth_in_scope,
            ctx.auth_user.as_deref(),
        )
    })
}

/// Looks the request up in the store.
///
/// Returns `None` when a coalesced follower was answered from the entry its
/// leader stored, so the response is already set.
///
/// # Errors
///
/// Returns an error when a cached entry cannot be turned into a response.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn look_up(
    ctx: &mut HttpContext,
    fwd: Forward<'_>,
) -> Result<Option<LookupResult>, PipelineError> {
    if !fwd.request.is_lookup_eligible() {
        return Ok(Some(LookupResult::Bypass));
    }
    let LookupOutcome {
        entry,
        stats,
        items,
        had_expired,
    } = fwd.lookup(&ctx.variables);
    if let Some(found) = entry {
        return found_entry(ctx, fwd, found, stats, items).map(Some);
    }
    if had_expired {
        return coalesce_expired(ctx, fwd, stats).await;
    }
    Ok(Some(LookupResult::Miss {
        stats,
        inflight_key: None,
    }))
}

/// Decides what to do with an entry the lookup found, and serves it when it
/// is a fresh hit.
fn found_entry(
    ctx: &mut HttpContext,
    fwd: Forward<'_>,
    (entry, cache_key, hit_kind): (LookupEntry, String, LookupHit),
    stats: StoreStats,
    items: usize,
) -> Result<LookupResult, PipelineError> {
    let policy = &fwd.request.request_policy;
    if policy.reason == "request-revalidation"
        || !satisfies_freshness_constraints(policy, entry.age, entry.ttl)
    {
        return Ok(LookupResult::Revalidate {
            entry: Box::new(entry),
            cache_key,
            stats,
        });
    }
    match hit_kind {
        LookupHit::StaleWhileRevalidate if fwd.config.enable_stale_while_revalidate => {
            let (is_leader, _notify) = fwd.store.begin_fetch(&cache_key);
            let scope = entry.scope;
            Ok(LookupResult::StaleWhileRevalidate {
                entry: Box::new(entry),
                stats,
                inflight_key: is_leader.then_some(cache_key),
                scope: Some(scope),
                items,
            })
        }
        LookupHit::StaleWhileRevalidate => Ok(LookupResult::Revalidate {
            entry: Box::new(entry),
            cache_key,
            stats,
        }),
        LookupHit::Fresh => serve_fresh_hit(ctx, fwd, entry, stats, items),
    }
}

/// Answers the request from a fresh entry, with a 304 when the client's
/// conditionals match it.
fn serve_fresh_hit(
    ctx: &mut HttpContext,
    fwd: Forward<'_>,
    entry: LookupEntry,
    stats: StoreStats,
    items: usize,
) -> Result<LookupResult, PipelineError> {
    let client_conditionals_match = client_conditionals_indicate_not_modified(
        &fwd.request.method,
        &fwd.request.request_headers,
        entry.etag.as_ref(),
        entry.last_modified.as_ref(),
    );
    report(
        ctx,
        &CacheOutcome {
            scope: Some(entry.scope),
            items: Some(items),
            evictions: Some(stats),
            ..fwd.outcome("hit")
        },
    );
    ctx.res = Some(if client_conditionals_match {
        HttpResponse::Custom(serve_not_modified(
            &entry,
            fwd.config.emit_litespeed_headers,
        ))
    } else {
        hit_response(
            entry,
            ServedState::Hit,
            fwd.request.head_only,
            fwd.config.emit_litespeed_headers,
        )?
    });
    Ok(LookupResult::Hit)
}

/// Builds the response for a cached entry: the builtin error page for an
/// entry stored without a body, else the stored response.
fn hit_response(
    entry: LookupEntry,
    served: ServedState,
    head_only: bool,
    emit_ls_headers: bool,
) -> Result<HttpResponse, PipelineError> {
    if entry.body.is_none() {
        Ok(HttpResponse::BuiltinError(
            entry.status.as_u16(),
            Some((*entry.headers).clone()),
        ))
    } else {
        serve(entry, served, head_only, emit_ls_headers).map(HttpResponse::Custom)
    }
}

/// Handles a miss on an expired entry: the first request becomes the
/// leader that fetches upstream; the others wait for it and serve what it
/// stored.
///
/// Returns `None` when a follower was answered from the leader's entry.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn coalesce_expired(
    ctx: &mut HttpContext,
    fwd: Forward<'_>,
    stats: StoreStats,
) -> Result<Option<LookupResult>, PipelineError> {
    let coalesce_start = std::time::Instant::now();
    let coalesce_key = fwd
        .store
        .primary_candidate_key(
            &fwd.request.base_key,
            &fwd.request.request_headers,
            &fwd.request.request_cookies,
            fwd.request.private_key.as_deref(),
            &ctx.variables,
        )
        .unwrap_or_else(|| fwd.request.base_key.clone());
    let (is_leader, notify) = fwd.store.begin_fetch(&coalesce_key);

    if is_leader {
        return Ok(Some(LookupResult::Miss {
            stats,
            inflight_key: Some(coalesce_key),
        }));
    }

    let coalesced = zincio::time::timeout(fwd.config.coalesce_timeout, notify.notified())
        .await
        .is_ok();
    let wait_ms = coalesce_start.elapsed().as_secs_f64() * 1000.0;
    emit_singleflight_metrics(ctx, fwd.store);

    let LookupOutcome {
        entry: retry_lookup,
        stats: retry_stats,
        items: retry_items,
        ..
    } = if coalesced {
        fwd.lookup(&ctx.variables)
    } else {
        // Leader never completed. Stop coalescing and treat
        // this as a normal miss that fetches from upstream.
        LookupOutcome {
            entry: None,
            stats,
            items: 0,
            had_expired: false,
        }
    };
    let Some((entry, _cache_key, _hit_kind)) = retry_lookup else {
        return Ok(Some(LookupResult::Miss {
            stats: retry_stats,
            inflight_key: None,
        }));
    };
    report(
        ctx,
        &CacheOutcome {
            scope: Some(entry.scope),
            items: Some(retry_items),
            evictions: Some(retry_stats),
            coalesced_wait_ms: Some(wait_ms),
            ..fwd.outcome("hit")
        },
    );
    ctx.res = Some(hit_response(
        entry,
        ServedState::Hit,
        fwd.request.head_only,
        fwd.config.emit_litespeed_headers,
    )?);
    Ok(None)
}

/// Answers an `only-if-cached` request that the cache cannot serve with 504.
fn reject_only_if_cached(ctx: &mut HttpContext, fwd: Forward<'_>) {
    report(
        ctx,
        &CacheOutcome {
            detail: Some("only-if-cached"),
            bypass_reason: Some("request-only-if-cached"),
            mark_uncoalesced: true,
            ..fwd.outcome("bypass")
        },
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        CACHE_STATUS_HEADER,
        HeaderValue::from_static("FerronCache; fwd=bypass; detail=request-only-if-cached"),
    );
    ctx.res = Some(HttpResponse::BuiltinError(
        StatusCode::GATEWAY_TIMEOUT.as_u16(),
        Some(headers),
    ));
}

/// The guard that wakes coalesced waiters once this request's upstream
/// fetch completes, when this request leads one.
fn inflight_guard(lookup_result: &LookupResult, store: &Arc<CacheStore>) -> Option<InflightGuard> {
    match lookup_result {
        LookupResult::Miss { inflight_key, .. }
        | LookupResult::StaleWhileRevalidate { inflight_key, .. } => {
            inflight_key.as_ref().map(|key| InflightGuard {
                store: Arc::clone(store),
                cache_key: key.clone(),
            })
        }
        LookupResult::Hit | LookupResult::Revalidate { .. } | LookupResult::Bypass => None,
    }
}

/// Adds the cached validators to the request so the upstream can answer 304.
fn add_revalidation_conditionals(ctx: &mut HttpContext, entry: &LookupEntry) {
    // Don't add caching headers if status is 304, otherwise browsers won't load a page!
    if entry.status == StatusCode::NOT_MODIFIED {
        return;
    }
    let Some(request) = ctx.req.as_mut() else {
        return;
    };
    if let Some(etag) = &entry.etag {
        request
            .headers_mut()
            .insert(header::IF_NONE_MATCH, etag.clone());
    }
    if let Some(last_modified) = &entry.last_modified {
        request
            .headers_mut()
            .insert(header::IF_MODIFIED_SINCE, last_modified.clone());
    }
}

/// Reports the outcome of a request the forward pass hands on downstream.
fn report_forward_outcome(ctx: &mut HttpContext, fwd: Forward<'_>, lookup_result: &LookupResult) {
    let result_label = match lookup_result {
        LookupResult::StaleWhileRevalidate {
            inflight_key: Some(_),
            ..
        } => "stale",
        LookupResult::Hit | LookupResult::StaleWhileRevalidate { .. } => "hit",
        LookupResult::Revalidate { .. } => "revalidate",
        LookupResult::Miss { .. } => "miss",
        LookupResult::Bypass => "bypass",
    };
    let req_method = ctx
        .req
        .as_ref()
        .map(|request| request.method().as_str().to_owned());
    let req_uri = ctx.req.as_ref().map(|request| request.uri().to_string());
    let bypass_reason =
        matches!(lookup_result, LookupResult::Bypass).then_some(fwd.request.request_policy.reason);
    report(
        ctx,
        &CacheOutcome {
            key_uri: req_uri.as_deref(),
            key_method: req_method.as_deref(),
            bypass_reason,
            mark_uncoalesced: true,
            ..fwd.outcome(result_label)
        },
    );
}

/// Inverse pass of the cache pipeline stage.
#[inline]
pub(super) async fn run_inverse_handler(
    _stage: &HttpCacheStage,
    ctx: &mut HttpContext,
) -> Result<(), PipelineError> {
    let Some(state) = ctx.extensions.remove::<RequestStateKey>() else {
        return Ok(());
    };

    if answered_in_forward_pass(ctx, &state)? {
        return Ok(());
    }

    let Some(response) = take_response(ctx)? else {
        return Ok(());
    };

    if serve_revalidated(ctx, &state, &response)? {
        return Ok(());
    }

    if response.status().is_server_error()
        && state.config.enable_stale_if_error
        && serve_stale_if_error(ctx, &state)?
    {
        return Ok(());
    }

    // The proxy stage takes `ctx.req` while fetching the upstream response, so
    // the Host value needed for purge scoping must come from the headers
    // cloned before the upstream fetch.
    let requesting_host = state
        .request_headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .map(std::borrow::ToOwned::to_owned);
    let purge_scope =
        apply_litespeed_purge(ctx, &state, response.headers(), requesting_host.as_deref());

    let ls_control = parse_litespeed_cache_control(response.headers());
    // `no-vary` suppresses both the `X-LiteSpeed-Vary` cookies and the
    // automatic `_lscache_vary*` cookies (recorded on the vary rule so the
    // stored entry's key stays free of them).
    //
    // Also, don't vary if LSCache compatibility is disabled.
    let no_vary = !state.config.litespeed_override_cache_control
        || ls_control.as_ref().is_some_and(|control| control.no_vary);
    let ls_vary = if no_vary {
        crate::lscache::LiteSpeedVary::default()
    } else {
        parse_litespeed_vary(response.headers())
    };
    let decision = response_decision(&state, &response, ls_control.as_ref());
    let vary_rule = build_vary_rule(response.headers(), &state.config, &ls_vary, no_vary);
    let lsc_cookies = collect_lsc_cookies(response.headers());
    let answers_authorized = crate::policy::permits_authorized_reuse(
        response.headers(),
        ls_control.as_ref(),
        state.config.litespeed_override_cache_control,
    );

    if let (true, Some(scope), Some(vary_rule)) = (decision.store, decision.scope, vary_rule) {
        store_response(
            ctx,
            state,
            response,
            StorePlan {
                decision,
                scope,
                vary_rule,
                lsc_cookies,
                answers_authorized,
                requesting_host,
            },
        )
        .await
    } else {
        pass_through(ctx, &state, response, &decision, &lsc_cookies, purge_scope);
        Ok(())
    }
}

/// Finishes requests the forward pass already answered: hits, and
/// stale-while-revalidate followers, which serve the stale entry now.
/// Emits the eviction metrics for the requests that go on.
fn answered_in_forward_pass(
    ctx: &mut HttpContext,
    state: &RequestState,
) -> Result<bool, PipelineError> {
    match &state.lookup_result {
        LookupResult::Hit => Ok(true),
        // The leader revalidates with the upstream; the store path
        // emits the canonical eviction/store/request metrics
        // once. The follower serves the stale entry immediately.
        LookupResult::StaleWhileRevalidate {
            inflight_key: Some(_),
            ..
        }
        | LookupResult::Bypass => Ok(false),
        LookupResult::StaleWhileRevalidate {
            stats,
            inflight_key: None,
            entry,
            scope,
            items,
        } => {
            emit_eviction_metrics(ctx, &state.zone_id, *stats);
            ctx.res = Some(hit_response(
                (**entry).clone(),
                ServedState::StaleWhileRevalidate,
                state.head_only,
                state.config.emit_litespeed_headers,
            )?);
            report(
                ctx,
                &CacheOutcome {
                    scope: *scope,
                    items: Some(*items),
                    metric_result: Some("hit"),
                    ..CacheOutcome::new("stale", &state.zone_id, &state.base_key)
                },
            );
            Ok(true)
        }
        LookupResult::Revalidate { stats, .. } | LookupResult::Miss { stats, .. } => {
            emit_eviction_metrics(ctx, &state.zone_id, *stats);
            Ok(false)
        }
    }
}

/// Takes the downstream response out of `ctx` as a plain response.
///
/// Returns `None`, leaving `ctx.res` in place, when the connection is to be
/// aborted.
fn take_response(ctx: &mut HttpContext) -> Result<Option<UpstreamResponse>, PipelineError> {
    match ctx.res.take() {
        Some(HttpResponse::Custom(response)) => Ok(Some(response.map(Some))),
        Some(HttpResponse::BuiltinError(status, headers)) => {
            let mut response = Response::new(None);
            *response.status_mut() = StatusCode::from_u16(status)
                .map_err(|error| PipelineError::custom(error.to_string()))?;
            *response.headers_mut() = headers.unwrap_or_default();
            Ok(Some(response))
        }
        None => {
            let mut response = Response::new(None);
            *response.status_mut() = StatusCode::NOT_FOUND;
            Ok(Some(response))
        }
        Some(HttpResponse::Abort) => {
            ctx.res = Some(HttpResponse::Abort);
            Ok(None)
        }
    }
}

/// Turns an upstream 304 to a revalidation into a 200 from the refreshed
/// entry. Returns whether it did.
fn serve_revalidated(
    ctx: &mut HttpContext,
    state: &RequestState,
    response: &UpstreamResponse,
) -> Result<bool, PipelineError> {
    let LookupResult::Revalidate {
        entry: cached_entry,
        cache_key,
        ..
    } = &state.lookup_result
    else {
        return Ok(false);
    };
    if response.status() != StatusCode::NOT_MODIFIED {
        return Ok(false);
    }

    let mut fresh_headers = response.headers().clone();
    strip_internal_headers(&mut fresh_headers);
    let fresh_headers = state
        .store
        .update_entry_headers_by_key(
            cache_key,
            fresh_headers.clone(),
            state.config.litespeed_override_cache_control,
        )
        .unwrap_or_else(|| {
            let mut merged_headers = (*cached_entry.headers).clone();
            merge_revalidation_headers(&mut merged_headers, fresh_headers);
            merged_headers
        });

    let mut entry = (**cached_entry).clone();
    entry.headers = Arc::new(fresh_headers);
    let response_200 = serve(
        entry,
        ServedState::Revalidated,
        state.head_only,
        state.config.emit_litespeed_headers,
    )?;

    emit_request_metric(
        ctx,
        &state.zone_id,
        "revalidated",
        Some(cached_entry.scope),
        state.store.len(),
        None,
    );

    ctx.res = Some(HttpResponse::Custom(response_200));
    Ok(true)
}

/// Serves a stored entry within its `stale-if-error` window in place of an
/// upstream server error. Returns whether it did.
fn serve_stale_if_error(
    ctx: &mut HttpContext,
    state: &RequestState,
) -> Result<bool, PipelineError> {
    let LookupOutcome {
        entry: Some((stale_entry, _cache_key, _hit_kind)),
        ..
    } = state.store.lookup(
        &state.base_key,
        &state.request_headers,
        &state.request_cookies,
        state.private_key.as_deref(),
        &state.request_variables,
    )
    else {
        return Ok(false);
    };
    let Some(sie_duration) = stale_entry.stale_if_error else {
        return Ok(false);
    };
    if stale_entry.must_revalidate || stale_entry.age > stale_entry.ttl + sie_duration {
        return Ok(false);
    }

    let scope = stale_entry.scope;
    let stale_response = serve(
        stale_entry,
        ServedState::StaleIfError,
        state.head_only,
        state.config.emit_litespeed_headers,
    )?;

    report(
        ctx,
        &CacheOutcome {
            scope: Some(scope),
            items: Some(state.store.len()),
            metric_result: Some("hit"),
            ..CacheOutcome::new("stale", &state.zone_id, &state.base_key)
        },
    );

    ctx.res = Some(HttpResponse::Custom(stale_response));
    Ok(true)
}

/// Runs the purges an `X-LiteSpeed-Purge` response header asks for, and
/// returns the scope of the last one.
fn apply_litespeed_purge(
    ctx: &HttpContext,
    state: &RequestState,
    headers: &HeaderMap,
    requesting_host: Option<&str>,
) -> Option<CacheScope> {
    let purge_ops = parse_litespeed_purge(headers);
    let stale_purge_ops = purge_ops.iter().filter(|op| op.stale).count();
    if stale_purge_ops > 0 {
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Debug,
            target: LOG_TARGET,
            message: format!(
                "Performing stale purge for {stale_purge_ops} operation(s); matching entries \
                 stay stored and serve stale until revalidated"
            ),
            summary: "LSCache stale purge".into(),
            attributes: Vec::new(),
            trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
        }));
    }
    if purge_ops.is_empty() {
        return None;
    }
    purge(
        ctx,
        &state.zone_id,
        &state.store,
        &purge_ops,
        state.private_key.as_deref(),
        requesting_host,
        Some(&state.config.purge_propagation),
    );
    purge_ops.last().map(|operation| operation.scope)
}

/// Decides whether and how to store the response.
fn response_decision(
    state: &RequestState,
    response: &UpstreamResponse,
    ls_control: Option<&LiteSpeedCacheControl>,
) -> ResponseCacheDecision {
    let decision = if !state.request_policy.allow_store
        || (matches!(state.lookup_result, LookupResult::Bypass)
            && state.request_policy.allow_lookup)
        || state.head_only
    {
        ResponseCacheDecision::reject(if state.head_only {
            "head-no-store"
        } else {
            state.request_policy.reason
        })
    } else {
        evaluate_response_policy(
            response.status(),
            response.headers(),
            state.has_authorization,
            response.headers().contains_key(header::SET_COOKIE),
            ls_control,
            state.config.litespeed_override_cache_control,
        )
    };
    // Private scope must never be keyed on the client IP alone: behind
    // CGNAT one user's private response would be served to another user on
    // the same public address. Without an identifying component the
    // response cannot be partitioned per client, so serve it uncached.
    if decision.store && decision.scope == Some(CacheScope::Private) && state.private_key.is_none()
    {
        ResponseCacheDecision::reject("private-no-identity")
    } else {
        decision
    }
}

/// Everything needed to store a response the policy allows to be stored.
struct StorePlan {
    decision: ResponseCacheDecision,
    scope: CacheScope,
    vary_rule: VaryRule,
    lsc_cookies: Vec<HeaderValue>,
    answers_authorized: bool,
    requesting_host: Option<String>,
}

/// Buffers the response body and stores the response, or streams it on
/// uncached when the body is over `cache.max_response_size`.
///
/// # Errors
///
/// Returns an error when reading the upstream body fails.
async fn store_response(
    ctx: &mut HttpContext,
    state: RequestState,
    response: UpstreamResponse,
    plan: StorePlan,
) -> Result<(), PipelineError> {
    let tags = parse_litespeed_tags(response.headers(), plan.scope);
    let (mut parts, mut body) = response.into_parts();
    parts.extensions.clear();
    strip_internal_headers(&mut parts.headers);
    append_lsc_cookies_as_set_cookie(&mut parts.headers, &plan.lsc_cookies);

    match collect_body_with_limit(body.as_mut(), state.config.max_response_size).await? {
        CollectBodyOutcome::Complete(body_bytes) => {
            store_complete(ctx, state, plan, parts, body_bytes, tags);
        }
        CollectBodyOutcome::Overflow { prefix, remainder } => {
            serve_overflow(ctx, &state, parts, prefix, remainder);
        }
    }
    Ok(())
}

/// Stores a fully buffered response and answers the request with it.
fn store_complete(
    ctx: &mut HttpContext,
    state: RequestState,
    plan: StorePlan,
    parts: http::response::Parts,
    body_bytes: Option<Bytes>,
    tags: Vec<ScopedTag>,
) {
    let StorePlan {
        decision,
        scope,
        vary_rule,
        lsc_cookies,
        answers_authorized,
        requesting_host,
    } = plan;
    // An SWR leader revalidated the entry with the upstream and stores the
    // fresh response; it is served the fresh response instead of the stale
    // entry it triggered the revalidation for.
    let header_state = if matches!(
        state.lookup_result,
        LookupResult::StaleWhileRevalidate { .. }
    ) {
        CacheHeaderState::Revalidated
    } else {
        CacheHeaderState::Miss {
            stored: true,
            detail: decision.reason,
        }
    };
    let emit_ls_headers = state.config.emit_litespeed_headers;
    let status = parts.status;
    let mut stored_headers = parts.headers.clone();
    let outgoing_response = if let Some(body) = body_bytes.clone() {
        let mut response = response_from_parts(parts, body, state.head_only);
        annotate_response_headers(response.headers_mut(), header_state, emit_ls_headers);
        HttpResponse::Custom(response)
    } else {
        let mut headers = parts.headers;
        annotate_response_headers(&mut headers, header_state, emit_ls_headers);
        HttpResponse::BuiltinError(status.as_u16(), Some(headers))
    };

    for header_name in &state.config.ignored_store_headers {
        stored_headers.remove(header_name);
    }
    crate::policy::strip_no_cache_fields(&mut stored_headers, &decision.no_cache_field_names);
    crate::store::strip_store_headers(&mut stored_headers);
    let etag = stored_headers.get(header::ETAG).cloned();
    let last_modified = stored_headers.get(header::LAST_MODIFIED).cloned();
    let stored_entry = StoredEntry {
        scope,
        base_key: state.base_key.clone(),
        vary: vary_rule.clone(),
        status,
        headers: Arc::new(stored_headers),
        body: body_bytes,
        lsc_cookies: Arc::new(lsc_cookies),
        created_at: std::time::Instant::now(),
        ttl: decision.ttl.unwrap_or(std::time::Duration::ZERO),
        access_at: 0,
        private_key: None,
        tags,
        purge_url: state.purge_url,
        purge_host: requesting_host.unwrap_or_default(),
        etag,
        last_modified,
        stale_while_revalidate: decision.stale_while_revalidate,
        stale_if_error: decision.stale_if_error,
        must_revalidate: decision.must_revalidate,
        answers_authorized,
    };
    let (evictions, items) = state.store.insert_with_request(
        stored_entry,
        state.private_key.as_deref(),
        &state.request_headers,
        &state.request_cookies,
        &state.request_variables,
    );

    if let LookupResult::StaleWhileRevalidate {
        scope: stale_scope,
        items: stale_items,
        ..
    } = &state.lookup_result
    {
        ctx.res = Some(outgoing_response);
        emit_eviction_metrics(ctx, &state.zone_id, evictions);
        emit_store_metric(ctx, &state.zone_id, scope, status.as_u16());
        emit_request_metric(
            ctx,
            &state.zone_id,
            "revalidated",
            *stale_scope,
            *stale_items,
            None,
        );
        return;
    }

    report(
        ctx,
        &CacheOutcome {
            scope: Some(scope),
            items: Some(items),
            stored: Some((scope, status.as_u16())),
            evictions: Some(evictions),
            evaluated_cookies: (!vary_rule.cookie_names.is_empty())
                .then_some(vary_rule.cookie_names.as_slice()),
            ..CacheOutcome::new("miss", &state.zone_id, &state.base_key)
        },
    );
    ctx.res = Some(outgoing_response);
}

/// Streams a response whose body is over `cache.max_response_size` on
/// without storing it.
fn serve_overflow(
    ctx: &mut HttpContext,
    state: &RequestState,
    parts: http::response::Parts,
    prefix: Bytes,
    remainder: Body,
) {
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Debug,
        target: LOG_TARGET,
        message: "Skipping cache store because the response body exceeded cache.max_response_size"
            .to_owned(),
        summary: "Skipping cache store because response body exceeded maximum size".into(),
        attributes: Vec::new(),
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
    let mut response = response_from_streaming_parts(parts, prefix, remainder);
    annotate_response_headers(
        response.headers_mut(),
        CacheHeaderState::Miss {
            stored: false,
            detail: "response-too-large",
        },
        state.config.emit_litespeed_headers,
    );
    report(
        ctx,
        &CacheOutcome {
            items: Some(state.store.len()),
            detail: Some("response-too-large"),
            ..CacheOutcome::new("miss", &state.zone_id, &state.base_key)
        },
    );
    ctx.res = Some(HttpResponse::Custom(response));
}

/// Hands on a response that is not stored, annotated with why.
fn pass_through(
    ctx: &mut HttpContext,
    state: &RequestState,
    mut response: UpstreamResponse,
    decision: &ResponseCacheDecision,
    lsc_cookies: &[HeaderValue],
    purge_scope: Option<CacheScope>,
) {
    let is_bypass = matches!(state.lookup_result, LookupResult::Bypass);
    strip_internal_headers(response.headers_mut());
    append_lsc_cookies_as_set_cookie(response.headers_mut(), lsc_cookies);
    annotate_response_headers(
        response.headers_mut(),
        if is_bypass {
            CacheHeaderState::Bypass {
                detail: decision.reason,
            }
        } else {
            CacheHeaderState::Miss {
                stored: false,
                detail: decision.reason,
            }
        },
        state.config.emit_litespeed_headers,
    );
    report(
        ctx,
        &CacheOutcome {
            scope: purge_scope.or(decision.scope),
            items: Some(state.store.len()),
            // Always report the policy reason, not just for bypass: a
            // plain miss (no-store, not-cacheable, private-no-identity,
            // zero-ttl, ...) needs the same "why" surfaced to the
            // access log/span, otherwise the reason only ever lived in
            // the ephemeral Cache-Status response header.
            detail: Some(decision.reason),
            ..CacheOutcome::new(
                if is_bypass { "bypass" } else { "miss" },
                &state.zone_id,
                &state.base_key,
            )
        },
    );
    let (parts, body) = response.into_parts();
    ctx.res = Some(if let Some(body) = body {
        HttpResponse::Custom(Response::from_parts(parts, body))
    } else {
        HttpResponse::BuiltinError(parts.status.as_u16(), Some(parts.headers))
    });
}
