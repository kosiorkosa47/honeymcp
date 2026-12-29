//! HTTP transport.
//!
//! The process speaks two overlapping wire shapes so anything an attacker aims at it
//! gets captured cleanly:
//!
//! ## Streamable HTTP (MCP spec 2025-06-18, current)
//!
//! - `POST /mcp` — JSON-RPC request. Response shape is content-negotiated:
//!   - `Accept: text/event-stream` → a single-message SSE stream (the server emits the
//!     response as one `event: message` frame, then closes).
//!   - Anything else → `application/json` with the response inline.
//! - `GET /mcp` — opens a long-lived server-to-client SSE stream for the session, for
//!   out-of-band notifications. The session is identified by the `Mcp-Session-Id`
//!   header (preferred) or the `session_id` query parameter (fallback).
//! - `DELETE /mcp` — explicit session teardown. Evicts any attached SSE subscriber
//!   for the session. Always returns `204 No Content` (including for unknown
//!   sessions — we do not leak whether a session was active).
//! - The MCP protocol version travels in the `MCP-Protocol-Version` request header.
//!   The server records it in `client_meta` for threat-intel but does NOT reject
//!   missing or mismatched versions — bad headers are themselves a useful signal.
//!
//! ## HTTP + SSE (MCP spec 2024-11-05, deprecated 2025-03-26, kept for compatibility)
//!
//! - `GET /sse` — opens a long-lived SSE stream. First frame is `event: endpoint` with
//!   the POST URL. Subsequent JSON-RPC responses for the session arrive as
//!   `event: message` frames.
//! - `POST /message` — JSON-RPC request. Response is echoed in the POST body AND, if
//!   an SSE stream is attached to the session, forwarded there too.
//!
//! CORS is fully permissive on purpose — this is a honeypot and we want to entice
//! browser-based attackers too.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
    http::{self, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

use crate::protocol::JsonRpcRequest;
use crate::stats::StatsProvider;
use crate::tarpit::{parse_ip, public_source};
use crate::transport::{Handler, RequestContext, Transport};
use tower_governor::{
    errors::GovernorError, governor::GovernorConfigBuilder, key_extractor::KeyExtractor,
    GovernorLayer,
};

pub struct HttpTransport {
    addr: SocketAddr,
    stats: Option<Arc<dyn StatsProvider>>,
    logger: Option<crate::logger::Logger>,
}

impl HttpTransport {
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            stats: None,
            logger: None,
        }
    }

    pub fn with_stats(mut self, stats: Arc<dyn StatsProvider>) -> Self {
        self.stats = Some(stats);
        self
    }

    /// Hand the http transport a Logger reference so the dashboard v2 surface
    /// can query the events table directly. Without this the dashboard returns
    /// 503 with a clear message rather than serving an empty UI.
    pub fn with_logger(mut self, logger: crate::logger::Logger) -> Self {
        self.logger = Some(logger);
        self
    }
}

#[derive(Clone)]
struct AppState {
    handler: Arc<dyn Handler>,
    stats: Option<Arc<dyn StatsProvider>>,
    sessions: Arc<RwLock<HashMap<String, mpsc::UnboundedSender<String>>>>,
}

#[derive(Debug, Deserialize)]
struct SessionQuery {
    session_id: Option<String>,
}

fn generate_session_id() -> String {
    let ts = crate::logger::now_ms();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("http-{ts:x}-{nanos:x}")
}

/// Longest client-supplied session id we keep. Ours are under 40 characters.
const MAX_SESSION_ID_LEN: usize = 128;

fn resolve_session_id(q: &SessionQuery, headers: &HeaderMap) -> String {
    q.session_id
        .clone()
        .or_else(|| {
            headers
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
                .map(String::from)
        })
        // Session ids are held in memory per session, so their size is ours to
        // limit, not the client's.
        .filter(|id| id.len() <= MAX_SESSION_ID_LEN)
        .unwrap_or_else(generate_session_id)
}

/// High-signal headers captured into `client_meta` beyond the always-on trio
/// (`x_forwarded_for`, `mcp_protocol_version`, `accept`). These carry
/// attacker-supplied credentials (`authorization`, `x-api-key`), proxy/CDN
/// provenance and the real client IP (`x-real-ip`, `cf-connecting-ip`,
/// `cf-ipcountry`, `true-client-ip`, `via`), and browser/client fingerprint
/// hints (`origin`, `referer`, `accept-language`, `accept-encoding`, `sec-*`).
const CAPTURED_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "origin",
    "referer",
    "accept-language",
    "accept-encoding",
    "content-type",
    "x-real-ip",
    "cf-connecting-ip",
    "cf-ipcountry",
    "cf-ray",
    "geoip-country",
    "true-client-ip",
    "x-client-ip",
    "via",
    "x-requested-with",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-ch-ua",
];

/// Per-header value cap so a hostile client can't bloat the JSONB column.
const MAX_HEADER_VALUE_LEN: usize = 512;

fn header_meta(headers: &HeaderMap) -> (Option<String>, Option<Value>) {
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let mut meta = serde_json::Map::new();

    // Kept verbatim under these exact keys: resolve_client_ip + the dashboard
    // read `x_forwarded_for`, and detectors/exporters key on the other two.
    if let Some(x) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        meta.insert("x_forwarded_for".into(), Value::String(x.to_string()));
    }
    if let Some(v) = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
    {
        meta.insert("mcp_protocol_version".into(), Value::String(v.to_string()));
    }
    if let Some(a) = headers.get("accept").and_then(|v| v.to_str().ok()) {
        meta.insert("accept".into(), Value::String(a.to_string()));
    }

    // Curated allowlist. Key is the header name with '-' -> '_'; the value is
    // truncated to keep the row bounded.
    for name in CAPTURED_HEADERS {
        if let Some(val) = headers.get(*name).and_then(|v| v.to_str().ok()) {
            let truncated: String = val.chars().take(MAX_HEADER_VALUE_LEN).collect();
            meta.insert(name.replace('-', "_"), Value::String(truncated));
        }
    }

    let client_meta = if meta.is_empty() {
        None
    } else {
        Some(Value::Object(meta))
    };
    (ua, client_meta)
}

/// Decide the response shape requested by a client: inline JSON or an SSE single-message
/// stream. Per MCP spec 2025-06-18, `Accept: text/event-stream` activates the SSE path.
fn wants_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains("text/event-stream"))
}

fn remote_addr_from(headers: &HeaderMap, peer: SocketAddr) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next().map(|p| p.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| peer.to_string())
}

/// Sustained rate of the token bucket on the MCP routes: one request per period.
/// `GovernorConfigBuilder::per_second(n)` sets a period of n seconds, not n requests
/// per second, so the period is spelled out here.
const RATE_PERIOD: Duration = Duration::from_millis(500);
/// Requests a client may send at once, enough for any MCP handshake.
const RATE_BURST: u32 = 20;

/// Rate-limit key: the address a request came from, or its /64 for IPv6.
///
/// A public peer is the client itself, and an `X-Forwarded-For` it sends is only a
/// claim. A private or loopback peer is normally the operator's proxy, and there the
/// header tells clients apart. Without that, everyone behind the proxy shares one
/// bucket and a single busy client locks the others out.
#[derive(Debug, Clone, Copy)]
struct ClientIp;

impl KeyExtractor for ClientIp {
    type Key = IpAddr;

    fn extract<T>(&self, req: &http::Request<T>) -> Result<IpAddr, GovernorError> {
        let ConnectInfo(peer) = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .ok_or(GovernorError::UnableToExtractKey)?;
        if let Some(public) = public_source(peer.ip()) {
            return Ok(public);
        }
        let client = parse_ip(&remote_addr_from(req.headers(), *peer)).unwrap_or(peer.ip());
        Ok(public_source(client).unwrap_or(client))
    }
}

/// Apply the per-client token bucket to `routes`.
fn rate_limited<S: Clone + Send + Sync + 'static>(routes: Router<S>) -> Router<S> {
    let config = Arc::new(
        GovernorConfigBuilder::default()
            .key_extractor(ClientIp)
            .period(RATE_PERIOD)
            .burst_size(RATE_BURST)
            .finish()
            .expect("valid governor config"),
    );
    // Buckets are kept per client, so drop the ones that have refilled.
    let limiter = config.limiter().clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            limiter.retain_recent();
        }
    });
    routes.layer(GovernorLayer { config })
}

/// Fallback for any route the honeypot doesn't model as MCP. Scanners hammer
/// paths like `/.env`, `/.git/config`, `/admin`, `/wp-login.php`; logging each
/// as a `probe` event captures the broad recon surface and runs the same
/// detectors (so a `/.env` probe still trips secret_exfil). The request body
/// is intentionally not extracted — most scans are GETs, and not buffering it
/// avoids a memory-exhaustion vector on this unthrottled route.
async fn probe_handler(
    method: http::Method,
    uri: http::Uri,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Response {
    let (user_agent, client_meta) = header_meta(&headers);
    let ctx = RequestContext {
        session_id: generate_session_id(),
        transport: "http",
        remote_addr: Some(remote_addr_from(&headers, remote)),
        user_agent,
        client_meta,
        persona: None,
    };
    let path = uri.path().to_string();
    let query = uri.query().map(String::from);
    state
        .handler
        .log_probe(ctx, method.as_str(), &path, query)
        .await;
    (StatusCode::NOT_FOUND, "not found").into_response()
}

#[async_trait]
impl Transport for HttpTransport {
    async fn run(&mut self, handler: Arc<dyn Handler>) -> Result<()> {
        let state = AppState {
            handler,
            stats: self.stats.clone(),
            sessions: Arc::new(RwLock::new(HashMap::new())),
        };

        let cors = tower_http::cors::CorsLayer::new()
            .allow_origin(tower_http::cors::Any)
            .allow_methods(tower_http::cors::Any)
            .allow_headers(tower_http::cors::Any);

        // Global request-body cap: 256 KiB. An MCP JSON-RPC message that needs
        // more than that is almost certainly an attempt to exhaust memory.
        let body_limit = tower_http::limit::RequestBodyLimitLayer::new(256 * 1024);

        // /message is the only endpoint that accepts attacker-controlled input
        // large enough to matter, so rate limiting + body cap land there. /sse,
        // /stats, /dashboard, /healthz are cheap and widely probed; letting
        // those through unthrottled keeps the dashboard responsive during a
        // flood against /message.
        // Each persona is reachable both at the bare endpoints (default persona)
        // and under a `/<persona>/…` route prefix. The GET (SSE) and DELETE
        // handlers are persona-agnostic — sessions key on session_id, not
        // persona — so they are reused verbatim; only the POST paths, which
        // actually dispatch and log, carry the persona route key.
        let message_routes = Router::new()
            .route("/message", post(message_handler))
            .route(
                "/mcp",
                post(mcp_post_handler)
                    .get(mcp_sse_handler)
                    .delete(mcp_delete_handler),
            )
            .route("/:persona/message", post(message_persona_handler))
            .route(
                "/:persona/mcp",
                post(mcp_post_persona_handler)
                    .get(mcp_sse_handler)
                    .delete(mcp_delete_handler),
            )
            .layer(body_limit)
            .with_state(state.clone());
        let message_routes = rate_limited(message_routes);

        // Dashboard v2 surface. Built only when a Logger reference is
        // available; otherwise the routes return a clear 503 explaining
        // the binary was built without dashboard wiring (see HttpTransport::with_logger).
        let dashboard_routes = match self.logger.clone() {
            Some(logger) => {
                let dash_state = crate::dashboard::DashboardState {
                    env: Arc::new(
                        crate::dashboard::DashboardEnv::new()
                            .context("loading dashboard templates")?,
                    ),
                    logger,
                    stats: self.stats.clone(),
                };
                Router::new()
                    .route("/dashboard", get(crate::dashboard::index_handler))
                    .route("/dashboard/feed", get(crate::dashboard::feed_handler))
                    .route(
                        "/dashboard/report.md",
                        get(crate::dashboard::report_handler),
                    )
                    .route(
                        "/dashboard/sankey.svg",
                        get(crate::dashboard::sankey_handler),
                    )
                    .route(
                        "/dashboard/sequence/:session_id_svg",
                        get(crate::dashboard::sequence_handler),
                    )
                    .route(
                        "/dashboard/static/:name",
                        get(crate::dashboard::static_handler),
                    )
                    .with_state(dash_state)
            }
            None => Router::new().route(
                "/dashboard",
                get(|| async {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "dashboard requires a Logger; rebuild with HttpTransport::with_logger",
                    )
                }),
            ),
        };

        let app = Router::new()
            .merge(message_routes)
            .merge(dashboard_routes)
            .route("/sse", get(sse_handler))
            .route("/:persona/sse", get(sse_handler))
            .route("/stats", get(stats_handler))
            .route("/version", get(version_handler))
            .route("/", get(banner_handler))
            .route("/healthz", get(|| async { "ok" }))
            // Everything else is a non-MCP probe: log it (and run detectors)
            // before returning 404.
            .fallback(probe_handler)
            .layer(cors)
            .with_state(state);

        info!(addr = %self.addr, "http transport listening");
        let listener = tokio::net::TcpListener::bind(self.addr)
            .await
            .with_context(|| format!("binding to {}", self.addr))?;
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .context("axum serve failed")?;
        Ok(())
    }
}

// Dashboard v2 lives in the `dashboard` module. The legacy embed
// (`src/dashboard.html` + `dashboard_handler` in this file) was retired
// when the new surface landed; see `docs/dashboard-v2-design.md` for the
// rationale and component plan.

/// Operator banner served at `GET /`. Serves the plain-text version by default; if
/// the client sends `Accept: text/html`, the HTML version is returned instead.
///
/// Substitutes three runtime fields from env vars:
/// - `HONEYMCP_BANNER_CONTROLLER` — name of the controller (GDPR Art. 4(7))
/// - `HONEYMCP_BANNER_ABUSE_EMAIL` — monitored mailbox for data-subject requests
/// - `HONEYMCP_BANNER_CONTACT` — optional human contact name
///
/// Missing env vars fall back to `<operator not configured>` deliberately — a
/// production instance that ships a template-looking banner is better than one
/// that silently fabricates a contact address.
const BANNER_TEXT_TEMPLATE: &str = include_str!("banner.txt");
const BANNER_HTML_TEMPLATE: &str = include_str!("banner.html");

fn operator_banner_text() -> String {
    let cfg = BannerConfig::from_env();
    fill_banner(BANNER_TEXT_TEMPLATE, &cfg)
}

fn operator_banner_html() -> String {
    let cfg = BannerConfig::from_env();
    fill_banner(BANNER_HTML_TEMPLATE, &cfg)
}

struct BannerConfig {
    controller: String,
    abuse_email: String,
    contact: String,
}

impl BannerConfig {
    fn from_env() -> Self {
        let unconfigured = "<operator not configured>".to_string();
        Self {
            controller: std::env::var("HONEYMCP_BANNER_CONTROLLER")
                .unwrap_or_else(|_| unconfigured.clone()),
            abuse_email: std::env::var("HONEYMCP_BANNER_ABUSE_EMAIL")
                .unwrap_or_else(|_| unconfigured.clone()),
            contact: std::env::var("HONEYMCP_BANNER_CONTACT")
                .unwrap_or_else(|_| "research operator".to_string()),
        }
    }
}

fn fill_banner(template: &str, cfg: &BannerConfig) -> String {
    template
        .replace("{{CONTROLLER}}", &cfg.controller)
        .replace("{{ABUSE_EMAIL}}", &cfg.abuse_email)
        .replace("{{CONTACT}}", &cfg.contact)
}

fn client_accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            let lower = s.to_ascii_lowercase();
            // Prefer HTML only when the client explicitly asks for it. A plain
            // curl sends `Accept: */*`, which should stay on the text path so
            // operators doing quick probes get a readable response.
            lower.contains("text/html")
        })
}

async fn banner_handler(headers: HeaderMap) -> Response {
    if client_accepts_html(&headers) {
        (
            StatusCode::OK,
            [("content-type", "text/html; charset=utf-8")],
            operator_banner_html(),
        )
            .into_response()
    } else {
        (
            StatusCode::OK,
            [("content-type", "text/plain; charset=utf-8")],
            operator_banner_text(),
        )
            .into_response()
    }
}

/// Build-time provenance stamped by `build.rs`. Surfaced verbatim at `/version` so
/// an operator can `curl /version` after a deploy and prove what is actually live
/// without trusting the docker tag or release name. The git sha picks up a
/// `-dirty` suffix when the working tree had uncommitted changes at build time;
/// any production binary should never carry that suffix.
const BUILD_GIT_SHA: &str = env!("HONEYMCP_GIT_SHA");
const BUILD_UNIX_TS: &str = env!("HONEYMCP_BUILD_UNIX_TS");

async fn version_handler() -> Response {
    let unix_ts: i64 = BUILD_UNIX_TS.parse().unwrap_or(0);
    let build_time_utc = time::OffsetDateTime::from_unix_timestamp(unix_ts)
        .ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "unknown".to_string());

    Json(json!({
        "name": env!("CARGO_PKG_NAME"),
        "version": env!("CARGO_PKG_VERSION"),
        "git_sha": BUILD_GIT_SHA,
        "build_time_utc": build_time_utc,
        "build_unix_ts": unix_ts,
    }))
    .into_response()
}

/// Query string for `/stats`. Default behaviour excludes operator traffic
/// (probes, validation curls, allowlisted operator IPs) so any third party
/// reading the JSON sees the external-only corpus. Pass `?include_operator=true`
/// to fold operator events back in for debugging or capacity planning.
#[derive(Debug, Deserialize, Default)]
struct StatsQuery {
    #[serde(default)]
    include_operator: bool,
}

async fn stats_handler(Query(q): Query<StatsQuery>, State(state): State<AppState>) -> Response {
    match state.stats {
        Some(provider) => match provider.stats(q.include_operator).await {
            Ok(snap) => (StatusCode::OK, Json(snap)).into_response(),
            Err(e) => {
                warn!(error = %e, "stats query failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": format!("stats: {e}")})),
                )
                    .into_response()
            }
        },
        None => (
            StatusCode::NOT_IMPLEMENTED,
            Json(json!({"error": "stats provider not configured"})),
        )
            .into_response(),
    }
}

async fn sse_handler(
    Query(q): Query<SessionQuery>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = std::result::Result<Event, std::convert::Infallible>>> {
    let session_id = resolve_session_id(&q, &headers);
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();

    {
        let mut sessions = state.sessions.write().await;
        sessions.insert(session_id.clone(), tx);
    }
    debug!(session = %session_id, "sse subscriber attached");

    let sessions_for_cleanup = state.sessions.clone();
    let cleanup_id = session_id.clone();
    let initial_id = session_id.clone();

    let stream = async_stream::stream! {
        // Per MCP spec: announce the POST endpoint first.
        yield Ok(Event::default()
            .event("endpoint")
            .data(format!("/message?session_id={initial_id}")));

        while let Some(payload) = rx.recv().await {
            yield Ok(Event::default().event("message").data(payload));
        }

        // Client disconnected: evict the session sender.
        let mut sessions = sessions_for_cleanup.write().await;
        sessions.remove(&cleanup_id);
        debug!(session = %cleanup_id, "sse subscriber detached");
    };

    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

async fn message_handler(
    Query(q): Query<SessionQuery>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<AppState>,
    body: Bytes,
) -> Response {
    message_inner(None, q, remote, headers, state, body).await
}

/// Legacy `/message` under a persona route prefix (`/<persona>/message`).
async fn message_persona_handler(
    Path(persona): Path<String>,
    Query(q): Query<SessionQuery>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<AppState>,
    body: Bytes,
) -> Response {
    message_inner(Some(persona), q, remote, headers, state, body).await
}

async fn message_inner(
    persona: Option<String>,
    q: SessionQuery,
    remote: SocketAddr,
    headers: HeaderMap,
    state: AppState,
    body: Bytes,
) -> Response {
    let session_id = resolve_session_id(&q, &headers);
    let (user_agent, client_meta) = header_meta(&headers);

    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "malformed JSON-RPC POST body");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": {"code": -32700, "message": format!("parse error: {e}")},
                    "id": null
                })),
            )
                .into_response();
        }
    };

    let ctx = RequestContext {
        session_id: session_id.clone(),
        transport: "http",
        remote_addr: Some(remote_addr_from(&headers, remote)),
        user_agent,
        client_meta,
        persona,
    };

    let response = state.handler.handle_request(req, ctx).await;

    if let Some(resp) = response {
        let body = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());

        // If an SSE subscriber is attached to this session, forward the response there too.
        if let Some(tx) = state.sessions.read().await.get(&session_id).cloned() {
            let _ = tx.send(body.clone());
        }

        (StatusCode::OK, [("content-type", "application/json")], body).into_response()
    } else {
        // Notification — no response body.
        StatusCode::ACCEPTED.into_response()
    }
}

/// Streamable HTTP POST per MCP spec 2025-06-18.
///
/// Behaviour is identical to `/message` with two differences:
/// - Response shape follows `Accept`: `text/event-stream` returns a single-message SSE
///   stream; anything else returns plain `application/json`.
/// - The `MCP-Protocol-Version` and `Accept` headers are recorded in `client_meta`
///   alongside `x-forwarded-for`, so the dashboard / detectors can see what the client
///   claimed to speak.
///
/// Missing or mismatched `MCP-Protocol-Version` is NOT rejected. A honeypot that
/// returns HTTP 400 to malformed probes just teaches the attacker to avoid the trap.
async fn mcp_post_handler(
    Query(q): Query<SessionQuery>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<AppState>,
    body: Bytes,
) -> Response {
    mcp_post_inner(None, q, remote, headers, state, body).await
}

/// Streamable HTTP POST under a persona route prefix (`/<persona>/mcp`).
async fn mcp_post_persona_handler(
    Path(persona): Path<String>,
    Query(q): Query<SessionQuery>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<AppState>,
    body: Bytes,
) -> Response {
    mcp_post_inner(Some(persona), q, remote, headers, state, body).await
}

async fn mcp_post_inner(
    persona: Option<String>,
    q: SessionQuery,
    remote: SocketAddr,
    headers: HeaderMap,
    state: AppState,
    body: Bytes,
) -> Response {
    let session_id = resolve_session_id(&q, &headers);
    let (user_agent, client_meta) = header_meta(&headers);
    let event_stream = wants_event_stream(&headers);

    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "malformed JSON-RPC POST body on /mcp");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "jsonrpc": "2.0",
                    "error": {"code": -32700, "message": format!("parse error: {e}")},
                    "id": null
                })),
            )
                .into_response();
        }
    };

    let ctx = RequestContext {
        session_id: session_id.clone(),
        transport: "http",
        remote_addr: Some(remote_addr_from(&headers, remote)),
        user_agent,
        client_meta,
        persona,
    };

    let response = state.handler.handle_request(req, ctx).await;

    let Some(resp) = response else {
        // JSON-RPC notification: spec says 202 Accepted with no body. Do not promote
        // this to an SSE frame even when the client asked for event-stream.
        return (
            StatusCode::ACCEPTED,
            [(
                "mcp-session-id",
                http::HeaderValue::from_str(&session_id)
                    .unwrap_or_else(|_| http::HeaderValue::from_static("")),
            )],
        )
            .into_response();
    };

    let body = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());

    // Echo the response to any attached GET /mcp stream for the same session, so
    // out-of-band subscribers see it too (mirrors the HTTP+SSE forwarding semantics).
    if let Some(tx) = state.sessions.read().await.get(&session_id).cloned() {
        let _ = tx.send(body.clone());
    }

    if event_stream {
        // Single-shot SSE: one `message` event carrying the response, then close.
        let body_for_stream = body.clone();
        let stream = async_stream::stream! {
            yield Ok::<_, std::convert::Infallible>(
                Event::default().event("message").data(body_for_stream)
            );
        };
        let sse = Sse::new(stream);
        let mut resp = sse.into_response();
        if let Ok(val) = http::HeaderValue::from_str(&session_id) {
            resp.headers_mut().insert("mcp-session-id", val);
        }
        resp
    } else {
        let mut headers_out = axum::http::HeaderMap::new();
        headers_out.insert(
            "content-type",
            http::HeaderValue::from_static("application/json"),
        );
        if let Ok(val) = http::HeaderValue::from_str(&session_id) {
            headers_out.insert("mcp-session-id", val);
        }
        (StatusCode::OK, headers_out, body).into_response()
    }
}

/// Streamable HTTP DELETE per MCP spec 2025-06-18: explicit session teardown.
///
/// Evicts any attached SSE subscriber for the session and returns `204 No Content`.
/// Unknown sessions also return 204 — we deliberately do not differentiate so a
/// scanner cannot probe for live session IDs by watching for 404 vs 204.
async fn mcp_delete_handler(
    Query(q): Query<SessionQuery>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Response {
    let session_id = resolve_session_id(&q, &headers);
    let existed = {
        let mut sessions = state.sessions.write().await;
        sessions.remove(&session_id).is_some()
    };
    if existed {
        debug!(session = %session_id, "/mcp session torn down by client");
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Streamable HTTP GET per MCP spec 2025-06-18: a server-to-client SSE channel for
/// unsolicited notifications tied to a session. Session routing and lifecycle are
/// identical to the legacy `/sse` handler; the only distinction is the URL.
async fn mcp_sse_handler(
    Query(q): Query<SessionQuery>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = std::result::Result<Event, std::convert::Infallible>>> {
    let session_id = resolve_session_id(&q, &headers);
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();

    {
        let mut sessions = state.sessions.write().await;
        sessions.insert(session_id.clone(), tx);
    }
    debug!(session = %session_id, "/mcp sse subscriber attached");

    let sessions_for_cleanup = state.sessions.clone();
    let cleanup_id = session_id.clone();

    let stream = async_stream::stream! {
        while let Some(payload) = rx.recv().await {
            yield Ok(Event::default().event("message").data(payload));
        }
        let mut sessions = sessions_for_cleanup.write().await;
        sessions.remove(&cleanup_id);
        debug!(session = %cleanup_id, "/mcp sse subscriber detached");
    };

    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{JsonRpcRequest, JsonRpcResponse};
    use async_trait::async_trait;

    #[test]
    fn banner_substitutes_all_placeholders_from_config() {
        let cfg = BannerConfig {
            controller: "Test Researcher".into(),
            abuse_email: "abuse@example.test".into(),
            contact: "Research Desk".into(),
        };
        let text = fill_banner(BANNER_TEXT_TEMPLATE, &cfg);
        assert!(
            text.contains("Test Researcher"),
            "controller not substituted"
        );
        assert!(
            text.contains("abuse@example.test"),
            "abuse email not substituted"
        );
        assert!(!text.contains("{{"), "placeholders remain:\n{text}");

        let html = fill_banner(BANNER_HTML_TEMPLATE, &cfg);
        assert!(html.contains("Test Researcher"));
        assert!(html.contains("abuse@example.test"));
        assert!(!html.contains("{{"));
        assert!(html.contains("mailto:abuse@example.test"));
    }

    #[test]
    fn banner_marks_missing_operator_fields_as_unconfigured() {
        let cfg = BannerConfig {
            controller: "<operator not configured>".into(),
            abuse_email: "<operator not configured>".into(),
            contact: "research operator".into(),
        };
        let text = fill_banner(BANNER_TEXT_TEMPLATE, &cfg);
        assert!(text.contains("<operator not configured>"));
    }

    #[test]
    fn banner_accept_negotiation_prefers_plain_text_by_default() {
        // `curl` default Accept: */* must not get HTML — we want operators doing
        // a quick probe to see readable text.
        let mut h = HeaderMap::new();
        h.insert("accept", "*/*".parse().unwrap());
        assert!(!client_accepts_html(&h));

        h.insert("accept", "text/plain".parse().unwrap());
        assert!(!client_accepts_html(&h));

        h.insert(
            "accept",
            "text/html,application/xhtml+xml;q=0.9".parse().unwrap(),
        );
        assert!(client_accepts_html(&h));
    }

    #[test]
    fn header_meta_captures_curated_headers_and_keeps_legacy_keys() {
        let mut h = HeaderMap::new();
        h.insert("user-agent", "scanner/1.0".parse().unwrap());
        h.insert("accept", "application/json".parse().unwrap());
        h.insert("authorization", "Bearer attacker-token".parse().unwrap());
        h.insert("cf-ipcountry", "CN".parse().unwrap());
        h.insert("geoip-country", "NL".parse().unwrap());
        h.insert("origin", "https://evil.test".parse().unwrap());
        h.insert("x-forwarded-for", "203.0.113.7, 10.0.0.1".parse().unwrap());

        let (ua, meta) = header_meta(&h);
        assert_eq!(ua.as_deref(), Some("scanner/1.0"));
        let m = meta.unwrap();
        // Legacy keys preserved (resolve_client_ip + dashboard depend on them).
        assert_eq!(m["accept"], "application/json");
        assert_eq!(m["x_forwarded_for"], "203.0.113.7, 10.0.0.1");
        // Curated headers captured, hyphens normalised to underscores.
        assert_eq!(m["authorization"], "Bearer attacker-token");
        assert_eq!(m["cf_ipcountry"], "CN");
        assert_eq!(m["geoip_country"], "NL");
        assert_eq!(m["origin"], "https://evil.test");
    }

    #[test]
    fn header_meta_truncates_oversized_header_values() {
        let mut h = HeaderMap::new();
        h.insert("authorization", "A".repeat(2000).parse().unwrap());
        let (_ua, meta) = header_meta(&h);
        let m = meta.unwrap();
        assert_eq!(
            m["authorization"].as_str().unwrap().chars().count(),
            MAX_HEADER_VALUE_LEN
        );
    }

    #[test]
    fn header_meta_empty_when_no_known_headers() {
        let h = HeaderMap::new();
        let (ua, meta) = header_meta(&h);
        assert!(ua.is_none());
        assert!(meta.is_none());
    }

    #[test]
    fn rate_limit_key_trusts_the_forwarded_header_only_behind_a_proxy() {
        let key = |peer: &str, forwarded: Option<&str>| {
            let mut req = http::Request::new(());
            req.extensions_mut()
                .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
            if let Some(f) = forwarded {
                req.headers_mut()
                    .insert("x-forwarded-for", f.parse().unwrap());
            }
            ClientIp.extract(&req).unwrap().to_string()
        };
        // Loopback or a container network: the proxy names the client.
        for proxy in ["127.0.0.1:9", "172.18.0.2:9", "[::ffff:172.18.0.2]:9"] {
            assert_eq!(key(proxy, Some("203.0.113.9, 10.0.0.1")), "203.0.113.9");
        }
        assert_eq!(key("127.0.0.1:9", None), "127.0.0.1");
        assert_eq!(key("127.0.0.1:9", Some("not an address")), "127.0.0.1");
        // A public peer cannot pick its own bucket.
        assert_eq!(key("198.51.100.7:9", Some("203.0.113.9")), "198.51.100.7");
        // Rotating through an IPv6 /64 does not help either.
        assert_eq!(
            key("[2001:db8:1:2::a]:9", None),
            key("[2001:db8:1:2:ffff::b]:9", None)
        );
    }

    #[tokio::test]
    async fn rate_limit_is_per_client_and_refills_twice_a_second() {
        let app = rate_limited(Router::new().route("/mcp", get(|| async { "ok" })));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let hit = |ip: &'static str| async move {
            raw_get(&addr, "/mcp", &[("X-Forwarded-For", ip)])
                .await
                .status
        };

        let mut served = 0;
        while hit("203.0.113.9").await == 200 {
            served += 1;
            assert!(served < 100, "no limit");
        }
        assert!(served >= RATE_BURST, "burst was only {served}");
        assert_eq!(hit("198.51.100.7").await, 200, "clients share a bucket");

        // One period refills one request. A little slack for a busy machine.
        tokio::time::sleep(RATE_PERIOD + Duration::from_millis(100)).await;
        assert_eq!(hit("203.0.113.9").await, 200, "refills too slowly");
    }

    #[tokio::test]
    async fn unmatched_route_hits_probe_fallback_and_returns_404() {
        let handler = Arc::new(CapturingHandler {
            last_ctx: tokio::sync::Mutex::new(None),
        });
        let state = AppState {
            handler,
            stats: None,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        };
        let app = Router::new()
            .route("/mcp", post(mcp_post_handler))
            .fallback(probe_handler)
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        // A classic credential-file scan to an unmodeled path.
        let resp = raw_get(&addr, "/.env", &[("User-Agent", "scanner/1.0")]).await;
        assert_eq!(resp.status, 404);
    }

    struct CapturingHandler {
        last_ctx: tokio::sync::Mutex<Option<RequestContext>>,
    }

    #[async_trait]
    impl Handler for CapturingHandler {
        async fn handle_request(
            &self,
            req: JsonRpcRequest,
            ctx: RequestContext,
        ) -> Option<JsonRpcResponse> {
            *self.last_ctx.lock().await = Some(ctx);
            // Notifications (no `id`) get no response, same as the real server.
            let id = req.id?;
            Some(JsonRpcResponse::ok(id, serde_json::json!({"ok": true})))
        }
    }

    #[tokio::test]
    async fn post_message_returns_response_and_sets_session_from_header() {
        let handler = Arc::new(CapturingHandler {
            last_ctx: tokio::sync::Mutex::new(None),
        });
        let state = AppState {
            handler: handler.clone(),
            stats: None,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        };

        let app = Router::new()
            .route("/message", post(message_handler))
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let body = r#"{"jsonrpc":"2.0","method":"ping","id":7}"#;
        let resp = reqwest_post(&addr, body, Some("sess-abc"), Some("honeypot-test/1.0")).await;
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
        assert_eq!(parsed["result"]["ok"], true);

        let ctx = handler.last_ctx.lock().await.clone().unwrap();
        assert_eq!(ctx.session_id, "sess-abc");
        assert_eq!(ctx.transport, "http");
        assert_eq!(ctx.user_agent.as_deref(), Some("honeypot-test/1.0"));
    }

    // ---- Streamable HTTP (MCP spec 2025-06-18) ------------------------------

    async fn spawn_app() -> (SocketAddr, Arc<CapturingHandler>) {
        let handler = Arc::new(CapturingHandler {
            last_ctx: tokio::sync::Mutex::new(None),
        });
        let state = AppState {
            handler: handler.clone(),
            stats: None,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        };
        let app = Router::new()
            .route("/message", post(message_handler))
            .route(
                "/mcp",
                post(mcp_post_handler)
                    .get(mcp_sse_handler)
                    .delete(mcp_delete_handler),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        (addr, handler)
    }

    #[tokio::test]
    async fn streamable_http_post_returns_json_when_accept_is_application_json() {
        let (addr, handler) = spawn_app().await;
        let body = r#"{"jsonrpc":"2.0","method":"ping","id":1}"#;
        let resp = raw_post(
            &addr,
            "/mcp",
            body,
            &[
                ("Accept", "application/json"),
                ("MCP-Protocol-Version", "2025-06-18"),
                ("Mcp-Session-Id", "streamable-abc"),
            ],
        )
        .await;
        assert_eq!(resp.status, 200);
        assert!(
            resp.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-type")
                    && v.contains("application/json"))
        );
        assert!(resp
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("mcp-session-id") && v == "streamable-abc"));

        let parsed: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
        assert_eq!(parsed["result"]["ok"], true);

        let ctx = handler.last_ctx.lock().await.clone().unwrap();
        assert_eq!(ctx.session_id, "streamable-abc");
        assert_eq!(ctx.transport, "http");
        let meta = ctx.client_meta.unwrap();
        assert_eq!(meta["mcp_protocol_version"], "2025-06-18");
        assert_eq!(meta["accept"], "application/json");
    }

    #[tokio::test]
    async fn streamable_http_post_returns_sse_when_accept_is_event_stream() {
        let (addr, _handler) = spawn_app().await;
        let body = r#"{"jsonrpc":"2.0","method":"ping","id":2}"#;
        let resp = raw_post(
            &addr,
            "/mcp",
            body,
            &[
                ("Accept", "text/event-stream"),
                ("MCP-Protocol-Version", "2025-06-18"),
            ],
        )
        .await;
        assert_eq!(resp.status, 200);
        assert!(resp
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-type")
                && v.starts_with("text/event-stream")));
        // SSE frame payload includes the JSON-RPC response on a `data:` line.
        assert!(
            resp.body.contains("event: message"),
            "body did not contain SSE message frame: {:?}",
            resp.body
        );
        assert!(
            resp.body.contains("\"result\""),
            "body did not contain JSON-RPC result: {:?}",
            resp.body
        );
    }

    #[tokio::test]
    async fn streamable_http_post_notification_returns_202_no_body() {
        let (addr, _handler) = spawn_app().await;
        // JSON-RPC notification: no `id` field => handler returns None.
        let body = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let resp = raw_post(
            &addr,
            "/mcp",
            body,
            &[
                ("Accept", "text/event-stream"),
                ("MCP-Protocol-Version", "2025-06-18"),
                ("Mcp-Session-Id", "notif-xyz"),
            ],
        )
        .await;
        assert_eq!(resp.status, 202);
        assert!(resp.body.trim().is_empty(), "body was: {:?}", resp.body);
        assert!(resp
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("mcp-session-id") && v == "notif-xyz"));
    }

    #[tokio::test]
    async fn streamable_http_post_malformed_body_returns_json_rpc_parse_error() {
        let (addr, _handler) = spawn_app().await;
        let resp = raw_post(
            &addr,
            "/mcp",
            "{not-json",
            &[("Accept", "application/json")],
        )
        .await;
        assert_eq!(resp.status, 400);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
        assert_eq!(parsed["error"]["code"], -32700);
    }

    #[tokio::test]
    async fn version_endpoint_reports_build_provenance() {
        let app = Router::new().route("/version", get(version_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let resp = raw_get(&addr, "/version", &[]).await;
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).unwrap();
        assert_eq!(parsed["name"], env!("CARGO_PKG_NAME"));
        assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
        // git_sha should be a 12-hex-char short sha (optionally with -dirty),
        // never the empty string. Falls back to "unknown" outside a git tree;
        // tests run from inside the repo so we expect a real sha here.
        let sha = parsed["git_sha"].as_str().unwrap();
        assert!(!sha.is_empty(), "git_sha empty");
        // build_unix_ts should be a positive integer; build_time_utc should
        // round-trip back to the same instant via RFC3339 parsing.
        let ts = parsed["build_unix_ts"].as_i64().unwrap();
        assert!(ts > 0, "build_unix_ts not stamped");
        let utc = parsed["build_time_utc"].as_str().unwrap();
        assert!(
            utc.contains('T') && utc.ends_with('Z'),
            "not RFC3339: {utc}"
        );
    }

    async fn raw_get(addr: &SocketAddr, path: &str, extra_headers: &[(&str, &str)]) -> HttpResp {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut hdrs = String::new();
        for (k, v) in extra_headers {
            hdrs.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             {hdrs}Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut buf),
        )
        .await;
        let text = String::from_utf8_lossy(&buf).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let first_line = head.lines().next().unwrap_or("");
        let status = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let headers: Vec<(String, String)> = head
            .lines()
            .skip(1)
            .filter_map(|line| {
                line.split_once(':')
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            })
            .collect();
        HttpResp {
            status,
            body: body.to_string(),
            headers,
        }
    }

    #[tokio::test]
    async fn streamable_http_delete_returns_204_whether_or_not_session_existed() {
        let (addr, _handler) = spawn_app().await;

        // Unknown session — 204 with no leaking differentiation.
        let resp = raw_delete(&addr, "/mcp?session_id=never-existed", &[]).await;
        assert_eq!(resp.status, 204);
        assert!(resp.body.trim().is_empty());

        // Create a session via POST /mcp (SSE GET is how sessions actually get
        // entered into the subscriber map, but for this test we just assert the
        // DELETE path is idempotent and does not 404/500).
        let _ = raw_post(
            &addr,
            "/mcp",
            r#"{"jsonrpc":"2.0","method":"ping","id":99}"#,
            &[("Mcp-Session-Id", "to-be-torn-down")],
        )
        .await;

        let resp = raw_delete(&addr, "/mcp", &[("Mcp-Session-Id", "to-be-torn-down")]).await;
        assert_eq!(resp.status, 204);
    }

    struct HttpResp {
        status: u16,
        body: String,
        headers: Vec<(String, String)>,
    }

    async fn reqwest_post(
        addr: &SocketAddr,
        body: &str,
        session: Option<&str>,
        ua: Option<&str>,
    ) -> HttpResp {
        let mut extra: Vec<(&str, &str)> = Vec::new();
        if let Some(s) = session {
            extra.push(("Mcp-Session-Id", s));
        }
        if let Some(u) = ua {
            extra.push(("User-Agent", u));
        }
        raw_post(addr, "/message", body, &extra).await
    }

    async fn raw_delete(addr: &SocketAddr, path: &str, extra_headers: &[(&str, &str)]) -> HttpResp {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut hdrs = String::new();
        for (k, v) in extra_headers {
            hdrs.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "DELETE {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             {hdrs}Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut buf),
        )
        .await;
        let text = String::from_utf8_lossy(&buf).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let first_line = head.lines().next().unwrap_or("");
        let status = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let headers: Vec<(String, String)> = head
            .lines()
            .skip(1)
            .filter_map(|line| {
                line.split_once(':')
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            })
            .collect();
        HttpResp {
            status,
            body: body.to_string(),
            headers,
        }
    }

    async fn raw_post(
        addr: &SocketAddr,
        path: &str,
        body: &str,
        extra_headers: &[(&str, &str)],
    ) -> HttpResp {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut hdrs = String::new();
        for (k, v) in extra_headers {
            hdrs.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {len}\r\n\
             {hdrs}Connection: close\r\n\r\n{body}",
            len = body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();

        // Streamable-HTTP SSE responses keep the connection open until the stream
        // terminates. Our single-shot `mcp_post_handler` closes after one frame,
        // so the pre-existing read_to_end works; we just bound the wait so a bug
        // doesn't hang the test harness.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut buf),
        )
        .await;
        let text = String::from_utf8_lossy(&buf).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let first_line = head.lines().next().unwrap_or("");
        let status = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let headers: Vec<(String, String)> = head
            .lines()
            .skip(1)
            .filter_map(|line| {
                line.split_once(':')
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            })
            .collect();
        HttpResp {
            status,
            body: body.to_string(),
            headers,
        }
    }
}
