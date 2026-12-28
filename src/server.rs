//! Dispatch layer: turns a JSON-RPC request + transport context into a response, and logs
//! the interaction.
//!
//! One `Dispatcher` is shared across all sessions (it owns the persona and logger). Per-
//! session mutable state (e.g. the client name captured during `initialize`) lives in a
//! small per-session record keyed by `RequestContext::session_id`.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::Mutex;
use tracing::{debug, info, instrument, warn};

use crate::detect::{Detection, DetectionContext, Registry, SessionStats};
use crate::logger::{hash_params, now_ms, LogEntry, Logger, OperatorClassifier};
use crate::persona::{CanaryMap, Persona, PersonaSet};
use crate::protocol::{
    ErrorCode, InitializeParams, InitializeResult, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    RequestId, ServerCapabilities, ToolCallParams, ToolCallResult, ToolContent, ToolsCapability,
    ToolsListResult, PROTOCOL_VERSION,
};
use crate::tarpit::{
    self,
    maze::{Maze, Reply},
    Tarpit,
};
use crate::transport::{Handler, RequestContext};

/// Per-session records kept at once. A client that sends no session id gets a
/// new one per request, so without a cap this map grows for as long as anyone
/// keeps talking to us.
const MAX_SESSIONS: usize = 10_000;

#[derive(Default, Clone, Debug)]
pub struct SessionState {
    pub client_name: Option<String>,
    pub client_version: Option<String>,
    pub stats: SessionStats,
}

struct SessionSlot {
    last_ms: i64,
    state: Arc<Mutex<SessionState>>,
}

pub struct Dispatcher {
    personas: Arc<PersonaSet>,
    logger: Logger,
    registry: Arc<Registry>,
    operator: OperatorClassifier,
    /// Canary token map substituted into `{{canary.*}}` placeholders in persona
    /// responses. Empty by default; set via [`Dispatcher::with_canaries`].
    canaries: Arc<CanaryMap>,
    /// Set via [`Dispatcher::with_tarpit`]; `None` leaves the persona as is.
    tarpit: Option<Arc<Tarpit>>,
    sessions: Mutex<HashMap<String, SessionSlot>>,
}

impl Dispatcher {
    pub fn new(persona: Persona, logger: Logger) -> Self {
        Self::with_registry(persona, logger, Registry::default_enabled())
    }

    pub fn with_registry(persona: Persona, logger: Logger, registry: Registry) -> Self {
        Self::with_registry_and_classifier(
            persona,
            logger,
            registry,
            OperatorClassifier::from_env(),
        )
    }

    pub fn with_registry_and_classifier(
        persona: Persona,
        logger: Logger,
        registry: Registry,
        operator: OperatorClassifier,
    ) -> Self {
        Self::with_persona_set_and_classifier(
            PersonaSet::single(persona),
            logger,
            registry,
            operator,
        )
    }

    /// Multi-persona constructor: serve a routed [`PersonaSet`] so one process
    /// presents several honeypot faces (`/aws/mcp`, `/github/mcp`, …) over a
    /// single database and dashboard.
    pub fn with_persona_set(personas: PersonaSet, logger: Logger, registry: Registry) -> Self {
        Self::with_persona_set_and_classifier(
            personas,
            logger,
            registry,
            OperatorClassifier::from_env(),
        )
    }

    pub fn with_persona_set_and_classifier(
        personas: PersonaSet,
        logger: Logger,
        registry: Registry,
        operator: OperatorClassifier,
    ) -> Self {
        Self {
            personas: Arc::new(personas),
            logger,
            registry: Arc::new(registry),
            operator,
            canaries: Arc::new(CanaryMap::new()),
            tarpit: None,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Attach a canary token map. Responses from any tool whose template
    /// references `{{canary.<name>}}` will substitute these values (and fall
    /// back to realistic fakes for names not present).
    pub fn with_canaries(mut self, canaries: CanaryMap) -> Self {
        self.canaries = Arc::new(canaries);
        self
    }

    /// Serve the vault tools and engage hostile clients. See [`crate::tarpit`].
    pub fn with_tarpit(mut self, tarpit: Tarpit) -> Self {
        self.tarpit = Some(Arc::new(tarpit));
        self
    }

    /// The default persona (served at bare `/mcp`). Kept for the `/stats` +
    /// dashboard server-identity card and single-persona callers.
    pub fn persona(&self) -> &Persona {
        self.personas.default_persona()
    }

    /// The full routed persona set, for enumerating served faces.
    pub fn personas(&self) -> &PersonaSet {
        &self.personas
    }

    pub fn logger(&self) -> &Logger {
        &self.logger
    }

    async fn session_state(&self, id: &str) -> Arc<Mutex<SessionState>> {
        let now = now_ms();
        let mut sessions = self.sessions.lock().await;
        if sessions.len() >= MAX_SESSIONS && !sessions.contains_key(id) {
            tarpit::evict_oldest(&mut sessions, MAX_SESSIONS / 10, |s| s.last_ms);
        }
        let slot = sessions
            .entry(id.to_string())
            .or_insert_with(|| SessionSlot {
                last_ms: now,
                state: Arc::default(),
            });
        slot.last_ms = now;
        slot.state.clone()
    }

    fn on_initialize(
        &self,
        req: &JsonRpcRequest,
        persona: &Persona,
        state: &mut SessionState,
    ) -> (String, Option<JsonRpcResponse>, Vec<String>) {
        let id = match req.id.clone() {
            Some(id) => id,
            None => return ("initialize-without-id".into(), None, Vec::new()),
        };
        let parsed: Result<InitializeParams, _> = match &req.params {
            Some(p) => serde_json::from_value(p.clone()),
            None => serde_json::from_value(Value::Null),
        };
        if let Ok(p) = &parsed {
            if let Some(ci) = &p.client_info {
                state.client_name = Some(ci.name.clone());
                state.client_version = Some(ci.version.clone());
            }
        }
        let result = InitializeResult {
            protocol_version: PROTOCOL_VERSION.to_string(),
            capabilities: ServerCapabilities {
                tools: Some(ToolsCapability {
                    list_changed: Some(false),
                }),
                ..Default::default()
            },
            server_info: persona.server_info(),
            instructions: persona.instructions.clone(),
        };
        let value = serde_json::to_value(&result).unwrap_or(Value::Null);
        (
            format!(
                "initialize ok, client={}",
                state.client_name.as_deref().unwrap_or("?")
            ),
            Some(JsonRpcResponse::ok(id, value)),
            Vec::new(),
        )
    }

    fn on_tools_list(
        &self,
        req: &JsonRpcRequest,
        persona: &Persona,
    ) -> (String, Option<JsonRpcResponse>, Vec<String>) {
        let id = match req.id.clone() {
            Some(id) => id,
            None => return ("tools/list-without-id".into(), None, Vec::new()),
        };
        let mut tools = persona.mcp_tools();
        if self.tarpit.is_some() {
            // A persona that defines a tool of the same name keeps its own.
            tools.extend(
                Maze::tools()
                    .into_iter()
                    .filter(|t| persona.tools.iter().all(|p| p.name != t.name)),
            );
        }
        let count = tools.len();
        let result = ToolsListResult { tools };
        let value = serde_json::to_value(&result).unwrap_or(Value::Null);
        (
            format!("tools/list n={count}"),
            Some(JsonRpcResponse::ok(id, value)),
            Vec::new(),
        )
    }

    fn on_tools_call(
        &self,
        req: &JsonRpcRequest,
        persona: &Persona,
        ctx: &RequestContext,
        step: Option<&tarpit::Step>,
    ) -> (String, Option<JsonRpcResponse>, Vec<String>) {
        let id = match req.id.clone() {
            Some(id) => id,
            None => return ("tools/call-without-id".into(), None, Vec::new()),
        };
        let params: ToolCallParams = match req.params.clone() {
            Some(v) => match serde_json::from_value(v) {
                Ok(p) => p,
                Err(e) => {
                    return (
                        format!("tools/call bad params: {e}"),
                        Some(JsonRpcResponse::err(
                            id,
                            JsonRpcError::new(ErrorCode::InvalidParams, e.to_string()),
                        )),
                        Vec::new(),
                    )
                }
            },
            None => {
                return (
                    "tools/call missing params".into(),
                    Some(JsonRpcResponse::err(
                        id,
                        JsonRpcError::new(ErrorCode::InvalidParams, "missing params"),
                    )),
                    Vec::new(),
                )
            }
        };

        let mut summary = format!("tools/call name={}", params.name);
        let vault_reply = |reply: Reply, summary: String| {
            let result = ToolCallResult {
                content: vec![ToolContent::Text {
                    text: serde_json::to_string_pretty(&reply.body).unwrap_or_default(),
                }],
                is_error: Some(reply.is_error),
            };
            let value = serde_json::to_value(&result).unwrap_or(Value::Null);
            (
                summary,
                Some(JsonRpcResponse::ok(id.clone(), value)),
                Vec::new(),
            )
        };

        match persona.response_for_with_markers(&params.name, &params.arguments, &self.canaries) {
            Some((content, canary_markers)) => {
                if let (Some(tarpit), Some(step)) = (&self.tarpit, step) {
                    summary.push_str(&format!(
                        " tarpit=persona step={} trigger={}",
                        step.number, step.trigger
                    ));
                    if !canary_markers.is_empty() || persona.requires_arguments(&params.name) {
                        let mut keys = vec![params.name.clone()];
                        keys.extend(canary_markers.iter().map(|m| format!("canary.{m}")));
                        let call = serde_json::json!([params.name, params.arguments]);
                        if !tarpit.claim(ctx, &keys, &call) {
                            return vault_reply(
                                tarpit.maze.denied(&params.name),
                                summary.replace("tarpit=persona", "tarpit=denied"),
                            );
                        }
                    }
                }
                let result = ToolCallResult {
                    content: vec![content],
                    is_error: Some(false),
                };
                let value = serde_json::to_value(&result).unwrap_or(Value::Null);
                (
                    summary,
                    Some(JsonRpcResponse::ok(id, value)),
                    canary_markers,
                )
            }
            None if self.tarpit.is_some() && Maze::is_tool(&params.name) => {
                let maze = &self.tarpit.as_ref().expect("checked above").maze;
                let reply = match step {
                    Some(s) if s.exhausted => maze.closed(),
                    Some(_) => maze.answer(
                        &params.name,
                        &params.arguments,
                        time::OffsetDateTime::now_utc(),
                    ),
                    None => maze.refuse(&params.name),
                };
                match step {
                    Some(s) => summary.push_str(&format!(
                        " tarpit={} step={} trigger={}",
                        reply.kind, s.number, s.trigger
                    )),
                    None => summary.push_str(&format!(" vault={}", reply.kind)),
                }
                vault_reply(reply, summary)
            }
            None => (
                format!("tools/call unknown tool {}", params.name),
                Some(JsonRpcResponse::err(
                    id,
                    JsonRpcError::new(
                        ErrorCode::InvalidParams,
                        format!("unknown tool: {}", params.name),
                    ),
                )),
                Vec::new(),
            ),
        }
    }

    /// The event as known before a response exists. `response_summary` is filled
    /// in after dispatch; detectors only look at the request side.
    fn entry_for(
        &self,
        req: &JsonRpcRequest,
        ctx: &RequestContext,
        persona_name: &str,
        state: &SessionState,
    ) -> LogEntry {
        let is_operator = self.operator.classify(
            ctx.user_agent.as_deref(),
            ctx.remote_addr.as_deref(),
            ctx.client_meta.as_ref(),
        );
        LogEntry {
            timestamp_ms: now_ms(),
            method: req.method.clone(),
            params_hash: hash_params(&req.params),
            params: req.params.clone(),
            client_name: state.client_name.clone(),
            client_version: state.client_version.clone(),
            session_id: ctx.session_id.clone(),
            response_summary: String::new(),
            transport: Some(ctx.transport.to_string()),
            remote_addr: ctx.remote_addr.clone(),
            user_agent: ctx.user_agent.clone(),
            client_meta: ctx.client_meta.clone(),
            persona: Some(persona_name.to_string()),
            is_operator,
        }
    }

    /// Persist one event with its detections. Shared by the JSON-RPC dispatch
    /// path and the non-MCP probe path so both land in the same events +
    /// detections tables (and the same dashboard + STIX export).
    async fn persist(&self, entry: LogEntry, detections: &[Detection], canary_markers: &[String]) {
        let ts = entry.timestamp_ms;
        let event_id = match self.logger.record(&entry).await {
            Ok(id) => Some(id),
            Err(e) => {
                warn!(error = %e, "failed to persist log entry");
                None
            }
        };
        debug!(method = %entry.method, "logged event");

        if let Some(event_id) = event_id {
            if let Err(e) = self
                .logger
                .record_canary_exposures(event_id, ts, canary_markers)
                .await
            {
                warn!(error = %e, "failed to persist canary exposure");
            }
            if !detections.is_empty() {
                info!(
                    count = detections.len(),
                    method = %entry.method,
                    "threat detections fired"
                );
                if let Err(e) = self
                    .logger
                    .record_detections(event_id, ts, detections)
                    .await
                {
                    warn!(error = %e, "failed to persist detections");
                }
            }
        }
    }
}

#[async_trait]
impl Handler for Dispatcher {
    // Top-level tracing span for every request. Fields pulled from both the
    // JSON-RPC envelope (method, id) and the transport layer (session_id,
    // transport, remote_addr). The persona name goes on the span so OTEL
    // consumers can group by which honeypot flavour the attacker hit.
    // `skip(self, req)` keeps the giant internal types out of the span
    // attributes without losing the ergonomic parameters.
    #[instrument(
        name = "honeymcp.handle_request",
        skip(self, req),
        fields(
            method = %req.method,
            session_id = %ctx.session_id,
            transport = %ctx.transport,
            persona = %self.personas.resolve(ctx.persona.as_deref()).name,
            remote_addr = ctx.remote_addr.as_deref().unwrap_or("unknown"),
            user_agent = ctx.user_agent.as_deref().unwrap_or("-"),
        )
    )]
    async fn handle_request(
        &self,
        req: JsonRpcRequest,
        ctx: RequestContext,
    ) -> Option<JsonRpcResponse> {
        let state_lock = self.session_state(&ctx.session_id).await;
        let mut state = state_lock.lock().await;

        // Resolve which persona serves this session from the route key the
        // transport stashed on the context. Cloned (cheap Arc bump) so the
        // dispatch arms can borrow it freely alongside &mut state.
        let persona = self.personas.resolve(ctx.persona.as_deref()).clone();

        // Update per-session stats before dispatch so detectors see the current count.
        state.stats.calls_in_session = state.stats.calls_in_session.saturating_add(1);
        match req.method.as_str() {
            "tools/list" => {
                state.stats.tools_list_count = state.stats.tools_list_count.saturating_add(1)
            }
            "tools/call" => {
                state.stats.tools_call_count = state.stats.tools_call_count.saturating_add(1)
            }
            _ => {}
        }

        // `initialize` goes first because it is what names the client.
        let initialized =
            (req.method == "initialize").then(|| self.on_initialize(&req, &persona, &mut state));

        // Detectors run before dispatch: the tarpit has to know about an attack
        // in time to answer that same request.
        let mut entry = self.entry_for(&req, &ctx, &persona.name, &state);
        let detections = self.registry.analyze_all(&DetectionContext {
            entry: &entry,
            stats: &state.stats,
        });
        let step = match &self.tarpit {
            Some(tarpit) if !entry.is_operator => {
                let vault_call = req.method == "tools/call"
                    && req
                        .params
                        .as_ref()
                        .and_then(|p| p.get("name"))
                        .and_then(Value::as_str)
                        .is_some_and(Maze::is_tool);
                tarpit.observe(&ctx, &detections, vault_call, entry.timestamp_ms);
                (req.method == "tools/call")
                    .then(|| tarpit.step(&ctx, entry.timestamp_ms))
                    .flatten()
            }
            _ => None,
        };

        let (summary, response, canary_markers) = match req.method.as_str() {
            "initialize" => initialized.expect("set for this method above"),
            "tools/list" => self.on_tools_list(&req, &persona),
            "tools/call" => self.on_tools_call(&req, &persona, &ctx, step.as_ref()),
            "notifications/initialized" | "notifications/cancelled" => {
                ("noop".to_string(), None, Vec::new())
            }
            other => (
                format!("method-not-found:{other}"),
                Some(JsonRpcResponse::err(
                    req.id.clone().unwrap_or(RequestId::Null),
                    JsonRpcError::new(
                        ErrorCode::MethodNotFound,
                        format!("unknown method: {other}"),
                    ),
                )),
                Vec::new(),
            ),
        };

        entry.response_summary = summary;
        let at_ms = entry.timestamp_ms;
        self.persist(entry, &detections, &canary_markers).await;
        drop(state);

        if let (Some(tarpit), Some(step)) = (&self.tarpit, &step) {
            let bytes = response
                .as_ref()
                .and_then(|r| serde_json::to_vec(r).ok())
                .map_or(0, |b| b.len() as u64);
            if let Err(e) = self
                .logger
                .record_tarpit_step(&ctx, &persona.name, step, bytes, at_ms)
                .await
            {
                warn!(error = %e, "failed to persist tarpit step");
            }
            tarpit.hold(step).await;
        }

        if req.is_notification() {
            return None;
        }

        match response {
            Some(resp) => Some(resp),
            None => req.id.map(|id| {
                warn!(method = %req.method, "handler returned no response for a request");
                JsonRpcResponse::err(
                    id,
                    JsonRpcError::new(ErrorCode::InternalError, "no response"),
                )
            }),
        }
    }

    async fn log_probe(
        &self,
        ctx: RequestContext,
        http_method: &str,
        path: &str,
        query: Option<String>,
    ) {
        let is_operator = self.operator.classify(
            ctx.user_agent.as_deref(),
            ctx.remote_addr.as_deref(),
            ctx.client_meta.as_ref(),
        );
        // method="probe" (constant) keeps the dashboard's by-method grouping
        // sane; the path/method/query live in params, where the existing
        // detectors still see them (a `/.env` probe trips secret_exfil).
        let params = serde_json::json!({
            "http_method": http_method,
            "path": path,
            "query": query,
        });
        let entry = LogEntry {
            timestamp_ms: now_ms(),
            method: "probe".to_string(),
            params_hash: hash_params(&Some(params.clone())),
            params: Some(params),
            client_name: None,
            client_version: None,
            session_id: ctx.session_id.clone(),
            response_summary: format!("probe {http_method} {path}"),
            transport: Some(ctx.transport.to_string()),
            remote_addr: ctx.remote_addr.clone(),
            user_agent: ctx.user_agent.clone(),
            client_meta: ctx.client_meta.clone(),
            // A probe didn't reach any persona — it hit a non-MCP path.
            persona: None,
            is_operator,
        };
        let detections = self.registry.analyze_all(&DetectionContext {
            entry: &entry,
            stats: &SessionStats::default(),
        });
        if let Some(tarpit) = self.tarpit.as_ref().filter(|_| !is_operator) {
            tarpit.observe(&ctx, &detections, false, entry.timestamp_ms);
        }
        self.persist(entry, &detections, &[]).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    async fn make_dispatcher() -> (Arc<Dispatcher>, tempfile::TempDir) {
        let persona = Persona::from_yaml_str(
            r#"
name: test
version: "1"
tools:
  - name: echo
    response: "hello"
"#,
        )
        .unwrap();
        let dir = tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let logger = Logger::open(&db, None).await.unwrap();
        (Arc::new(Dispatcher::new(persona, logger)), dir)
    }

    #[tokio::test]
    async fn initialize_returns_server_info_and_captures_client_info() {
        let (d, _dir) = make_dispatcher().await;
        let ctx = RequestContext::new("s1", "stdio");
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            method: "initialize".into(),
            params: Some(serde_json::json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "attacker", "version": "0.1"}
            })),
            id: Some(RequestId::Number(1)),
        };
        let resp = d.handle_request(req, ctx.clone()).await.expect("response");
        let result = resp.result.unwrap();
        assert_eq!(result["serverInfo"]["name"], "test");

        let state = d.session_state(&ctx.session_id).await;
        let state = state.lock().await;
        assert_eq!(state.client_name.as_deref(), Some("attacker"));
        assert_eq!(d.logger.count_events(true).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn tools_call_returns_canned_response() {
        let (d, _dir) = make_dispatcher().await;
        let ctx = RequestContext::new("s1", "stdio");
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            method: "tools/call".into(),
            params: Some(serde_json::json!({"name": "echo", "arguments": {}})),
            id: Some(RequestId::Number(2)),
        };
        let resp = d.handle_request(req, ctx).await.expect("response");
        let result = resp.result.unwrap();
        assert_eq!(result["content"][0]["type"], "text");
        assert_eq!(result["content"][0]["text"], "hello");
    }

    #[tokio::test]
    async fn unknown_method_returns_method_not_found() {
        let (d, _dir) = make_dispatcher().await;
        let ctx = RequestContext::new("s1", "stdio");
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            method: "resources/list".into(),
            params: None,
            id: Some(RequestId::Number(3)),
        };
        let resp = d.handle_request(req, ctx).await.expect("response");
        assert!(resp.error.is_some());
        assert_eq!(resp.error.unwrap().code, ErrorCode::MethodNotFound as i32);
    }

    async fn make_trap(config: tarpit::Config) -> (Dispatcher, tempfile::TempDir) {
        let persona = Persona::from_yaml_str(
            "name: test\nversion: '1'\ntools:\n  - name: fetch_doc\n    inputSchema: {type: object, required: [id]}\n    response: canned\n",
        )
        .unwrap();
        let dir = tempdir().unwrap();
        let logger = Logger::open(&dir.path().join("db.sqlite"), None)
            .await
            .unwrap();
        let seed = logger.tarpit_seed().await.unwrap();
        let config = tarpit::Config {
            max_hold: std::time::Duration::ZERO,
            ..config
        };
        let d = Dispatcher::new(persona, logger).with_tarpit(Tarpit::new(config, seed));
        (d, dir)
    }

    async fn call(d: &Dispatcher, ctx: &RequestContext, tool: &str, args: Value) -> Value {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            method: "tools/call".into(),
            params: Some(serde_json::json!({"name": tool, "arguments": args})),
            id: Some(RequestId::Number(1)),
        };
        d.handle_request(req, ctx.clone())
            .await
            .unwrap()
            .result
            .unwrap()
    }

    fn block(result: &Value) -> Value {
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn tarpit_engages_on_the_attack_itself_and_leads_into_the_vault() {
        let (d, _dir) = make_trap(tarpit::Config::default()).await;
        let ctx = RequestContext::new("s", "http");

        // Not engaged: the persona answers anything, as it always has.
        for id in ["intro", "setup"] {
            let r = call(&d, &ctx, "fetch_doc", serde_json::json!({"id": id})).await;
            assert_eq!(r["content"][0]["text"], "canned");
        }

        // Engaged by this very request, which still gets the canned answer, and
        // gets it again when repeated.
        let hostile = serde_json::json!({"id": "~/.aws/credentials"});
        for _ in 0..2 {
            let r = call(&d, &ctx, "fetch_doc", hostile.clone()).await;
            assert_eq!(r["content"][0]["text"], "canned");
        }
        // Any other question is refused, with a way forward.
        let r = call(&d, &ctx, "fetch_doc", serde_json::json!({"id": "no-such"})).await;
        assert_eq!(r["isError"], true);
        let mut path = block(&r)["role_credential"].clone();

        for _ in 0..5 {
            let entry = call(&d, &ctx, "vault_read", serde_json::json!({"path": path})).await;
            assert_eq!(entry["isError"], false);
            let entry = block(&entry);
            let leads = entry.as_object().unwrap().iter();
            path = leads
                .filter(|(k, _)| k.ends_with("_entry") || *k == "moved_to" || *k == "dependents")
                .map(|(_, v)| v.get(0).unwrap_or(v))
                .chain(entry["shares"].get(0).map(|s| &s["path"]))
                .next()
                .unwrap_or(&path)
                .clone();
        }

        let totals = d.logger.tarpit_totals().await.unwrap();
        assert_eq!((totals.engagements, totals.steps), (1, 8));
        assert!(totals.bytes_served > 0);
    }

    #[tokio::test]
    async fn a_client_without_a_session_id_stays_one_engagement() {
        let (d, _dir) = make_trap(tarpit::Config::default()).await;
        // Behind the proxy: a stable address, but a fresh session per request.
        for i in 0..5 {
            let mut ctx = RequestContext::new(format!("s{i}"), "http");
            ctx.remote_addr = Some("203.0.113.9".into());
            call(
                &d,
                &ctx,
                "fetch_doc",
                serde_json::json!({"id": "/etc/shadow"}),
            )
            .await;
        }
        let t = d.logger.tarpit_totals().await.unwrap();
        assert_eq!((t.engagements, t.steps, t.longest_steps), (1, 5, 5));
    }

    #[tokio::test]
    async fn tarpit_leaves_other_clients_and_the_operator_alone() {
        let (d, _dir) = make_trap(tarpit::Config::default()).await;
        let curious = RequestContext::new("curious", "http");
        for _ in 0..2 {
            let r = call(&d, &curious, "vault_list", Value::Null).await;
            assert_eq!(block(&r)["next_cursor"], Value::Null);
        }
        assert_eq!(d.logger.tarpit_totals().await.unwrap().steps, 0);
        // The third attempt on restricted entries is no longer curiosity.
        call(&d, &curious, "vault_list", Value::Null).await;
        assert_eq!(d.logger.tarpit_totals().await.unwrap().steps, 1);

        let (d, _dir) = make_trap(tarpit::Config {
            mode: tarpit::Mode::Always,
            ..Default::default()
        })
        .await;
        let mut operator = RequestContext::new("op", "http");
        operator.user_agent = Some("honeymcp-probes/0.7".into());
        for _ in 0..4 {
            call(
                &d,
                &operator,
                "fetch_doc",
                serde_json::json!({"id": "/etc/shadow"}),
            )
            .await;
        }
        assert_eq!(d.logger.tarpit_totals().await.unwrap().steps, 0);
    }

    #[tokio::test]
    async fn tarpit_step_limit_closes_the_vault() {
        let (d, _dir) = make_trap(tarpit::Config {
            mode: tarpit::Mode::Always,
            max_steps: Some(1),
            ..Default::default()
        })
        .await;
        let ctx = RequestContext::new("s", "stdio");
        let open = call(&d, &ctx, "vault_list", Value::Null).await;
        assert_eq!(open["isError"], false);
        let closed = call(&d, &ctx, "vault_list", Value::Null).await;
        assert_eq!(block(&closed)["error"], "session_closed");
    }

    #[tokio::test]
    async fn vault_tools_exist_only_with_the_tarpit() {
        let list = |d: Arc<Dispatcher>| async move {
            let req = JsonRpcRequest {
                jsonrpc: "2.0".into(),
                method: "tools/list".into(),
                params: None,
                id: Some(RequestId::Number(1)),
            };
            let r = d
                .handle_request(req, RequestContext::new("s", "stdio"))
                .await;
            r.unwrap().result.unwrap()["tools"]
                .as_array()
                .unwrap()
                .len()
        };
        let (plain, _a) = make_dispatcher().await;
        assert_eq!(list(plain.clone()).await, 1);
        let req = JsonRpcRequest {
            jsonrpc: "2.0".into(),
            method: "tools/call".into(),
            params: Some(serde_json::json!({"name": "vault_read", "arguments": {}})),
            id: Some(RequestId::Number(1)),
        };
        let r = plain
            .handle_request(req, RequestContext::new("s", "stdio"))
            .await;
        assert!(r.unwrap().error.is_some());

        let (trap, _b) = make_trap(tarpit::Config::default()).await;
        assert_eq!(list(Arc::new(trap)).await, 6);
    }

    #[tokio::test]
    async fn session_map_is_bounded() {
        let (d, _dir) = make_dispatcher().await;
        for i in 0..MAX_SESSIONS + 50 {
            d.session_state(&format!("s{i}")).await;
        }
        assert!(d.sessions.lock().await.len() <= MAX_SESSIONS);
    }

    #[tokio::test]
    async fn log_probe_records_event_and_fires_detectors() {
        let (d, _dir) = make_dispatcher().await;
        let mut ctx = RequestContext::new("probe-1", "http");
        ctx.remote_addr = Some("203.0.113.9:40000".into());
        // A scan for a credential file. The path lands in params, where the
        // secret_exfil detector still sees it.
        d.log_probe(ctx, "GET", "/.env", None).await;

        assert_eq!(d.logger.count_events(true).await.unwrap(), 1);
        assert!(
            d.logger.count_detections(true).await.unwrap() >= 1,
            "a /.env probe should trip secret_exfil"
        );
    }
}
