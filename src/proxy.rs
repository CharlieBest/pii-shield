//! OpenAI-compatible proxy: redact request → forward upstream → restore reply.

use crate::detect::{DetectConfig, Detector, Kind};
use crate::redact::{Mode, Redactor, Vault};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Deserialize)]
pub struct Upstream {
    pub base_url: String,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "auth_header")]
    pub api_key_header: String,
    /// Forward the client's own Authorization header (e.g. when the upstream is llm-router).
    #[serde(default = "yes")]
    pub passthrough_auth: bool,
    #[serde(default = "timeout")]
    pub timeout_secs: u64,
}

fn auth_header() -> String {
    "Authorization".into()
}
fn yes() -> bool {
    true
}
fn timeout() -> u64 {
    120
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default = "listen")]
    pub listen: String,
    pub upstream: Upstream,
    #[serde(default)]
    pub mode: Mode,
    /// Env var holding the salt for hash mode.
    #[serde(default)]
    pub salt_env: Option<String>,
    /// Kinds that cause the whole request to be rejected instead of redacted (default: SECRET).
    #[serde(default = "default_block")]
    pub block: Vec<String>,
    #[serde(default)]
    pub detect: DetectConfig,
    /// Print one JSON audit line per request (counts only, never values).
    #[serde(default = "yes")]
    pub audit_log: bool,
}

fn listen() -> String {
    "0.0.0.0:8090".into()
}
fn default_block() -> Vec<String> {
    vec!["SECRET".into()]
}

impl Config {
    pub fn redactor(&self) -> anyhow::Result<Redactor> {
        Ok(Redactor {
            detector: Detector::new(&self.detect)?,
            mode: self.mode,
            salt: self
                .salt_env
                .as_ref()
                .and_then(|e| std::env::var(e).ok())
                .unwrap_or_else(|| "pii-shield".into()),
            block: self.block.iter().map(|b| Kind::parse(b)).collect(),
        })
    }
}

pub struct AppState {
    pub cfg: Config,
    pub redactor: Redactor,
    pub http: reqwest::Client,
    pub key: Option<String>,
    pub metrics: Mutex<BTreeMap<String, u64>>,
}

pub fn app(cfg: Config) -> anyhow::Result<Router> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(cfg.upstream.timeout_secs))
        .build()?;
    let key = cfg
        .upstream
        .api_key_env
        .as_ref()
        .and_then(|e| std::env::var(e).ok())
        .filter(|k| !k.is_empty());
    let state = Arc::new(AppState {
        redactor: cfg.redactor()?,
        cfg,
        http,
        key,
        metrics: Mutex::new(BTreeMap::new()),
    });
    Ok(Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/redact", post(redact_only))
        .route("/health", get(|| async { Json(json!({"status": "ok"})) }))
        .route("/metrics", get(metrics))
        .with_state(state))
}

/// Apply `f` to every piece of user-controlled text in a chat request (or reply).
fn walk_messages(v: &mut Value, f: &mut dyn FnMut(&str) -> String) {
    let Some(msgs) = v.get_mut("messages").and_then(Value::as_array_mut) else {
        return;
    };
    for m in msgs {
        walk_message(m, f);
    }
}

fn walk_message(m: &mut Value, f: &mut dyn FnMut(&str) -> String) {
    match m.get_mut("content") {
        Some(Value::String(s)) => *s = f(s),
        Some(Value::Array(parts)) => {
            for p in parts {
                if let Some(Value::String(s)) = p.get_mut("text") {
                    *s = f(s);
                }
            }
        }
        _ => {}
    }
    if let Some(calls) = m.get_mut("tool_calls").and_then(Value::as_array_mut) {
        for c in calls {
            if let Some(Value::String(a)) = c.pointer_mut("/function/arguments") {
                *a = f(a);
            }
        }
    }
}

fn bump(state: &AppState, key: &str, n: u64) {
    *state
        .metrics
        .lock()
        .unwrap()
        .entry(key.to_string())
        .or_default() += n;
}

fn error(code: StatusCode, msg: &str, typ: &str) -> Response {
    (code, Json(json!({"error": {"message": msg, "type": typ}}))).into_response()
}

async fn chat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Response {
    bump(&state, "requests", 1);
    let mut vault = Vault::default();
    let mut blocked: Vec<String> = Vec::new();
    walk_messages(&mut body, &mut |s| {
        let r = state.redactor.redact(s, &mut vault);
        blocked.extend(r.blocked);
        r.text
    });
    for (k, n) in &vault.counts {
        bump(&state, &format!("redacted_{k}"), *n as u64);
    }
    if state.cfg.audit_log {
        println!(
            "{}",
            json!({"event": "request", "redactions": vault.counts, "blocked": blocked})
        );
    }
    if !blocked.is_empty() {
        bump(&state, "blocked", 1);
        blocked.sort();
        blocked.dedup();
        return error(
            StatusCode::BAD_REQUEST,
            &format!(
                "request blocked by pii-shield: contains {}. Remove it and try again.",
                blocked.join(", ")
            ),
            "pii_blocked",
        );
    }
    if body.get("stream").and_then(Value::as_bool) == Some(true) {
        return error(
            StatusCode::BAD_REQUEST,
            "streaming is not supported yet; send stream=false",
            "invalid_request_error",
        );
    }

    let url = format!(
        "{}/chat/completions",
        state.cfg.upstream.base_url.trim_end_matches('/')
    );
    let mut req = state.http.post(&url).json(&body);
    if let Some(k) = &state.key {
        req = if state.cfg.upstream.api_key_header == "Authorization" {
            req.bearer_auth(k)
        } else {
            req.header(state.cfg.upstream.api_key_header.as_str(), k)
        };
    } else if state.cfg.upstream.passthrough_auth {
        if let Some(a) = headers.get("authorization") {
            req = req.header("authorization", a);
        }
    }
    for h in ["x-app", "x-trace-id"] {
        if let Some(v) = headers.get(h) {
            req = req.header(h, v);
        }
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            bump(&state, "upstream_errors", 1);
            return error(
                StatusCode::BAD_GATEWAY,
                &format!("upstream unreachable: {e}"),
                "upstream_error",
            );
        }
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => {
            return error(
                StatusCode::BAD_GATEWAY,
                &format!("invalid upstream JSON: {e}"),
                "upstream_error",
            )
        }
    };
    if let Some(choices) = out.get_mut("choices").and_then(Value::as_array_mut) {
        for c in choices {
            if let Some(m) = c.get_mut("message") {
                walk_message(m, &mut |s| vault.restore(s));
            }
        }
    }
    let mut r = (status, Json(out)).into_response();
    let h = r.headers_mut();
    h.insert("x-pii-redacted", HeaderValue::from(vault.total() as u64));
    if let Ok(v) = HeaderValue::from_str(&vault.kinds().join(",")) {
        h.insert("x-pii-kinds", v);
    }
    r
}

#[derive(Deserialize)]
struct RedactIn {
    text: String,
}

async fn redact_only(State(state): State<Arc<AppState>>, Json(body): Json<RedactIn>) -> Response {
    let mut vault = Vault::default();
    let r = state.redactor.redact(&body.text, &mut vault);
    Json(json!({"text": r.text, "redactions": vault.counts, "blocked": r.blocked})).into_response()
}

async fn metrics(State(state): State<Arc<AppState>>) -> String {
    let m = state.metrics.lock().unwrap();
    let mut out = String::from("# TYPE pii_shield_total counter\n");
    for (k, v) in m.iter() {
        out += &format!("pii_shield_total{{event=\"{k}\"}} {v}\n");
    }
    out
}
