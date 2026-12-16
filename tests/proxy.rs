//! End to end: a fake upstream LLM records exactly what it receives, so we can prove no PII left.

use axum::routing::post;
use axum::{Json, Router};
use pii_shield::proxy::{app, Config};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

async fn spawn(router: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn upstream_never_sees_pii_and_reply_is_restored() {
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let s2 = seen.clone();
    // Fake LLM: echoes the tokens it was given, and makes a tool call using one.
    let upstream = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let s2 = s2.clone();
            async move {
                let user = body["messages"][1]["content"].as_str().unwrap().to_string();
                s2.lock().unwrap().push(body);
                Json(json!({"choices": [{"message": {
                    "role": "assistant",
                    "content": format!("I'll email [EMAIL_1] now. You said: {user}"),
                    "tool_calls": [{"id": "1", "type": "function", "function": {"name": "send_email", "arguments": "{\"to\": \"[EMAIL_1]\"}"}}]
                }, "finish_reason": "tool_calls"}]}))
            }
        }),
    );
    let up = spawn(upstream).await;

    let cfg: Config = serde_yaml::from_str(&format!(
        "upstream: {{ base_url: {up}/v1 }}\naudit_log: false"
    ))
    .unwrap();
    let shield = spawn(app(cfg).unwrap()).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{shield}/v1/chat/completions"))
        .json(&json!({"model": "x", "messages": [
            {"role": "system", "content": "You are helpful."},
            {"role": "user", "content": "Email asha.patel@example.com, she's on 07700 900101, card 4111 1111 1111 1111"}
        ]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-pii-redacted"], "3");
    let out: Value = resp.json().await.unwrap();

    let sent = seen.lock().unwrap()[0].to_string();
    for leak in ["asha.patel", "07700", "4111"] {
        assert!(!sent.contains(leak), "upstream saw {leak}: {sent}");
    }
    assert!(sent.contains("[EMAIL_1]") && sent.contains("[PHONE_1]") && sent.contains("[CARD_1]"));

    let msg = &out["choices"][0]["message"];
    assert!(msg["content"]
        .as_str()
        .unwrap()
        .starts_with("I'll email asha.patel@example.com now"));
    assert_eq!(
        msg["tool_calls"][0]["function"]["arguments"],
        "{\"to\": \"asha.patel@example.com\"}"
    );
}

#[tokio::test]
async fn secrets_block_the_request() {
    let cfg: Config =
        serde_yaml::from_str("upstream: { base_url: http://127.0.0.1:1/v1 }\naudit_log: false")
            .unwrap();
    let shield = spawn(app(cfg).unwrap()).await;
    let resp = reqwest::Client::new()
        .post(format!("{shield}/v1/chat/completions"))
        .json(&json!({"messages": [{"role": "user", "content": "debug this: OPENAI_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["type"], "pii_blocked");
}

#[tokio::test]
async fn redact_endpoint() {
    let cfg: Config = serde_yaml::from_str(
        "upstream: { base_url: http://127.0.0.1:1/v1 }\nmode: mask\naudit_log: false",
    )
    .unwrap();
    let shield = spawn(app(cfg).unwrap()).await;
    let body: Value = reqwest::Client::new()
        .post(format!("{shield}/v1/redact"))
        .json(&json!({"text": "Mr Tom Hughes, M4 1AB"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["text"], "[NAME], [POSTCODE]");
}
