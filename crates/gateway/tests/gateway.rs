//! The gateway against fake providers on localhost: one real HTTP client,
//! the gateway on a local listener, and an upstream that records what it got.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::HeaderMap;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use sodabox_common::event::Event;
use sodabox_common::policy::VmPolicy;
use sodabox_common::provider::Provider;
use sodabox_common::quota::Ledger;
use sodabox_gateway::{Gateway, GatewayEvents, Providers};

// ---- fake upstream -------------------------------------------------------

#[derive(Clone)]
struct Seen {
    path: String,
    headers: HeaderMap,
    body: Value,
}

#[derive(Clone)]
enum Reply {
    /// Answer with this status, content type and body.
    Body(u16, &'static str, &'static str),
    /// Send `first`, then never finish the body.
    Stall(&'static str),
}

struct Upstream {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Upstream {
    async fn start(reply: Reply) -> Upstream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let seen = seen2.clone();
                let reply = reply.clone();
                tokio::spawn(async move {
                    let svc =
                        hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                            let seen = seen.clone();
                            let reply = reply.clone();
                            async move {
                                let path = req.uri().path().to_string();
                                let headers = req.headers().clone();
                                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                                seen.lock().unwrap().push(Seen {
                                    path,
                                    headers,
                                    body,
                                });
                                Ok::<_, hyper::Error>(respond(reply))
                            }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Upstream { addr, seen }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.addr)
    }

    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

type AnyBody = http_body_util::combinators::UnsyncBoxBody<Bytes, hyper::Error>;

fn respond(reply: Reply) -> Response<AnyBody> {
    match reply {
        Reply::Body(status, ctype, body) => {
            let mut r = Response::new(
                Full::new(Bytes::from_static(body.as_bytes()))
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            );
            *r.status_mut() = StatusCode::from_u16(status).unwrap();
            r.headers_mut()
                .insert("content-type", ctype.parse().unwrap());
            r
        }
        Reply::Stall(first) => {
            let (mut tx, body) = http_body_util::channel::Channel::<Bytes, hyper::Error>::new(4);
            tokio::spawn(async move {
                tx.send_data(Bytes::from_static(first.as_bytes()))
                    .await
                    .ok();
                // Keep the sender alive so the body never ends.
                tokio::time::sleep(Duration::from_secs(3600)).await;
                drop(tx);
            });
            let mut r = Response::new(body.boxed_unsync());
            r.headers_mut()
                .insert("content-type", "text/event-stream".parse().unwrap());
            r
        }
    }
}

// ---- gateway under test --------------------------------------------------

struct Fixed(HashMap<String, Provider>);

impl Providers for Fixed {
    fn get(&self, name: &str) -> Result<Provider, String> {
        self.0
            .get(name)
            .cloned()
            .ok_or_else(|| format!("no provider '{name}'"))
    }
}

#[derive(Default)]
struct Sink(Mutex<Vec<Event>>);

impl GatewayEvents for Sink {
    fn emit(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }
}

impl Sink {
    /// Wait for the first event matching `f`.
    async fn wait_for(&self, f: impl Fn(&Event) -> bool) -> Event {
        for _ in 0..200 {
            if let Some(e) = self.0.lock().unwrap().iter().find(|e| f(e)) {
                return e.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("event never arrived");
    }
}

struct Harness {
    base: String,
    gateway: Gateway,
    events: Arc<Sink>,
    ledger: Ledger,
}

fn provider(name: &str, api: &str, base_url: &str, auth: bool) -> (String, Provider) {
    let auth = if auth {
        "auth = { command = [\"printf\", \"sk-test\"] }\n"
    } else {
        ""
    };
    let text = format!("api = \"{api}\"\nbase_url = \"{base_url}\"\n{auth}");
    (name.to_string(), Provider::parse(name, &text).unwrap())
}

async fn harness(test: &str, policy: &str, providers: Vec<(String, Provider)>) -> Harness {
    let dir = std::env::temp_dir().join(format!("sodabox-gw-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ledger = Ledger::at(dir.join("quota.jsonl"));
    let policy: VmPolicy = toml::from_str(policy).unwrap();
    let events = Arc::new(Sink::default());
    let gateway = Gateway::new(
        "vm1",
        &policy,
        ledger.clone(),
        Arc::new(Fixed(providers.into_iter().collect())),
        events.clone(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gw = gateway.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let gw = gw.clone();
            tokio::spawn(async move { gw.serve_conn(stream).await });
        }
    });
    Harness {
        base: format!("http://{addr}"),
        gateway,
        events,
        ledger,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

async fn post(h: &Harness, path: &str, body: Value) -> (u16, String) {
    let resp = client()
        .post(format!("{}{path}", h.base))
        .header("authorization", "Bearer guest-placeholder")
        .header("x-api-key", "guest-placeholder")
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap())
}

fn balance(h: &Harness, alias: &str) -> i64 {
    h.ledger.load().unwrap().get(alias).map_or(0, |b| b.balance)
}

const POLICY_HEAD: &str = "version = 1\n[gateway]\nenabled = true\n\
[[rules]]\nkind = \"service\"\nname = \"inference\"\n";

fn policy(models: &str) -> String {
    format!("{POLICY_HEAD}{models}")
}

const OPENAI_SSE: &str =
    "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}],\"usage\":null}\n\n\
data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20,\
\"prompt_tokens_details\":{\"cached_tokens\":40}}}\n\n\
data: [DONE]\n\n";

// The Responses API reports usage in its terminal event, with different field
// names than Chat Completions.
const RESPONSES_SSE: &str = "event: response.created\n\
data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"usage\":null}}\n\n\
event: response.output_text.delta\n\
data: {\"type\":\"response.output_text.delta\",\"delta\":\"Hi\"}\n\n\
event: response.completed\n\
data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\
\"usage\":{\"input_tokens\":100,\"input_tokens_details\":{\"cached_tokens\":40,\
\"cache_write_tokens\":0},\"output_tokens\":20,\
\"output_tokens_details\":{\"reasoning_tokens\":5},\"total_tokens\":120}}}\n\n";

const RESPONSES_JSON: &str =
    "{\"id\":\"resp_1\",\"object\":\"response\",\"usage\":{\"input_tokens\":30,\
\"input_tokens_details\":{\"cached_tokens\":0,\"cache_write_tokens\":0},\
\"output_tokens\":12,\"output_tokens_details\":{\"reasoning_tokens\":0},\
\"total_tokens\":42}}";

// A compact call answers with one compacted Response object, usage included.
const COMPACT_JSON: &str = "{\"id\":\"resp_1\",\"object\":\"response\",\"status\":\"completed\",\
\"usage\":{\"input_tokens\":50,\"input_tokens_details\":{\"cached_tokens\":0,\
\"cache_write_tokens\":0},\"output_tokens\":8,\
\"output_tokens_details\":{\"reasoning_tokens\":0},\"total_tokens\":58}}";

const EMBEDDINGS_JSON: &str =
    "{\"data\":[{\"embedding\":[0.1,0.2],\"index\":0,\"object\":\"embedding\"}],\
\"model\":\"text-embedding-3\",\"usage\":{\"prompt_tokens\":10,\"total_tokens\":10}}";

// A provider's own model list when it reports token limits (vLLM spells the
// window `max_model_len`; OpenAI's list endpoint reports none).
const PROVIDER_MODELS_JSON: &str =
    "{\"data\":[{\"id\":\"real-foo\",\"object\":\"model\",\"created\":0,\"owned_by\":\"up\",\
\"max_model_len\":131072,\"limits\":{\"max_input_tokens\":122880,\"max_output_tokens\":8192},\
\"max_completion_tokens\":4096},{\"id\":\"other\",\"object\":\"model\",\"created\":0}]}";

// ---- tests ---------------------------------------------------------------

#[tokio::test]
async fn openai_stream_rewrites_model_swaps_auth_and_books_usage() {
    let up = Upstream::start(Reply::Body(200, "text/event-stream", OPENAI_SSE)).await;
    let h = harness(
        "openai",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"up\"\nmodel = \"real-foo\"\ninitial_quota = 1000\n",
        ),
        vec![provider("up", "openai", &up.url("/v1"), true)],
    )
    .await;

    let (status, body) = post(
        &h,
        "/v1/chat/completions",
        json!({"model": "foo", "stream": true, "messages": []}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, OPENAI_SSE, "the stream passes through unchanged");

    let seen = &up.requests()[0];
    assert_eq!(seen.path, "/v1/chat/completions");
    assert_eq!(seen.body["model"], "real-foo");
    assert_eq!(seen.body["stream_options"]["include_usage"], true);
    assert_eq!(seen.headers["authorization"], "Bearer sk-test");
    assert!(
        seen.headers.get("x-api-key").is_none(),
        "client auth headers are dropped"
    );

    let ev = h
        .events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    let Event::Inference {
        tokens,
        complete,
        model,
        ..
    } = ev
    else {
        unreachable!()
    };
    assert_eq!(
        (tokens.input, tokens.output, tokens.cache_read),
        (100, 20, 40)
    );
    assert!(complete);
    assert_eq!(model.as_deref(), Some("real-foo"));
    // 1000 initial − (100 − 40 cached + 20).
    assert_eq!(balance(&h, "foo"), 920);
    assert_eq!(h.gateway.balances().unwrap()["foo"].balance, 920);
}

#[tokio::test]
async fn responses_stream_rewrites_model_and_books_usage() {
    let up = Upstream::start(Reply::Body(200, "text/event-stream", RESPONSES_SSE)).await;
    let h = harness(
        "responses",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"up\"\nmodel = \"real-foo\"\ninitial_quota = 1000\n",
        ),
        vec![provider("up", "openai", &up.url("/v1"), true)],
    )
    .await;

    let (status, body) = post(
        &h,
        "/v1/responses",
        json!({"model": "foo", "input": "hi", "stream": true}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, RESPONSES_SSE, "the stream passes through unchanged");

    let seen = &up.requests()[0];
    assert_eq!(seen.path, "/v1/responses");
    assert_eq!(seen.body["model"], "real-foo");
    assert!(
        seen.body.get("stream_options").is_none(),
        "the Responses API reports usage on its own"
    );
    assert_eq!(seen.headers["authorization"], "Bearer sk-test");
    assert!(
        seen.headers.get("x-api-key").is_none(),
        "client auth headers are dropped"
    );

    let ev = h
        .events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    let Event::Inference {
        tokens,
        complete,
        model,
        ..
    } = ev
    else {
        unreachable!()
    };
    assert_eq!(
        (
            tokens.input,
            tokens.output,
            tokens.cache_read,
            tokens.reasoning
        ),
        (100, 20, 40, 5)
    );
    assert!(complete);
    assert_eq!(model.as_deref(), Some("real-foo"));
    // 1000 initial − (100 − 40 cached + 20).
    assert_eq!(balance(&h, "foo"), 920);
}

#[tokio::test]
async fn responses_non_stream_books_usage() {
    let up = Upstream::start(Reply::Body(200, "application/json", RESPONSES_JSON)).await;
    let h = harness(
        "responses-json",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"up\"\nmodel = \"real-foo\"\ninitial_quota = 1000\n",
        ),
        vec![provider("up", "openai", &up.url("/v1"), true)],
    )
    .await;

    let (status, _) = post(&h, "/v1/responses", json!({"model": "foo", "input": "hi"})).await;
    assert_eq!(status, 200);
    let seen = &up.requests()[0];
    assert_eq!(seen.path, "/v1/responses");
    assert_eq!(seen.body["model"], "real-foo");
    assert!(seen.body.get("stream").is_none());

    h.events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    // 1000 initial − (30 + 12).
    assert_eq!(balance(&h, "foo"), 958);
}

#[tokio::test]
async fn responses_compact_rewrites_model_and_books_usage() {
    let up = Upstream::start(Reply::Body(200, "application/json", COMPACT_JSON)).await;
    let h = harness(
        "responses-compact",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"up\"\nmodel = \"real-foo\"\ninitial_quota = 1000\n",
        ),
        vec![provider("up", "openai", &up.url("/v1"), true)],
    )
    .await;

    let (status, body) = post(
        &h,
        "/v1/responses/compact",
        json!({"model": "foo", "input": []}),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body, COMPACT_JSON, "the body passes through unchanged");

    let seen = &up.requests()[0];
    assert_eq!(seen.path, "/v1/responses/compact");
    assert_eq!(seen.body["model"], "real-foo");
    assert!(
        seen.body.get("stream_options").is_none(),
        "compact is not a chat completions call"
    );

    let ev = h
        .events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    let Event::Inference { tokens, .. } = ev else {
        unreachable!()
    };
    assert_eq!((tokens.input, tokens.output), (50, 8));
    // 1000 initial − (50 + 8).
    assert_eq!(balance(&h, "foo"), 942);
}

#[tokio::test]
async fn embeddings_book_usage() {
    let up = Upstream::start(Reply::Body(200, "application/json", EMBEDDINGS_JSON)).await;
    let h = harness(
        "embeddings",
        &policy(
            "[[models]]\nalias = \"emb\"\nprovider = \"up\"\nmodel = \"real-emb\"\ninitial_quota = 1000\n",
        ),
        vec![provider("up", "openai", &up.url("/v1"), true)],
    )
    .await;

    let (status, _) = post(&h, "/v1/embeddings", json!({"model": "emb", "input": "hi"})).await;
    assert_eq!(status, 200);
    let seen = &up.requests()[0];
    assert_eq!(seen.path, "/v1/embeddings");
    assert_eq!(seen.body["model"], "real-emb");

    h.events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    // 1000 initial − 10 prompt tokens.
    assert_eq!(balance(&h, "emb"), 990);
}

#[tokio::test]
async fn mistral_gets_no_stream_options() {
    let sse = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4}}\n\ndata: [DONE]\n\n";
    let up = Upstream::start(Reply::Body(200, "text/event-stream", sse)).await;
    let h = harness(
        "mistral",
        &policy(
            "[[models]]\nalias = \"big\"\nprovider = \"m\"\nmodel = \"mistral-large-latest\"\ninitial_quota = 100\n",
        ),
        vec![provider("m", "mistral", &up.url("/v1"), true)],
    )
    .await;
    let (status, _) = post(
        &h,
        "/v1/chat/completions",
        json!({"model": "big", "stream": true}),
    )
    .await;
    assert_eq!(status, 200);
    assert!(up.requests()[0].body.get("stream_options").is_none());
    h.events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    assert_eq!(balance(&h, "big"), 87);
}

#[tokio::test]
async fn ollama_native_chat_streamed_and_not() {
    let ndjson = "{\"message\":{\"content\":\"Hi\"},\"done\":false}\n\
{\"message\":{\"content\":\"\"},\"done\":true,\"prompt_eval_count\":26,\"eval_count\":74}\n";
    let up = Upstream::start(Reply::Body(200, "application/x-ndjson", ndjson)).await;
    let h = harness(
        "ollama",
        &policy(
            "[[models]]\nalias = \"foo:13b\"\nprovider = \"local\"\nmodel = \"the_actual_foo:13b\"\ninitial_quota = 500\n",
        ),
        vec![provider("local", "ollama", &up.url(""), false)],
    )
    .await;
    // Ollama streams by default.
    let (status, body) = post(&h, "/api/chat", json!({"model": "foo:13b", "messages": []})).await;
    assert_eq!((status, body.as_str()), (200, ndjson));
    let seen = &up.requests()[0];
    assert_eq!(
        (seen.path.as_str(), &seen.body["model"]),
        ("/api/chat", &json!("the_actual_foo:13b"))
    );
    assert!(
        seen.headers.get("authorization").is_none(),
        "no auth configured, none sent"
    );
    h.events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    assert_eq!(balance(&h, "foo:13b"), 400);
}

#[tokio::test]
async fn unknown_alias_is_a_404_in_each_format() {
    let h = harness("unknown", &policy(""), vec![]).await;
    let (status, body) = post(&h, "/v1/chat/completions", json!({"model": "gpt-9"})).await;
    assert_eq!(status, 404);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["code"], "model_not_found");
    let (status, body) = post(&h, "/api/generate", json!({"model": "gpt-9"})).await;
    assert_eq!(status, 404);
    assert!(serde_json::from_str::<Value>(&body).unwrap()["error"].is_string());
}

#[tokio::test]
async fn used_up_quota_is_refused_and_unlimited_is_unmetered() {
    let up = Upstream::start(Reply::Body(200, "text/event-stream", OPENAI_SSE)).await;
    let models = "[[models]]\nalias = \"foo\"\nprovider = \"up\"\nmodel = \"real-foo\"\n";
    let h = harness(
        "quota",
        &policy(models),
        vec![provider("up", "openai", &up.url("/v1"), true)],
    )
    .await;

    // No initial quota and no grant: refused before reaching the provider.
    let (status, body) = post(
        &h,
        "/v1/chat/completions",
        json!({"model": "foo", "stream": true}),
    )
    .await;
    assert_eq!(status, 429);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"]["code"], "insufficient_quota");
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("soda quota grant foo"));
    assert!(up.requests().is_empty());
    h.events
        .wait_for(|e| matches!(e, Event::QuotaExhausted { .. }))
        .await;

    // Unlimited for this alias: served, booked as unmetered, balance unchanged.
    let unlimited: VmPolicy =
        toml::from_str(&policy(&format!("{models}quota = \"unlimited\"\n"))).unwrap();
    h.gateway.update_policy(&unlimited);
    let (status, _) = post(
        &h,
        "/v1/chat/completions",
        json!({"model": "foo", "stream": true}),
    )
    .await;
    assert_eq!(status, 200);
    h.events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    let b = &h.ledger.load().unwrap()["foo"];
    // Unmetered use is recorded in the same measure as metered use (100 − 40 + 20).
    assert_eq!((b.balance, b.unmetered), (0, 80));

    // A grant appended by the CLI applies after a reload.
    h.gateway
        .update_policy(&toml::from_str(&policy(models)).unwrap());
    h.ledger
        .append(&sodabox_common::quota::Entry {
            ts: 0,
            alias: "foo".into(),
            delta: 50,
            reason: sodabox_common::quota::Reason::Grant,
            tokens: None,
            estimated: false,
        })
        .unwrap();
    h.gateway.reload_quota().unwrap();
    let (status, _) = post(
        &h,
        "/v1/chat/completions",
        json!({"model": "foo", "stream": true}),
    )
    .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn upstream_errors_keep_the_status_and_redact_the_key() {
    let up = Upstream::start(Reply::Body(
        401,
        "application/json",
        "{\"message\":\"invalid key sk-test\"}",
    ))
    .await;
    let h = harness(
        "upstream-error",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"up\"\nmodel = \"x\"\ninitial_quota = 10\n",
        ),
        vec![provider("up", "openai", &up.url("/v1"), true)],
    )
    .await;
    let (status, body) = post(&h, "/v1/chat/completions", json!({"model": "foo"})).await;
    assert_eq!(status, 401);
    assert!(!body.contains("sk-test"), "{body}");
    assert!(body.contains("[redacted]"), "{body}");
}

#[tokio::test]
async fn alias_on_the_wrong_api_is_a_config_error() {
    let h = harness(
        "wrong-api",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"local\"\nmodel = \"x\"\ninitial_quota = 10\n",
        ),
        vec![provider("local", "ollama", "http://127.0.0.1:9", false)],
    )
    .await;
    let (status, body) = post(&h, "/v1/chat/completions", json!({"model": "foo"})).await;
    assert_eq!(status, 500);
    assert!(body.contains("can't serve openai requests"), "{body}");
}

#[tokio::test]
async fn responses_on_a_non_openai_alias_is_a_config_error() {
    // Mistral serves Chat Completions but has no Responses API, so an alias
    // on a Mistral provider is refused on the /v1/responses route.
    let h = harness(
        "responses-wrong-api",
        &policy(
            "[[models]]\nalias = \"big\"\nprovider = \"m\"\nmodel = \"mistral-large-latest\"\ninitial_quota = 10\n",
        ),
        vec![provider("m", "mistral", "http://127.0.0.1:9", true)],
    )
    .await;
    let (status, body) = post(&h, "/v1/responses", json!({"model": "big", "input": "hi"})).await;
    assert_eq!(status, 500);
    assert!(body.contains("has no Responses API"), "{body}");
    // Compact is part of the same Responses surface.
    let (status, body) = post(
        &h,
        "/v1/responses/compact",
        json!({"model": "big", "input": []}),
    )
    .await;
    assert_eq!(status, 500);
    assert!(body.contains("has no Responses API"), "{body}");
}

#[tokio::test]
async fn model_lists_show_aliases_for_their_api_only() {
    // The mistral provider points at a local fake: listing models asks the
    // providers for their own lists, and a test must not touch the network.
    let up = Upstream::start(Reply::Body(200, "application/json", "{\"data\":[]}")).await;
    let h = harness(
        "lists",
        &policy(
            "[[models]]\nalias = \"chat\"\nprovider = \"m\"\nmodel = \"mistral-small\"\n\
             [[models]]\nalias = \"foo:13b\"\nprovider = \"local\"\nmodel = \"foo\"\n",
        ),
        vec![
            provider("m", "mistral", &up.url("/v1"), true),
            provider("local", "ollama", "http://127.0.0.1:11434", false),
        ],
    )
    .await;
    let models = json_of(client().get(format!("{}/v1/models", h.base))).await;
    assert_eq!(models["data"].as_array().unwrap().len(), 1);
    assert_eq!(models["data"][0]["id"], "chat");
    let tags = json_of(client().get(format!("{}/api/tags", h.base))).await;
    assert_eq!(tags["models"][0]["name"], "foo:13b");
    assert_eq!(tags["models"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn model_rows_proxy_the_providers_token_limits() {
    let up = Upstream::start(Reply::Body(200, "application/json", PROVIDER_MODELS_JSON)).await;
    let h = harness(
        "models-meta",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"up\"\nmodel = \"real-foo\"\ninitial_quota = 100\n",
        ),
        vec![provider("up", "openai", &up.url("/v1"), true)],
    )
    .await;

    for _ in 0..2 {
        let models = json_of(client().get(format!("{}/v1/models", h.base))).await;
        let row = &models["data"][0];
        assert_eq!(
            row["id"], "foo",
            "the guest sees the alias, never the upstream name"
        );
        assert_eq!(row["max_model_len"], 131072);
        assert_eq!(row["limits"]["max_output_tokens"], 8192);
        assert_eq!(row["max_completion_tokens"], 4096);
    }
    // The second listing is served from the cache: one upstream fetch.
    let fetches = up
        .requests()
        .iter()
        .filter(|s| s.path == "/v1/models")
        .count();
    assert_eq!(fetches, 1);
}

#[tokio::test]
async fn offline_provider_leaves_model_rows_bare() {
    let h = harness(
        "models-offline",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"up\"\nmodel = \"real-foo\"\ninitial_quota = 100\n",
        ),
        // Port 9 refuses instantly, like an offline provider.
        vec![provider("up", "openai", "http://127.0.0.1:9", true)],
    )
    .await;
    let models = json_of(client().get(format!("{}/v1/models", h.base))).await;
    assert_eq!(models["data"].as_array().unwrap().len(), 1);
    assert_eq!(models["data"][0]["id"], "foo");
    assert!(models["data"][0].get("max_model_len").is_none());
}

#[tokio::test]
async fn client_disconnect_mid_stream_still_books_usage_seen() {
    // Mistral-style: usage arrives on a content chunk, then the stream stalls.
    let first = "data: {\"choices\":[{\"delta\":{\"content\":\"Hi\"}}],\
\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":5}}\n\n";
    let up = Upstream::start(Reply::Stall(first)).await;
    let h = harness(
        "disconnect",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"m\"\nmodel = \"x\"\ninitial_quota = 100\n",
        ),
        vec![provider("m", "mistral", &up.url("/v1"), true)],
    )
    .await;
    let mut resp = client()
        .post(format!("{}/v1/chat/completions", h.base))
        .body(json!({"model": "foo", "stream": true}).to_string())
        .send()
        .await
        .unwrap();
    let chunk = resp.chunk().await.unwrap().unwrap();
    assert_eq!(chunk, first.as_bytes());
    drop(resp);

    let ev = h
        .events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    let Event::Inference {
        complete, tokens, ..
    } = ev
    else {
        unreachable!()
    };
    assert!(!complete);
    assert_eq!(tokens.output, 5);
    assert_eq!(balance(&h, "foo"), 65);
}

async fn json_of(req: reqwest::RequestBuilder) -> Value {
    serde_json::from_str(&req.send().await.unwrap().text().await.unwrap()).unwrap()
}

#[tokio::test]
async fn a_stream_cut_off_before_its_usage_is_booked_at_an_estimate() {
    // Three content chunks, then the stream stalls: the usage chunk that
    // would come at the end never arrives, and the client gives up.
    let first = "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n\
data: {\"choices\":[{\"delta\":{\"content\":\"b\"}}]}\n\n\
data: {\"choices\":[{\"delta\":{\"content\":\"c\"}}]}\n\n";
    let up = Upstream::start(Reply::Stall(first)).await;
    let h = harness(
        "estimate",
        &policy(
            "[[models]]\nalias = \"foo\"\nprovider = \"up\"\nmodel = \"x\"\ninitial_quota = 1000\n",
        ),
        vec![provider("up", "openai", &up.url("/v1"), true)],
    )
    .await;
    let request = json!({"model": "foo", "stream": true, "messages": [{"role": "user", "content": "write until the end of times"}]});
    let mut resp = client()
        .post(format!("{}/v1/chat/completions", h.base))
        .body(request.to_string())
        .send()
        .await
        .unwrap();
    let mut got = Vec::new();
    while got.len() < first.len() {
        got.extend_from_slice(&resp.chunk().await.unwrap().unwrap());
    }
    drop(resp);

    let ev = h
        .events
        .wait_for(|e| matches!(e, Event::Inference { status: 200, .. }))
        .await;
    let Event::Inference {
        tokens, complete, ..
    } = ev
    else {
        unreachable!()
    };
    assert!(!complete && tokens.estimated, "{tokens:?}");
    assert_eq!(tokens.output, 3, "one token per content chunk");
    // The upstream got the request with `model` rewritten and stream_options
    // added; the estimate is taken from the guest's request as received.
    let request_bytes = request.to_string().len() as u64;
    assert_eq!(tokens.input, request_bytes.div_ceil(4));

    let entry = h.ledger.load().unwrap();
    assert_eq!(entry["foo"].balance, 1000 - (tokens.input + 3) as i64);
    let raw = std::fs::read_to_string(h.ledger.path()).unwrap();
    assert!(
        raw.lines().last().unwrap().contains("\"estimated\":true"),
        "{raw}"
    );
}

// ---- soda provider test --------------------------------------------------

#[tokio::test]
async fn probe_lists_models_with_the_credential() {
    let up = Upstream::start(Reply::Body(
        200,
        "application/json",
        "{\"object\":\"list\",\"data\":[{\"id\":\"mistral-large-latest\"},{\"id\":\"mistral-small-latest\"}]}",
    ))
    .await;
    let (_, p) = provider("m", "mistral", &up.url("/v1"), true);
    let probe = sodabox_gateway::probe::probe(&p).await.unwrap();
    assert!(probe.credential);
    assert_eq!(probe.status, 200);
    assert_eq!(
        probe
            .models
            .iter()
            .map(|m| m.id.as_str())
            .collect::<Vec<_>>(),
        vec!["mistral-large-latest", "mistral-small-latest"]
    );
    // Rows that report no metadata stay bare.
    assert_eq!(probe.models[0].context_window, None);
    let seen = &up.requests()[0];
    assert_eq!(seen.path, "/v1/models");
    assert_eq!(seen.headers["authorization"], "Bearer sk-test");
}

#[tokio::test]
async fn probe_reads_ollama_tags_without_auth() {
    let up = Upstream::start(Reply::Body(
        200,
        "application/json",
        "{\"models\":[{\"name\":\"qwen3:0.6b\"}]}",
    ))
    .await;
    let (_, p) = provider("local", "ollama", &up.url(""), false);
    let probe = sodabox_gateway::probe::probe(&p).await.unwrap();
    assert!(!probe.credential);
    assert_eq!(probe.models.len(), 1);
    assert_eq!(probe.models[0].id, "qwen3:0.6b");
    assert_eq!(up.requests()[0].path, "/api/tags");
}

#[tokio::test]
async fn probe_reports_the_metadata_a_row_carries() {
    let up = Upstream::start(Reply::Body(
        200,
        "application/json",
        "{\"data\":[{\"id\":\"big\",\"context_length\":200000,\"max_completion_tokens\":32768, \
         \"reasoning\":true,\"input_modalities\":[\"text\",\"image\"], \
         \"pricing\":{\"prompt\":\"0.000003\",\"completion\":\"0.000015\"}}]}",
    ))
    .await;
    let (_, p) = provider("r", "openai", &up.url("/v1"), false);
    let probe = sodabox_gateway::probe::probe(&p).await.unwrap();
    let model = &probe.models[0];
    assert_eq!(model.context_window, Some(200_000));
    assert_eq!(model.max_tokens, Some(32_768));
    assert!(model.reasoning && model.vision);
    assert_eq!(model.price, Some((3.0, 15.0)));
}

#[tokio::test]
async fn probe_failures_say_where_it_broke() {
    use sodabox_gateway::probe::{probe, ProbeError};

    // The provider rejects the key; the error body is redacted.
    let up = Upstream::start(Reply::Body(
        401,
        "application/json",
        "{\"message\":\"bad key sk-test\"}",
    ))
    .await;
    let (_, p) = provider("m", "openai", &up.url("/v1"), true);
    match probe(&p).await {
        Err(ProbeError::Rejected(401, detail)) => {
            assert!(!detail.contains("sk-test"), "{detail}");
        }
        other => panic!("expected Rejected, got {other:?}"),
    }

    // Nothing listens there.
    let (_, p) = provider("m", "openai", "http://127.0.0.1:9/v1", false);
    assert!(matches!(probe(&p).await, Err(ProbeError::Unreachable(_))));

    // The credential command fails.
    let p = Provider::parse(
        "m",
        "api = \"openai\"\nbase_url = \"http://127.0.0.1:9/v1\"\nauth = { command = [\"false\"] }\n",
    )
    .unwrap();
    assert!(matches!(probe(&p).await, Err(ProbeError::Credential(_))));

    // A 200 that isn't a model list.
    let up = Upstream::start(Reply::Body(200, "text/html", "<html>login</html>")).await;
    let (_, p) = provider("m", "openai", &up.url("/v1"), false);
    assert!(matches!(probe(&p).await, Err(ProbeError::BadResponse(_))));
}
