use super::types::{
    AppModeResponse, BridgeConfig, BridgeDiscoveryFile, BridgeScope, HostRegisterResponse,
    ProvidersResponse, BRIDGE_PROTOCOL_VERSION, BRIDGE_SERVICE,
};
use super::BridgeService;
use crate::app_config::AppType;
use crate::database::Database;
use crate::provider::Provider;
use crate::services::codebuddy_account::{CodebuddyAccountManager, CREDENTIAL_FILENAME};
use crate::store::AppState;
use futures::StreamExt;
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct TestHarness {
    _tmp: TempDir,
    discovery_path: PathBuf,
    state: AppState,
    bridge: BridgeService,
    base_url: String,
    port: u16,
    token: String,
    client: Client,
}

impl TestHarness {
    async fn start(scopes: Vec<BridgeScope>) -> Self {
        Self::start_inner(scopes, None, None).await
    }

    async fn start_with_dsh(scopes: Vec<BridgeScope>, dsh_home: PathBuf) -> Self {
        Self::start_inner(scopes, Some(dsh_home), None).await
    }

    async fn start_with_codebuddy(
        scopes: Vec<BridgeScope>,
        codebuddy: Arc<CodebuddyAccountManager>,
    ) -> Self {
        Self::start_inner(scopes, None, Some(codebuddy)).await
    }

    async fn start_inner(
        scopes: Vec<BridgeScope>,
        dsh_home: Option<PathBuf>,
        codebuddy: Option<Arc<CodebuddyAccountManager>>,
    ) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let discovery_path = tmp.path().join("bridge.json");
        let db = Arc::new(Database::memory().expect("in-memory db"));
        let state = AppState::new(db);
        let mut bridge = BridgeService::new(state.clone(), None, codebuddy)
            .with_discovery_path(discovery_path.clone());
        if let Some(home) = dsh_home {
            bridge = bridge.with_dsh_home(home);
        }
        let cfg = BridgeConfig {
            enabled: true,
            scopes,
            prepare_timeout_ms: 2000,
        };
        let status = bridge.start(cfg).await.expect("bridge start");
        assert!(status.running);
        let base_url = status.base_url.expect("base_url");
        let port = base_url
            .rsplit(':')
            .next()
            .expect("port segment")
            .parse::<u16>()
            .expect("u16 port");

        let raw = fs::read(&discovery_path).expect("read bridge.json");
        let doc: BridgeDiscoveryFile = serde_json::from_slice(&raw).expect("parse bridge.json");
        let client = Client::builder().no_proxy().build().expect("reqwest client");

        Self {
            _tmp: tmp,
            discovery_path,
            state,
            bridge,
            base_url,
            port,
            token: doc.token,
            client,
        }
    }

    async fn stop(self) {
        self.bridge.stop().await;
    }
}

async fn send_raw_http(port: u16, path: &str, host: &str, token: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect loopback");
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read resp");
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code");
    (status, text)
}

async fn read_next_sse_event(
    stream: &mut (impl futures::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Unpin),
    buffer: &mut String,
    target_event: &str,
    timeout: Duration,
) -> (String, Value) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(pos) = buffer.find("\n\n") {
            let block = buffer[..pos].to_string();
            buffer.drain(..pos + 2);
            let mut event_name = String::new();
            let mut data_lines = Vec::new();
            for line in block.lines() {
                let line = line.trim_end_matches('\r');
                if let Some(rest) = line.strip_prefix("event:") {
                    event_name = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("data:") {
                    data_lines.push(rest.trim());
                }
            }
            if event_name == target_event {
                let data_str = data_lines.join("\n");
                let json: Value = serde_json::from_str(&data_str).expect("parse SSE JSON");
                return (event_name, json);
            }
            continue;
        }
        let chunk = tokio::time::timeout_at(deadline, stream.next())
            .await
            .expect("timed out waiting for SSE event")
            .expect("SSE stream ended")
            .expect("SSE chunk error");
        let text = String::from_utf8_lossy(&chunk).replace("\r\n", "\n");
        buffer.push_str(&text);
    }
}

#[tokio::test]
async fn rejects_missing_and_wrong_bearer_token() {
    let h = TestHarness::start(vec![BridgeScope::Read]).await;

    let res_missing = h
        .client
        .get(format!("{}/v1/health", h.base_url))
        .send()
        .await
        .expect("send missing");
    assert_eq!(res_missing.status(), StatusCode::UNAUTHORIZED);
    let body: Value = res_missing.json().await.expect("json");
    assert_eq!(body["error"]["code"], "UNAUTHORIZED");

    let res_wrong = h
        .client
        .get(format!("{}/v1/health", h.base_url))
        .bearer_auth("0".repeat(64))
        .send()
        .await
        .expect("send wrong");
    assert_eq!(res_wrong.status(), StatusCode::UNAUTHORIZED);
    let body: Value = res_wrong.json().await.expect("json");
    assert_eq!(body["error"]["code"], "UNAUTHORIZED");

    h.stop().await;
}

#[tokio::test]
async fn rejects_requests_with_origin_header() {
    let h = TestHarness::start(vec![BridgeScope::Read]).await;

    for origin in ["https://evil.example", "null"] {
        let res = h
            .client
            .get(format!("{}/v1/health", h.base_url))
            .bearer_auth(&h.token)
            .header("Origin", origin)
            .send()
            .await
            .expect("send origin");
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body: Value = res.json().await.expect("json");
        assert_eq!(body["error"]["code"], "ORIGIN_REJECTED");
    }

    h.stop().await;
}

#[tokio::test]
async fn validates_host_header_strictly() {
    let h = TestHarness::start(vec![BridgeScope::Read]).await;

    let (bad_dns_status, bad_dns_body) =
        send_raw_http(h.port, "/v1/health", &format!("evil.example:{}", h.port), &h.token).await;
    assert_eq!(bad_dns_status, 403);
    assert!(bad_dns_body.contains("HOST_REJECTED"));

    let (bad_port_status, bad_port_body) =
        send_raw_http(h.port, "/v1/health", "127.0.0.1:1", &h.token).await;
    assert_eq!(bad_port_status, 403);
    assert!(bad_port_body.contains("HOST_REJECTED"));

    let (ok_ip, _) =
        send_raw_http(h.port, "/v1/health", &format!("127.0.0.1:{}", h.port), &h.token).await;
    assert_eq!(ok_ip, 200);

    let (ok_localhost, _) =
        send_raw_http(h.port, "/v1/health", &format!("localhost:{}", h.port), &h.token).await;
    assert_eq!(ok_localhost, 200);

    h.stop().await;
}

#[tokio::test]
async fn rejects_mutating_post_without_json_content_type() {
    let h = TestHarness::start(vec![BridgeScope::Read, BridgeScope::Switch]).await;

    let res = h
        .client
        .post(format!("{}/v1/apps/claude/mode", h.base_url))
        .bearer_auth(&h.token)
        .header("Content-Type", "text/plain")
        .body("{\"mode\":\"direct\"}")
        .send()
        .await
        .expect("send text/plain");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = res.json().await.expect("json");
    assert_eq!(body["error"]["code"], "INVALID_REQUEST");

    h.stop().await;
}

#[tokio::test]
async fn enforces_scopes_on_switch_endpoints() {
    let h = TestHarness::start(vec![BridgeScope::Read]).await;

    let res = h
        .client
        .post(format!("{}/v1/apps/claude/mode", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "mode": "direct" }))
        .send()
        .await
        .expect("send mode");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let body: Value = res.json().await.expect("json");
    assert_eq!(body["error"]["code"], "SCOPE_DENIED");

    h.stop().await;
}

#[tokio::test]
async fn redacts_secrets_from_provider_and_proxy_responses() {
    let h = TestHarness::start(vec![BridgeScope::Read]).await;

    let claude_secret = "sk-ant-sentinel-999";
    let agy_secret = "AIzaSentinelSecret";

    let claude_provider = Provider::with_id(
        "claude-third-party".to_string(),
        "Claude Third Party".to_string(),
        json!({
            "env": {
                "ANTHROPIC_AUTH_TOKEN": claude_secret,
                "ANTHROPIC_BASE_URL": "https://example.invalid"
            }
        }),
        None,
    );
    h.state
        .db
        .save_provider(&AppType::Claude, &claude_provider)
        .expect("save claude provider");

    let agy_provider = Provider::with_id(
        "agy-third-party".to_string(),
        "Agy Third Party".to_string(),
        json!({
            "gateway": {
                "url": "https://example.invalid/agy",
                "apiKey": agy_secret,
                "wireProtocol": "genai"
            }
        }),
        None,
    );
    h.state
        .db
        .save_provider(&AppType::Agy, &agy_provider)
        .expect("save agy provider");

    for (path, secret) in [
        ("/v1/apps/claude/providers", claude_secret),
        ("/v1/apps/agy/providers", agy_secret),
        ("/v1/proxy/status", claude_secret),
        ("/v1/proxy/status", agy_secret),
    ] {
        let res = h
            .client
            .get(format!("{}{path}", h.base_url))
            .bearer_auth(&h.token)
            .send()
            .await
            .expect("GET endpoint");
        assert_eq!(res.status(), StatusCode::OK, "path={path}");
        let body = res.text().await.expect("body text");
        assert!(
            !body.contains(secret),
            "secret leaked in {path}: {body}"
        );
    }

    h.stop().await;
}

#[tokio::test]
async fn discovery_file_lifecycle() {
    let h = TestHarness::start(vec![BridgeScope::Read, BridgeScope::Switch]).await;
    assert!(h.discovery_path.exists());

    let raw = fs::read(&h.discovery_path).expect("read discovery");
    let doc: BridgeDiscoveryFile = serde_json::from_slice(&raw).expect("parse discovery");
    assert_eq!(doc.version, BRIDGE_PROTOCOL_VERSION);
    assert_eq!(doc.service, BRIDGE_SERVICE);
    assert_eq!(doc.pid, std::process::id());
    assert_eq!(doc.base_url, h.base_url);
    assert_eq!(doc.token.len(), 64);
    assert!(doc.token.chars().all(|c| c.is_ascii_hexdigit()));

    let path = h.discovery_path.clone();
    h.stop().await;
    assert!(!path.exists(), "bridge.json should be removed on stop()");
}

#[tokio::test]
async fn host_sse_prepare_ack_and_write_lock() {
    let h = TestHarness::start(vec![BridgeScope::Read, BridgeScope::Switch]).await;
    let hosts = h.bridge.hosts().await.expect("running hosts");

    // Register a host supporting prepare for claude.
    let reg: HostRegisterResponse = h
        .client
        .post(format!("{}/v1/hosts/register", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({
            "host_name": "paseo-test-host",
            "host_version": "0.23.0",
            "apps": ["claude"],
            "supports_prepare": true
        }))
        .send()
        .await
        .expect("register host")
        .error_for_status()
        .expect("register ok")
        .json()
        .await
        .expect("register json");

    // Subscribe to SSE stream.
    let sse_resp = h
        .client
        .get(format!("{}/v1/events?host_id={}", h.base_url, reg.host_id))
        .bearer_auth(&h.token)
        .send()
        .await
        .expect("connect SSE")
        .error_for_status()
        .expect("SSE 200");
    let mut sse_stream = sse_resp.bytes_stream();
    let mut sse_buf = String::new();

    // Wait briefly for server handler to increment active_sse.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1) Ready ACK finishes early.
    let hosts_ready = Arc::clone(&hosts);
    let ready_task = tokio::spawn(async move {
        let start = Instant::now();
        let res = hosts_ready
            .prepare_switch("claude", Some("a".into()), "b", 2500, false)
            .await;
        (res, start.elapsed())
    });
    let (_, data) =
        read_next_sse_event(&mut sse_stream, &mut sse_buf, "switch.prepare", Duration::from_secs(2))
            .await;
    let switch_id = data["switch_id"].as_str().expect("switch_id").to_string();
    let ack_res = h
        .client
        .post(format!("{}/v1/hosts/{}/ack", h.base_url, reg.host_id))
        .bearer_auth(&h.token)
        .json(&json!({ "switch_id": switch_id, "status": "ready" }))
        .send()
        .await
        .expect("send ready ack");
    assert_eq!(ack_res.status(), StatusCode::OK);
    let (ready_res, elapsed) = ready_task.await.expect("ready join");
    assert!(ready_res.is_ok(), "ready ACK should succeed");
    assert!(
        elapsed < Duration::from_millis(1500),
        "ready ACK should finish early, took {elapsed:?}"
    );

    // 2) Busy ACK returns HOST_BUSY when !force.
    let hosts_busy = Arc::clone(&hosts);
    let busy_task = tokio::spawn(async move {
        hosts_busy
            .prepare_switch("claude", Some("a".into()), "b", 2500, false)
            .await
    });
    let (_, data) =
        read_next_sse_event(&mut sse_stream, &mut sse_buf, "switch.prepare", Duration::from_secs(2))
            .await;
    let switch_id = data["switch_id"].as_str().expect("switch_id").to_string();
    let ack_res = h
        .client
        .post(format!("{}/v1/hosts/{}/ack", h.base_url, reg.host_id))
        .bearer_auth(&h.token)
        .json(&json!({
            "switch_id": switch_id,
            "status": "busy",
            "message": "active turn"
        }))
        .send()
        .await
        .expect("send busy ack");
    assert_eq!(ack_res.status(), StatusCode::OK);
    let busy_err = busy_task.await.expect("busy join").expect_err("expected busy");
    assert_eq!(busy_err.status, StatusCode::CONFLICT);
    assert_eq!(busy_err.code, "HOST_BUSY");

    // 3) Busy ACK still proceeds when force=true.
    let hosts_force = Arc::clone(&hosts);
    let force_task = tokio::spawn(async move {
        hosts_force
            .prepare_switch("claude", Some("a".into()), "b", 2500, true)
            .await
    });
    let (_, data) =
        read_next_sse_event(&mut sse_stream, &mut sse_buf, "switch.prepare", Duration::from_secs(2))
            .await;
    let switch_id = data["switch_id"].as_str().expect("switch_id").to_string();
    let ack_res = h
        .client
        .post(format!("{}/v1/hosts/{}/ack", h.base_url, reg.host_id))
        .bearer_auth(&h.token)
        .json(&json!({ "switch_id": switch_id, "status": "busy" }))
        .send()
        .await
        .expect("send force busy ack");
    assert_eq!(ack_res.status(), StatusCode::OK);
    assert!(force_task.await.expect("force join").is_ok());

    // 4) Silent host times out (clamped to 2000ms) and is skipped automatically.
    let silent_start = Instant::now();
    let silent_res = hosts
        .prepare_switch("claude", Some("a".into()), "b", 2000, false)
        .await;
    assert!(silent_res.is_ok(), "silent host should be skipped on timeout");
    assert!(silent_start.elapsed() >= Duration::from_millis(1900));

    // 5) Write lock held returns 423 SWITCH_IN_PROGRESS.
    let lock = h.bridge.write_lock();
    let _guard = lock.lock().await;
    let locked_res = h
        .client
        .post(format!("{}/v1/apps/claude/mode", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "mode": "direct" }))
        .send()
        .await
        .expect("send locked");
    assert_eq!(locked_res.status(), StatusCode::LOCKED);
    let locked_body: Value = locked_res.json().await.expect("locked json");
    assert_eq!(locked_body["error"]["code"], "SWITCH_IN_PROGRESS");
    drop(_guard);

    drop(sse_stream);
    h.stop().await;
}

#[tokio::test]
async fn reports_dsh_additive_mode_and_unified_claude_providers() {
    let h = TestHarness::start(vec![BridgeScope::Read]).await;

    let dsh_mode: AppModeResponse = h
        .client
        .get(format!("{}/v1/apps/dsh/mode", h.base_url))
        .bearer_auth(&h.token)
        .send()
        .await
        .expect("GET dsh mode")
        .error_for_status()
        .expect("dsh mode ok")
        .json()
        .await
        .expect("dsh mode json");
    assert_eq!(dsh_mode.mode, "additive");
    assert!(dsh_mode.additive);
    assert!(!dsh_mode.supports_route);
    assert!(!dsh_mode.supports_stack);

    let mut official = Provider::with_id(
        "claude-official".to_string(),
        "Claude Official".to_string(),
        json!({}),
        None,
    );
    official.category = Some("official".to_string());
    h.state
        .db
        .save_provider(&AppType::Claude, &official)
        .expect("save official");

    let third_party = Provider::with_id(
        "claude-tp".to_string(),
        "Claude API".to_string(),
        json!({
            "env": {
                "ANTHROPIC_AUTH_TOKEN": "sk-ant-test-only",
                "ANTHROPIC_BASE_URL": "https://example.invalid"
            }
        }),
        None,
    );
    h.state
        .db
        .save_provider(&AppType::Claude, &third_party)
        .expect("save third party");

    let list: ProvidersResponse = h
        .client
        .get(format!("{}/v1/apps/claude/providers", h.base_url))
        .bearer_auth(&h.token)
        .send()
        .await
        .expect("GET claude providers")
        .error_for_status()
        .expect("claude providers ok")
        .json()
        .await
        .expect("claude providers json");

    assert_eq!(list.app, "claude");
    let off_item = list
        .providers
        .iter()
        .find(|p| p.id == "claude-official")
        .expect("official item");
    assert_eq!(off_item.kind, "official_native");
    assert!(off_item.capabilities.can_direct);
    assert!(!off_item.capabilities.can_route);
    assert!(!off_item.capabilities.can_stack);

    let tp_item = list
        .providers
        .iter()
        .find(|p| p.id == "claude-tp")
        .expect("third party item");
    assert_eq!(tp_item.kind, "third_party");
    assert!(tp_item.capabilities.can_direct);
    assert!(tp_item.capabilities.can_route);
    assert!(tp_item.capabilities.can_stack);

    h.stop().await;
}

#[tokio::test]
async fn stop_completes_promptly_with_open_sse_stream() {
    let h = TestHarness::start(vec![BridgeScope::Read]).await;
    let sse_resp = h
        .client
        .get(format!("{}/v1/events", h.base_url))
        .bearer_auth(&h.token)
        .send()
        .await
        .expect("connect SSE")
        .error_for_status()
        .expect("SSE 200");
    let _sse_stream = sse_resp.bytes_stream();
    tokio::time::sleep(Duration::from_millis(60)).await;

    let start = Instant::now();
    h.stop().await;
    assert!(
        start.elapsed() < Duration::from_millis(1000),
        "stop() stalled on open SSE stream: {:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn disconnect_unblocks_prepare_switch_promptly() {
    let h = TestHarness::start(vec![BridgeScope::Read, BridgeScope::Switch]).await;
    let hosts = h.bridge.hosts().await.expect("hosts");

    let reg: HostRegisterResponse = h
        .client
        .post(format!("{}/v1/hosts/register", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({
            "host_name": "drop-test",
            "apps": ["claude"],
            "supports_prepare": true
        }))
        .send()
        .await
        .expect("register")
        .error_for_status()
        .expect("register ok")
        .json()
        .await
        .expect("register json");

    let sse_resp = h
        .client
        .get(format!("{}/v1/events?host_id={}", h.base_url, reg.host_id))
        .bearer_auth(&h.token)
        .send()
        .await
        .expect("SSE")
        .error_for_status()
        .expect("SSE ok");
    let mut sse_stream = sse_resp.bytes_stream();
    let mut sse_buf = String::new();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let hosts_wait = Arc::clone(&hosts);
    let task = tokio::spawn(async move {
        let start = Instant::now();
        let res = hosts_wait
            .prepare_switch("claude", Some("a".into()), "b", 2500, false)
            .await;
        (res, start.elapsed())
    });

    let _ = read_next_sse_event(
        &mut sse_stream,
        &mut sse_buf,
        "switch.prepare",
        Duration::from_secs(2),
    )
    .await;
    drop(sse_stream);

    let (res, elapsed) = task.await.expect("join");
    assert!(res.is_ok(), "disconnected host should be skipped");
    assert!(
        elapsed < Duration::from_millis(1200),
        "disconnect should unblock prepare_switch promptly, took {elapsed:?}"
    );
    h.stop().await;
}

#[tokio::test]
async fn rejects_duplicate_and_non_canonical_headers_and_malformed_json() {
    let h = TestHarness::start(vec![BridgeScope::Read, BridgeScope::Switch]).await;

    for bad_host in [
        format!("127.0.0.1:0{}", h.port),
        format!("127.0.0.1:+{}", h.port),
    ] {
        let (status, body) = send_raw_http(h.port, "/v1/health", &bad_host, &h.token).await;
        assert_eq!(status, 403, "bad_host={bad_host}");
        assert!(body.contains("HOST_REJECTED"));
    }

    // Duplicate Host header.
    let mut stream = TcpStream::connect(("127.0.0.1", h.port))
        .await
        .expect("connect");
    let req = format!(
        "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nHost: localhost:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        h.port, h.port, h.token
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 403"), "dup Host response: {text}");

    // Duplicate Content-Type header.
    let mut stream = TcpStream::connect(("127.0.0.1", h.port))
        .await
        .expect("connect");
    let body = "{\"mode\":\"direct\"}";
    let req = format!(
        "POST /v1/apps/claude/mode HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        h.port, h.token, body.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 400"), "dup CT response: {text}");

    // Malformed JSON returns structured JSON error envelope.
    let bad_json = h
        .client
        .post(format!("{}/v1/apps/claude/mode", h.base_url))
        .bearer_auth(&h.token)
        .header("Content-Type", "application/json")
        .body("{not-json")
        .send()
        .await
        .expect("send malformed json");
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);
    let err_body: Value = bad_json.json().await.expect("json error envelope");
    assert_eq!(err_body["error"]["code"], "INVALID_REQUEST");

    h.stop().await;
}

#[tokio::test]
async fn audit_regressions_config_codex_dsh_overflow_and_read_only_host() {
    // M2: validate_and_normalize rejects empty scopes when enabled and clamps timeout.
    let mut empty_cfg = BridgeConfig {
        enabled: true,
        scopes: vec![],
        prepare_timeout_ms: 99_999,
    };
    assert!(empty_cfg.validate_and_normalize().is_err());
    let mut dup_cfg = BridgeConfig {
        enabled: true,
        scopes: vec![BridgeScope::Read, BridgeScope::Read],
        prepare_timeout_ms: 100,
    };
    dup_cfg.validate_and_normalize().expect("valid");
    assert_eq!(dup_cfg.scopes, vec![BridgeScope::Read]);
    assert_eq!(dup_cfg.prepare_timeout_ms, 2000);

    // M5: sanitize_bridge_text scrubs bearer/API key markers.
    let scrubbed = super::providers::sanitize_bridge_text("oops sk-ant-sentinel-999");
    assert!(!scrubbed.contains("sk-ant-sentinel-999"));
    assert!(scrubbed.contains("[REDACTED]"));

    // M7: read-only bridge ignores supports_prepare=true so switches cannot stall.
    let h_ro = TestHarness::start(vec![BridgeScope::Read]).await;
    let hosts_ro = h_ro.bridge.hosts().await.expect("hosts");
    let reg_ro: HostRegisterResponse = h_ro
        .client
        .post(format!("{}/v1/hosts/register", h_ro.base_url))
        .bearer_auth(&h_ro.token)
        .json(&json!({
            "host_name": "ro-host",
            "apps": ["claude"],
            "supports_prepare": true
        }))
        .send()
        .await
        .expect("register ro")
        .error_for_status()
        .expect("register ro ok")
        .json()
        .await
        .expect("json");
    let sse_ro = h_ro
        .client
        .get(format!("{}/v1/events?host_id={}", h_ro.base_url, reg_ro.host_id))
        .bearer_auth(&h_ro.token)
        .send()
        .await
        .expect("SSE ro")
        .error_for_status()
        .expect("SSE ro ok");
    let _stream_ro = sse_ro.bytes_stream();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let start = Instant::now();
    hosts_ro
        .prepare_switch("claude", None, "next", 2500, false)
        .await
        .expect("ro host skipped");
    assert!(start.elapsed() < Duration::from_millis(300));

    // M6: since_revision=u64::MAX must not panic/overflow.
    let max_sse = h_ro
        .client
        .get(format!("{}/v1/events?since_revision={}", h_ro.base_url, u64::MAX))
        .bearer_auth(&h_ro.token)
        .send()
        .await
        .expect("SSE u64::MAX");
    assert_eq!(max_sse.status(), StatusCode::OK);
    drop(max_sse);

    // M3: Codex official card has can_route=true, can_stack=false.
    let mut codex_off = Provider::with_id(
        "codex-official".to_string(),
        "Codex Official".to_string(),
        json!({}),
        None,
    );
    codex_off.category = Some("official".to_string());
    h_ro.state
        .db
        .save_provider(&AppType::Codex, &codex_off)
        .expect("save codex official");
    let codex_list: ProvidersResponse = h_ro
        .client
        .get(format!("{}/v1/apps/codex/providers", h_ro.base_url))
        .bearer_auth(&h_ro.token)
        .send()
        .await
        .expect("codex providers")
        .error_for_status()
        .expect("codex ok")
        .json()
        .await
        .expect("codex json");
    let codex_item = codex_list
        .providers
        .iter()
        .find(|p| p.id == "codex-official")
        .expect("codex official item");
    assert!(codex_item.capabilities.can_route);
    assert!(!codex_item.capabilities.can_stack);
    h_ro.stop().await;

    // M4: POST /v1/apps/dsh/switch returns 409 MODE_CONFLICT; L4: unknown switch_id ACK returns 400.
    let h_sw = TestHarness::start(vec![BridgeScope::Read, BridgeScope::Switch]).await;
    let dsh_switch = h_sw
        .client
        .post(format!("{}/v1/apps/dsh/switch", h_sw.base_url))
        .bearer_auth(&h_sw.token)
        .json(&json!({ "provider_id": "any" }))
        .send()
        .await
        .expect("dsh switch");
    assert_eq!(dsh_switch.status(), StatusCode::CONFLICT);
    let dsh_body: Value = dsh_switch.json().await.expect("dsh json");
    assert_eq!(dsh_body["error"]["code"], "MODE_CONFLICT");

    let reg: HostRegisterResponse = h_sw
        .client
        .post(format!("{}/v1/hosts/register", h_sw.base_url))
        .bearer_auth(&h_sw.token)
        .json(&json!({ "host_name": "ack-test", "apps": ["claude"], "supports_prepare": true }))
        .send()
        .await
        .expect("register")
        .error_for_status()
        .expect("ok")
        .json()
        .await
        .expect("json");
    let bad_ack = h_sw
        .client
        .post(format!("{}/v1/hosts/{}/ack", h_sw.base_url, reg.host_id))
        .bearer_auth(&h_sw.token)
        .json(&json!({ "switch_id": "nonexistent", "status": "ready" }))
        .send()
        .await
        .expect("bad ack");
    assert_eq!(bad_ack.status(), StatusCode::BAD_REQUEST);
    let ack_body: Value = bad_ack.json().await.expect("ack json");
    assert_eq!(ack_body["error"]["code"], "INVALID_REQUEST");
    h_sw.stop().await;
}

#[tokio::test]
async fn prepare_switch_has_no_missed_wakeup_under_immediate_ack() {
    let h = TestHarness::start(vec![BridgeScope::Read, BridgeScope::Switch]).await;
    let hosts = h.bridge.hosts().await.expect("hosts");
    let reg = hosts
        .register(
            super::types::HostRegisterRequest {
                host_name: "fast-ack".to_string(),
                host_version: None,
                apps: vec!["claude".to_string()],
                supports_prepare: true,
            },
            true,
        )
        .expect("register");
    let (_, _, mut rx, _guard) = hosts.subscribe(Some(reg.host_id.clone()), None);

    for _ in 0..25 {
        let hosts_ack = Arc::clone(&hosts);
        let host_id = reg.host_id.clone();
        let prepare_fut = hosts.prepare_switch("claude", Some("a".into()), "b", 2500, false);
        let start = Instant::now();
        let ack_task = tokio::spawn(async move {
            if let Ok(evt) = rx.recv().await {
                if evt.event == "switch.prepare" {
                    if let Some(id) = evt.data["switch_id"].as_str() {
                        let _ = hosts_ack.ack(
                            &host_id,
                            super::types::HostAckRequest {
                                switch_id: id.to_string(),
                                status: "ready".to_string(),
                                active_sessions: Some(0),
                                message: None,
                            },
                        );
                    }
                }
            }
            rx
        });
        let res = prepare_fut.await;
        rx = ack_task.await.expect("ack join");
        assert!(res.is_ok());
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "possible missed wakeup, took {:?}",
            start.elapsed()
        );
    }

    h.stop().await;
}

#[tokio::test]
async fn dsh_endpoints_enforce_scopes_isolation_and_emit_events() {
    let dsh_tmp = tempfile::tempdir().expect("dsh tempdir");
    let root = dsh_tmp.path();
    fs::create_dir_all(root.join("profiles/desktop/node_modules/billion-context")).unwrap();
    fs::create_dir_all(root.join("profiles/acp")).unwrap();

    let desktop_pkg = json!({
        "name": "dsh-profile-desktop",
        "private": true,
        "dependencies": {
            "billion-context": "^0.2.0",
            "dsh-whale-widget": "^0.5.0"
        },
        "dsh": {
            "profile": {
                "bundles": [
                    "@deepseek-ai/dsh-base",
                    "@deepseek-ai/dsh-web-app",
                    "@deepseek-ai/dsh-desktop-host",
                    "billion-context",
                    "dsh-whale-widget"
                ]
            }
        }
    });
    let desktop_pkg_bytes = serde_json::to_vec_pretty(&desktop_pkg).unwrap();
    fs::write(root.join("profiles/desktop/package.json"), &desktop_pkg_bytes).unwrap();
    let desktop_patch = "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        baseURL: https://desktop.example/v1\n        models: []\n";
    fs::write(root.join("profiles/desktop/cordis.patch.yml"), desktop_patch).unwrap();

    let acp_pkg = json!({
        "name": "dsh-profile-acp",
        "private": true,
        "dependencies": {},
        "dsh": {
            "profile": {
                "bundles": ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-acp-app"]
            }
        }
    });
    fs::write(
        root.join("profiles/acp/package.json"),
        serde_json::to_vec_pretty(&acp_pkg).unwrap(),
    )
    .unwrap();
    let acp_patch = "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        baseURL: https://acp.example/v1\n        models: []\n";
    fs::write(root.join("profiles/acp/cordis.patch.yml"), acp_patch).unwrap();

    // 1) Bridge without `plugins` scope rejects plugin sync with 403 SCOPE_DENIED.
    let h_no_plugins =
        TestHarness::start_with_dsh(vec![BridgeScope::Read, BridgeScope::Switch], root.to_path_buf())
            .await;
    let caps: Value = h_no_plugins
        .client
        .get(format!("{}/v1/capabilities", h_no_plugins.base_url))
        .bearer_auth(&h_no_plugins.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(caps["dsh_available"], true);
    assert_eq!(caps["dsh_endpoints"], true);

    let denied = h_no_plugins
        .client
        .post(format!("{}/v1/dsh/plugins/sync", h_no_plugins.base_url))
        .bearer_auth(&h_no_plugins.token)
        .json(&json!({ "target_profile": "acp", "plugin_ids": ["billion-context"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied_body: Value = denied.json().await.unwrap();
    assert_eq!(denied_body["error"]["code"], "SCOPE_DENIED");
    h_no_plugins.stop().await;

    // 2) Full scopes: exercise profiles, align, plugins, 422 errors, and SSE events.
    let h = TestHarness::start_with_dsh(
        vec![BridgeScope::Read, BridgeScope::Switch, BridgeScope::Plugins],
        root.to_path_buf(),
    )
    .await;

    let sse_resp = h
        .client
        .get(format!("{}/v1/events", h.base_url))
        .bearer_auth(&h.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let mut sse_stream = sse_resp.bytes_stream();
    let mut sse_buf = String::new();
    tokio::time::sleep(Duration::from_millis(60)).await;

    let profiles: Value = h
        .client
        .get(format!("{}/v1/dsh/profiles", h.base_url))
        .bearer_auth(&h.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(profiles["active_profile"], "acp");
    assert_eq!(profiles["diverged"], true);

    // Mutating desktop returns 422 READ_ONLY_PROFILE.
    let ro_res = h
        .client
        .post(format!("{}/v1/dsh/profiles", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "action": "switch", "name": "desktop" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ro_res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let ro_body: Value = ro_res.json().await.unwrap();
    assert_eq!(ro_body["error"]["code"], "READ_ONLY_PROFILE");

    // Create + switch CLI profile emits dsh.profile_switched.
    let created: Value = h
        .client
        .post(format!("{}/v1/dsh/profiles", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "action": "create", "name": "worker-1", "base_profile": "desktop" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(created["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "worker-1"));
    assert!(
        created["revision"].as_u64().unwrap() > profiles["revision"].as_u64().unwrap(),
        "create_profile should bump revision"
    );
    let (_, create_evt) = read_next_sse_event(
        &mut sse_stream,
        &mut sse_buf,
        "config.changed",
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(create_evt["app"], "dsh");
    assert_eq!(create_evt["action"], "create_profile");

    let switched: Value = h
        .client
        .post(format!("{}/v1/dsh/profiles", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "action": "switch", "name": "worker-1" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(switched["active_profile"], "worker-1");
    let (_, sw_evt) = read_next_sse_event(
        &mut sse_stream,
        &mut sse_buf,
        "dsh.profile_switched",
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(sw_evt["from_profile"], "acp");
    assert_eq!(sw_evt["to_profile"], "worker-1");

    // Align skips desktop and updates acp.
    let aligned: Value = h
        .client
        .post(format!("{}/v1/dsh/align", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "dry_run": false }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(aligned["updated_profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "acp"));
    assert!(
        aligned["revision"].as_u64().unwrap() > switched["revision"].as_u64().unwrap(),
        "align_profiles with updates should bump revision"
    );
    let (_, align_evt) = read_next_sse_event(
        &mut sse_stream,
        &mut sse_buf,
        "config.changed",
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(align_evt["app"], "dsh");
    assert_eq!(align_evt["action"], "align_profiles");
    assert!(align_evt["updated_profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "acp"));
    assert_eq!(
        fs::read_to_string(root.join("profiles/desktop/cordis.patch.yml")).unwrap(),
        desktop_patch
    );

    // Whitespace-only body to POST /v1/dsh/align succeeds cleanly.
    let ws_align: Value = h
        .client
        .post(format!("{}/v1/dsh/align", h.base_url))
        .bearer_auth(&h.token)
        .header("content-type", "application/json")
        .body("   \n")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ws_align["updated_profiles"], json!([]));
    assert_eq!(ws_align["revision"], aligned["revision"]);

    // GET /v1/dsh/plugins classifies ui_only_excluded and syncable.
    let plugins: Value = h
        .client
        .get(format!("{}/v1/dsh/plugins?target_profile=acp", h.base_url))
        .bearer_auth(&h.token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let list = plugins["plugins"].as_array().unwrap();
    assert_eq!(
        list.iter().find(|p| p["id"] == "dsh-whale-widget").unwrap()["classification"],
        "ui_only_excluded"
    );
    assert_eq!(
        list.iter().find(|p| p["id"] == "billion-context").unwrap()["classification"],
        "syncable"
    );

    // Syncing UI-only plugin returns 422 DISALLOWED_PLUGIN.
    let bad_sync = h
        .client
        .post(format!("{}/v1/dsh/plugins/sync", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "target_profile": "acp", "plugin_ids": ["dsh-whale-widget"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sync.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let bad_sync_body: Value = bad_sync.json().await.unwrap();
    assert_eq!(bad_sync_body["error"]["code"], "DISALLOWED_PLUGIN");

    // Syncing allowlisted plugin succeeds, emits dsh.plugins_changed, and leaves desktop untouched.
    let good_sync: Value = h
        .client
        .post(format!("{}/v1/dsh/plugins/sync", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "target_profile": "acp", "plugin_ids": ["billion-context"] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(good_sync["added"], json!(["billion-context"]));
    let (_, plug_evt) = read_next_sse_event(
        &mut sse_stream,
        &mut sse_buf,
        "dsh.plugins_changed",
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(plug_evt["profile"], "acp");
    assert_eq!(plug_evt["added"], json!(["billion-context"]));
    assert_eq!(
        fs::read(root.join("profiles/desktop/package.json")).unwrap(),
        desktop_pkg_bytes
    );

    // No-op sync emits no dsh.plugins_changed event and keeps revision unchanged.
    let noop_sync: Value = h
        .client
        .post(format!("{}/v1/dsh/plugins/sync", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "target_profile": "acp", "plugin_ids": ["billion-context"] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(noop_sync["added"], json!([]));
    assert_eq!(noop_sync["removed"], json!([]));
    assert_eq!(noop_sync["revision"], good_sync["revision"]);
    let extra_event = tokio::time::timeout(Duration::from_millis(250), async {
        read_next_sse_event(
            &mut sse_stream,
            &mut sse_buf,
            "dsh.plugins_changed",
            Duration::from_secs(2),
        )
        .await
    })
    .await;
    assert!(
        extra_event.is_err(),
        "no-op plugin sync must not emit dsh.plugins_changed"
    );

    drop(sse_stream);
    h.stop().await;
}

#[tokio::test]
async fn smoke_bridge_script_passes_against_live_rust_bridge() {
    let script_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/smoke-bridge.mjs");
    if !script_path.is_file() {
        eprintln!(
            "Skipping smoke-bridge test: script not found at {}",
            script_path.display()
        );
        return;
    }

    let dsh_tmp = tempfile::tempdir().expect("dsh tempdir");
    let root = dsh_tmp.path();
    fs::create_dir_all(root.join("profiles/desktop/node_modules/billion-context")).unwrap();
    fs::create_dir_all(root.join("profiles/acp")).unwrap();
    fs::write(
        root.join("profiles/desktop/package.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "dsh-profile-desktop",
            "private": true,
            "dependencies": {
                "billion-context": "^0.2.0",
                "dsh-whale-widget": "^0.5.0"
            },
            "dsh": {
                "profile": {
                    "bundles": [
                        "@deepseek-ai/dsh-base",
                        "@deepseek-ai/dsh-web-app",
                        "@deepseek-ai/dsh-desktop-host",
                        "billion-context",
                        "dsh-whale-widget"
                    ]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("profiles/desktop/cordis.patch.yml"),
        "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        baseURL: https://desktop.example/v1\n        models: []\n",
    )
    .unwrap();
    fs::write(
        root.join("profiles/acp/package.json"),
        serde_json::to_vec_pretty(&json!({
            "name": "dsh-profile-acp",
            "private": true,
            "dependencies": {},
            "dsh": {
                "profile": {
                    "bundles": ["@deepseek-ai/dsh-base", "@deepseek-ai/dsh-acp-app"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        root.join("profiles/acp/cordis.patch.yml"),
        "- id: llm-pi-ai\n  config:\n    providers:\n      p:\n        api: openai-completions\n        baseURL: https://acp.example/v1\n        models: []\n",
    )
    .unwrap();

    let h = TestHarness::start_with_dsh(
        vec![BridgeScope::Read, BridgeScope::Switch, BridgeScope::Plugins],
        root.to_path_buf(),
    )
    .await;

    let claude_secret = "sk-ant-smoke-sentinel-4242";
    let agy_secret = "AIzaSmokeSentinelKey9999";
    let claude_provider = Provider::with_id(
        "claude-smoke-tp".to_string(),
        "Claude Smoke TP".to_string(),
        json!({
            "env": {
                "ANTHROPIC_AUTH_TOKEN": claude_secret,
                "ANTHROPIC_BASE_URL": "https://example.invalid"
            }
        }),
        None,
    );
    h.state
        .db
        .save_provider(&AppType::Claude, &claude_provider)
        .expect("save claude smoke provider");
    let agy_provider = Provider::with_id(
        "agy-smoke-tp".to_string(),
        "AGY Smoke TP".to_string(),
        json!({
            "gateway": {
                "url": "https://example.invalid/agy",
                "apiKey": agy_secret,
                "wireProtocol": "genai"
            }
        }),
        None,
    );
    h.state
        .db
        .save_provider(&AppType::Agy, &agy_provider)
        .expect("save agy smoke provider");

    #[cfg(windows)]
    {
        let acl_out = std::process::Command::new("icacls")
            .arg(&h.discovery_path)
            .output()
            .expect("run icacls");
        assert!(acl_out.status.success(), "icacls failed");
        let acl_text = String::from_utf8_lossy(&acl_out.stdout);
        println!("ICACLS:\n{acl_text}");
        let lower = acl_text.to_ascii_lowercase();
        assert!(
            !lower.contains("everyone"),
            "bridge.json ACL unexpectedly grants Everyone: {acl_text}"
        );
        assert!(
            !lower.contains(r"builtin\users"),
            "bridge.json ACL unexpectedly grants BUILTIN\\Users: {acl_text}"
        );
        assert!(
            !lower.contains(r"nt authority\authenticated users"),
            "bridge.json ACL unexpectedly grants Authenticated Users: {acl_text}"
        );
    }

    let smoke_out = tokio::process::Command::new("node")
        .arg(&script_path)
        .arg("--discovery-path")
        .arg(&h.discovery_path)
        .output()
        .await
        .expect("run smoke-bridge.mjs");
    let stdout = String::from_utf8_lossy(&smoke_out.stdout);
    let stderr = String::from_utf8_lossy(&smoke_out.stderr);
    println!("SMOKE_STDOUT:\n{stdout}");
    if !stderr.is_empty() {
        println!("SMOKE_STDERR:\n{stderr}");
    }
    assert!(
        smoke_out.status.success(),
        "smoke-bridge.mjs failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
        smoke_out.status
    );
    assert!(
        stdout.contains("Summary: 15 passed, 0 failed"),
        "expected 15 passed, 0 failed; got:\n{stdout}"
    );
    assert!(!stdout.contains(claude_secret), "claude secret leaked");
    assert!(!stdout.contains(agy_secret), "agy secret leaked");

    h.stop().await;
}

#[tokio::test]
async fn round2_sanitize_bridge_text_and_error_classification() {
    let cases = [
        ("token sk-proj-abc123XYZ done", "sk-proj-abc123XYZ"),
        ("key=xai-secret987654321", "xai-secret987654321"),
        ("ghp_1234567890abcdef", "ghp_1234567890abcdef"),
        ("gho_secretTokenHere", "gho_secretTokenHere"),
        ("ghu_userTokenHere", "ghu_userTokenHere"),
        ("github_pat_11ABCDEF_xyz", "github_pat_11ABCDEF_xyz"),
        ("AIzaSyFakeKeyValue12345", "AIzaSyFakeKeyValue12345"),
        ("ya29.fakeOAuthAccessToken", "ya29.fakeOAuthAccessToken"),
        ("1//0gFakeRefreshToken", "1//0gFakeRefreshToken"),
        ("authorization: bearer super-secret-jwt", "super-secret-jwt"),
        ("authorization: basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ];
    for (input, secret) in cases {
        let out = super::providers::sanitize_bridge_text(input);
        assert!(
            !out.contains(secret),
            "secret '{secret}' leaked from '{input}' -> '{out}'"
        );
        assert!(out.contains("[REDACTED]"), "missing [REDACTED] for '{input}' -> '{out}'");
    }

    let remove_err = super::providers::map_controller_error(
        "默认供应商不能移除，请先把别的供应商设为默认 (The default provider cannot be removed; set another provider as the default first)".to_string(),
        42,
    );
    assert_eq!(remove_err.status, StatusCode::CONFLICT);
    assert_eq!(remove_err.code, "MODE_CONFLICT");

    let proto_err = super::providers::map_controller_error(
        "\"foo\" speaks a different protocol from the default provider \"bar\" and cannot join the aggregation".to_string(),
        42,
    );
    assert_eq!(proto_err.status, StatusCode::CONFLICT);
    assert_eq!(proto_err.code, "MODE_CONFLICT");

    let unsupported_err = super::providers::map_controller_error(
        "gemini does not support aggregated models".to_string(),
        42,
    );
    assert_eq!(unsupported_err.status, StatusCode::BAD_REQUEST);
    assert_eq!(unsupported_err.code, "INVALID_REQUEST");
}

#[tokio::test]
async fn round2_prepare_guard_cleans_up_on_cancel() {
    let h = TestHarness::start(vec![BridgeScope::Read, BridgeScope::Switch]).await;
    let hosts = h.bridge.hosts().await.expect("hosts");
    let reg = hosts
        .register(
            super::types::HostRegisterRequest {
                host_name: "cancel-test".to_string(),
                host_version: None,
                apps: vec!["claude".to_string()],
                supports_prepare: true,
            },
            true,
        )
        .expect("register");
    let (_replay, _gap, _rx, _guard) = hosts.subscribe(Some(reg.host_id), None);

    let hosts_wait = Arc::clone(&hosts);
    let task = tokio::spawn(async move {
        let _ = hosts_wait
            .prepare_switch("claude", Some("a".into()), "b", 2500, false)
            .await;
    });

    tokio::time::timeout(Duration::from_secs(1), async {
        while hosts.pending_prepare_count() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("pending_prepare never registered");

    task.abort();
    let _ = task.await;
    assert_eq!(
        hosts.pending_prepare_count(),
        0,
        "PendingPrepareGuard leaked entry after task cancellation"
    );
    h.stop().await;
}

#[tokio::test]
async fn round2_reconfigure_and_persist_rolls_back_on_error() {
    let h = TestHarness::start(vec![BridgeScope::Read, BridgeScope::Switch]).await;
    let before = h.bridge.status().await;
    assert!(before.running);
    assert_eq!(before.scopes, vec![BridgeScope::Read, BridgeScope::Switch]);

    let next_cfg = BridgeConfig {
        enabled: true,
        scopes: vec![BridgeScope::Read],
        prepare_timeout_ms: 2500,
    };
    let err = h
        .bridge
        .reconfigure_and_persist(next_cfg, |_| {
            Err(crate::error::AppError::Config("simulated persist failure".into()))
        })
        .await
        .expect_err("expected persist failure");
    assert!(err.to_string().contains("simulated persist failure"));

    let after = h.bridge.status().await;
    assert!(after.running, "bridge should remain running after rollback");
    assert_eq!(
        after.scopes,
        vec![BridgeScope::Read, BridgeScope::Switch],
        "previous scopes should be restored after rollback"
    );
    h.stop().await;
}

#[tokio::test]
async fn codebuddy_official_switch_list_and_additive_guards() {
    let cb_tmp = tempfile::tempdir().expect("cb tempdir");
    let data_dir = cb_tmp.path().join("data");
    let auth_dir = cb_tmp.path().join("auth");
    let config_dir = cb_tmp.path().join("config");
    fs::create_dir_all(&data_dir).expect("mkdir data");
    fs::create_dir_all(&auth_dir).expect("mkdir auth");
    fs::create_dir_all(&config_dir).expect("mkdir config");

    let future_exp = chrono::Utc::now().timestamp_millis() + 3_600_000;
    let raw_u1 = json!({
        "account": { "uid": "u1", "domain": "www.codebuddy.cn", "nickname": "Alice CN" },
        "auth": {
            "accessToken": "sk-secret-cb-token-u1",
            "refreshToken": "rt-secret-cb-u1",
            "domain": "www.codebuddy.cn",
            "expiresAt": future_exp,
            "refreshExpiresAt": future_exp
        }
    })
    .to_string();
    let raw_u2 = json!({
        "account": { "uid": "u2", "domain": "www.codebuddy.ai", "nickname": "Bob INTL" },
        "auth": {
            "accessToken": "sk-secret-cb-token-u2",
            "refreshToken": "rt-secret-cb-u2",
            "domain": "www.codebuddy.ai",
            "expiresAt": future_exp,
            "refreshExpiresAt": future_exp
        }
    })
    .to_string();

    let store_json = json!({
        "version": 1,
        "accounts": {
            "u1@www.codebuddy.cn": {
                "uid": "u1",
                "domain": "www.codebuddy.cn",
                "nickname": "Alice CN",
                "refresh_expires_at": future_exp,
                "raw": raw_u1,
                "authenticated_at": 1700000000
            },
            "u2@www.codebuddy.ai": {
                "uid": "u2",
                "domain": "www.codebuddy.ai",
                "nickname": "Bob INTL",
                "refresh_expires_at": future_exp,
                "raw": raw_u2,
                "authenticated_at": 1700000001
            }
        }
    });
    fs::write(
        data_dir.join("codebuddy_accounts.json"),
        serde_json::to_string(&store_json).expect("serialize store"),
    )
    .expect("write store");
    fs::write(auth_dir.join(CREDENTIAL_FILENAME), &raw_u1).expect("write initial live auth");

    let manager = Arc::new(CodebuddyAccountManager::with_dirs(
        data_dir,
        auth_dir.clone(),
        Some(config_dir),
    ));
    let h = TestHarness::start_with_codebuddy(
        vec![BridgeScope::Read, BridgeScope::Switch],
        Arc::clone(&manager),
    )
    .await;

    let card1_id = "codebuddy-official-acct-u1".to_string();
    let card2_id = "codebuddy-official-acct-u2".to_string();
    let custom_id = "codebuddy-custom-deepseek".to_string();

    let mut card1 = Provider::with_id(card1_id.clone(), "Alice CN".into(), json!({}), None);
    card1.category = Some("official".into());
    card1.meta = Some(
        serde_json::from_value(json!({
            "authBinding": {
                "source": "managed_account",
                "authProvider": "codebuddy_oauth",
                "accountId": "u1@www.codebuddy.cn"
            }
        }))
        .expect("meta1"),
    );

    let mut card2 = Provider::with_id(card2_id.clone(), "Bob INTL".into(), json!({}), None);
    card2.category = Some("official".into());
    card2.meta = Some(
        serde_json::from_value(json!({
            "authBinding": {
                "source": "managed_account",
                "authProvider": "codebuddy_oauth",
                "accountId": "u2@www.codebuddy.ai"
            }
        }))
        .expect("meta2"),
    );

    let custom = Provider::with_id(
        custom_id.clone(),
        "DeepSeek Custom".into(),
        json!({ "url": "https://api.deepseek.com/v1/chat/completions", "apiKey": "sk-custom-secret" }),
        None,
    );

    h.state
        .db
        .save_provider(&AppType::Codebuddy, &card1)
        .expect("save card1");
    h.state
        .db
        .save_provider(&AppType::Codebuddy, &card2)
        .expect("save card2");
    h.state
        .db
        .save_provider(&AppType::Codebuddy, &custom)
        .expect("save custom");

    // 1. Mode reports additive with direct_provider_id pointing at active official card1.
    let mode_resp: AppModeResponse = h
        .client
        .get(format!("{}/v1/apps/codebuddy/mode", h.base_url))
        .bearer_auth(&h.token)
        .send()
        .await
        .expect("mode request")
        .json()
        .await
        .expect("mode json");
    assert_eq!(mode_resp.mode, "additive");
    assert!(mode_resp.additive);
    assert_eq!(mode_resp.direct_provider_id.as_deref(), Some(card1_id.as_str()));

    // 2. Providers list marks card1 active, both official cards switchable, custom card non-switchable, and leaks no tokens.
    let raw_providers = h
        .client
        .get(format!("{}/v1/apps/codebuddy/providers", h.base_url))
        .bearer_auth(&h.token)
        .send()
        .await
        .expect("providers request")
        .text()
        .await
        .expect("providers text");
    assert!(!raw_providers.contains("sk-secret-cb-token"));
    assert!(!raw_providers.contains("rt-secret-cb-"));
    assert!(!raw_providers.contains("sk-custom-secret"));

    let list: ProvidersResponse = serde_json::from_str(&raw_providers).expect("providers json");
    let p1 = list.providers.iter().find(|p| p.id == card1_id).expect("p1");
    let p2 = list.providers.iter().find(|p| p.id == card2_id).expect("p2");
    let pc = list.providers.iter().find(|p| p.id == custom_id).expect("pc");

    assert!(p1.state.is_direct_current);
    assert!(p1.capabilities.can_direct);
    assert_eq!(p1.account_key.as_deref(), Some("u1@www.codebuddy.cn"));
    assert_eq!(p1.account_domain.as_deref(), Some("www.codebuddy.cn"));

    assert!(!p2.state.is_direct_current);
    assert!(p2.capabilities.can_direct);
    assert_eq!(p2.account_key.as_deref(), Some("u2@www.codebuddy.ai"));
    assert_eq!(p2.account_domain.as_deref(), Some("www.codebuddy.ai"));

    assert!(!pc.capabilities.can_direct);
    assert!(!pc.state.is_direct_current);
    assert_eq!(pc.account_key, None);

    // 3. Switching a custom additive model card returns 409 MODE_CONFLICT.
    let conflict_resp = h
        .client
        .post(format!("{}/v1/apps/codebuddy/switch", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({ "provider_id": custom_id, "force": false }))
        .send()
        .await
        .expect("custom switch");
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
    let conflict_body: Value = conflict_resp.json().await.expect("conflict json");
    assert_eq!(conflict_body["error"]["code"], "MODE_CONFLICT");

    // 4. Register host with SSE, switch to official card2, verify prepare -> committed and live auth updated.
    let reg: HostRegisterResponse = h
        .client
        .post(format!("{}/v1/hosts/register", h.base_url))
        .bearer_auth(&h.token)
        .json(&json!({
            "host_name": "paseo-test",
            "host_version": "0.23.0",
            "apps": ["codebuddy"],
            "supports_prepare": true
        }))
        .send()
        .await
        .expect("register")
        .json()
        .await
        .expect("register json");

    let sse_resp = h
        .client
        .get(format!("{}/v1/events?host_id={}", h.base_url, reg.host_id))
        .bearer_auth(&h.token)
        .send()
        .await
        .expect("sse open");
    let mut stream = sse_resp.bytes_stream();
    let mut buf = String::new();

    let base_url = h.base_url.clone();
    let token = h.token.clone();
    let client = h.client.clone();
    let card2_target = card2_id.clone();
    let switch_task = tokio::spawn(async move {
        client
            .post(format!("{base_url}/v1/apps/codebuddy/switch"))
            .bearer_auth(&token)
            .json(&json!({ "provider_id": card2_target, "force": false }))
            .send()
            .await
            .expect("switch card2")
    });

    let (_, prepare_data) =
        read_next_sse_event(&mut stream, &mut buf, "switch.prepare", Duration::from_secs(2)).await;
    assert_eq!(prepare_data["app"], "codebuddy");
    let switch_id = prepare_data["switch_id"].as_str().expect("switch_id").to_string();

    let ack_resp = h
        .client
        .post(format!("{}/v1/hosts/{}/ack", h.base_url, reg.host_id))
        .bearer_auth(&h.token)
        .json(&json!({ "switch_id": switch_id, "status": "ready", "active_sessions": 0 }))
        .send()
        .await
        .expect("ack");
    assert_eq!(ack_resp.status(), StatusCode::OK);

    let switch_resp = switch_task.await.expect("switch join");
    assert_eq!(switch_resp.status(), StatusCode::OK);
    let switch_body: Value = switch_resp.json().await.expect("switch json");
    assert_eq!(switch_body["active_provider_id"], card2_id);

    let (_, committed_data) = read_next_sse_event(
        &mut stream,
        &mut buf,
        "switch.committed",
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(committed_data["app"], "codebuddy");
    assert_eq!(committed_data["active_provider_id"], card2_id);

    let live_text = fs::read_to_string(auth_dir.join(CREDENTIAL_FILENAME)).expect("read live auth");
    assert!(live_text.contains("\"uid\":\"u2\"") || live_text.contains("\"uid\": \"u2\""));

    let mode_after: AppModeResponse = h
        .client
        .get(format!("{}/v1/apps/codebuddy/mode", h.base_url))
        .bearer_auth(&h.token)
        .send()
        .await
        .expect("mode after")
        .json()
        .await
        .expect("mode after json");
    assert_eq!(mode_after.direct_provider_id.as_deref(), Some(card2_id.as_str()));

    h.stop().await;
}
