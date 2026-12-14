//! `bot-host` 端到端集成测试：覆盖 Kastron Webhook 验签/去重/op=13、Admin API 鉴权、
//! 物理隔离 WS Broker 握手与 `-32010 CAPABILITY_DENIED`、`/internal/media` + `/media/{id}` HMAC 验签、
//! `/ext/{plugin_id}/{*path}` 转发、GitHub 双密钥 Webhook 轮换与 `/oauth/github/guide` 安全头。

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bot_core::{
    BotConfig, GithubConfig, HostConfig, MediaConfig, SecretCipher, SecretString, ServerConfig,
    StorageConfig,
};
use bot_host::{HostRuntime, build_kastron_app};
use bot_identity_github::sign_github_webhook_body;
use bot_rpc_schema::{
    Capability, CommandRoute, HttpForwardResult, HttpMountConfig, MediaPublicUrlParams,
    MediaPublicUrlResult, MediaRegisterFileResult, PROTOCOL_VERSION, PluginHeartbeatParams,
    PluginHelloParams, PluginLimits, PluginManifest, PluginRegisterParams, RestartMode,
    RestartPolicy, RpcFrame, RpcId, RpcRequest, RpcResponse, error_codes, methods,
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use kastron::KastronServer;
use qq_official_client::{
    HEADER_BOT_APPID, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_callback_verify,
    sign_webhook_request,
};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hx-host-{prefix}-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn sleeper_command() -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        let sys = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_owned());
        (
            format!(r"{sys}\System32\cmd.exe"),
            vec![
                "/C".to_owned(),
                r"echo TOK=%BOT_PLUGIN_TOKEN%& %SYSTEMROOT%\System32\ping.exe -n 25 127.0.0.1 >nul"
                    .to_owned(),
            ],
        )
    }
    #[cfg(not(windows))]
    {
        (
            "/bin/sh".to_owned(),
            vec![
                "-c".to_owned(),
                "echo TOK=$BOT_PLUGIN_TOKEN; sleep 25".to_owned(),
            ],
        )
    }
}

async fn start_test_host(dir: &TempDir) -> (String, HostRuntime, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind public");
    let pub_addr = listener.local_addr().expect("local addr");
    let pub_base = format!("http://{pub_addr}");

    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: pub_addr.to_string(),
            public_base_url: Some(pub_base.clone()),
            admin_tokens: vec![SecretString::new("adm_secret_token_e2e")],
            enable_openapi: true,
            webhook_max_skew_secs: 300,
            ..Default::default()
        },
        storage: StorageConfig {
            db_path: dir.path.join("host.db"),
            plugins_dir: dir.path.join("plugins"),
            plugins_data_dir: dir.path.join("data/plugins"),
            media_dir: dir.path.join("data/media"),
            ..Default::default()
        },
        bots: vec![BotConfig {
            id: "main".to_owned(),
            app_id: "10203040".to_owned(),
            app_secret: Some(SecretString::new("qq_bot_test_secret_123456")),
            app_secret_env: None,
            sandbox: true,
            api_base_url: Some("http://127.0.0.1:1".to_owned()),
            token_url: Some("http://127.0.0.1:1/token".to_owned()),
            default_render_mode: Default::default(),
            markdown_template_id: None,
            template_param_mapping: None,
            enabled: true,
        }],
        media: MediaConfig {
            max_upload_bytes: 1024 * 1024,
            signed_url_ttl_secs: 300,
            ..Default::default()
        },
        github: GithubConfig {
            enabled: true,
            client_id: Some("Iv1.test_client".to_owned()),
            client_secret: Some(SecretString::new("gh_client_secret")),
            webhook_secret: Some(SecretString::new("gh_wh_new_v2")),
            webhook_secret_previous: Some(SecretString::new("gh_wh_old_v1")),
            bot_display_name: Some("Hx-qqbot E2E".to_owned()),
            ..Default::default()
        },
        ..Default::default()
    };

    let master_key = SecretCipher::generate_key().expect("key");
    let runtime = HostRuntime::bootstrap(cfg, *master_key, None, None)
        .await
        .expect("bootstrap");
    let app = build_kastron_app(runtime.state.clone()).expect("build kastron app");

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = KastronServer::new(listener, app)
            .drain_timeout(Duration::from_secs(2))
            .run_with_graceful_shutdown(async move {
                let _ = stop_rx.await;
            })
            .await;
    });

    (pub_base, runtime, stop_tx)
}

async fn spawn_and_read_token(runtime: &HostRuntime, dir: &TempDir, plugin_id: &str) -> String {
    let pdir = dir.path.join("plugins").join(plugin_id);
    std::fs::create_dir_all(&pdir).unwrap();
    let (cmd, args) = sleeper_command();
    let manifest = PluginManifest {
        id: plugin_id.to_owned(),
        name: "Demo Sidecar".to_owned(),
        version: "0.1.0".to_owned(),
        description: "e2e".to_owned(),
        command: cmd,
        args,
        cwd: None,
        enabled: true,
        // 故意不授予 `kv:rw`，用于验证 `-32010 CAPABILITY_DENIED` 拒绝！
        capabilities: vec![
            Capability::QqSendPassive,
            Capability::MediaUpload,
            Capability::MediaPublicUrl,
            Capability::HttpMount,
        ],
        bot_filter: vec![],
        env_allowlist: vec![],
        http_mount: Some(HttpMountConfig {
            prefix: format!("/ext/{plugin_id}"),
            max_body_bytes: Some(65536),
            require_auth: false,
            allowed_methods: vec!["POST".to_owned()],
        }),
        restart: RestartPolicy {
            mode: RestartMode::Never,
            ..Default::default()
        },
        limits: PluginLimits::default(),
    };
    runtime
        .state
        .supervisor
        .register_plugin(&pdir, manifest)
        .unwrap();
    runtime
        .state
        .supervisor
        .start_plugin(plugin_id)
        .await
        .unwrap();

    for _ in 0..80 {
        for entry in runtime.state.supervisor.recent_logs(plugin_id, 10) {
            if let Some(tok) = entry.line.trim().strip_prefix("TOK=") {
                if tok.starts_with("hxpt_") {
                    return tok.to_owned();
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("timed out waiting for child process to emit BOT_PLUGIN_TOKEN");
}

#[tokio::test]
async fn host_e2e_webhook_admin_oauth_and_isolated_sidecar_broker() {
    let dir = TempDir::new("e2e");
    let (base, runtime, pub_stop) = start_test_host(&dir).await;
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // 确认内部 WS 与 Media 端口与公网端口物理隔离
    assert!(
        !runtime
            .state
            .rpc_ws_url
            .contains(&base.replace("http://", ""))
    );
    assert!(
        !runtime
            .state
            .media_http_url
            .contains(&base.replace("http://", ""))
    );

    // 1. GET /health
    let health = http.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(health.status(), 200);
    let h_json: Value = health.json().await.unwrap();
    assert_eq!(h_json["bots"], 1);

    // 2. QQ Webhook op=13 回调验证 + 伪造签名 401 + 错误 X-Bot-Appid 401
    let secret = "qq_bot_test_secret_123456";
    let ts = Utc::now().timestamp().to_string();
    let verify_body = serde_json::to_vec(&json!({
        "op": 13,
        "d": { "plain_token": "pt_verify_42", "event_ts": ts }
    }))
    .unwrap();
    let verify_sig = sign_webhook_request(secret, &ts, &verify_body);

    let r_v = http
        .post(format!("{base}/webhook/qq/main"))
        .header("content-type", "application/json")
        .header(HEADER_BOT_APPID, "10203040")
        .header(HEADER_TIMESTAMP, &ts)
        .header(HEADER_SIGNATURE, &verify_sig)
        .body(verify_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_v.status(), 200);
    let expected_v = sign_callback_verify(secret, "pt_verify_42", &ts);
    let got_v: Value = r_v.json().await.unwrap();
    assert_eq!(got_v["plain_token"], expected_v.plain_token);
    assert_eq!(got_v["signature"], expected_v.signature);

    // 伪造签名 -> 401
    let bad_sig = http
        .post(format!("{base}/webhook/qq/main"))
        .header(HEADER_BOT_APPID, "10203040")
        .header(HEADER_TIMESTAMP, &ts)
        .header(HEADER_SIGNATURE, "00".repeat(64))
        .body(verify_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sig.status(), 401);

    // 错误 AppID -> 401
    let bad_app = http
        .post(format!("{base}/webhook/qq/main"))
        .header(HEADER_BOT_APPID, "99999999")
        .header(HEADER_TIMESTAMP, &ts)
        .header(HEADER_SIGNATURE, &verify_sig)
        .body(verify_body)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_app.status(), 401);

    // 3. Admin API 401 vs 200（含受保护 OpenAPI）
    assert_eq!(
        http.get(format!("{base}/admin/plugins"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base}/admin/plugins"))
            .bearer_auth("wrong_token")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base}/openapi.json"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base}/admin/plugins"))
            .bearer_auth("adm_secret_token_e2e")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{base}/openapi.json"))
            .bearer_auth("adm_secret_token_e2e")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let grant = http
        .post(format!("{base}/admin/rbac/grant"))
        .bearer_auth("adm_secret_token_e2e")
        .json(&json!({ "bot_id": "main", "openid": "ADMIN_U1", "role": "admin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(grant.status(), 200);
    let rbac_res: Value = http
        .get(format!("{base}/admin/rbac?bot_id=main&openid=ADMIN_U1"))
        .bearer_auth("adm_secret_token_e2e")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rbac_res["roles"], json!(["admin"]));

    // 4. GET /oauth/github/guide 安全响应头校验
    let guide = http
        .get(format!("{base}/oauth/github/guide?theme=dark"))
        .send()
        .await
        .unwrap();
    assert_eq!(guide.status(), 200);
    let gh = guide.headers();
    assert!(gh.get("content-security-policy").is_some());
    assert_eq!(gh.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(gh.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(gh.get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(gh.get("cache-control").unwrap(), "no-store");
    assert!(guide.text().await.unwrap().contains("Hx-qqbot E2E"));

    // 5. 真实 Supervisor 拉起隔离测试子进程，拿一次性内存令牌连接 WS Broker
    let token = spawn_and_read_token(&runtime, &dir, "demo").await;

    // 5a. 错误令牌 WS Upgrade 必须被拒绝
    let mut bad_ws_req = runtime
        .state
        .rpc_ws_url
        .as_str()
        .into_client_request()
        .unwrap();
    bad_ws_req
        .headers_mut()
        .insert("x-plugin-id", "demo".parse().unwrap());
    bad_ws_req
        .headers_mut()
        .insert("authorization", "Bearer hxpt_wrong".parse().unwrap());
    assert!(tokio_tungstenite::connect_async(bad_ws_req).await.is_err());

    // 5b. 正确令牌建连 + plugin.hello + plugin.register + 未授权 kv.set -> -32010
    let mut ws_req = runtime
        .state
        .rpc_ws_url
        .as_str()
        .into_client_request()
        .unwrap();
    ws_req
        .headers_mut()
        .insert("x-plugin-id", "demo".parse().unwrap());
    ws_req
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("ws connect");

    let hello_req = RpcFrame::Request(RpcRequest::request(
        1i64,
        methods::PLUGIN_HELLO,
        serde_json::to_value(PluginHelloParams {
            plugin_id: "demo".to_owned(),
            token: token.clone(),
            protocol_version: PROTOCOL_VERSION.to_owned(),
            sdk_name: "e2e-test".to_owned(),
            sdk_version: "0.1.0".to_owned(),
            plugin_version: "0.1.0".to_owned(),
        })
        .unwrap(),
    ));
    ws.send(Message::Text(serde_json::to_string(&hello_req).unwrap()))
        .await
        .unwrap();
    let hello_resp = read_rpc_response(&mut ws).await;
    assert!(hello_resp.error.is_none());

    // 未声明 kv:rw -> -32010 CAPABILITY_DENIED
    let kv_req = RpcFrame::Request(RpcRequest::request(
        2i64,
        methods::KV_SET,
        json!({ "key": "k", "value": "v" }),
    ));
    ws.send(Message::Text(serde_json::to_string(&kv_req).unwrap()))
        .await
        .unwrap();
    let kv_resp = read_rpc_response(&mut ws).await;
    assert_eq!(kv_resp.error.unwrap().code, error_codes::CAPABILITY_DENIED);

    // 注册 /echo 指令、http_enabled 与 github_webhook_events（`/ping` 为宿主保留内置指令）
    let reg_req = RpcFrame::Request(RpcRequest::request(
        3i64,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            commands: vec![CommandRoute {
                name: "/echo".to_owned(),
                aliases: vec![],
                description: "echo test".to_owned(),
                scopes: vec![],
                priority: 10,
                admin_only: false,
                min_level: None,
                usage: None,
                category: None,
                subcommands: vec![],
            }],
            github_webhook_events: vec!["push".to_owned()],
            http_enabled: true,
            ..Default::default()
        })
        .unwrap(),
    ));
    ws.send(Message::Text(serde_json::to_string(&reg_req).unwrap()))
        .await
        .unwrap();
    assert!(read_rpc_response(&mut ws).await.error.is_none());

    // 心跳
    let hb_req = RpcFrame::Request(RpcRequest::request(
        4i64,
        methods::PLUGIN_HEARTBEAT,
        serde_json::to_value(PluginHeartbeatParams { in_flight: Some(0) }).unwrap(),
    ));
    ws.send(Message::Text(serde_json::to_string(&hb_req).unwrap()))
        .await
        .unwrap();
    assert!(read_rpc_response(&mut ws).await.result.unwrap()["host_time_unix_ms"].is_i64());

    // 6. 内部 /internal/media 上传 + media.public_url + 公网 /media/{id} 验签与篡改 403
    let png_bytes = b"\x89PNG\r\n\x1a\nE2E_PIXEL_DATA".to_vec();
    let bad_up = http
        .post(&runtime.state.media_http_url)
        .header("x-plugin-id", "demo")
        .bearer_auth("wrong")
        .header("content-type", "image/png")
        .header("x-media-file-type", "1")
        .body(png_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_up.status(), 401);

    let up_res: MediaRegisterFileResult = http
        .post(&runtime.state.media_http_url)
        .header("x-plugin-id", "demo")
        .bearer_auth(&token)
        .header("content-type", "image/png")
        .header("x-media-file-type", "1")
        .header("x-media-filename", "chart.png")
        .body(png_bytes.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let pub_req = RpcFrame::Request(RpcRequest::request(
        5i64,
        methods::MEDIA_PUBLIC_URL,
        serde_json::to_value(MediaPublicUrlParams {
            media_id: up_res.media_id.clone(),
            ttl_seconds: Some(120),
        })
        .unwrap(),
    ));
    ws.send(Message::Text(serde_json::to_string(&pub_req).unwrap()))
        .await
        .unwrap();
    let pub_url: MediaPublicUrlResult =
        serde_json::from_value(read_rpc_response(&mut ws).await.result.unwrap()).unwrap();

    let media_get = http.get(&pub_url.url).send().await.unwrap();
    assert_eq!(media_get.status(), 200);
    assert_eq!(
        media_get.headers().get("content-type").unwrap(),
        "image/png"
    );
    assert_eq!(
        media_get.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        media_get.headers().get("content-security-policy").unwrap(),
        "default-src 'none'"
    );
    assert_eq!(
        media_get.bytes().await.unwrap().as_ref(),
        png_bytes.as_slice()
    );

    let tampered_url = format!("{}0", &pub_url.url[..pub_url.url.len() - 1]);
    let bad_media_url = if tampered_url == pub_url.url {
        format!("{}1", &pub_url.url[..pub_url.url.len() - 1])
    } else {
        tampered_url
    };
    assert_eq!(http.get(&bad_media_url).send().await.unwrap().status(), 403);

    // 7. op=0 群 @ Webhook 立即返回 op=12 ACK + 幂等去重 + Sidecar 收到恰好 1 次 event.dispatch
    let ev_body = serde_json::to_vec(&json!({
        "op": 0,
        "id": "ev_dedup_99",
        "t": "GROUP_AT_MESSAGE_CREATE",
        "d": {
            "id": "msg_99",
            "content": "/echo world",
            "timestamp": Utc::now().to_rfc3339(),
            "group_openid": "GRP_1",
            "author": { "member_openid": "MEM_1" }
        }
    }))
    .unwrap();
    let ev_sig = sign_webhook_request(secret, &ts, &ev_body);

    let t0 = Instant::now();
    for _ in 0..2 {
        let ack = http
            .post(format!("{base}/webhook/qq/main"))
            .header(HEADER_BOT_APPID, "10203040")
            .header(HEADER_TIMESTAMP, &ts)
            .header(HEADER_SIGNATURE, &ev_sig)
            .body(ev_body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(ack.status(), 200);
        let ack_json: Value = ack.json().await.unwrap();
        assert_eq!(ack_json, json!({ "op": 12, "d": 0 }));
    }
    assert!(t0.elapsed() < Duration::from_secs(2));

    let pushed = read_rpc_request(&mut ws).await;
    assert_eq!(pushed.method, methods::EVENT_DISPATCH);
    assert_eq!(pushed.params["route_kind"], "command");
    assert_eq!(pushed.params["command_args"], "world");
    reply_ok(
        &mut ws,
        pushed.id.unwrap(),
        json!({ "outcome": { "kind": "handled" } }),
    )
    .await;

    // 8. GitHub Webhook 双密钥轮换（使用上一版密钥 `gh_wh_old_v1` 仍验签通过并转发）
    let gh_body = br#"{"ref":"refs/heads/main"}"#;
    let gh_sig_old = sign_github_webhook_body("gh_wh_old_v1", gh_body);
    assert_eq!(
        http.post(format!("{base}/webhook/github"))
            .header("x-github-event", "push")
            .header("x-hub-signature-256", "sha256=0000")
            .body(gh_body.to_vec())
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let gh_ok = http
        .post(format!("{base}/webhook/github"))
        .header("x-github-event", "push")
        .header("x-github-delivery", "deliv_1")
        .header("x-hub-signature-256", &gh_sig_old)
        .body(gh_body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(gh_ok.status(), 200);
    let gh_rpc = read_rpc_request(&mut ws).await;
    assert_eq!(gh_rpc.method, methods::WEBHOOK_GITHUB);
    assert_eq!(gh_rpc.params["event"], "push");
    reply_ok(&mut ws, gh_rpc.id.unwrap(), json!({ "accepted": true })).await;

    // 9. /ext/{plugin_id}/{*path} 转发（GET 未在 allowed_methods -> 405，POST 转发成功 -> 200）
    assert_eq!(
        http.get(format!("{base}/ext/demo/hook"))
            .send()
            .await
            .unwrap()
            .status(),
        405
    );
    let ext_fut = http
        .post(format!("{base}/ext/demo/hook?a=1"))
        .body("hello-ext")
        .send();
    let ws_ext_fut = async {
        let req = read_rpc_request(&mut ws).await;
        assert_eq!(req.method, methods::HTTP_FORWARD);
        assert_eq!(req.params["path"], "/hook");
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".to_owned(), "text/plain".to_owned());
        let res = HttpForwardResult {
            status: 201,
            headers: hdrs,
            body_base64: base64::engine::general_purpose::STANDARD.encode(b"pong-ext"),
        };
        reply_ok(&mut ws, req.id.unwrap(), serde_json::to_value(res).unwrap()).await;
    };
    let (ext_resp, ()) = tokio::join!(ext_fut, ws_ext_fut);
    let ext_resp = ext_resp.unwrap();
    assert_eq!(ext_resp.status(), 201);
    assert_eq!(ext_resp.text().await.unwrap(), "pong-ext");

    // 10. 优雅停机清理子进程树
    let _ = ws.close(None).await;
    let _ = pub_stop.send(());
    runtime.shutdown("e2e_done").await;
}

type WsClient =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn read_rpc_response(ws: &mut WsClient) -> RpcResponse {
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("ws response timeout")
        .expect("ws stream open")
        .expect("ws ok frame");
    let Message::Text(text) = msg else {
        panic!("expected text frame, got {msg:?}");
    };
    match serde_json::from_str::<RpcFrame>(&text).expect("valid rpc frame") {
        RpcFrame::Response(r) => r,
        other => panic!("expected response, got {other:?}"),
    }
}

async fn read_rpc_request(ws: &mut WsClient) -> RpcRequest {
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("ws request timeout")
        .expect("ws stream open")
        .expect("ws ok frame");
    let Message::Text(text) = msg else {
        panic!("expected text frame, got {msg:?}");
    };
    match serde_json::from_str::<RpcFrame>(&text).expect("valid rpc frame") {
        RpcFrame::Request(r) => r,
        other => panic!("expected request, got {other:?}"),
    }
}

async fn reply_ok(ws: &mut WsClient, id: RpcId, result: Value) {
    let frame = RpcFrame::Response(RpcResponse::ok(id, result));
    ws.send(Message::Text(serde_json::to_string(&frame).unwrap()))
        .await
        .unwrap();
}
