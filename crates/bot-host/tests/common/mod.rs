//! `bot-host` 安全回归测试公共夹具（临时目录、Kastron 网关与 Sidecar WS 辅助函数）。

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use bot_core::{
    AccessControlConfig, AdminIdentity, BotConfig, GithubConfig, HostConfig, MediaConfig,
    RateLimitConfig, RbacConfig, SecretCipher, SecretString, ServerConfig, StorageConfig,
};
use bot_host::{HostRuntime, build_kastron_app};
use bot_rpc_schema::{
    Capability, EventEnvelope, HttpForwardParams, HttpForwardResult, HttpMountConfig,
    PROTOCOL_VERSION, PluginHelloParams, PluginLimits, PluginManifest, RestartMode, RestartPolicy,
    RpcFrame, RpcId, RpcRequest, RpcResponse, methods,
};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use kastron::KastronServer;
use qq_official_types::QqEvent;
use qq_official_types::events::group::{GroupAuthor, GroupMessageEvent};
use qq_official_types::events::interaction::{
    InteractionData, InteractionEvent, InteractionResolved,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use uuid::Uuid;

pub type WsConn =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

pub struct TempDir {
    pub path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hx-host-reg-{prefix}-{}", Uuid::new_v4().simple()));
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

pub async fn start_host_with_qq_mock(
    dir: &TempDir,
    qq_base: &str,
) -> (String, HostRuntime, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let pub_addr = listener.local_addr().expect("addr");
    let pub_base = format!("http://{pub_addr}");

    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: pub_addr.to_string(),
            public_base_url: Some(pub_base.clone()),
            admin_tokens: vec![SecretString::new("adm_reg_secret")],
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
            app_secret: Some(SecretString::new("qq_reg_secret_123456")),
            app_secret_env: None,
            sandbox: true,
            api_base_url: Some(qq_base.to_owned()),
            token_url: Some(format!("{qq_base}/token")),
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
            client_id: Some("Iv1.reg_client".to_owned()),
            client_secret: Some(SecretString::new("gh_reg_secret")),
            ..Default::default()
        },
        ..Default::default()
    };

    let key = SecretCipher::generate_key().expect("key");
    let runtime = HostRuntime::bootstrap(cfg, *key, None, None)
        .await
        .expect("bootstrap");
    let app = build_kastron_app(runtime.state.clone()).expect("build app");
    let (stop_tx, stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = KastronServer::new(listener, app)
            .drain_timeout(Duration::from_secs(1))
            .run_with_graceful_shutdown(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    (pub_base, runtime, stop_tx)
}

pub async fn register_and_start_plugin(
    runtime: &HostRuntime,
    dir: &TempDir,
    plugin_id: &str,
    caps: Vec<Capability>,
    max_media_bytes: u64,
    http_mount: Option<HttpMountConfig>,
) -> String {
    let pdir = dir.path.join("plugins").join(plugin_id);
    std::fs::create_dir_all(&pdir).unwrap();
    let (cmd, args) = sleeper_command();
    let manifest = PluginManifest {
        id: plugin_id.to_owned(),
        name: plugin_id.to_owned(),
        version: "0.1.0".to_owned(),
        description: "reg".to_owned(),
        command: cmd,
        args,
        cwd: None,
        enabled: true,
        capabilities: caps,
        bot_filter: vec!["main".to_owned()],
        env_allowlist: vec![],
        http_mount,
        restart: RestartPolicy {
            mode: RestartMode::Never,
            ..Default::default()
        },
        limits: PluginLimits {
            max_media_bytes,
            rpc_timeout_ms: 1_500,
            max_concurrent_dispatches: 2,
            ..Default::default()
        },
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
    panic!("plugin `{plugin_id}` did not emit session token");
}

pub async fn connect_and_hello(ws_url: &str, plugin_id: &str, token: &str) -> WsConn {
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut()
        .insert("x-plugin-id", plugin_id.parse().unwrap());
    req.headers_mut().insert(
        http::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(req)
        .await
        .expect("ws connect");
    let hello = RpcFrame::Request(RpcRequest::request(
        RpcId::Number(1),
        methods::PLUGIN_HELLO,
        serde_json::to_value(PluginHelloParams {
            plugin_id: plugin_id.to_owned(),
            plugin_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION.to_owned(),
            token: token.to_owned(),
            sdk_name: "rust-test".to_owned(),
            sdk_version: "0.1.0".to_owned(),
        })
        .unwrap(),
    ));
    ws.send(Message::Text(serde_json::to_string(&hello).unwrap()))
        .await
        .unwrap();
    let resp = ws_read_response(&mut ws).await;
    assert!(resp.error.is_none(), "hello failed: {:?}", resp.error);
    ws
}

pub async fn ws_rpc(ws: &mut WsConn, id: i64, method: &str, params: Value) -> RpcResponse {
    let frame = RpcFrame::Request(RpcRequest::request(RpcId::Number(id), method, params));
    ws.send(Message::Text(serde_json::to_string(&frame).unwrap()))
        .await
        .unwrap();
    ws_read_response(ws).await
}

pub async fn ws_read_response(ws: &mut WsConn) -> RpcResponse {
    let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("ws timeout")
        .expect("ws open")
        .expect("ws ok");
    let Message::Text(text) = msg else {
        panic!("expected text frame, got {msg:?}");
    };
    let RpcFrame::Response(resp) = serde_json::from_str(&text).unwrap() else {
        panic!("expected response frame: {text}");
    };
    resp
}

pub async fn spawn_ext_header_echo(
    mut ws: WsConn,
) -> tokio::task::JoinHandle<(WsConn, BTreeMap<String, String>)> {
    tokio::spawn(async move {
        let msg = ws.next().await.unwrap().unwrap();
        let Message::Text(t) = msg else {
            panic!("expected text")
        };
        let RpcFrame::Request(req) = serde_json::from_str(&t).unwrap() else {
            panic!("req")
        };
        let fwd: HttpForwardParams = serde_json::from_value(req.params).unwrap();
        let resp = RpcResponse::ok(
            req.id.unwrap(),
            serde_json::to_value(HttpForwardResult {
                status: 200,
                headers: BTreeMap::new(),
                body_base64: base64::engine::general_purpose::STANDARD.encode(b"ok"),
            })
            .unwrap(),
        );
        ws.send(Message::Text(
            serde_json::to_string(&RpcFrame::Response(resp)).unwrap(),
        ))
        .await
        .unwrap();
        (ws, fwd.headers)
    })
}

pub fn make_group_msg(event_id: &str, text: &str) -> EventEnvelope {
    make_group_msg_for(event_id, "GRP_REG", "USER_REG", text)
}

pub fn make_group_msg_for(
    event_id: &str,
    group_id: &str,
    user_id: &str,
    text: &str,
) -> EventEnvelope {
    let ev = QqEvent::GroupAtMessageCreate(GroupMessageEvent {
        id: format!("msg_{event_id}"),
        content: text.to_owned(),
        timestamp: Utc::now().to_rfc3339(),
        group_id: None,
        group_openid: group_id.to_owned(),
        author: GroupAuthor {
            member_openid: Some(user_id.to_owned()),
            ..Default::default()
        },
        ..Default::default()
    });
    EventEnvelope::from_event(
        "main",
        "10203040",
        true,
        event_id,
        Utc::now().to_rfc3339(),
        ev,
    )
}

pub fn make_interaction_envelope(
    event_id: &str,
    interaction_id: &str,
    group_id: &str,
    user_id: &str,
    button_data: &str,
) -> EventEnvelope {
    let ev = QqEvent::InteractionCreate(InteractionEvent {
        id: interaction_id.to_owned(),
        interaction_type: 11,
        scene: Some("group".to_owned()),
        chat_type: Some(1),
        timestamp: Utc::now().to_rfc3339(),
        guild_id: None,
        channel_id: None,
        group_openid: Some(group_id.to_owned()),
        group_member_openid: Some(user_id.to_owned()),
        user_openid: None,
        version: Some(1),
        application_id: Some("10203040".to_owned()),
        data: InteractionData {
            resolved: Some(InteractionResolved {
                button_data: Some(button_data.to_owned()),
                button_id: Some("btn_1".to_owned()),
                user_id: Some(user_id.to_owned()),
                feature_id: None,
                message_id: Some("msg_btn".to_owned()),
            }),
            data_type: Some(11),
            extra: Default::default(),
        },
    });
    EventEnvelope::from_event(
        "main",
        "10203040",
        true,
        event_id,
        Utc::now().to_rfc3339(),
        ev,
    )
}

#[derive(Default)]
pub struct CapturedQq {
    pub messages: Vec<String>,
    pub paths: Vec<String>,
    pub acks: Vec<(String, u8)>,
}

pub async fn spawn_capture_qq_v7() -> (String, Arc<Mutex<CapturedQq>>) {
    let captured = Arc::new(Mutex::new(CapturedQq::default()));
    let cap_ref = Arc::clone(&captured);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let log = Arc::clone(&cap_ref);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let body_part = req.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                let (code, body) = if first.contains("/token") {
                    (200, r#"{"access_token":"qq_v7_tok","expires_in":3600}"#)
                } else if first.contains("/interactions/") {
                    let path = first.split_whitespace().nth(1).unwrap_or("");
                    let iid = path.rsplit('/').next().unwrap_or("").to_owned();
                    let ack_code = serde_json::from_str::<Value>(body_part)
                        .ok()
                        .and_then(|v| v["code"].as_u64())
                        .and_then(|c| u8::try_from(c).ok())
                        .unwrap_or(255);
                    log.lock().unwrap().acks.push((iid, ack_code));
                    (200, "{}")
                } else if first.contains("/messages") {
                    let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
                    let mut guard = log.lock().unwrap();
                    guard.paths.push(path);
                    guard.messages.push(body_part.to_owned());
                    (200, r#"{"id":"m_v7","timestamp":"2026-12-08T00:00:00Z"}"#)
                } else {
                    (200, "{}")
                };
                let resp = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), captured)
}

pub async fn boot_v7_host(
    dir: &TempDir,
    mock_url: &str,
    access_control: AccessControlConfig,
    rate_limit: RateLimitConfig,
) -> (HostRuntime, String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: addr.to_string(),
            public_base_url: Some(base.clone()),
            admin_tokens: vec![SecretString::new("v7_admin_secret")],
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
            app_secret: Some(SecretString::new("qq_v7_secret_123456")),
            app_secret_env: None,
            sandbox: true,
            api_base_url: Some(mock_url.to_owned()),
            token_url: Some(format!("{mock_url}/token")),
            default_render_mode: Default::default(),
            markdown_template_id: None,
            template_param_mapping: None,
            enabled: true,
        }],
        rbac: RbacConfig {
            super_admins: vec![AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "SUPER_1".to_owned(),
            }],
            admins: vec![AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "ADMIN_1".to_owned(),
            }],
            trusted_users: vec![AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "TRUSTED_1".to_owned(),
            }],
        },
        access_control,
        rate_limit,
        ..Default::default()
    };
    let key = *SecretCipher::generate_key().unwrap();
    let runtime = HostRuntime::bootstrap(cfg, key, None, None).await.unwrap();
    let app = build_kastron_app(runtime.state.clone()).unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = KastronServer::new(listener, app)
            .drain_timeout(Duration::from_secs(1))
            .run_with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    (runtime, base, tx)
}
