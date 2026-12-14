//! `#104` 审查安全回归测试：
//! 1. `[high-1]` 旧接口 `POST /admin/rbac/grant` / `revoke` 严格拦截 `super_admin`、未知角色与静态超管目标；
//! 2. `[medium-1]` 群聊级/用户级通配禁用（`disabled_users`、`disabled_groups`、`group|user *`）
//!    全面拦截 `InteractionCreate` 按钮回调、活跃 `Session` 多轮输入与 `Fallback` 兜底路由（同时保留 `SuperAdmin` 用户维度豁免）。

#![forbid(unsafe_code)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bot_core::{
    AccessControlConfig, AccessPolicyRuleRecord, AccessScope, AdminIdentity, BotConfig,
    DisableActionMode, HostConfig, RbacConfig, SecretCipher, SecretString, ServerConfig,
    StorageConfig,
};
use bot_host::dispatcher::dispatch_single_event;
use bot_host::{HostRuntime, build_kastron_app};
use bot_rpc_schema::{
    Capability, DispatchOutcome, EventDispatchParams, EventDispatchResult, EventEnvelope,
    InteractionRoute, PluginRegisterParams, RpcFrame, RpcResponse, methods,
};
use chrono::Utc;
use common::{TempDir, connect_and_hello, make_group_msg, register_and_start_plugin, ws_rpc};
use futures_util::{SinkExt, StreamExt};
use kastron::KastronServer;
use qq_official_types::QqEvent;
use qq_official_types::events::interaction::{
    InteractionData, InteractionEvent, InteractionResolved,
};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;

async fn spawn_capture_qq_with_acks() -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let calls = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let calls_ref = Arc::clone(&calls);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let log = Arc::clone(&calls_ref);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("").to_owned();
                let body_part = req
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_owned())
                    .unwrap_or_default();
                let (code, resp_body) = if first.contains("/token") {
                    (200, r#"{"access_token":"qq_sec_tok","expires_in":3600}"#)
                } else if first.contains("/interactions/") {
                    log.lock().unwrap().push((first, body_part));
                    (200, "{}")
                } else if first.contains("/messages") {
                    log.lock().unwrap().push((first, body_part));
                    (200, r#"{"id":"m_sec","timestamp":"2026-12-08T00:00:00Z"}"#)
                } else {
                    (200, "{}")
                };
                let resp = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), calls)
}

async fn boot_sec_host(
    dir: &TempDir,
    mock_url: &str,
    access_control: AccessControlConfig,
) -> (HostRuntime, String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: addr.to_string(),
            public_base_url: Some(base.clone()),
            admin_tokens: vec![SecretString::new("sec_admin_tok")],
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
            app_secret: Some(SecretString::new("qq_sec_secret_123456")),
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
            ..Default::default()
        },
        access_control,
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

fn make_interaction_env(
    event_id: &str,
    interaction_id: &str,
    group_openid: &str,
    actor: &str,
    button_data: &str,
) -> EventEnvelope {
    let ev = QqEvent::InteractionCreate(InteractionEvent {
        id: interaction_id.to_owned(),
        application_id: Some("10203040".to_owned()),
        interaction_type: 11,
        chat_type: Some(1),
        scene: Some("group".to_owned()),
        timestamp: Utc::now().to_rfc3339(),
        group_openid: Some(group_openid.to_owned()),
        group_member_openid: Some(actor.to_owned()),
        version: Some(1),
        data: InteractionData {
            resolved: Some(InteractionResolved {
                button_data: Some(button_data.to_owned()),
                button_id: Some("b1".to_owned()),
                user_id: Some(actor.to_owned()),
                ..Default::default()
            }),
            data_type: Some(11),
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

#[tokio::test]
async fn legacy_rbac_grant_blocks_super_admin_and_static_target() {
    let dir = TempDir::new("legacy_rbac_guard");
    let (mock_url, _) = spawn_capture_qq_with_acks().await;
    let (runtime, base, stop_tx) =
        boot_sec_host(&dir, &mock_url, AccessControlConfig::default()).await;

    let http = Client::new();
    let auth = "Bearer sec_admin_tok";

    // 1. 尝试经旧接口 POST /admin/rbac/grant 授予 super_admin / 3 / 未知角色 / 修改静态超管均返回 400
    for payload in [
        json!({"bot_id": "main", "openid": "U_X", "role": "super_admin"}),
        json!({"bot_id": "main", "openid": "U_X", "role": "3"}),
        json!({"bot_id": "main", "openid": "U_X", "role": "unknown_role"}),
        json!({"bot_id": "main", "openid": "SUPER_1", "role": "admin"}),
    ] {
        let r = http
            .post(format!("{base}/admin/rbac/grant"))
            .header("Authorization", auth)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "payload={payload}");
    }

    // 2. 尝试经 POST /admin/rbac/revoke 操作静态超管或 super_admin 角色返回 400
    for payload in [
        json!({"bot_id": "main", "openid": "SUPER_1", "role": "admin"}),
        json!({"bot_id": "main", "openid": "U_X", "role": "super_admin"}),
    ] {
        let r = http
            .post(format!("{base}/admin/rbac/revoke"))
            .header("Authorization", auth)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "revoke payload={payload}");
    }

    // 3. 合法授予 trusted 再升为 admin（单行原子替换），随后撤销干净
    assert_eq!(
        http.post(format!("{base}/admin/rbac/grant"))
            .header("Authorization", auth)
            .json(&json!({"bot_id": "main", "openid": "U_LEG", "role": "trusted"}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.post(format!("{base}/admin/rbac/grant"))
            .header("Authorization", auth)
            .json(&json!({"bot_id": "main", "openid": "U_LEG", "role": "admin"}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let roles: Value = http
        .get(format!("{base}/admin/rbac?bot_id=main&openid=U_LEG"))
        .header("Authorization", auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(roles["roles"], json!(["admin"]));

    assert_eq!(
        http.post(format!("{base}/admin/rbac/revoke"))
            .header("Authorization", auth)
            .json(&json!({"bot_id": "main", "openid": "U_LEG", "role": "admin"}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(
        runtime
            .state
            .store
            .rbac_list_roles("main", "U_LEG")
            .await
            .unwrap()
            .is_empty()
    );

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}

#[tokio::test]
async fn wildcard_access_policy_blocks_interaction_session_and_fallback() {
    let dir = TempDir::new("wildcard_non_cmd");
    let (mock_url, qq_calls) = spawn_capture_qq_with_acks().await;
    let ac = AccessControlConfig {
        // SUPER_1 即使被列入 disabled_users，也必须在用户维度恒豁免；U_BAN 静默忽略
        disabled_users: vec!["U_BAN".to_owned(), "SUPER_1".to_owned()],
        disabled_command_mode: DisableActionMode::Ignore,
        ..Default::default()
    };
    let (runtime, _base, stop_tx) = boot_sec_host(&dir, &mock_url, ac).await;

    // 为群 G_BAN 设置动态群级 `*` deny 规则
    runtime
        .state
        .store
        .upsert_access_rule(AccessPolicyRuleRecord {
            bot_id: "main".to_owned(),
            scope_type: AccessScope::Group,
            scope_id: "G_BAN".to_owned(),
            command: "*".to_owned(),
            mode: DisableActionMode::Deny,
            reason: Some("本群维护中".to_owned()),
            updated_by: "SUPER_1".to_owned(),
            updated_at: String::new(),
        })
        .await
        .unwrap();

    // 启动真实 Sidecar 注册按钮前缀 `btn:` 与 `fallback = true`
    let tok = register_and_start_plugin(
        &runtime,
        &dir,
        "inter_plug",
        vec![Capability::QqSendPassive, Capability::SessionLock],
        1024 * 1024,
        None,
    )
    .await;
    let mut ws = connect_and_hello(&runtime.state.rpc_ws_url, "inter_plug", &tok).await;
    let reg = ws_rpc(
        &mut ws,
        1,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            interactions: vec![InteractionRoute {
                prefix: "btn:".to_owned(),
                description: "测试按钮".to_owned(),
            }],
            fallback: true,
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert!(reg.error.is_none());

    // 为被封禁用户 U_BAN（在 G_OK）与被封禁群 G_BAN 中的正常用户 U_NORM 分别持有活跃 Session 锁
    let now = Utc::now();
    assert!(
        runtime
            .state
            .router
            .acquire_session("inter_plug", "main:group:G_OK:U_BAN", Some(300), None, now)
            .acquired
    );
    assert!(
        runtime
            .state
            .router
            .acquire_session(
                "inter_plug",
                "main:group:G_BAN:U_NORM",
                Some(300),
                None,
                now
            )
            .acquired
    );

    let dispatched: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let disp_ref = Arc::clone(&dispatched);
    let ws_task = tokio::spawn(async move {
        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            if let Ok(RpcFrame::Request(req)) = serde_json::from_str::<RpcFrame>(&txt) {
                if req.method == methods::EVENT_DISPATCH {
                    let p: EventDispatchParams = serde_json::from_value(req.params).unwrap();
                    disp_ref
                        .lock()
                        .unwrap()
                        .push((p.route_kind, p.envelope.actor_openid.unwrap_or_default()));
                }
                if let Some(id) = req.id {
                    let ok = RpcFrame::Response(RpcResponse::ok(
                        id,
                        serde_json::to_value(EventDispatchResult {
                            outcome: DispatchOutcome::Handled,
                        })
                        .unwrap(),
                    ));
                    let _ = ws
                        .send(Message::Text(serde_json::to_string(&ok).unwrap()))
                        .await;
                }
            }
        }
    });

    // A. 被 disabled_users (ignore) 封禁的 U_BAN：按钮 / 活跃 Session / Fallback 均静默拦截（零回包零派发）
    dispatch_single_event(
        &runtime.state,
        make_interaction_env("ev_ub_i", "int_ub_1", "G_OK", "U_BAN", "btn:go"),
    )
    .await;
    let mut ub_sess = make_group_msg("ev_ub_s", "多轮会话内容");
    ub_sess.actor_openid = Some("U_BAN".to_owned());
    ub_sess.source_target = Some(qq_official_types::MessageTarget::group("G_OK"));
    dispatch_single_event(&runtime.state, ub_sess).await;

    let mut ub_fb = make_group_msg("ev_ub_f", "普通兜底聊天");
    ub_fb.actor_openid = Some("U_BAN".to_owned());
    ub_fb.source_target = Some(qq_official_types::MessageTarget::group("G_OTHER"));
    dispatch_single_event(&runtime.state, ub_fb).await;

    assert!(
        qq_calls.lock().unwrap().is_empty(),
        "ignore mode must produce zero QQ messages and zero interaction ACKs"
    );

    // B. 被 group `*` (deny) 封禁的 G_BAN 中的 U_NORM：按钮回执 code=4 (NoPermission)，Session/Fallback 回中文拒绝卡，全部零派发
    dispatch_single_event(
        &runtime.state,
        make_interaction_env("ev_gb_i", "int_gb_1", "G_BAN", "U_NORM", "btn:go"),
    )
    .await;
    let mut gb_sess = make_group_msg("ev_gb_s", "多轮会话内容");
    gb_sess.actor_openid = Some("U_NORM".to_owned());
    gb_sess.source_target = Some(qq_official_types::MessageTarget::group("G_BAN"));
    dispatch_single_event(&runtime.state, gb_sess).await;

    // 释放 G_BAN Session 后再测 Fallback 拦截
    assert!(
        runtime
            .state
            .router
            .release_session("inter_plug", "main:group:G_BAN:U_NORM", None)
    );
    let mut gb_fb = make_group_msg("ev_gb_f", "普通兜底聊天");
    gb_fb.actor_openid = Some("U_NORM".to_owned());
    gb_fb.source_target = Some(qq_official_types::MessageTarget::group("G_BAN"));
    dispatch_single_event(&runtime.state, gb_fb).await;

    {
        let recorded = qq_calls.lock().unwrap();
        assert!(
            recorded.iter().any(|(req_line, body)| {
                req_line.contains("/interactions/int_gb_1") && body.contains("\"code\":4")
            }),
            "expected InteractionAckCode::NoPermission (4) for denied interaction, got {recorded:?}"
        );
        let msg_denies = recorded
            .iter()
            .filter(|(req_line, body)| {
                req_line.contains("/messages") && body.contains("本群维护中")
            })
            .count();
        assert_eq!(
            msg_denies, 2,
            "expected deny cards for Session and Fallback"
        );
    }

    // C. 正向对照：SUPER_1（用户维度恒豁免）与正常群正常用户 U_NORM 均正常派发至 Sidecar
    dispatch_single_event(
        &runtime.state,
        make_interaction_env("ev_sup_i", "int_sup_1", "G_OK", "SUPER_1", "btn:go"),
    )
    .await;
    let mut ok_fb = make_group_msg("ev_ok_f", "正常聊天");
    ok_fb.actor_openid = Some("U_NORM".to_owned());
    ok_fb.source_target = Some(qq_official_types::MessageTarget::group("G_OK"));
    dispatch_single_event(&runtime.state, ok_fb).await;

    tokio::time::sleep(Duration::from_millis(60)).await;
    ws_task.abort();

    assert_eq!(
        dispatched.lock().unwrap().clone(),
        vec![
            ("interaction".to_owned(), "SUPER_1".to_owned()),
            ("fallback".to_owned(), "U_NORM".to_owned()),
        ]
    );

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}
