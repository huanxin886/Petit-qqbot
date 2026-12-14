//! `bot-host` 安全与可靠性回归集成测试（对应 `#27` 双审修复清单）：
//! - QQ 官方无签名头 `op=13` 回调校验兼容与边界校验（`op=0` 仍严格验签）；
//! - Webhook 入站队列满返回 `503` 且不污染 `event_dedup`；
//! - `github.start_bind` 仅 `display_hint == "c2c"` 直绑（频道/DM/群/缺省一律短码）；
//! - WS Broker 连接代际隔离（踢掉旧连接、拒幽灵 RPC、断连不误清路由）与 RAII 统一超时/取消清理；
//! - `plugin.register` 两阶段提交（`-32016 ROUTE_CONFLICT` 不破坏既有 Cron）；
//! - `/ext` 强制剥离宿主凭据头与伪造 `x-hx-auth-verified`，鉴权通过后注入 `x-hx-auth-verified: true`；
//! - `media.register_file` manifest `max_media_bytes` 限制与 `media.public_url` 跨插件归属拒绝；
//! - `/inbox` 发信失败保留未读、发信成功再落 `drained_at`；
//! - `/cancel` 被 Layer 1 Guard 拦截时不删会话锁，放行后才删除；
//! - `DispatchLimiter` 单插件 `max_concurrent_dispatches` 上限与 `spawn_background_workers` 停机排空。

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bot_core::{EventRouter, NewPendingNotification, PrimaryRoute};
use bot_host::build_kastron_app;
use bot_host::builtin_cmds::try_handle_builtin;
use bot_host::dispatcher::{DispatchLimiter, dispatch_single_event, spawn_background_workers};
use bot_rpc_schema::{
    Capability, CommandRoute, CronRegistration, EventGuardResult, GithubStartBindParams,
    GithubStartBindResult, GuardAction, GuardRegistration, HttpMountConfig, MediaPublicUrlParams,
    MediaRegisterFileParams, PluginRegisterParams, RpcFrame, RpcId, RpcRequest, RpcResponse,
    error_codes, methods,
};
use chrono::Utc;
use common::{
    TempDir, connect_and_hello, make_group_msg, register_and_start_plugin, spawn_ext_header_echo,
    start_host_with_qq_mock, ws_rpc,
};
use futures_util::{SinkExt, StreamExt};
use kastron::KastronServer;
use qq_official_client::{
    HEADER_BOT_APPID, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_callback_verify,
    sign_webhook_request,
};
use qq_official_types::{FileType, MessageTarget};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn webhook_unsigned_op13_compat_and_queue_full_503_without_dedup_poison() {
    let dir = TempDir::new("wh");
    let (pub_base, runtime, stop_tx) = start_host_with_qq_mock(&dir, "http://127.0.0.1:1").await;
    let client = Client::new();
    let url = format!("{pub_base}/webhook/qq/main");

    // 1. QQ 官方无签名头 op=13 回调地址校验 -> 200 OK 且签名匹配
    let op13_body = br#"{"op":13,"d":{"plain_token":"pt_official_123","event_ts":"1733560000"}}"#;
    let r_ok = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(HEADER_BOT_APPID, "10203040")
        .body(op13_body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    let body_json: Value = r_ok.json().await.unwrap();
    let expected = sign_callback_verify("qq_reg_secret_123456", "pt_official_123", "1733560000");
    assert_eq!(body_json["plain_token"], expected.plain_token);
    assert_eq!(body_json["signature"], expected.signature);

    // 2. op=13 超长/空字段 -> 400；带错误签名头 -> 401
    let oversized = json!({"op": 13, "d": {"plain_token": "a".repeat(129), "event_ts": "1"}});
    assert_eq!(
        client
            .post(&url)
            .header(HEADER_BOT_APPID, "10203040")
            .json(&oversized)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HEADER_BOT_APPID, "10203040")
            .header(HEADER_TIMESTAMP, Utc::now().timestamp().to_string())
            .header(HEADER_SIGNATURE, "00".repeat(64))
            .body(op13_body.as_slice())
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 3. op=0 无签名头必须返回 401
    let op0_body = serde_json::to_vec(&json!({
        "op": 0, "id": "ev_unsigned", "t": "C2C_MESSAGE_CREATE",
        "d": {"id": "m1", "content": "hi", "timestamp": "2026-12-07T00:00:00Z", "author": {"user_openid": "u1"}}
    })).unwrap();
    assert_eq!(
        client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HEADER_BOT_APPID, "10203040")
            .body(op0_body)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 4. 独立容量为 1 的入站队列测试：队列满返回 503 且绝不污染 event_dedup
    let (tiny_tx, mut tiny_rx) = mpsc::channel(1);
    tiny_tx
        .try_send(make_group_msg("ev_blocker", "hold"))
        .unwrap();
    let mut full_state = runtime.state.clone();
    full_state.event_tx = tiny_tx;
    let tiny_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tiny_addr = tiny_listener.local_addr().unwrap();
    let tiny_app = build_kastron_app(full_state).unwrap();
    let (tiny_stop_tx, tiny_stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = KastronServer::new(tiny_listener, tiny_app)
            .run_with_graceful_shutdown(async move {
                let _ = tiny_stop_rx.await;
            })
            .await;
    });

    let ts = Utc::now().timestamp().to_string();
    let retry_body = serde_json::to_vec(&json!({
        "op": 0, "id": "ev_retry_me", "t": "C2C_MESSAGE_CREATE",
        "d": {"id": "m_retry", "content": "ping", "timestamp": "2026-12-07T00:00:00Z", "author": {"user_openid": "u1"}}
    }))
    .unwrap();
    let retry_sig = sign_webhook_request("qq_reg_secret_123456", &ts, &retry_body);
    let tiny_url = format!("http://{tiny_addr}/webhook/qq/main");

    let r_full = client
        .post(&tiny_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(HEADER_BOT_APPID, "10203040")
        .header(HEADER_TIMESTAMP, &ts)
        .header(HEADER_SIGNATURE, &retry_sig)
        .body(retry_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_full.status(), 503);

    // 腾出队列槽位后腾讯重试同一 event_id：必须成功入队（证明未写入 event_dedup）
    let _ = tiny_rx.try_recv().unwrap();
    let r_retry = client
        .post(&tiny_url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(HEADER_BOT_APPID, "10203040")
        .header(HEADER_TIMESTAMP, &ts)
        .header(HEADER_SIGNATURE, &retry_sig)
        .body(retry_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_retry.status(), 200);
    let delivered = tiny_rx.try_recv().expect("retried event must be enqueued");
    assert_eq!(delivered.event_id, "ev_retry_me");

    let _ = tiny_stop_tx.send(());
    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}

#[tokio::test]
async fn broker_generation_isolation_pending_guard_register_atomicity_bind_and_media_owner() {
    let dir = TempDir::new("broker");
    let (pub_base, runtime, stop_tx) = start_host_with_qq_mock(&dir, "http://127.0.0.1:1").await;

    let tok_a = register_and_start_plugin(
        &runtime,
        &dir,
        "plug_a",
        vec![
            Capability::CronRegister,
            Capability::HttpMount,
            Capability::MediaUpload,
            Capability::MediaPublicUrl,
            Capability::GithubRead,
        ],
        16, // 极小 max_media_bytes 验证单插件上限
        Some(HttpMountConfig {
            prefix: "/ext/plug_a".to_owned(),
            max_body_bytes: Some(1024),
            require_auth: true,
            allowed_methods: vec!["GET".to_owned()],
        }),
    )
    .await;
    let tok_b = register_and_start_plugin(
        &runtime,
        &dir,
        "plug_b",
        vec![Capability::MediaPublicUrl, Capability::HttpMount],
        1024,
        Some(HttpMountConfig {
            prefix: "/ext/plug_b".to_owned(),
            max_body_bytes: Some(1024),
            require_auth: false,
            allowed_methods: vec!["GET".to_owned()],
        }),
    )
    .await;

    // 1. 代际隔离：conn1 -> conn2 替换，旧连接被踢且断开不误清 conn2 的路由与 Cron
    let mut ws_a1 = connect_and_hello(&runtime.state.rpc_ws_url, "plug_a", &tok_a).await;
    let gen1 = runtime.state.broker.active_generation("plug_a").unwrap();
    let mut ws_a2 = connect_and_hello(&runtime.state.rpc_ws_url, "plug_a", &tok_a).await;
    let gen2 = runtime.state.broker.active_generation("plug_a").unwrap();
    assert!(gen2 > gen1);

    let reg_a = ws_rpc(
        &mut ws_a2,
        2,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            commands: vec![CommandRoute {
                name: "/alpha".to_owned(),
                aliases: vec![],
                description: "a".to_owned(),
                scopes: vec![],
                priority: 10,
                admin_only: false,
                min_level: None,
                usage: None,
                category: None,
                subcommands: vec![],
            }],
            crons: vec![CronRegistration {
                id: "keep_me".to_owned(),
                schedule: "*/5 * * * *".to_owned(),
                description: String::new(),
            }],
            http_enabled: true,
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert!(reg_a.error.is_none());

    // 1. 主动验证旧连接 ws_a1 已被关闭或发出的幽灵 RPC 被拒绝，且断开不误清 conn2 路由与 Cron
    let stale_frame = RpcFrame::Request(RpcRequest::request(
        RpcId::Number(99),
        methods::PLUGIN_HEARTBEAT,
        json!({}),
    ));
    let send_ok = ws_a1
        .send(Message::Text(serde_json::to_string(&stale_frame).unwrap()))
        .await
        .is_ok();
    if send_ok {
        if let Ok(Some(Ok(Message::Text(txt)))) =
            tokio::time::timeout(Duration::from_millis(500), ws_a1.next()).await
        {
            if let Ok(RpcFrame::Response(r)) = serde_json::from_str::<RpcFrame>(&txt) {
                assert_eq!(r.error.unwrap().code, error_codes::UNAUTHORIZED);
            }
        }
    }
    let _ = ws_a1.close(None).await;
    drop(ws_a1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(runtime.state.broker.active_generation("plug_a"), Some(gen2));
    assert_eq!(runtime.state.cron.lock().unwrap().jobs().len(), 1);

    // 2. plugin.register 路由冲突（-32016）不得破坏 plug_a 原有 Cron
    let mut ws_b = connect_and_hello(&runtime.state.rpc_ws_url, "plug_b", &tok_b).await;
    let reg_b = ws_rpc(
        &mut ws_b,
        2,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            commands: vec![CommandRoute {
                name: "/beta".to_owned(),
                aliases: vec![],
                description: "b".to_owned(),
                scopes: vec![],
                priority: 10,
                admin_only: false,
                min_level: None,
                usage: None,
                category: None,
                subcommands: vec![],
            }],
            http_enabled: true,
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert!(reg_b.error.is_none());

    let conflict = ws_rpc(
        &mut ws_a2,
        3,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            commands: vec![CommandRoute {
                name: "/beta".to_owned(),
                aliases: vec![],
                description: "conflict".to_owned(),
                scopes: vec![],
                priority: 10,
                admin_only: false,
                min_level: None,
                usage: None,
                category: None,
                subcommands: vec![],
            }],
            crons: vec![CronRegistration {
                id: "should_not_apply".to_owned(),
                schedule: "0 * * * *".to_owned(),
                description: String::new(),
            }],
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert_eq!(conflict.error.unwrap().code, error_codes::ROUTE_CONFLICT);
    let cron_ids: Vec<String> = runtime
        .state
        .cron
        .lock()
        .unwrap()
        .jobs()
        .iter()
        .map(|j| j.cron_id.clone())
        .collect();
    assert_eq!(cron_ids, vec!["keep_me".to_owned()]);

    // 3. 频道/DM/群/缺省一律走短码，仅精确 "c2c" 直绑
    for (hint, expect_code) in [
        (Some("c2c"), false),
        (Some("C2C"), false),
        (Some("channel"), true),
        (Some("dm"), true),
        (Some("group"), true),
        (None, true),
    ] {
        let r = ws_rpc(
            &mut ws_a2,
            10,
            methods::GITHUB_START_BIND,
            serde_json::to_value(GithubStartBindParams {
                bot_id: "main".to_owned(),
                qq_openid: "U_BIND".to_owned(),
                display_hint: hint.map(ToOwned::to_owned),
            })
            .unwrap(),
        )
        .await;
        let parsed: GithubStartBindResult = serde_json::from_value(r.result.unwrap()).unwrap();
        assert_eq!(parsed.requires_confirm_code, expect_code, "hint={hint:?}");
    }

    // 4. media.register_file 执行 manifest max_media_bytes(16B) + media.public_url 跨插件归属拒绝
    let tmp_a = dir.path.join("data/plugins/plug_a/tmp");
    std::fs::write(tmp_a.join("big.txt"), vec![b'x'; 32]).unwrap();
    std::fs::write(tmp_a.join("small.txt"), b"hello").unwrap();

    let reg_media = |p: &str| {
        serde_json::to_value(MediaRegisterFileParams {
            path: p.to_owned(),
            file_type: FileType::File,
            filename: None,
            content_type: Some("text/plain".to_owned()),
            ttl_seconds: None,
        })
        .unwrap()
    };
    assert!(
        ws_rpc(
            &mut ws_a2,
            20,
            methods::MEDIA_REGISTER_FILE,
            reg_media("big.txt")
        )
        .await
        .error
        .is_some()
    );
    let ok_resp = ws_rpc(
        &mut ws_a2,
        21,
        methods::MEDIA_REGISTER_FILE,
        reg_media("small.txt"),
    )
    .await;
    let media_id = ok_resp.result.unwrap()["media_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let cross = ws_rpc(
        &mut ws_b,
        22,
        methods::MEDIA_PUBLIC_URL,
        serde_json::to_value(MediaPublicUrlParams {
            media_id,
            ttl_seconds: Some(60),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(cross.error.unwrap().code, error_codes::CAPABILITY_DENIED);

    // 5. /ext 剥离宿主敏感头 & 注入 x-hx-auth-verified（require_auth=false 时剥离客户端伪造头）
    let http_client = Client::new();
    let seen_a = spawn_ext_header_echo(ws_a2).await;
    let ext_a = http_client
        .get(format!("{pub_base}/ext/plug_a/info"))
        .bearer_auth("adm_reg_secret")
        .header("cookie", "sid=secret")
        .header("x-admin-token", "secret")
        .header("proxy-authorization", "Basic dGVzdA==")
        .header("x-safe", "keep")
        .send()
        .await
        .unwrap();
    assert_eq!(ext_a.status(), 200);
    let (_ws_a2, hdr_a) = seen_a.await.unwrap();
    for stripped in [
        "authorization",
        "cookie",
        "x-admin-token",
        "proxy-authorization",
    ] {
        assert!(!hdr_a.contains_key(stripped), "header `{stripped}` leaked");
    }
    assert_eq!(
        hdr_a.get("x-hx-auth-verified").map(String::as_str),
        Some("true")
    );
    assert_eq!(hdr_a.get("x-safe").map(String::as_str), Some("keep"));

    let seen_b = spawn_ext_header_echo(ws_b).await;
    let ext_b = http_client
        .get(format!("{pub_base}/ext/plug_b/pub"))
        .header("x-hx-auth-verified", "true")
        .header("cookie", "secret")
        .send()
        .await
        .unwrap();
    assert_eq!(ext_b.status(), 200);
    let (_ws_b, hdr_b) = seen_b.await.unwrap();
    assert!(!hdr_b.contains_key("x-hx-auth-verified"));
    assert!(!hdr_b.contains_key("cookie"));

    // 6. Broker RPC 超时与外部取消时 RAII drop guard 自动清理 pending
    let _timeout_err = runtime
        .state
        .broker
        .call_plugin_with_timeout::<_, Value>(
            "plug_a",
            "host.noop_wait",
            &json!({}),
            Duration::from_millis(40),
        )
        .await
        .unwrap_err();
    assert_eq!(runtime.state.broker.pending_rpc_count("plug_a"), 0);

    let empty_params = json!({});
    tokio::select! {
        _ = runtime.state.broker.call_plugin_with_timeout::<_, Value>(
            "plug_a", "host.noop_cancel", &empty_params, Duration::from_secs(10)
        ) => {}
        () = tokio::time::sleep(Duration::from_millis(25)) => {}
    }
    assert_eq!(runtime.state.broker.pending_rpc_count("plug_a"), 0);

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}

#[tokio::test]
async fn inbox_marks_drained_only_after_send_ok_and_guard_protects_cancel_and_limiter() {
    let dir = TempDir::new("inbox_guard");
    let allow_send = Arc::new(AtomicBool::new(false));
    let allow_ref = Arc::clone(&allow_send);

    // 本地 QQ mock 服务器：可切换发信 500 / 200
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = mock_listener.accept().await else {
                break;
            };
            let flag = Arc::clone(&allow_ref);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let (code, body) = if head.contains("/token") {
                    (200, r#"{"access_token":"t_ok","expires_in":7200}"#)
                } else if flag.load(Ordering::SeqCst) {
                    (200, r#"{"id":"sent_1","timestamp":"2026-12-07T00:00:00Z"}"#)
                } else {
                    (500, r#"{"code":500,"message":"upstream down"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (_pub_base, runtime, stop_tx) =
        start_host_with_qq_mock(&dir, &format!("http://{mock_addr}")).await;
    let target = MessageTarget::Group {
        group_openid: "GRP_REG".to_owned(),
    };
    let target_json = serde_json::to_string(&target).unwrap();

    runtime
        .state
        .store
        .enqueue_pending_notification(NewPendingNotification {
            id: "inb_keep".to_owned(),
            bot_id: "main".to_owned(),
            target_json: target_json.clone(),
            plugin_id: "github".to_owned(),
            priority: "realtime".to_owned(),
            title: "Important alert".to_owned(),
            body_json: r#"{"kind":"text","data":"alert"}"#.to_owned(),
            dedup_key: Some("a1".to_owned()),
            created_at: Utc::now().timestamp(),
        })
        .await
        .unwrap();

    // `/inbox` 仅限管理员：为测试触发者 `USER_REG` 授予动态 RBAC `admin` 角色后验证发信事务语义
    runtime
        .state
        .store
        .rbac_grant(bot_core::RbacBinding {
            bot_id: "main".to_owned(),
            openid: "USER_REG".to_owned(),
            role: "admin".to_owned(),
            granted_by: "test_setup".to_owned(),
            granted_at: Utc::now().timestamp(),
        })
        .await
        .unwrap();

    // 发信返回 500 时，/inbox 不得标记 drained_at
    assert!(try_handle_builtin(&runtime.state, &make_group_msg("ev_inb_fail", "/inbox")).await);
    assert_eq!(
        runtime
            .state
            .store
            .list_pending_notifications("main", &target_json, 10)
            .await
            .unwrap()
            .1,
        1
    );

    // 发信恢复 200 后，/inbox 成功标记已读
    allow_send.store(true, Ordering::SeqCst);
    assert!(try_handle_builtin(&runtime.state, &make_group_msg("ev_inb_ok", "/inbox")).await);
    assert_eq!(
        runtime
            .state
            .store
            .list_pending_notifications("main", &target_json, 10)
            .await
            .unwrap()
            .1,
        0
    );

    // /cancel 被 Layer 1 Guard Block 时不得删会话锁；Allow 后才删除
    let tok_g = register_and_start_plugin(
        &runtime,
        &dir,
        "guard_plug",
        vec![Capability::SessionLock],
        1024,
        None,
    )
    .await;
    let mut ws_g = connect_and_hello(&runtime.state.rpc_ws_url, "guard_plug", &tok_g).await;
    let reg_g = ws_rpc(
        &mut ws_g,
        2,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            guards: vec![GuardRegistration {
                id: "g1".to_owned(),
                event_types: vec![],
                priority: 1,
            }],
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert!(reg_g.error.is_none());

    let skey = EventRouter::canonical_session_key("main", "group:GRP_REG", "USER_REG");
    assert!(
        runtime
            .state
            .router
            .acquire_session("guard_plug", &skey, Some(120), None, Utc::now())
            .acquired
    );

    let guard_task = tokio::spawn(async move {
        for action in [GuardAction::Block, GuardAction::Allow] {
            let msg = ws_g.next().await.unwrap().unwrap();
            let Message::Text(t) = msg else {
                panic!("text")
            };
            let RpcFrame::Request(req) = serde_json::from_str(&t).unwrap() else {
                panic!("req")
            };
            let resp = RpcResponse::ok(
                req.id.unwrap(),
                serde_json::to_value(EventGuardResult {
                    action,
                    reason: None,
                })
                .unwrap(),
            );
            ws_g.send(Message::Text(
                serde_json::to_string(&RpcFrame::Response(resp)).unwrap(),
            ))
            .await
            .unwrap();
        }
        ws_g
    });

    dispatch_single_event(&runtime.state, make_group_msg("ev_c1", "/cancel")).await;
    let still = runtime
        .state
        .router
        .resolve(&make_group_msg("ev_c2", "hi"), Utc::now());
    assert!(
        matches!(still.primary, PrimaryRoute::Session { .. }),
        "blocked /cancel must keep lease"
    );

    dispatch_single_event(&runtime.state, make_group_msg("ev_c3", "/cancel")).await;
    let freed = runtime
        .state
        .router
        .resolve(&make_group_msg("ev_c4", "hi"), Utc::now());
    assert_eq!(
        freed.primary,
        PrimaryRoute::None,
        "allowed /cancel must release lease"
    );
    let _ws_g = guard_task.await.unwrap();

    // DispatchLimiter 峰值并发 <= 2 与 worker 停机排空
    let limiter = DispatchLimiter::new(4);
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut futs = Vec::new();
    for _ in 0..6 {
        let lim = limiter.clone();
        let a = Arc::clone(&active);
        let p = Arc::clone(&peak);
        futs.push(tokio::spawn(async move {
            let _perm = lim
                .acquire_plugin_owned("p1", 2, Duration::from_secs(2))
                .await
                .unwrap();
            let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
            p.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            a.fetch_sub(1, Ordering::SeqCst);
        }));
    }
    for f in futs {
        f.await.unwrap();
    }
    assert!(peak.load(Ordering::SeqCst) <= 2);

    let (ev_tx, ev_rx) = mpsc::channel(4);
    let (w_stop_tx, w_stop_rx) = oneshot::channel();
    let workers = spawn_background_workers(runtime.state.clone(), ev_rx, w_stop_rx);
    ev_tx
        .send(make_group_msg("ev_drain", "/status"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = w_stop_tx.send(());
    for h in workers {
        tokio::time::timeout(Duration::from_secs(3), h)
            .await
            .expect("worker drained")
            .unwrap();
    }

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}
