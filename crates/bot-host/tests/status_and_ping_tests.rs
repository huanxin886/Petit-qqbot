//! 增强 `/status`（成员/管理员双视图与指标/安装统计）、增强 `/ping`（实时 QQ 接口 RTT 与降级）与全中文化集成测试。

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bot_core::{
    AdminIdentity, BotConfig, HostConfig, METRIC_ERRORS, METRIC_MSG_RECEIVED, METRIC_MSG_SENT,
    METRIC_SKIPPED, METRIC_WARNINGS, RbacConfig, SecretCipher, SecretString, ServerConfig,
    StorageConfig,
};
use bot_host::HostRuntime;
use bot_host::builtin_cmds::{build_status_card, try_handle_builtin};
use bot_host::builtin_verify::{build_ping_card_with_probe, probe_qq_ping};
use bot_host::dispatcher::dispatch_single_event;
use bot_rpc_schema::EventEnvelope;
use chrono::{Duration, Utc};
use common::{TempDir, make_group_msg, start_host_with_qq_mock};
use qq_official_client::{
    HEADER_BOT_APPID, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_webhook_request,
};
use qq_official_types::QqEvent;
use qq_official_types::events::c2c::C2cLifecycleEvent;
use qq_official_types::events::group::GroupLifecycleEvent;
use reqwest::Client;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_qq_ping(me_ok: Arc<AtomicBool>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let ok_flag = Arc::clone(&me_ok);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (code, body) = if first.contains("/token") {
                    (200, r#"{"access_token":"qq_tok_ping","expires_in":3600}"#)
                } else if first.starts_with("GET /users/@me ") {
                    if ok_flag.load(Ordering::SeqCst) {
                        (200, r#"{"id":"b1","username":"ExampleBot","bot":true}"#)
                    } else {
                        (503, r#"{"code":50003,"message":"service unavailable"}"#)
                    }
                } else if first.contains("/messages") {
                    (200, r#"{"id":"m_ok","timestamp":"2026-12-08T00:00:00Z"}"#)
                } else {
                    (404, "{}")
                };
                let resp = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

async fn boot_host(dir: &TempDir, mock_url: &str) -> HostRuntime {
    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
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
            app_secret: Some(SecretString::new("qq_secret_status")),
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
                openid: "ADMIN_1".to_owned(),
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let key = *SecretCipher::generate_key().unwrap();
    HostRuntime::bootstrap(cfg, key, None, None).await.unwrap()
}

#[tokio::test]
async fn status_member_vs_admin_views_and_install_lifecycle_tracking() {
    let dir = TempDir::new("status_views");
    let me_ok = Arc::new(AtomicBool::new(true));
    let mock_url = spawn_mock_qq_ping(Arc::clone(&me_ok)).await;
    let runtime = boot_host(&dir, &mock_url).await;

    // 1. 通过 dispatcher 注入加群、退群、加好友、删好友与普通群消息补录事件
    let events = vec![
        QqEvent::GroupAddRobot(GroupLifecycleEvent {
            timestamp: "1733560000".to_owned(),
            group_openid: "G_1".to_owned(),
            op_member_openid: None,
        }),
        QqEvent::GroupAddRobot(GroupLifecycleEvent {
            timestamp: "1733560001".to_owned(),
            group_openid: "G_2".to_owned(),
            op_member_openid: None,
        }),
        QqEvent::GroupDelRobot(GroupLifecycleEvent {
            timestamp: "1733560002".to_owned(),
            group_openid: "G_2".to_owned(),
            op_member_openid: None,
        }),
        QqEvent::FriendAdd(C2cLifecycleEvent {
            timestamp: "1733560003".to_owned(),
            openid: "U_1".to_owned(),
            author: None,
        }),
        QqEvent::FriendAdd(C2cLifecycleEvent {
            timestamp: "1733560004".to_owned(),
            openid: "U_2".to_owned(),
            author: None,
        }),
        QqEvent::FriendDel(C2cLifecycleEvent {
            timestamp: "1733560005".to_owned(),
            openid: "U_1".to_owned(),
            author: None,
        }),
    ];
    for (idx, ev) in events.into_iter().enumerate() {
        let env = EventEnvelope::from_event(
            "main",
            "10203040",
            true,
            format!("ev_lc_{idx}"),
            Utc::now().to_rfc3339(),
            ev,
        );
        dispatch_single_event(&runtime.state, env).await;
    }

    // 收到历史已加入群 G_OLD 的普通消息 -> 幂等补录为活跃群聊
    let mut old_grp_msg = make_group_msg("ev_old_grp", "普通聊天不命中路由");
    old_grp_msg.source_target = Some(qq_official_types::MessageTarget::group("G_OLD"));
    dispatch_single_event(&runtime.state, old_grp_msg).await;

    // 累加收发与告警指标
    runtime
        .state
        .store
        .increment_metric("main", METRIC_MSG_RECEIVED, 42)
        .await
        .unwrap();
    runtime
        .state
        .store
        .increment_metric("main", METRIC_MSG_SENT, 30)
        .await
        .unwrap();
    runtime
        .state
        .store
        .increment_metric("main", METRIC_ERRORS, 2)
        .await
        .unwrap();
    runtime
        .state
        .store
        .increment_metric("main", METRIC_WARNINGS, 3)
        .await
        .unwrap();
    runtime
        .state
        .store
        .increment_metric("main", METRIC_SKIPPED, 1)
        .await
        .unwrap();

    // 触发一次 get_me 记录 RTT
    let probe = probe_qq_ping(&runtime.state, "main").await;
    assert!(probe.api_rtt_ms.is_some());

    // 2. 普通成员视图：精简全中文，不暴露收发/错误/安装统计
    let member_card = build_status_card(&runtime.state, "main", false).await;
    assert!(member_card.validate_enterprise().unwrap().is_empty());
    let member_md = member_card.render_native_markdown().0.content.unwrap();
    assert!(member_md.contains("运行状态"));
    assert!(member_md.contains("`正常`"));
    assert!(member_md.contains("运行正常"));
    assert!(member_md.contains("运行时长"));
    assert!(member_md.contains("在线插件"));
    assert!(
        member_md.contains("+08:00 · 发送 /help 查看可用指令"),
        "{member_md}"
    );
    assert!(member_md.contains("\n***\n> "), "{member_md}");
    for hidden in [
        "收发消息",
        "运行统计",
        "安装规模",
        "接口延迟",
        "Host Runtime Status",
        "ONLINE",
        "HX-QQBOT",
    ] {
        assert!(
            !member_md.contains(hidden),
            "member /status leaked `{hidden}`"
        );
    }

    // 3. 管理员完整视图：全中文 7 字段，含精确数字与北京时间页脚
    let admin_card = build_status_card(&runtime.state, "main", true).await;
    assert!(admin_card.validate_enterprise().unwrap().is_empty());
    let admin_md = admin_card.render_native_markdown().0.content.unwrap();
    assert!(admin_md.contains("收 42 条 · 发 30 条"), "{admin_md}");
    assert!(admin_md.contains("用户 1 · 群聊 2"), "{admin_md}");
    assert!(admin_md.contains("报错 2 · 跳过"), "{admin_md}");
    assert!(admin_md.contains("警告 3"), "{admin_md}");
    assert!(admin_md.contains("接口延迟"), "{admin_md}");
    assert!(admin_md.contains("ms"), "{admin_md}");
    assert!(admin_md.contains("+08:00 · 管理员完整视图"), "{admin_md}");
    for legacy_en in [
        "Host Runtime Status",
        "ONLINE",
        "DEGRADED",
        "Uptime",
        "Sidecars",
    ] {
        assert!(
            !admin_md.contains(legacy_en),
            "legacy English `{legacy_en}` remained"
        );
    }

    runtime.shutdown("done").await;
}

#[tokio::test]
async fn ping_real_api_rtt_sub_ms_formatting_and_graceful_degrade() {
    let dir = TempDir::new("ping_probe");
    let me_ok = Arc::new(AtomicBool::new(true));
    let mock_url = spawn_mock_qq_ping(Arc::clone(&me_ok)).await;
    let runtime = boot_host(&dir, &mock_url).await;

    let now = Utc::now();
    let mut env = make_group_msg("ev_ping_1", "/ping");
    env.actor_openid = Some("ADMIN_1".to_owned());
    env.actor_is_admin = true;
    // 精确制造 400 微秒（0.4 ms）处理耗时
    env.received_at = (now - Duration::microseconds(400)).to_rfc3339();

    // 1. 正常探测 get_me 成功 -> 展示实测 RTT、有效凭证缓存与 0.4 ms 处理耗时
    let ok_probe = probe_qq_ping(&runtime.state, "main").await;
    assert!(ok_probe.api_rtt_ms.is_some());
    assert!(ok_probe.token_status.is_some_and(|t| t.cached));
    let ok_card = build_ping_card_with_probe(&env, now, Some(&ok_probe));
    assert!(ok_card.validate_enterprise().unwrap().is_empty());
    let ok_plain = ok_card.render_plain_text();
    assert!(ok_plain.contains("Pong · 服务在线"), "{ok_plain}");
    assert!(ok_plain.contains("处理耗时"), "{ok_plain}");
    assert!(ok_plain.contains("0.4 ms"), "{ok_plain}");
    assert!(ok_plain.contains("QQ 接口延迟"), "{ok_plain}");
    assert!(ok_plain.contains("凭证缓存"), "{ok_plain}");
    assert!(ok_plain.contains("有效 · 余"), "{ok_plain}");
    assert!(ok_plain.contains("当前身份"), "{ok_plain}");

    // 2. 上游不可达时优雅降级：返回 `不可达`，badge 回退为处理耗时，绝不阻断 `/ping` 回复
    me_ok.store(false, Ordering::SeqCst);
    let fail_probe = probe_qq_ping(&runtime.state, "main").await;
    assert_eq!(fail_probe.api_rtt_ms, None);
    assert_eq!(fail_probe.api_probe_note.as_deref(), Some("不可达"));
    let deg_card = build_ping_card_with_probe(&env, now, Some(&fail_probe));
    assert_eq!(deg_card.badge.as_deref(), Some("0.4 ms"));
    let deg_plain = deg_card.render_plain_text();
    assert!(deg_plain.contains("不可达"), "{deg_plain}");

    // 3. 端到端通过 try_handle_builtin 执行 `/ping`（即使 get_me 失败也正常发出回复）
    let mut live_env = make_group_msg("ev_ping_live", "/ping");
    live_env.actor_openid = Some("USER_1".to_owned());
    assert!(try_handle_builtin(&runtime.state, &live_env).await);

    runtime.shutdown("done").await;
}

#[tokio::test]
async fn webhook_401_skips_metric_write_and_valid_dispatch_records_nonblocking() {
    let dir = TempDir::new("wh_metrics_nb");
    let (pub_base, runtime, stop_tx) = start_host_with_qq_mock(&dir, "http://127.0.0.1:1").await;
    let client = Client::new();
    let url = format!("{pub_base}/webhook/qq/main");

    let op0_body = br#"{"op":0,"id":"ev_wh_nb_1","t":"GROUP_AT_MESSAGE_CREATE","d":{"id":"m_nb_1","content":"hello","timestamp":"2026-12-08T00:00:00Z","group_openid":"G_NB","author":{"member_openid":"U_NB"}}}"#;
    let ts = Utc::now().timestamp().to_string();

    // 1. 未认证 / 错误签名 401 绝不向 SQLite `host_metrics` 写入错误计数（防匿名公网写放大）
    let r_unauth = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(HEADER_BOT_APPID, "10203040")
        .header(HEADER_TIMESTAMP, &ts)
        .header(HEADER_SIGNATURE, "00".repeat(64))
        .body(op0_body.as_slice())
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status(), 401);

    // FIFO 屏障确保若存在误写必定落盘可见
    runtime
        .state
        .store
        .record_event_if_new("main", "__barrier_after_401__", Utc::now().timestamp())
        .await
        .unwrap();
    let after_401 = runtime
        .state
        .store
        .get_host_metrics_summary(Some("main"))
        .await
        .unwrap();
    assert_eq!(after_401.errors, 0, "401 must not persist to host_metrics");
    assert_eq!(after_401.msg_received, 0);

    // 2. 合法签名 op=0 经非阻塞 try_increment_metric 记录 msg_received；重复投递记录 skipped
    let sig = sign_webhook_request("qq_reg_secret_123456", &ts, op0_body);
    for _ in 0..4 {
        let r = client
            .post(&url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(HEADER_BOT_APPID, "10203040")
            .header(HEADER_TIMESTAMP, &ts)
            .header(HEADER_SIGNATURE, &sig)
            .body(op0_body.as_slice())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }

    runtime
        .state
        .store
        .record_event_if_new("main", "__barrier_after_ok__", Utc::now().timestamp())
        .await
        .unwrap();
    let after_ok = runtime
        .state
        .store
        .get_host_metrics_summary(Some("main"))
        .await
        .unwrap();
    assert_eq!(after_ok.errors, 0);
    assert_eq!(after_ok.msg_received, 1);
    // 3 次重复投递均命中去重非阻塞写入 skipped（即使后台分发未触发或已触发，skipped 必 >= 3）
    assert!(
        after_ok.skipped >= 3,
        "expected >= 3 skipped from duplicate deliveries, got {}",
        after_ok.skipped
    );

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}
