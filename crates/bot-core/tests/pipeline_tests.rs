//! ot-core 路由、富媒体沙箱与发信降级管线集成测试。

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bot_core::{
    BotRuntime, CoreError, EventRouter, HmacSigner, HostStore, LocalMediaBackend, MediaConfig,
    MediaService, PrimaryRoute, QuotaConfig, SendPipeline, proactive_period_key,
};
use bot_rpc_schema::{
    CommandRoute, EventEnvelope, GuardRegistration, InteractionRoute, MediaRegisterFileParams,
    MessageBody, ObserverRegistration, PluginRegisterParams, QqSendParams, RouteScope, error_codes,
};
use chrono::{TimeZone, Utc};
use qq_official_client::{QqClient, QqClientConfig};
use qq_official_types::events::group::{GroupAuthor, GroupMessageEvent};
use qq_official_types::events::interaction::{
    InteractionData, InteractionEvent, InteractionResolved,
};
use qq_official_types::{CardSpec, CardTone, FileType, MessageTarget, QqEvent, RenderMode};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hx-qqbot-{prefix}-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_group_envelope(bot_id: &str, group: &str, user: &str, text: &str) -> EventEnvelope {
    let ev = QqEvent::GroupAtMessageCreate(GroupMessageEvent {
        id: "msg_1".to_owned(),
        content: text.to_owned(),
        timestamp: "2026-12-07T10:00:00Z".to_owned(),
        group_id: None,
        group_openid: group.to_owned(),
        author: GroupAuthor {
            member_openid: Some(user.to_owned()),
            ..Default::default()
        },
        ..Default::default()
    });
    EventEnvelope::from_event(bot_id, "10001", false, "ev_1", "2026-12-07T10:00:00Z", ev)
}

fn make_interaction_envelope(bot_id: &str, group: &str, user: &str, data: &str) -> EventEnvelope {
    let ev = QqEvent::InteractionCreate(InteractionEvent {
        id: "int_1".to_owned(),
        interaction_type: 11,
        scene: Some("group".to_owned()),
        chat_type: Some(1),
        group_openid: Some(group.to_owned()),
        group_member_openid: Some(user.to_owned()),
        data: InteractionData {
            resolved: Some(InteractionResolved {
                button_data: Some(data.to_owned()),
                button_id: Some("btn_1".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        },
        ..Default::default()
    });
    EventEnvelope::from_event(
        bot_id,
        "10001",
        false,
        "ev_int_1",
        "2026-12-07T10:00:00Z",
        ev,
    )
}

/// 轻量本地 HTTP mock 服务器（读取请求头与 JSON body，依次返回队列中的 `(status, body)`）。
async fn spawn_mock_http<F>(handler: F) -> String
where
    F: Fn(String, String) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock listener");
    let addr = listener.local_addr().expect("local addr");
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let header_end;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len: usize = header_text
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req_line = header_text.lines().next().unwrap_or("").to_owned();
                let body_str = String::from_utf8_lossy(
                    &buf[header_end..buf.len().min(header_end + content_len)],
                )
                .to_string();
                let (status, resp_body) = h(req_line, body_str);
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    format!("http://{addr}")
}

#[test]
fn router_five_layers_conflict_detection_and_cancel_escape() {
    let router = EventRouter::new(vec!["/".to_owned()], 120);
    let now = Utc::now();

    router
        .register_plugin(
            "github",
            vec!["main".to_owned()],
            PluginRegisterParams {
                commands: vec![CommandRoute {
                    name: "/gh".to_owned(),
                    aliases: vec!["/github".to_owned()],
                    description: "GitHub 双向操作".to_owned(),
                    scopes: vec![RouteScope::Group, RouteScope::C2c],
                    priority: 50,
                    admin_only: false,
                    min_level: None,
                    usage: None,
                    category: Some("GitHub".to_owned()),
                    subcommands: vec![],
                }],
                interactions: vec![InteractionRoute {
                    prefix: "gh:".to_owned(),
                    description: "GitHub 按钮".to_owned(),
                }],
                guards: vec![GuardRegistration {
                    id: "g_late".to_owned(),
                    event_types: vec![],
                    priority: 20,
                }],
                observers: vec![ObserverRegistration {
                    id: "obs_gh".to_owned(),
                    event_types: vec![],
                }],
                fallback: false,
                ..Default::default()
            },
        )
        .expect("register github");

    // 冲突检测：重复命令别名返回 ROUTE_CONFLICT (-32016)
    let conflict = router
        .register_plugin(
            "evil",
            vec![],
            PluginRegisterParams {
                commands: vec![CommandRoute {
                    name: "github".to_owned(),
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
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(conflict.to_rpc_error().code, error_codes::ROUTE_CONFLICT);

    // 冲突检测：互相包含的互动前缀返回 ROUTE_CONFLICT
    let inter_conflict = router
        .register_plugin(
            "evil2",
            vec!["main".to_owned()],
            PluginRegisterParams {
                interactions: vec![InteractionRoute {
                    prefix: "gh:merge:".to_owned(),
                    description: "hijack".to_owned(),
                }],
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_eq!(
        inter_conflict.to_rpc_error().code,
        error_codes::ROUTE_CONFLICT
    );

    // 不同 bot_filter 允许同名命令
    router
        .register_plugin(
            "other_bot_gh",
            vec!["secondary".to_owned()],
            PluginRegisterParams {
                commands: vec![CommandRoute {
                    name: "/gh".to_owned(),
                    aliases: vec![],
                    description: "Secondary GH".to_owned(),
                    scopes: vec![],
                    priority: 100,
                    admin_only: true,
                    min_level: None,
                    usage: Some("<subcmd>".to_owned()),
                    category: Some("运维".to_owned()),
                    subcommands: vec![],
                }],
                guards: vec![GuardRegistration {
                    id: "g_sec".to_owned(),
                    event_types: vec![],
                    priority: 1,
                }],
                ..Default::default()
            },
        )
        .expect("non-overlapping bot_filter succeeds");

    // 注册更高优先级 Guard 与 Fallback
    router
        .register_plugin(
            "echo",
            vec![],
            PluginRegisterParams {
                guards: vec![GuardRegistration {
                    id: "g_first".to_owned(),
                    event_types: vec!["GROUP_AT_MESSAGE_CREATE".to_owned()],
                    priority: 5,
                }],
                fallback: true,
                ..Default::default()
            },
        )
        .expect("register echo");

    // 验证 Guard 升序、剥离前导 <@!bot> 提及、别名路由与 Observer 收集
    let cmd_env = make_group_envelope("main", "G1", "U1", "<@!999> /github pr 12");
    let plan = router.resolve(&cmd_env, now);
    assert_eq!(plan.guards.len(), 2);
    assert_eq!(plan.guards[0].guard_id, "g_first");
    assert_eq!(plan.guards[1].guard_id, "g_late");
    assert_eq!(plan.observers.len(), 1);
    assert_eq!(
        plan.primary,
        PrimaryRoute::Command {
            plugin_id: "github".to_owned(),
            command: "/gh".to_owned(),
            matched_token: "/github".to_owned(),
            args: "pr 12".to_owned(),
            admin_only: false,
            min_level: bot_rpc_schema::PermissionLevel::User,
        }
    );

    // 验证互动回调匹配
    let int_env = make_interaction_envelope("main", "G1", "U1", "gh:approve:#r12");
    let int_plan = router.resolve(&int_env, now);
    assert!(matches!(
        int_plan.primary,
        PrimaryRoute::Interaction { ref plugin_id, .. } if plugin_id == "github"
    ));

    // 验证会话锁强制带 bot_id 前缀、校验 bot_filter、跨插件互斥与 `/cancel` 延迟删锁（待 Guard 放行）
    assert!(
        !router
            .acquire_session("github", "group:G1:U1", Some(60), None, now)
            .acquired
    );
    assert!(
        !router
            .acquire_session("github", "secondary:group:G1:U1", Some(60), None, now)
            .acquired
    );

    let key = EventRouter::canonical_session_key("main", "group:G1", "U1");
    let acq = router.acquire_session("github", &key, Some(60), Some(json!({"step": 1})), now);
    assert!(acq.acquired);
    let blocked = router.acquire_session("echo", &key, Some(60), None, now);
    assert!(!blocked.acquired);

    let in_session = router.resolve(&make_group_envelope("main", "G1", "U1", "/gh status"), now);
    assert!(matches!(
        in_session.primary,
        PrimaryRoute::Session { ref plugin_id, .. } if plugin_id == "github"
    ));

    // resolve("/cancel") 保持纯只读不提前删锁（防被 Guard 拦截时误清锁）
    let cancelled = router.resolve(&make_group_envelope("main", "G1", "U1", "/cancel"), now);
    assert!(matches!(
        cancelled.primary,
        PrimaryRoute::SessionCancelled { ref plugin_id, ref session_key }
            if plugin_id == "github" && session_key == &key
    ));
    let still_locked = router.resolve(&make_group_envelope("main", "G1", "U1", "hello"), now);
    assert!(matches!(still_locked.primary, PrimaryRoute::Session { .. }));

    // Guard 放行后由宿主显式调用 cancel_session 删锁，随后落入 Fallback
    assert!(router.cancel_session(&key, Some("other")).is_none());
    assert!(router.cancel_session(&key, Some("github")).is_some());
    let after = router.resolve(&make_group_envelope("main", "G1", "U1", "hello"), now);
    assert_eq!(
        after.primary,
        PrimaryRoute::Fallback {
            plugin_id: "echo".to_owned()
        }
    );

    // 自动帮助条目
    assert_eq!(
        router
            .help_entries(Some("main"), Some(RouteScope::Group))
            .len(),
        1
    );
}

#[tokio::test]
async fn media_service_blocks_traversal_and_caches_file_info() {
    let dir = TempDir::new("media");
    let store = HostStore::open(dir.path().join("host.db")).unwrap();
    let backend = Arc::new(LocalMediaBackend::new(dir.path().join("blobs")).unwrap());
    let signer = HmacSigner::new(b"test-signing-key-32bytes-minimum".to_vec()).unwrap();
    let svc = MediaService::new(
        store,
        backend,
        signer,
        MediaConfig {
            max_upload_bytes: 1024,
            signed_url_ttl_secs: 300,
            ..Default::default()
        },
        Some("https://bot.example.com".to_owned()),
    );

    let plugin_data = dir.path().join("plugins/demo");
    let plugin_tmp = plugin_data.join("tmp");
    let outside = dir.path().join("outside_secret.txt");
    std::fs::create_dir_all(&plugin_tmp).unwrap();
    std::fs::write(&outside, b"TOP_SECRET").unwrap();
    std::fs::write(plugin_tmp.join("ok.png"), b"\x89PNG\r\n\x1a\nfake").unwrap();

    // 合法文件登记 + SHA-256 去重
    let r1 = svc
        .register_local_file(
            "demo",
            &plugin_data,
            &plugin_tmp,
            &MediaRegisterFileParams {
                path: "ok.png".to_owned(),
                file_type: FileType::Image,
                filename: None,
                content_type: Some("image/png".to_owned()),
                ttl_seconds: Some(600),
            },
        )
        .await
        .expect("register inside tmp");
    let r2 = svc
        .store_bytes(
            "demo",
            b"\x89PNG\r\n\x1a\nfake",
            FileType::Image,
            None,
            "image/png",
            None,
        )
        .await
        .expect("dedup identical bytes");
    assert_eq!(r1.media_id, r2.media_id);

    // 拦截相对路径穿越 `../`
    let trav = svc
        .register_local_file(
            "demo",
            &plugin_data,
            &plugin_tmp,
            &MediaRegisterFileParams {
                path: "../../../outside_secret.txt".to_owned(),
                file_type: FileType::File,
                filename: None,
                content_type: Some("text/plain".to_owned()),
                ttl_seconds: None,
            },
        )
        .await;
    assert!(trav.is_err(), "parent traversal must be blocked");

    // 拦截越界绝对路径
    let abs_escape = svc
        .register_local_file(
            "demo",
            &plugin_data,
            &plugin_tmp,
            &MediaRegisterFileParams {
                path: outside.to_string_lossy().into_owned(),
                file_type: FileType::File,
                filename: None,
                content_type: Some("text/plain".to_owned()),
                ttl_seconds: None,
            },
        )
        .await;
    assert!(abs_escape.is_err(), "absolute outside path must be blocked");

    // 拦截非法 Content-Type 与超限大小（含单插件 max_media_bytes 覆盖与跨插件归属校验）
    assert!(
        svc.store_bytes("demo", b"<html/>", FileType::File, None, "text/html", None)
            .await
            .is_err()
    );
    assert!(
        svc.store_bytes(
            "demo",
            &vec![0u8; 2048],
            FileType::Image,
            None,
            "image/png",
            None
        )
        .await
        .is_err()
    );
    let too_big_for_plugin = svc
        .register_local_file_with_limit(
            "demo",
            &plugin_data,
            &plugin_tmp,
            &MediaRegisterFileParams {
                path: "ok.png".to_owned(),
                file_type: FileType::Image,
                filename: None,
                content_type: Some("image/png".to_owned()),
                ttl_seconds: None,
            },
            Some(4),
        )
        .await;
    assert!(
        too_big_for_plugin.is_err(),
        "per-plugin max_media_bytes must be enforced"
    );

    // 符号链接拒绝（即使目标位于沙箱内也不放行；Windows 无特权创建 symlink 时跳过）
    let sym_path = plugin_tmp.join("link.png");
    #[cfg(unix)]
    let sym_created = std::os::unix::fs::symlink(plugin_tmp.join("ok.png"), &sym_path).is_ok();
    #[cfg(windows)]
    let sym_created =
        std::os::windows::fs::symlink_file(plugin_tmp.join("ok.png"), &sym_path).is_ok();
    if sym_created {
        let sym_res = svc
            .register_local_file(
                "demo",
                &plugin_data,
                &plugin_tmp,
                &MediaRegisterFileParams {
                    path: "link.png".to_owned(),
                    file_type: FileType::Image,
                    filename: None,
                    content_type: Some("image/png".to_owned()),
                    ttl_seconds: None,
                },
            )
            .await;
        assert!(sym_res.is_err(), "symlink inside sandbox must be rejected");
    }

    // HMAC 签名 URL 签发、跨插件归属校验与验签
    assert!(matches!(
        svc.create_signed_url_for_plugin("other_plugin", &r1.media_id, Some(120))
            .await,
        Err(CoreError::Forbidden(_))
    ));
    let signed = svc
        .create_signed_url_for_plugin("demo", &r1.media_id, Some(120))
        .await
        .unwrap();
    let parsed = reqwest::Url::parse(&signed.url).unwrap();
    let params: HashMap<_, _> = parsed.query_pairs().into_owned().collect();
    let exp: i64 = params["exp"].parse().unwrap();
    let sig = &params["sig"];
    let (_, loaded) = svc
        .verify_and_load_signed_media(&r1.media_id, exp, sig)
        .await
        .unwrap();
    assert_eq!(loaded, b"\x89PNG\r\n\x1a\nfake");
    assert!(
        svc.verify_and_load_signed_media_at(&r1.media_id, exp, sig, exp + 1)
            .await
            .is_err()
    );
    assert!(
        svc.verify_and_load_signed_media(&r1.media_id, exp, "0000")
            .await
            .is_err()
    );

    // resolve_file_info 缓存验证（二次调用不重复上传）
    let upload_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&upload_calls);
    let base_url = spawn_mock_http(move |req_line, body| {
        if req_line.contains("/app/getAppAccessToken") {
            return (
                200,
                r#"{"access_token":"tok_mock","expires_in":7200}"#.to_owned(),
            );
        }
        if req_line.contains("/v2/groups/G1/files") {
            assert!(body.contains(r#""srv_send_msg":false"#));
            calls_ref.fetch_add(1, Ordering::SeqCst);
            return (
                200,
                r#"{"file_uuid":"u1","file_info":"FI_CACHED_1","ttl":300}"#.to_owned(),
            );
        }
        (404, "{}".to_owned())
    })
    .await;

    let qq_client = QqClient::new(
        QqClientConfig::custom("10001", "secret", &base_url)
            .token_url(format!("{base_url}/app/getAppAccessToken")),
    )
    .unwrap();
    let target = MessageTarget::group("G1");
    let fi1 = svc
        .resolve_file_info("main", &target, &r1.media_id, &qq_client)
        .await
        .unwrap();
    let fi2 = svc
        .resolve_file_info("main", &target, &r1.media_id, &qq_client)
        .await
        .unwrap();
    assert_eq!(fi1, "FI_CACHED_1");
    assert_eq!(fi2, "FI_CACHED_1");
    assert_eq!(upload_calls.load(Ordering::SeqCst), 1);

    // 过期清理
    let removed = svc
        .cleanup_expired(Utc::now().timestamp() + 3600)
        .await
        .unwrap();
    assert_eq!(removed, 1);
}

#[tokio::test]
async fn send_pipeline_downgrades_markdown_and_enqueues_over_quota() {
    let dir = TempDir::new("sender");
    let store = HostStore::open(dir.path().join("host.db")).unwrap();

    let base_url = spawn_mock_http(|req_line, body| {
        if req_line.contains("/app/getAppAccessToken") {
            return (
                200,
                r#"{"access_token":"tok_mock","expires_in":7200}"#.to_owned(),
            );
        }
        if req_line.contains("/v2/groups/G1/messages") {
            // 原生与模板 Markdown（msg_type=2）均模拟无权限，触发降级至 PlainText（msg_type=0）
            if body.contains(r#""msg_type":2"#) {
                return (
                    403,
                    r#"{"code":11290,"message":"markdown permission denied"}"#.to_owned(),
                );
            }
            return (
                200,
                r#"{"id":"QQ_MSG_1","timestamp":"1700000000"}"#.to_owned(),
            );
        }
        (404, "{}".to_owned())
    })
    .await;

    let client = QqClient::new(
        QqClientConfig::custom("10001", "secret", &base_url)
            .token_url(format!("{base_url}/app/getAppAccessToken")),
    )
    .unwrap();

    let bot = BotRuntime {
        id: "main".to_owned(),
        client,
        default_render_mode: RenderMode::Auto,
        markdown_template_id: Some("tpl_1".to_owned()),
        template_param_mapping: Default::default(),
    };
    let quota = QuotaConfig {
        group_monthly_limit: 1,
        ..Default::default()
    };
    let pipeline = SendPipeline::new(store.clone(), quota, vec![bot], None);
    let now = Utc.with_ymd_and_hms(2026, 12, 7, 10, 0, 0).unwrap();

    assert_eq!(
        proactive_period_key(&MessageTarget::group("G1"), now),
        "month:2026-12"
    );
    assert_eq!(
        proactive_period_key(&MessageTarget::channel("C1"), now),
        "day:2026-12-07"
    );

    let card = CardSpec::builder("Deploy ready")
        .tone(CardTone::Success)
        .badge("OK")
        .build();
    let res1 = pipeline
        .send_at(
            "github",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G1"),
                body: MessageBody::Card(card.clone()),
                render_mode: RenderMode::Auto,
                reply_to_msg_id: None,
                reply_to_event_id: None,
                proactive: true,
                enqueue_on_quota_exceeded: true,
                idempotency_key: Some("k1".to_owned()),
            },
            now,
        )
        .await
        .expect("first proactive send succeeds after downgrade");
    assert_eq!(res1.rendered_mode, RenderMode::PlainText);
    assert!(!res1.queued_to_inbox);

    // 第 2 条超额 -> 自动转入 pending_notifications
    let res2 = pipeline
        .send_at(
            "github",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G1"),
                body: MessageBody::Card(card),
                render_mode: RenderMode::Auto,
                reply_to_msg_id: None,
                reply_to_event_id: None,
                proactive: true,
                enqueue_on_quota_exceeded: true,
                idempotency_key: Some("k2".to_owned()),
            },
            now,
        )
        .await
        .expect("second proactive send queued to inbox");
    assert!(res2.queued_to_inbox);
    assert!(res2.inbox_item_id.is_some());

    // 第 3 条不允许入队 -> 返回 QuotaExceeded
    let err3 = pipeline
        .send_at(
            "github",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G1"),
                body: MessageBody::Text("urgent".to_owned()),
                render_mode: RenderMode::PlainText,
                reply_to_msg_id: None,
                reply_to_event_id: None,
                proactive: true,
                enqueue_on_quota_exceeded: false,
                idempotency_key: None,
            },
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(err3, CoreError::QuotaExceeded { .. }));
}

#[tokio::test]
async fn send_pipeline_passive_seq_template_downgrade_and_digest_flush() {
    let dir = TempDir::new("digest");
    let store = HostStore::open(dir.path().join("host.db")).unwrap();

    let seen_seqs = Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
    let seqs_ref = Arc::clone(&seen_seqs);
    let base_url = spawn_mock_http(move |req_line, body| {
        if req_line.contains("/app/getAppAccessToken") {
            return (
                200,
                r#"{"access_token":"tok_mock","expires_in":7200}"#.to_owned(),
            );
        }
        if req_line.contains("/v2/groups/G2/messages") {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            if let Some(seq) = v.get("msg_seq").and_then(|x| x.as_u64()) {
                seqs_ref.lock().unwrap().push(seq);
            }
            // 原生 Markdown 拒绝，模板 Markdown（带 custom_template_id）放行
            let is_native_md = v
                .get("markdown")
                .and_then(|m| m.get("content"))
                .is_some_and(|c| !c.is_null());
            if is_native_md {
                return (
                    403,
                    r#"{"code":11290,"message":"native markdown denied"}"#.to_owned(),
                );
            }
            return (
                200,
                r#"{"id":"QQ_MSG_TPL","timestamp":"1700000001"}"#.to_owned(),
            );
        }
        (404, "{}".to_owned())
    })
    .await;

    let client = QqClient::new(
        QqClientConfig::custom("10002", "secret", &base_url)
            .token_url(format!("{base_url}/app/getAppAccessToken")),
    )
    .unwrap();
    let bot = BotRuntime {
        id: "main".to_owned(),
        client,
        default_render_mode: RenderMode::Auto,
        markdown_template_id: Some("tpl_enterprise".to_owned()),
        template_param_mapping: Default::default(),
    };
    let quota = QuotaConfig {
        digest_window_secs: 60,
        group_monthly_limit: 4,
        ..Default::default()
    };
    let pipeline = SendPipeline::new(store, quota, vec![bot], None);
    let t0 = Utc.with_ymd_and_hms(2026, 12, 7, 11, 0, 0).unwrap();

    let card = CardSpec::builder("PR #9")
        .tone(CardTone::Info)
        .badge("OPEN")
        .build();
    let r1 = pipeline
        .send_at(
            "github",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G2"),
                body: MessageBody::Card(card),
                render_mode: RenderMode::Auto,
                reply_to_msg_id: Some("PASSIVE_1".to_owned()),
                reply_to_event_id: None,
                proactive: false,
                enqueue_on_quota_exceeded: false,
                idempotency_key: None,
            },
            t0,
        )
        .await
        .expect("downgrade to template markdown");
    assert_eq!(r1.rendered_mode, RenderMode::TemplateMarkdown);

    let _ = pipeline
        .send_at(
            "github",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G2"),
                body: MessageBody::Text("follow-up".to_owned()),
                render_mode: RenderMode::PlainText,
                reply_to_msg_id: Some("PASSIVE_1".to_owned()),
                reply_to_event_id: None,
                proactive: false,
                enqueue_on_quota_exceeded: false,
                idempotency_key: None,
            },
            t0 + chrono::Duration::seconds(5),
        )
        .await
        .expect("second passive reply");
    let seqs = seen_seqs.lock().unwrap().clone();
    // 第 1 条被动回复因 native 失败后降级重试复用 seq=1，第 2 条递增为 seq=2
    assert_eq!(seqs, vec![1, 1, 2]);

    // Digest 时间窗聚合：未到期不刷出，到期后合并为单条主动推送
    pipeline.digest_buffer().push(
        "main",
        MessageTarget::group("G2"),
        "github",
        "PR #1",
        "opened",
        t0,
    );
    pipeline.digest_buffer().push(
        "main",
        MessageTarget::group("G2"),
        "github",
        "PR #2",
        "merged",
        t0,
    );
    assert!(
        pipeline
            .flush_ready_digests(t0 + chrono::Duration::seconds(30))
            .await
            .is_empty()
    );
    let flushed = pipeline
        .flush_ready_digests(t0 + chrono::Duration::seconds(60))
        .await;
    assert_eq!(flushed.len(), 1);
    assert_eq!(
        flushed[0].as_ref().unwrap().rendered_mode,
        RenderMode::TemplateMarkdown
    );
}

#[tokio::test]
async fn send_pipeline_direct_idempotency_dedups_and_blocks_uncertain_retries() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = TempDir::new("direct_idem");
    let store = HostStore::open(dir.path().join("host.db")).unwrap();
    let msg_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&msg_calls);
    let fail_once_400 = Arc::new(AtomicUsize::new(0));
    let fail400_ref = Arc::clone(&fail_once_400);

    let base_url = spawn_mock_http(move |req_line, body| {
        if req_line.contains("/app/getAppAccessToken") {
            return (
                200,
                r#"{"access_token":"tok_idem","expires_in":7200}"#.to_owned(),
            );
        }
        if req_line.contains("/v2/users/U_IDEM/messages") {
            let n = calls_ref.fetch_add(1, Ordering::SeqCst) + 1;
            if body.contains("trigger_400") && fail400_ref.fetch_add(1, Ordering::SeqCst) == 0 {
                return (400, r#"{"code":10001,"message":"bad request"}"#.to_owned());
            }
            if body.contains("trigger_502_quota") {
                return (
                    502,
                    r#"{"code":502,"message":"upstream quota gateway timeout"}"#.to_owned(),
                );
            }
            if body.contains("trigger_502") {
                return (502, r#"{"code":502,"message":"bad gateway"}"#.to_owned());
            }
            return (
                200,
                format!(r#"{{"id":"msg_idem_{n}","timestamp":"2026-04-12T00:00:00Z"}}"#),
            );
        }
        (404, r#"{"message":"not found"}"#.to_owned())
    })
    .await;

    let client = QqClient::new(
        QqClientConfig::custom("10001", "secret", &base_url)
            .token_url(format!("{base_url}/app/getAppAccessToken")),
    )
    .unwrap();
    let bot = BotRuntime {
        id: "main".to_owned(),
        client,
        default_render_mode: RenderMode::PlainText,
        markdown_template_id: None,
        template_param_mapping: Default::default(),
    };
    let quota = QuotaConfig {
        group_monthly_limit: 10,
        c2c_monthly_limit: 10,
        channel_daily_limit: 10,
        dm_daily_limit: 10,
        ..Default::default()
    };
    let pipeline = SendPipeline::new(store, quota, vec![bot], None);
    let now = Utc::now();

    // 1. 直发成功并落盘 sent，相同 idempotency_key 重放直接复用缓存回执，不二次调 QQ API
    let p_ok = QqSendParams {
        bot_id: "main".to_owned(),
        target: MessageTarget::c2c("U_IDEM"),
        body: MessageBody::Text("hello ok".to_owned()),
        render_mode: RenderMode::PlainText,
        reply_to_msg_id: None,
        reply_to_event_id: None,
        proactive: true,
        enqueue_on_quota_exceeded: false,
        idempotency_key: Some("idem-ok-1".to_owned()),
    };
    let r1 = pipeline.send_at("__host__", &p_ok, now).await.unwrap();
    let r2 = pipeline.send_at("__host__", &p_ok, now).await.unwrap();
    assert_eq!(r1.message_id.as_deref(), Some("msg_idem_1"));
    assert_eq!(r2.message_id, r1.message_id);
    assert_eq!(msg_calls.load(Ordering::SeqCst), 1);

    // 2. 明确 400 业务拒收会释放幂等占位，后续同 key 重试可成功发出
    let p_400 = QqSendParams {
        body: MessageBody::Text("trigger_400".to_owned()),
        idempotency_key: Some("idem-400-1".to_owned()),
        ..p_ok.clone()
    };
    assert!(pipeline.send_at("__host__", &p_400, now).await.is_err());
    let r_retry = pipeline.send_at("__host__", &p_400, now).await.unwrap();
    assert!(r_retry.message_id.is_some());
    assert_eq!(msg_calls.load(Ordering::SeqCst), 3);

    // 3. 502 不确定送达错误（哪怕正文含 quota 关键字）均保持 uncertain 占位，绝不误判为明确配额拒收而重发
    let p_502 = QqSendParams {
        body: MessageBody::Text("trigger_502_quota".to_owned()),
        idempotency_key: Some("idem-502-1".to_owned()),
        ..p_ok.clone()
    };
    let err_502 = pipeline.send_at("__host__", &p_502, now).await.unwrap_err();
    assert!(bot_core::is_delivery_uncertain(&err_502));
    assert_eq!(msg_calls.load(Ordering::SeqCst), 4);
    let err_dup = pipeline.send_at("__host__", &p_502, now).await.unwrap_err();
    assert!(matches!(err_dup, CoreError::DeliveryUncertain { .. }));
    assert_eq!(msg_calls.load(Ordering::SeqCst), 4);

    // 4. 鉴权阶段 TokenFetch 传输超时（消息尚未提交）必须释放幂等占位，使同 key 重试成功送达
    let token_attempt = Arc::new(AtomicUsize::new(0));
    let token_att_ref = Arc::clone(&token_attempt);
    let token_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_addr = token_listener.local_addr().unwrap();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut stream, _)) = token_listener.accept().await else {
                break;
            };
            let att = token_att_ref.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                if att == 0 {
                    // 首次鉴权故意挂起超时，验证 TokenFetch 阶段错误不冻结消息幂等键
                    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                    return;
                }
                let body = r#"{"access_token":"tok_after_timeout","expires_in":7200}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    let timeout_client = QqClient::new(
        QqClientConfig::custom("10002", "secret", &base_url)
            .token_url(format!("http://{token_addr}/app/getAppAccessToken"))
            .timeout(std::time::Duration::from_millis(150)),
    )
    .unwrap();
    let dir_auth = TempDir::new("auth_timeout_idem");
    let store_auth = HostStore::open(dir_auth.path().join("host.db")).unwrap();
    let bot_auth = BotRuntime {
        id: "auth_bot".to_owned(),
        client: timeout_client,
        default_render_mode: RenderMode::PlainText,
        markdown_template_id: None,
        template_param_mapping: Default::default(),
    };
    let pipe_auth = SendPipeline::new(
        store_auth,
        QuotaConfig {
            c2c_monthly_limit: 10,
            ..Default::default()
        },
        vec![bot_auth],
        None,
    );
    let p_auth = QqSendParams {
        bot_id: "auth_bot".to_owned(),
        idempotency_key: Some("idem-auth-timeout".to_owned()),
        ..p_ok
    };
    let err_tok = pipe_auth
        .send_at("__host__", &p_auth, now)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_tok,
            CoreError::QqApi(qq_official_client::QqApiError::TokenFetch { .. })
        ),
        "expected TokenFetch on auth timeout, got {err_tok:?}"
    );
    assert!(!bot_core::is_delivery_uncertain(&err_tok));
    let retry_ok = pipe_auth
        .send_at("__host__", &p_auth, now)
        .await
        .expect("retry after auth timeout must succeed without DeliveryUncertain");
    assert!(retry_ok.message_id.is_some());
}
