//! 全命令 RBAC 强校验、权威 `actor_is_admin` 注入与分权限 `/help` 菜单集成测试。

#![forbid(unsafe_code)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bot_core::{
    AdminIdentity, BotConfig, GithubConfig, GithubVerifyConfig, HostConfig, NewPendingNotification,
    RbacConfig, SecretCipher, SecretString, ServerConfig, StorageConfig,
};
use bot_host::HostRuntime;
use bot_host::builtin_cmds::try_handle_builtin;
use bot_host::builtin_help::build_help_card;
use bot_host::dispatcher::dispatch_single_event;
use bot_rpc_schema::{
    CommandRoute, CommandSubroute, EventDispatchParams, EventDispatchResult, PluginRegisterParams,
    RouteScope, RpcFrame, RpcResponse, methods,
};
use chrono::Utc;
use common::{TempDir, connect_and_hello, make_group_msg, register_and_start_plugin, ws_rpc};
use futures_util::{SinkExt, StreamExt};
use qq_official_types::{CardTone, MessageTarget};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

async fn spawn_mock_qq() -> (String, Arc<Mutex<Vec<String>>>) {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let sent_ref = Arc::clone(&sent);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let log = Arc::clone(&sent_ref);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first = raw.lines().next().unwrap_or("");
                let body = if first.contains("/token") {
                    r#"{"access_token":"qq_tok","expires_in":7200}"#
                } else {
                    if let Some((_, payload)) = raw.split_once("\r\n\r\n") {
                        log.lock().unwrap().push(payload.to_owned());
                    }
                    r#"{"id":"m_ok","timestamp":"2026-12-07T12:00:00Z"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), sent)
}

async fn boot_rbac_host(dir: &TempDir, mock_url: &str) -> HostRuntime {
    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: "127.0.0.1:0".to_owned(),
            public_base_url: Some("https://qqbot.example.com".to_owned()),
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
            app_secret: Some(SecretString::new("qq_secret_rbac")),
            app_secret_env: None,
            sandbox: true,
            api_base_url: Some(mock_url.to_owned()),
            token_url: Some(format!("{mock_url}/token")),
            default_render_mode: Default::default(),
            markdown_template_id: None,
            template_param_mapping: None,
            enabled: true,
        }],
        github: GithubConfig {
            enabled: true,
            client_id: Some("cid".to_owned()),
            bot_display_name: Some("ExampleBot".to_owned()),
            ..Default::default()
        },
        github_verify: GithubVerifyConfig {
            enabled: true,
            client_id: Some("vcid".to_owned()),
            bot_display_name: "ExampleBot".to_owned(),
            ..Default::default()
        },
        rbac: RbacConfig {
            super_admins: vec![AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "ADMIN_ROOT".to_owned(),
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let key = *SecretCipher::generate_key().unwrap();
    HostRuntime::bootstrap(cfg, key, None, None).await.unwrap()
}

fn register_sample_plugins(runtime: &HostRuntime) {
    runtime
        .state
        .router
        .register_plugin(
            "github",
            vec![],
            PluginRegisterParams {
                commands: vec![CommandRoute {
                    name: "/gh".to_owned(),
                    aliases: vec!["/github".to_owned()],
                    description: "GitHub 身份与协作".to_owned(),
                    scopes: vec![RouteScope::Group, RouteScope::C2c],
                    priority: 50,
                    admin_only: false,
                    min_level: None,
                    usage: None,
                    category: Some("GitHub".to_owned()),
                    subcommands: vec![
                        CommandSubroute {
                            name: "verify".to_owned(),
                            description: "发起只读 GitHub 活跃度验证".to_owned(),
                            admin_only: false,
                            min_level: None,
                        },
                        CommandSubroute {
                            name: "verify-confirm <短码>".to_owned(),
                            description: "群聊回填 6 位验证短码".to_owned(),
                            admin_only: false,
                            min_level: None,
                        },
                        CommandSubroute {
                            name: "check".to_owned(),
                            description: "查看本人验证状态".to_owned(),
                            admin_only: false,
                            min_level: None,
                        },
                        CommandSubroute {
                            name: "verify-repo list".to_owned(),
                            description: "查看指定验证仓库列表".to_owned(),
                            admin_only: false,
                            min_level: None,
                        },
                        CommandSubroute {
                            name: "bind".to_owned(),
                            description: "绑定管理员 GitHub 账号".to_owned(),
                            admin_only: true,
                            min_level: None,
                        },
                        CommandSubroute {
                            name: "watch <owner/repo>".to_owned(),
                            description: "订阅仓库动态".to_owned(),
                            admin_only: true,
                            min_level: None,
                        },
                        CommandSubroute {
                            name: "pr <编号>".to_owned(),
                            description: "查看 PR 详情".to_owned(),
                            admin_only: true,
                            min_level: None,
                        },
                        CommandSubroute {
                            name: "inbox".to_owned(),
                            description: "拉取待读主动通知".to_owned(),
                            admin_only: true,
                            min_level: None,
                        },
                    ],
                }],
                ..Default::default()
            },
        )
        .unwrap();

    runtime
        .state
        .router
        .register_plugin(
            "utility-py",
            vec![],
            PluginRegisterParams {
                commands: vec![
                    CommandRoute {
                        name: "/hitokoto".to_owned(),
                        aliases: vec!["/quote".to_owned()],
                        description: "随机一言 [link](https://evil.test) <tag>".to_owned(),
                        scopes: vec![],
                        priority: 100,
                        admin_only: false,
                        min_level: None,
                        usage: None,
                        category: Some("娱乐与工具".to_owned()),
                        subcommands: vec![],
                    },
                    CommandRoute {
                        name: "/api-status".to_owned(),
                        aliases: vec!["/ping-api".to_owned()],
                        description: "探测上游接口健康".to_owned(),
                        scopes: vec![],
                        priority: 100,
                        admin_only: true,
                        min_level: None,
                        usage: None,
                        category: Some("系统运维与调试".to_owned()),
                        subcommands: vec![],
                    },
                    CommandRoute {
                        name: "/card".to_owned(),
                        aliases: vec![],
                        description: "渲染调试卡片".to_owned(),
                        scopes: vec![],
                        priority: 100,
                        admin_only: true,
                        min_level: None,
                        usage: Some("[dark|light]".to_owned()),
                        category: Some("系统运维与调试".to_owned()),
                        subcommands: vec![],
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();
}

#[tokio::test]
async fn help_menu_isolates_admin_commands_and_escapes_plugin_descriptions() {
    let dir = TempDir::new("help_rbac");
    let (mock_url, _) = spawn_mock_qq().await;
    let runtime = boot_rbac_host(&dir, &mock_url).await;

    // 1. 无 Sidecar 插件在线时的兜底视图同样严格隐藏管理员命令（/status 为全员基础指令）
    let fb_user = build_help_card(&runtime.state, "main", false, "");
    let fb_md = fb_user.render_native_markdown().0.content.unwrap();
    assert!(fb_md.contains("/gh verify"));
    assert!(fb_md.contains("/status"));
    for secret in ["/plugin", "/quota", "/inbox", "/gh bind", "/gh whoami"] {
        assert!(!fb_md.contains(secret), "fallback leaked `{secret}`");
    }

    // 2. 注册在线插件后验证动态分组
    register_sample_plugins(&runtime);

    let member_card = build_help_card(&runtime.state, "main", false, "");
    assert_eq!(member_card.tone, CardTone::Info);
    assert_eq!(member_card.badge, None);
    assert!(member_card.validate_enterprise().unwrap().is_empty());
    let (member_native, member_kb) = member_card.render_native_markdown();
    let member_md = member_native.content.unwrap();
    assert!(member_md.contains("ExampleBot · 共 10 项可用指令"));
    assert!(member_md.contains("> ExampleBot · 共 10 项可用指令\n\n**基础指令**"));
    assert!(!member_md.contains("普通成员"));
    assert!(!member_md.contains("当前身份"));
    assert!(!member_md.contains("发送 /perm 查看当前权限等级"));
    assert!(member_md.contains("\n***\n> 发送 /gh help 查看 GitHub 详细说明"));
    // 普通成员快捷按钮行不含“我的权限”，提供“刷新菜单”
    let member_kb_json = serde_json::to_string(&member_kb).unwrap();
    assert!(!member_kb_json.contains("我的权限"));
    assert!(member_kb_json.contains("刷新菜单"));
    assert!(!member_md.contains("[管理]"));
    assert!(member_md.contains("**基础指令**"));
    assert!(member_md.contains("`/ping`  查看处理耗时与 QQ 接口延迟"));
    assert!(member_md.contains("`/status`  查看机器人运行状态"));
    assert!(member_md.contains("`/perm`  查看我的权限等级"));
    assert!(member_md.contains("**GitHub 验证**"));
    assert!(member_md.contains("**娱乐与工具**"));
    assert!(member_md.contains("`/hitokoto`"));
    // 插件描述中的 Markdown 注入必须被零宽空格打断且零反斜杠
    assert!(member_md.contains("[link]\u{200B}(https://evil.test)"));
    assert!(member_md.contains("<\u{200B}tag>"));
    assert!(!member_md.contains("\\[link\\]"));
    // 去掉 [plugin_id] 后缀且零 GFM 表格
    assert!(!member_md.contains("[utility-py]"));
    assert!(!member_md.contains("[github]"));
    assert!(!member_md.contains("| --- |"));
    // 严格零管理员指令泄漏
    for forbidden in [
        "GitHub 管理与协作",
        "系统运维与调试",
        "/plugin",
        "/quota",
        "/inbox",
        "/gh bind",
        "/gh watch",
        "/gh pr",
        "/gh inbox",
        "/api-status",
        "/card",
    ] {
        assert!(
            !member_md.contains(forbidden),
            "member /help leaked `{forbidden}`:\n{member_md}"
        );
    }

    // 非管理员查 `/help admin` 或 `/help plugin` 绝不泄露任何管理员指令
    for q in ["admin", "ops", "plugin", "api-status", "bind"] {
        let filtered = build_help_card(&runtime.state, "main", false, q);
        let md = filtered.render_native_markdown().0.content.unwrap();
        for forbidden in [
            "/plugin",
            "/quota",
            "/inbox",
            "/api-status",
            "/gh bind",
            "/gh watch",
        ] {
            assert!(
                !md.contains(forbidden),
                "member `/help {q}` leaked `{forbidden}`"
            );
        }
    }

    // 管理员视图展开全部 5 个分组
    let admin_card = build_help_card(&runtime.state, "main", true, "");
    assert_eq!(admin_card.badge.as_deref(), Some("管理员"));
    let admin_md = admin_card.render_native_markdown().0.content.unwrap();
    assert!(admin_md.contains("ExampleBot · 当前身份：管理员（2级）"));
    assert!(admin_md.contains("[管理]"));
    assert!(!admin_md.contains("[超管]"));
    for expected in [
        "**基础指令**",
        "**GitHub 验证**",
        "**娱乐与工具**",
        "**GitHub 管理与协作**",
        "**系统运维与调试**",
        "/gh bind",
        "/gh watch <owner/repo>",
        "/status",
        "/plugin <动作>",
        "/quota",
        "/inbox",
        "/stats [范围|指令]",
        "/perm list|set|revoke",
        "/cmd list|group-*|user-*",
        "/api-status",
        "/card [dark|light]",
    ] {
        assert!(
            admin_md.contains(expected),
            "admin /help missing `{expected}`"
        );
    }

    // 管理员 `/help admin` 仅展示管理员分组
    let admin_only_md = build_help_card(&runtime.state, "main", true, "admin")
        .render_native_markdown()
        .0
        .content
        .unwrap();
    assert!(admin_only_md.contains("**系统运维与调试**"));
    assert!(admin_only_md.contains("**GitHub 管理与协作**"));
    assert!(!admin_only_md.contains("**基础指令**"));

    // 注册无空格 `/gh-*` 快捷指令后，`GitHub 验证` 仅展示这 4 条快捷指令，不再重复堆叠 `/gh verify` 等子命令
    runtime
        .state
        .router
        .register_plugin(
            "github-shortcuts",
            vec![],
            PluginRegisterParams {
                commands: vec![
                    CommandRoute {
                        name: "/gh-verify".to_owned(),
                        aliases: vec![],
                        description: "发起只读 GitHub 验证".to_owned(),
                        scopes: vec![],
                        priority: 50,
                        admin_only: false,
                        min_level: None,
                        usage: None,
                        category: Some("GitHub 验证".to_owned()),
                        subcommands: vec![],
                    },
                    CommandRoute {
                        name: "/gh-confirm".to_owned(),
                        aliases: vec![],
                        description: "群聊回填 6 位验证短码".to_owned(),
                        scopes: vec![],
                        priority: 50,
                        admin_only: false,
                        min_level: None,
                        usage: Some("<短码>".to_owned()),
                        category: Some("GitHub 验证".to_owned()),
                        subcommands: vec![],
                    },
                    CommandRoute {
                        name: "/gh-check".to_owned(),
                        aliases: vec![],
                        description: "查看本人验证状态".to_owned(),
                        scopes: vec![],
                        priority: 50,
                        admin_only: false,
                        min_level: None,
                        usage: None,
                        category: Some("GitHub 验证".to_owned()),
                        subcommands: vec![],
                    },
                    CommandRoute {
                        name: "/gh-repos".to_owned(),
                        aliases: vec![],
                        description: "查看指定验证仓库列表".to_owned(),
                        scopes: vec![],
                        priority: 50,
                        admin_only: false,
                        min_level: None,
                        usage: None,
                        category: Some("GitHub 验证".to_owned()),
                        subcommands: vec![],
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();
    let dedup_md = build_help_card(&runtime.state, "main", false, "gh")
        .render_native_markdown()
        .0
        .content
        .unwrap();
    assert!(dedup_md.contains("`/gh-verify`"));
    assert!(dedup_md.contains("`/gh-confirm <短码>`"));
    assert!(dedup_md.contains("`/gh-check`"));
    assert!(dedup_md.contains("`/gh-repos`"));
    assert!(!dedup_md.contains("`/gh verify`"));
    assert!(!dedup_md.contains("`/gh verify-confirm"));

    // render_plain_text 绝不含零宽空格
    let member_plain = build_help_card(&runtime.state, "main", false, "basic").render_plain_text();
    assert!(!member_plain.contains('\u{200B}'));

    runtime.shutdown("done").await;
}

#[tokio::test]
async fn builtin_and_github_subcommand_rbac_and_dispatcher_gate() {
    let dir = TempDir::new("cmd_rbac_gate");
    let (mock_url, sent_log) = spawn_mock_qq().await;
    let runtime = boot_rbac_host(&dir, &mock_url).await;
    register_sample_plugins(&runtime);

    // 预置 1 条待读通知，验证普通成员调 `/inbox` 不会消费
    let target = MessageTarget::group("GRP_REG");
    let target_json = serde_json::to_string(&target).unwrap();
    runtime
        .state
        .store
        .enqueue_pending_notification(NewPendingNotification {
            id: "pn_1".to_owned(),
            bot_id: "main".to_owned(),
            target_json: target_json.clone(),
            plugin_id: "github".to_owned(),
            priority: "normal".to_owned(),
            title: "PR merged".to_owned(),
            body_json: r#"{"kind":"text","text":"hi"}"#.to_owned(),
            dedup_key: None,
            created_at: Utc::now().timestamp(),
        })
        .await
        .unwrap();

    // 1. 普通成员调 /plugin /quota /inbox 全部被拦截；/status 返回成员精简视图（不暴露管理员统计）
    for (i, cmd) in ["/plugin list", "/quota", "/inbox"].iter().enumerate() {
        let mut env = make_group_msg(&format!("ev_b_{i}"), cmd);
        env.actor_openid = Some("MEMBER_A".to_owned());
        assert!(try_handle_builtin(&runtime.state, &env).await);
        let last = sent_log.lock().unwrap().last().cloned().unwrap_or_default();
        assert!(
            last.contains("权限不足"),
            "`{cmd}` should be denied: {last}"
        );
        assert!(
            !last.contains("\\`"),
            "escaped backtick leaked in `{cmd}`: {last}"
        );
    }
    let mut mem_status = make_group_msg("ev_b_status", "/status");
    mem_status.actor_openid = Some("MEMBER_A".to_owned());
    assert!(try_handle_builtin(&runtime.state, &mem_status).await);
    let mem_status_sent = sent_log.lock().unwrap().last().cloned().unwrap_or_default();
    assert!(mem_status_sent.contains("运行状态"));
    assert!(mem_status_sent.contains("运行正常"));
    assert!(!mem_status_sent.contains("收发消息"));
    assert!(!mem_status_sent.contains("安装规模"));
    let (pending, _) = runtime
        .state
        .store
        .list_pending_notifications("main", &target_json, 10)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1, "non-admin /inbox must not drain queue");

    // 管理员调 /inbox 成功并消费
    let mut adm_inbox = make_group_msg("ev_adm_inbox", "/inbox");
    adm_inbox.actor_openid = Some("ADMIN_ROOT".to_owned());
    assert!(try_handle_builtin(&runtime.state, &adm_inbox).await);
    let (pending_after, _) = runtime
        .state
        .store
        .list_pending_notifications("main", &target_json, 10)
        .await
        .unwrap();
    assert_eq!(pending_after.len(), 0, "admin /inbox should drain queue");

    // 2. `/gh` & `/github` 统一宿主前置门禁（Sidecar 在线）
    let denied_gh = [
        "/gh bind",
        "/gh login",
        "/gh confirm 123456",
        "/gh unbind",
        "/gh logout",
        "/gh status",
        "/gh whoami",
        "/gh watch org/repo",
        "/gh unwatch org/repo",
        "/gh list",
        "/gh ls",
        "/gh pr 42",
        "/gh issue 7",
        "/gh r #r1 hi",
        "/gh reply #r1 hi",
        "/gh label #r1 bug",
        "/gh approve #r1",
        "/gh merge #r1",
        "/gh close #r1",
        "/gh inbox",
        "/gh verify-repo add org/evil",
        "/github vrepo rm org/repo",
        "/gh check OTHER_USER",
        "/gh check member_a", // 大小写不匹配，精确匹配拒绝
        "/gh unknown-op",
    ];
    for (i, cmd) in denied_gh.iter().enumerate() {
        let mut env = make_group_msg(&format!("ev_ghd_{i}"), cmd);
        env.actor_openid = Some("MEMBER_A".to_owned());
        assert!(
            try_handle_builtin(&runtime.state, &env).await,
            "non-admin `{cmd}` must be intercepted by host"
        );
    }

    let allowed_gh = [
        "/gh",
        "/gh help",
        "/gh -h",
        "/gh --help",
        "/gh verify",
        "/gh verify-confirm 123456",
        "/gh vconfirm 123456",
        "/gh check",
        "/gh check MEMBER_A",
        "/gh verify-repo",
        "/gh verify-repo list",
        "/gh vrepo ls",
    ];
    for (i, cmd) in allowed_gh.iter().enumerate() {
        let mut env = make_group_msg(&format!("ev_gha_{i}"), cmd);
        env.actor_openid = Some("MEMBER_A".to_owned());
        assert!(
            !try_handle_builtin(&runtime.state, &env).await,
            "public `{cmd}` must forward to online sidecar"
        );
    }

    // 管理员所有 /gh 写指令正常放行给 Sidecar
    for (i, cmd) in ["/gh bind", "/gh watch org/repo", "/gh check OTHER_USER"]
        .iter()
        .enumerate()
    {
        let mut env = make_group_msg(&format!("ev_gh_adm_{i}"), cmd);
        env.actor_openid = Some("ADMIN_ROOT".to_owned());
        assert!(
            !try_handle_builtin(&runtime.state, &env).await,
            "admin `{cmd}` should forward to sidecar"
        );
    }

    // 3. dispatcher 权威覆盖 actor_is_admin 并拦截 Sidecar admin_only: true 命令
    let tok = register_and_start_plugin(&runtime, &dir, "ops_plug", vec![], 1024, None).await;
    let mut ws = connect_and_hello(&runtime.state.rpc_ws_url, "ops_plug", &tok).await;
    let reg = ws_rpc(
        &mut ws,
        1,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            commands: vec![
                CommandRoute {
                    name: "/secret-ops".to_owned(),
                    aliases: vec![],
                    description: "管理员专享".to_owned(),
                    scopes: vec![],
                    priority: 10,
                    admin_only: true,
                    min_level: None,
                    usage: None,
                    category: None,
                    subcommands: vec![],
                },
                CommandRoute {
                    name: "/public-tool".to_owned(),
                    aliases: vec![],
                    description: "公开工具".to_owned(),
                    scopes: vec![],
                    priority: 10,
                    admin_only: false,
                    min_level: None,
                    usage: None,
                    category: None,
                    subcommands: vec![],
                },
            ],
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert!(reg.error.is_none());

    let received: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_ref = Arc::clone(&received);
    let sidecar_task = tokio::spawn(async move {
        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            if let Ok(RpcFrame::Request(req)) = serde_json::from_str::<RpcFrame>(&txt) {
                if req.method == methods::EVENT_DISPATCH {
                    let p: EventDispatchParams = serde_json::from_value(req.params).unwrap();
                    recv_ref
                        .lock()
                        .unwrap()
                        .push((p.route_key.unwrap_or_default(), p.envelope.actor_is_admin));
                }
                if let Some(id) = req.id {
                    let ok = RpcFrame::Response(RpcResponse::ok(
                        id,
                        serde_json::to_value(EventDispatchResult {
                            outcome: bot_rpc_schema::DispatchOutcome::Handled,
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

    // 普通成员即使伪造 actor_is_admin = true，也必须被拦截且不派发给 Sidecar
    let mut spoof_secret = make_group_msg("ev_spoof_1", "/secret-ops");
    spoof_secret.actor_openid = Some("MEMBER_A".to_owned());
    spoof_secret.actor_is_admin = true;
    dispatch_single_event(&runtime.state, spoof_secret).await;

    // 普通成员伪造 actor_is_admin = true 调用公开指令，Sidecar 收到的必须是 false
    let mut spoof_pub = make_group_msg("ev_spoof_2", "/public-tool");
    spoof_pub.actor_openid = Some("MEMBER_A".to_owned());
    spoof_pub.actor_is_admin = true;
    dispatch_single_event(&runtime.state, spoof_pub).await;

    // 管理员调用 admin_only 指令（初始 false），宿主注入 true 并正常派发
    let mut real_admin = make_group_msg("ev_real_adm", "/secret-ops");
    real_admin.actor_openid = Some("ADMIN_ROOT".to_owned());
    real_admin.actor_is_admin = false;
    dispatch_single_event(&runtime.state, real_admin).await;

    tokio::time::sleep(Duration::from_millis(80)).await;
    sidecar_task.abort();

    let calls = received.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![
            ("/public-tool".to_owned(), false),
            ("/secret-ops".to_owned(), true),
        ]
    );

    // 验证发送给普通成员的 /secret-ops 拦截卡片
    let sent_all = sent_log.lock().unwrap().join("\n");
    assert!(
        sent_all.contains("需要「管理员（2级）」及以上权限"),
        "expected host denial card for /secret-ops: {sent_all}"
    );

    runtime.shutdown("done").await;
}

#[tokio::test]
async fn help_usage_deduplicates_command_prefix() {
    let dir = TempDir::new("help_usage_dedup");
    let (mock_url, _) = spawn_mock_qq().await;
    let runtime = boot_rbac_host(&dir, &mock_url).await;

    runtime
        .state
        .router
        .register_plugin(
            "utility-py",
            vec![],
            PluginRegisterParams {
                commands: vec![
                    CommandRoute {
                        name: "/hitokoto".to_owned(),
                        aliases: vec![],
                        description: "与命令同名 usage".to_owned(),
                        scopes: vec![],
                        priority: 10,
                        admin_only: false,
                        min_level: None,
                        usage: Some("/hitokoto".to_owned()),
                        category: None,
                        subcommands: vec![],
                    },
                    CommandRoute {
                        name: "/card".to_owned(),
                        aliases: vec![],
                        description: "自带命令名前缀 usage".to_owned(),
                        scopes: vec![],
                        priority: 20,
                        admin_only: false,
                        min_level: None,
                        usage: Some("/card [dark|light]".to_owned()),
                        category: None,
                        subcommands: vec![],
                    },
                    CommandRoute {
                        name: "/theme".to_owned(),
                        aliases: vec![],
                        description: "纯参数后缀 usage".to_owned(),
                        scopes: vec![],
                        priority: 30,
                        admin_only: false,
                        min_level: None,
                        usage: Some("[dark|light]".to_owned()),
                        category: None,
                        subcommands: vec![],
                    },
                    CommandRoute {
                        name: "/upper".to_owned(),
                        aliases: vec![],
                        description: "大小写无关前缀去重".to_owned(),
                        scopes: vec![],
                        priority: 40,
                        admin_only: false,
                        min_level: None,
                        usage: Some("/UPPER <arg>".to_owned()),
                        category: None,
                        subcommands: vec![],
                    },
                ],
                ..Default::default()
            },
        )
        .unwrap();

    let md = build_help_card(&runtime.state, "main", false, "tools")
        .render_native_markdown()
        .0
        .content
        .unwrap();
    assert!(md.contains("- `/hitokoto`  与命令同名 usage"), "{md}");
    assert!(!md.contains("/hitokoto /hitokoto"), "{md}");
    assert!(
        md.contains("- `/card [dark|light]`  自带命令名前缀 usage"),
        "{md}"
    );
    assert!(!md.contains("/card /card"), "{md}");
    assert!(
        md.contains("- `/theme [dark|light]`  纯参数后缀 usage"),
        "{md}"
    );
    assert!(md.contains("- `/UPPER <arg>`  大小写无关前缀去重"), "{md}");
    assert!(!md.contains("/upper /UPPER"), "{md}");

    runtime.shutdown("done").await;
}
