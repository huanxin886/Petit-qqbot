//! Wave 2 端到端集成测试：
//! 1. 四级权限体系（User / Trusted / Admin / SuperAdmin）、`/perm` 提权/降权、严格等级支配与 `/help` 分级标签；
//! 2. 三维度指令禁用/忽略引擎（全局 × 群聊 × 用户）、`ignore` 静默零回包、`deny` 拒绝提示、别名防绕过与 `/help` 隐藏；
//! 3. 按北京时间日期指令级统计（`calls`/`errors`/`warnings`/`skipped`）与 `/stats` 单日/区间/单指令趋势查询；
//! 4. 受保护本机 Admin HTTP 接口（`/admin/rbac/roles`、`/admin/access/rules`、`/admin/stats/commands`）鉴权与读写。

#![forbid(unsafe_code)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bot_core::{
    AccessControlConfig, AdminIdentity, BotConfig, DisableActionMode, HostConfig, RbacConfig,
    SecretCipher, SecretString, ServerConfig, StorageConfig, beijing_today_str,
};
use bot_host::builtin_cmds::try_handle_builtin;
use bot_host::builtin_help::build_help_card_for_actor;
use bot_host::dispatcher::dispatch_single_event;
use bot_host::{HostRuntime, build_kastron_app};
use bot_rpc_schema::{
    Capability, CommandRoute, DispatchOutcome, EventDispatchParams, EventDispatchResult,
    PermissionLevel, PluginRegisterParams, RpcFrame, RpcResponse, methods,
};
use chrono::{Duration as ChronoDuration, Utc};
use common::{TempDir, connect_and_hello, make_group_msg, register_and_start_plugin, ws_rpc};
use futures_util::{SinkExt, StreamExt};
use kastron::KastronServer;
use qq_official_types::MessageTarget;
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;

async fn spawn_capture_qq() -> (String, Arc<Mutex<Vec<String>>>) {
    let sent = Arc::new(Mutex::new(Vec::<String>::new()));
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
                let mut buf = vec![0u8; 32 * 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (code, body) = if first.contains("/token") {
                    (200, r#"{"access_token":"qq_w2_tok","expires_in":3600}"#)
                } else if first.contains("/messages") {
                    if let Some((_, b)) = req.split_once("\r\n\r\n") {
                        log.lock().unwrap().push(b.to_owned());
                    }
                    (200, r#"{"id":"m_w2","timestamp":"2026-12-08T00:00:00Z"}"#)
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
    (format!("http://{addr}"), sent)
}

async fn boot_wave2_host(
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
            admin_tokens: vec![SecretString::new("w2_admin_secret")],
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
            app_secret: Some(SecretString::new("qq_w2_secret_123456")),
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
                openid: "ADMIN_STATIC".to_owned(),
            }],
            trusted_users: vec![AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "TRUSTED_STATIC".to_owned(),
            }],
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

fn make_cmd(event_id: &str, group: &str, actor: &str, text: &str) -> bot_rpc_schema::EventEnvelope {
    let mut env = make_group_msg(event_id, text);
    env.actor_openid = Some(actor.to_owned());
    env.source_target = Some(MessageTarget::group(group));
    env
}

fn route(name: &str, aliases: &[&str], min_level: PermissionLevel) -> CommandRoute {
    CommandRoute {
        name: name.to_owned(),
        aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
        description: format!("测试指令 {name}"),
        scopes: vec![],
        priority: 50,
        admin_only: min_level.is_admin(),
        min_level: Some(min_level),
        usage: None,
        category: Some("星布谷地".to_owned()),
        subcommands: vec![],
    }
}

fn take_last_sent(sent: &Arc<Mutex<Vec<String>>>) -> String {
    let mut guard = sent.lock().unwrap();
    let joined = guard.join("\n");
    guard.clear();
    joined
}

async fn help_md(
    state: &bot_host::HostState,
    actor: &str,
    level: PermissionLevel,
    group: &str,
) -> String {
    let tgt = MessageTarget::group(group);
    build_help_card_for_actor(state, "main", actor, level, Some(&tgt), "")
        .await
        .render_native_markdown()
        .0
        .content
        .unwrap()
}

#[tokio::test]
async fn four_level_rbac_promote_demote_dominance_and_help_tags() {
    let dir = TempDir::new("w2_rbac");
    let (mock_url, sent) = spawn_capture_qq().await;
    let (runtime, _base, stop_tx) =
        boot_wave2_host(&dir, &mock_url, AccessControlConfig::default()).await;

    // 启动真实 Sidecar 注册 4 个等级的指令
    let tok = register_and_start_plugin(
        &runtime,
        &dir,
        "level_plug",
        vec![Capability::QqSendPassive],
        1024 * 1024,
        None,
    )
    .await;
    let mut ws = connect_and_hello(&runtime.state.rpc_ws_url, "level_plug", &tok).await;
    let reg = ws_rpc(
        &mut ws,
        1,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            commands: vec![
                route("/图鉴", &["/百科"], PermissionLevel::User),
                route("/进阶查询", &[], PermissionLevel::Trusted),
                route("/管理指令", &[], PermissionLevel::Admin),
                route("/超管指令", &[], PermissionLevel::SuperAdmin),
            ],
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert!(reg.error.is_none());

    let dispatched: Arc<Mutex<Vec<(String, PermissionLevel, bool)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let disp_ref = Arc::clone(&dispatched);
    let ws_task = tokio::spawn(async move {
        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            if let Ok(RpcFrame::Request(req)) = serde_json::from_str::<RpcFrame>(&txt) {
                if req.method == methods::EVENT_DISPATCH {
                    let p: EventDispatchParams = serde_json::from_value(req.params).unwrap();
                    disp_ref.lock().unwrap().push((
                        p.route_key.unwrap_or_default(),
                        p.envelope.actor_level,
                        p.envelope.actor_is_admin,
                    ));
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

    // 1. 普通用户查 `/perm` 看到 0 级；查 `/perm list` 被拒；调 `/进阶查询` 被拒
    dispatch_single_event(&runtime.state, make_cmd("e1", "G1", "USER_A", "/perm")).await;
    let msg = take_last_sent(&sent);
    assert!(msg.contains("普通成员") && msg.contains("0级"), "{msg}");

    dispatch_single_event(&runtime.state, make_cmd("e2", "G1", "USER_A", "/perm list")).await;
    assert!(take_last_sent(&sent).contains("权限不足"));

    dispatch_single_event(&runtime.state, make_cmd("e3", "G1", "USER_A", "/进阶查询")).await;
    assert!(take_last_sent(&sent).contains("受信任成员"));

    // 2. 静态管理员提权 USER_A -> trusted 成功，但提权为 admin / 改自己 / 改静态超管 全部被支配规则拒绝
    dispatch_single_event(
        &runtime.state,
        make_cmd("e4", "G1", "ADMIN_STATIC", "/perm set USER_A 进阶"),
    )
    .await;
    assert!(take_last_sent(&sent).contains("权限等级已更新"));
    assert_eq!(
        runtime
            .state
            .resolve_permission_level("main", "USER_A")
            .await,
        PermissionLevel::Trusted
    );

    for (id, text) in [
        ("e5", "/perm set USER_A admin"),
        ("e6", "/perm set ADMIN_STATIC user"),
        ("e7", "/perm revoke SUPER_1"),
        ("e8", "/perm set SUPER_1 user"),
    ] {
        dispatch_single_event(&runtime.state, make_cmd(id, "G1", "ADMIN_STATIC", text)).await;
        assert!(take_last_sent(&sent).contains("操作被拒绝"), "cmd={text}");
    }
    assert_eq!(
        runtime
            .state
            .resolve_permission_level("main", "SUPER_1")
            .await,
        PermissionLevel::SuperAdmin
    );

    // 3. USER_A 晋升 Trusted 后可通过 `/进阶查询`，仍被 `/管理指令` 拦截
    dispatch_single_event(&runtime.state, make_cmd("e9", "G1", "USER_A", "/进阶查询")).await;
    dispatch_single_event(&runtime.state, make_cmd("e10", "G1", "USER_A", "/管理指令")).await;
    assert!(take_last_sent(&sent).contains("管理员（2级）"));

    // 4. 超级管理员可提权 USER_A -> admin（但严禁授予 super_admin），再撤销回 user
    dispatch_single_event(
        &runtime.state,
        make_cmd("e11", "G1", "SUPER_1", "/perm set USER_A super_admin"),
    )
    .await;
    assert!(take_last_sent(&sent).contains("操作被拒绝"));

    dispatch_single_event(
        &runtime.state,
        make_cmd("e12", "G1", "SUPER_1", "/perm set USER_A 管理员"),
    )
    .await;
    assert!(take_last_sent(&sent).contains("权限等级已更新"));

    dispatch_single_event(&runtime.state, make_cmd("e13", "G1", "USER_A", "/管理指令")).await;
    dispatch_single_event(&runtime.state, make_cmd("e14", "G1", "USER_A", "/超管指令")).await;
    assert!(take_last_sent(&sent).contains("超级管理员（3级）"));

    dispatch_single_event(
        &runtime.state,
        make_cmd("e15", "G1", "SUPER_1", "/超管指令"),
    )
    .await;

    dispatch_single_event(
        &runtime.state,
        make_cmd("e16", "G1", "SUPER_1", "/perm revoke USER_A"),
    )
    .await;
    assert!(take_last_sent(&sent).contains("已撤销动态权限"));
    assert_eq!(
        runtime
            .state
            .resolve_permission_level("main", "USER_A")
            .await,
        PermissionLevel::User
    );

    // 5. 四级 `/help` 分级标签与零越权泄漏断言（普通成员隐藏身份徽章与0级文案）
    let h_user = help_md(&runtime.state, "USER_A", PermissionLevel::User, "G1").await;
    assert!(!h_user.contains("普通成员") && !h_user.contains("当前身份"));
    assert!(h_user.contains("项可用指令"));
    assert!(h_user.contains("/图鉴"));
    assert!(
        !h_user.contains("/进阶查询")
            && !h_user.contains("/管理指令")
            && !h_user.contains("/超管指令")
    );

    let h_trusted = help_md(
        &runtime.state,
        "TRUSTED_STATIC",
        PermissionLevel::Trusted,
        "G1",
    )
    .await;
    assert!(h_trusted.contains("受信任成员（1级）"));
    assert!(h_trusted.contains("[进阶]") && h_trusted.contains("/进阶查询"));
    assert!(!h_trusted.contains("/管理指令") && !h_trusted.contains("/超管指令"));

    let h_admin = help_md(&runtime.state, "ADMIN_STATIC", PermissionLevel::Admin, "G1").await;
    assert!(h_admin.contains("管理员（2级）") && h_admin.contains("[管理]"));
    assert!(
        h_admin.contains("/管理指令")
            && !h_admin.contains("/超管指令")
            && !h_admin.contains("[超管]")
    );

    let h_super = help_md(&runtime.state, "SUPER_1", PermissionLevel::SuperAdmin, "G1").await;
    assert!(h_super.contains("超级管理员（3级）") && h_super.contains("[超管]"));
    assert!(h_super.contains("/超管指令") && h_super.contains("/cmd disable|enable"));

    tokio::time::sleep(Duration::from_millis(60)).await;
    ws_task.abort();

    let calls = dispatched.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![
            ("/进阶查询".to_owned(), PermissionLevel::Trusted, false),
            ("/管理指令".to_owned(), PermissionLevel::Admin, true),
            ("/超管指令".to_owned(), PermissionLevel::SuperAdmin, true),
        ]
    );

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}

#[tokio::test]
async fn three_dim_access_control_ignore_deny_alias_and_help_hiding() {
    let dir = TempDir::new("w2_access");
    let (mock_url, sent) = spawn_capture_qq().await;
    let ac = AccessControlConfig {
        disabled_commands: vec!["/米游社".to_owned()],
        disabled_command_mode: DisableActionMode::Ignore,
        ..Default::default()
    };
    let (runtime, _base, stop_tx) = boot_wave2_host(&dir, &mock_url, ac).await;

    let tok = register_and_start_plugin(
        &runtime,
        &dir,
        "petit",
        vec![Capability::QqSendPassive],
        1024 * 1024,
        None,
    )
    .await;
    let mut ws = connect_and_hello(&runtime.state.rpc_ws_url, "petit", &tok).await;
    let reg = ws_rpc(
        &mut ws,
        1,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            commands: vec![
                route("/米游社", &["/星布登录"], PermissionLevel::User),
                route("/市集", &["/商人"], PermissionLevel::User),
                route("/图鉴", &["/百科"], PermissionLevel::User),
            ],
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert!(reg.error.is_none());

    let dispatched: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let disp_ref = Arc::clone(&dispatched);
    let ws_task = tokio::spawn(async move {
        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            if let Ok(RpcFrame::Request(req)) = serde_json::from_str::<RpcFrame>(&txt) {
                if req.method == methods::EVENT_DISPATCH {
                    let p: EventDispatchParams = serde_json::from_value(req.params).unwrap();
                    disp_ref
                        .lock()
                        .unwrap()
                        .push(p.route_key.unwrap_or_default());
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

    // 1. 静态全局 ignore 禁用 `/米游社`：主指令与别名 `/星布登录` 对普通用户与超管均完全静默零回包、零派发，且 `/help` 隐藏
    for (id, actor, text) in [
        ("a1", "USER_A", "/米游社 状态"),
        ("a2", "USER_A", "/星布登录"),
        ("a3", "SUPER_1", "/星布登录"),
    ] {
        dispatch_single_event(&runtime.state, make_cmd(id, "G1", actor, text)).await;
    }
    assert!(
        take_last_sent(&sent).is_empty(),
        "ignore mode must produce zero QQ replies"
    );

    let help_g1 = help_md(&runtime.state, "USER_A", PermissionLevel::User, "G1").await;
    assert!(!help_g1.contains("/米游社"));
    assert!(help_g1.contains("/市集") && help_g1.contains("/图鉴"));

    // 2. 超管动态全局 deny 禁用别名 `/商人` -> 自动归一为 `/市集`；普通管理员执行 `/cmd disable` 被拒；禁用 `/perm` 被拒
    dispatch_single_event(
        &runtime.state,
        make_cmd("a4", "G1", "ADMIN_STATIC", "/cmd disable /商人 deny 维护"),
    )
    .await;
    assert!(take_last_sent(&sent).contains("超级管理员（3级）"));

    dispatch_single_event(
        &runtime.state,
        make_cmd("a5", "G1", "SUPER_1", "/cmd disable /perm"),
    )
    .await;
    assert!(take_last_sent(&sent).contains("禁止全局禁用"));

    dispatch_single_event(
        &runtime.state,
        make_cmd("a6", "G1", "SUPER_1", "/cmd disable /商人 deny 菜市维护中"),
    )
    .await;
    assert!(take_last_sent(&sent).contains("/市集"));

    dispatch_single_event(&runtime.state, make_cmd("a7", "G1", "USER_A", "/市集")).await;
    let deny_msg = take_last_sent(&sent);
    assert!(
        deny_msg.contains("已停用") && deny_msg.contains("菜市维护中"),
        "{deny_msg}"
    );

    dispatch_single_event(&runtime.state, make_cmd("a8", "G1", "USER_A", "/商人")).await;
    assert!(take_last_sent(&sent).contains("菜市维护中"));

    // 恢复 `/市集`
    dispatch_single_event(
        &runtime.state,
        make_cmd("a9", "G1", "SUPER_1", "/cmd enable /市集"),
    )
    .await;
    assert!(take_last_sent(&sent).contains("已恢复全局指令"));

    // 3. 群聊维度禁用：G1 禁用 `/图鉴`（ignore），G1 静默且 `/help` 隐藏，G2 正常可用
    dispatch_single_event(
        &runtime.state,
        make_cmd(
            "a10",
            "G1",
            "ADMIN_STATIC",
            "/cmd group-disable here /百科 ignore",
        ),
    )
    .await;
    assert!(take_last_sent(&sent).contains("已设置群聊禁用规则"));

    dispatch_single_event(
        &runtime.state,
        make_cmd("a11", "G1", "USER_A", "/图鉴 萝卜"),
    )
    .await;
    assert!(take_last_sent(&sent).is_empty());

    let g1_help_after = help_md(&runtime.state, "USER_A", PermissionLevel::User, "G1").await;
    assert!(!g1_help_after.contains("/图鉴"));

    let g2_help = help_md(&runtime.state, "USER_A", PermissionLevel::User, "G2").await;
    assert!(g2_help.contains("/图鉴"));

    dispatch_single_event(
        &runtime.state,
        make_cmd("a12", "G2", "USER_A", "/图鉴 萝卜"),
    )
    .await;

    // 4. 用户维度禁用 + 等级支配：不能禁用超管/自己；禁用 USER_B * deny 生效
    dispatch_single_event(
        &runtime.state,
        make_cmd("a13", "G2", "ADMIN_STATIC", "/cmd user-disable SUPER_1 *"),
    )
    .await;
    assert!(take_last_sent(&sent).contains("操作被拒绝"));

    dispatch_single_event(
        &runtime.state,
        make_cmd(
            "a14",
            "G2",
            "ADMIN_STATIC",
            "/cmd user-disable USER_B * deny 暂时禁言",
        ),
    )
    .await;
    assert!(take_last_sent(&sent).contains("已设置用户禁用规则"));

    dispatch_single_event(&runtime.state, make_cmd("a15", "G2", "USER_B", "/图鉴 鱼")).await;
    let u_deny = take_last_sent(&sent);
    assert!(u_deny.contains("暂时禁言"), "{u_deny}");

    tokio::time::sleep(Duration::from_millis(60)).await;
    ws_task.abort();

    // 仅有 G2 的 USER_A `/图鉴` 真正派发到了插件
    assert_eq!(dispatched.lock().unwrap().clone(), vec!["/图鉴".to_owned()]);

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}

#[tokio::test]
async fn command_daily_stats_and_admin_http_endpoints() {
    let dir = TempDir::new("w2_stats_http");
    let (mock_url, sent) = spawn_capture_qq().await;
    let (runtime, base, stop_tx) =
        boot_wave2_host(&dir, &mock_url, AccessControlConfig::default()).await;

    runtime
        .state
        .router
        .register_plugin(
            "petit",
            vec![],
            PluginRegisterParams {
                commands: vec![
                    route("/图鉴", &["/百科"], PermissionLevel::User),
                    route("/市集", &["/商人"], PermissionLevel::User),
                ],
                ..Default::default()
            },
        )
        .unwrap();

    // 1. 触发内置与插件指令统计（含正常调用、跳过、警告、未连线插件 RPC 报错）
    assert!(try_handle_builtin(&runtime.state, &make_cmd("s1", "G1", "USER_A", "/ping")).await);
    assert!(try_handle_builtin(&runtime.state, &make_cmd("s2", "G1", "USER_A", "/stats")).await);
    assert!(
        try_handle_builtin(
            &runtime.state,
            &make_cmd("s3", "G1", "USER_A", "/perm list")
        )
        .await
    );
    // 插件未建连 -> /百科 归因到 /图鉴，calls += 1, errors += 1
    dispatch_single_event(&runtime.state, make_cmd("s4", "G1", "USER_A", "/百科 鱼")).await;
    take_last_sent(&sent);

    let today = beijing_today_str();
    let yesterday = (Utc::now() + ChronoDuration::hours(8) - ChronoDuration::days(1))
        .format("%Y-%m-%d")
        .to_string();
    runtime
        .state
        .store
        .record_command_stat("main", &yesterday, "/图鉴", 9, 2, 1, 3)
        .await
        .unwrap();
    runtime
        .state
        .store
        .record_event_if_new("main", "__w2_http_barrier__", Utc::now().timestamp())
        .await
        .unwrap();

    // 2. 管理员执行 `/stats`、`/stats yesterday`、`/stats 7d`、`/stats /百科 7d`
    assert!(
        try_handle_builtin(
            &runtime.state,
            &make_cmd("s5", "G1", "ADMIN_STATIC", "/stats")
        )
        .await
    );
    let st_today = take_last_sent(&sent);
    assert!(
        st_today.contains("/ping") && st_today.contains("/图鉴"),
        "{st_today}"
    );

    assert!(
        try_handle_builtin(
            &runtime.state,
            &make_cmd("s6", "G1", "ADMIN_STATIC", "/stats yesterday")
        )
        .await
    );
    let st_y = take_last_sent(&sent);
    assert!(st_y.contains("调用 9") && st_y.contains("报错 2"), "{st_y}");

    assert!(
        try_handle_builtin(
            &runtime.state,
            &make_cmd("s7", "G1", "ADMIN_STATIC", "/stats /百科 7d")
        )
        .await
    );
    let st_trend = take_last_sent(&sent);
    assert!(
        st_trend.contains("指令趋势 · /图鉴")
            && st_trend.contains(&today)
            && st_trend.contains(&yesterday),
        "{st_trend}"
    );

    // 3. 受保护 Admin HTTP 接口：无令牌全部 401，带 Bearer 令牌完整读写
    let http = Client::new();
    for path in [
        "/admin/rbac/roles?bot_id=main",
        "/admin/access/rules?bot_id=main",
        "/admin/stats/commands?bot_id=main",
    ] {
        let r = http.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(r.status(), 401, "unauthenticated {path} must return 401");
    }

    let auth = "Bearer w2_admin_secret";
    // PUT /admin/rbac/roles 拒绝 super_admin 与修改静态超管
    let bad_super = http
        .put(format!("{base}/admin/rbac/roles"))
        .header("Authorization", auth)
        .json(&json!({"bot_id":"main","openid":"U_NEW","level":"super_admin"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_super.status(), 400);

    let ok_put_role = http
        .put(format!("{base}/admin/rbac/roles"))
        .header("Authorization", auth)
        .json(&json!({"bot_id":"main","openid":"U_NEW","level":"trusted"}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_put_role.status(), 200);

    let roles_json: Value = http
        .get(format!("{base}/admin/rbac/roles?bot_id=main"))
        .header("Authorization", auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(roles_json["dynamic_bindings"][0]["openid"], "U_NEW");
    assert_eq!(roles_json["dynamic_bindings"][0]["role"], "trusted");

    let del_role = http
        .delete(format!("{base}/admin/rbac/roles"))
        .header("Authorization", auth)
        .json(&json!({"bot_id":"main","openid":"U_NEW"}))
        .send()
        .await
        .unwrap();
    assert_eq!(del_role.status(), 200);

    // PUT /admin/access/rules 拒绝全局 /cmd，自动归一 `/商人` -> `/市集`
    let bad_rule = http
        .put(format!("{base}/admin/access/rules"))
        .header("Authorization", auth)
        .json(&json!({"bot_id":"main","scope":"global","command":"/cmd","mode":"ignore"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_rule.status(), 400);

    let put_rule: Value = http
        .put(format!("{base}/admin/access/rules"))
        .header("Authorization", auth)
        .json(&json!({"bot_id":"main","scope":"global","command":"/商人","mode":"deny","reason":"维护"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(put_rule["rule"]["command"], "/市集");

    let del_rule: Value = http
        .delete(format!("{base}/admin/access/rules"))
        .header("Authorization", auth)
        .json(&json!({"bot_id":"main","scope":"global","command":"/市集"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_rule["deleted"], true);

    // GET /admin/stats/commands 支持别名过滤 `/百科` -> `/图鉴`
    let stats_json: Value = http
        .get(format!(
            "{base}/admin/stats/commands?bot_id=main&start={yesterday}&end={today}&command=%2F%E7%99%BE%E7%A7%91"
        ))
        .header("Authorization", auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats_json["command_filter"], "/图鉴");
    assert_eq!(stats_json["aggregates"][0]["command"], "/图鉴");
    assert_eq!(stats_json["aggregates"][0]["calls"], 10);
    assert_eq!(stats_json["aggregates"][0]["errors"], 3);

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}
