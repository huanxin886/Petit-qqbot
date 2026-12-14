//! V7 封禁管理、静态禁用 `Allow` 覆写解禁与命令滑动窗口速率限制端到端集成测试。

#![forbid(unsafe_code)]

mod common;

use std::sync::{Arc, Mutex};

use bot_core::{
    AccessControlConfig, AccessScope, BanRecord, DisableActionMode, RateLimitConfig,
    StaticCommandRateLimit, beijing_today_str,
};
use bot_host::builtin_help::build_help_card_for_actor;
use bot_host::dispatcher::dispatch_single_event;
use bot_host::rate_limit::{EffectiveRateLimit, RateLimitEngine};
use bot_rpc_schema::{
    Capability, CommandRoute, DispatchOutcome, EventDispatchParams, EventDispatchResult,
    PermissionLevel, PluginRegisterParams, RpcFrame, RpcResponse, methods,
};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use common::{
    TempDir, boot_v7_host, connect_and_hello, make_group_msg_for, make_interaction_envelope,
    register_and_start_plugin, spawn_capture_qq_v7, ws_rpc,
};
use futures_util::{SinkExt, StreamExt};
use qq_official_types::MessageTarget;
use tokio_tungstenite::tungstenite::Message;

#[tokio::test]
async fn v7_static_disable_override_unban_and_ban_lifecycle() {
    let dir = TempDir::new("v7_bans");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let ac = AccessControlConfig {
        disabled_commands: vec!["/米游社".to_owned(), "/市集".to_owned()],
        disabled_command_mode: DisableActionMode::Ignore,
        disabled_users: vec!["STATIC_BAD_U".to_owned()],
        disabled_groups: vec!["STATIC_BAD_G".to_owned()],
        rules: vec![],
    };
    let rl = RateLimitConfig {
        enabled: false,
        ..Default::default()
    };
    let (runtime, _base, stop_tx) = boot_v7_host(&dir, &mock_url, ac, rl).await;

    let token = register_and_start_plugin(
        &runtime,
        &dir,
        "petit-mock",
        vec![Capability::QqSendPassive],
        1024 * 1024,
        None,
    )
    .await;
    let mut ws = connect_and_hello(&runtime.state.rpc_ws_url, "petit-mock", &token).await;
    let reg = ws_rpc(
        &mut ws,
        10,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            commands: vec![
                CommandRoute {
                    name: "/米游社".to_owned(),
                    aliases: vec!["/星布登录".to_owned()],
                    description: "米游社绑定".to_owned(),
                    scopes: vec![],
                    priority: 100,
                    admin_only: false,
                    min_level: None,
                    usage: None,
                    category: None,
                    subcommands: vec![],
                },
                CommandRoute {
                    name: "/市集".to_owned(),
                    aliases: vec!["/商人".to_owned()],
                    description: "市集行情".to_owned(),
                    scopes: vec![],
                    priority: 100,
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

    let plugin_hits = Arc::new(Mutex::new(Vec::<String>::new()));
    let hits_bg = Arc::clone(&plugin_hits);
    let bg = tokio::spawn(async move {
        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            if let Ok(RpcFrame::Request(req)) = serde_json::from_str::<RpcFrame>(&txt)
                && req.method == methods::EVENT_DISPATCH
            {
                let p: EventDispatchParams = serde_json::from_value(req.params).unwrap();
                hits_bg
                    .lock()
                    .unwrap()
                    .push(p.route_key.unwrap_or_default());
                let resp = RpcFrame::Response(RpcResponse::ok(
                    req.id.unwrap(),
                    serde_json::to_value(EventDispatchResult {
                        outcome: DispatchOutcome::Handled,
                    })
                    .unwrap(),
                ));
                let _ = ws
                    .send(Message::Text(serde_json::to_string(&resp).unwrap()))
                    .await;
            }
        }
    });

    // 1. 静态禁用 `/米游社` 与别名 `/星布登录` 均拦截并在 `/help` 中隐藏
    let help_before = build_help_card_for_actor(
        &runtime.state,
        "main",
        "USER_1",
        PermissionLevel::User,
        Some(&MessageTarget::group("G1")),
        "",
    )
    .await
    .render_native_markdown()
    .0
    .content
    .unwrap();
    assert!(!help_before.contains("/米游社"));
    assert!(!help_before.contains("/市集"));

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b1", "G1", "USER_1", "/星布登录"),
    )
    .await;
    assert!(plugin_hits.lock().unwrap().is_empty());

    // 2. 普通 Admin 不可执行 `/unban`
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b2", "G1", "ADMIN_1", "/unban /米游社"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("权限不足")
    );

    // 3. SuperAdmin `/unban /米游社` 写入 Allow 覆写 -> 主指令与别名立即恢复并重新出现在 `/help`
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b3", "G1", "SUPER_1", "/unban /米游社"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("覆写静态禁用")
    );
    let help_after = build_help_card_for_actor(
        &runtime.state,
        "main",
        "USER_1",
        PermissionLevel::User,
        Some(&MessageTarget::group("G1")),
        "",
    )
    .await
    .render_native_markdown()
    .0
    .content
    .unwrap();
    assert!(help_after.contains("/米游社"));
    assert!(!help_after.contains("/市集"));

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b4", "G1", "USER_1", "/星布登录"),
    )
    .await;
    assert_eq!(plugin_hits.lock().unwrap().len(), 1);

    // 4. SuperAdmin `/cmd enable /市集` 同样覆写静态禁用
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b5", "G1", "SUPER_1", "/cmd enable /市集"),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b6", "G1", "USER_1", "/商人"),
    )
    .await;
    assert_eq!(plugin_hits.lock().unwrap().len(), 2);

    // 5. `/ban` 支配校验 + 拦截文本指令与互动按钮回调
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b7", "G1", "ADMIN_1", "/ban user SUPER_1 10m"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("超级管理员")
    );

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "ev_b8",
            "G1",
            "ADMIN_1",
            "/ban user BAD_U 10m deny 恶意刷屏",
        ),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b9", "G1", "BAD_U", "/ping"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("恶意刷屏")
    );

    let acks_before = captured.lock().unwrap().acks.len();
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope("ev_b10", "int_banned", "G1", "BAD_U", "host:ping"),
    )
    .await;
    assert_eq!(captured.lock().unwrap().acks.len(), acks_before + 1);
    assert_eq!(
        captured.lock().unwrap().acks.last().unwrap(),
        &("int_banned".to_owned(), 4u8)
    );

    // 6. 过期封禁自动失效
    let past_iso =
        (Utc::now() - ChronoDuration::seconds(30)).to_rfc3339_opts(SecondsFormat::Secs, true);
    runtime
        .state
        .store
        .upsert_ban(BanRecord {
            bot_id: "main".to_owned(),
            scope_type: AccessScope::User,
            scope_id: "EXPIRED_U".to_owned(),
            mode: DisableActionMode::Deny,
            reason: "已过期".to_owned(),
            banned_by: "SUPER_1".to_owned(),
            expires_at: Some(past_iso),
            updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        })
        .await
        .unwrap();
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b11", "G1", "EXPIRED_U", "/ping"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("Pong")
    );

    // 7. SuperAdmin `/unban` 解封动态封禁与静态黑名单用户
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b12", "G1", "SUPER_1", "/unban user BAD_U"),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b13", "G1", "BAD_U", "/ping"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("Pong")
    );

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b14", "G1", "SUPER_1", "/unban user STATIC_BAD_U"),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_b15", "G1", "STATIC_BAD_U", "/ping"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("Pong")
    );

    bg.abort();
    let _ = stop_tx.send(());
    runtime.shutdown("v7_bans_done").await;
}

#[tokio::test]
async fn v7_sliding_window_rate_limit_multipliers_autoban_and_commands() {
    let dir = TempDir::new("v7_rl");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let rl = RateLimitConfig {
        enabled: true,
        default_user_limit: 2,
        default_user_window_secs: 60,
        default_group_limit: 20,
        default_group_window_secs: 60,
        trusted_multiplier: 2,
        admin_multiplier: 5,
        exempt_super_admin: true,
        violation_ban_threshold: 2,
        violation_ban_secs: 120,
        commands: vec![StaticCommandRateLimit {
            command: "/status".to_owned(),
            user_limit: 1,
            user_window_secs: 60,
            group_limit: 10,
            group_window_secs: 60,
            mode: DisableActionMode::Deny,
        }],
    };
    let (runtime, _base, stop_tx) =
        boot_v7_host(&dir, &mock_url, AccessControlConfig::default(), rl).await;

    // 1. 普通用户调用 `/ping` 前 2 次放行，第 3 次限流，第 4 次连续违规触发自动短封
    for i in 1..=2 {
        dispatch_single_event(
            &runtime.state,
            make_group_msg_for(&format!("rl_u_{i}"), "G1", "RL_USER", "/ping"),
        )
        .await;
        assert!(
            captured
                .lock()
                .unwrap()
                .messages
                .last()
                .unwrap()
                .contains("Pong")
        );
    }

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("rl_u_3", "G1", "RL_USER", "/ping"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("请求过于频繁")
    );

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("rl_u_4", "G1", "RL_USER", "/ping"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("自动临时封禁")
    );
    let bans = runtime
        .state
        .store
        .list_active_bans("main", Utc::now())
        .await
        .unwrap();
    assert!(bans.iter().any(|b| b.scope_id == "RL_USER"));

    // 2. Trusted 成员享受 2x 配额（4 次放行，第 5 次限流）
    for i in 1..=4 {
        dispatch_single_event(
            &runtime.state,
            make_group_msg_for(&format!("rl_t_{i}"), "G2", "TRUSTED_1", "/ping"),
        )
        .await;
        assert!(
            captured
                .lock()
                .unwrap()
                .messages
                .last()
                .unwrap()
                .contains("Pong")
        );
    }
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("rl_t_5", "G2", "TRUSTED_1", "/ping"),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("请求过于频繁")
    );

    // 3. SuperAdmin 默认豁免
    for i in 1..=5 {
        dispatch_single_event(
            &runtime.state,
            make_group_msg_for(&format!("rl_s_{i}"), "G3", "SUPER_1", "/status"),
        )
        .await;
        assert!(
            captured
                .lock()
                .unwrap()
                .messages
                .last()
                .unwrap()
                .contains("运行状态")
        );
    }

    // 4. `/ratelimit set|reset|del` 鉴权与动态覆盖优先级
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "rl_cmd_deny",
            "G3",
            "ADMIN_1",
            "/ratelimit set /status 3/60",
        ),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("权限不足")
    );

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "rl_cmd_set",
            "G3",
            "SUPER_1",
            "/ratelimit set /status 3/60 10/60 deny",
        ),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("已更新指令速率限制")
    );

    for i in 1..=3 {
        dispatch_single_event(
            &runtime.state,
            make_group_msg_for(&format!("rl_dyn_{i}"), "G4", "DYN_U", "/status"),
        )
        .await;
        assert!(
            captured
                .lock()
                .unwrap()
                .messages
                .last()
                .unwrap()
                .contains("运行状态")
        );
    }

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("rl_cmd_rst", "G3", "SUPER_1", "/ratelimit reset all"),
    )
    .await;
    assert_eq!(runtime.state.rate_limiter.active_bucket_count(), 0);

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("rl_cmd_del", "G3", "SUPER_1", "/ratelimit del /status"),
    )
    .await;
    assert!(
        runtime
            .state
            .store
            .list_command_rate_limits("main")
            .await
            .unwrap()
            .is_empty()
    );

    let today = beijing_today_str();
    let stats = runtime
        .state
        .store
        .query_command_daily_stats("main", &today, &today, Some("/ping"))
        .await
        .unwrap();
    assert!(stats.aggregates[0].warnings >= 3);
    assert!(stats.aggregates[0].skipped >= 3);

    let _ = stop_tx.send(());
    runtime.shutdown("v7_rl_done").await;
}

#[tokio::test]
async fn v7_admin_cannot_write_or_remove_allow_override_via_cmd() {
    let dir = TempDir::new("v7_cmd_allow_guard");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let ac = AccessControlConfig {
        disabled_commands: vec![],
        disabled_command_mode: DisableActionMode::Deny,
        disabled_users: vec!["STATIC_BAD_U".to_owned()],
        disabled_groups: vec!["STATIC_BAD_G".to_owned()],
        rules: vec![],
    };
    let rl = RateLimitConfig {
        enabled: false,
        ..Default::default()
    };
    let (runtime, _base, stop_tx) = boot_v7_host(&dir, &mock_url, ac, rl).await;

    // 1. 2 级普通 Admin 尝试借 `/cmd group-disable|user-disable ... allow` 绕过静态黑名单 -> 必须硬拒
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "ev_ag1",
            "G1",
            "ADMIN_1",
            "/cmd group-disable STATIC_BAD_G * allow",
        ),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("仅允许 ignore")
    );

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "ev_ag2",
            "G1",
            "ADMIN_1",
            "/cmd user-disable STATIC_BAD_U * allow",
        ),
    )
    .await;
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("仅允许 ignore")
    );
    assert!(
        runtime
            .state
            .store
            .list_access_rules("main")
            .await
            .unwrap()
            .is_empty()
    );

    // 2. SuperAdmin 手动解封写入 Allow 覆写后，2 级 Admin 不可通过 enable 或 disable 删除/覆盖
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_sa_u", "G1", "SUPER_1", "/unban user STATIC_BAD_U"),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_sa_g", "G1", "SUPER_1", "/unban group STATIC_BAD_G"),
    )
    .await;

    for (idx, cmd) in [
        "/cmd user-enable STATIC_BAD_U *",
        "/cmd group-enable STATIC_BAD_G *",
        "/cmd user-disable STATIC_BAD_U * ignore",
        "/cmd group-disable STATIC_BAD_G * ignore",
    ]
    .into_iter()
    .enumerate()
    {
        dispatch_single_event(
            &runtime.state,
            make_group_msg_for(&format!("ev_guard_{idx}"), "G1", "ADMIN_1", cmd),
        )
        .await;
        assert!(
            captured
                .lock()
                .unwrap()
                .messages
                .last()
                .unwrap()
                .contains("仅限超级管理员"),
            "expected SuperAdmin rejection for `{cmd}`"
        );
    }

    let rules = runtime.state.store.list_access_rules("main").await.unwrap();
    assert_eq!(rules.len(), 2);
    assert!(rules.iter().all(|r| r.mode == DisableActionMode::Allow));

    // 3. SuperAdmin 本人可正常移除该 Allow 覆写规则
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "ev_sa_rm",
            "G1",
            "SUPER_1",
            "/cmd user-enable STATIC_BAD_U *",
        ),
    )
    .await;
    assert_eq!(
        runtime
            .state
            .store
            .list_access_rules("main")
            .await
            .unwrap()
            .len(),
        1
    );

    let _ = stop_tx.send(());
    runtime.shutdown("v7_allow_guard_done").await;
}

#[test]
fn v7_rate_limiter_enforces_hard_capacity_cap_on_buckets_and_violations() {
    let cap = 20usize;
    let engine = RateLimitEngine::with_capacity(cap);
    let cfg = RateLimitConfig {
        enabled: true,
        default_user_limit: 1,
        default_user_window_secs: 60,
        default_group_limit: 0,
        default_group_window_secs: 60,
        trusted_multiplier: 2,
        admin_multiplier: 5,
        exempt_super_admin: true,
        violation_ban_threshold: 5,
        violation_ban_secs: 300,
        commands: vec![],
    };
    let eff = EffectiveRateLimit {
        user_limit: 1,
        user_window_secs: 60,
        group_limit: 0,
        group_window_secs: 60,
        mode: DisableActionMode::Deny,
    };

    for i in 0..80 {
        let uid = format!("FLOOD_USER_{i}");
        // 第 1 次写入 buckets，第 2 次命中限流写入 violations
        let _ = engine.check_and_record(
            &cfg,
            eff,
            "main",
            &uid,
            PermissionLevel::User,
            None,
            "/ping",
        );
        let _ = engine.check_and_record(
            &cfg,
            eff,
            "main",
            &uid,
            PermissionLevel::User,
            None,
            "/ping",
        );
        assert!(
            engine.active_bucket_count() <= cap,
            "buckets exceeded cap: {}",
            engine.active_bucket_count()
        );
        assert!(
            engine.active_violation_count() <= cap,
            "violations exceeded cap: {}",
            engine.active_violation_count()
        );
    }
    assert!(engine.active_bucket_count() > 0 && engine.active_bucket_count() <= cap);
    assert!(engine.active_violation_count() > 0 && engine.active_violation_count() <= cap);
}
