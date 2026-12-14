//! V7 `host:` 互动按钮回调路由、升级内置卡片企业规范校验与 Admin V7 HTTP 接口集成测试。

#![forbid(unsafe_code)]

mod common;

use bot_core::{AccessControlConfig, AccessScope, DisableActionMode, RateLimitConfig};
use bot_host::builtin_access::handle_perm_cmd;
use bot_host::builtin_bans::{build_bans_list_output, execute_unban_command, execute_unban_target};
use bot_host::builtin_cmd_policy::{build_cmd_list_output, execute_cmd_global_disable};
use bot_host::builtin_cmds::{build_status_card, try_handle_builtin};
use bot_host::builtin_help::build_help_card_for_actor;
use bot_host::builtin_ratelimit::{build_ratelimit_list_output, execute_ratelimit_reset};
use bot_host::builtin_stats::handle_stats_cmd;
use bot_host::builtin_verify::build_ping_card;
use bot_host::dispatcher::dispatch_single_event;
use bot_host::rate_limit::build_rate_limited_card;
use bot_rpc_schema::PermissionLevel;
use chrono::Utc;
use common::{
    TempDir, boot_v7_host, make_group_msg_for, make_interaction_envelope, spawn_capture_qq_v7,
};
use qq_official_types::MessageTarget;
use reqwest::Client;
use serde_json::{Value, json};

#[tokio::test]
async fn v7_host_interactions_rbac_audit_and_enterprise_cards() {
    let dir = TempDir::new("v7_interact");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let ac = AccessControlConfig {
        disabled_commands: vec!["/米游社".to_owned()],
        ..Default::default()
    };
    let rl = RateLimitConfig {
        enabled: false,
        ..Default::default()
    };
    let (runtime, _base, stop_tx) = boot_v7_host(&dir, &mock_url, ac, rl).await;

    // 1. 普通用户点击 User 级按钮 -> ack Success (0)
    for (idx, data) in ["host:ping", "host:status", "host:help", "host:perm:me"]
        .into_iter()
        .enumerate()
    {
        let iid = format!("int_u_{idx}");
        dispatch_single_event(
            &runtime.state,
            make_interaction_envelope(&format!("ev_iu_{idx}"), &iid, "G1", "USER_1", data),
        )
        .await;
        assert_eq!(captured.lock().unwrap().acks.last().unwrap(), &(iid, 0u8));
    }

    // 2. 普通用户越权点击 Admin 按钮 -> ack NoPermission (4) + 零消息发送
    let msgs_before = captured.lock().unwrap().messages.len();
    for (idx, data) in [
        "host:stats:today",
        "host:cmd:list",
        "host:ban:list",
        "host:rl:list",
    ]
    .into_iter()
    .enumerate()
    {
        let iid = format!("int_deny_u_{idx}");
        dispatch_single_event(
            &runtime.state,
            make_interaction_envelope(&format!("ev_idu_{idx}"), &iid, "G1", "USER_1", data),
        )
        .await;
        assert_eq!(captured.lock().unwrap().acks.last().unwrap(), &(iid, 4u8));
    }
    assert_eq!(captured.lock().unwrap().messages.len(), msgs_before);

    // 3. 普通 Admin 越权点击 SuperAdmin 按钮 -> ack NoPermission (4) + 状态零变更 + 写审计
    for (idx, data) in [
        "host:unban:cmd:/米游社",
        "host:unban:user:U1",
        "host:cmd:disable:/ping",
        "host:rl:reset:all",
    ]
    .into_iter()
    .enumerate()
    {
        let iid = format!("int_deny_a_{idx}");
        dispatch_single_event(
            &runtime.state,
            make_interaction_envelope(&format!("ev_ida_{idx}"), &iid, "G1", "ADMIN_1", data),
        )
        .await;
        assert_eq!(captured.lock().unwrap().acks.last().unwrap(), &(iid, 4u8));
    }
    assert!(
        runtime
            .state
            .store
            .list_access_rules("main")
            .await
            .unwrap()
            .is_empty()
    );
    let audits = runtime.state.store.list_audit_logs(20).await.unwrap();
    assert!(audits.iter().any(|a| a.action == "qq.interaction.denied"));

    // 4. 非法控制字符与超长载荷 -> ack Failed (1)，审计 target 经控制字符清洗并截断 <= 128 字符
    let huge_bad_payload = format!("host:unban:cmd:/ping\n\x07{}", "X".repeat(300));
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_bad_ctrl",
            "int_bad_ctrl",
            "G1",
            "SUPER_1",
            &huge_bad_payload,
        ),
    )
    .await;
    assert_eq!(
        captured.lock().unwrap().acks.last().unwrap(),
        &("int_bad_ctrl".to_owned(), 1u8)
    );
    let invalid_audits = runtime.state.store.list_audit_logs(5).await.unwrap();
    let inv = invalid_audits
        .iter()
        .find(|a| a.action == "qq.interaction.invalid")
        .expect("missing invalid interaction audit");
    assert!(inv.target.chars().count() <= 128);
    assert!(!inv.target.chars().any(char::is_control));

    // 5. SuperAdmin 按钮：禁止禁用保命 `/unban`；合法禁用 `/ping` 并一键解禁
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_sa_prot",
            "int_sa_prot",
            "G1",
            "SUPER_1",
            "host:cmd:disable:/unban",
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
            .contains("禁止全局禁用")
    );

    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_sa_dis",
            "int_sa_dis",
            "G1",
            "SUPER_1",
            "host:cmd:disable:/ping",
        ),
    )
    .await;
    assert_eq!(
        captured.lock().unwrap().acks.last().unwrap(),
        &("int_sa_dis".to_owned(), 0u8)
    );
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

    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_sa_unban",
            "int_sa_unban",
            "G1",
            "SUPER_1",
            "host:unban:cmd:/ping",
        ),
    )
    .await;
    assert!(
        runtime
            .state
            .store
            .list_access_rules("main")
            .await
            .unwrap()
            .is_empty()
    );

    // 6. 全量升级内置卡片 `CardSpec::validate_enterprise()` 零告警与按钮完整性校验
    let env_ping = make_group_msg_for("ev_card_ping", "G1", "USER_1", "/ping");
    let cards = vec![
        (
            "help_user",
            build_help_card_for_actor(
                &runtime.state,
                "main",
                "USER_1",
                PermissionLevel::User,
                Some(&MessageTarget::group("G1")),
                "",
            )
            .await,
        ),
        (
            "help_admin",
            build_help_card_for_actor(
                &runtime.state,
                "main",
                "ADMIN_1",
                PermissionLevel::Admin,
                Some(&MessageTarget::group("G1")),
                "",
            )
            .await,
        ),
        (
            "help_super",
            build_help_card_for_actor(
                &runtime.state,
                "main",
                "SUPER_1",
                PermissionLevel::SuperAdmin,
                Some(&MessageTarget::group("G1")),
                "",
            )
            .await,
        ),
        ("ping", build_ping_card(&env_ping, Utc::now())),
        (
            "status_user",
            build_status_card(&runtime.state, "main", false).await,
        ),
        (
            "status_admin",
            build_status_card(&runtime.state, "main", true).await,
        ),
        (
            "perm_me_user",
            handle_perm_cmd(
                &runtime.state,
                "main",
                "USER_1",
                PermissionLevel::User,
                "me",
            )
            .await
            .card,
        ),
        (
            "perm_me_admin",
            handle_perm_cmd(
                &runtime.state,
                "main",
                "ADMIN_1",
                PermissionLevel::Admin,
                "me",
            )
            .await
            .card,
        ),
        (
            "perm_list",
            handle_perm_cmd(
                &runtime.state,
                "main",
                "ADMIN_1",
                PermissionLevel::Admin,
                "list",
            )
            .await
            .card,
        ),
        (
            "cmd_list",
            build_cmd_list_output(&runtime.state, "main", PermissionLevel::SuperAdmin)
                .await
                .card,
        ),
        (
            "cmd_disable",
            execute_cmd_global_disable(
                &runtime.state,
                "main",
                "SUPER_1",
                "/hitokoto",
                DisableActionMode::Ignore,
                None,
            )
            .await
            .card,
        ),
        (
            "bans_list",
            build_bans_list_output(&runtime.state, "main", PermissionLevel::SuperAdmin)
                .await
                .card,
        ),
        (
            "unban_cmd",
            execute_unban_command(&runtime.state, "main", "SUPER_1", "/米游社")
                .await
                .card,
        ),
        (
            "unban_target",
            execute_unban_target(
                &runtime.state,
                "main",
                "SUPER_1",
                Some(AccessScope::User),
                "U1",
            )
            .await
            .card,
        ),
        (
            "rl_list",
            build_ratelimit_list_output(&runtime.state, "main", PermissionLevel::SuperAdmin)
                .await
                .card,
        ),
        (
            "rl_reset",
            execute_ratelimit_reset(&runtime.state, "main", "SUPER_1", "all").await,
        ),
        (
            "stats_today",
            handle_stats_cmd(&runtime.state, "main", PermissionLevel::Admin, "today")
                .await
                .card,
        ),
        (
            "stats_trend",
            handle_stats_cmd(&runtime.state, "main", PermissionLevel::Admin, "/ping 7d")
                .await
                .card,
        ),
    ];

    for (name, card) in cards {
        let warnings = card.validate_enterprise().unwrap();
        assert!(
            warnings.is_empty(),
            "card `{name}` emitted enterprise warnings: {warnings:?}"
        );
        assert!(
            card.render_native_markdown().1.is_some(),
            "card `{name}` must include interactive buttons"
        );
    }

    let rl_card = build_rate_limited_card("/ping", AccessScope::User, 12, 2, 60, None);
    assert!(rl_card.validate_enterprise().unwrap().is_empty());

    assert!(
        try_handle_builtin(
            &runtime.state,
            &make_group_msg_for("ev_direct_bans", "G1", "ADMIN_1", "/bans")
        )
        .await
    );

    let _ = stop_tx.send(());
    runtime.shutdown("v7_interact_done").await;
}

#[tokio::test]
async fn v7_admin_http_bans_unban_and_ratelimits_api() {
    let dir = TempDir::new("v7_http");
    let (mock_url, _) = spawn_capture_qq_v7().await;
    let ac = AccessControlConfig {
        disabled_commands: vec!["/米游社".to_owned()],
        ..Default::default()
    };
    let (runtime, base, stop_tx) =
        boot_v7_host(&dir, &mock_url, ac, RateLimitConfig::default()).await;
    let http = Client::new();
    let auth = "Bearer v7_admin_secret";

    // 1. 未认证请求一律 401
    for (method, path) in [
        ("GET", "/admin/bans?bot_id=main"),
        ("POST", "/admin/unban"),
        ("GET", "/admin/ratelimits?bot_id=main"),
        ("POST", "/admin/ratelimits/reset"),
    ] {
        let req = if method == "GET" {
            http.get(format!("{base}{path}"))
        } else {
            http.post(format!("{base}{path}")).json(&json!({}))
        };
        assert_eq!(req.send().await.unwrap().status(), 401, "{method} {path}");
    }

    // 2. POST /admin/bans 拒绝封禁静态超管，接受普通用户并支持 GET / DELETE
    let bad_ban = http
        .post(format!("{base}/admin/bans"))
        .header("Authorization", auth)
        .json(&json!({
            "bot_id": "main",
            "scope": "user",
            "target": "SUPER_1",
            "duration_secs": 60
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ban.status(), 400);

    let ok_ban = http
        .post(format!("{base}/admin/bans"))
        .header("Authorization", auth)
        .json(&json!({
            "bot_id": "main",
            "scope": "user",
            "target": "HTTP_U1",
            "duration_secs": 300,
            "mode": "deny",
            "reason": "HTTP 封禁测试"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_ban.status(), 200);

    let list_bans: Value = http
        .get(format!("{base}/admin/bans?bot_id=main"))
        .header("Authorization", auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_bans["bans"].as_array().unwrap().len(), 1);

    let del_ban: Value = http
        .delete(format!(
            "{base}/admin/bans?bot_id=main&scope=user&target=HTTP_U1"
        ))
        .header("Authorization", auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_ban["deleted"], true);

    // 3. POST /admin/unban 解禁静态禁用指令 `/米游社`
    let unban_cmd: Value = http
        .post(format!("{base}/admin/unban"))
        .header("Authorization", auth)
        .json(&json!({
            "bot_id": "main",
            "target": "/米游社"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unban_cmd["wrote_allow_override"], true);

    // 4. PUT / GET / POST reset / DELETE /admin/ratelimits
    let put_rl = http
        .put(format!("{base}/admin/ratelimits"))
        .header("Authorization", auth)
        .json(&json!({
            "bot_id": "main",
            "command": "/图鉴",
            "user_limit": 4,
            "user_window_secs": 30,
            "group_limit": 20,
            "group_window_secs": 60,
            "mode": "deny"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_rl.status(), 200);

    let get_rl: Value = http
        .get(format!("{base}/admin/ratelimits?bot_id=main"))
        .header("Authorization", auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(get_rl["dynamic_rules"].as_array().unwrap().len(), 1);

    let rst_rl: Value = http
        .post(format!("{base}/admin/ratelimits/reset"))
        .header("Authorization", auth)
        .json(&json!({ "bot_id": "main", "target": "all" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rst_rl["ok"], true);

    let del_rl: Value = http
        .delete(format!("{base}/admin/ratelimits?bot_id=main&command=/图鉴"))
        .header("Authorization", auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_rl["deleted"], true);

    let _ = stop_tx.send(());
    runtime.shutdown("v7_http_done").await;
}
