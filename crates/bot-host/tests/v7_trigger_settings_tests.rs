//! 免 `@` 响应、免 `/` 前缀精确匹配、单群覆写、`/settings`（`/设置`）与 `host:cfg:*` / Admin Settings API 集成测试。

#![forbid(unsafe_code)]

mod common;

use std::sync::{Arc, Mutex};

use bot_core::{
    AccessControlConfig, DisableActionMode, RateLimitConfig, is_protected_admin_command,
};
use bot_host::builtin_help::build_help_card_for_actor;
use bot_host::builtin_settings::build_settings_card;
use bot_host::dispatcher::dispatch_single_event;
use bot_host::runtime_settings::resolve_trigger_settings;
use bot_rpc_schema::{
    Capability, CommandRoute, DispatchOutcome, EventDispatchParams, EventDispatchResult,
    EventEnvelope, PermissionLevel, PluginRegisterParams, RpcFrame, RpcResponse, methods,
};
use chrono::Utc;
use common::{
    TempDir, boot_v7_host, connect_and_hello, make_group_msg_for, make_interaction_envelope,
    register_and_start_plugin, spawn_capture_qq_v7, ws_rpc,
};
use futures_util::{SinkExt, StreamExt};
use qq_official_types::events::group::{GroupAuthor, GroupMentionUser, GroupMessageEvent};
use qq_official_types::{MessageTarget, QqEvent};
use reqwest::Client;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

fn make_non_at_group_msg(
    event_id: &str,
    group_id: &str,
    user_id: &str,
    text: &str,
) -> EventEnvelope {
    let ev = QqEvent::GroupMessageCreate(GroupMessageEvent {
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

#[tokio::test]
async fn trigger_no_at_bare_command_group_override_and_fallback_guard() {
    let dir = TempDir::new("v7_trigger");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let ac = AccessControlConfig {
        disabled_commands: vec!["/米游社".to_owned()],
        disabled_command_mode: DisableActionMode::Ignore,
        ..Default::default()
    };
    let rl = RateLimitConfig {
        enabled: true,
        default_user_limit: 2,
        default_user_window_secs: 60,
        default_group_limit: 50,
        default_group_window_secs: 60,
        ..Default::default()
    };
    let (runtime, _base, stop_tx) = boot_v7_host(&dir, &mock_url, ac, rl).await;

    // 注册模拟插件：含 `/图鉴`（别名 `/百科`）、`/米游社` 与 `fallback = true`
    let token = register_and_start_plugin(
        &runtime,
        &dir,
        "trigger-mock",
        vec![Capability::QqSendPassive],
        1024 * 1024,
        None,
    )
    .await;
    let mut ws = connect_and_hello(&runtime.state.rpc_ws_url, "trigger-mock", &token).await;
    let reg = ws_rpc(
        &mut ws,
        20,
        methods::PLUGIN_REGISTER,
        serde_json::to_value(PluginRegisterParams {
            commands: vec![
                CommandRoute {
                    name: "/图鉴".to_owned(),
                    aliases: vec!["/百科".to_owned()],
                    description: "繁星图鉴".to_owned(),
                    scopes: vec![],
                    priority: 100,
                    admin_only: false,
                    min_level: None,
                    usage: None,
                    category: None,
                    subcommands: vec![],
                },
                CommandRoute {
                    name: "/米游社".to_owned(),
                    aliases: vec![],
                    description: "米游社".to_owned(),
                    scopes: vec![],
                    priority: 100,
                    admin_only: false,
                    min_level: None,
                    usage: None,
                    category: None,
                    subcommands: vec![],
                },
            ],
            fallback: true,
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    assert!(reg.error.is_none());

    let plugin_events = Arc::new(Mutex::new(
        Vec::<(String, Option<String>, Option<String>)>::new(),
    ));
    let ev_bg = Arc::clone(&plugin_events);
    let bg = tokio::spawn(async move {
        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            if let Ok(RpcFrame::Request(req)) = serde_json::from_str::<RpcFrame>(&txt)
                && req.method == methods::EVENT_DISPATCH
            {
                let p: EventDispatchParams = serde_json::from_value(req.params).unwrap();
                ev_bg
                    .lock()
                    .unwrap()
                    .push((p.route_kind, p.route_key, p.command_args));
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

    // 1. 默认 `respond_without_at = true`：免 `@` 发 `/ping` 响应；免 `@` 普通闲聊绝不触发 `Fallback`
    let msgs_0 = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_non_at_group_msg("tr_1", "G1", "USER_1", "/ping"),
    )
    .await;
    assert_eq!(captured.lock().unwrap().messages.len(), msgs_0 + 1);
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
        make_non_at_group_msg("tr_chat", "G1", "USER_1", "今天晚上吃什么"),
    )
    .await;
    assert!(
        plugin_events.lock().unwrap().is_empty(),
        "non-@ casual chat must NEVER trigger Fallback"
    );

    // 2. SuperAdmin 关闭全局免 `@` 后，`GROUP_MESSAGE_CREATE` 全部静默忽略，而 `@Bot` 仍正常响应
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("tr_off", "G1", "SUPER_1", "/设置 免@ 关"),
    )
    .await;
    let msgs_off = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_non_at_group_msg("tr_ignored", "G1", "USER_2", "/ping"),
    )
    .await;
    assert_eq!(captured.lock().unwrap().messages.len(), msgs_off);

    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("tr_at_ok", "G1", "USER_2", "/ping"),
    )
    .await;
    assert_eq!(captured.lock().unwrap().messages.len(), msgs_off + 1);

    // 3. 单群覆写优先于全局设置：G1 强制开启本群免 `@` 与本群免前缀，G2 仍跟随全局关闭
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("tr_g1_noat", "G1", "SUPER_1", "/设置 本群免@ 开"),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("tr_g1_bare", "G1", "SUPER_1", "/设置 本群免前缀 开"),
    )
    .await;

    let eff_g1 = resolve_trigger_settings(&runtime.state, "main", Some("G1")).await;
    let eff_g2 = resolve_trigger_settings(&runtime.state, "main", Some("G2")).await;
    assert!(eff_g1.respond_without_at && eff_g1.allow_bare_command);
    assert!(!eff_g2.respond_without_at && !eff_g2.allow_bare_command);

    // G1 免 `@` + 免 `/` 触发 `图鉴 草莓` 与别名 `百科 蓝莓`，普通闲聊零误触
    dispatch_single_event(
        &runtime.state,
        make_non_at_group_msg("tr_bare_1", "G1", "USER_BARE", "图鉴 草莓"),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_non_at_group_msg("tr_bare_2", "G1", "USER_BARE", "百科 蓝莓"),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_non_at_group_msg("tr_bare_chat", "G1", "USER_BARE", "草莓真好吃"),
    )
    .await;
    // 静态禁用的 `/米游社` 即便裸输 `米游社` 也必须被访问控制拦截
    dispatch_single_event(
        &runtime.state,
        make_non_at_group_msg("tr_bare_dis", "G1", "USER_BARE", "米游社"),
    )
    .await;

    {
        let evs = plugin_events.lock().unwrap();
        assert_eq!(
            evs.len(),
            2,
            "expected exactly 2 bare command hits: {evs:?}"
        );
        assert_eq!(evs[0].0, "command");
        assert_eq!(evs[0].1.as_deref(), Some("/图鉴"));
        assert_eq!(evs[0].2.as_deref(), Some("草莓"));
        assert_eq!(evs[1].0, "command");
        assert_eq!(evs[1].1.as_deref(), Some("/图鉴"));
        assert_eq!(evs[1].2.as_deref(), Some("蓝莓"));
    }

    // 4. 裸输 `图鉴` 第 3 次必须触发速率限制（`default_user_limit = 2`），绝不绕过限流！
    dispatch_single_event(
        &runtime.state,
        make_non_at_group_msg("tr_bare_rl", "G1", "USER_BARE", "图鉴 苹果"),
    )
    .await;
    assert_eq!(plugin_events.lock().unwrap().len(), 2);
    assert!(
        captured
            .lock()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .contains("请求过于频繁")
    );

    // 5. G2 未覆写，免 `@` 依然静默忽略
    let msgs_g2 = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_non_at_group_msg("tr_g2_ign", "G2", "USER_3", "/ping"),
    )
    .await;
    assert_eq!(captured.lock().unwrap().messages.len(), msgs_g2);

    bg.abort();
    let _ = stop_tx.send(());
    runtime.shutdown("v7_trigger_done").await;
}

#[tokio::test]
async fn settings_buttons_rbac_enterprise_cards_and_admin_http() {
    let dir = TempDir::new("v7_settings_ui");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let (runtime, base, stop_tx) = boot_v7_host(
        &dir,
        &mock_url,
        AccessControlConfig::default(),
        RateLimitConfig {
            enabled: false,
            ..Default::default()
        },
    )
    .await;

    // 1. `/settings`（`/设置`、`/config`）受保命保护不可全局禁用
    assert!(is_protected_admin_command("/settings"));
    assert!(is_protected_admin_command("/设置"));
    assert!(is_protected_admin_command("/config"));

    // 2. 普通 Admin 不可通过 `/设置 免@ 关` 或 `host:cfg:global:no_at:toggle` 修改设置
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("set_adm_deny", "G1", "ADMIN_1", "/设置 免@ 关"),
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

    for (idx, data) in [
        "host:cfg:global:no_at:toggle",
        "host:cfg:global:bare:toggle",
        "host:cfg:group:no_at:cycle",
        "host:cfg:group:bare:cycle",
    ]
    .into_iter()
    .enumerate()
    {
        let iid = format!("int_cfg_deny_{idx}");
        dispatch_single_event(
            &runtime.state,
            make_interaction_envelope(&format!("ev_cd_{idx}"), &iid, "G1", "ADMIN_1", data),
        )
        .await;
        assert_eq!(captured.lock().unwrap().acks.last().unwrap(), &(iid, 4u8));
    }
    let eff_unchanged = resolve_trigger_settings(&runtime.state, "main", Some("G1")).await;
    assert!(eff_unchanged.respond_without_at && !eff_unchanged.allow_bare_command);

    // Admin 可点击 `host:cfg:show` 查看只读面板
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_cfg_show",
            "int_cfg_show",
            "G1",
            "ADMIN_1",
            "host:cfg:show",
        ),
    )
    .await;
    assert_eq!(
        captured.lock().unwrap().acks.last().unwrap(),
        &("int_cfg_show".to_owned(), 0u8)
    );

    // 3. SuperAdmin 通过按钮切换全局与轮换本群设置（跟随 -> 强制开启 -> 强制关闭 -> 跟随）
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_cfg_g1",
            "int_cfg_g1",
            "G1",
            "SUPER_1",
            "host:cfg:global:bare:toggle",
        ),
    )
    .await;
    assert_eq!(
        captured.lock().unwrap().acks.last().unwrap(),
        &("int_cfg_g1".to_owned(), 0u8)
    );
    assert!(
        resolve_trigger_settings(&runtime.state, "main", None)
            .await
            .allow_bare_command
    );

    for (step, expected) in [(1, Some(true)), (2, Some(false)), (3, None)] {
        dispatch_single_event(
            &runtime.state,
            make_interaction_envelope(
                &format!("ev_cyc_{step}"),
                &format!("int_cyc_{step}"),
                "G1",
                "SUPER_1",
                "host:cfg:group:no_at:cycle",
            ),
        )
        .await;
        let eff = resolve_trigger_settings(&runtime.state, "main", Some("G1")).await;
        let got = eff.group_override.and_then(|o| o.respond_without_at);
        assert_eq!(got, expected, "cycle step {step}");
    }

    // 4. `/settings` 卡片与 `/help` 超管卡片均通过 `validate_enterprise()` 零告警
    let cards = vec![
        (
            "settings_admin_group",
            build_settings_card(
                &runtime.state,
                "main",
                PermissionLevel::Admin,
                Some(&MessageTarget::group("G1")),
            )
            .await,
        ),
        (
            "settings_super_group",
            build_settings_card(
                &runtime.state,
                "main",
                PermissionLevel::SuperAdmin,
                Some(&MessageTarget::group("G1")),
            )
            .await,
        ),
        (
            "settings_super_c2c",
            build_settings_card(
                &runtime.state,
                "main",
                PermissionLevel::SuperAdmin,
                Some(&MessageTarget::c2c("SUPER_1")),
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
    ];
    for (name, card) in cards {
        let warnings = card.validate_enterprise().unwrap();
        assert!(warnings.is_empty(), "card `{name}` warnings: {warnings:?}");
        assert!(card.render_native_markdown().1.is_some());
    }

    // 5. Admin HTTP `GET/PUT /admin/settings`（未认证 401，认证后可读写全局与单群覆写）
    let http = Client::new();
    let auth = "Bearer v7_admin_secret";
    assert_eq!(
        http.get(format!("{base}/admin/settings?bot_id=main"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let put_resp: Value = http
        .put(format!("{base}/admin/settings"))
        .header("Authorization", auth)
        .json(&json!({
            "bot_id": "main",
            "scope": "group",
            "group_id": "G_API",
            "respond_without_at": false,
            "allow_bare_command": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(put_resp["saved"], true);
    assert_eq!(put_resp["effective"]["respond_without_at"], false);
    assert_eq!(put_resp["effective"]["allow_bare_command"], true);

    let get_resp: Value = http
        .get(format!("{base}/admin/settings?bot_id=main&group_id=G_API"))
        .header("Authorization", auth)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(get_resp["effective"]["respond_without_at"], false);
    assert_eq!(get_resp["effective"]["allow_bare_command"], true);

    let _ = stop_tx.send(());
    runtime.shutdown("v7_settings_ui_done").await;
}

#[tokio::test]
async fn full_mode_group_message_mentions_is_you_and_other_bot_isolation() {
    let dir = TempDir::new("v7_full_mode_mentions");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let (runtime, _base, stop_tx) = boot_v7_host(
        &dir,
        &mock_url,
        AccessControlConfig::default(),
        RateLimitConfig {
            enabled: false,
            ..Default::default()
        },
    )
    .await;

    let make_full_msg =
        |id: &str, text: &str, mentions: Vec<GroupMentionUser>, author_bot: Option<bool>| {
            let ev = QqEvent::GroupMessageCreate(GroupMessageEvent {
                id: format!("msg_{id}"),
                content: text.to_owned(),
                timestamp: Utc::now().to_rfc3339(),
                group_openid: "G1".to_owned(),
                author: GroupAuthor {
                    member_openid: Some("USER_1".to_owned()),
                    bot: author_bot,
                    ..Default::default()
                },
                mentions,
                ..Default::default()
            });
            EventEnvelope::from_event("main", "10203040", true, id, Utc::now().to_rfc3339(), ev)
        };

    let mention_self = vec![GroupMentionUser {
        id: Some("BOT_SELF_OPENID".to_owned()),
        member_openid: Some("BOT_SELF_OPENID".to_owned()),
        bot: Some(true),
        is_you: Some(true),
        scope: Some("single".to_owned()),
        ..Default::default()
    }];
    let mention_other_bot = vec![GroupMentionUser {
        id: Some("OTHER_BOT_OPENID".to_owned()),
        member_openid: Some("OTHER_BOT_OPENID".to_owned()),
        bot: Some(true),
        is_you: Some(false),
        scope: Some("single".to_owned()),
        ..Default::default()
    }];

    // 1. `respond_without_at = true`（如星布喵）：
    //    - `@自己 /ping`（全量模式带 <@BOT_SELF_OPENID> 与 is_you=true）必须响应！
    //    - `@其他Bot /ping`（is_you=false）必须静默忽略！
    //    - `/ping @其他Bot`（尾部提及他 Bot）也必须静默忽略！
    //    - 其他机器人发言（author.bot=true）必须静默忽略！
    let before = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_full_msg("fm_self_on", "<@BOT_SELF_OPENID> /ping", mention_self.clone(), Some(false)),
    )
    .await;
    assert_eq!(captured.lock().unwrap().messages.len(), before + 1);

    dispatch_single_event(
        &runtime.state,
        make_full_msg("fm_other_head", "<@OTHER_BOT_OPENID> /ping", mention_other_bot.clone(), Some(false)),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_full_msg("fm_other_tail", "/ping <@OTHER_BOT_OPENID>", mention_other_bot.clone(), Some(false)),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_full_msg("fm_bot_author", "<@BOT_SELF_OPENID> /ping", mention_self.clone(), Some(true)),
    )
    .await;
    assert_eq!(captured.lock().unwrap().messages.len(), before + 1);

    // 2. 切换为 `respond_without_at = false`（如 BotHelper）：
    //    - 无 `@` 的 `/ping` 必须静默忽略；
    //    - 全量模式 `@自己 /ping`（mentions[].is_you=true）必须正常响应！
    //    - 全量模式 `<@!10203040> /ping`（app_id 回退）也正常响应！
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("fm_set_off", "G1", "SUPER_1", "/设置 免@ 关"),
    )
    .await;
    let after_off = captured.lock().unwrap().messages.len();

    dispatch_single_event(
        &runtime.state,
        make_full_msg("fm_no_at", "/ping", vec![], Some(false)),
    )
    .await;
    assert_eq!(captured.lock().unwrap().messages.len(), after_off);

    dispatch_single_event(
        &runtime.state,
        make_full_msg("fm_self_off", "<@BOT_SELF_OPENID> /ping", mention_self, Some(false)),
    )
    .await;
    assert_eq!(captured.lock().unwrap().messages.len(), after_off + 1);

    dispatch_single_event(
        &runtime.state,
        make_full_msg("fm_appid_fallback", "<@!10203040> /ping", vec![], Some(false)),
    )
    .await;
    assert_eq!(captured.lock().unwrap().messages.len(), after_off + 2);

    let _ = stop_tx.send(());
    runtime.shutdown("v7_full_mode_mentions_done").await;
}
