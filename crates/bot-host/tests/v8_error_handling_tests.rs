//! V8 框架级报错处理类、报错收集类、用户同意上报、管理员/超管分级诊断与修复通知集成测试。

#![forbid(unsafe_code)]

mod common;

use bot_core::{AccessControlConfig, ErrorConsentStatus, ErrorResolutionStatus, RateLimitConfig};
use bot_host::builtin_help::build_help_card_for_actor;
use bot_host::dispatcher::dispatch_single_event;
use bot_host::error_handler::{ErrorHandler, HandleCommandErrorInput, NotifyReporterOutcome};
use bot_rpc_schema::{Capability, ErrorReportParams, ErrorReportResult, PermissionLevel, methods};
use common::{
    TempDir, boot_v7_host, connect_and_hello, make_group_msg_for, make_interaction_envelope,
    register_and_start_plugin, spawn_capture_qq_v7, ws_rpc,
};
use qq_official_types::MessageTarget;
use reqwest::Client;
use serde_json::{Value, json};

#[tokio::test]
async fn tiered_error_cards_consent_ownership_and_optional_user_notify() {
    let dir = TempDir::new("v8_err_flow");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let (runtime, base, stop_tx) = boot_v7_host(
        &dir,
        &mock_url,
        AccessControlConfig::default(),
        RateLimitConfig::default(),
    )
    .await;

    // 提权一个普通管理员，区分 User / Admin / SuperAdmin 三档
    runtime
        .state
        .store
        .rbac_set_user_level("main", "u_admin", PermissionLevel::Admin, "SUPER_1")
        .await
        .unwrap();

    // 1. 普通用户触发报错：卡片仅展示「出了点小问题」与上报同意按钮，零泄露技术细节与凭据
    let res_user = ErrorHandler::handle_command_error(
        &runtime.state,
        HandleCommandErrorInput {
            bot_id: "main".to_owned(),
            command: "/米游社".to_owned(),
            plugin_id: "petit-planet".to_owned(),
            actor_openid: "u_normal".to_owned(),
            source_target: Some(MessageTarget::c2c("u_normal")),
            reply_msg_id: Some("msg_u1".to_owned()),
            reply_event_id: Some("ev_u1".to_owned()),
            error_code: "MYS_-100".to_owned(),
            error_summary: "扫码换票异常 stoken=v2_secret_tok".to_owned(),
            error_detail: "Cookie: ltoken_v2=leak_lt_999; trace=stack_frame_xyz".to_owned(),
            send_card: true,
            record_metrics: true,
            trusted_actor_identity: true,
            allow_proactive_fallback: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(res_user.consent_status, "pending");
    assert!(res_user.card_sent);
    let user_inc_id = res_user.incident_id.clone();

    {
        let sent = captured.lock().unwrap();
        let last_body = sent.messages.last().unwrap();
        assert!(last_body.contains("出了点小问题"));
        assert!(last_body.contains(&user_inc_id));
        assert!(last_body.contains(&format!("host:err:consent:{user_inc_id}")));
        assert!(last_body.contains(&format!("host:err:decline:{user_inc_id}")));
        assert!(!last_body.contains("MYS_-100"));
        assert!(!last_body.contains("stack_frame_xyz"));
        assert!(!last_body.contains("v2_secret_tok"));
        assert!(!last_body.contains("leak_lt_999"));
    }

    // 2. 其他用户尝试替原用户点「同意上报」必须被拒绝，工单保持 Pending
    let intr_other = make_interaction_envelope(
        "ev_other_consent",
        "intr_other",
        "g1",
        "u_other",
        &format!("host:err:consent:{user_inc_id}"),
    );
    dispatch_single_event(&runtime.state, intr_other).await;
    let inc_after_other = runtime
        .state
        .error_collector
        .get(&user_inc_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inc_after_other.consent_status, ErrorConsentStatus::Pending);

    // 3. 在用户未同意前，管理员尝试通知该用户必须被隐私护栏阻止（NotConsented）
    let blocked_notify =
        ErrorHandler::notify_reporter_resolved(&runtime.state, "main", &inc_after_other, None)
            .await;
    assert_eq!(blocked_notify, NotifyReporterOutcome::NotConsented);

    // 4. 原用户本人点击「同意上报给管理员」-> 状态转为 Reported
    let intr_owner = make_interaction_envelope(
        "ev_owner_consent",
        "intr_owner",
        "g1",
        "u_normal",
        &format!("host:err:consent:{user_inc_id}"),
    );
    dispatch_single_event(&runtime.state, intr_owner).await;
    let inc_reported = runtime
        .state
        .error_collector
        .get(&user_inc_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inc_reported.consent_status, ErrorConsentStatus::Reported);
    assert!(!inc_reported.error_summary.contains("v2_secret_tok"));
    assert!(!inc_reported.error_detail.contains("leak_lt_999"));

    // 5. 普通用户触发第二条报错后点击「暂不上报」-> Declined 且清空诊断详情
    let res_declined = ErrorHandler::handle_command_error(
        &runtime.state,
        HandleCommandErrorInput {
            bot_id: "main".to_owned(),
            command: "/市集".to_owned(),
            plugin_id: "petit-planet".to_owned(),
            actor_openid: "u_normal".to_owned(),
            source_target: Some(MessageTarget::c2c("u_normal")),
            reply_msg_id: Some("msg_u2".to_owned()),
            reply_event_id: Some("ev_u2".to_owned()),
            error_code: "NET_ERR".to_owned(),
            error_summary: "网络抖动".to_owned(),
            error_detail: "internal detail to purge".to_owned(),
            send_card: true,
            record_metrics: false,
            trusted_actor_identity: true,
            allow_proactive_fallback: true,
        },
    )
    .await
    .unwrap();
    let intr_decline = make_interaction_envelope(
        "ev_owner_decline",
        "intr_decline",
        "g1",
        "u_normal",
        &format!("host:err:decline:{}", res_declined.incident_id),
    );
    dispatch_single_event(&runtime.state, intr_decline).await;
    let inc_declined = runtime
        .state
        .error_collector
        .get(&res_declined.incident_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inc_declined.consent_status, ErrorConsentStatus::Declined);
    assert!(inc_declined.error_detail.is_empty());
    assert!(inc_declined.error_summary.is_empty());

    // 6. 管理员与超级管理员私聊触发报错：自动 Reported 且回传分级诊断卡片；群聊触发则隐藏诊断详情防泄密
    let res_adm = ErrorHandler::handle_command_error(
        &runtime.state,
        HandleCommandErrorInput {
            bot_id: "main".to_owned(),
            command: "/市集".to_owned(),
            plugin_id: "petit-planet".to_owned(),
            actor_openid: "u_admin".to_owned(),
            source_target: Some(MessageTarget::c2c("u_admin")),
            reply_msg_id: Some("msg_a1".to_owned()),
            reply_event_id: Some("ev_a1".to_owned()),
            error_code: "MYS_502".to_owned(),
            error_summary: "上游网关异常".to_owned(),
            error_detail: "stage=market_fetch status=502".to_owned(),
            send_card: true,
            record_metrics: false,
            trusted_actor_identity: true,
            allow_proactive_fallback: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(res_adm.consent_status, "reported");
    {
        let sent = captured.lock().unwrap();
        let last_body = sent.messages.last().unwrap();
        assert!(last_body.contains("MYS_502"));
        assert!(last_body.contains("stage=market_fetch status=502"));
        assert!(last_body.contains("host:err:list:open"));
    }

    let res_super = ErrorHandler::handle_command_error(
        &runtime.state,
        HandleCommandErrorInput {
            bot_id: "main".to_owned(),
            command: "/便笺".to_owned(),
            plugin_id: "petit-planet".to_owned(),
            actor_openid: "SUPER_1".to_owned(),
            source_target: Some(MessageTarget::c2c("SUPER_1")),
            reply_msg_id: Some("msg_s1".to_owned()),
            reply_event_id: Some("ev_s1".to_owned()),
            error_code: "NOTE_ERR".to_owned(),
            error_summary: "便笺解析失败".to_owned(),
            error_detail: "stage=parse_note field=stamina".to_owned(),
            send_card: true,
            record_metrics: false,
            trusted_actor_identity: true,
            allow_proactive_fallback: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(res_super.consent_status, "reported");
    {
        let sent = captured.lock().unwrap();
        let last_body = sent.messages.last().unwrap();
        assert!(last_body.contains("超管全量诊断"));
        assert!(last_body.contains("SUPER_1"));
        assert!(last_body.contains("stage=parse_note"));
    }

    // 7. 权限边界：普通用户 `/报错` 与 `/help` 均受限，普通用户点击管理按钮被 RBAC 拒绝
    let help_user = build_help_card_for_actor(
        &runtime.state,
        "main",
        "u_normal",
        PermissionLevel::User,
        None,
        "",
    )
    .await;
    assert!(!help_user.render_plain_text().contains("/报错"));

    let help_admin = build_help_card_for_actor(
        &runtime.state,
        "main",
        "u_admin",
        PermissionLevel::Admin,
        None,
        "",
    )
    .await;
    assert!(help_admin.render_plain_text().contains("/报错"));

    let before_count = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_u_err_cmd", "g1", "u_normal", "/报错"),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        assert!(sent.messages.len() > before_count);
        assert!(sent.messages.last().unwrap().contains("权限不足"));
    }

    // 普通用户点管理员按钮 `host:err:list:open` 返回 NoPermission ACK(4) 且零下发列表
    let before_msgs = captured.lock().unwrap().messages.len();
    let before_acks = captured.lock().unwrap().acks.len();
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_u_adm_btn",
            "intr_u_adm",
            "g1",
            "u_normal",
            "host:err:list:open",
        ),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        assert!(sent.acks[before_acks..].iter().any(|(_, c)| *c == 4));
        assert_eq!(sent.messages.len(), before_msgs);
    }

    // 8. 管理员仅标记已修复（不通知用户）：确认不发送修复通知卡
    let before_resolve = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "ev_adm_resolve",
            "g1",
            "u_admin",
            &format!("/报错 处理 {user_inc_id} 已初步定位原因"),
        ),
    )
    .await;
    let inc_resolved = runtime
        .state
        .error_collector
        .get(&user_inc_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        inc_resolved.resolution_status,
        ErrorResolutionStatus::Resolved
    );
    assert!(!inc_resolved.notified_user);
    {
        let sent = captured.lock().unwrap();
        let added = &sent.messages[before_resolve..];
        assert!(!added.iter().any(|m| m.contains("您上报的问题已修复完成")));
    }

    // 9. 管理员选择向原上报用户发送修复通知（仅发送 1 次，再次点击自动防重）
    let before_notify = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "ev_adm_notify",
            "g1",
            "u_admin",
            &format!("/报错 通知 {user_inc_id} 已切换官方扫码通道并修复"),
        ),
    )
    .await;
    let inc_notified = runtime
        .state
        .error_collector
        .get(&user_inc_id)
        .await
        .unwrap()
        .unwrap();
    assert!(inc_notified.notified_user);
    {
        let sent = captured.lock().unwrap();
        let added = &sent.messages[before_notify..];
        assert!(added.iter().any(|m| {
            m.contains("您上报的问题已修复完成") && m.contains("已切换官方扫码通道并修复")
        }));
    }

    // 重复通知不会再给用户发第二条消息
    let before_dup = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_adm_notify_dup",
            "intr_dup",
            "g1",
            "u_admin",
            &format!("host:err:notify:{user_inc_id}"),
        ),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        let added = &sent.messages[before_dup..];
        assert!(!added.iter().any(|m| m.contains("您上报的问题已修复完成")));
        assert!(added.iter().any(|m| m.contains("未重复发送")));
    }

    // 10. 普通管理员不可执行 `/报错 清理`，超级管理员可执行
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_adm_prune_deny", "g1", "u_admin", "/报错 清理 7"),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        assert!(sent.messages.last().unwrap().contains("权限不足"));
    }
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for("ev_sup_prune_ok", "g1", "SUPER_1", "/报错 清理 7"),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        assert!(sent.messages.last().unwrap().contains("历史报错工单已清理"));
    }

    // 11. Sidecar 通过 `error.report` JSON-RPC 上报（命中本插件实际分发事件 -> 宿主权威绑定并渲染卡片）
    let token = register_and_start_plugin(
        &runtime,
        &dir,
        "err-plugin",
        vec![Capability::QqSendPassive],
        1024 * 1024,
        None,
    )
    .await;
    let mut ws = connect_and_hello(&runtime.state.rpc_ws_url, "err-plugin", &token).await;
    let dispatched_ev = bot_rpc_schema::EventEnvelope::from_event(
        "main",
        "10203040",
        true,
        "ev_rpc_1",
        chrono::Utc::now().to_rfc3339(),
        qq_official_types::QqEvent::C2cMessageCreate(qq_official_types::events::C2cMessageEvent {
            id: "msg_rpc_1".to_owned(),
            content: "/图鉴".to_owned(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            author: qq_official_types::events::C2cAuthor {
                id: None,
                user_openid: Some("u_normal".to_owned()),
                union_openid: None,
            },
            attachments: vec![],
            message_scene: None,
            message_reference: None,
        }),
    );
    let err_gen = runtime
        .state
        .broker
        .current_generation("err-plugin")
        .expect("err-plugin connected");
    runtime
        .state
        .record_plugin_event("err-plugin", err_gen, &dispatched_ev, Some("/图鉴"));
    let rpc_params = ErrorReportParams {
        bot_id: "main".to_owned(),
        command: "/图鉴".to_owned(),
        error_code: "WIKI_503".to_owned(),
        error_summary: "图鉴源站超时".to_owned(),
        error_detail: "httpx.ReadTimeout".to_owned(),
        actor_openid: "u_normal".to_owned(),
        source_target: Some(MessageTarget::c2c("u_normal")),
        reply_msg_id: Some("msg_rpc_1".to_owned()),
        reply_event_id: Some("ev_rpc_1".to_owned()),
        send_card: true,
    };
    let rpc_resp = ws_rpc(
        &mut ws,
        101,
        methods::ERROR_REPORT,
        serde_json::to_value(&rpc_params).unwrap(),
    )
    .await;
    let parsed: ErrorReportResult = serde_json::from_value(rpc_resp.result.unwrap()).unwrap();
    assert_eq!(parsed.consent_status, "pending");
    assert!(parsed.card_sent);
    assert!(parsed.consent_allowed);
    assert!(parsed.incident_id.starts_with("ERR-"));

    // 12. 校验全部 V8 卡片均通过 QQ 企业卡片规范 (`validate_enterprise() == []`)
    let sample_inc = runtime
        .state
        .error_collector
        .get(&user_inc_id)
        .await
        .unwrap()
        .unwrap();
    for (name, card) in [
        (
            "tiered_user",
            bot_host::error_handler::build_tiered_error_card(
                &sample_inc,
                PermissionLevel::User,
                true,
            ),
        ),
        (
            "tiered_admin_private",
            bot_host::error_handler::build_tiered_error_card(
                &sample_inc,
                PermissionLevel::Admin,
                true,
            ),
        ),
        (
            "tiered_admin_group",
            bot_host::error_handler::build_tiered_error_card(
                &sample_inc,
                PermissionLevel::Admin,
                false,
            ),
        ),
        (
            "tiered_super_private",
            bot_host::error_handler::build_tiered_error_card(
                &sample_inc,
                PermissionLevel::SuperAdmin,
                true,
            ),
        ),
        (
            "err_list_private",
            bot_host::builtin_errors::build_errors_list_card(
                &runtime.state,
                "main",
                PermissionLevel::Admin,
                true,
                "open",
            )
            .await,
        ),
        (
            "err_list_group",
            bot_host::builtin_errors::build_errors_list_card(
                &runtime.state,
                "main",
                PermissionLevel::Admin,
                false,
                "open",
            )
            .await,
        ),
        (
            "err_detail_private",
            bot_host::builtin_errors::build_error_detail_card(
                &runtime.state,
                "main",
                PermissionLevel::SuperAdmin,
                true,
                &user_inc_id,
            )
            .await,
        ),
        (
            "err_detail_group",
            bot_host::builtin_errors::build_error_detail_card(
                &runtime.state,
                "main",
                PermissionLevel::SuperAdmin,
                false,
                &user_inc_id,
            )
            .await,
        ),
    ] {
        let warnings = card.validate_enterprise().unwrap();
        assert!(warnings.is_empty(), "card `{name}` warnings: {warnings:?}");
    }

    // 13. Admin HTTP `/admin/errors` 查询与跨 Bot 隔离校验
    let http = Client::new();
    assert_eq!(
        http.get(format!("{base}/admin/errors?bot_id=main"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    let list_resp: Value = http
        .get(format!("{base}/admin/errors?bot_id=main&status=all"))
        .bearer_auth("v7_admin_secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(list_resp["incidents"].as_array().unwrap().len() >= 3);
    assert!(list_resp["counts"].get("pending_consent").is_none());
    assert!(list_resp["counts"].get("declined").is_none());

    let wrong_bot_status = http
        .get(format!("{base}/admin/errors/{user_inc_id}?bot_id=other"))
        .bearer_auth("v7_admin_secret")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(wrong_bot_status.as_u16(), 404);

    let resolve_http = http
        .post(format!(
            "{base}/admin/errors/{}/resolve",
            res_adm.incident_id
        ))
        .bearer_auth("v7_admin_secret")
        .json(&json!({
            "bot_id": "main",
            "status": "ignored",
            "note": "HTTP 接口忽略测试",
            "notify_user": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resolve_http.status().as_u16(), 200);

    let _ = stop_tx.send(());
    runtime.shutdown("test_done").await;
}
