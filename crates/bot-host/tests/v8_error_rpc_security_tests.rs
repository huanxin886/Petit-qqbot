//! V8 Sidecar `error.report` / `qq.send` 跨插件隔离、Capability 校验与通知失败回滚集成测试。

#![forbid(unsafe_code)]

mod common;

use bot_core::{AccessControlConfig, ErrorConsentStatus, ErrorResolutionStatus, RateLimitConfig};
use bot_host::error_handler::{ErrorHandler, HandleCommandErrorInput, NotifyReporterOutcome};
use bot_rpc_schema::{
    Capability, ErrorReportParams, ErrorReportResult, EventEnvelope, MessageBody, PluginLimits,
    PluginManifest, QqSendParams, RestartMode, RestartPolicy, error_codes, methods,
};
use chrono::Utc;
use common::{
    TempDir, boot_v7_host, connect_and_hello, register_and_start_plugin, spawn_capture_qq_v7,
    ws_rpc,
};
use qq_official_types::events::{C2cAuthor, C2cMessageEvent};
use qq_official_types::{MessageTarget, QqEvent, RenderMode};

fn make_c2c_msg_for(event_id: &str, user_id: &str, text: &str) -> EventEnvelope {
    let ev = QqEvent::C2cMessageCreate(C2cMessageEvent {
        id: format!("msg_{event_id}"),
        content: text.to_owned(),
        timestamp: Utc::now().to_rfc3339(),
        author: C2cAuthor {
            id: None,
            user_openid: Some(user_id.to_owned()),
            union_openid: None,
        },
        attachments: vec![],
        message_scene: None,
        message_reference: None,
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
async fn sidecar_error_report_enforces_caps_bot_filter_and_authoritative_actor_binding() {
    let dir = TempDir::new("v8_sec_rpc");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let (runtime, _base, stop_tx) = boot_v7_host(
        &dir,
        &mock_url,
        AccessControlConfig::default(),
        RateLimitConfig::default(),
    )
    .await;

    // 1. 无 QqSendPassive 权限的插件请求 send_card=true 必须被拒绝
    let nocap_tok =
        register_and_start_plugin(&runtime, &dir, "nocap-err", vec![], 1024, None).await;
    let mut ws_nocap = connect_and_hello(&runtime.state.rpc_ws_url, "nocap-err", &nocap_tok).await;
    let resp_nocap = ws_rpc(
        &mut ws_nocap,
        201,
        methods::ERROR_REPORT,
        serde_json::to_value(ErrorReportParams {
            bot_id: "main".to_owned(),
            command: "/test".to_owned(),
            error_code: "E1".to_owned(),
            error_summary: "sum".to_owned(),
            error_detail: "det".to_owned(),
            actor_openid: "u1".to_owned(),
            source_target: Some(MessageTarget::c2c("u1")),
            reply_msg_id: Some("m1".to_owned()),
            reply_event_id: Some("e1".to_owned()),
            send_card: true,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        resp_nocap.error.expect("expected permission error").code,
        error_codes::CAPABILITY_DENIED
    );

    // 2. bot_filter 不包含 "main" 的插件上报 `error.report` 与发信 `qq.send` 均必须被拒绝
    let pdir = dir.path.join("plugins").join("other-bot-plugin");
    std::fs::create_dir_all(&pdir).unwrap();
    let (cmd, args) = if cfg!(windows) {
        (
            "cmd".to_owned(),
            vec![
                "/C".to_owned(),
                r"echo TOK=%BOT_PLUGIN_TOKEN%& %SYSTEMROOT%\System32\ping.exe -n 25 127.0.0.1 >nul"
                    .to_owned(),
            ],
        )
    } else {
        (
            "/bin/sh".to_owned(),
            vec![
                "-c".to_owned(),
                "echo TOK=$BOT_PLUGIN_TOKEN; sleep 25".to_owned(),
            ],
        )
    };
    runtime
        .state
        .supervisor
        .register_plugin(
            &pdir,
            PluginManifest {
                id: "other-bot-plugin".to_owned(),
                name: "other-bot-plugin".to_owned(),
                version: "0.1.0".to_owned(),
                description: "bot filter test".to_owned(),
                command: cmd,
                args,
                cwd: None,
                enabled: true,
                capabilities: vec![Capability::QqSendPassive],
                bot_filter: vec!["secondary_only".to_owned()],
                env_allowlist: vec![],
                http_mount: None,
                restart: RestartPolicy {
                    mode: RestartMode::Never,
                    ..Default::default()
                },
                limits: PluginLimits::default(),
            },
        )
        .unwrap();
    runtime
        .state
        .supervisor
        .start_plugin("other-bot-plugin")
        .await
        .unwrap();
    let mut other_tok = String::new();
    for _ in 0..80 {
        for entry in runtime.state.supervisor.recent_logs("other-bot-plugin", 10) {
            if let Some(tok) = entry.line.trim().strip_prefix("TOK=")
                && tok.starts_with("hxpt_")
            {
                other_tok = tok.to_owned();
                break;
            }
        }
        if !other_tok.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    assert!(!other_tok.is_empty(), "other-bot-plugin token");
    let mut ws_other =
        connect_and_hello(&runtime.state.rpc_ws_url, "other-bot-plugin", &other_tok).await;
    let resp_filter = ws_rpc(
        &mut ws_other,
        202,
        methods::ERROR_REPORT,
        serde_json::to_value(ErrorReportParams {
            bot_id: "main".to_owned(),
            command: "/test".to_owned(),
            error_code: "E2".to_owned(),
            error_summary: "sum".to_owned(),
            error_detail: "det".to_owned(),
            actor_openid: "u1".to_owned(),
            source_target: None,
            reply_msg_id: None,
            reply_event_id: None,
            send_card: false,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        resp_filter.error.expect("expected bot_filter denied").code,
        error_codes::CAPABILITY_DENIED
    );
    let resp_qq_filter = ws_rpc(
        &mut ws_other,
        2021,
        methods::QQ_SEND,
        serde_json::to_value(QqSendParams {
            bot_id: "main".to_owned(),
            target: MessageTarget::c2c("u1"),
            body: MessageBody::Text("cross-bot".to_owned()),
            render_mode: RenderMode::Auto,
            reply_to_msg_id: Some("m1".to_owned()),
            reply_to_event_id: None,
            proactive: false,
            enqueue_on_quota_exceeded: false,
            idempotency_key: None,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        resp_qq_filter
            .error
            .expect("expected qq.send bot_filter denied")
            .code,
        error_codes::CAPABILITY_DENIED
    );

    // 3. 跨插件借用或混拼不同事件 ID -> 降级纯匿名收集（card_sent=false、清空身份与目标）
    let ok_tok = register_and_start_plugin(
        &runtime,
        &dir,
        "ok-err-plugin",
        vec![Capability::QqSendPassive],
        1024,
        None,
    )
    .await;
    let mut ws_ok = connect_and_hello(&runtime.state.rpc_ws_url, "ok-err-plugin", &ok_tok).await;
    let other_plugin_ev = make_c2c_msg_for("ev_other_plugin", "SUPER_1", "/secret");
    runtime
        .state
        .record_plugin_event("different-plugin", 999, &other_plugin_ev, Some("/secret"));
    // 同理：给本插件登记旧连接代际（!= 当前代际）也必须拒绝绑定
    let ok_gen = runtime
        .state
        .broker
        .current_generation("ok-err-plugin")
        .expect("ok-err-plugin connected");
    let stale_ev = make_c2c_msg_for("ev_stale_gen", "SUPER_1", "/stale");
    runtime.state.record_plugin_event(
        "ok-err-plugin",
        ok_gen.saturating_add(10),
        &stale_ev,
        Some("/stale"),
    );
    let msgs_before_spoof = captured.lock().unwrap().messages.len();
    let spoof_resp = ws_rpc(
        &mut ws_ok,
        203,
        methods::ERROR_REPORT,
        serde_json::to_value(ErrorReportParams {
            bot_id: "main".to_owned(),
            command: "/spoof?stoken=leaked".to_owned(),
            error_code: "SPOOF_ERR".to_owned(),
            error_summary: "spoof_secret_summary".to_owned(),
            error_detail: "spoof_secret_detail".to_owned(),
            actor_openid: "SUPER_1".to_owned(),
            source_target: Some(MessageTarget::c2c("attacker_openid")),
            reply_msg_id: Some("msg_ev_other_plugin".to_owned()),
            reply_event_id: Some("ev_other_plugin".to_owned()),
            send_card: true,
        })
        .unwrap(),
    )
    .await;
    let spoof_res: ErrorReportResult = serde_json::from_value(spoof_resp.result.unwrap()).unwrap();
    assert_eq!(spoof_res.consent_status, "pending");
    assert!(!spoof_res.card_sent);
    assert!(!spoof_res.consent_allowed);
    assert_eq!(captured.lock().unwrap().messages.len(), msgs_before_spoof);
    // 校验旧代际事件不能被新连接借用
    let stale_resp = ws_rpc(
        &mut ws_ok,
        2031,
        methods::ERROR_REPORT,
        serde_json::to_value(ErrorReportParams {
            bot_id: "main".to_owned(),
            command: "/stale".to_owned(),
            error_code: "STALE_ERR".to_owned(),
            error_summary: "sum".to_owned(),
            error_detail: "det".to_owned(),
            actor_openid: "SUPER_1".to_owned(),
            source_target: Some(MessageTarget::c2c("SUPER_1")),
            reply_msg_id: Some("msg_ev_stale_gen".to_owned()),
            reply_event_id: Some("ev_stale_gen".to_owned()),
            send_card: true,
        })
        .unwrap(),
    )
    .await;
    let stale_res: ErrorReportResult = serde_json::from_value(stale_resp.result.unwrap()).unwrap();
    assert!(!stale_res.card_sent);
    assert!(!stale_res.consent_allowed);
    let spoof_inc = runtime
        .state
        .error_collector
        .get(&spoof_res.incident_id)
        .await
        .unwrap()
        .unwrap();
    assert!(spoof_inc.actor_openid.is_empty());
    assert!(spoof_inc.source_target().is_none());
    assert_eq!(spoof_inc.command, "/unknown");

    // 4. 真实分发给本插件当前连接代际的私聊超管事件 -> 宿主强制覆盖触发者、目标与权威注册指令名
    let real_super_ev = make_c2c_msg_for("ev_real_super_1", "SUPER_1", "/真实指令");
    runtime
        .state
        .record_plugin_event("ok-err-plugin", ok_gen, &real_super_ev, Some("/真实指令"));
    let bound_resp = ws_rpc(
        &mut ws_ok,
        204,
        methods::ERROR_REPORT,
        serde_json::to_value(ErrorReportParams {
            bot_id: "main".to_owned(),
            command: "/forged_cmd?stoken=xxx".to_owned(),
            error_code: "REAL_ERR".to_owned(),
            error_summary: "真实超管诊断".to_owned(),
            error_detail: "real_super_diag".to_owned(),
            actor_openid: "fake_user".to_owned(),
            source_target: Some(MessageTarget::c2c("attacker_openid")),
            reply_msg_id: Some("msg_ev_real_super_1".to_owned()),
            reply_event_id: Some("ev_real_super_1".to_owned()),
            send_card: true,
        })
        .unwrap(),
    )
    .await;
    let bound_res: ErrorReportResult = serde_json::from_value(bound_resp.result.unwrap()).unwrap();
    assert_eq!(bound_res.consent_status, "reported");
    assert_eq!(bound_res.diagnostic_level, "super_admin");
    assert!(!bound_res.consent_allowed);
    let bound_inc = runtime
        .state
        .error_collector
        .get(&bound_res.incident_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound_inc.actor_openid, "SUPER_1");
    assert_eq!(bound_inc.command, "/真实指令");
    assert_eq!(
        bound_inc.source_target(),
        Some(MessageTarget::c2c("SUPER_1"))
    );

    // 5. 未修复工单不可通知；已修复工单瞬时发信失败回滚 notified_user=0
    let _ = stop_tx.send(());
    runtime.shutdown("v8_sec_rpc").await;

    let dir_fail = TempDir::new("v8_sec_retry");
    let (runtime_fail, _b2, stop_tx2) = boot_v7_host(
        &dir_fail,
        "http://127.0.0.1:1",
        AccessControlConfig::default(),
        RateLimitConfig::default(),
    )
    .await;
    let inc_retry = ErrorHandler::handle_command_error(
        &runtime_fail.state,
        HandleCommandErrorInput {
            bot_id: "main".to_owned(),
            command: "/测试".to_owned(),
            plugin_id: "p1".to_owned(),
            actor_openid: "SUPER_1".to_owned(),
            source_target: Some(MessageTarget::c2c("SUPER_1")),
            reply_msg_id: None,
            reply_event_id: None,
            error_code: "E_NET".to_owned(),
            error_summary: "s".to_owned(),
            error_detail: "d".to_owned(),
            send_card: false,
            record_metrics: false,
            trusted_actor_identity: true,
            allow_proactive_fallback: false,
        },
    )
    .await
    .unwrap();
    let stored_open = runtime_fail
        .state
        .error_collector
        .get(&inc_retry.incident_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_open.consent_status, ErrorConsentStatus::Reported);
    assert_eq!(
        ErrorHandler::notify_reporter_resolved(&runtime_fail.state, "main", &stored_open, None)
            .await,
        NotifyReporterOutcome::NotConsented
    );
    let stored = runtime_fail
        .state
        .error_collector
        .resolve(
            &inc_retry.incident_id,
            ErrorResolutionStatus::Resolved,
            "SUPER_1",
            None,
        )
        .await
        .unwrap()
        .unwrap();
    let outcome =
        ErrorHandler::notify_reporter_resolved(&runtime_fail.state, "main", &stored, None).await;
    assert_eq!(outcome, NotifyReporterOutcome::SendFailed);
    let after_fail = runtime_fail
        .state
        .error_collector
        .get(&inc_retry.incident_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !after_fail.notified_user,
        "transient send failure must reset notified_user back to false"
    );
    let _ = stop_tx2.send(());
    runtime_fail.shutdown("v8_sec_retry").await;
}
