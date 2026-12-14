//! V8 报错处理安全边界专项集成测试（覆盖 Codex 独立审计全部 High/Medium/Low 项）。

#![forbid(unsafe_code)]

mod common;

use bot_core::{
    AccessControlConfig, AccessPolicyRuleRecord, AccessScope, DisableActionMode,
    ErrorConsentStatus, ErrorResolutionStatus, RateLimitConfig,
};
use bot_host::dispatcher::dispatch_single_event;
use bot_host::error_handler::{ErrorHandler, HandleCommandErrorInput, NotifyReporterOutcome};
use bot_rpc_schema::{EventEnvelope, PermissionLevel};
use chrono::Utc;
use common::{
    TempDir, boot_v7_host, make_group_msg_for, make_interaction_envelope, spawn_capture_qq_v7,
};
use qq_official_types::events::{C2cAuthor, C2cMessageEvent};
use qq_official_types::{MessageTarget, QqEvent};
use reqwest::Client;
use serde_json::{Value, json};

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
async fn group_redaction_consent_privacy_c2c_notify_preserve_note_and_policy_gate() {
    let dir = TempDir::new("v8_sec_main");
    let (mock_url, captured) = spawn_capture_qq_v7().await;
    let (runtime, base, stop_tx) = boot_v7_host(
        &dir,
        &mock_url,
        AccessControlConfig::default(),
        RateLimitConfig::default(),
    )
    .await;

    runtime
        .state
        .store
        .rbac_set_user_level("main", "u_admin", PermissionLevel::Admin, "SUPER_1")
        .await
        .unwrap();

    // 1. 管理员在群聊触发报错：必须隐藏错误码、摘要、诊断详情与触发者标识（防向群成员泄密）
    let grp_adm = ErrorHandler::handle_command_error(
        &runtime.state,
        HandleCommandErrorInput {
            bot_id: "main".to_owned(),
            command: "/市集".to_owned(),
            plugin_id: "petit-planet".to_owned(),
            actor_openid: "SUPER_1".to_owned(),
            source_target: Some(MessageTarget::group("g_pub")),
            reply_msg_id: Some("m_ga1".to_owned()),
            reply_event_id: Some("ev_ga1".to_owned()),
            error_code: "SECRET_CODE_99".to_owned(),
            error_summary: "敏感上游诊断摘要_XYZ".to_owned(),
            error_detail: "internal_trace_secret_frame".to_owned(),
            send_card: true,
            record_metrics: false,
            trusted_actor_identity: true,
            allow_proactive_fallback: true,
        },
    )
    .await
    .unwrap();
    {
        let sent = captured.lock().unwrap();
        let body = sent.messages.last().unwrap();
        assert!(body.contains("群聊防泄密模式"));
        assert!(body.contains(&grp_adm.incident_id));
        assert!(!body.contains("SECRET_CODE_99"));
        assert!(!body.contains("敏感上游诊断摘要_XYZ"));
        assert!(!body.contains("internal_trace_secret_frame"));
        assert!(!body.contains("SUPER_1"));
    }

    // 群聊 `/报错 详情` 与 `/报错 列表` 均隐藏诊断详情，私聊 `/报错 详情` 展示完整诊断
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "ev_grp_det",
            "g_pub",
            "SUPER_1",
            &format!("/报错 详情 {}", grp_adm.incident_id),
        ),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        let body = sent.messages.last().unwrap();
        assert!(body.contains("群聊防泄密模式"));
        assert!(!body.contains("SECRET_CODE_99"));
        assert!(!body.contains("internal_trace_secret_frame"));
        assert!(!body.contains("SUPER_1"));
    }
    dispatch_single_event(
        &runtime.state,
        make_c2c_msg_for(
            "ev_c2c_det",
            "SUPER_1",
            &format!("/报错 详情 {}", grp_adm.incident_id),
        ),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        let body = sent.messages.last().unwrap();
        assert!(body.contains("SECRET_CODE_99"));
        assert!(body.contains("internal_trace_secret_frame"));
        assert!(body.contains("SUPER_1"));
    }

    // 2. Pending / Declined 工单对 QQ `/报错` 与 HTTP `/admin/errors` 均严格不可见、不可处置
    let pending = ErrorHandler::handle_command_error(
        &runtime.state,
        HandleCommandErrorInput {
            bot_id: "main".to_owned(),
            command: "/便笺".to_owned(),
            plugin_id: "petit-planet".to_owned(),
            actor_openid: "u_priv".to_owned(),
            source_target: Some(MessageTarget::group("g_pub")),
            reply_msg_id: Some("m_p1".to_owned()),
            reply_event_id: Some("ev_p1".to_owned()),
            error_code: "P_CODE".to_owned(),
            error_summary: "pending_secret_summary".to_owned(),
            error_detail: "pending_secret_detail".to_owned(),
            send_card: false,
            record_metrics: false,
            trusted_actor_identity: true,
            allow_proactive_fallback: false,
        },
    )
    .await
    .unwrap();
    dispatch_single_event(
        &runtime.state,
        make_c2c_msg_for(
            "ev_adm_read_pending",
            "SUPER_1",
            &format!("/报错 详情 {}", pending.incident_id),
        ),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        let body = sent.messages.last().unwrap();
        assert!(body.contains("未找到已上报工单"));
        assert!(!body.contains("pending_secret_summary"));
        assert!(!body.contains("pending_secret_detail"));
    }

    let http = Client::new();
    let get_pending = http
        .get(format!(
            "{base}/admin/errors/{}?bot_id=main",
            pending.incident_id
        ))
        .bearer_auth("v7_admin_secret")
        .send()
        .await
        .unwrap();
    assert_eq!(get_pending.status().as_u16(), 404);
    let resolve_pending = http
        .post(format!(
            "{base}/admin/errors/{}/resolve",
            pending.incident_id
        ))
        .bearer_auth("v7_admin_secret")
        .json(&json!({ "bot_id": "main", "status": "resolved", "notify_user": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resolve_pending.status().as_u16(), 404);
    let list_try_unreported: Value = http
        .get(format!(
            "{base}/admin/errors?bot_id=main&status=all&include_unreported=true"
        ))
        .bearer_auth("v7_admin_secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = list_try_unreported["incidents"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["incident_id"].as_str())
        .collect();
    assert!(!ids.contains(&pending.incident_id.as_str()));

    // 3. 群聊触发且用户通过纯文本 `/上报 同意 <id>` 上报后：
    //    (a) `host:err:notify` 对待处理工单绝不改状态；
    //    (b) 群聊 `/报错 处理 <id> 保留的原修复说明` 不在公开群聊回显说明；
    //    (c) 点 `host:err:notify:<id>` 保留原说明且定向私聊 C2C（`/v2/users/u_priv/messages`）
    dispatch_single_event(
        &runtime.state,
        make_c2c_msg_for(
            "ev_text_consent_other",
            "u_intruder",
            &format!("/上报 同意 {}", pending.incident_id),
        ),
    )
    .await;
    assert_eq!(
        runtime
            .state
            .error_collector
            .get(&pending.incident_id)
            .await
            .unwrap()
            .unwrap()
            .consent_status,
        ErrorConsentStatus::Pending
    );
    dispatch_single_event(
        &runtime.state,
        make_c2c_msg_for(
            "ev_text_consent_ok",
            "u_priv",
            &format!("/上报 同意 {}", pending.incident_id),
        ),
    )
    .await;
    assert_eq!(
        runtime
            .state
            .error_collector
            .get(&pending.incident_id)
            .await
            .unwrap()
            .unwrap()
            .consent_status,
        ErrorConsentStatus::Reported
    );
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_notify_open_noop",
            "intr_ntf_open",
            "g_pub",
            "u_admin",
            &format!("host:err:notify:{}", pending.incident_id),
        ),
    )
    .await;
    assert_eq!(
        runtime
            .state
            .error_collector
            .get(&pending.incident_id)
            .await
            .unwrap()
            .unwrap()
            .resolution_status,
        ErrorResolutionStatus::Open
    );
    let before_grp_res = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_group_msg_for(
            "ev_adm_res_note",
            "g_pub",
            "u_admin",
            &format!("/报错 处理 {} 保留的原修复说明", pending.incident_id),
        ),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        assert!(
            !sent.messages[before_grp_res..]
                .iter()
                .any(|m| m.contains("保留的原修复说明"))
        );
    }
    let before_paths = captured.lock().unwrap().paths.len();
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_adm_notify_only",
            "intr_ntf_1",
            "g_pub",
            "u_admin",
            &format!("host:err:notify:{}", pending.incident_id),
        ),
    )
    .await;
    let after_inc = runtime
        .state
        .error_collector
        .get(&pending.incident_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_inc.resolution_status, ErrorResolutionStatus::Resolved);
    assert_eq!(
        after_inc.resolution_note.as_deref(),
        Some("保留的原修复说明")
    );
    assert!(after_inc.notified_user);
    {
        let sent = captured.lock().unwrap();
        let added_paths = &sent.paths[before_paths..];
        let added_msgs = &sent.messages[before_paths..];
        let fix_idx = added_msgs
            .iter()
            .position(|m| m.contains("您上报的问题已修复完成"))
            .expect("fix notification sent");
        assert!(
            added_paths[fix_idx].contains("/v2/users/u_priv/messages"),
            "fix notice must go to C2C, got path: {}",
            added_paths[fix_idx]
        );
        assert!(added_msgs[fix_idx].contains("保留的原修复说明"));
    }

    // 4. 已通知工单再次执行 `/报错 处理`（不发信）时，正文、徽章与按钮必须一致，不得引导点击已隐藏按钮
    dispatch_single_event(
        &runtime.state,
        make_c2c_msg_for(
            "ev_reresolve_notified",
            "SUPER_1",
            &format!("/报错 处理 {} 追加说明", pending.incident_id),
        ),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        let body = sent.messages.last().unwrap();
        assert!(body.contains("已修复·已通知"), "body={body}");
        assert!(
            body.contains("该工单已通知过用户，未重复发送"),
            "body={body}"
        );
        assert!(!body.contains("未发送用户通知"), "body={body}");
        assert!(!body.contains("补发修复通知给用户"), "body={body}");
    }

    // 5. 送达待核对状态（notified_user >= 2 未确认）严禁自动重发，且卡片正文/徽章/按钮保持一致
    let unc = ErrorHandler::handle_command_error(
        &runtime.state,
        HandleCommandErrorInput {
            bot_id: "main".to_owned(),
            command: "/便笺".to_owned(),
            plugin_id: "petit-planet".to_owned(),
            actor_openid: "u_unc".to_owned(),
            source_target: Some(MessageTarget::c2c("u_unc")),
            reply_msg_id: None,
            reply_event_id: None,
            error_code: "UNC_ERR".to_owned(),
            error_summary: "unc summary".to_owned(),
            error_detail: "unc detail".to_owned(),
            send_card: false,
            record_metrics: false,
            trusted_actor_identity: true,
            allow_proactive_fallback: false,
        },
    )
    .await
    .unwrap();
    let _ = runtime
        .state
        .error_collector
        .approve_consent(&unc.incident_id, "u_unc")
        .await
        .unwrap();
    let unc_resolved = runtime
        .state
        .error_collector
        .resolve(
            &unc.incident_id,
            ErrorResolutionStatus::Resolved,
            "SUPER_1",
            Some("已修复"),
        )
        .await
        .unwrap()
        .unwrap();
    // 模拟已发出预留但在 confirm_notified 前进程退出（notified_user >= 2）
    let _ = runtime
        .state
        .error_collector
        .reserve_notify("main", &unc.incident_id)
        .await
        .unwrap();
    let msgs_before_unc = captured.lock().unwrap().messages.len();
    let outcome_unc = ErrorHandler::notify_reporter_resolved(
        &runtime.state,
        "main",
        &unc_resolved,
        Some("已修复"),
    )
    .await;
    assert_eq!(outcome_unc, NotifyReporterOutcome::DeliveryUnconfirmed);
    assert_eq!(captured.lock().unwrap().messages.len(), msgs_before_unc);
    dispatch_single_event(
        &runtime.state,
        make_c2c_msg_for(
            "ev_reresolve_unc",
            "SUPER_1",
            &format!("/报错 处理 {}", unc.incident_id),
        ),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        let body = sent.messages.last().unwrap();
        assert!(body.contains("已修复·待核对"), "body={body}");
        assert!(body.contains("送达状态未确认"), "body={body}");
        assert!(!body.contains("补发修复通知给用户"), "body={body}");
    }

    // 6. HTTP resolve 伪造 handled_by="SUPER_1" 时审计 actor_id 恒为 "admin_http"
    let resolve_spoof = http
        .post(format!(
            "{base}/admin/errors/{}/resolve",
            grp_adm.incident_id
        ))
        .bearer_auth("v7_admin_secret")
        .json(&json!({
            "bot_id": "main",
            "status": "ignored",
            "handled_by": "SUPER_1",
            "notify_user": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resolve_spoof.status().as_u16(), 200);
    let logs = runtime.state.store.list_audit_logs(20).await.unwrap();
    let http_log = logs
        .iter()
        .find(|l| l.action == "admin.error.resolve" && l.target == grp_adm.incident_id)
        .expect("audit log for admin.error.resolve");
    assert_eq!(http_log.actor_id, "admin_http");

    // 5. 禁用 `/errors` 后，管理员点击 `host:err:list:open` 按钮同样被策略拦截（NoPermission ACK=4）
    runtime
        .state
        .store
        .upsert_access_rule(AccessPolicyRuleRecord {
            bot_id: "main".to_owned(),
            scope_type: AccessScope::Global,
            scope_id: String::new(),
            command: "/errors".to_owned(),
            mode: DisableActionMode::Deny,
            reason: Some("维护中".to_owned()),
            updated_by: "SUPER_1".to_owned(),
            updated_at: Utc::now().to_rfc3339(),
        })
        .await
        .unwrap();
    let acks_before = captured.lock().unwrap().acks.len();
    let msgs_before = captured.lock().unwrap().messages.len();
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "ev_err_btn_blocked",
            "intr_blk",
            "g_pub",
            "u_admin",
            "host:err:list:open",
        ),
    )
    .await;
    {
        let sent = captured.lock().unwrap();
        assert!(sent.acks[acks_before..].iter().any(|(_, c)| *c == 4));
        assert_eq!(sent.messages.len(), msgs_before);
    }

    let _ = stop_tx.send(());
    runtime.shutdown("v8_sec_main").await;
}
