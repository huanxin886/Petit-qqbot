//! 群聊外链、未放行卡片与含外链文档实时守卫引擎。
//!
//! 执行时机：在 `dispatcher.rs` 紧接 `track_install_target` 之后、`record_passive_anchor` **之前**运行，
//! 命中违规时立即撤回 + 可选禁言 + 按实际结果发脱敏提醒，并短路返回避免将已撤回消息写入被动回复锚点。

pub mod admin_api;
pub mod doc_scan;
pub mod inspector;
pub mod storage;
pub mod ui;

use bot_core::{
    MAX_CONTENT_GUARD_MUTE_SECS, METRIC_SKIPPED, NewAuditLog, redact_diagnostic_text,
};
use bot_rpc_schema::{EventEnvelope, MessageBody, QqSendParams};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use qq_official_types::events::GroupMessageEvent;
use qq_official_types::{MarkdownPayload, MessageTarget, QqEvent, RenderMode};
use serde_json::json;

use crate::state::HostState;

use self::doc_scan::{MessageDocScanOutcome, scan_message_documents};
use self::inspector::{GuardViolation, SyncInspectOutcome, ViolationKind, inspect_message_sync};
use self::storage::resolve_effective_config;
use self::ui::format_mute_zh;

/// 检查群聊消息并在命中违规时执行撤回、禁言、脱敏群提醒与审计记录。
///
/// 返回 `true` 表示消息已被守卫拦截处置，分发管线应立即终止后续锚点记录与路由。
pub async fn inspect_and_enforce(state: &HostState, envelope: &EventEnvelope) -> bool {
    if !state.config.content_guard.enabled {
        return false;
    }

    let ev = match &envelope.event {
        QqEvent::GroupMessageCreate(ev) | QqEvent::GroupAtMessageCreate(ev) => ev,
        _ => return false,
    };

    if is_exempt_actor(envelope, ev) {
        return false;
    }

    let group_openid = ev.group_openid.trim();
    if group_openid.is_empty() {
        return false;
    }

    let effective = resolve_effective_config(state, &envelope.bot_id, Some(group_openid)).await;
    if !effective.active {
        return false;
    }

    let violation = match inspect_message_sync(ev, &effective) {
        SyncInspectOutcome::Allow => return false,
        SyncInspectOutcome::Violation(v) => v,
        SyncInspectOutcome::NeedDocScan(docs) => {
            match scan_message_documents(
                &docs,
                effective.doc_scan_max_bytes,
                effective.doc_scan_timeout_ms,
                |host| effective.is_host_allowed(host),
            )
            .await
            {
                MessageDocScanOutcome::Clean => return false,
                MessageDocScanOutcome::ForeignHost(bad) => GuardViolation {
                    kind: ViolationKind::DocForeignLink,
                    matched_host: Some(bad),
                },
                MessageDocScanOutcome::Unscannable(err) => {
                    tracing::warn!(
                        bot_id = %envelope.bot_id,
                        group_openid,
                        doc_count = docs.len(),
                        error = %err,
                        block_unscannable = effective.block_unscannable_docs,
                        "content_guard: document scan incomplete/failed"
                    );
                    if effective.block_unscannable_docs {
                        GuardViolation {
                            kind: ViolationKind::UnscannableDoc,
                            matched_host: Some(err.as_code().to_owned()),
                        }
                    } else {
                        return false;
                    }
                }
            }
        }
    };

    enforce_violation(state, envelope, ev, &effective, &violation).await;
    true
}

/// 豁免判定：机器人自身/其他机器人、宿主 Admin/SuperAdmin、群主(`owner`)与群管(`admin`)。
fn is_exempt_actor(envelope: &EventEnvelope, ev: &GroupMessageEvent) -> bool {
    if ev.author.bot == Some(true) || envelope.actor_level.is_admin() {
        return true;
    }
    ev.author.member_role.as_deref().is_some_and(|role| {
        let r = role.trim();
        r.eq_ignore_ascii_case("owner") || r.eq_ignore_ascii_case("admin")
    })
}

async fn enforce_violation(
    state: &HostState,
    envelope: &EventEnvelope,
    ev: &GroupMessageEvent,
    effective: &storage::EffectiveContentGuardConfig,
    violation: &GuardViolation,
) {
    let bot_id = envelope.bot_id.as_str();
    let group_openid = ev.group_openid.trim();
    let msg_id = ev.id.trim();
    let member_openid = ev
        .author
        .primary_openid()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // 1. 立即撤回违规消息（失败仅记告警，不阻断后续禁言与审计）。
    let want_recall = !msg_id.is_empty();
    let mut recall_ok = false;
    let mut recall_err: Option<String> = None;
    if want_recall {
        match state.sender.client(bot_id) {
            Ok(client) => match client.recall_group_message(group_openid, msg_id).await {
                Ok(()) => recall_ok = true,
                Err(err) => {
                    let safe = redact_diagnostic_text(&err.to_string(), 200);
                    tracing::warn!(
                        bot_id,
                        group_openid,
                        msg_id,
                        error = %safe,
                        "content_guard: recall_group_message failed"
                    );
                    recall_err = Some(safe);
                }
            },
            Err(err) => {
                let safe = redact_diagnostic_text(&err.to_string(), 200);
                tracing::warn!(bot_id, error = %safe, "content_guard: bot client unavailable");
                recall_err = Some(safe);
            }
        }
    }

    // 2. 按配置禁言发送者（平台下限 60s，额外加 2s 缓冲避免秒截断与网络 RTT 导致临界拒单）。
    let want_mute = effective.mute_secs > 0 && member_openid.is_some();
    let mut mute_ok = false;
    let mut mute_err: Option<String> = None;
    let mut mute_expire_rfc3339: Option<String> = None;
    if want_mute && let Some(uid) = member_openid {
        let actual_secs = effective
            .mute_secs
            .max(60)
            .saturating_add(2)
            .min(MAX_CONTENT_GUARD_MUTE_SECS);
        let expire = (Utc::now()
            + ChronoDuration::seconds(i64::try_from(actual_secs).unwrap_or(62)))
        .to_rfc3339_opts(SecondsFormat::Secs, true);
        mute_expire_rfc3339 = Some(expire.clone());
        match state.sender.client(bot_id) {
            Ok(client) => match client
                .restrict_group_member_mute(group_openid, uid, &expire)
                .await
            {
                Ok(()) => mute_ok = true,
                Err(err) => {
                    let safe = redact_diagnostic_text(&err.to_string(), 200);
                    tracing::warn!(
                        bot_id,
                        group_openid,
                        member_openid = uid,
                        error = %safe,
                        "content_guard: restrict_group_member_mute failed"
                    );
                    mute_err = Some(safe);
                }
            },
            Err(err) => {
                let safe = redact_diagnostic_text(&err.to_string(), 200);
                mute_err = Some(safe);
            }
        }
    }

    let audit_outcome = if (!want_recall || recall_ok) && (!want_mute || mute_ok) {
        "enforced"
    } else if recall_ok || mute_ok {
        "partial"
    } else {
        "failed"
    };

    // 3. 按实际处置结果发送极简脱敏群提醒：
    //    - 撤回与禁言均失败时不发送「已撤回/禁言」误导文案；
    //    - 严禁传回 `msg_id` 或 `event_id`（避免引用已被撤回的消息）；绝不回显广告域名/链接。
    if effective.notify_on_action && (recall_ok || mute_ok) {
        send_sanitized_group_notice(
            state,
            bot_id,
            group_openid,
            member_openid,
            violation.kind,
            recall_ok,
            mute_ok,
            effective.mute_secs,
        )
        .await;
    }

    // 4. 写审计日志与指标计数。
    let _ = state
        .store
        .increment_metric(bot_id, METRIC_SKIPPED, 1)
        .await;
    let _ = state
        .store
        .insert_audit_log(NewAuditLog {
            ts: Utc::now().timestamp(),
            actor_kind: "content_guard".to_owned(),
            actor_id: member_openid.unwrap_or("unknown").to_owned(),
            bot_id: Some(bot_id.to_owned()),
            action: "content_guard.enforce".to_owned(),
            target: group_openid.to_owned(),
            result: audit_outcome.to_owned(),
            detail_json: serde_json::to_string(&json!({
                "reason": violation.kind.as_code(),
                "matched_host": violation.matched_host,
                "msg_id": msg_id,
                "recall_ok": recall_ok,
                "recall_error": recall_err,
                "mute_secs": effective.mute_secs,
                "mute_ok": mute_ok,
                "mute_until": mute_expire_rfc3339,
                "mute_error": mute_err,
            }))
            .ok(),
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn send_sanitized_group_notice(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
    member_openid: Option<&str>,
    kind: ViolationKind,
    recall_ok: bool,
    mute_ok: bool,
    mute_secs: u64,
) {
    let target = MessageTarget::Group {
        group_openid: group_openid.to_owned(),
    };
    let reason = kind.label_zh();
    let mute_dur = format_mute_zh(mute_secs.max(60));
    let action_desc = match (recall_ok, mute_ok) {
        (true, true) => format!("已自动撤回并禁言 {mute_dur}"),
        (true, false) => "已自动撤回".to_owned(),
        (false, true) => format!("已对发送者禁言 {mute_dur}（消息未能自动撤回，请群管核查）"),
        (false, false) => return,
    };

    let md_text = match member_openid {
        Some(uid) => format!(
            "# 🛡️ 内容守卫提醒\n\n<qqbot-at-user id=\"{uid}\" />\n\n**原因**：{reason}\n\n**处置**：{action_desc}\n\n> 如有误判请联系群管理。"
        ),
        None => format!(
            "# 🛡️ 内容守卫提醒\n\n**原因**：{reason}\n\n**处置**：{action_desc}\n\n> 如有误判请联系群管理。"
        ),
    };
    let plain_text = format!(
        "🛡️ 检测到违规内容（{reason}），{action_desc}。如有误判请联系群管理。"
    );

    // 显式置空 `reply_to_msg_id` 与 `reply_to_event_id`，彻底避免引用已被撤回的原消息。
    let md_params = QqSendParams {
        bot_id: bot_id.to_owned(),
        target: target.clone(),
        body: MessageBody::RawMarkdown {
            markdown: MarkdownPayload::native(md_text),
            keyboard: None,
        },
        render_mode: RenderMode::NativeMarkdown,
        reply_to_msg_id: None,
        reply_to_event_id: None,
        proactive: true,
        enqueue_on_quota_exceeded: false,
        idempotency_key: None,
    };
    if state.sender.send("__host__", &md_params).await.is_ok() {
        return;
    }

    let plain_params = QqSendParams {
        bot_id: bot_id.to_owned(),
        target,
        body: MessageBody::Text(plain_text),
        render_mode: RenderMode::PlainText,
        reply_to_msg_id: None,
        reply_to_event_id: None,
        proactive: true,
        enqueue_on_quota_exceeded: false,
        idempotency_key: None,
    };
    if let Err(err) = state.sender.send("__host__", &plain_params).await {
        let safe = redact_diagnostic_text(&err.to_string(), 200);
        tracing::warn!(
            bot_id,
            group_openid,
            error = %safe,
            "content_guard: failed to send sanitized group notice"
        );
    }
}
