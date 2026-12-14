//! 管理员与超级管理员报错工单管理指令（`/报错`、`/errors`、`/err`、`/bugs`）。
//!
//! 权限与隐私边界：
//! - 仅 `Admin` 及以上可执行列表、详情、处理（标记已修复）、修复并通知用户、忽略；`清理` 仅限 `SuperAdmin`；
//! - 严禁查看或处置用户尚未同意（`Pending`）或已拒绝（`Declined`）的工单，一律仅限 `consent_status == Reported`；
//! - 群聊/频道环境自动隐藏错误码、摘要、诊断详情与触发者标识，防止向同群普通成员泄密；
//! - 所有查询与修改均强制校验 `incident.bot_id == bot_id` 实现多 Bot 严格隔离。

use bot_core::{ErrorResolutionStatus, redact_diagnostic_text};
use bot_rpc_schema::PermissionLevel;
use chrono::{Duration, Utc};
use qq_official_types::{CardButton, CardSpec, CardTone};
use serde_json::json;

use crate::access_policy::build_level_denied_card;
use crate::builtin_access::{BuiltinCmdOutput, record_qq_audit};
pub use crate::builtin_errors_cards::{build_error_detail_card, build_errors_list_card};
use crate::builtin_errors_cards::{
    build_errors_usage_card, db_error_card, load_reported_bot_incident, not_found_card,
};
use crate::error_handler::{ErrorHandler, NotifyReporterOutcome};
use crate::state::HostState;

/// 处理 `/报错 [列表|详情|处理|通知|忽略|清理]` 管理员内置指令。
pub async fn handle_errors_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    is_private: bool,
    args: &str,
) -> BuiltinCmdOutput {
    if !actor_level.is_admin() {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/errors",
            PermissionLevel::Admin,
        ));
    }

    let (sub, rest) = split_first_token(args);
    match sub.to_ascii_lowercase().as_str() {
        "" | "list" | "列表" => {
            let filter = parse_list_filter_key(rest);
            BuiltinCmdOutput::ok(
                build_errors_list_card(state, bot_id, actor_level, is_private, filter).await,
            )
        }
        "detail" | "info" | "详情" => {
            let id = rest.split_whitespace().next().unwrap_or("");
            if id.is_empty() {
                return BuiltinCmdOutput::warning(build_errors_usage_card(actor_level));
            }
            BuiltinCmdOutput::ok(
                build_error_detail_card(state, bot_id, actor_level, is_private, id).await,
            )
        }
        "resolve" | "fix" | "处理" | "修复" => {
            let (id, note) = split_first_token(rest);
            if id.is_empty() {
                return BuiltinCmdOutput::warning(build_errors_usage_card(actor_level));
            }
            execute_error_resolve(state, bot_id, actor, is_private, id, non_empty(note), false)
                .await
        }
        "notify" | "resolve-notify" | "通知" => {
            let (id, note) = split_first_token(rest);
            if id.is_empty() {
                return BuiltinCmdOutput::warning(build_errors_usage_card(actor_level));
            }
            execute_error_resolve(state, bot_id, actor, is_private, id, non_empty(note), true).await
        }
        "ignore" | "忽略" => {
            let (id, note) = split_first_token(rest);
            if id.is_empty() {
                return BuiltinCmdOutput::warning(build_errors_usage_card(actor_level));
            }
            execute_error_ignore(state, bot_id, actor, id, non_empty(note)).await
        }
        "prune" | "清理" => {
            if actor_level < PermissionLevel::SuperAdmin {
                return BuiltinCmdOutput::warning(build_level_denied_card(
                    "/报错 清理",
                    PermissionLevel::SuperAdmin,
                ));
            }
            let days: i64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(7)
                .clamp(1, 365);
            execute_error_prune(state, bot_id, actor, days).await
        }
        _ => {
            if sub.to_ascii_uppercase().starts_with("ERR-") {
                return BuiltinCmdOutput::ok(
                    build_error_detail_card(state, bot_id, actor_level, is_private, sub).await,
                );
            }
            BuiltinCmdOutput::warning(build_errors_usage_card(actor_level))
        }
    }
}

/// 普通用户纯文本等价同意/拒绝上报入口（`/上报 同意 <工单号>` / `/上报 拒绝 <工单号>`，复用 Bot 与本人强校验）。
pub async fn handle_user_report_consent_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    args: &str,
) -> BuiltinCmdOutput {
    let (action, rest) = split_first_token(args);
    let id = rest.split_whitespace().next().unwrap_or("").trim();
    let approve = match action.to_ascii_lowercase().as_str() {
        "同意" | "agree" | "approve" | "yes" | "y" => Some(true),
        "拒绝" | "暂不上报" | "decline" | "no" | "n" => Some(false),
        _ => None,
    };
    let Some(approve) = approve else {
        return BuiltinCmdOutput::warning(
            CardSpec::builder("报错上报确认用法")
                .tone(CardTone::Info)
                .eyebrow("报错上报 · 纯文本入口")
                .badge("用法")
                .code_field("同意上报", "/上报 同意 <工单号>")
                .code_field("暂不上报", "/上报 拒绝 <工单号>")
                .build(),
        );
    };
    if id.is_empty() {
        return BuiltinCmdOutput::warning(
            CardSpec::builder("缺少工单编号")
                .tone(CardTone::Warning)
                .eyebrow("报错上报")
                .badge("参数不足")
                .summary_quote("请附带工单编号，例如：`/上报 同意 ERR-261208-ABCD`。")
                .build(),
        );
    }
    BuiltinCmdOutput::ok(ErrorHandler::handle_user_consent(state, bot_id, id, actor, approve).await)
}

/// 标记已上报工单为已修复，并按 `notify_user` 选择性向原上报用户发送修复通知（公开群聊不回显处理说明防泄密）。
pub async fn execute_error_resolve(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    is_private: bool,
    incident_id: &str,
    note: Option<&str>,
    notify_user: bool,
) -> BuiltinCmdOutput {
    let id = incident_id.trim();
    let existing = match load_reported_bot_incident(state, bot_id, id).await {
        Ok(Some(inc)) => inc,
        Ok(None) => return BuiltinCmdOutput::warning(not_found_card(id)),
        Err(_) => return BuiltinCmdOutput::error(db_error_card("读取工单失败")),
    };

    let clean_note = note
        .map(|s| redact_diagnostic_text(s, 200))
        .filter(|s| !s.is_empty());
    let effective_note = clean_note
        .as_deref()
        .or(existing.resolution_note.as_deref());

    let updated = match state
        .error_collector
        .resolve(
            &existing.incident_id,
            ErrorResolutionStatus::Resolved,
            actor,
            effective_note,
        )
        .await
    {
        Ok(Some(inc)) => inc,
        Ok(None) => return BuiltinCmdOutput::warning(not_found_card(id)),
        Err(_) => return BuiltinCmdOutput::error(db_error_card("更新工单修复状态失败")),
    };

    let notify_outcome = if notify_user {
        Some(ErrorHandler::notify_reporter_resolved(state, bot_id, &updated, effective_note).await)
    } else {
        None
    };

    // 统一驱动徽章、正文说明与补发按钮状态，杜绝已通知/待核对工单出现图文自相矛盾。
    let (badge_text, notify_text, show_resend_button, delivered, notify_unconfirmed) =
        match notify_outcome {
            Some(NotifyReporterOutcome::Delivered) => (
                "已修复·已通知",
                NotifyReporterOutcome::Delivered.label_zh(),
                false,
                true,
                false,
            ),
            Some(NotifyReporterOutcome::AlreadyNotified) => (
                "已修复·已通知",
                NotifyReporterOutcome::AlreadyNotified.label_zh(),
                false,
                false,
                false,
            ),
            Some(NotifyReporterOutcome::DeliveryUnconfirmed) => (
                "已修复·待核对",
                NotifyReporterOutcome::DeliveryUnconfirmed.label_zh(),
                false,
                false,
                true,
            ),
            Some(other) => {
                let retryable = matches!(
                    other,
                    NotifyReporterOutcome::QuotaExceeded | NotifyReporterOutcome::SendFailed
                );
                ("已修复·未送达", other.label_zh(), retryable, false, false)
            }
            None if updated.notified_user => (
                "已修复·已通知",
                NotifyReporterOutcome::AlreadyNotified.label_zh(),
                false,
                false,
                false,
            ),
            None if updated.notify_unconfirmed => (
                "已修复·待核对",
                NotifyReporterOutcome::DeliveryUnconfirmed.label_zh(),
                false,
                false,
                true,
            ),
            None => (
                "已修复",
                "未发送用户通知（可按需点击下方按钮或执行 /报错 通知）",
                true,
                false,
                false,
            ),
        };

    record_qq_audit(
        state,
        bot_id,
        actor,
        if notify_user {
            "qq.error.resolve_and_notify"
        } else {
            "qq.error.resolve"
        },
        &updated.incident_id,
        "ok",
        json!({
            "notify_user": notify_user,
            "delivered": delivered,
            "notify_unconfirmed": notify_unconfirmed,
            "notify_result": notify_text,
        }),
    )
    .await;

    let mut builder = CardSpec::builder("工单已标记修复")
        .tone(CardTone::Success)
        .eyebrow("报错收集中心 · 处置完成")
        .badge(badge_text)
        .code_field("工单编号", &updated.incident_id)
        .code_field("涉及指令", &updated.command)
        .field("通知结果", notify_text);
    if is_private && let Some(n) = updated.resolution_note.as_deref().filter(|s| !s.is_empty()) {
        builder = builder.field("处理说明", n);
    }

    let mut row = Vec::new();
    if show_resend_button {
        row.push(
            CardButton::callback(
                "err_res_notify",
                "补发修复通知给用户",
                format!("host:err:notify:{}", updated.incident_id),
            )
            .primary(),
        );
    }
    row.push(
        CardButton::callback("err_res_list", "返回待处理队列", "host:err:list:open").secondary(),
    );
    BuiltinCmdOutput::ok(builder.action_row(row).build())
}

/// 仅对**已修复**工单补发修复通知（绝不修改 `Open` / `Ignored` 状态或覆盖既有处理说明/处理人）。
pub async fn execute_error_notify_only(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    is_private: bool,
    incident_id: &str,
) -> BuiltinCmdOutput {
    let id = incident_id.trim();
    let existing = match load_reported_bot_incident(state, bot_id, id).await {
        Ok(Some(inc)) => inc,
        Ok(None) => return BuiltinCmdOutput::warning(not_found_card(id)),
        Err(_) => return BuiltinCmdOutput::error(db_error_card("读取工单失败")),
    };

    match existing.resolution_status {
        ErrorResolutionStatus::Open => {
            return BuiltinCmdOutput::warning(
                CardSpec::builder("工单尚未标记修复")
                    .tone(CardTone::Warning)
                    .eyebrow("报错收集中心 · 仅通知校验")
                    .badge("待处理")
                    .code_field("工单编号", &existing.incident_id)
                    .summary_quote(
                        "仅通知入口不会自动更改待处理工单状态；请先标记已修复，或点击「修复并通知用户」。",
                    )
                    .action_row(vec![
                        CardButton::callback(
                            "err_ntf_res",
                            "修复并通知用户",
                            format!("host:err:resolve_notify:{}", existing.incident_id),
                        )
                        .primary(),
                    ])
                    .build(),
            );
        }
        ErrorResolutionStatus::Ignored => {
            return BuiltinCmdOutput::warning(
                CardSpec::builder("已忽略工单无法通知用户")
                    .tone(CardTone::Warning)
                    .eyebrow("报错收集中心")
                    .badge("已忽略")
                    .code_field("工单编号", &existing.incident_id)
                    .summary_quote("该工单已标记为忽略关闭，按策略不会向用户发送修复通知。")
                    .build(),
            );
        }
        ErrorResolutionStatus::Resolved => {}
    }

    let outcome = ErrorHandler::notify_reporter_resolved(
        state,
        bot_id,
        &existing,
        existing.resolution_note.as_deref(),
    )
    .await;

    record_qq_audit(
        state,
        bot_id,
        actor,
        "qq.error.notify",
        &existing.incident_id,
        "ok",
        json!({ "notify_result": outcome.label_zh() }),
    )
    .await;

    let (tone, badge) = match outcome {
        NotifyReporterOutcome::Delivered | NotifyReporterOutcome::AlreadyNotified => {
            (CardTone::Success, "已通知")
        }
        NotifyReporterOutcome::DeliveryUnconfirmed => (CardTone::Warning, "送达待核对"),
        _ => (CardTone::Warning, "未送达"),
    };
    let mut builder = CardSpec::builder("修复通知处理结果")
        .tone(tone)
        .eyebrow("报错收集中心 · 补发通知")
        .badge(badge)
        .code_field("工单编号", &existing.incident_id)
        .code_field("涉及指令", &existing.command)
        .field("通知结果", outcome.label_zh());
    if is_private
        && let Some(n) = existing
            .resolution_note
            .as_deref()
            .filter(|s| !s.is_empty())
    {
        builder = builder.field("原处理说明", n);
    }
    BuiltinCmdOutput::ok(
        builder
            .action_row(vec![
                CardButton::callback("err_ntf_list", "返回待处理队列", "host:err:list:open")
                    .secondary(),
            ])
            .build(),
    )
}

/// 将已上报报错工单标记为忽略关闭（不打扰用户）。
pub async fn execute_error_ignore(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    incident_id: &str,
    note: Option<&str>,
) -> BuiltinCmdOutput {
    let id = incident_id.trim();
    let existing = match load_reported_bot_incident(state, bot_id, id).await {
        Ok(Some(inc)) => inc,
        Ok(None) => return BuiltinCmdOutput::warning(not_found_card(id)),
        Err(_) => return BuiltinCmdOutput::error(db_error_card("读取工单失败")),
    };
    let clean_note = note
        .map(|s| redact_diagnostic_text(s, 200))
        .filter(|s| !s.is_empty());

    let updated = match state
        .error_collector
        .resolve(
            &existing.incident_id,
            ErrorResolutionStatus::Ignored,
            actor,
            clean_note.as_deref(),
        )
        .await
    {
        Ok(Some(inc)) => inc,
        Ok(None) => return BuiltinCmdOutput::warning(not_found_card(id)),
        Err(_) => return BuiltinCmdOutput::error(db_error_card("更新工单忽略状态失败")),
    };

    record_qq_audit(
        state,
        bot_id,
        actor,
        "qq.error.ignore",
        &updated.incident_id,
        "ok",
        json!({ "command": updated.command }),
    )
    .await;

    BuiltinCmdOutput::ok(
        CardSpec::builder("工单已忽略关闭")
            .tone(CardTone::Neutral)
            .eyebrow("报错收集中心")
            .badge("已忽略")
            .code_field("工单编号", &updated.incident_id)
            .code_field("涉及指令", &updated.command)
            .summary_quote("该工单已归档忽略，不会向用户发送任何通知。")
            .action_row(vec![
                CardButton::callback("err_ign_list", "返回待处理队列", "host:err:list:open")
                    .primary(),
            ])
            .build(),
    )
}

async fn execute_error_prune(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    days: i64,
) -> BuiltinCmdOutput {
    let cutoff = (Utc::now() - Duration::days(days)).timestamp();
    let deleted = match state.error_collector.prune_for_bot(bot_id, cutoff).await {
        Ok(n) => n,
        Err(_) => return BuiltinCmdOutput::error(db_error_card("清理历史报错工单失败")),
    };
    record_qq_audit(
        state,
        bot_id,
        actor,
        "qq.error.prune",
        &format!("days:{days}"),
        "ok",
        json!({ "deleted": deleted }),
    )
    .await;

    BuiltinCmdOutput::ok(
        CardSpec::builder("历史报错工单已清理")
            .tone(CardTone::Success)
            .eyebrow("报错收集中心 · 超管维护")
            .badge("已清理")
            .field("清理范围", format!("早于 {days} 天的已关闭/未上报记录"))
            .field("清理条数", format!("{deleted} 条"))
            .summary_quote("所有未处理的已上报工单均已保留，不受清理影响。")
            .action_row(vec![
                CardButton::callback("err_pr_list", "查看报错队列", "host:err:list:open").primary(),
            ])
            .build(),
    )
}

fn parse_list_filter_key(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "resolved" | "fixed" | "已修复" | "已处理" => "resolved",
        "ignored" | "已忽略" => "ignored",
        "all" | "全部" => "all",
        _ => "open",
    }
}

fn split_first_token(raw: &str) -> (&str, &str) {
    let t = raw.trim();
    match t.find(char::is_whitespace) {
        Some(idx) => (&t[..idx], t[idx..].trim()),
        None => (t, ""),
    }
}

fn non_empty(s: &str) -> Option<&str> {
    let t = s.trim();
    (!t.is_empty()).then_some(t)
}
