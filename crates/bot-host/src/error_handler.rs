//! 宿主报错处理类（[`ErrorHandler`]）：统一收口指令异常、按四级权限分级渲染失败卡片、
//! 处理普通用户「同意上报 / 暂不上报」授权意愿，以及向原上报用户发送修复完成通知。
//!
//! 安全不变量：
//! - 始终基于宿主权威 RBAC 解析 `actor_level`，严禁信任 Sidecar 或客户端自报身份；
//! - 普通成员 / 受信任成员仅看到「出了点小问题」与工单号，绝不暴露错误详情、堆栈或内部错误码；
//! - 管理员看到脱敏摘要与精简诊断详情，超级管理员看到更完整的脱敏诊断与触发来源；
//! - 所有发往聊天与存储的诊断文本均经 [`bot_core::redact_diagnostic_text`] 强制脱敏；
//! - 向原用户发送修复通知前强校验 `bot_id` 归属、`consent_status == Reported` 且使用原子 `mark_notified` 防重复。

use bot_core::{
    CollectErrorInput, ConsentUpdateOutcome, CoreError, ErrorConsentStatus, ErrorIncident,
    ErrorResolutionStatus, METRIC_ERRORS, ReserveNotifyOutcome, beijing_today_str,
    is_delivery_uncertain, redact_diagnostic_text, sanitize_command_token,
};
use bot_rpc_schema::{
    ErrorReportParams, ErrorReportResult, MessageBody, PermissionLevel, QqSendParams,
};
use qq_official_types::{CardButton, CardSpec, CardTone, MessageTarget, RenderMode};
use serde_json::json;

use crate::access_policy::canonicalize_command;
use crate::builtin_access::record_qq_audit;
pub use crate::error_handler_cards::build_tiered_error_card;
use crate::error_handler_cards::{consent_notice_card, is_safe_single_command};
use crate::state::HostState;

/// 宿主统一报错处理输入。
#[derive(Debug, Clone)]
pub struct HandleCommandErrorInput {
    pub bot_id: String,
    pub command: String,
    pub plugin_id: String,
    pub actor_openid: String,
    pub source_target: Option<MessageTarget>,
    pub reply_msg_id: Option<String>,
    pub reply_event_id: Option<String>,
    pub error_code: String,
    pub error_summary: String,
    pub error_detail: String,
    pub send_card: bool,
    pub record_metrics: bool,
    /// `actor_openid` 是否来自宿主权威事件上下文（未匹配宿主事件时必须为 `false`，强制降级为 `User` 防伪造管理员身份）。
    pub trusted_actor_identity: bool,
    /// 被动回复不可用或失败时，是否允许降级为主动推送（仅宿主内部调用或具备 `QqSendProactive` 权限的插件为 `true`）。
    pub allow_proactive_fallback: bool,
}

/// 管理员选择向原上报用户发送修复通知的投递结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyReporterOutcome {
    /// 已通过私聊主动推送成功送达用户且完成数据库确认。
    Delivered,
    /// 通知已发出或传输状态不明，但未能确认送达落盘；为防重复发信已暂停自动重发，需人工核对。
    DeliveryUnconfirmed,
    /// 主动消息配额用尽，未送达且已回滚通知标记保留重试资格。
    QuotaExceeded,
    /// 该工单此前已通知过用户（防重复骚扰）。
    AlreadyNotified,
    /// 用户未同意上报或工单当前非已修复状态，按策略未发送通知。
    NotConsented,
    /// 缺少可用私聊目标（绝不向公共群/频道广播）。
    MissingTarget,
    /// 发信通道返回明确未送达错误（已回滚通知标记可重试）。
    SendFailed,
    /// 发信失败且回滚通知标记异常，需人工核查数据库日志。
    SendFailedRollbackError,
}

impl NotifyReporterOutcome {
    /// 返回稳定机器可读状态码（用于管理 HTTP API 与审计明细）。
    #[must_use]
    pub const fn as_code(&self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::DeliveryUnconfirmed => "delivery_unconfirmed",
            Self::QuotaExceeded => "quota_exceeded",
            Self::AlreadyNotified => "already_notified",
            Self::NotConsented => "not_consented",
            Self::MissingTarget => "missing_target",
            Self::SendFailed => "send_failed",
            Self::SendFailedRollbackError => "send_failed_rollback_error",
        }
    }

    /// 返回简洁简体中文说明。
    #[must_use]
    pub const fn label_zh(&self) -> &'static str {
        match self {
            Self::Delivered => "已通过私聊向原上报用户发送修复通知",
            Self::DeliveryUnconfirmed => {
                "通知送达状态未确认（可能已送达），为防重复骚扰已暂停自动重发，请人工核对"
            }
            Self::QuotaExceeded => "本月主动配额已满，本次未送达且已保留重试资格",
            Self::AlreadyNotified => "该工单已通知过用户，未重复发送",
            Self::NotConsented => "用户未同意上报或工单非已修复状态，未发送通知",
            Self::MissingTarget => "缺少可用私聊目标，未发送通知",
            Self::SendFailed => "通知投递失败（已保留重试资格），请稍后重试",
            Self::SendFailedRollbackError => "通知投递失败且状态回滚异常，请核查宿主日志",
        }
    }
}

/// 宿主报错处理类（无状态门面，委托 [`HostState::error_collector`] 与 [`HostState::sender`]）。
#[derive(Debug, Clone, Copy, Default)]
pub struct ErrorHandler;

impl ErrorHandler {
    /// 收集脱敏报错记录、按需记入日统计，并依据调用者权威权限回传分级失败卡片。
    pub async fn handle_command_error(
        state: &HostState,
        input: HandleCommandErrorInput,
    ) -> Result<ErrorReportResult, CoreError> {
        let bot_id = input.bot_id.trim().to_owned();
        // 先经安全命令白名单清洗再归一化，确保统计表、工单表与卡片共享同一合法指令名，绝不夹带参数凭据。
        let clean_cmd = sanitize_command_token(&input.command);
        let canonical_cmd =
            sanitize_command_token(&canonicalize_command(state, &bot_id, &clean_cmd));
        let actor_openid = input.actor_openid.trim().to_owned();
        let actor_level = if input.trusted_actor_identity {
            state.resolve_permission_level(&bot_id, &actor_openid).await
        } else {
            PermissionLevel::User
        };

        let incident = state
            .error_collector
            .collect(CollectErrorInput {
                bot_id: bot_id.clone(),
                command: canonical_cmd.clone(),
                plugin_id: input.plugin_id,
                actor_openid,
                actor_level,
                source_target: input.source_target.clone(),
                source_msg_id: input.reply_msg_id.clone(),
                error_code: input.error_code,
                error_summary: input.error_summary,
                error_detail: input.error_detail,
            })
            .await?;

        if input.record_metrics {
            let _ = state
                .store
                .increment_metric(&bot_id, METRIC_ERRORS, 1)
                .await;
            let _ = state.store.try_record_command_stat(
                &bot_id,
                &beijing_today_str(),
                &canonical_cmd,
                0,
                1,
                0,
                0,
            );
        }

        let card_sent = if input.send_card {
            if let Some(target) = input.source_target {
                let is_private = matches!(
                    target,
                    MessageTarget::C2c { .. } | MessageTarget::DirectMessage { .. }
                );
                let card = build_tiered_error_card(&incident, actor_level, is_private);
                deliver_error_card(
                    state,
                    &bot_id,
                    target,
                    card,
                    input.reply_msg_id,
                    input.reply_event_id,
                    input.allow_proactive_fallback,
                )
                .await
            } else {
                false
            }
        } else {
            false
        };

        let consent_allowed = incident.consent_status == ErrorConsentStatus::Pending
            && !incident.actor_openid.trim().is_empty();
        Ok(ErrorReportResult {
            incident_id: incident.incident_id,
            consent_status: incident.consent_status.as_str().to_owned(),
            card_sent,
            consent_allowed,
            diagnostic_level: actor_level.as_str().to_owned(),
        })
    }

    /// 处理 Sidecar 插件通过 `error.report` JSON-RPC 发起的报错上报请求。
    pub async fn handle_plugin_report(
        state: &HostState,
        plugin_id: &str,
        params: ErrorReportParams,
        trusted_actor_identity: bool,
        allow_proactive_fallback: bool,
    ) -> Result<ErrorReportResult, CoreError> {
        Self::handle_command_error(
            state,
            HandleCommandErrorInput {
                bot_id: params.bot_id,
                command: params.command,
                plugin_id: plugin_id.to_owned(),
                actor_openid: params.actor_openid,
                source_target: params.source_target,
                reply_msg_id: params.reply_msg_id,
                reply_event_id: params.reply_event_id,
                error_code: params.error_code,
                error_summary: params.error_summary,
                error_detail: params.error_detail,
                send_card: params.send_card,
                record_metrics: true,
                trusted_actor_identity,
                allow_proactive_fallback,
            },
        )
        .await
    }

    /// 处理普通用户点击「同意上报给管理员」或「暂不上报」按钮（强校验 Bot 隔离与原触发者本人身份）。
    pub async fn handle_user_consent(
        state: &HostState,
        bot_id: &str,
        incident_id: &str,
        actor_openid: &str,
        approve: bool,
    ) -> CardSpec {
        let id = incident_id.trim();
        let existing = match state.error_collector.get(id).await {
            Ok(Some(inc)) if inc.bot_id == bot_id => inc,
            Ok(_) => {
                return consent_notice_card(
                    "未找到对应报错工单",
                    "不存在",
                    "该报错记录可能已过期或不属于当前机器人。",
                );
            }
            Err(_) => {
                return consent_notice_card(
                    "暂时无法更新上报状态",
                    "稍后重试",
                    "读取报错记录失败，请稍后重试。",
                );
            }
        };

        let outcome = if approve {
            state
                .error_collector
                .approve_consent(&existing.incident_id, actor_openid)
                .await
        } else {
            state
                .error_collector
                .decline_consent(&existing.incident_id, actor_openid)
                .await
        };

        match outcome {
            Ok(ConsentUpdateOutcome::Updated(inc)) => {
                record_qq_audit(
                    state,
                    bot_id,
                    actor_openid,
                    if approve {
                        "qq.error.consent_approved"
                    } else {
                        "qq.error.consent_declined"
                    },
                    &inc.incident_id,
                    "ok",
                    json!({ "command": inc.command }),
                )
                .await;
                if approve {
                    let mut b = CardSpec::builder("已同意上报给管理员")
                        .tone(CardTone::Success)
                        .eyebrow("报错上报 · 已提交")
                        .badge("已上报")
                        .summary_quote(
                            "感谢您的反馈！本次脱敏诊断信息已提交至管理员待处理队列，修复完成后管理员可向您发送通知。",
                        )
                        .code_field("工单编号", &inc.incident_id)
                        .code_field("相关指令", &inc.command);
                    if is_safe_single_command(&inc.command) {
                        b = b.action_row(vec![
                            CardButton::command("err_c_retry", "重新尝试指令", &inc.command)
                                .enter(true)
                                .outline(),
                            CardButton::command("err_c_help", "帮助菜单", "/help")
                                .enter(true)
                                .secondary(),
                        ]);
                    }
                    b.footnote("所有敏感凭据已自动脱敏 · 仅管理员可见").build()
                } else {
                    CardSpec::builder("已尊重选择，未上报本次报错")
                        .tone(CardTone::Neutral)
                        .eyebrow("报错上报 · 已取消")
                        .badge("未上报")
                        .summary_quote("已取消上报并清理本次详细诊断信息，您可以随时重试该指令。")
                        .code_field("工单编号", &inc.incident_id)
                        .build()
                }
            }
            Ok(ConsentUpdateOutcome::NotOwner) => consent_notice_card(
                "无法代他人确认上报",
                "非本人",
                "仅触发该次报错的用户本人可决定是否上报诊断信息。",
            ),
            Ok(ConsentUpdateOutcome::AlreadyDecided(prev)) => {
                let status_zh = match prev {
                    ErrorConsentStatus::Reported => "已上报给管理员",
                    ErrorConsentStatus::Declined => "已取消上报",
                    ErrorConsentStatus::Pending => "待确认",
                };
                CardSpec::builder("该工单已完成确认")
                    .tone(CardTone::Info)
                    .eyebrow("报错上报")
                    .badge(status_zh)
                    .summary_quote(format!(
                        "工单 `{}` 当前状态为「{status_zh}」，无需重复操作。",
                        existing.incident_id
                    ))
                    .build()
            }
            Ok(ConsentUpdateOutcome::NotFound) | Err(_) => consent_notice_card(
                "无法更新上报状态",
                "失败",
                "该工单不存在或状态更新失败，请稍后重试。",
            ),
        }
    }

    /// 管理员处理完成后，选择性向原同意上报的用户发送修复完成通知卡片（原子防重）。
    pub async fn notify_reporter_resolved(
        state: &HostState,
        bot_id: &str,
        incident: &ErrorIncident,
        resolution_note: Option<&str>,
    ) -> NotifyReporterOutcome {
        if incident.bot_id != bot_id
            || incident.consent_status != ErrorConsentStatus::Reported
            || incident.resolution_status != ErrorResolutionStatus::Resolved
        {
            return NotifyReporterOutcome::NotConsented;
        }
        // 严禁把个人修复通知广播至公共群聊或频道：群聊上报定向私聊 `C2c`，频道若无私聊目标则拒发。
        let actor_clean = incident.actor_openid.trim();
        let target = match incident.source_target() {
            Some(t @ (MessageTarget::C2c { .. } | MessageTarget::DirectMessage { .. })) => t,
            Some(MessageTarget::Group { .. }) | None if !actor_clean.is_empty() => {
                MessageTarget::c2c(actor_clean)
            }
            _ => return NotifyReporterOutcome::MissingTarget,
        };
        if incident.notified_user {
            return NotifyReporterOutcome::AlreadyNotified;
        }
        if incident.notify_unconfirmed {
            return NotifyReporterOutcome::DeliveryUnconfirmed;
        }

        // 原子预留本次唯一通知尝试令牌（>=2）；若此前存在未确认尝试则绝不盲目重发。
        let attempt_token = match state
            .error_collector
            .reserve_notify(bot_id, &incident.incident_id)
            .await
        {
            Ok(ReserveNotifyOutcome::Reserved(tok)) => tok,
            Ok(ReserveNotifyOutcome::AlreadyNotified) => {
                return NotifyReporterOutcome::AlreadyNotified;
            }
            Ok(ReserveNotifyOutcome::DeliveryUnconfirmed) => {
                return NotifyReporterOutcome::DeliveryUnconfirmed;
            }
            Ok(ReserveNotifyOutcome::NotEligible) => return NotifyReporterOutcome::NotConsented,
            Err(err) => {
                tracing::warn!(
                    incident_id = %incident.incident_id,
                    error = %redact_diagnostic_text(&err.to_string(), 240),
                    "failed to atomically reserve incident notify"
                );
                return NotifyReporterOutcome::SendFailed;
            }
        };

        let note_clean = resolution_note
            .map(|s| redact_diagnostic_text(s, 180))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "管理员已完成问题排查与修复，欢迎重新尝试使用。".to_owned());

        let mut builder = CardSpec::builder("您上报的问题已修复完成")
            .tone(CardTone::Success)
            .eyebrow("星布运维 · 问题修复通知")
            .badge("已修复")
            .summary_quote(note_clean)
            .code_field("工单编号", &incident.incident_id)
            .code_field("涉及指令", &incident.command);
        if is_safe_single_command(&incident.command) {
            builder = builder.action_row(vec![
                CardButton::command("err_fix_retry", "立即重试指令", &incident.command)
                    .enter(true)
                    .primary(),
                CardButton::command("err_fix_help", "帮助菜单", "/help")
                    .enter(true)
                    .secondary(),
            ]);
        }
        let card = builder
            .footnote("感谢您协助定位问题 · 本通知由管理员修复后发送")
            .build();

        let send_res = state
            .sender
            .send(
                "__host__",
                &QqSendParams {
                    bot_id: bot_id.to_owned(),
                    target,
                    body: MessageBody::Card(card),
                    render_mode: RenderMode::Auto,
                    reply_to_msg_id: None,
                    reply_to_event_id: None,
                    proactive: true,
                    // 普通用户无法执行管理员 `/inbox`，配额耗尽时不入队列而是回滚通知标志并显式提示可重试。
                    enqueue_on_quota_exceeded: false,
                    idempotency_key: Some(format!("err-resolved:{}", incident.incident_id)),
                },
            )
            .await;

        match send_res {
            Ok(_) => {
                // 仅当本次尝试令牌成功落盘提交为 `1` 时返回 `Delivered`，否则明确标记为 `DeliveryUnconfirmed`。
                match state
                    .error_collector
                    .confirm_notified(&incident.incident_id, attempt_token)
                    .await
                {
                    Ok(true) => NotifyReporterOutcome::Delivered,
                    Ok(false) => {
                        tracing::error!(
                            bot_id,
                            incident_id = %incident.incident_id,
                            "delivered resolved notification but confirm_notified affected 0 rows"
                        );
                        NotifyReporterOutcome::DeliveryUnconfirmed
                    }
                    Err(err) => {
                        tracing::error!(
                            bot_id,
                            incident_id = %incident.incident_id,
                            error = %redact_diagnostic_text(&err.to_string(), 240),
                            "delivered resolved notification but failed to commit notified_user=1"
                        );
                        NotifyReporterOutcome::DeliveryUnconfirmed
                    }
                }
            }
            Err(err) if is_delivery_uncertain(&err) => {
                // 超时/连接中断/响应解码异常或幂等冲突：上游可能已送达，保留 `notified_user>=2` 冻结自动重发。
                tracing::warn!(
                    bot_id,
                    incident_id = %incident.incident_id,
                    error = %redact_diagnostic_text(&err.to_string(), 240),
                    "resolved notification delivery status is uncertain; freezing automatic retry"
                );
                NotifyReporterOutcome::DeliveryUnconfirmed
            }
            Err(err) => {
                let is_quota = matches!(err, CoreError::QuotaExceeded { .. })
                    || matches!(err, CoreError::QqApi(ref e) if e.is_quota_exceeded());
                let safe_err = redact_diagnostic_text(&err.to_string(), 240);
                match state
                    .error_collector
                    .reset_notify_attempt(&incident.incident_id, attempt_token)
                    .await
                {
                    Ok(true) => {
                        tracing::warn!(
                            bot_id,
                            incident_id = %incident.incident_id,
                            error = %safe_err,
                            "failed to deliver resolved notification; rolled back attempt reservation"
                        );
                        if is_quota {
                            NotifyReporterOutcome::QuotaExceeded
                        } else {
                            NotifyReporterOutcome::SendFailed
                        }
                    }
                    rb => {
                        tracing::error!(
                            bot_id,
                            incident_id = %incident.incident_id,
                            error = %safe_err,
                            rollback = ?rb,
                            "failed to deliver resolved notification AND rollback attempt failed"
                        );
                        NotifyReporterOutcome::SendFailedRollbackError
                    }
                }
            }
        }
    }
}

async fn deliver_error_card(
    state: &HostState,
    bot_id: &str,
    target: MessageTarget,
    card: CardSpec,
    reply_msg_id: Option<String>,
    reply_event_id: Option<String>,
    allow_proactive_fallback: bool,
) -> bool {
    let has_passive = reply_msg_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || reply_event_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let attempts = if has_passive && allow_proactive_fallback {
        &[false, true][..]
    } else if has_passive {
        &[false][..]
    } else if allow_proactive_fallback {
        &[true][..]
    } else {
        return false;
    };
    for &proactive in attempts {
        let params = QqSendParams {
            bot_id: bot_id.to_owned(),
            target: target.clone(),
            body: MessageBody::Card(card.clone()),
            render_mode: RenderMode::Auto,
            reply_to_msg_id: (!proactive).then(|| reply_msg_id.clone()).flatten(),
            reply_to_event_id: (!proactive).then(|| reply_event_id.clone()).flatten(),
            proactive,
            enqueue_on_quota_exceeded: false,
            idempotency_key: None,
        };
        if matches!(state.sender.send("__host__", &params).await, Ok(ref res) if !res.queued_to_inbox)
        {
            return true;
        }
    }
    false
}
