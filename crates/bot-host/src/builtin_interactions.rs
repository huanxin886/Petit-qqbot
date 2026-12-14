//! 宿主内置 `host:` 互动按钮回调路由器。
//!
//! 安全不变量：
//! - 严禁信任客户端按钮可见性，所有回调均在服务端基于权威 `actor_level` 强制校验；
//! - 校验 `button_data` 长度与字符合法性（`<= 256` 字节、禁止 ASCII 控制字符）；
//! - 越权点击回执 [`InteractionAckCode::NoPermission`]（`code = 4`）并写入 `audit_logs`；
//! - 合法点击回执 [`InteractionAckCode::Success`]（`code = 0`）并被动回复更新后的 Markdown 卡片。

use bot_core::{AccessScope, DisableActionMode, METRIC_SKIPPED};
use bot_rpc_schema::{
    EventEnvelope, MessageBody, PermissionLevel, QqInteractionAckParams, QqSendParams,
};
use chrono::Utc;
use qq_official_types::{
    CardSpec, InteractionAckCode, MessageTarget, QqEvent, RenderMode, truncate_chars,
};
use serde_json::json;

use crate::access_policy::{
    AccessDecision, evaluate_access_policy_checked, extract_group_or_channel_id,
};

use crate::builtin_access::{handle_perm_list, handle_perm_me, record_qq_audit};
use crate::builtin_bans::{build_bans_list_output, execute_unban_command, execute_unban_target};
use crate::builtin_cmd_policy::{build_cmd_list_output, execute_cmd_global_disable};
use crate::builtin_cmds::build_status_card;
use crate::builtin_errors::{
    build_error_detail_card, build_errors_list_card, execute_error_ignore,
    execute_error_notify_only, execute_error_resolve,
};
use crate::builtin_help::build_help_card_for_actor;
use crate::builtin_ratelimit::{build_ratelimit_list_output, execute_ratelimit_reset};
use crate::builtin_settings::{
    build_settings_card, cycle_group_setting_card, toggle_global_setting_card,
};
use crate::builtin_stats::handle_stats_cmd;
use crate::builtin_verify::{build_ping_card_with_probe, probe_qq_ping};
use crate::error_handler::ErrorHandler;
use crate::state::HostState;

/// `host:` 按钮 `button_data` 最大字节长度。
const MAX_HOST_CALLBACK_BYTES: usize = 256;

/// 判断回调数据是否归属宿主内置 `host:` 互动路由。
#[must_use]
pub fn is_host_interaction_data(data: &str) -> bool {
    data.trim().starts_with("host:")
}

/// 判断回调是否属于超级管理员保命运维操作（在被封禁群聊中也允许超管触发解封/管理按钮）。
#[must_use]
pub fn is_super_lifeline_interaction(data: &str) -> bool {
    let d = data.trim();
    d.starts_with("host:unban:")
        || d.starts_with("host:cmd:")
        || d.starts_with("host:perm:")
        || d.starts_with("host:rl:")
        || d.starts_with("host:cfg:")
}

/// 提取 `InteractionCreate` 事件中的原始 `button_data`（不截断控制字符，便于后续严格校验）。
#[must_use]
pub fn extract_interaction_button_data(envelope: &EventEnvelope) -> Option<&str> {
    match &envelope.event {
        QqEvent::InteractionCreate(ev) => ev.button_data().filter(|s| !s.is_empty()),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostAction<'a> {
    Ping,
    Status,
    Help(&'a str),
    PermMe,
    PermList,
    CmdList,
    BanList,
    RlList,
    Stats(&'a str),
    UnbanCmd(&'a str),
    UnbanUser(&'a str),
    UnbanGroup(&'a str),
    CmdDisable(&'a str),
    RlReset(&'a str),
    CfgShow,
    CfgGlobalToggle { is_no_at: bool },
    CfgGroupCycle { is_no_at: bool },
    ErrConsent(&'a str),
    ErrDecline(&'a str),
    ErrList(&'a str),
    ErrDetail(&'a str),
    ErrResolve(&'a str),
    ErrResolveNotify(&'a str),
    ErrNotify(&'a str),
    ErrIgnore(&'a str),
    ContentGuard {
        op: &'a str,
        value: Option<bool>,
        group_id: Option<&'a str>,
    },
}

impl HostAction<'_> {
    const fn required_level(&self) -> PermissionLevel {
        match self {
            Self::Ping
            | Self::Status
            | Self::Help(_)
            | Self::PermMe
            | Self::ErrConsent(_)
            | Self::ErrDecline(_) => PermissionLevel::User,
            Self::PermList
            | Self::CmdList
            | Self::BanList
            | Self::RlList
            | Self::Stats(_)
            | Self::CfgShow
            | Self::ErrList(_)
            | Self::ErrDetail(_)
            | Self::ErrResolve(_)
            | Self::ErrResolveNotify(_)
            | Self::ErrNotify(_)
            | Self::ErrIgnore(_)
            | Self::ContentGuard { .. } => PermissionLevel::Admin,
            Self::UnbanCmd(_)
            | Self::UnbanUser(_)
            | Self::UnbanGroup(_)
            | Self::CmdDisable(_)
            | Self::RlReset(_)
            | Self::CfgGlobalToggle { .. }
            | Self::CfgGroupCycle { .. } => PermissionLevel::SuperAdmin,
        }
    }

    const fn is_error_admin_action(&self) -> bool {
        matches!(
            self,
            Self::ErrList(_)
                | Self::ErrDetail(_)
                | Self::ErrResolve(_)
                | Self::ErrResolveNotify(_)
                | Self::ErrNotify(_)
                | Self::ErrIgnore(_)
        )
    }

    const fn audit_action(&self) -> &'static str {
        match self {
            Self::Ping => "qq.interaction.ping",
            Self::Status => "qq.interaction.status",
            Self::Help(_) => "qq.interaction.help",
            Self::PermMe => "qq.interaction.perm_me",
            Self::PermList => "qq.interaction.perm_list",
            Self::CmdList => "qq.interaction.cmd_list",
            Self::BanList => "qq.interaction.ban_list",
            Self::RlList => "qq.interaction.rl_list",
            Self::Stats(_) => "qq.interaction.stats",
            Self::UnbanCmd(_) => "qq.interaction.unban_cmd",
            Self::UnbanUser(_) => "qq.interaction.unban_user",
            Self::UnbanGroup(_) => "qq.interaction.unban_group",
            Self::CmdDisable(_) => "qq.interaction.cmd_disable",
            Self::RlReset(_) => "qq.interaction.rl_reset",
            Self::CfgShow => "qq.interaction.cfg_show",
            Self::CfgGlobalToggle { .. } => "qq.interaction.cfg_global_toggle",
            Self::CfgGroupCycle { .. } => "qq.interaction.cfg_group_cycle",
            Self::ErrConsent(_) => "qq.interaction.err_consent",
            Self::ErrDecline(_) => "qq.interaction.err_decline",
            Self::ErrList(_) => "qq.interaction.err_list",
            Self::ErrDetail(_) => "qq.interaction.err_detail",
            Self::ErrResolve(_) => "qq.interaction.err_resolve",
            Self::ErrResolveNotify(_) => "qq.interaction.err_resolve_notify",
            Self::ErrNotify(_) => "qq.interaction.err_notify",
            Self::ErrIgnore(_) => "qq.interaction.err_ignore",
            Self::ContentGuard { .. } => "qq.interaction.content_guard",
        }
    }
}

fn parse_host_action(raw: &str) -> Option<HostAction<'_>> {
    if raw.len() > MAX_HOST_CALLBACK_BYTES || raw.chars().any(char::is_control) {
        return None;
    }
    let rest = raw.strip_prefix("host:")?;
    match rest {
        "ping" => Some(HostAction::Ping),
        "status" => Some(HostAction::Status),
        "help" => Some(HostAction::Help("")),
        "perm:me" => Some(HostAction::PermMe),
        "perm:list" => Some(HostAction::PermList),
        "cmd:list" => Some(HostAction::CmdList),
        "ban:list" => Some(HostAction::BanList),
        "rl:list" => Some(HostAction::RlList),
        "cfg:show" => Some(HostAction::CfgShow),
        "cfg:global:no_at:toggle" => Some(HostAction::CfgGlobalToggle { is_no_at: true }),
        "cfg:global:bare:toggle" => Some(HostAction::CfgGlobalToggle { is_no_at: false }),
        "cfg:group:no_at:cycle" => Some(HostAction::CfgGroupCycle { is_no_at: true }),
        "cfg:group:bare:cycle" => Some(HostAction::CfgGroupCycle { is_no_at: false }),
        _ => {
            if let Some(module) = rest.strip_prefix("help:") {
                let m = module.trim();
                return (!m.is_empty() && !m.contains(char::is_whitespace))
                    .then_some(HostAction::Help(m));
            }
            if let Some(period) = rest.strip_prefix("stats:") {
                return matches!(period, "today" | "yesterday" | "7d" | "30d")
                    .then_some(HostAction::Stats(period));
            }
            if let Some(cmd) = rest.strip_prefix("unban:cmd:") {
                let c = cmd.trim();
                return (!c.is_empty() && !c.contains(char::is_whitespace))
                    .then_some(HostAction::UnbanCmd(c));
            }
            if let Some(uid) = rest.strip_prefix("unban:user:") {
                let u = uid.trim();
                return (!u.is_empty() && !u.contains(char::is_whitespace))
                    .then_some(HostAction::UnbanUser(u));
            }
            if let Some(gid) = rest.strip_prefix("unban:group:") {
                let g = gid.trim();
                return (!g.is_empty() && !g.contains(char::is_whitespace))
                    .then_some(HostAction::UnbanGroup(g));
            }
            if let Some(cmd) = rest.strip_prefix("cmd:disable:") {
                let c = cmd.trim();
                return (!c.is_empty() && !c.contains(char::is_whitespace))
                    .then_some(HostAction::CmdDisable(c));
            }
            if let Some(target) = rest.strip_prefix("rl:reset:") {
                let t = target.trim();
                return (!t.is_empty() && !t.contains(char::is_whitespace))
                    .then_some(HostAction::RlReset(t));
            }
            if let Some(id) = rest.strip_prefix("err:consent:") {
                let v = id.trim();
                return is_valid_incident_token(v).then_some(HostAction::ErrConsent(v));
            }
            if let Some(id) = rest.strip_prefix("err:decline:") {
                let v = id.trim();
                return is_valid_incident_token(v).then_some(HostAction::ErrDecline(v));
            }
            if let Some(flt) = rest.strip_prefix("err:list:") {
                return matches!(flt, "open" | "resolved" | "ignored" | "all")
                    .then_some(HostAction::ErrList(flt));
            }
            if let Some(id) = rest.strip_prefix("err:detail:") {
                let v = id.trim();
                return is_valid_incident_token(v).then_some(HostAction::ErrDetail(v));
            }
            if let Some(id) = rest.strip_prefix("err:resolve_notify:") {
                let v = id.trim();
                return is_valid_incident_token(v).then_some(HostAction::ErrResolveNotify(v));
            }
            if let Some(id) = rest.strip_prefix("err:resolve:") {
                let v = id.trim();
                return is_valid_incident_token(v).then_some(HostAction::ErrResolve(v));
            }
            if let Some(id) = rest.strip_prefix("err:notify:") {
                let v = id.trim();
                return is_valid_incident_token(v).then_some(HostAction::ErrNotify(v));
            }
            if let Some(id) = rest.strip_prefix("err:ignore:") {
                let v = id.trim();
                return is_valid_incident_token(v).then_some(HostAction::ErrIgnore(v));
            }
            if let Some(cg) = rest.strip_prefix("cg:") {
                let parts: Vec<&str> = cg.split(':').collect();
                match parts.as_slice() {
                    ["view"] => {
                        return Some(HostAction::ContentGuard {
                            op: "view",
                            value: None,
                            group_id: None,
                        });
                    }
                    ["view", gid] if crate::content_guard::storage::is_valid_group_id(gid) => {
                        return Some(HostAction::ContentGuard {
                            op: "view",
                            value: None,
                            group_id: Some(gid),
                        });
                    }
                    ["whitelist"] => {
                        return Some(HostAction::ContentGuard {
                            op: "whitelist",
                            value: None,
                            group_id: None,
                        });
                    }
                    ["whitelist", gid]
                        if crate::content_guard::storage::is_valid_group_id(gid) =>
                    {
                        return Some(HostAction::ContentGuard {
                            op: "whitelist",
                            value: None,
                            group_id: Some(gid),
                        });
                    }
                    [op, val]
                        if matches!(
                            *op,
                            "set_group" | "set_cards" | "set_docs" | "set_notify"
                        ) && matches!(*val, "on" | "off") =>
                    {
                        return Some(HostAction::ContentGuard {
                            op,
                            value: Some(*val == "on"),
                            group_id: None,
                        });
                    }
                    [op, val, gid]
                        if matches!(
                            *op,
                            "set_group" | "set_cards" | "set_docs" | "set_notify"
                        ) && matches!(*val, "on" | "off")
                            && crate::content_guard::storage::is_valid_group_id(gid) =>
                    {
                        return Some(HostAction::ContentGuard {
                            op,
                            value: Some(*val == "on"),
                            group_id: Some(gid),
                        });
                    }
                    _ => return None,
                }
            }
            None
        }
    }
}

/// 尝试处理 `host:` 宿主内置互动按钮回调；若事件匹配 `host:` 前缀则消费并返回 `true`。
pub async fn try_handle_host_interaction(
    state: &HostState,
    envelope: &EventEnvelope,
    actor: &str,
    actor_level: PermissionLevel,
) -> bool {
    let QqEvent::InteractionCreate(ev) = &envelope.event else {
        return false;
    };
    let Some(raw_data) = ev.button_data() else {
        return false;
    };
    if !raw_data.trim_start().starts_with("host:") {
        return false;
    }

    let bot_id = envelope.bot_id.as_str();
    let interaction_id = envelope
        .interaction_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| (!ev.id.trim().is_empty()).then_some(ev.id.trim()));

    let Some(action) = parse_host_action(raw_data) else {
        ack_interaction(state, bot_id, interaction_id, InteractionAckCode::Failed).await;
        let _ = state
            .store
            .increment_metric(bot_id, METRIC_SKIPPED, 1)
            .await;
        let safe_target = sanitize_audit_target(raw_data);
        record_qq_audit(
            state,
            bot_id,
            actor,
            "qq.interaction.invalid",
            &safe_target,
            "rejected",
            json!({ "actor_level": actor_level.as_str(), "raw_len": raw_data.len() }),
        )
        .await;
        return true;
    };

    let required = action.required_level();
    if actor_level < required {
        ack_interaction(
            state,
            bot_id,
            interaction_id,
            InteractionAckCode::NoPermission,
        )
        .await;
        let _ = state
            .store
            .increment_metric(bot_id, METRIC_SKIPPED, 1)
            .await;
        let safe_target = sanitize_audit_target(raw_data);
        record_qq_audit(
            state,
            bot_id,
            actor,
            "qq.interaction.denied",
            &safe_target,
            "denied",
            json!({
                "actor_level": actor_level.as_str(),
                "required_level": required.as_str(),
            }),
        )
        .await;
        tracing::info!(
            bot_id,
            actor,
            button_data = %safe_target,
            actor_level = actor_level.as_str(),
            required = required.as_str(),
            "host interaction denied by RBAC"
        );
        return true;
    }

    if action.is_error_admin_action() {
        let decision = match evaluate_access_policy_checked(
            state,
            bot_id,
            actor,
            actor_level,
            extract_group_or_channel_id(envelope.source_target.as_ref()),
            "/errors",
        )
        .await
        {
            Ok(d) => d,
            Err(err) => {
                // 策略读取异常时按 fail-closed 立即拒绝处置，严禁放行可能已被禁用的管理入口。
                ack_interaction(state, bot_id, interaction_id, InteractionAckCode::Failed).await;
                tracing::warn!(
                    bot_id,
                    error = %bot_core::redact_diagnostic_text(&err.to_string(), 240),
                    "access policy read failed; denying error admin interaction (fail-closed)"
                );
                return true;
            }
        };
        if let AccessDecision::Blocked {
            scope,
            mode,
            reason,
            source,
        } = decision
        {
            ack_interaction(
                state,
                bot_id,
                interaction_id,
                InteractionAckCode::NoPermission,
            )
            .await;
            let _ = state
                .store
                .increment_metric(bot_id, METRIC_SKIPPED, 1)
                .await;
            let safe_target = sanitize_audit_target(raw_data);
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.interaction.blocked_by_policy",
                &safe_target,
                "blocked",
                json!({
                    "command": "/errors",
                    "scope": scope.as_str(),
                    "mode": mode.as_str(),
                    "source": source,
                    "reason": reason,
                }),
            )
            .await;
            return true;
        }
    }

    if let HostAction::ContentGuard { group_id, .. } = action {
        if !state.config.content_guard.enabled {
            ack_interaction(state, bot_id, interaction_id, InteractionAckCode::Failed).await;
            let _ = state
                .store
                .increment_metric(bot_id, METRIC_SKIPPED, 1)
                .await;
            let safe_target = sanitize_audit_target(raw_data);
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.interaction.disabled",
                &safe_target,
                "rejected",
                json!({ "module": "content_guard" }),
            )
            .await;
            return true;
        }
        // 严防跨群伪造回调载荷：携带 `group_id` 时必须与当前会话群完全一致。
        if let Some(payload_gid) = group_id {
            let source_gid = extract_group_or_channel_id(envelope.source_target.as_ref());
            if source_gid != Some(payload_gid) {
                ack_interaction(
                    state,
                    bot_id,
                    interaction_id,
                    InteractionAckCode::NoPermission,
                )
                .await;
                let _ = state
                    .store
                    .increment_metric(bot_id, METRIC_SKIPPED, 1)
                    .await;
                let safe_target = sanitize_audit_target(raw_data);
                record_qq_audit(
                    state,
                    bot_id,
                    actor,
                    "qq.interaction.cross_group_denied",
                    &safe_target,
                    "denied",
                    json!({
                        "payload_group_id": payload_gid,
                        "source_group_id": source_gid,
                    }),
                )
                .await;
                return true;
            }
        }
    }

    ack_interaction(state, bot_id, interaction_id, InteractionAckCode::Success).await;

    let card = execute_host_action(state, envelope, actor, actor_level, &action).await;

    if required.is_admin() {
        record_qq_audit(
            state,
            bot_id,
            actor,
            action.audit_action(),
            raw_data,
            "ok",
            json!({ "actor_level": actor_level.as_str() }),
        )
        .await;
    }

    if let Some(target) = envelope.source_target.clone() {
        let _ = state
            .sender
            .send(
                "__host__",
                &QqSendParams {
                    bot_id: envelope.bot_id.clone(),
                    target,
                    body: MessageBody::Card(card),
                    render_mode: RenderMode::Auto,
                    reply_to_msg_id: envelope.msg_id.clone(),
                    reply_to_event_id: Some(envelope.event_id.clone()),
                    proactive: false,
                    enqueue_on_quota_exceeded: false,
                    idempotency_key: None,
                },
            )
            .await;
    }
    true
}

async fn execute_host_action(
    state: &HostState,
    envelope: &EventEnvelope,
    actor: &str,
    actor_level: PermissionLevel,
    action: &HostAction<'_>,
) -> CardSpec {
    let bot_id = envelope.bot_id.as_str();
    match *action {
        HostAction::Ping => {
            let handled_at = Utc::now();
            let probe = probe_qq_ping(state, bot_id).await;
            let mut env_with_role = envelope.clone();
            env_with_role.actor_level = actor_level;
            env_with_role.actor_is_admin = actor_level.is_admin();
            build_ping_card_with_probe(&env_with_role, handled_at, Some(&probe))
        }
        HostAction::Status => build_status_card(state, bot_id, actor_level.is_admin()).await,
        HostAction::Help(module) => {
            build_help_card_for_actor(
                state,
                bot_id,
                actor,
                actor_level,
                envelope.source_target.as_ref(),
                module,
            )
            .await
        }
        HostAction::PermMe => handle_perm_me(state, bot_id, actor, actor_level).await.card,
        HostAction::PermList => handle_perm_list(state, bot_id).await.card,
        HostAction::CmdList => build_cmd_list_output(state, bot_id, actor_level).await.card,
        HostAction::BanList => {
            build_bans_list_output(state, bot_id, actor_level)
                .await
                .card
        }
        HostAction::RlList => {
            build_ratelimit_list_output(state, bot_id, actor_level)
                .await
                .card
        }
        HostAction::Stats(period) => {
            handle_stats_cmd(state, bot_id, actor_level, period)
                .await
                .card
        }
        HostAction::UnbanCmd(cmd) => execute_unban_command(state, bot_id, actor, cmd).await.card,
        HostAction::UnbanUser(uid) => {
            execute_unban_target(state, bot_id, actor, Some(AccessScope::User), uid)
                .await
                .card
        }
        HostAction::UnbanGroup(gid) => {
            execute_unban_target(state, bot_id, actor, Some(AccessScope::Group), gid)
                .await
                .card
        }
        HostAction::CmdDisable(cmd) => {
            execute_cmd_global_disable(
                state,
                bot_id,
                actor,
                cmd,
                DisableActionMode::Ignore,
                Some("超管快捷按钮禁用".to_owned()),
            )
            .await
            .card
        }
        HostAction::RlReset(target) => execute_ratelimit_reset(state, bot_id, actor, target).await,
        HostAction::CfgShow => {
            build_settings_card(state, bot_id, actor_level, envelope.source_target.as_ref()).await
        }
        HostAction::CfgGlobalToggle { is_no_at } => {
            toggle_global_setting_card(
                state,
                bot_id,
                actor,
                actor_level,
                envelope.source_target.as_ref(),
                is_no_at,
            )
            .await
        }
        HostAction::CfgGroupCycle { is_no_at } => {
            cycle_group_setting_card(
                state,
                bot_id,
                actor,
                actor_level,
                envelope.source_target.as_ref(),
                is_no_at,
            )
            .await
        }
        HostAction::ErrConsent(id) => {
            ErrorHandler::handle_user_consent(state, bot_id, id, actor, true).await
        }
        HostAction::ErrDecline(id) => {
            ErrorHandler::handle_user_consent(state, bot_id, id, actor, false).await
        }
        HostAction::ErrList(flt) => {
            let is_private = matches!(
                envelope.source_target,
                Some(MessageTarget::C2c { .. } | MessageTarget::DirectMessage { .. })
            );
            build_errors_list_card(state, bot_id, actor_level, is_private, flt).await
        }
        HostAction::ErrDetail(id) => {
            let is_private = matches!(
                envelope.source_target,
                Some(MessageTarget::C2c { .. } | MessageTarget::DirectMessage { .. })
            );
            build_error_detail_card(state, bot_id, actor_level, is_private, id).await
        }
        HostAction::ErrResolve(id) => {
            let is_private = matches!(
                envelope.source_target,
                Some(MessageTarget::C2c { .. } | MessageTarget::DirectMessage { .. })
            );
            execute_error_resolve(state, bot_id, actor, is_private, id, None, false)
                .await
                .card
        }
        HostAction::ErrResolveNotify(id) => {
            let is_private = matches!(
                envelope.source_target,
                Some(MessageTarget::C2c { .. } | MessageTarget::DirectMessage { .. })
            );
            execute_error_resolve(state, bot_id, actor, is_private, id, None, true)
                .await
                .card
        }
        HostAction::ErrNotify(id) => {
            let is_private = matches!(
                envelope.source_target,
                Some(MessageTarget::C2c { .. } | MessageTarget::DirectMessage { .. })
            );
            execute_error_notify_only(state, bot_id, actor, is_private, id)
                .await
                .card
        }
        HostAction::ContentGuard {
            op,
            value,
            group_id,
        } => {
            crate::content_guard::ui::handle_interaction_action(
                state,
                bot_id,
                actor,
                envelope.source_target.as_ref(),
                op,
                value,
                group_id,
            )
            .await
        }
        HostAction::ErrIgnore(id) => {
            execute_error_ignore(state, bot_id, actor, id, None)
                .await
                .card
        }
    }
}

fn is_valid_incident_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 40
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn sanitize_audit_target(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_chars(cleaned.trim(), 128)
}

async fn ack_interaction(
    state: &HostState,
    bot_id: &str,
    interaction_id: Option<&str>,
    code: InteractionAckCode,
) {
    let Some(id) = interaction_id else {
        return;
    };
    if let Err(err) = state
        .sender
        .ack_interaction(&QqInteractionAckParams {
            bot_id: bot_id.to_owned(),
            interaction_id: id.to_owned(),
            code,
        })
        .await
    {
        tracing::debug!(
            bot_id,
            interaction_id = id,
            code = code.as_u8(),
            error = %err,
            "host interaction ack failed"
        );
    }
}
