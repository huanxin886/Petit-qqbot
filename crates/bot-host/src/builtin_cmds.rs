//! 宿主内置管理与基础指令（全部使用大厂克制风 `CardBuilder` 渲染并通过被动回复发出）。
//!
//! 覆盖：`/help`、`/status`、`/plugin list|start|stop|reload|info`、`/quota`、`/inbox`、
//! 以及当 Sidecar `github` 插件未注册时自动启用的 `/github`（`/gh`）`bind|confirm|status|unbind` 兜底。

use bot_core::{METRIC_SKIPPED, beijing_today_str, proactive_period_key, with_active_command_ctx};
use bot_identity_github::{GithubIdentityError, user_short_code_scope};
use bot_rpc_schema::{EventEnvelope, MessageBody, PermissionLevel, QqSendParams};
use chrono::Utc;
use qq_official_types::{CardButton, CardSpec, CardTone, MessageTarget, RenderMode};

use crate::access_policy::{
    build_level_denied_card, canonicalize_command, enforce_command_access_policy,
    extract_prefixed_command,
};
use crate::builtin_access::{BuiltinCmdOutput, handle_cmd_policy_cmd, handle_perm_cmd};
use crate::builtin_bans::{handle_ban_cmd, handle_bans_cmd, handle_unban_cmd};
use crate::builtin_errors::{handle_errors_cmd, handle_user_report_consent_cmd};
use crate::builtin_help::{build_help_card_for_actor, is_github_entry};
use crate::builtin_ratelimit::handle_ratelimit_cmd;
use crate::builtin_settings::handle_settings_cmd;
use crate::builtin_stats::handle_stats_cmd;
pub use crate::builtin_verify::build_status_card;
use crate::builtin_verify::{
    build_ping_card_with_probe, probe_qq_ping, try_handle_builtin_verify_subcmd,
};
use crate::content_guard::ui::handle_content_guard_cmd;
use crate::join_gate::handle_join_gate_cmd;
use crate::rate_limit::enforce_command_rate_limit;
use crate::release_push::command::{handle_release_push_cmd, is_release_push_command_token};
use crate::state::HostState;

/// 尝试将入站文本事件作为宿主内置指令处理；命中返回 `true`（终止后续 Sidecar 主路由）。
pub async fn try_handle_builtin(state: &HostState, envelope: &EventEnvelope) -> bool {
    try_handle_builtin_checked(state, envelope, false).await
}

/// 内部入口：`policy_already_checked = true` 时跳过重复访问控制检查（供 `dispatcher` 调用）。
pub(crate) async fn try_handle_builtin_checked(
    state: &HostState,
    envelope: &EventEnvelope,
    policy_already_checked: bool,
) -> bool {
    let Some(raw_text) = envelope.text_content.as_deref() else {
        return false;
    };
    let Some(target) = envelope.source_target.clone() else {
        return false;
    };
    let Some((cmd_lower, args)) =
        extract_prefixed_command(raw_text, &state.config.routing.command_prefixes)
    else {
        return false;
    };

    if !is_builtin_command_token_for_state(state, cmd_lower.as_str()) {
        return false;
    }

    let actor = envelope
        .actor_openid
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    // 始终基于宿主 RBAC 权威解析四级权限（即使调用方绕过 `dispatcher` 直接调用 `try_handle_builtin`）。
    let actor_level = state
        .resolve_permission_level(&envelope.bot_id, actor)
        .await;
    let is_admin = actor_level.is_admin();
    let canonical_cmd = canonicalize_command(state, &envelope.bot_id, &cmd_lower);
    let today = beijing_today_str();

    if !policy_already_checked
        && enforce_command_access_policy(state, envelope, actor, actor_level, &canonical_cmd).await
    {
        return true;
    }

    // `/gh` / `/github` 统一宿主前置权限门禁：同时保护在线 Sidecar 插件与宿主内置兜底。
    if matches!(cmd_lower.as_str(), "github" | "gh") {
        // 未加载 GitHub 插件且对应宿主模块未启用时静默忽略，不弹任何提示。
        if !has_sidecar_github_command(state, &envelope.bot_id)
            && !builtin_github_sub_available(state, args)
        {
            record_builtin_skipped(state, &envelope.bot_id).await;
            return true;
        }
        if !is_admin && !is_public_github_subcommand(args, actor) {
            record_builtin_skipped(state, &envelope.bot_id).await;
            let _ = state.store.try_record_command_stat(
                &envelope.bot_id,
                &today,
                &canonical_cmd,
                0,
                0,
                1,
                1,
            );
            send_builtin_reply(
                state,
                envelope,
                target,
                &canonical_cmd,
                github_admin_denied_card(),
            )
            .await;
            return true;
        }
        if has_sidecar_github_command(state, &envelope.bot_id) {
            return false;
        }
    }

    // 入群验证依赖只读 GitHub 校验模块，未启用时静默忽略。
    if matches!(cmd_lower.as_str(), "join-gate" | "入群验证" | "进群验证")
        && !state.github_verify.is_enabled()
    {
        record_builtin_skipped(state, &envelope.bot_id).await;
        return true;
    }

    // 顶层需要管理员权限的内置指令统一拦截并记录 `skipped += 1`。
    if matches!(
        cmd_lower.as_str(),
        "plugin"
            | "plugins"
            | "quota"
            | "inbox"
            | "cmd"
            | "禁用"
            | "disable"
            | "stats"
            | "统计"
            | "cmd-stats"
            | "ban"
            | "封禁"
            | "bans"
            | "封禁列表"
            | "ratelimit"
            | "限流"
            | "rl"
            | "settings"
            | "设置"
            | "config"
            | "errors"
            | "err"
            | "bugs"
            | "报错"
            | "join-gate"
            | "入群验证"
            | "进群验证"
            | "外链守卫"
            | "防广告"
            | "反广告"
            | "adguard"
            | "guard"
    ) && !is_admin
    {
        record_builtin_skipped(state, &envelope.bot_id).await;
        let _ = state.store.try_record_command_stat(
            &envelope.bot_id,
            &today,
            &canonical_cmd,
            0,
            0,
            0,
            1,
        );
        let card = build_level_denied_card(&canonical_cmd, PermissionLevel::Admin);
        send_builtin_reply(state, envelope, target, &canonical_cmd, card).await;
        return true;
    }

    // 顶层仅超级管理员可用的解禁/解封保命指令与发版推送严格门禁。
    if matches!(
        cmd_lower.as_str(),
        "unban" | "解封" | "解禁" | "解ban" | "发版推送" | "releasepush"
    ) && actor_level < PermissionLevel::SuperAdmin
    {
        record_builtin_skipped(state, &envelope.bot_id).await;
        let _ = state.store.try_record_command_stat(
            &envelope.bot_id,
            &today,
            &canonical_cmd,
            0,
            0,
            0,
            1,
        );
        let card = build_level_denied_card(&canonical_cmd, PermissionLevel::SuperAdmin);
        send_builtin_reply(state, envelope, target, &canonical_cmd, card).await;
        return true;
    }

    // 紧接访问控制与权限校验之后执行命令滑动窗口速率限制（超管保命指令恒豁免）。
    if enforce_command_rate_limit(state, envelope, actor, actor_level, &canonical_cmd).await {
        return true;
    }

    // 放行执行内置指令前：记录当日 `calls += 1`。
    let _ =
        state
            .store
            .try_record_command_stat(&envelope.bot_id, &today, &canonical_cmd, 1, 0, 0, 0);

    let mut inbox_to_mark: Option<(String, Vec<String>)> = None;
    let out = match cmd_lower.as_str() {
        "help" => BuiltinCmdOutput::ok(
            build_help_card_for_actor(
                state,
                &envelope.bot_id,
                actor,
                actor_level,
                Some(&target),
                args,
            )
            .await,
        ),
        "ping" => {
            // 先记录宿主处理时刻，避免外部 `get_me()` 网络 RTT 混入“处理耗时”。
            let handled_at = Utc::now();
            let probe = probe_qq_ping(state, &envelope.bot_id).await;
            let mut env_with_role = envelope.clone();
            env_with_role.actor_level = actor_level;
            env_with_role.actor_is_admin = is_admin;
            BuiltinCmdOutput::ok(build_ping_card_with_probe(
                &env_with_role,
                handled_at,
                Some(&probe),
            ))
        }
        "status" => {
            BuiltinCmdOutput::ok(build_status_card(state, &envelope.bot_id, is_admin).await)
        }
        "perm" | "权限" | "role" => {
            handle_perm_cmd(state, &envelope.bot_id, actor, actor_level, args).await
        }
        "cmd" | "禁用" | "disable" => {
            handle_cmd_policy_cmd(state, &envelope.bot_id, actor, actor_level, &target, args).await
        }
        "ban" | "封禁" => {
            handle_ban_cmd(state, &envelope.bot_id, actor, actor_level, &target, args).await
        }
        "bans" | "封禁列表" => handle_bans_cmd(state, &envelope.bot_id, actor_level).await,
        "unban" | "解封" | "解禁" | "解ban" => {
            handle_unban_cmd(state, &envelope.bot_id, actor, actor_level, &target, args).await
        }
        "ratelimit" | "限流" | "rl" => {
            handle_ratelimit_cmd(state, &envelope.bot_id, actor, actor_level, args).await
        }
        "settings" | "设置" | "config" => {
            handle_settings_cmd(state, &envelope.bot_id, actor, actor_level, &target, args).await
        }
        "errors" | "err" | "bugs" | "报错" => {
            let is_private = matches!(
                target,
                MessageTarget::C2c { .. } | MessageTarget::DirectMessage { .. }
            );
            handle_errors_cmd(
                state,
                &envelope.bot_id,
                actor,
                actor_level,
                is_private,
                args,
            )
            .await
        }
        "report" | "上报" => {
            handle_user_report_consent_cmd(state, &envelope.bot_id, actor, args).await
        }
        "stats" | "统计" | "cmd-stats" => {
            handle_stats_cmd(state, &envelope.bot_id, actor_level, args).await
        }
        "plugin" | "plugins" => {
            BuiltinCmdOutput::ok(handle_plugin_cmd(state, &envelope.bot_id, actor, args).await)
        }
        "quota" => {
            BuiltinCmdOutput::ok(handle_quota_cmd(state, &envelope.bot_id, actor, &target).await)
        }
        "inbox" => {
            let (card, pending) = handle_inbox_cmd(state, &envelope.bot_id, &target).await;
            inbox_to_mark = pending;
            BuiltinCmdOutput::ok(card)
        }
        "github" | "gh" => BuiltinCmdOutput::ok(
            handle_builtin_github_cmd(state, &envelope.bot_id, actor, actor_level, &target, args)
                .await,
        ),
        "join-gate" | "入群验证" | "进群验证" => {
            handle_join_gate_cmd(state, &envelope.bot_id, actor, actor_level, &target, args).await
        }
        "外链守卫" | "防广告" | "反广告" | "adguard" | "guard" => {
            handle_content_guard_cmd(state, &envelope.bot_id, actor, actor_level, &target, args)
                .await
        }
        "发版推送" | "releasepush" => {
            handle_release_push_cmd(state, &envelope.bot_id, actor_level, &target, args).await
        }
        _ => return false,
    };

    if out.is_error || out.is_warning {
        let _ = state.store.try_record_command_stat(
            &envelope.bot_id,
            &today,
            &canonical_cmd,
            0,
            i64::from(out.is_error),
            i64::from(out.is_warning),
            0,
        );
    }

    let delivered = send_builtin_reply(state, envelope, target, &canonical_cmd, out.card).await;
    if delivered {
        // `/inbox` 仅在 QQ 回复发信成功后才写入 `drained_at`，防止发信失败导致通知丢失。
        if let Some((target_json, ids)) = inbox_to_mark {
            if let Err(err) = state
                .store
                .mark_pending_notifications_drained(
                    &envelope.bot_id,
                    &target_json,
                    &ids,
                    Utc::now().timestamp(),
                )
                .await
            {
                let safe_err = bot_core::redact_diagnostic_text(&err.to_string(), 240);
                tracing::warn!(
                    bot_id = %envelope.bot_id,
                    error = %safe_err,
                    "failed to mark delivered inbox notifications as drained"
                );
            }
        }
    }
    true
}

pub(crate) fn is_content_guard_command_token(cmd_lower: &str) -> bool {
    matches!(
        cmd_lower,
        "外链守卫" | "防广告" | "反广告" | "adguard" | "guard"
    )
}

/// 按当前宿主启用状态判断是否为宿主内置指令（内容守卫未启用时彻底让出指令名，绝不抢占插件）。
pub(crate) fn is_builtin_command_token_for_state(state: &HostState, cmd_lower: &str) -> bool {
    if is_content_guard_command_token(cmd_lower) {
        return state.config.content_guard.enabled;
    }
    if is_release_push_command_token(cmd_lower) {
        return state.config.release_push.enabled;
    }
    is_builtin_command_token(cmd_lower)
}

pub(crate) fn is_builtin_command_token(cmd_lower: &str) -> bool {
    matches!(
        cmd_lower,
        "help"
            | "ping"
            | "status"
            | "plugin"
            | "plugins"
            | "quota"
            | "inbox"
            | "perm"
            | "权限"
            | "role"
            | "cmd"
            | "禁用"
            | "disable"
            | "ban"
            | "封禁"
            | "bans"
            | "封禁列表"
            | "unban"
            | "解封"
            | "解禁"
            | "解ban"
            | "ratelimit"
            | "限流"
            | "rl"
            | "settings"
            | "设置"
            | "config"
            | "errors"
            | "err"
            | "bugs"
            | "报错"
            | "report"
            | "上报"
            | "stats"
            | "统计"
            | "cmd-stats"
            | "github"
            | "gh"
            | "join-gate"
            | "入群验证"
            | "进群验证"
    )
}

async fn send_builtin_reply(
    state: &HostState,
    envelope: &EventEnvelope,
    target: MessageTarget,
    canonical_cmd: &str,
    card: CardSpec,
) -> bool {
    let params = QqSendParams {
        bot_id: envelope.bot_id.clone(),
        target,
        body: MessageBody::Card(card),
        render_mode: RenderMode::Auto,
        reply_to_msg_id: envelope.msg_id.clone(),
        reply_to_event_id: Some(envelope.event_id.clone()),
        proactive: false,
        enqueue_on_quota_exceeded: false,
        idempotency_key: None,
    };
    let res = with_active_command_ctx(
        envelope.bot_id.clone(),
        canonical_cmd.to_owned(),
        state.sender.send("__host__", &params),
    )
    .await;
    match res {
        Ok(_) => true,
        Err(err) => {
            let safe_err = bot_core::redact_diagnostic_text(&err.to_string(), 240);
            tracing::warn!(
                bot_id = %envelope.bot_id,
                cmd = %canonical_cmd,
                error = %safe_err,
                "failed to send built-in command reply"
            );
            false
        }
    }
}

/// 判断 `/gh`（`/github`）子命令是否允许普通成员调用（默认拒绝未列出的所有写/管理子命令）。
///
/// 公开白名单：
/// - 空参数 / `help` / `-h` / `--help`
/// - `verify` / `verify-confirm` / `vconfirm`
/// - `check`（无参，或精确查询本人 `actor`）
/// - `verify-repo` / `verify-repos` / `vrepo`（无子动作或 `list` / `ls`）
fn is_public_github_subcommand(args: &str, actor: &str) -> bool {
    let mut parts = args.split_whitespace();
    let Some(sub_raw) = parts.next() else {
        return true;
    };
    match sub_raw.to_ascii_lowercase().as_str() {
        "help" | "-h" | "--help" | "verify" | "verify-confirm" | "vconfirm" => true,
        "check" => match parts.next().map(str::trim).filter(|s| !s.is_empty()) {
            None => true,
            Some(target_id) => !actor.is_empty() && target_id == actor,
        },
        "verify-repo" | "verify-repos" | "vrepo" => {
            matches!(
                parts.next().map(str::to_ascii_lowercase).as_deref(),
                None | Some("list" | "ls")
            )
        }
        _ => false,
    }
}

fn has_sidecar_github_command(state: &HostState, bot_id: &str) -> bool {
    state
        .router
        .help_entries(Some(bot_id), None)
        .iter()
        .any(is_github_entry)
}

/// 宿主内置 `/gh` 兜底对该子命令是否可用（绑定类需 `[github]`，校验类需 `[github_verify]`）。
fn builtin_github_sub_available(state: &HostState, args: &str) -> bool {
    let sub = args
        .split_whitespace()
        .next()
        .unwrap_or("help")
        .to_ascii_lowercase();
    let verify_on = state.github_verify.is_enabled();
    let identity_on = state.config.github.enabled;
    match sub.as_str() {
        "verify" | "verify-confirm" | "vconfirm" | "check" | "verify-repo" | "verify-repos"
        | "vrepo" => verify_on,
        "help" | "-h" | "--help" => verify_on || identity_on,
        _ => identity_on,
    }
}

fn plugin_state_zh(state: bot_supervisor::PluginState) -> &'static str {
    match state {
        bot_supervisor::PluginState::Stopped => "已停止",
        bot_supervisor::PluginState::Starting => "启动中",
        bot_supervisor::PluginState::Running => "运行中",
        bot_supervisor::PluginState::Backoff => "退避重启",
        bot_supervisor::PluginState::Stopping => "停止中",
        bot_supervisor::PluginState::Failed => "故障",
    }
}

async fn handle_plugin_cmd(state: &HostState, bot_id: &str, actor: &str, args: &str) -> CardSpec {
    if !state.is_admin(bot_id, actor).await {
        return denied_card("/plugin");
    }
    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("list").to_ascii_lowercase();
    let target_id = parts.next();

    match sub.as_str() {
        "list" => {
            let statuses = state.supervisor.list_statuses();
            if statuses.is_empty() {
                return CardSpec::builder("插件列表")
                    .tone(CardTone::Neutral)
                    .badge("0 个")
                    .summary_quote("plugins 目录下尚未加载已启用的插件配置。")
                    .build();
            }
            let lines: Vec<String> = statuses
                .iter()
                .map(|s| {
                    format!(
                        "{} (v{}) · {} · 重启 {} 次",
                        s.id,
                        s.version,
                        plugin_state_zh(s.state),
                        s.restart_count
                    )
                })
                .collect();
            CardSpec::builder("插件列表")
                .tone(CardTone::Info)
                .badge(format!("{} 个", statuses.len()))
                .body(lines.join("\n"))
                .footnote("用法：/plugin start / stop / reload / info <插件ID>")
                .build()
        }
        "info" => {
            let Some(id) = target_id else {
                return usage_card("/plugin info <插件ID>");
            };
            match state.supervisor.plugin_status(id) {
                Some(s) => CardSpec::builder(format!("插件详情 · {}", s.id))
                    .tone(CardTone::Info)
                    .badge(plugin_state_zh(s.state))
                    .code_field("版本", s.version)
                    .code_field(
                        "进程号",
                        s.pid.map_or_else(|| "无".to_owned(), |p| p.to_string()),
                    )
                    .code_field("重启次数", s.restart_count.to_string())
                    .code_field("连续失败", s.consecutive_failures.to_string())
                    .footnote(s.last_error.unwrap_or_else(|| "暂无异常".to_owned()))
                    .build(),
                None => error_card(&format!("未找到插件 {id}")),
            }
        }
        "start" => {
            let Some(id) = target_id else {
                return usage_card("/plugin start <插件ID>");
            };
            match state.supervisor.start_plugin(id).await {
                Ok(()) => ok_card(&format!("已启动插件 {id}")),
                Err(e) => error_card(&format!("启动 {id} 失败：{e}")),
            }
        }
        "stop" => {
            let Some(id) = target_id else {
                return usage_card("/plugin stop <插件ID>");
            };
            match state.supervisor.stop_plugin(id, "qq_admin_cmd").await {
                Ok(()) => ok_card(&format!("已停止插件 {id}")),
                Err(e) => error_card(&format!("停止 {id} 失败：{e}")),
            }
        }
        "reload" => {
            let Some(id) = target_id else {
                return usage_card("/plugin reload <插件ID>");
            };
            match state.supervisor.reload_plugin(id).await {
                Ok(()) => ok_card(&format!("已重载插件 {id}")),
                Err(e) => error_card(&format!("重载 {id} 失败：{e}")),
            }
        }
        _ => usage_card("/plugin list / info / start / stop / reload <插件ID>"),
    }
}

async fn handle_quota_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    target: &MessageTarget,
) -> CardSpec {
    if !state.is_admin(bot_id, actor).await {
        return denied_card("/quota");
    }
    let now = Utc::now();
    let target_key = target.target_key();
    let period_key = proactive_period_key(target, now);
    let limit = state.config.quota.effective_limit(bot_id, target);
    let used = state
        .store
        .get_quota_used(bot_id, &target_key, &period_key)
        .await
        .unwrap_or(0);
    let rem = limit.saturating_sub(used);
    let tone = if rem == 0 {
        CardTone::Danger
    } else if rem == 1 {
        CardTone::Warning
    } else {
        CardTone::Info
    };

    CardSpec::builder("主动消息配额")
        .tone(tone)
        .badge(format!("{used}/{limit}"))
        .code_field("会话目标", target_key)
        .code_field("统计周期", period_key)
        .code_field("剩余次数", format!("{rem} 次"))
        .footnote("超额主动通知将自动转存 /inbox")
        .build()
}

async fn handle_inbox_cmd(
    state: &HostState,
    bot_id: &str,
    target: &MessageTarget,
) -> (CardSpec, Option<(String, Vec<String>)>) {
    let target_json = serde_json::to_string(target).unwrap_or_default();
    match state
        .store
        .list_pending_notifications(bot_id, &target_json, 5)
        .await
    {
        Ok((items, _)) if items.is_empty() => (
            CardSpec::builder("待读通知")
                .tone(CardTone::Neutral)
                .badge("暂无待读")
                .summary_quote("当前会话没有因配额耗尽而暂存的通知。")
                .build(),
            None,
        ),
        Ok((items, total)) => {
            let shown = u64::try_from(items.len()).unwrap_or(0);
            let remaining = total.saturating_sub(shown);
            let ids: Vec<String> = items.iter().map(|it| it.id.clone()).collect();
            let lines: Vec<String> = items
                .iter()
                .enumerate()
                .map(|(i, it)| format!("{}. [{}] {}", i + 1, it.plugin_id, it.title))
                .collect();
            let card = CardSpec::builder(format!("已取出 {} 条待读通知", items.len()))
                .tone(CardTone::Info)
                .badge(format!("剩余 {remaining} 条"))
                .body(lines.join("\n"))
                .footnote(if remaining > 0 {
                    "再次发送 /inbox 可继续读取剩余通知"
                } else {
                    "已全部读取完毕"
                })
                .build();
            (card, Some((target_json, ids)))
        }
        Err(err) => (error_card(&format!("读取待读通知失败：{err}")), None),
    }
}

async fn handle_builtin_github_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: &MessageTarget,
    args: &str,
) -> CardSpec {
    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("help").to_ascii_lowercase();
    let rest: Vec<&str> = parts.collect();

    if matches!(sub.as_str(), "help" | "-h" | "--help") {
        return build_help_card_for_actor(state, bot_id, actor, actor_level, Some(target), "gh")
            .await;
    }

    // 独立只读校验子命令（`/gh verify | verify-confirm | check | verify-repo`）与主 `[github]` 解耦。
    if let Some(card) =
        try_handle_builtin_verify_subcmd(state, bot_id, actor, target, &sub, rest.clone()).await
    {
        return card;
    }

    if !actor_level.is_admin() {
        return github_admin_denied_card();
    }

    if !state.config.github.enabled {
        return error_card("宿主未启用 GitHub 身份模块（请在配置中设置 github.enabled = true）。");
    }
    let mut parts = rest.into_iter();
    match sub.as_str() {
        "bind" | "login" => {
            let is_group = !matches!(target, MessageTarget::C2c { .. });
            match state
                .github
                .start_bind(bot_id, actor, is_group, &target.target_key())
                .await
            {
                Ok(out) => {
                    let quote = if out.requires_confirm_code {
                        "群聊防抢绑模式：请在浏览器完成授权后，复制 6 位短码并在 QQ 发送 /github confirm <短码>。"
                    } else {
                        "私聊直绑模式：请在 5 分钟内打开链接完成 GitHub OAuth 授权。"
                    };
                    CardSpec::builder("连接 GitHub 账号")
                        .tone(CardTone::Info)
                        .eyebrow("GitHub 授权")
                        .badge(if out.requires_confirm_code {
                            "短码确认"
                        } else {
                            "私聊直绑"
                        })
                        .summary_quote(quote)
                        .code_field("有效期", out.expires_at)
                        .action_row(vec![
                            CardButton::link("gh_auth", "前往授权页", out.authorize_url).primary(),
                        ])
                        .footnote("明文 OAuth 令牌仅经 AEAD 加密托管于宿主")
                        .build()
                }
                Err(e) => error_card(&format!("发起绑定失败：{e}")),
            }
        }
        "confirm" => {
            let Some(code) = parts.next() else {
                return usage_card("/github confirm <6位短码>");
            };
            let user_scope = user_short_code_scope(actor);
            match state
                .github
                .confirm_short_code(bot_id, actor, Some(&user_scope), code)
                .await
            {
                Ok(res) => CardSpec::builder(format!("已绑定 @{}", res.github_login))
                    .tone(CardTone::Success)
                    .eyebrow("GitHub 授权")
                    .badge("已绑定")
                    .code_field("GitHub 编号", res.github_user_id.to_string())
                    .footnote("可随时发送 /github unbind 解除关联")
                    .build(),
                Err(GithubIdentityError::InvalidShortCode { remaining_attempts }) => {
                    let hint = remaining_attempts
                        .map(|r| format!("（剩余尝试次数：{r}）"))
                        .unwrap_or_default();
                    error_card(&format!("确认短码无效或已过期{hint}"))
                }
                Err(GithubIdentityError::ShortCodeLocked) => {
                    error_card("连续输错次数超限，当前短码已作废，请重新执行 /github bind。")
                }
                Err(e) => error_card(&format!("确认失败：{e}")),
            }
        }
        "status" | "whoami" => match state.github.binding_status(bot_id, actor).await {
            Ok(st) if st.bound => CardSpec::builder(format!(
                "已绑定 @{}",
                st.github_login.as_deref().unwrap_or("未知")
            ))
            .tone(CardTone::Success)
            .eyebrow("GitHub 授权")
            .badge("已绑定")
            .code_field("权限范围", st.scopes.join(", "))
            .footnote("完整仓库订阅与 PR 交互请启用 github 插件")
            .build(),
            Ok(_) => CardSpec::builder("尚未绑定 GitHub 账号")
                .tone(CardTone::Neutral)
                .eyebrow("GitHub 授权")
                .badge("未绑定")
                .summary_quote("发送 /github bind 获取一次性 OAuth 授权链接。")
                .build(),
            Err(e) => error_card(&format!("查询状态失败：{e}")),
        },
        "unbind" => match state.github.unbind(bot_id, actor).await {
            Ok(res) if res.unbound => ok_card("已解除当前 Bot 下的 GitHub 账号绑定。"),
            Ok(_) => error_card("当前账号尚未绑定 GitHub。"),
            Err(e) => error_card(&format!("解绑失败：{e}")),
        },
        _ => usage_card("/github bind / confirm <6位短码> / status / unbind"),
    }
}

async fn record_builtin_skipped(state: &HostState, bot_id: &str) {
    if let Err(err) = state
        .store
        .increment_metric(bot_id, METRIC_SKIPPED, 1)
        .await
    {
        tracing::debug!(bot_id, error = %err, "failed to record builtin skipped metric");
    }
}

fn denied_card(cmd: &str) -> CardSpec {
    CardSpec::builder("权限不足")
        .tone(CardTone::Danger)
        .badge("仅管理员")
        .summary_quote(format!(
            "指令 {cmd} 仅限已授权管理员使用，发送 /help 查看可用指令。"
        ))
        .build()
}

fn github_admin_denied_card() -> CardSpec {
    CardSpec::builder("权限不足")
        .tone(CardTone::Danger)
        .badge("仅管理员")
        .summary_quote("该指令仅限管理员使用，发送 /gh help 查看可用验证指令。")
        .build()
}

fn usage_card(usage: &str) -> CardSpec {
    CardSpec::builder("参数格式提示")
        .tone(CardTone::Warning)
        .badge("用法")
        .code_field("用法", usage)
        .build()
}

fn ok_card(title: &str) -> CardSpec {
    CardSpec::builder(title)
        .tone(CardTone::Success)
        .badge("完成")
        .build()
}

fn error_card(msg: &str) -> CardSpec {
    CardSpec::builder("操作未完成")
        .tone(CardTone::Danger)
        .badge("错误")
        .summary_quote(msg)
        .build()
}
