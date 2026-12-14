//! 宿主内置封禁管理（`/ban`、`/bans`）与超级管理员手动解禁/解封（`/unban`、`/解封`、`/解禁`、`/解ban`）。

use bot_core::{AccessPolicyRuleRecord, AccessScope, BanRecord, DisableActionMode};
use bot_rpc_schema::PermissionLevel;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use qq_official_types::{CardButton, CardSpec, CardTone, MessageTarget, truncate_chars};
use serde_json::json;

use crate::access_policy::{
    build_level_denied_card, canonicalize_command, extract_group_or_channel_id,
    validate_user_policy_dominance,
};
use crate::builtin_access::{
    BuiltinCmdOutput, denied_reason_card, error_card, record_qq_audit, usage_card,
};
use crate::state::HostState;

/// 限时封禁最大时长（10 年，防溢出）。
const MAX_BAN_SECS: u64 = 3_650 * 86_400;

/// 解析封禁时长（支持 `10m`/`1h`/`1d`/`300s`/`永久`/`permanent`/`0` 等）。
///
/// - 返回 `None`：非时长词（调用方可将其作为模式或原因继续解析）。
/// - 返回 `Some(None)`：永久封禁。
/// - 返回 `Some(Some(secs))`：限时封禁秒数（`1..=MAX_BAN_SECS`）。
#[must_use]
pub fn parse_ban_duration(raw: &str) -> Option<Option<u64>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "permanent" | "perm" | "forever" | "永久" | "永远" | "0"
    ) {
        return Some(None);
    }

    let (num_str, unit_secs) = if let Some(n) = lower.strip_suffix("小时") {
        (n, 3_600u64)
    } else if let Some(n) = lower.strip_suffix("分钟") {
        (n, 60u64)
    } else if let Some(n) = lower.strip_suffix('秒') {
        (n, 1u64)
    } else if let Some(n) = lower.strip_suffix('分') {
        (n, 60u64)
    } else if let Some(n) = lower.strip_suffix('天') {
        (n, 86_400u64)
    } else if let Some(n) = lower.strip_suffix('s') {
        (n, 1u64)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = lower.strip_suffix('h') {
        (n, 3_600u64)
    } else if let Some(n) = lower.strip_suffix('d') {
        (n, 86_400u64)
    } else {
        return None;
    };

    let amount = num_str.trim().parse::<u64>().ok()?;
    if amount == 0 {
        return Some(None);
    }
    let secs = amount.saturating_mul(unit_secs).min(MAX_BAN_SECS);
    Some(Some(secs.max(1)))
}

/// 处理 `/ban <user|group> <ID|here> [时长] [ignore|deny] [原因]`（`Admin` 级，含等级支配保护）。
pub async fn handle_ban_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: &MessageTarget,
    args: &str,
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::Admin {
        return BuiltinCmdOutput::warning(build_level_denied_card("/ban", PermissionLevel::Admin));
    }
    let tokens: Vec<&str> = args.split_whitespace().collect();
    let (Some(scope_raw), Some(id_raw)) = (tokens.first().copied(), tokens.get(1).copied()) else {
        return BuiltinCmdOutput::warning(usage_card(
            "/ban <user|group> <ID|here> [10m|1h|1d|永久] [ignore|deny] [原因]",
        ));
    };
    let Some(scope) = AccessScope::from_str_loose(scope_raw) else {
        return BuiltinCmdOutput::warning(usage_card("封禁类型仅支持 user(用户) 或 group(群聊)"));
    };
    if !matches!(scope, AccessScope::User | AccessScope::Group) {
        return BuiltinCmdOutput::warning(usage_card("封禁类型仅支持 user(用户) 或 group(群聊)"));
    }

    let scope_id = if scope == AccessScope::Group
        && matches!(
            id_raw.to_ascii_lowercase().as_str(),
            "here" | "当前群" | "本群"
        ) {
        let Some(gid) = extract_group_or_channel_id(Some(target)) else {
            return BuiltinCmdOutput::warning(usage_card("私聊中无法使用 here，请显式填写群 ID"));
        };
        gid.to_owned()
    } else {
        id_raw.trim().to_owned()
    };

    if scope == AccessScope::User {
        let target_static = state.config.rbac.static_level(bot_id, &scope_id);
        let target_effective = state.resolve_permission_level(bot_id, &scope_id).await;
        if let Err(msg) = validate_user_policy_dominance(
            actor,
            actor_level,
            &scope_id,
            target_static,
            target_effective,
        ) {
            return BuiltinCmdOutput::warning(denied_reason_card(msg));
        }
    }

    let mut idx = 2usize;
    let mut duration_secs: Option<u64> = None;
    if let Some(tok) = tokens.get(idx).copied()
        && let Some(parsed_dur) = parse_ban_duration(tok)
    {
        duration_secs = parsed_dur;
        idx += 1;
    }

    let mut mode = DisableActionMode::Ignore;
    if let Some(tok) = tokens.get(idx).copied()
        && let Some(m) = DisableActionMode::from_str_loose(tok)
        && m != DisableActionMode::Allow
    {
        mode = m;
        idx += 1;
    }

    let reason = tokens[idx..].join(" ").trim().to_owned();
    let now = Utc::now();
    let expires_at = duration_secs.map(|s| {
        (now + Duration::seconds(i64::try_from(s).unwrap_or(300)))
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    });

    let record = BanRecord {
        bot_id: bot_id.to_owned(),
        scope_type: scope,
        scope_id: scope_id.clone(),
        mode,
        reason: reason.clone(),
        banned_by: actor.to_owned(),
        expires_at: expires_at.clone(),
        updated_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    match state.store.upsert_ban(record).await {
        Ok(saved) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.ban.upsert",
                &format!("{}:{}", saved.scope_type.as_str(), saved.scope_id),
                "ok",
                json!({
                    "mode": saved.mode.as_str(),
                    "expires_at": saved.expires_at,
                    "reason": saved.reason,
                }),
            )
            .await;

            let dur_label = duration_secs.map_or_else(|| "永久".to_owned(), format_secs_zh);
            let mut row = Vec::new();
            if actor_level == PermissionLevel::SuperAdmin {
                let cb = format!(
                    "host:unban:{}:{}",
                    saved.scope_type.as_str(),
                    saved.scope_id
                );
                row.push(CardButton::callback("ban_undo", "一键解封", cb).primary());
                row.push(CardButton::callback(
                    "ban_list_btn",
                    "封禁列表",
                    "host:ban:list",
                ));
            } else {
                row.push(
                    CardButton::callback("ban_list_btn", "封禁列表", "host:ban:list").primary(),
                );
            }

            let mut b = CardSpec::builder("已写入封禁记录")
                .tone(CardTone::Warning)
                .badge(saved.mode.display_zh())
                .code_field(
                    "封禁对象",
                    format!("{} · {}", saved.scope_type.display_zh(), saved.scope_id),
                )
                .code_field("封禁时长", dur_label)
                .code_field("拦截模式", saved.mode.display_zh());
            if !saved.reason.is_empty() {
                b = b.code_field("封禁原因", saved.reason);
            }
            BuiltinCmdOutput::ok(
                b.action_row(row)
                    .footnote("超级管理员可通过 /unban 一键解封")
                    .build(),
            )
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("写入封禁记录失败：{err}"))),
    }
}

/// 处理 `/bans`（别名 `/封禁列表`，`Admin` 级）。
pub async fn handle_bans_cmd(
    state: &HostState,
    bot_id: &str,
    actor_level: PermissionLevel,
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::Admin {
        return BuiltinCmdOutput::warning(build_level_denied_card("/bans", PermissionLevel::Admin));
    }
    build_bans_list_output(state, bot_id, actor_level).await
}

/// 构造当前活跃封禁与静态黑名单列表卡片（供 `/bans` 与 `host:ban:list` 按钮复用）。
pub async fn build_bans_list_output(
    state: &HostState,
    bot_id: &str,
    actor_level: PermissionLevel,
) -> BuiltinCmdOutput {
    let now = Utc::now();
    let active_bans = match state.store.list_active_bans(bot_id, now).await {
        Ok(list) => list,
        Err(err) => {
            return BuiltinCmdOutput::error(error_card(&format!("读取封禁列表失败：{err}")));
        }
    };
    let db_rules = state
        .store
        .list_access_rules(bot_id)
        .await
        .unwrap_or_default();

    let cfg = &state.config.access_control;
    let mut lines = Vec::new();
    let mut quick_unban_targets: Vec<(AccessScope, String)> = Vec::new();

    for b in active_bans.iter().take(20) {
        let exp_txt = format_expiry_zh(b.expires_at.as_deref(), now);
        let source_tag = if b.banned_by == "rate_limiter" {
            "自动短封"
        } else {
            "手动封禁"
        };
        let reason_suffix = if b.reason.is_empty() {
            String::new()
        } else {
            format!(" · {}", b.reason)
        };
        lines.push(format!(
            "[{source_tag}·{}] {}（{} · {}）{reason_suffix}",
            b.scope_type.display_zh(),
            b.scope_id,
            exp_txt,
            b.mode.display_zh()
        ));
        if quick_unban_targets.len() < 3 {
            quick_unban_targets.push((b.scope_type, b.scope_id.clone()));
        }
    }

    for u in &cfg.disabled_users {
        let uid = u.trim();
        let overridden = db_rules.iter().any(|r| {
            r.scope_type == AccessScope::User
                && r.scope_id.trim() == uid
                && r.command.trim() == "*"
                && r.mode == DisableActionMode::Allow
        });
        if overridden {
            lines.push(format!("[静态黑名单·用户] {uid}（已被超管覆写放行）"));
        } else {
            lines.push(format!(
                "[静态黑名单·用户] {uid}（{}）",
                cfg.disabled_command_mode.display_zh()
            ));
            if quick_unban_targets.len() < 3
                && !quick_unban_targets
                    .iter()
                    .any(|(s, id)| *s == AccessScope::User && id == uid)
            {
                quick_unban_targets.push((AccessScope::User, uid.to_owned()));
            }
        }
    }

    for g in &cfg.disabled_groups {
        let gid = g.trim();
        let overridden = db_rules.iter().any(|r| {
            r.scope_type == AccessScope::Group
                && r.scope_id.trim() == gid
                && r.command.trim() == "*"
                && r.mode == DisableActionMode::Allow
        });
        if overridden {
            lines.push(format!("[静态黑名单·群聊] {gid}（已被超管覆写放行）"));
        } else {
            lines.push(format!(
                "[静态黑名单·群聊] {gid}（{}）",
                cfg.disabled_command_mode.display_zh()
            ));
            if quick_unban_targets.len() < 3
                && !quick_unban_targets
                    .iter()
                    .any(|(s, id)| *s == AccessScope::Group && id == gid)
            {
                quick_unban_targets.push((AccessScope::Group, gid.to_owned()));
            }
        }
    }

    let body = if lines.is_empty() {
        "当前没有生效中的用户/群聊封禁记录或静态黑名单。".to_owned()
    } else {
        lines.join("\n")
    };

    let mut builder = CardSpec::builder("封禁与黑名单列表")
        .tone(CardTone::Info)
        .badge(format!(
            "动态 {} · 静态 {}",
            active_bans.len(),
            cfg.disabled_users.len() + cfg.disabled_groups.len()
        ))
        .body(body);

    if actor_level == PermissionLevel::SuperAdmin && !quick_unban_targets.is_empty() {
        let unban_row: Vec<CardButton> = quick_unban_targets
            .iter()
            .enumerate()
            .map(|(idx, (sc, id))| {
                let short = truncate_chars(id, 10);
                let label = truncate_chars(&format!("解封 {short}"), 16);
                let cb = format!("host:unban:{}:{id}", sc.as_str());
                CardButton::callback(format!("bans_unban_{idx}"), label, cb)
            })
            .collect();
        builder = builder.action_row(unban_row);
    }

    let mut ctrl_row =
        vec![CardButton::callback("bans_refresh", "刷新列表", "host:ban:list").primary()];
    if actor_level == PermissionLevel::SuperAdmin {
        ctrl_row.push(CardButton::command("bans_unban_tpl", "手动解封", "/unban ").enter(false));
    }
    builder = builder
        .action_row(ctrl_row)
        .footnote("解封/解禁仅限超级管理员（/unban <指令或用户/群ID>）");
    BuiltinCmdOutput::ok(builder.build())
}

/// 处理 `/unban`（别名 `/解封`、`/解禁`、`/解ban` —— **严格 `SuperAdmin` 专属**）。
pub async fn handle_unban_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: &MessageTarget,
    args: &str,
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::SuperAdmin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/unban",
            PermissionLevel::SuperAdmin,
        ));
    }
    let tokens: Vec<&str> = args.split_whitespace().collect();
    let Some(first) = tokens.first().copied() else {
        return BuiltinCmdOutput::warning(usage_card(
            "/unban </指令名> 或 /unban [user|group] <用户ID|群ID|here>",
        ));
    };

    // 1. 目标以 `/` 开头：一键指令解禁（支持覆写静态 bot.toml 禁用）
    if first.starts_with('/') {
        return execute_unban_command(state, bot_id, actor, first).await;
    }

    // 2. 显式指定 user/group 或省略类型自动匹配
    let (scope_opt, raw_id) = match (AccessScope::from_str_loose(first), tokens.get(1).copied()) {
        (Some(sc @ (AccessScope::User | AccessScope::Group)), Some(id)) => (Some(sc), id),
        _ => (None, first),
    };

    let target_id = if matches!(
        raw_id.to_ascii_lowercase().as_str(),
        "here" | "当前群" | "本群"
    ) {
        let Some(gid) = extract_group_or_channel_id(Some(target)) else {
            return BuiltinCmdOutput::warning(usage_card("私聊中无法使用 here，请显式填写群 ID"));
        };
        gid.to_owned()
    } else {
        raw_id.trim().to_owned()
    };

    execute_unban_target(state, bot_id, actor, scope_opt, &target_id).await
}

/// 超级管理员一键解禁全局指令（删除 DB 禁用规则；若命中静态禁用则自动写入 `mode=allow` 覆写放行）。
pub async fn execute_unban_command(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    raw_cmd: &str,
) -> BuiltinCmdOutput {
    let canonical = canonicalize_command(state, bot_id, raw_cmd);
    if canonical.is_empty() || canonical == "*" {
        return BuiltinCmdOutput::warning(usage_card("/unban </指令名>"));
    }

    let deleted_db = match state
        .store
        .delete_access_rule(bot_id, AccessScope::Global, "", &canonical)
        .await
    {
        Ok(flag) => flag,
        Err(err) => {
            return BuiltinCmdOutput::error(error_card(&format!("删除动态禁用规则失败：{err}")));
        }
    };

    let static_disabled = is_command_statically_disabled(state, bot_id, &canonical);
    let mut wrote_override = false;
    if static_disabled {
        let override_rule = AccessPolicyRuleRecord {
            bot_id: bot_id.to_owned(),
            scope_type: AccessScope::Global,
            scope_id: String::new(),
            command: canonical.clone(),
            mode: DisableActionMode::Allow,
            reason: Some("超管手动解禁覆写静态禁用".to_owned()),
            updated_by: actor.to_owned(),
            updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        };
        if let Err(err) = state.store.upsert_access_rule(override_rule).await {
            return BuiltinCmdOutput::error(error_card(&format!(
                "写入静态覆写放行规则失败：{err}"
            )));
        }
        wrote_override = true;
    }

    record_qq_audit(
        state,
        bot_id,
        actor,
        "qq.unban.command",
        &canonical,
        "ok",
        json!({
            "deleted_db": deleted_db,
            "wrote_allow_override": wrote_override,
        }),
    )
    .await;

    let (title, badge, summary) = if wrote_override {
        (
            "已覆写静态禁用并即时放行",
            "覆写放行",
            format!("指令 {canonical} 已写入数据库放行覆写规则，即时生效并在 /help 中恢复展示。"),
        )
    } else if deleted_db {
        (
            "已恢复全局指令",
            "已解禁",
            format!("已清除指令 {canonical} 的动态全局禁用规则，即时恢复可用。"),
        )
    } else {
        (
            "该指令当前未被全局禁用",
            "无变更",
            format!("静态配置与动态规则中均未禁用指令 {canonical}。"),
        )
    };

    let mut row =
        vec![CardButton::callback("unban_cmd_list", "禁用规则", "host:cmd:list").primary()];
    if !bot_core::is_protected_admin_command(&canonical) {
        let dis_label = truncate_chars(&format!("重新禁用 {canonical}"), 16);
        row.push(CardButton::callback(
            "unban_cmd_redisable",
            dis_label,
            format!("host:cmd:disable:{canonical}"),
        ));
    }

    let card = CardSpec::builder(title)
        .tone(if wrote_override || deleted_db {
            CardTone::Success
        } else {
            CardTone::Neutral
        })
        .badge(badge)
        .summary_quote(summary)
        .code_field("规范指令", canonical)
        .action_row(row)
        .footnote("已写入审计日志并同步生效于 /help")
        .build();
    BuiltinCmdOutput::ok(card)
}

/// 超级管理员一键解封用户或群聊（清封禁表、清禁用规则、必要时写 `allow` 覆写静态黑名单并清零限流桶）。
pub async fn execute_unban_target(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    scope_opt: Option<AccessScope>,
    target_id: &str,
) -> BuiltinCmdOutput {
    let tid = target_id.trim();
    if tid.is_empty() {
        return BuiltinCmdOutput::warning(usage_card("/unban [user|group] <用户ID|群ID>"));
    }
    let scopes: Vec<AccessScope> = match scope_opt {
        Some(sc @ (AccessScope::User | AccessScope::Group)) => vec![sc],
        _ => vec![AccessScope::User, AccessScope::Group],
    };

    let mut actions = Vec::new();
    let db_rules = state
        .store
        .list_access_rules(bot_id)
        .await
        .unwrap_or_default();

    for sc in &scopes {
        if state
            .store
            .delete_ban(bot_id, *sc, tid)
            .await
            .unwrap_or(false)
        {
            actions.push(format!("清除{}封禁记录", sc.display_zh()));
        }
        // 清理该目标下所有非 Allow 的动态禁用规则（含 `*` 与单指令规则）
        let mut removed_rules = 0usize;
        for r in db_rules.iter().filter(|r| {
            r.scope_type == *sc && r.scope_id.trim() == tid && r.mode != DisableActionMode::Allow
        }) {
            if state
                .store
                .delete_access_rule(bot_id, *sc, tid, &r.command)
                .await
                .unwrap_or(false)
            {
                removed_rules += 1;
            }
        }
        if removed_rules > 0 {
            actions.push(format!(
                "清除 {removed_rules} 条{}禁用规则",
                sc.display_zh()
            ));
        }

        // 若命中静态黑名单或静态通配规则，写入 DB `mode=allow` 覆写放行
        if is_target_statically_blocked(state, *sc, tid) {
            let override_rule = AccessPolicyRuleRecord {
                bot_id: bot_id.to_owned(),
                scope_type: *sc,
                scope_id: tid.to_owned(),
                command: "*".to_owned(),
                mode: DisableActionMode::Allow,
                reason: Some("超管手动解封覆写静态黑名单".to_owned()),
                updated_by: actor.to_owned(),
                updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            };
            if let Err(err) = state.store.upsert_access_rule(override_rule).await {
                return BuiltinCmdOutput::error(error_card(&format!(
                    "写入静态黑名单覆写放行失败：{err}"
                )));
            }
            actions.push(format!("覆写静态{}黑名单并放行", sc.display_zh()));
        }
    }

    let cleared_rl = state.rate_limiter.reset_target(bot_id, tid);
    if cleared_rl > 0 {
        actions.push(format!("清空 {cleared_rl} 项限流冷却桶"));
    }

    record_qq_audit(
        state,
        bot_id,
        actor,
        "qq.unban.target",
        tid,
        "ok",
        json!({
            "scope": scope_opt.map(|s| s.as_str()),
            "actions": actions,
        }),
    )
    .await;

    let summary = if actions.is_empty() {
        format!("目标 {tid} 当前无活跃封禁记录或待清理冷却。")
    } else {
        format!("已完成：{}。", actions.join("、"))
    };
    let card = CardSpec::builder(if actions.is_empty() {
        "目标当前未被封禁"
    } else {
        "已完成手动解封"
    })
    .tone(if actions.is_empty() {
        CardTone::Neutral
    } else {
        CardTone::Success
    })
    .badge(if actions.is_empty() {
        "无变更"
    } else {
        "已解封"
    })
    .summary_quote(summary)
    .code_field("目标 ID", tid)
    .action_row(vec![
        CardButton::callback("unban_to_bans", "封禁列表", "host:ban:list").primary(),
        CardButton::callback("unban_to_rl", "速率限制", "host:rl:list"),
    ])
    .footnote("已写入审计日志并立即生效")
    .build();
    BuiltinCmdOutput::ok(card)
}

/// 判断指定规范指令是否在静态 `bot.toml` 中被全局禁用。
#[must_use]
pub fn is_command_statically_disabled(
    state: &HostState,
    bot_id: &str,
    canonical_cmd: &str,
) -> bool {
    let cfg = &state.config.access_control;
    if cfg
        .disabled_commands
        .iter()
        .any(|c| canonicalize_command(state, bot_id, c) == canonical_cmd)
    {
        return true;
    }
    cfg.rules.iter().any(|r| {
        r.scope == AccessScope::Global
            && (r.command.trim() == "*"
                || canonicalize_command(state, bot_id, &r.command) == canonical_cmd)
    })
}

fn is_target_statically_blocked(state: &HostState, scope: AccessScope, target_id: &str) -> bool {
    let cfg = &state.config.access_control;
    let in_list = match scope {
        AccessScope::User => cfg.disabled_users.iter().any(|u| u.trim() == target_id),
        AccessScope::Group => cfg.disabled_groups.iter().any(|g| g.trim() == target_id),
        AccessScope::Global => false,
    };
    if in_list {
        return true;
    }
    cfg.rules
        .iter()
        .any(|r| r.scope == scope && r.target.trim() == target_id)
}

fn format_secs_zh(secs: u64) -> String {
    if secs >= 86_400 && secs % 86_400 == 0 {
        format!("{} 天", secs / 86_400)
    } else if secs >= 3_600 && secs % 3_600 == 0 {
        format!("{} 小时", secs / 3_600)
    } else if secs >= 60 && secs % 60 == 0 {
        format!("{} 分钟", secs / 60)
    } else {
        format!("{secs} 秒")
    }
}

fn format_expiry_zh(expires_at: Option<&str>, now: DateTime<Utc>) -> String {
    let Some(raw) = expires_at.map(str::trim).filter(|s| !s.is_empty()) else {
        return "永久".to_owned();
    };
    match DateTime::parse_from_rfc3339(raw) {
        Ok(dt) => {
            let rem = dt
                .with_timezone(&Utc)
                .signed_duration_since(now)
                .num_seconds();
            if rem <= 0 {
                "已过期".to_owned()
            } else {
                format!("余 {}", format_secs_zh(u64::try_from(rem).unwrap_or(1)))
            }
        }
        Err(_) => "永久".to_owned(),
    }
}
