//! 宿主内置三维度指令禁用/启用命令（`/cmd`、`/禁用`、`/disable`）。

use bot_core::{
    AccessPolicyRuleRecord, AccessScope, DisableActionMode, is_protected_admin_command,
};
use bot_rpc_schema::PermissionLevel;
use chrono::{SecondsFormat, Utc};
use qq_official_types::{CardButton, CardSpec, CardTone, MessageTarget, truncate_chars};
use serde_json::json;

use crate::access_policy::{
    build_level_denied_card, canonicalize_command, extract_group_or_channel_id,
    validate_user_policy_dominance,
};
use crate::builtin_access::{
    BuiltinCmdOutput, denied_reason_card, error_card, record_qq_audit, usage_card,
};
use crate::builtin_bans::execute_unban_command;
use crate::state::HostState;

/// 处理 `/cmd` 三维度指令禁用/启用内置指令。
pub async fn handle_cmd_policy_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: &MessageTarget,
    args: &str,
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::Admin {
        return BuiltinCmdOutput::warning(build_level_denied_card("/cmd", PermissionLevel::Admin));
    }

    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("list").to_ascii_lowercase();
    let rest: Vec<&str> = parts.collect();

    match sub.as_str() {
        "list" | "ls" | "列表" => build_cmd_list_output(state, bot_id, actor_level).await,
        "disable" | "禁用" => {
            handle_cmd_global_disable(state, bot_id, actor, actor_level, &rest).await
        }
        "enable" | "启用" => {
            handle_cmd_global_enable(state, bot_id, actor, actor_level, &rest).await
        }
        "group-disable" | "gdisable" | "群禁用" => {
            handle_cmd_group_disable(state, bot_id, actor, actor_level, target, &rest).await
        }
        "group-enable" | "genable" | "群启用" => {
            handle_cmd_group_enable(state, bot_id, actor, actor_level, target, &rest).await
        }
        "user-disable" | "udisable" | "用户禁用" => {
            handle_cmd_user_disable(state, bot_id, actor, actor_level, &rest).await
        }
        "user-enable" | "uenable" | "用户启用" => {
            handle_cmd_user_enable(state, bot_id, actor, actor_level, &rest).await
        }
        _ => BuiltinCmdOutput::warning(usage_card(
            "/cmd list | disable/enable <指令> | group-disable/group-enable [here|群ID] <指令|*> | user-disable/user-enable <用户ID> <指令|*>",
        )),
    }
}

/// 构造指令访问控制规则总览卡片（供 `/cmd list` 与 `host:cmd:list` 按钮复用）。
pub async fn build_cmd_list_output(
    state: &HostState,
    bot_id: &str,
    actor_level: PermissionLevel,
) -> BuiltinCmdOutput {
    let cfg = &state.config.access_control;
    let mut lines = Vec::new();
    let mode_zh = cfg.disabled_command_mode.display_zh();

    let db_rules = match state.store.list_access_rules(bot_id).await {
        Ok(list) => list,
        Err(err) => {
            return BuiltinCmdOutput::error(error_card(&format!("读取访问控制规则失败：{err}")));
        }
    };

    let mut disabled_cmds_for_unban: Vec<String> = Vec::new();

    if !cfg.disabled_commands.is_empty() {
        lines.push(format!(
            "[静态·全局指令] {}（{}）",
            cfg.disabled_commands.join(", "),
            mode_zh
        ));
        for raw in &cfg.disabled_commands {
            let can = canonicalize_command(state, bot_id, raw);
            let overridden = db_rules.iter().any(|r| {
                r.scope_type == AccessScope::Global
                    && r.mode == DisableActionMode::Allow
                    && canonicalize_command(state, bot_id, &r.command) == can
            });
            if !overridden
                && !can.is_empty()
                && !disabled_cmds_for_unban.contains(&can)
                && disabled_cmds_for_unban.len() < 3
            {
                disabled_cmds_for_unban.push(can);
            }
        }
    }
    if !cfg.disabled_groups.is_empty() {
        lines.push(format!(
            "[静态·禁用群聊] {}（{}）",
            cfg.disabled_groups.join(", "),
            mode_zh
        ));
    }
    if !cfg.disabled_users.is_empty() {
        lines.push(format!(
            "[静态·禁用用户] {}（{}）",
            cfg.disabled_users.join(", "),
            mode_zh
        ));
    }
    for r in &cfg.rules {
        let scope_txt = format_scope_target(r.scope, &r.target);
        let reason = r
            .reason
            .as_deref()
            .map(|s| format!(" · 原因：{s}"))
            .unwrap_or_default();
        lines.push(format!(
            "[静态·{}] {}（{}）{reason}",
            scope_txt,
            r.command,
            r.mode.display_zh()
        ));
    }

    for r in db_rules.iter().take(25) {
        let scope_txt = format_scope_target(r.scope_type, &r.scope_id);
        let reason = r
            .reason
            .as_deref()
            .map(|s| format!(" · 原因：{s}"))
            .unwrap_or_default();
        lines.push(format!(
            "[动态·{}] {}（{}）{reason}",
            scope_txt,
            r.command,
            r.mode.display_zh()
        ));
        if r.scope_type == AccessScope::Global
            && r.mode != DisableActionMode::Allow
            && r.command != "*"
            && !disabled_cmds_for_unban.contains(&r.command)
            && disabled_cmds_for_unban.len() < 3
        {
            disabled_cmds_for_unban.push(r.command.clone());
        }
    }
    if db_rules.len() > 25 {
        lines.push(format!(
            "... 其余动态规则未完全展开（共 {} 条）",
            db_rules.len()
        ));
    }

    let static_cnt = cfg.disabled_commands.len()
        + cfg.disabled_groups.len()
        + cfg.disabled_users.len()
        + cfg.rules.len();
    let body = if lines.is_empty() {
        "当前未配置任何静态或动态指令禁用规则。".to_owned()
    } else {
        lines.join("\n")
    };

    let mut builder = CardSpec::builder("指令访问控制规则")
        .tone(CardTone::Info)
        .badge(format!("静态 {static_cnt} · 动态 {}", db_rules.len()))
        .body(body);

    if actor_level == PermissionLevel::SuperAdmin && !disabled_cmds_for_unban.is_empty() {
        let unban_row: Vec<CardButton> = disabled_cmds_for_unban
            .iter()
            .enumerate()
            .map(|(idx, cmd)| {
                let label = truncate_chars(&format!("解禁 {cmd}"), 16);
                CardButton::callback(
                    format!("cmd_unban_{idx}"),
                    label,
                    format!("host:unban:cmd:{cmd}"),
                )
            })
            .collect();
        builder = builder.action_row(unban_row);
    }

    let mut ctrl_row =
        vec![CardButton::callback("cmd_refresh", "刷新规则", "host:cmd:list").primary()];
    if actor_level == PermissionLevel::SuperAdmin {
        ctrl_row.push(CardButton::command("cmd_dis_tpl", "禁用指令", "/cmd disable ").enter(false));
    }
    let card = builder
        .action_row(ctrl_row)
        .footnote("全局规则与静态解禁需超管；群聊与用户规则需管理员")
        .build();
    BuiltinCmdOutput::ok(card)
}

/// 超级管理员全局禁用指定指令（供 `/cmd disable` 与 `host:cmd:disable:<cmd>` 按钮复用）。
pub async fn execute_cmd_global_disable(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    raw_cmd: &str,
    mode: DisableActionMode,
    reason: Option<String>,
) -> BuiltinCmdOutput {
    let canonical = canonicalize_command(state, bot_id, raw_cmd);
    if canonical.is_empty() {
        return BuiltinCmdOutput::warning(usage_card("/cmd disable <指令> [ignore|deny] [原因]"));
    }
    if is_protected_admin_command(&canonical) {
        return BuiltinCmdOutput::warning(denied_reason_card(
            "保命管理指令 /cmd、/perm、/unban 与 /settings 禁止全局禁用。",
        ));
    }
    let eff_mode = if mode == DisableActionMode::Allow {
        DisableActionMode::Ignore
    } else {
        mode
    };
    let rule = AccessPolicyRuleRecord {
        bot_id: bot_id.to_owned(),
        scope_type: AccessScope::Global,
        scope_id: String::new(),
        command: canonical.clone(),
        mode: eff_mode,
        reason,
        updated_by: actor.to_owned(),
        updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    match state.store.upsert_access_rule(rule).await {
        Ok(saved) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.cmd.disable",
                &saved.command,
                "ok",
                json!({ "scope": "global", "mode": saved.mode.as_str() }),
            )
            .await;
            let unban_label = truncate_chars(&format!("解禁 {}", saved.command), 16);
            BuiltinCmdOutput::ok(
                CardSpec::builder("已全局禁用指令")
                    .tone(CardTone::Success)
                    .badge(saved.mode.display_zh())
                    .code_field("规范指令", saved.command.clone())
                    .code_field("处理模式", saved.mode.display_zh())
                    .action_row(vec![
                        CardButton::callback(
                            "cmd_undo_dis",
                            unban_label,
                            format!("host:unban:cmd:{}", saved.command),
                        )
                        .primary(),
                        CardButton::callback("cmd_view_list", "禁用规则", "host:cmd:list"),
                    ])
                    .footnote("所有别名将同步受控并在 /help 中自动隐藏")
                    .build(),
            )
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("写入全局禁用规则失败：{err}"))),
    }
}

async fn handle_cmd_global_disable(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    rest: &[&str],
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::SuperAdmin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/cmd disable",
            PermissionLevel::SuperAdmin,
        ));
    }
    let Some(raw_cmd) = rest.first().copied() else {
        return BuiltinCmdOutput::warning(usage_card("/cmd disable <指令> [ignore|deny] [原因]"));
    };
    let (mode, reason) = match parse_mode_and_reason(&rest[1..]) {
        Ok(pair) => pair,
        Err(msg) => return BuiltinCmdOutput::warning(denied_reason_card(msg)),
    };
    execute_cmd_global_disable(state, bot_id, actor, raw_cmd, mode, reason).await
}

async fn handle_cmd_global_enable(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    rest: &[&str],
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::SuperAdmin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/cmd enable",
            PermissionLevel::SuperAdmin,
        ));
    }
    let Some(raw_cmd) = rest.first().copied() else {
        return BuiltinCmdOutput::warning(usage_card("/cmd enable <指令>"));
    };
    execute_unban_command(state, bot_id, actor, raw_cmd).await
}

async fn handle_cmd_group_disable(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: &MessageTarget,
    rest: &[&str],
) -> BuiltinCmdOutput {
    let Some((group_id, raw_cmd, tail)) = parse_group_rule_args(target, rest) else {
        return BuiltinCmdOutput::warning(usage_card(
            "/cmd group-disable [here|群ID] <指令|*> [ignore|deny] [原因]",
        ));
    };
    let canonical = canonicalize_command(state, bot_id, raw_cmd);
    let (mode, reason) = match parse_mode_and_reason(tail) {
        Ok(pair) => pair,
        Err(msg) => return BuiltinCmdOutput::warning(denied_reason_card(msg)),
    };
    if let Err(blocked) = ensure_can_modify_super_allow_override(
        state,
        bot_id,
        AccessScope::Group,
        &group_id,
        &canonical,
        actor_level,
    )
    .await
    {
        return blocked;
    }
    let rule = AccessPolicyRuleRecord {
        bot_id: bot_id.to_owned(),
        scope_type: AccessScope::Group,
        scope_id: group_id.clone(),
        command: canonical.clone(),
        mode,
        reason,
        updated_by: actor.to_owned(),
        updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    match state.store.upsert_access_rule(rule).await {
        Ok(saved) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.cmd.group_disable",
                &format!("{}:{}", saved.scope_id, saved.command),
                "ok",
                json!({ "scope": "group", "mode": saved.mode.as_str() }),
            )
            .await;
            BuiltinCmdOutput::ok(
                CardSpec::builder("已设置群聊禁用规则")
                    .tone(CardTone::Success)
                    .badge(saved.mode.display_zh())
                    .code_field("目标群/频道", saved.scope_id)
                    .code_field("指令范围", saved.command)
                    .code_field("处理模式", saved.mode.display_zh())
                    .build(),
            )
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("写入群聊禁用规则失败：{err}"))),
    }
}

async fn handle_cmd_group_enable(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: &MessageTarget,
    rest: &[&str],
) -> BuiltinCmdOutput {
    let Some((group_id, raw_cmd, _)) = parse_group_rule_args(target, rest) else {
        return BuiltinCmdOutput::warning(usage_card("/cmd group-enable [here|群ID] <指令|*>"));
    };
    let canonical = canonicalize_command(state, bot_id, raw_cmd);
    if let Err(blocked) = ensure_can_modify_super_allow_override(
        state,
        bot_id,
        AccessScope::Group,
        &group_id,
        &canonical,
        actor_level,
    )
    .await
    {
        return blocked;
    }
    match state
        .store
        .delete_access_rule(bot_id, AccessScope::Group, &group_id, &canonical)
        .await
    {
        Ok(deleted) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.cmd.group_enable",
                &format!("{group_id}:{canonical}"),
                if deleted { "ok" } else { "noop" },
                json!({ "scope": "group" }),
            )
            .await;
            BuiltinCmdOutput::ok(
                CardSpec::builder(if deleted {
                    "已移除群聊禁用规则"
                } else {
                    "未找到对应群聊动态规则"
                })
                .tone(if deleted {
                    CardTone::Success
                } else {
                    CardTone::Neutral
                })
                .badge(if deleted { "已启用" } else { "无变更" })
                .code_field("目标群/频道", group_id)
                .code_field("指令范围", canonical)
                .build(),
            )
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("删除群聊禁用规则失败：{err}"))),
    }
}

async fn handle_cmd_user_disable(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    rest: &[&str],
) -> BuiltinCmdOutput {
    let (Some(target_uid), Some(raw_cmd)) = (rest.first().copied(), rest.get(1).copied()) else {
        return BuiltinCmdOutput::warning(usage_card(
            "/cmd user-disable <用户ID> <指令|*> [ignore|deny] [原因]",
        ));
    };
    let target_static = state.config.rbac.static_level(bot_id, target_uid);
    let target_effective = state.resolve_permission_level(bot_id, target_uid).await;
    if let Err(msg) = validate_user_policy_dominance(
        actor,
        actor_level,
        target_uid,
        target_static,
        target_effective,
    ) {
        return BuiltinCmdOutput::warning(denied_reason_card(msg));
    }

    let canonical = canonicalize_command(state, bot_id, raw_cmd);
    let (mode, reason) = match parse_mode_and_reason(&rest[2..]) {
        Ok(pair) => pair,
        Err(msg) => return BuiltinCmdOutput::warning(denied_reason_card(msg)),
    };
    if let Err(blocked) = ensure_can_modify_super_allow_override(
        state,
        bot_id,
        AccessScope::User,
        target_uid,
        &canonical,
        actor_level,
    )
    .await
    {
        return blocked;
    }
    let rule = AccessPolicyRuleRecord {
        bot_id: bot_id.to_owned(),
        scope_type: AccessScope::User,
        scope_id: target_uid.to_owned(),
        command: canonical.clone(),
        mode,
        reason,
        updated_by: actor.to_owned(),
        updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    match state.store.upsert_access_rule(rule).await {
        Ok(saved) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.cmd.user_disable",
                &format!("{}:{}", saved.scope_id, saved.command),
                "ok",
                json!({ "scope": "user", "mode": saved.mode.as_str() }),
            )
            .await;
            BuiltinCmdOutput::ok(
                CardSpec::builder("已设置用户禁用规则")
                    .tone(CardTone::Success)
                    .badge(saved.mode.display_zh())
                    .code_field("目标用户", saved.scope_id)
                    .code_field("指令范围", saved.command)
                    .code_field("处理模式", saved.mode.display_zh())
                    .build(),
            )
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("写入用户禁用规则失败：{err}"))),
    }
}

async fn handle_cmd_user_enable(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    rest: &[&str],
) -> BuiltinCmdOutput {
    let (Some(target_uid), Some(raw_cmd)) = (rest.first().copied(), rest.get(1).copied()) else {
        return BuiltinCmdOutput::warning(usage_card("/cmd user-enable <用户ID> <指令|*>"));
    };
    let target_static = state.config.rbac.static_level(bot_id, target_uid);
    let target_effective = state.resolve_permission_level(bot_id, target_uid).await;
    if let Err(msg) = validate_user_policy_dominance(
        actor,
        actor_level,
        target_uid,
        target_static,
        target_effective,
    ) {
        return BuiltinCmdOutput::warning(denied_reason_card(msg));
    }
    let canonical = canonicalize_command(state, bot_id, raw_cmd);
    if let Err(blocked) = ensure_can_modify_super_allow_override(
        state,
        bot_id,
        AccessScope::User,
        target_uid,
        &canonical,
        actor_level,
    )
    .await
    {
        return blocked;
    }
    match state
        .store
        .delete_access_rule(bot_id, AccessScope::User, target_uid, &canonical)
        .await
    {
        Ok(deleted) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.cmd.user_enable",
                &format!("{target_uid}:{canonical}"),
                if deleted { "ok" } else { "noop" },
                json!({ "scope": "user" }),
            )
            .await;
            BuiltinCmdOutput::ok(
                CardSpec::builder(if deleted {
                    "已移除用户禁用规则"
                } else {
                    "未找到对应用户动态规则"
                })
                .tone(if deleted {
                    CardTone::Success
                } else {
                    CardTone::Neutral
                })
                .badge(if deleted { "已启用" } else { "无变更" })
                .code_field("目标用户", target_uid)
                .code_field("指令范围", canonical)
                .build(),
            )
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("删除用户禁用规则失败：{err}"))),
    }
}

fn parse_group_rule_args<'a>(
    target: &MessageTarget,
    rest: &'a [&'a str],
) -> Option<(String, &'a str, &'a [&'a str])> {
    let first = *rest.first()?;
    if matches!(
        first.to_ascii_lowercase().as_str(),
        "here" | "当前群" | "本群"
    ) {
        let gid = extract_group_or_channel_id(Some(target))?;
        let cmd = *rest.get(1)?;
        return Some((gid.to_owned(), cmd, &rest[2..]));
    }
    if (first.starts_with('/') || first == "*")
        && rest
            .get(1)
            .is_none_or(|next| DisableActionMode::from_str_loose(next).is_some())
        && let Some(gid) = extract_group_or_channel_id(Some(target))
    {
        return Some((gid.to_owned(), first, &rest[1..]));
    }
    let cmd = *rest.get(1)?;
    Some((first.to_owned(), cmd, &rest[2..]))
}

/// 拦截非超级管理员修改或删除由超管写入的 `DisableActionMode::Allow` 静态覆写规则。
async fn ensure_can_modify_super_allow_override(
    state: &HostState,
    bot_id: &str,
    scope: AccessScope,
    scope_id: &str,
    canonical_cmd: &str,
    actor_level: PermissionLevel,
) -> Result<(), BuiltinCmdOutput> {
    if actor_level >= PermissionLevel::SuperAdmin {
        return Ok(());
    }
    let rules = state.store.list_access_rules(bot_id).await.map_err(|err| {
        BuiltinCmdOutput::error(error_card(&format!("读取访问控制规则失败：{err}")))
    })?;
    let is_allow_override = rules.iter().any(|r| {
        r.scope_type == scope
            && r.scope_id.trim() == scope_id.trim()
            && r.mode == DisableActionMode::Allow
            && (r.command.trim() == canonical_cmd
                || canonicalize_command(state, bot_id, &r.command) == canonical_cmd)
    });
    if is_allow_override {
        return Err(BuiltinCmdOutput::warning(denied_reason_card(
            "该静态放行覆写规则（allow）仅限超级管理员修改或删除。",
        )));
    }
    Ok(())
}

fn parse_mode_and_reason(
    tokens: &[&str],
) -> Result<(DisableActionMode, Option<String>), &'static str> {
    let Some(first) = tokens.first().copied() else {
        return Ok((DisableActionMode::Ignore, None));
    };
    if let Some(mode) = DisableActionMode::from_str_loose(first) {
        if mode == DisableActionMode::Allow {
            return Err(
                "禁用指令仅允许 ignore（静默忽略）或 deny（拒绝提示）模式；解除静态黑名单请由超级管理员执行 /unban。",
            );
        }
        let reason = join_non_empty(&tokens[1..]);
        Ok((mode, reason))
    } else {
        Ok((DisableActionMode::Ignore, join_non_empty(tokens)))
    }
}

fn join_non_empty(tokens: &[&str]) -> Option<String> {
    let joined = tokens.join(" ");
    let trimmed = joined.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn format_scope_target(scope: AccessScope, target: &str) -> String {
    match scope {
        AccessScope::Global => "全局".to_owned(),
        AccessScope::Group => format!("群:{target}"),
        AccessScope::User => format!("用户:{target}"),
    }
}
