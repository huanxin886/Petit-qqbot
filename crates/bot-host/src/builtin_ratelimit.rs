//! 宿主内置速率限制管理命令 `/ratelimit`（别名 `/限流`、`/rl`）。

use bot_core::{CommandRateLimitRecord, DisableActionMode};
use bot_rpc_schema::PermissionLevel;
use chrono::{SecondsFormat, Utc};
use qq_official_types::{CardButton, CardSpec, CardTone};
use serde_json::json;

use crate::access_policy::{build_level_denied_card, canonicalize_command};
use crate::builtin_access::{BuiltinCmdOutput, error_card, record_qq_audit, usage_card};
use crate::state::HostState;

/// 处理 `/ratelimit [list|set|del|reset]` 内置指令。
pub async fn handle_ratelimit_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    args: &str,
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::Admin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/ratelimit",
            PermissionLevel::Admin,
        ));
    }
    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("list").to_ascii_lowercase();
    let rest: Vec<&str> = parts.collect();

    match sub.as_str() {
        "list" | "ls" | "列表" | "查看" => {
            build_ratelimit_list_output(state, bot_id, actor_level).await
        }
        "set" | "设置" => handle_rl_set(state, bot_id, actor, actor_level, &rest).await,
        "del" | "rm" | "delete" | "删除" | "清除" => {
            handle_rl_del(state, bot_id, actor, actor_level, &rest).await
        }
        "reset" | "重置" => handle_rl_reset(state, bot_id, actor, actor_level, &rest).await,
        _ => BuiltinCmdOutput::warning(usage_card(
            "/ratelimit [list | set <指令|*> <用户次/秒> [群次/秒] [deny|ignore] | del <指令|*> | reset <用户ID|all>]",
        )),
    }
}

/// 构造速率限制总览卡片（供 `/ratelimit list` 与 `host:rl:list` 按钮复用）。
pub async fn build_ratelimit_list_output(
    state: &HostState,
    bot_id: &str,
    actor_level: PermissionLevel,
) -> BuiltinCmdOutput {
    let cfg = &state.config.rate_limit;
    let db_rules = match state.store.list_command_rate_limits(bot_id).await {
        Ok(list) => list,
        Err(err) => {
            return BuiltinCmdOutput::error(error_card(&format!("读取动态限流配置失败：{err}")));
        }
    };

    let mut lines = Vec::new();
    for r in &cfg.commands {
        lines.push(format!(
            "[静态] {} · 用户 {}/{}s · 群 {}/{}s · {}",
            r.command,
            r.user_limit,
            r.user_window_secs,
            r.group_limit,
            r.group_window_secs,
            r.mode.display_zh()
        ));
    }
    for r in &db_rules {
        lines.push(format!(
            "[动态] {} · 用户 {}/{}s · 群 {}/{}s · {}",
            r.command,
            r.user_limit,
            r.user_window_secs,
            r.group_limit,
            r.group_window_secs,
            r.mode.display_zh()
        ));
    }
    let body = if lines.is_empty() {
        "当前所有指令均使用全局默认速率限制，未配置单指令覆盖。".to_owned()
    } else {
        lines.join("\n")
    };

    let auto_ban_txt = if cfg.violation_ban_threshold == 0 {
        "关闭".to_owned()
    } else {
        format!(
            "连续 {} 次超限封禁 {} 秒",
            cfg.violation_ban_threshold, cfg.violation_ban_secs
        )
    };
    let mult_txt = format!(
        "受信任 ×{} · 管理员 ×{} · 超管{}",
        cfg.trusted_multiplier,
        cfg.admin_multiplier,
        if cfg.exempt_super_admin {
            "豁免"
        } else {
            "受控"
        }
    );

    let mut row = vec![
        CardButton::callback("rl_refresh", "刷新限流", "host:rl:list").primary(),
        CardButton::command("rl_set_tpl", "配置限流", "/ratelimit set ").enter(false),
    ];
    if actor_level == PermissionLevel::SuperAdmin {
        row.push(
            CardButton::callback("rl_reset_all", "重置全员冷却", "host:rl:reset:all").danger(),
        );
    }

    let card = CardSpec::builder("命令速率限制")
        .tone(if cfg.enabled {
            CardTone::Info
        } else {
            CardTone::Neutral
        })
        .badge(if cfg.enabled {
            "已启用"
        } else {
            "已关闭"
        })
        .code_field(
            "默认配额",
            format!(
                "用户 {}/{}s · 群 {}/{}s",
                cfg.default_user_limit,
                cfg.default_user_window_secs,
                cfg.default_group_limit,
                cfg.default_group_window_secs
            ),
        )
        .code_field("等级倍率", mult_txt)
        .code_field("自动短封", auto_ban_txt)
        .code_field(
            "活跃窗口桶",
            state.rate_limiter.active_bucket_count().to_string(),
        )
        .body(body)
        .action_row(row)
        .footnote("超管可用 /ratelimit set|del|reset 动态调整（0 表示该维度不限流）")
        .build();
    BuiltinCmdOutput::ok(card)
}

async fn handle_rl_set(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    rest: &[&str],
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::SuperAdmin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/ratelimit set",
            PermissionLevel::SuperAdmin,
        ));
    }
    let (Some(raw_cmd), Some(user_spec)) = (rest.first().copied(), rest.get(1).copied()) else {
        return BuiltinCmdOutput::warning(usage_card(
            "/ratelimit set <指令|*> <用户次/秒> [群次/秒] [deny|ignore]",
        ));
    };
    let canonical = canonicalize_command(state, bot_id, raw_cmd);
    if canonical.is_empty() {
        return BuiltinCmdOutput::warning(usage_card(
            "/ratelimit set <指令|*> <用户次/秒> [群次/秒] [deny|ignore]",
        ));
    }
    let Some((user_limit, user_window_secs)) = parse_rate_pair(user_spec) else {
        return BuiltinCmdOutput::warning(usage_card(
            "用户限额格式错误，请使用 `<次数>/<秒>`，如 `5/60` 或 `0/60`",
        ));
    };

    let cfg = &state.config.rate_limit;
    let mut group_limit = cfg.default_group_limit;
    let mut group_window_secs = cfg.default_group_window_secs;
    let mut mode = DisableActionMode::Deny;

    for token in &rest[2..] {
        if let Some((gl, gw)) = parse_rate_pair(token) {
            group_limit = gl;
            group_window_secs = gw;
        } else if let Some(m) = DisableActionMode::from_str_loose(token)
            && m != DisableActionMode::Allow
        {
            mode = m;
        } else {
            return BuiltinCmdOutput::warning(usage_card(
                "参数格式错误：群限额请填 `<次数>/<秒>`，模式请填 `deny` 或 `ignore`",
            ));
        }
    }

    let record = CommandRateLimitRecord {
        bot_id: bot_id.to_owned(),
        command: canonical.clone(),
        user_limit,
        user_window_secs,
        group_limit,
        group_window_secs,
        mode,
        updated_by: actor.to_owned(),
        updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    match state.store.upsert_command_rate_limit(record).await {
        Ok(saved) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.ratelimit.set",
                &saved.command,
                "ok",
                json!({
                    "user": format!("{}/{}", saved.user_limit, saved.user_window_secs),
                    "group": format!("{}/{}", saved.group_limit, saved.group_window_secs),
                    "mode": saved.mode.as_str(),
                }),
            )
            .await;
            let card = CardSpec::builder("已更新指令速率限制")
                .tone(CardTone::Success)
                .badge(saved.mode.display_zh())
                .code_field("规范指令", saved.command)
                .code_field(
                    "单用户限额",
                    format!("{} 次 / {} 秒", saved.user_limit, saved.user_window_secs),
                )
                .code_field(
                    "单群聊限额",
                    format!("{} 次 / {} 秒", saved.group_limit, saved.group_window_secs),
                )
                .action_row(vec![
                    CardButton::callback("rl_list_after", "查看限流表", "host:rl:list").primary(),
                ])
                .footnote("已写入数据库并立即生效")
                .build();
            BuiltinCmdOutput::ok(card)
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("写入限流配置失败：{err}"))),
    }
}

async fn handle_rl_del(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    rest: &[&str],
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::SuperAdmin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/ratelimit del",
            PermissionLevel::SuperAdmin,
        ));
    }
    let Some(raw_cmd) = rest.first().copied() else {
        return BuiltinCmdOutput::warning(usage_card("/ratelimit del <指令|*>"));
    };
    let canonical = canonicalize_command(state, bot_id, raw_cmd);
    match state
        .store
        .delete_command_rate_limit(bot_id, &canonical)
        .await
    {
        Ok(deleted) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.ratelimit.del",
                &canonical,
                if deleted { "ok" } else { "noop" },
                json!({}),
            )
            .await;
            let card = CardSpec::builder(if deleted {
                "已删除动态限流覆盖"
            } else {
                "动态表中无该指令限流配置"
            })
            .tone(if deleted {
                CardTone::Success
            } else {
                CardTone::Neutral
            })
            .badge(if deleted {
                "已恢复默认"
            } else {
                "无变更"
            })
            .code_field("规范指令", canonical)
            .action_row(vec![
                CardButton::callback("rl_list_del", "查看限流表", "host:rl:list").primary(),
            ])
            .build();
            BuiltinCmdOutput::ok(card)
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("删除动态限流失败：{err}"))),
    }
}

async fn handle_rl_reset(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    rest: &[&str],
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::SuperAdmin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/ratelimit reset",
            PermissionLevel::SuperAdmin,
        ));
    }
    let Some(target) = rest.first().copied() else {
        return BuiltinCmdOutput::warning(usage_card("/ratelimit reset <用户ID|all>"));
    };
    BuiltinCmdOutput::ok(execute_ratelimit_reset(state, bot_id, actor, target).await)
}

/// 执行速率限制冷却重置并返回结果卡片（供 `/ratelimit reset` 与 `host:rl:reset:<target>` 按钮复用）。
pub async fn execute_ratelimit_reset(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    target: &str,
) -> CardSpec {
    let trimmed = target.trim();
    let is_all = matches!(trimmed.to_ascii_lowercase().as_str(), "all" | "*" | "全部");
    let cleared = if is_all {
        state.rate_limiter.reset_all(Some(bot_id))
    } else {
        state.rate_limiter.reset_target(bot_id, trimmed)
    };
    record_qq_audit(
        state,
        bot_id,
        actor,
        "qq.ratelimit.reset",
        if is_all { "all" } else { trimmed },
        "ok",
        json!({ "cleared": cleared }),
    )
    .await;
    CardSpec::builder("已重置速率限制冷却")
        .tone(CardTone::Success)
        .badge(format!("清理 {cleared} 项"))
        .code_field(
            "重置范围",
            if is_all {
                "全部用户与群聊"
            } else {
                trimmed
            },
        )
        .action_row(vec![
            CardButton::callback("rl_list_rst", "查看限流表", "host:rl:list").primary(),
        ])
        .footnote("内存滑动窗口与连续违规计数已清零")
        .build()
}

/// 解析 `<次数>/<秒>` 格式（如 `"5/60"`、`"0/60"`）。
#[must_use]
pub fn parse_rate_pair(raw: &str) -> Option<(u32, u64)> {
    let (lhs, rhs) = raw.trim().split_once('/')?;
    let limit = lhs.trim().parse::<u32>().ok()?;
    let window = rhs.trim().parse::<u64>().ok()?;
    if limit > 0 && window == 0 {
        return None;
    }
    Some((limit, window))
}
