//! 宿主内置权限管理（`/perm`、`/权限`、`/role`）与共享卡片/审计辅助；
//! 三维度指令禁用命令 `/cmd` 实现拆分于 [`crate::builtin_cmd_policy`]。

use bot_core::NewAuditLog;
use bot_rpc_schema::PermissionLevel;
use chrono::Utc;
use qq_official_types::{CardButton, CardSpec, CardTone};
use serde_json::json;

use crate::access_policy::{build_level_denied_card, validate_level_dominance};
pub use crate::builtin_cmd_policy::handle_cmd_policy_cmd;
use crate::state::HostState;

/// 内置命令执行结果（携带指令级统计所需的报错/告警归因标记）。
#[derive(Debug, Clone)]
pub struct BuiltinCmdOutput {
    pub card: CardSpec,
    pub is_error: bool,
    pub is_warning: bool,
}

impl BuiltinCmdOutput {
    #[must_use]
    pub fn ok(card: CardSpec) -> Self {
        Self {
            card,
            is_error: false,
            is_warning: false,
        }
    }

    #[must_use]
    pub fn warning(card: CardSpec) -> Self {
        Self {
            card,
            is_error: false,
            is_warning: true,
        }
    }

    #[must_use]
    pub fn error(card: CardSpec) -> Self {
        Self {
            card,
            is_error: true,
            is_warning: false,
        }
    }
}

// ============================================================================
// /perm（别名 /权限、/role）
// ============================================================================

/// 处理 `/perm [me|list|set|revoke]` 内置权限管理指令。
pub async fn handle_perm_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    args: &str,
) -> BuiltinCmdOutput {
    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("me").to_ascii_lowercase();
    let rest: Vec<&str> = parts.collect();

    match sub.as_str() {
        "me" | "my" | "whoami" | "我的" => {
            handle_perm_me(state, bot_id, actor, actor_level).await
        }
        "list" | "ls" | "列表" => {
            if actor_level < PermissionLevel::Admin {
                return BuiltinCmdOutput::warning(build_level_denied_card(
                    "/perm list",
                    PermissionLevel::Admin,
                ));
            }
            handle_perm_list(state, bot_id).await
        }
        "set" | "grant" | "设置" | "提权" => {
            if actor_level < PermissionLevel::Admin {
                return BuiltinCmdOutput::warning(build_level_denied_card(
                    "/perm set",
                    PermissionLevel::Admin,
                ));
            }
            handle_perm_set(state, bot_id, actor, actor_level, &rest).await
        }
        "revoke" | "rm" | "del" | "撤销" | "降权" => {
            if actor_level < PermissionLevel::Admin {
                return BuiltinCmdOutput::warning(build_level_denied_card(
                    "/perm revoke",
                    PermissionLevel::Admin,
                ));
            }
            handle_perm_revoke(state, bot_id, actor, actor_level, &rest).await
        }
        _ => BuiltinCmdOutput::warning(usage_card(
            "/perm [me | list | set <用户ID> <user|trusted|admin> | revoke <用户ID>]",
        )),
    }
}

pub(crate) async fn handle_perm_me(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
) -> BuiltinCmdOutput {
    let static_lvl = state.config.rbac.static_level(bot_id, actor);
    let dynamic_lvl = state
        .store
        .rbac_get_dynamic_level(bot_id, actor)
        .await
        .unwrap_or(PermissionLevel::User);
    let source = if static_lvl == actor_level && static_lvl > PermissionLevel::User {
        "静态配置（bot.toml）"
    } else if dynamic_lvl == actor_level && dynamic_lvl > PermissionLevel::User {
        "动态授予（数据库）"
    } else {
        "默认等级"
    };
    let desc = match actor_level {
        PermissionLevel::User => "可使用所有公开基础与查询指令。",
        PermissionLevel::Trusted => "可使用普通指令及需要「受信任成员」权限的进阶指令。",
        PermissionLevel::Admin => {
            "可查看完整运维状态与指令统计、管理受信任成员及群聊/用户级禁用规则。"
        }
        PermissionLevel::SuperAdmin => {
            "拥有最高宿主管理权限，可授予/撤销管理员及配置全局指令禁用规则。"
        }
    };
    let uid_display = if actor.trim().is_empty() {
        "未知"
    } else {
        actor.trim()
    };
    let mut builder = CardSpec::builder("我的权限等级")
        .tone(CardTone::Info)
        .badge(format!(
            "{}级 · {}",
            actor_level.numeric(),
            actor_level.display_zh()
        ))
        .summary_quote(desc)
        .code_field("用户 ID", uid_display)
        .code_field(
            "当前等级",
            format!(
                "{}（{}级）",
                actor_level.display_zh(),
                actor_level.numeric()
            ),
        )
        .code_field("权限来源", source);
    if actor_level.is_admin() {
        builder = builder
            .action_row(vec![
                CardButton::callback("perm_refresh", "刷新权限", "host:perm:me").primary(),
                CardButton::callback("perm_list", "权限列表", "host:perm:list"),
            ])
            .action_row(vec![
                CardButton::command("perm_set_tpl", "授予权限", "/perm set ").enter(false),
                CardButton::command("perm_rev_tpl", "撤销权限", "/perm revoke ").enter(false),
            ]);
    } else {
        builder = builder.action_row(vec![
            CardButton::callback("perm_refresh", "刷新权限", "host:perm:me").primary(),
            CardButton::callback("perm_help", "帮助菜单", "host:help"),
        ]);
    }
    let card = builder.footnote("发送 /help 查看当前等级可用指令").build();
    BuiltinCmdOutput::ok(card)
}

pub(crate) async fn handle_perm_list(state: &HostState, bot_id: &str) -> BuiltinCmdOutput {
    let mut lines = Vec::new();
    let super_admins: Vec<&str> = state
        .config
        .rbac
        .super_admins
        .iter()
        .filter(|a| a.bot_id == bot_id)
        .map(|a| a.openid.as_str())
        .collect();
    let static_admins: Vec<&str> = state
        .config
        .rbac
        .admins
        .iter()
        .filter(|a| a.bot_id == bot_id)
        .map(|a| a.openid.as_str())
        .collect();
    let static_trusted: Vec<&str> = state
        .config
        .rbac
        .trusted_users
        .iter()
        .filter(|a| a.bot_id == bot_id)
        .map(|a| a.openid.as_str())
        .collect();

    if !super_admins.is_empty() {
        lines.push(format!(
            "静态超级管理员（3级）：{}",
            super_admins.join(", ")
        ));
    }
    if !static_admins.is_empty() {
        lines.push(format!("静态管理员（2级）：{}", static_admins.join(", ")));
    }
    if !static_trusted.is_empty() {
        lines.push(format!(
            "静态受信任成员（1级）：{}",
            static_trusted.join(", ")
        ));
    }

    match state.store.rbac_list_all_bindings(bot_id).await {
        Ok(bindings) => {
            if bindings.is_empty() {
                lines.push("动态授予记录：暂无".to_owned());
            } else {
                lines.push("动态授予记录：".to_owned());
                for b in bindings.iter().take(25) {
                    let lvl_zh = PermissionLevel::from_str_loose(&b.role)
                        .map_or(b.role.as_str(), |l| l.display_zh());
                    lines.push(format!(
                        "- {} -> {}（由 {} 授予）",
                        b.openid, lvl_zh, b.granted_by
                    ));
                }
                if bindings.len() > 25 {
                    lines.push(format!("... 共 {} 条动态记录", bindings.len()));
                }
            }
            let card = CardSpec::builder("权限名单一览")
                .tone(CardTone::Info)
                .badge(format!(
                    "静态 {} · 动态 {}",
                    super_admins.len() + static_admins.len() + static_trusted.len(),
                    bindings.len()
                ))
                .body(lines.join("\n"))
                .action_row(vec![
                    CardButton::callback("pl_refresh", "刷新列表", "host:perm:list").primary(),
                    CardButton::command("pl_set", "授予权限", "/perm set ").enter(false),
                    CardButton::command("pl_revoke", "撤销权限", "/perm revoke ").enter(false),
                ])
                .footnote("用法：/perm set <用户ID> <user|trusted|admin> 或 /perm revoke <用户ID>")
                .build();
            BuiltinCmdOutput::ok(card)
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("读取动态权限表失败：{err}"))),
    }
}

async fn handle_perm_set(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    rest: &[&str],
) -> BuiltinCmdOutput {
    let (Some(target_uid), Some(raw_level)) = (rest.first().copied(), rest.get(1).copied()) else {
        return BuiltinCmdOutput::warning(usage_card(
            "/perm set <用户ID> <user|trusted|admin>（支持中文：普通/受信任/管理员 或 0/1/2）",
        ));
    };
    let Some(desired) = PermissionLevel::from_str_loose(raw_level) else {
        return BuiltinCmdOutput::warning(usage_card(
            "无效等级：请填写 user(普通/0)、trusted(受信任/1) 或 admin(管理员/2)",
        ));
    };

    let target_static = state.config.rbac.static_level(bot_id, target_uid);
    let target_effective = state.resolve_permission_level(bot_id, target_uid).await;
    if let Err(msg) = validate_level_dominance(
        actor,
        actor_level,
        target_uid,
        target_static,
        target_effective,
        Some(desired),
    ) {
        return BuiltinCmdOutput::warning(denied_reason_card(msg));
    }

    if let Err(err) = state
        .store
        .rbac_set_user_level(bot_id, target_uid, desired, actor)
        .await
    {
        return BuiltinCmdOutput::error(error_card(&format!("写入权限等级失败：{err}")));
    }

    record_qq_audit(
        state,
        bot_id,
        actor,
        "qq.perm.set",
        target_uid,
        "ok",
        json!({ "level": desired.as_str() }),
    )
    .await;

    let mut builder = CardSpec::builder("权限等级已更新")
        .tone(CardTone::Success)
        .badge(format!(
            "{}级 · {}",
            desired.numeric(),
            desired.display_zh()
        ))
        .code_field("目标用户", target_uid)
        .code_field("新动态等级", desired.display_zh());
    if target_static > desired {
        builder = builder.summary_quote(format!(
            "注意：该用户在 bot.toml 中存在更高的静态等级（{}），最终有效等级仍受静态配置保底。",
            target_static.display_zh()
        ));
    }
    BuiltinCmdOutput::ok(builder.footnote("已写入审计日志并立即生效").build())
}

async fn handle_perm_revoke(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    rest: &[&str],
) -> BuiltinCmdOutput {
    let Some(target_uid) = rest.first().copied() else {
        return BuiltinCmdOutput::warning(usage_card("/perm revoke <用户ID>"));
    };

    let target_static = state.config.rbac.static_level(bot_id, target_uid);
    let target_effective = state.resolve_permission_level(bot_id, target_uid).await;
    if let Err(msg) = validate_level_dominance(
        actor,
        actor_level,
        target_uid,
        target_static,
        target_effective,
        Some(PermissionLevel::User),
    ) {
        return BuiltinCmdOutput::warning(denied_reason_card(msg));
    }

    if let Err(err) = state
        .store
        .rbac_set_user_level(bot_id, target_uid, PermissionLevel::User, actor)
        .await
    {
        return BuiltinCmdOutput::error(error_card(&format!("撤销动态权限失败：{err}")));
    }

    record_qq_audit(
        state,
        bot_id,
        actor,
        "qq.perm.revoke",
        target_uid,
        "ok",
        json!({ "level": "user" }),
    )
    .await;

    let mut builder = CardSpec::builder("已撤销动态权限")
        .tone(CardTone::Success)
        .badge("普通成员")
        .code_field("目标用户", target_uid);
    if target_static > PermissionLevel::User {
        builder = builder.summary_quote(format!(
            "动态绑定已清除，但该用户在 bot.toml 中仍声明为「{}」。",
            target_static.display_zh()
        ));
    }
    BuiltinCmdOutput::ok(builder.footnote("已写入审计日志并立即生效").build())
}

pub(crate) async fn record_qq_audit(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    action: &str,
    target: &str,
    result: &str,
    detail: serde_json::Value,
) {
    let _ = state
        .store
        .insert_audit_log(NewAuditLog {
            ts: Utc::now().timestamp(),
            actor_kind: "qq_user".to_owned(),
            actor_id: actor.to_owned(),
            bot_id: Some(bot_id.to_owned()),
            action: action.to_owned(),
            target: target.to_owned(),
            result: result.to_owned(),
            detail_json: serde_json::to_string(&detail).ok(),
        })
        .await;
}

pub(crate) fn denied_reason_card(msg: &str) -> CardSpec {
    CardSpec::builder("操作被拒绝")
        .tone(CardTone::Danger)
        .badge("权限限制")
        .summary_quote(msg)
        .build()
}

pub(crate) fn usage_card(usage: &str) -> CardSpec {
    CardSpec::builder("参数格式提示")
        .tone(CardTone::Warning)
        .badge("用法")
        .code_field("用法", usage)
        .build()
}

pub(crate) fn error_card(msg: &str) -> CardSpec {
    CardSpec::builder("操作未完成")
        .tone(CardTone::Danger)
        .badge("错误")
        .summary_quote(msg)
        .build()
}
