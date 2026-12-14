//! 宿主内置触发设置管理指令 `/settings`（别名 `/设置`、`/config`）与一键按钮动作。
//!
//! 权限边界：
//! - `Admin` 及以上可只读查看设置面板；
//! - 仅 `SuperAdmin` 可通过文本子命令或 `host:cfg:*` 按钮修改全局与本群覆写。

use bot_rpc_schema::PermissionLevel;
use chrono::{FixedOffset, Utc};
use qq_official_types::{CardButton, CardSpec, CardTone, MessageTarget};
use serde_json::json;

use crate::access_policy::{build_level_denied_card, extract_group_or_channel_id};
use crate::builtin_access::{BuiltinCmdOutput, error_card, record_qq_audit, usage_card};
use crate::runtime_settings::{
    resolve_trigger_settings, update_global_trigger_override, update_group_trigger_override,
};
use crate::state::HostState;

/// 处理 `/settings`（`/设置`、`/config`）内置指令。
pub async fn handle_settings_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: &MessageTarget,
    args: &str,
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::Admin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/settings",
            PermissionLevel::Admin,
        ));
    }

    let tokens: Vec<&str> = args.split_whitespace().collect();
    let Some(first_raw) = tokens.first().copied() else {
        return BuiltinCmdOutput::ok(
            build_settings_card(state, bot_id, actor_level, Some(target)).await,
        );
    };
    let first = first_raw.to_ascii_lowercase();
    if matches!(first.as_str(), "show" | "list" | "view" | "查看" | "状态") {
        return BuiltinCmdOutput::ok(
            build_settings_card(state, bot_id, actor_level, Some(target)).await,
        );
    }

    // 任何写操作均严格要求 SuperAdmin
    if actor_level < PermissionLevel::SuperAdmin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/settings",
            PermissionLevel::SuperAdmin,
        ));
    }

    match first.as_str() {
        "免@" | "no_at" | "no-at" | "noat" => {
            let Some(val) = tokens.get(1).copied().and_then(parse_on_off) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/设置 免@ <开|关>（或 no_at on|off）",
                ));
            };
            apply_global_setting(
                state,
                bot_id,
                actor,
                actor_level,
                Some(target),
                Some(Some(val)),
                None,
            )
            .await
        }
        "免前缀" | "bare" | "bare_cmd" | "bare-cmd" => {
            let Some(val) = tokens.get(1).copied().and_then(parse_on_off) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/设置 免前缀 <开|关>（或 bare on|off）",
                ));
            };
            apply_global_setting(
                state,
                bot_id,
                actor,
                actor_level,
                Some(target),
                None,
                Some(Some(val)),
            )
            .await
        }
        "本群免@" => {
            let Some(tri) = tokens.get(1).copied().and_then(parse_tri_state) else {
                return BuiltinCmdOutput::warning(usage_card("/设置 本群免@ <开|关|跟随>"));
            };
            apply_group_setting(
                state,
                bot_id,
                actor,
                actor_level,
                Some(target),
                Some(tri),
                None,
            )
            .await
        }
        "本群免前缀" => {
            let Some(tri) = tokens.get(1).copied().and_then(parse_tri_state) else {
                return BuiltinCmdOutput::warning(usage_card("/设置 本群免前缀 <开|关|跟随>"));
            };
            apply_group_setting(
                state,
                bot_id,
                actor,
                actor_level,
                Some(target),
                None,
                Some(tri),
            )
            .await
        }
        "group" | "群" | "本群" => {
            let Some(field) = tokens.get(1).copied().map(str::to_ascii_lowercase) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/设置 group <no_at|bare> <on|off|inherit>",
                ));
            };
            let Some(tri) = tokens.get(2).copied().and_then(parse_tri_state) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/设置 group <no_at|bare> <on|off|inherit>",
                ));
            };
            match field.as_str() {
                "no_at" | "no-at" | "noat" | "免@" => {
                    apply_group_setting(
                        state,
                        bot_id,
                        actor,
                        actor_level,
                        Some(target),
                        Some(tri),
                        None,
                    )
                    .await
                }
                "bare" | "bare_cmd" | "bare-cmd" | "免前缀" => {
                    apply_group_setting(
                        state,
                        bot_id,
                        actor,
                        actor_level,
                        Some(target),
                        None,
                        Some(tri),
                    )
                    .await
                }
                _ => BuiltinCmdOutput::warning(usage_card(
                    "/设置 group <no_at|bare> <on|off|inherit>",
                )),
            }
        }
        _ => BuiltinCmdOutput::warning(usage_card(
            "/设置 [免@ <开|关> | 免前缀 <开|关> | 本群免@ <开|关|跟随> | 本群免前缀 <开|关|跟随>]",
        )),
    }
}

/// 构造触发设置 Markdown 卡片（含一键切换按钮与企业规范零告警约束）。
pub async fn build_settings_card(
    state: &HostState,
    bot_id: &str,
    actor_level: PermissionLevel,
    target: Option<&MessageTarget>,
) -> CardSpec {
    let group_id = extract_group_or_channel_id(target);
    let eff = resolve_trigger_settings(state, bot_id, group_id).await;
    let is_super = actor_level == PermissionLevel::SuperAdmin;

    let shanghai = FixedOffset::east_opt(8 * 3600).expect("UTC+8 fixed offset is always valid");
    let now_cn = Utc::now()
        .with_timezone(&shanghai)
        .format("%Y-%m-%d %H:%M:%S +08:00");

    let mut builder = CardSpec::builder("触发与响应设置")
        .tone(CardTone::Info)
        .badge(if is_super {
            "超级管理员"
        } else {
            "只读视图"
        })
        .code_field("全局免 @ 响应", on_off_zh(eff.global_respond_without_at))
        .code_field("全局免 / 前缀", on_off_zh(eff.global_allow_bare_command));

    if group_id.is_some() {
        builder = builder
            .code_field(
                "本群免 @ 覆写",
                override_state_zh(
                    eff.group_override
                        .as_ref()
                        .and_then(|o| o.respond_without_at),
                ),
            )
            .code_field(
                "本群免前缀覆写",
                override_state_zh(
                    eff.group_override
                        .as_ref()
                        .and_then(|o| o.allow_bare_command),
                ),
            );
    }

    builder = builder.code_field(
        "当前生效状态",
        format!(
            "免@：{} · 免前缀：{}",
            on_off_zh(eff.respond_without_at),
            on_off_zh(eff.allow_bare_command)
        ),
    );

    if is_super {
        let no_at_label = if eff.global_respond_without_at {
            "关全局免@"
        } else {
            "开全局免@"
        };
        let bare_label = if eff.global_allow_bare_command {
            "关全局免前缀"
        } else {
            "开全局免前缀"
        };
        builder = builder.action_row(vec![
            CardButton::callback("cfg_refresh", "刷新设置", "host:cfg:show").primary(),
            CardButton::callback("cfg_g_noat", no_at_label, "host:cfg:global:no_at:toggle"),
            CardButton::callback("cfg_g_bare", bare_label, "host:cfg:global:bare:toggle"),
        ]);
        if group_id.is_some() {
            builder = builder.action_row(vec![
                CardButton::callback("cfg_grp_noat", "切换本群免@", "host:cfg:group:no_at:cycle"),
                CardButton::callback(
                    "cfg_grp_bare",
                    "切换本群免前缀",
                    "host:cfg:group:bare:cycle",
                ),
            ]);
        }
    } else {
        builder = builder.action_row(vec![
            CardButton::callback("cfg_refresh", "刷新设置", "host:cfg:show").primary(),
            CardButton::callback("cfg_status", "运行状态", "host:status"),
        ]);
    }

    builder
        .footnote(format!(
            "{now_cn} · 群聊免 @ 需同步在 QQ 开放平台开启接收全部消息 / GROUP_MESSAGE_CREATE"
        ))
        .build()
}

/// 供 `host:cfg:global:no_at:toggle` / `host:cfg:global:bare:toggle` 按钮调用：一键翻转全局开关。
pub async fn toggle_global_setting_card(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: Option<&MessageTarget>,
    is_no_at: bool,
) -> CardSpec {
    let eff = resolve_trigger_settings(state, bot_id, extract_group_or_channel_id(target)).await;
    let out = if is_no_at {
        apply_global_setting(
            state,
            bot_id,
            actor,
            actor_level,
            target,
            Some(Some(!eff.global_respond_without_at)),
            None,
        )
        .await
    } else {
        apply_global_setting(
            state,
            bot_id,
            actor,
            actor_level,
            target,
            None,
            Some(Some(!eff.global_allow_bare_command)),
        )
        .await
    };
    out.card
}

/// 供 `host:cfg:group:no_at:cycle` / `host:cfg:group:bare:cycle` 按钮调用：按 `跟随全局 -> 强制开启 -> 强制关闭 -> 跟随全局` 轮换。
pub async fn cycle_group_setting_card(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: Option<&MessageTarget>,
    is_no_at: bool,
) -> CardSpec {
    let Some(gid) = extract_group_or_channel_id(target) else {
        return usage_card("当前不在群聊或频道会话中，无法切换本群覆写；请修改全局设置。");
    };
    let eff = resolve_trigger_settings(state, bot_id, Some(gid)).await;
    let current = if is_no_at {
        eff.group_override
            .as_ref()
            .and_then(|o| o.respond_without_at)
    } else {
        eff.group_override
            .as_ref()
            .and_then(|o| o.allow_bare_command)
    };
    let next = match current {
        None => Some(true),
        Some(true) => Some(false),
        Some(false) => None,
    };
    let out = if is_no_at {
        apply_group_setting(state, bot_id, actor, actor_level, target, Some(next), None).await
    } else {
        apply_group_setting(state, bot_id, actor, actor_level, target, None, Some(next)).await
    };
    out.card
}

async fn apply_global_setting(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: Option<&MessageTarget>,
    respond_without_at: Option<Option<bool>>,
    allow_bare_command: Option<Option<bool>>,
) -> BuiltinCmdOutput {
    match update_global_trigger_override(
        state,
        bot_id,
        respond_without_at,
        allow_bare_command,
        actor,
    )
    .await
    {
        Ok(saved) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.settings.global",
                "global",
                "ok",
                json!({
                    "respond_without_at": saved.respond_without_at,
                    "allow_bare_command": saved.allow_bare_command,
                }),
            )
            .await;
            BuiltinCmdOutput::ok(build_settings_card(state, bot_id, actor_level, target).await)
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("保存全局设置失败：{err}"))),
    }
}

async fn apply_group_setting(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: Option<&MessageTarget>,
    respond_without_at: Option<Option<bool>>,
    allow_bare_command: Option<Option<bool>>,
) -> BuiltinCmdOutput {
    let Some(gid) = extract_group_or_channel_id(target) else {
        return BuiltinCmdOutput::warning(usage_card(
            "私聊会话无法设置本群覆写，请在目标群聊/频道中使用或修改全局设置。",
        ));
    };
    match update_group_trigger_override(
        state,
        bot_id,
        gid,
        respond_without_at,
        allow_bare_command,
        actor,
    )
    .await
    {
        Ok(saved) => {
            record_qq_audit(
                state,
                bot_id,
                actor,
                "qq.settings.group",
                gid,
                "ok",
                json!({
                    "respond_without_at": saved.respond_without_at,
                    "allow_bare_command": saved.allow_bare_command,
                }),
            )
            .await;
            BuiltinCmdOutput::ok(build_settings_card(state, bot_id, actor_level, target).await)
        }
        Err(err) => BuiltinCmdOutput::error(error_card(&format!("保存本群设置失败：{err}"))),
    }
}

fn on_off_zh(enabled: bool) -> &'static str {
    if enabled { "开启" } else { "关闭" }
}

fn override_state_zh(ov: Option<bool>) -> &'static str {
    match ov {
        None => "跟随全局",
        Some(true) => "强制开启",
        Some(false) => "强制关闭",
    }
}

fn parse_on_off(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "open" | "enable" | "开" | "开启" | "启用" => Some(true),
        "off" | "false" | "0" | "close" | "disable" | "关" | "关闭" | "停用" => Some(false),
        _ => None,
    }
}

fn parse_tri_state(raw: &str) -> Option<Option<bool>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "inherit" | "default" | "reset" | "global" | "跟随" | "跟随全局" | "默认" => {
            Some(None)
        }
        other => parse_on_off(other).map(Some),
    }
}
