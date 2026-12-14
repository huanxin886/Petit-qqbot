//! 群聊内容守卫内置管理指令 `/外链守卫`（别名 `/防广告`、`/反广告`、`/adguard`、`/guard`）
//! 与 `host:cg:*` 交互卡片面板。

use bot_core::MAX_CONTENT_GUARD_MUTE_SECS;
use bot_rpc_schema::PermissionLevel;
use chrono::{FixedOffset, Utc};
use qq_official_types::{CardButton, CardSpec, CardTone, MessageTarget, truncate_chars};
use serde_json::json;

use crate::access_policy::{build_level_denied_card, extract_group_or_channel_id};
use crate::builtin_access::{BuiltinCmdOutput, error_card, record_qq_audit, usage_card};
use crate::state::HostState;

use super::storage::{
    ContentGuardPatch, normalize_domain_entry, resolve_effective_config, update_global_override,
    update_group_override,
};

/// 作用范围（全局或指定群聊）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope<'a> {
    Global,
    Group(&'a str),
}

/// 处理 `/外链守卫`（及别名）内置管理指令。
pub async fn handle_content_guard_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    actor_level: PermissionLevel,
    target: &MessageTarget,
    args: &str,
) -> BuiltinCmdOutput {
    if actor_level < PermissionLevel::Admin {
        return BuiltinCmdOutput::warning(build_level_denied_card(
            "/外链守卫",
            PermissionLevel::Admin,
        ));
    }

    let tokens: Vec<&str> = args.split_whitespace().collect();
    let Some(sub_raw) = tokens.first().copied() else {
        return BuiltinCmdOutput::ok(build_status_card(state, bot_id, Some(target)).await);
    };
    let sub = sub_raw.to_ascii_lowercase();
    let rest = &tokens[1..];
    let current_group = extract_group_or_channel_id(Some(target));

    match sub.as_str() {
        "状态" | "status" | "view" | "show" => {
            BuiltinCmdOutput::ok(build_status_card(state, bot_id, Some(target)).await)
        }
        "白名单" | "whitelist" | "list" | "domains" => {
            BuiltinCmdOutput::ok(build_whitelist_card(state, bot_id, Some(target)).await)
        }
        "开启" | "on" | "enable" => {
            let Some((scope, _)) = parse_scope(rest, current_group) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "当前不在群聊中，请使用 `/外链守卫 开启 全局`",
                ));
            };
            apply_patch_cmd(
                state,
                bot_id,
                actor,
                Some(target),
                scope,
                ContentGuardPatch {
                    active: Some(Some(true)),
                    ..Default::default()
                },
                "enable",
            )
            .await
        }
        "关闭" | "off" | "disable" => {
            let Some((scope, _)) = parse_scope(rest, current_group) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "当前不在群聊中，请使用 `/外链守卫 关闭 全局`",
                ));
            };
            apply_patch_cmd(
                state,
                bot_id,
                actor,
                Some(target),
                scope,
                ContentGuardPatch {
                    active: Some(Some(false)),
                    ..Default::default()
                },
                "disable",
            )
            .await
        }
        "跟随全局" | "跟随" | "inherit" | "follow" => {
            let Some(gid) = current_group else {
                return BuiltinCmdOutput::warning(usage_card("仅可在群聊会话中设置「跟随全局」"));
            };
            apply_patch_cmd(
                state,
                bot_id,
                actor,
                Some(target),
                Scope::Group(gid),
                ContentGuardPatch {
                    active: Some(None),
                    ..Default::default()
                },
                "follow_global",
            )
            .await
        }
        "加白" | "allow" | "add" => {
            let Some((scope, domains)) = parse_scope(rest, current_group) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/外链守卫 加白 [全局|本群] <域名或URL...>",
                ));
            };
            let Ok(normalized) = parse_domain_args(domains) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/外链守卫 加白 [全局|本群] <合法域名或URL...>",
                ));
            };
            apply_patch_cmd(
                state,
                bot_id,
                actor,
                Some(target),
                scope,
                ContentGuardPatch {
                    add_allowed_domains: normalized,
                    ..Default::default()
                },
                "add_allow",
            )
            .await
        }
        "删白" | "unallow" | "del" | "remove" => {
            let Some((scope, domains)) = parse_scope(rest, current_group) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/外链守卫 删白 [全局|本群] <域名或URL...>",
                ));
            };
            let Ok(normalized) = parse_domain_args(domains) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/外链守卫 删白 [全局|本群] <合法域名或URL...>",
                ));
            };
            apply_patch_cmd(
                state,
                bot_id,
                actor,
                Some(target),
                scope,
                ContentGuardPatch {
                    remove_allowed_domains: normalized,
                    ..Default::default()
                },
                "remove_allow",
            )
            .await
        }
        "加黑" | "block" | "deny" => {
            let Some((scope, domains)) = parse_scope(rest, current_group) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/外链守卫 加黑 [全局|本群] <域名或URL...>",
                ));
            };
            let Ok(normalized) = parse_domain_args(domains) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/外链守卫 加黑 [全局|本群] <合法域名或URL...>",
                ));
            };
            apply_patch_cmd(
                state,
                bot_id,
                actor,
                Some(target),
                scope,
                ContentGuardPatch {
                    add_blocked_domains: normalized,
                    ..Default::default()
                },
                "add_block",
            )
            .await
        }
        "删黑" | "unblock" | "undeny" => {
            let Some((scope, domains)) = parse_scope(rest, current_group) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/外链守卫 删黑 [全局|本群] <域名或URL...>",
                ));
            };
            let Ok(normalized) = parse_domain_args(domains) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/外链守卫 删黑 [全局|本群] <合法域名或URL...>",
                ));
            };
            apply_patch_cmd(
                state,
                bot_id,
                actor,
                Some(target),
                scope,
                ContentGuardPatch {
                    remove_blocked_domains: normalized,
                    ..Default::default()
                },
                "remove_block",
            )
            .await
        }
        "禁言" | "mute" => {
            let Some((scope, vals)) = parse_scope(rest, current_group) else {
                return BuiltinCmdOutput::warning(usage_card("/外链守卫 禁言 [全局|本群] <秒数>"));
            };
            let Some(secs) = vals.first().and_then(|v| v.parse::<u64>().ok()) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "/外链守卫 禁言 [全局|本群] <秒数>（0 表示仅撤回不禁言）",
                ));
            };
            if secs > MAX_CONTENT_GUARD_MUTE_SECS {
                return BuiltinCmdOutput::warning(usage_card(&format!(
                    "禁言时长不能超过 {MAX_CONTENT_GUARD_MUTE_SECS} 秒（30 天）"
                )));
            }
            apply_patch_cmd(
                state,
                bot_id,
                actor,
                Some(target),
                scope,
                ContentGuardPatch {
                    mute_secs: Some(Some(secs)),
                    ..Default::default()
                },
                "set_mute",
            )
            .await
        }
        "卡片" | "cards" | "card" => {
            toggle_bool_subcmd(
                state,
                bot_id,
                actor,
                Some(target),
                current_group,
                rest,
                "/外链守卫 卡片 [全局|本群] <开|关>",
                "set_cards",
                |b| ContentGuardPatch {
                    block_cards: Some(Some(b)),
                    ..Default::default()
                },
            )
            .await
        }
        "文档" | "docs" | "doc" => {
            toggle_bool_subcmd(
                state,
                bot_id,
                actor,
                Some(target),
                current_group,
                rest,
                "/外链守卫 文档 [全局|本群] <开|关>",
                "set_docs",
                |b| ContentGuardPatch {
                    block_doc_links: Some(Some(b)),
                    ..Default::default()
                },
            )
            .await
        }
        "未知文档" | "unscannable" => {
            toggle_bool_subcmd(
                state,
                bot_id,
                actor,
                Some(target),
                current_group,
                rest,
                "/外链守卫 未知文档 [全局|本群] <开|关>",
                "set_unscannable_docs",
                |b| ContentGuardPatch {
                    block_unscannable_docs: Some(Some(b)),
                    ..Default::default()
                },
            )
            .await
        }
        "提醒" | "notify" => {
            toggle_bool_subcmd(
                state,
                bot_id,
                actor,
                Some(target),
                current_group,
                rest,
                "/外链守卫 提醒 [全局|本群] <开|关>",
                "set_notify",
                |b| ContentGuardPatch {
                    notify_on_action: Some(Some(b)),
                    ..Default::default()
                },
            )
            .await
        }
        "重置" | "reset" => {
            let Some((scope, _)) = parse_scope(rest, current_group) else {
                return BuiltinCmdOutput::warning(usage_card(
                    "当前不在群聊中，请使用 `/外链守卫 重置 全局`",
                ));
            };
            apply_patch_cmd(
                state,
                bot_id,
                actor,
                Some(target),
                scope,
                ContentGuardPatch {
                    reset: true,
                    ..Default::default()
                },
                "reset",
            )
            .await
        }
        _ => BuiltinCmdOutput::warning(usage_card(
            "/外链守卫 [状态|开启|关闭|跟随全局|白名单|加白|删白|加黑|删黑|禁言|卡片|文档|未知文档|提醒|重置]",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn toggle_bool_subcmd<F>(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    target: Option<&MessageTarget>,
    current_group: Option<&str>,
    rest: &[&str],
    usage: &str,
    audit_op: &str,
    build_patch: F,
) -> BuiltinCmdOutput
where
    F: FnOnce(bool) -> ContentGuardPatch,
{
    let Some((scope, vals)) = parse_scope(rest, current_group) else {
        return BuiltinCmdOutput::warning(usage_card(usage));
    };
    let Some(flag) = vals.first().copied().and_then(parse_on_off) else {
        return BuiltinCmdOutput::warning(usage_card(usage));
    };
    apply_patch_cmd(
        state,
        bot_id,
        actor,
        target,
        scope,
        build_patch(flag),
        audit_op,
    )
    .await
}

async fn apply_patch_cmd(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    target: Option<&MessageTarget>,
    scope: Scope<'_>,
    patch: ContentGuardPatch,
    audit_op: &str,
) -> BuiltinCmdOutput {
    let res = match scope {
        Scope::Global => update_global_override(state, bot_id, patch, actor).await,
        Scope::Group(gid) => update_group_override(state, bot_id, gid, patch, actor).await,
    };
    if let Err(err) = res {
        return BuiltinCmdOutput::error(error_card(&format!("保存外链守卫配置失败：{err}")));
    }
    let scope_target = match scope {
        Scope::Global => "global",
        Scope::Group(gid) => gid,
    };
    record_qq_audit(
        state,
        bot_id,
        actor,
        "qq.content_guard.update",
        scope_target,
        "ok",
        json!({ "op": audit_op, "scope": scope_target }),
    )
    .await;
    BuiltinCmdOutput::ok(build_status_card(state, bot_id, target).await)
}

/// 构造群聊内容守卫交互式状态卡片（严格满足企业级按钮规范：每行 `<= 3`、全卡仅 1 个 Primary）。
pub async fn build_status_card(
    state: &HostState,
    bot_id: &str,
    target: Option<&MessageTarget>,
) -> CardSpec {
    let group_id = extract_group_or_channel_id(target);
    let eff = resolve_effective_config(state, bot_id, group_id).await;

    let shanghai = FixedOffset::east_opt(8 * 3600).expect("UTC+8 fixed offset is always valid");
    let now_cn = Utc::now()
        .with_timezone(&shanghai)
        .format("%Y-%m-%d %H:%M:%S +08:00");

    let active_label = if eff.active { "防护中" } else { "已暂停" };
    let scope_desc = match (
        group_id,
        eff.group_override.as_ref().and_then(|o| o.active),
    ) {
        (Some(_), Some(true)) => "本群强制开启",
        (Some(_), Some(false)) => "本群强制关闭",
        (Some(_), None) => "本群跟随全局",
        (None, _) => "全局配置视图",
    };

    let mut preview = eff
        .allowed_domains
        .iter()
        .take(8)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if eff.allowed_domains.len() > 8 {
        preview.push_str(&format!(" 等 {} 项", eff.allowed_domains.len()));
    }

    let blocked_summary = if eff.blocked_domains.is_empty() {
        "无".to_owned()
    } else {
        truncate_chars(&eff.blocked_domains.join(", "), 120)
    };

    let cb_simple = |op: &str| match group_id {
        Some(gid) => format!("host:cg:{op}:{gid}"),
        None => format!("host:cg:{op}"),
    };
    // 按钮载荷携带明确目标值（`on`/`off`），避免重复点击历史旧卡片造成反向误操作。
    let cb_set = |op: &str, next_val: bool| {
        let v = if next_val { "on" } else { "off" };
        match group_id {
            Some(gid) => format!("host:cg:{op}:{v}:{gid}"),
            None => format!("host:cg:{op}:{v}"),
        }
    };

    let toggle_label = if group_id.is_some() {
        if eff.active { "关闭本群" } else { "开启本群" }
    } else if eff.global_active {
        "关闭全局"
    } else {
        "开启全局"
    };

    CardSpec::builder("群聊内容守卫状态")
        .tone(if eff.active {
            CardTone::Success
        } else {
            CardTone::Warning
        })
        .badge(active_label)
        .code_field("当前生效", format!("{}（{}）", on_off_zh(eff.active), scope_desc))
        .code_field("违规禁言", format_mute_zh(eff.mute_secs))
        .code_field(
            "拦截策略",
            format!(
                "卡片:{} · 文档外链:{} · 未知文档:{} · 提醒:{}",
                on_off_zh(eff.block_cards),
                on_off_zh(eff.block_doc_links),
                on_off_zh(eff.block_unscannable_docs),
                on_off_zh(eff.notify_on_action),
            ),
        )
        .code_field(
            "白名单域名",
            format!("共 {} 项（{}）", eff.allowed_domains.len(), preview),
        )
        .code_field(
            "黑名单域名",
            format!("共 {} 项（{}）", eff.blocked_domains.len(), blocked_summary),
        )
        .action_row(vec![
            CardButton::callback("cg_refresh", "刷新状态", cb_simple("view")).primary(),
            CardButton::callback("cg_toggle", toggle_label, cb_set("set_group", !eff.active)),
            CardButton::callback("cg_wl", "查看白名单", cb_simple("whitelist")),
        ])
        .action_row(vec![
            CardButton::callback(
                "cg_cards",
                if eff.block_cards { "卡片:开" } else { "卡片:关" },
                cb_set("set_cards", !eff.block_cards),
            ),
            CardButton::callback(
                "cg_docs",
                if eff.block_doc_links { "文档:开" } else { "文档:关" },
                cb_set("set_docs", !eff.block_doc_links),
            ),
            CardButton::callback(
                "cg_notify",
                if eff.notify_on_action { "提醒:开" } else { "提醒:关" },
                cb_set("set_notify", !eff.notify_on_action),
            ),
        ])
        .footnote(format!(
            "{now_cn} · 指令：/外链守卫 加白|删白|加黑|删黑|禁言|重置"
        ))
        .build()
}

/// 构造生效白名单与黑名单完整展示卡片。
pub async fn build_whitelist_card(
    state: &HostState,
    bot_id: &str,
    target: Option<&MessageTarget>,
) -> CardSpec {
    let group_id = extract_group_or_channel_id(target);
    let eff = resolve_effective_config(state, bot_id, group_id).await;

    let wl_body = if eff.allowed_domains.is_empty() {
        "（空）".to_owned()
    } else {
        eff.allowed_domains.join(" · ")
    };
    let bl_body = if eff.blocked_domains.is_empty() {
        "（空）".to_owned()
    } else {
        eff.blocked_domains.join(" · ")
    };

    let body = format!(
        "**生效白名单（{} 项）**\n{}\n\n**生效黑名单（{} 项，优先于白名单）**\n{}",
        eff.allowed_domains.len(),
        truncate_chars(&wl_body, 1400),
        eff.blocked_domains.len(),
        truncate_chars(&bl_body, 300),
    );

    let view_cb = match group_id {
        Some(gid) => format!("host:cg:view:{gid}"),
        None => "host:cg:view".to_owned(),
    };

    CardSpec::builder("外链守卫域名清单")
        .tone(CardTone::Info)
        .badge(format!("{} 白 / {} 黑", eff.allowed_domains.len(), eff.blocked_domains.len()))
        .body(body)
        .action_row(vec![
            CardButton::callback("cg_back", "返回状态", view_cb).primary(),
        ])
        .footnote("支持实时编辑：/外链守卫 加白 <域名> | /外链守卫 删白 <域名>")
        .build()
}

/// 处理 `host:cg:<op>[:on|off][:<group_id>]` 交互按钮回调。
pub async fn handle_interaction_action(
    state: &HostState,
    bot_id: &str,
    actor: &str,
    target: Option<&MessageTarget>,
    op: &str,
    target_val: Option<bool>,
    explicit_group_id: Option<&str>,
) -> CardSpec {
    if !state.config.content_guard.enabled {
        return usage_card("当前 Bot 未启用群聊内容守卫模块。");
    }
    let effective_group = explicit_group_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| extract_group_or_channel_id(target));
    let synthetic_target = effective_group.map(|gid| MessageTarget::Group {
        group_openid: gid.to_owned(),
    });
    let card_target = synthetic_target.as_ref().or(target);

    if op == "view" {
        return build_status_card(state, bot_id, card_target).await;
    }
    if op == "whitelist" {
        return build_whitelist_card(state, bot_id, card_target).await;
    }

    let Some(val) = target_val else {
        return build_status_card(state, bot_id, card_target).await;
    };
    let patch = match op {
        "set_group" => ContentGuardPatch {
            active: Some(Some(val)),
            ..Default::default()
        },
        "set_cards" => ContentGuardPatch {
            block_cards: Some(Some(val)),
            ..Default::default()
        },
        "set_docs" => ContentGuardPatch {
            block_doc_links: Some(Some(val)),
            ..Default::default()
        },
        "set_notify" => ContentGuardPatch {
            notify_on_action: Some(Some(val)),
            ..Default::default()
        },
        _ => return build_status_card(state, bot_id, card_target).await,
    };

    let scope = match effective_group {
        Some(gid) => Scope::Group(gid),
        None => Scope::Global,
    };
    let save_res = match scope {
        Scope::Global => update_global_override(state, bot_id, patch, actor).await,
        Scope::Group(gid) => update_group_override(state, bot_id, gid, patch, actor).await,
    };
    if let Err(err) = save_res {
        return error_card(&format!("更新外链守卫状态失败：{err}"));
    }
    build_status_card(state, bot_id, card_target).await
}

fn parse_scope<'a, 'b>(
    tokens: &'a [&'b str],
    current_group: Option<&'b str>,
) -> Option<(Scope<'b>, &'a [&'b str])> {
    if let Some(first) = tokens.first().copied() {
        match first.to_ascii_lowercase().as_str() {
            "全局" | "global" => return Some((Scope::Global, &tokens[1..])),
            "本群" | "群" | "group" => {
                let gid = current_group?;
                return Some((Scope::Group(gid), &tokens[1..]));
            }
            _ => {}
        }
    }
    match current_group {
        Some(gid) => Some((Scope::Group(gid), tokens)),
        None => Some((Scope::Global, tokens)),
    }
}

fn parse_domain_args(args: &[&str]) -> Result<Vec<String>, ()> {
    if args.is_empty() {
        return Err(());
    }
    let mut out = Vec::with_capacity(args.len());
    for raw in args {
        for part in raw.split([',', '，']) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(norm) = normalize_domain_entry(trimmed) else {
                return Err(());
            };
            out.push(norm);
        }
    }
    if out.is_empty() { Err(()) } else { Ok(out) }
}

fn parse_on_off(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "on" | "true" | "enable" | "yes" | "开" | "开启" => Some(true),
        "0" | "off" | "false" | "disable" | "no" | "关" | "关闭" => Some(false),
        _ => None,
    }
}

const fn on_off_zh(flag: bool) -> &'static str {
    if flag { "开启" } else { "关闭" }
}

pub(crate) fn format_mute_zh(secs: u64) -> String {
    if secs == 0 {
        return "仅撤回不禁言".to_owned();
    }
    if secs % 86_400 == 0 {
        format!("{} 天", secs / 86_400)
    } else if secs % 3_600 == 0 {
        format!("{} 小时", secs / 3_600)
    } else if secs % 60 == 0 {
        format!("{} 分钟", secs / 60)
    } else {
        format!("{secs} 秒")
    }
}
