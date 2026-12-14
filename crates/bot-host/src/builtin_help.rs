//! 宿主分权限 & 访问控制联动 `/help [模块]` 帮助菜单渲染（使用 `body_markdown_raw`，严禁 GFM 表格与 `[plugin_id]` 噪点）。
//!
//! 安全不变量：
//! - 按四级权限（`User` / `Trusted` / `Admin` / `SuperAdmin`）在数据收集阶段即彻底排除超出
//!   调用者当前等级的指令与子命令，无论无参 `/help`、`/help admin` 还是关键词筛选均**零越权泄漏**。
//! - 按三维度访问控制策略（全局 / 当前群聊 / 当前用户）自动隐藏对当前调用者被禁用的指令。
//! - 所有动态来自插件注册表的命令/用法/描述均经行内代码清洗或 [`escape_qq_markdown`] 防注入。

use bot_core::{AccessPolicyRuleRecord, BanRecord, HelpEntry};
use bot_rpc_schema::PermissionLevel;
use chrono::{DateTime, Utc};
use qq_official_types::{CardButton, CardSpec, CardTone, MessageTarget, escape_qq_markdown};

use crate::access_policy::{
    canonicalize_command, evaluate_access_policy_full, extract_group_or_channel_id,
};
use crate::oauth_ui::resolve_bot_name;
use crate::state::HostState;

const HELP_BODY_MAX_CHARS: usize = 3200;

struct HelpItem {
    cmd: String,
    desc: String,
    search_tags: String,
    min_level: PermissionLevel,
}

struct HelpGroup {
    id: &'static str,
    title: &'static str,
    items: Vec<HelpItem>,
}

/// 兼容旧调用方的同步版本：按 `is_admin` 映射为 `Admin` / `User` 并仅应用静态 `[access_control]` 规则。
#[must_use]
pub fn build_help_card(
    state: &HostState,
    bot_id: &str,
    is_admin: bool,
    filter_args: &str,
) -> CardSpec {
    let level = if is_admin {
        PermissionLevel::Admin
    } else {
        PermissionLevel::User
    };
    build_help_card_with_policy(state, bot_id, "", level, None, &[], filter_args)
}

/// 异步读取动态访问控制规则与活跃封禁表，为指定调用者与会话上下文构造 `/help [模块]` 卡片。
pub async fn build_help_card_for_actor(
    state: &HostState,
    bot_id: &str,
    actor_openid: &str,
    actor_level: PermissionLevel,
    target: Option<&MessageTarget>,
    filter_args: &str,
) -> CardSpec {
    let now = Utc::now();
    let db_rules = state
        .store
        .list_access_rules(bot_id)
        .await
        .unwrap_or_default();
    let active_bans = state
        .store
        .list_active_bans(bot_id, now)
        .await
        .unwrap_or_default();
    let group_id = extract_group_or_channel_id(target);
    build_help_card_with_policy_full(
        state,
        bot_id,
        actor_openid,
        actor_level,
        group_id,
        &db_rules,
        &active_bans,
        now,
        filter_args,
    )
}

/// 基于预加载的动态访问控制规则构造 `/help [模块]` 卡片（纯内存计算，便于单测）。
#[must_use]
pub fn build_help_card_with_policy(
    state: &HostState,
    bot_id: &str,
    actor_openid: &str,
    actor_level: PermissionLevel,
    group_or_channel_id: Option<&str>,
    db_rules: &[AccessPolicyRuleRecord],
    filter_args: &str,
) -> CardSpec {
    build_help_card_with_policy_full(
        state,
        bot_id,
        actor_openid,
        actor_level,
        group_or_channel_id,
        db_rules,
        &[],
        Utc::now(),
        filter_args,
    )
}

/// 基于预加载的动态访问控制规则与活跃封禁记录构造 `/help [模块]` 卡片。
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_help_card_with_policy_full(
    state: &HostState,
    bot_id: &str,
    actor_openid: &str,
    actor_level: PermissionLevel,
    group_or_channel_id: Option<&str>,
    db_rules: &[AccessPolicyRuleRecord],
    active_bans: &[BanRecord],
    now: DateTime<Utc>,
    filter_args: &str,
) -> CardSpec {
    let bot_name = resolve_bot_name(state);
    let badge = actor_level.display_zh();
    let is_plain_user = actor_level == PermissionLevel::User;
    let is_admin = actor_level.is_admin();
    let filter = filter_args
        .split_whitespace()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if !is_admin
        && matches!(
            filter.as_deref(),
            Some("admin" | "ops" | "sys" | "system" | "管理" | "运维")
        )
    {
        let mut b = CardSpec::builder("帮助菜单")
            .tone(CardTone::Info)
            .summary_quote("管理员菜单仅对已授权管理员开放，发送 /help 查看可用指令。");
        if !is_plain_user {
            b = b.badge(badge).footnote("发送 /perm 查看当前权限等级");
        } else {
            b = b.footnote("发送 /help <模块> 按分组筛选");
        }
        return b.build();
    }

    let is_cmd_visible = |raw_cmd: &str, min_level: PermissionLevel| -> bool {
        if min_level > actor_level {
            return false;
        }
        let canonical = canonicalize_command(state, bot_id, raw_cmd);
        evaluate_access_policy_full(
            state,
            bot_id,
            actor_openid,
            actor_level,
            group_or_channel_id,
            &canonical,
            db_rules,
            active_bans,
            now,
        )
        .is_allowed()
    };

    let entries = state.router.help_entries(Some(bot_id), None);
    let gh_entry = entries.iter().find(|e| is_github_entry(e));
    // 未加载 GitHub 插件且宿主 GitHub 模块全部关闭时，帮助菜单不展示任何 GitHub 指令。
    let gh_enabled = gh_entry.is_some()
        || state.config.github.enabled
        || state.github_verify.is_enabled();

    let mut groups: Vec<HelpGroup> = Vec::new();

    // 1. 基础指令（均按访问控制过滤）
    let status_desc = if is_admin {
        "查看运行状态与收发、异常及安装统计"
    } else {
        "查看机器人运行状态"
    };
    let mut basic_items = Vec::new();
    for (raw, usage, desc, tags, lvl) in [
        (
            "/help",
            "/help [模块]",
            "查看可用指令菜单",
            "basic base help 基础",
            PermissionLevel::User,
        ),
        (
            "/ping",
            "/ping",
            "查看处理耗时与 QQ 接口延迟",
            "basic base ping 基础",
            PermissionLevel::User,
        ),
        (
            "/status",
            "/status",
            status_desc,
            "basic base status 状态 基础",
            PermissionLevel::User,
        ),
        (
            "/perm",
            "/perm",
            "查看我的权限等级",
            "basic base perm role 权限 基础",
            PermissionLevel::User,
        ),
        (
            "/cancel",
            "/cancel",
            "退出当前多轮对话会话",
            "basic base cancel 基础",
            PermissionLevel::User,
        ),
    ] {
        if is_cmd_visible(raw, lvl) {
            basic_items.push(item(usage, desc, tags, lvl));
        }
    }
    if !basic_items.is_empty() {
        groups.push(HelpGroup {
            id: "basic",
            title: "基础指令",
            items: basic_items,
        });
    }

    // 2. GitHub 公开验证指令（已注册无空格 `/gh-*` 快捷指令时优先仅展示快捷指令，避免重复刷屏；离线兜底时回退 `/gh` 子命令）
    let mut gh_shortcut_items = Vec::new();
    for entry in &entries {
        if is_github_entry(entry) || !is_github_shortcut_entry(entry) {
            continue;
        }
        if is_cmd_visible(&entry.command, entry.min_level) {
            gh_shortcut_items.push(plugin_entry_to_item(entry));
        }
    }
    let gh_public_items = if !gh_shortcut_items.is_empty() {
        gh_shortcut_items
    } else if gh_enabled && is_cmd_visible("/gh", PermissionLevel::User) {
        collect_github_public_items(gh_entry, actor_level)
    } else {
        Vec::new()
    };
    let has_gh_public = !gh_public_items.is_empty();
    if has_gh_public {
        groups.push(HelpGroup {
            id: "gh_public",
            title: "GitHub 验证",
            items: gh_public_items,
        });
    }

    // 3. 娱乐与工具（非 GitHub 且 `min_level < Admin` 的插件指令）
    let mut tool_items = Vec::new();
    for entry in &entries {
        if is_github_entry(entry) || is_github_shortcut_entry(entry) || entry.min_level.is_admin() {
            continue;
        }
        if is_cmd_visible(&entry.command, entry.min_level) {
            tool_items.push(plugin_entry_to_item(entry));
        }
    }
    if !tool_items.is_empty() {
        groups.push(HelpGroup {
            id: "tools",
            title: "娱乐与工具",
            items: tool_items,
        });
    }

    // 4. 管理员及以上专属分组
    if is_admin {
        if gh_enabled && is_cmd_visible("/gh", PermissionLevel::Admin) {
            let gh_admin_items = collect_github_admin_items(gh_entry, actor_level);
            if !gh_admin_items.is_empty() {
                groups.push(HelpGroup {
                    id: "gh_admin",
                    title: "GitHub 管理与协作",
                    items: gh_admin_items,
                });
            }
        }

        let mut ops_items = Vec::new();
        for (raw, usage, desc, tags, lvl) in [
            (
                "/plugin",
                "/plugin <动作>",
                "管理托管插件（list / info / start / stop / reload）",
                "admin ops sys plugin plugins 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/quota",
                "/quota",
                "查看当前会话主动推送配额",
                "admin ops sys quota 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/inbox",
                "/inbox",
                "拉取当前会话待读主动通知",
                "admin ops sys inbox 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/stats",
                "/stats [范围|指令]",
                "按日期查询各指令调用、报错、警告与跳过统计",
                "admin ops sys stats 统计 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/perm",
                "/perm list|set|revoke",
                "管理用户动态权限（受严格等级支配保护）",
                "admin ops sys perm role 权限 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/cmd",
                "/cmd list|group-*|user-*",
                "管理群聊/用户级指令禁用与忽略规则",
                "admin ops sys cmd disable 禁用 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/cmd",
                "/cmd disable|enable <指令>",
                "全局禁用或恢复指定指令（支持覆写静态禁用）",
                "admin ops sys cmd disable super 禁用 超管 运维 管理",
                PermissionLevel::SuperAdmin,
            ),
            (
                "/ban",
                "/ban <user|group> <ID|here> [时长]",
                "封禁指定用户或群聊（支持限时与永久）",
                "admin ops sys ban 封禁 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/bans",
                "/bans",
                "查看当前生效的用户与群聊封禁列表",
                "admin ops sys ban bans 封禁 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/unban",
                "/unban </指令|user|group> <目标>",
                "超管一键解禁静态/动态禁用或解封目标并清零限流",
                "admin ops sys unban super 解封 解禁 超管 运维 管理",
                PermissionLevel::SuperAdmin,
            ),
            (
                "/ratelimit",
                "/ratelimit [list|set|del|reset]",
                "查看或管理命令滑动窗口速率限制",
                "admin ops sys ratelimit rl 限流 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/settings",
                "/settings [免@|免前缀|本群免@|本群免前缀]",
                "查看或实时切换免 @ 响应与免 / 前缀触发设置",
                "admin ops sys settings config 设置 触发 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/errors",
                "/报错 [列表|详情|处理|通知|忽略|清理]",
                "查看用户上报的报错工单、处置故障并按需通知修复",
                "admin ops sys errors err bugs 报错 故障 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/入群验证",
                "/入群验证 [状态|开启|关闭|自检]",
                "管理本群新成员入群 GitHub 自动禁言验证与超时移出",
                "admin ops sys join-gate verify 入群验证 进群验证 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/外链守卫",
                "/外链守卫 [状态|开启|关闭|白名单|加白|删白|加黑|禁言]",
                "管理群聊外链、未放行卡片与含外链文档自动撤回禁言守卫",
                "admin ops sys guard adguard 外链守卫 防广告 反广告 运维 管理",
                PermissionLevel::Admin,
            ),
            (
                "/发版推送",
                "/发版推送 [测试 [tag|latest] [强制]|状态]",
                "把 GitHub 新版本安装包推送到当前群（测试）或查看推送记录",
                "admin ops sys release releasepush 发版 推送 安装包 运维 管理",
                PermissionLevel::SuperAdmin,
            ),
        ] {
            if raw == "/入群验证" && !state.github_verify.is_enabled() {
                continue;
            }
            if raw == "/外链守卫" && !state.config.content_guard.enabled {
                continue;
            }
            if raw == "/发版推送" && !state.config.release_push.enabled {
                continue;
            }
            if is_cmd_visible(raw, lvl) {
                ops_items.push(item(usage, desc, tags, lvl));
            }
        }

        for entry in &entries {
            if is_github_entry(entry)
                || is_github_shortcut_entry(entry)
                || !entry.min_level.is_admin()
            {
                continue;
            }
            if is_cmd_visible(&entry.command, entry.min_level) {
                ops_items.push(plugin_entry_to_item(entry));
            }
        }

        if !ops_items.is_empty() {
            groups.push(HelpGroup {
                id: "ops",
                title: "系统运维与调试",
                items: ops_items,
            });
        }
    }

    // 5. 应用可选模块/关键词筛选（仅在已按权限与访问控制裁剪的 `groups` 中筛选）
    let visible_groups = apply_filter(groups, filter.as_deref());
    let total_count: usize = visible_groups.iter().map(|g| g.items.len()).sum();

    if total_count == 0 {
        let mut b = CardSpec::builder("帮助菜单")
            .tone(CardTone::Info)
            .summary_quote("未找到匹配的可用指令，发送 /help 查看全部可用指令。");
        if !is_plain_user {
            b = b.badge(badge).footnote("发送 /perm 查看当前权限等级");
        } else {
            b = b.footnote("发送 /help <模块> 按分组筛选");
        }
        return b.build();
    }

    let summary = if is_plain_user {
        format!("{bot_name} · 共 {total_count} 项可用指令")
    } else {
        format!(
            "{bot_name} · 当前身份：{badge}（{}级） · 共 {total_count} 项可用指令",
            actor_level.numeric()
        )
    };

    let body = visible_groups
        .iter()
        .map(render_group_markdown)
        .collect::<Vec<_>>()
        .join("\n\n");

    let gh_visible = has_gh_public || (gh_enabled && is_cmd_visible("/gh", PermissionLevel::User));
    let footnote = if is_plain_user {
        if gh_visible {
            "发送 /gh help 查看 GitHub 详细说明"
        } else {
            "发送 /help <模块> 按分组筛选"
        }
    } else if gh_visible {
        "发送 /gh help 查看 GitHub 详细说明 · 发送 /perm 查看权限"
    } else {
        "发送 /perm 查看当前权限等级"
    };

    let mut builder = CardSpec::builder("帮助菜单")
        .tone(CardTone::Info)
        .summary_quote(summary)
        .body_markdown_raw(body)
        .body_max_chars(HELP_BODY_MAX_CHARS);
    if !is_plain_user {
        builder = builder.badge(badge);
    }
    let first_row = if is_plain_user {
        vec![
            CardButton::callback("help_status", "运行状态", "host:status").primary(),
            CardButton::callback("help_ping", "延迟探测", "host:ping"),
            CardButton::callback("help_refresh", "刷新菜单", "host:help"),
        ]
    } else {
        vec![
            CardButton::callback("help_status", "运行状态", "host:status").primary(),
            CardButton::callback("help_ping", "延迟探测", "host:ping"),
            CardButton::callback("help_perm", "我的权限", "host:perm:me"),
        ]
    };
    builder = builder.action_row(first_row);
    if is_admin {
        builder = builder.action_row(vec![
            CardButton::callback("help_stats", "今日统计", "host:stats:today"),
            CardButton::callback("help_cmd", "禁用规则", "host:cmd:list"),
            CardButton::callback("help_rl", "速率限制", "host:rl:list"),
        ]);
    }
    if actor_level == PermissionLevel::SuperAdmin {
        builder = builder.action_row(vec![
            CardButton::callback("help_bans", "封禁列表", "host:ban:list"),
            CardButton::callback("help_perms", "权限列表", "host:perm:list"),
            CardButton::callback("help_cfg", "触发设置", "host:cfg:show"),
        ]);
    }
    builder.footnote(footnote).build()
}

fn collect_github_public_items(
    gh_entry: Option<&HelpEntry>,
    actor_level: PermissionLevel,
) -> Vec<HelpItem> {
    if let Some(entry) = gh_entry
        && !entry.subcommands.is_empty()
    {
        return entry
            .subcommands
            .iter()
            .filter(|s| {
                let lvl = s.effective_min_level();
                !lvl.is_admin() && lvl <= actor_level
            })
            .map(|s| {
                let name = s.name.trim();
                let cmd = if name.is_empty() {
                    "/gh".to_owned()
                } else {
                    format!("/gh {name}")
                };
                let desc = non_empty_desc(&s.description, "GitHub 验证指令");
                item(
                    &cmd,
                    desc,
                    "gh github git verify 验证",
                    s.effective_min_level(),
                )
            })
            .collect();
    }
    vec![
        item(
            "/gh verify",
            "发起只读 GitHub 活跃度验证",
            "gh github verify 验证",
            PermissionLevel::User,
        ),
        item(
            "/gh verify-confirm <短码>",
            "群聊回填 6 位验证短码",
            "gh github verify confirm vconfirm 验证",
            PermissionLevel::User,
        ),
        item(
            "/gh check",
            "查看本人验证状态",
            "gh github check verify 验证",
            PermissionLevel::User,
        ),
        item(
            "/gh verify-repo list",
            "查看指定验证仓库列表",
            "gh github verify-repo vrepo list 验证",
            PermissionLevel::User,
        ),
    ]
}

fn collect_github_admin_items(
    gh_entry: Option<&HelpEntry>,
    actor_level: PermissionLevel,
) -> Vec<HelpItem> {
    if let Some(entry) = gh_entry
        && !entry.subcommands.is_empty()
    {
        return entry
            .subcommands
            .iter()
            .filter(|s| {
                let lvl = s.effective_min_level();
                lvl.is_admin() && lvl <= actor_level
            })
            .map(|s| {
                let name = s.name.trim();
                let cmd = format!("/gh {name}");
                let desc = non_empty_desc(&s.description, "GitHub 管理指令");
                item(
                    &cmd,
                    desc,
                    "gh github git admin 管理",
                    s.effective_min_level(),
                )
            })
            .collect();
    }
    vec![
        item(
            "/gh bind",
            "绑定管理员 GitHub 账号",
            "gh github admin bind 管理",
            PermissionLevel::Admin,
        ),
        item(
            "/gh confirm <短码>",
            "群聊回填绑定确认短码",
            "gh github admin confirm 管理",
            PermissionLevel::Admin,
        ),
        item(
            "/gh whoami",
            "查看当前账号绑定状态",
            "gh github admin whoami status 管理",
            PermissionLevel::Admin,
        ),
        item(
            "/gh unbind",
            "解除当前账号绑定",
            "gh github admin unbind 管理",
            PermissionLevel::Admin,
        ),
        item(
            "/gh check <用户ID>",
            "查询指定用户验证状态",
            "gh github admin check 管理",
            PermissionLevel::Admin,
        ),
        item(
            "/gh verify-repo add/remove <owner/repo>",
            "增删指定验证仓库",
            "gh github admin verify-repo vrepo 管理",
            PermissionLevel::Admin,
        ),
    ]
}

fn plugin_entry_to_item(entry: &HelpEntry) -> HelpItem {
    let base = entry.command.trim();
    let usage = entry
        .usage
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cmd = match usage {
        None => base.to_owned(),
        Some(u) if u.eq_ignore_ascii_case(base) => base.to_owned(),
        Some(u)
            if u.len() > base.len()
                && u.get(..base.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(base))
                && u[base.len()..]
                    .chars()
                    .next()
                    .is_some_and(char::is_whitespace) =>
        {
            u.to_owned()
        }
        Some(u) => format!("{base} {u}"),
    };
    let desc = non_empty_desc(&entry.description, "插件指令");
    let cat = entry.category.as_deref().unwrap_or("");
    let aliases = entry.aliases.join(" ");
    let tags = format!("{} {} {aliases} {cat}", entry.plugin_id, entry.command);
    item(&cmd, desc, &tags, entry.min_level)
}

fn apply_filter(groups: Vec<HelpGroup>, filter: Option<&str>) -> Vec<HelpGroup> {
    let Some(key) = filter else {
        return groups;
    };
    match key {
        "all" | "全部" => groups,
        "basic" | "base" | "基础" => groups.into_iter().filter(|g| g.id == "basic").collect(),
        "gh" | "github" | "git" | "verify" | "验证" => groups
            .into_iter()
            .filter(|g| matches!(g.id, "gh_public" | "gh_admin"))
            .collect(),
        "tool" | "tools" | "fun" | "util" | "utility" | "工具" | "娱乐" => {
            groups.into_iter().filter(|g| g.id == "tools").collect()
        }
        "admin" | "ops" | "sys" | "system" | "管理" | "运维" => groups
            .into_iter()
            .filter(|g| matches!(g.id, "gh_admin" | "ops"))
            .collect(),
        other => groups
            .into_iter()
            .filter_map(|mut g| {
                if g.title.to_ascii_lowercase().contains(other) {
                    return Some(g);
                }
                g.items.retain(|it| {
                    it.cmd.to_ascii_lowercase().contains(other)
                        || it.desc.to_ascii_lowercase().contains(other)
                        || it.search_tags.to_ascii_lowercase().contains(other)
                });
                (!g.items.is_empty()).then_some(g)
            })
            .collect(),
    }
}

fn render_group_markdown(group: &HelpGroup) -> String {
    let mut lines = Vec::with_capacity(group.items.len() + 1);
    lines.push(format!("**{}**", escape_qq_markdown(group.title)));
    for it in &group.items {
        let safe_cmd = sanitize_inline_code(&it.cmd);
        let safe_desc = escape_qq_markdown(&it.desc.replace(['\r', '\n'], " "));
        let tag = level_tag_zh(it.min_level);
        if tag.is_empty() {
            lines.push(format!("- `{safe_cmd}`  {safe_desc}"));
        } else {
            lines.push(format!("- `{safe_cmd}` {tag} {safe_desc}"));
        }
    }
    lines.join("\n")
}

fn level_tag_zh(level: PermissionLevel) -> &'static str {
    match level {
        PermissionLevel::User => "",
        PermissionLevel::Trusted => "[进阶]",
        PermissionLevel::Admin => "[管理]",
        PermissionLevel::SuperAdmin => "[超管]",
    }
}

fn sanitize_inline_code(raw: &str) -> String {
    raw.trim().replace('`', "'").replace(['\r', '\n'], " ")
}

fn non_empty_desc<'a>(raw: &'a str, fallback: &'a str) -> &'a str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    }
}

fn item(cmd: &str, desc: &str, tags: &str, min_level: PermissionLevel) -> HelpItem {
    HelpItem {
        cmd: cmd.to_owned(),
        desc: desc.to_owned(),
        search_tags: tags.to_owned(),
        min_level,
    }
}

pub(crate) fn is_github_entry(entry: &HelpEntry) -> bool {
    let primary = entry.command.trim_start_matches('/');
    primary.eq_ignore_ascii_case("gh")
        || primary.eq_ignore_ascii_case("github")
        || entry.aliases.iter().any(|a| {
            let t = a.trim_start_matches('/');
            t.eq_ignore_ascii_case("gh") || t.eq_ignore_ascii_case("github")
        })
}

fn is_github_shortcut_entry(entry: &HelpEntry) -> bool {
    entry.category.as_deref() == Some("GitHub 验证")
        && !is_github_entry(entry)
        && !entry.min_level.is_admin()
}
