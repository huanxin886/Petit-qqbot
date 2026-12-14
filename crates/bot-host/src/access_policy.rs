//! 三维度指令禁用/忽略判定引擎（指令本身 × 群聊/频道 × 用户）、指令规范化与严格等级支配校验。

use bot_core::{
    AccessPolicyRuleRecord, AccessScope, BanRecord, DisableActionMode, METRIC_SKIPPED,
    beijing_today_str, is_protected_admin_command, normalize_command_name,
};
use bot_rpc_schema::{
    EventEnvelope, MessageBody, PermissionLevel, QqInteractionAckParams, QqSendParams,
};
use chrono::{DateTime, Utc};
use qq_official_types::{CardSpec, CardTone, InteractionAckCode, MessageTarget, RenderMode};

use crate::state::HostState;

/// 三维度访问控制判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessDecision {
    /// 放行。
    Allow,
    /// 命中禁用规则。
    Blocked {
        scope: AccessScope,
        mode: DisableActionMode,
        reason: Option<String>,
        source: &'static str,
    },
}

impl AccessDecision {
    /// 是否允许执行。
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// 剥离 QQ 群聊/频道消息前导 `@Bot` 提及标签（`<@!...>` / `<@...>`）。
#[must_use]
pub fn strip_leading_mentions(raw: &str) -> &str {
    let mut s = raw.trim_start();
    while s.starts_with("<@") {
        let Some(end) = s.find('>') else {
            break;
        };
        s = s[end + 1..].trim_start();
    }
    s.trim_end()
}

/// 按宿主配置的 `command_prefixes` 解析首指令 token 与剩余参数（已去前导 `@` 提及）。
#[must_use]
pub fn extract_prefixed_command<'a>(
    raw_text: &'a str,
    prefixes: &[String],
) -> Option<(String, &'a str)> {
    let cleaned = strip_leading_mentions(raw_text);
    for p in prefixes {
        if let Some(rest) = cleaned.strip_prefix(p.as_str()) {
            let trimmed = rest.trim_start();
            if trimmed.is_empty() {
                return None;
            }
            let (cmd, tail) = match trimmed.find(char::is_whitespace) {
                Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
                None => (trimmed, ""),
            };
            return Some((cmd.to_ascii_lowercase(), tail));
        }
    }
    None
}

/// 提取消息目标的群/频道维度 ID（`group_openid` 或 `channel_id`）。
#[must_use]
pub fn extract_group_or_channel_id(target: Option<&MessageTarget>) -> Option<&str> {
    match target {
        Some(MessageTarget::Group { group_openid }) if !group_openid.trim().is_empty() => {
            Some(group_openid.trim())
        }
        Some(MessageTarget::Channel { channel_id }) if !channel_id.trim().is_empty() => {
            Some(channel_id.trim())
        }
        _ => None,
    }
}

/// 结合宿主内置指令别名表与在线插件路由表，将任意用户输入/规则指令名归一化为规范主指令名
/// （小写 + 前导 `/`，例如 `/星布登录` -> `/米游社`、`/商人` -> `/市集`、`/权限` -> `/perm`）。
///
/// 彻底杜绝通过别名绕过禁用或分散按日统计。
#[must_use]
pub fn canonicalize_command(state: &HostState, bot_id: &str, raw_cmd: &str) -> String {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "*" {
        return "*".to_owned();
    }

    let mut stripped = trimmed;
    for p in &state.config.routing.command_prefixes {
        if let Some(rest) = stripped.strip_prefix(p.as_str()) {
            stripped = rest;
            break;
        }
    }
    if let Some(rest) = stripped.strip_prefix('/') {
        stripped = rest;
    }
    let key = stripped.trim().to_ascii_lowercase();
    if key.is_empty() {
        return String::new();
    }

    match key.as_str() {
        "help" => return "/help".to_owned(),
        "ping" => return "/ping".to_owned(),
        "status" => return "/status".to_owned(),
        "cancel" => return "/cancel".to_owned(),
        "plugin" | "plugins" => return "/plugin".to_owned(),
        "quota" => return "/quota".to_owned(),
        "inbox" => return "/inbox".to_owned(),
        "perm" | "权限" | "role" => return "/perm".to_owned(),
        "cmd" | "禁用" | "disable" => return "/cmd".to_owned(),
        "stats" | "统计" | "cmd-stats" => return "/stats".to_owned(),
        "ban" | "封禁" => return "/ban".to_owned(),
        "bans" | "封禁列表" => return "/bans".to_owned(),
        "unban" | "解封" | "解禁" | "解ban" => return "/unban".to_owned(),
        "ratelimit" | "限流" | "rl" => return "/ratelimit".to_owned(),
        "settings" | "设置" | "config" => return "/settings".to_owned(),
        "errors" | "err" | "bugs" | "报错" => return "/errors".to_owned(),
        "外链守卫" | "防广告" | "反广告" | "adguard" | "guard"
            if state.config.content_guard.enabled =>
        {
            return "/外链守卫".to_owned();
        }
        "gh" | "github" => {
            return state
                .router
                .resolve_canonical_command(bot_id, &key)
                .unwrap_or_else(|| "/gh".to_owned());
        }
        _ => {}
    }

    if let Some(plugin_canonical) = state.router.resolve_canonical_command(bot_id, &key) {
        return plugin_canonical;
    }

    normalize_command_name(&key)
}

/// 严格错误传播版本的三维度访问控制判定（存储异常向上返回，供管理入口 fail-closed 使用）。
pub async fn evaluate_access_policy_checked(
    state: &HostState,
    bot_id: &str,
    actor_openid: &str,
    actor_level: PermissionLevel,
    group_or_channel_id: Option<&str>,
    raw_or_canonical_cmd: &str,
) -> Result<AccessDecision, bot_core::CoreError> {
    let now = Utc::now();
    let db_rules = state.store.list_access_rules(bot_id).await?;
    let active_bans = state.store.list_active_bans(bot_id, now).await?;
    Ok(evaluate_access_policy_full(
        state,
        bot_id,
        actor_openid,
        actor_level,
        group_or_channel_id,
        raw_or_canonical_cmd,
        &db_rules,
        &active_bans,
        now,
    ))
}

/// 异步读取指定 Bot 动态规则与活跃封禁表并执行三维度访问控制判定。
pub async fn evaluate_access_policy_async(
    state: &HostState,
    bot_id: &str,
    actor_openid: &str,
    actor_level: PermissionLevel,
    group_or_channel_id: Option<&str>,
    raw_or_canonical_cmd: &str,
) -> AccessDecision {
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
    evaluate_access_policy_full(
        state,
        bot_id,
        actor_openid,
        actor_level,
        group_or_channel_id,
        raw_or_canonical_cmd,
        &db_rules,
        &active_bans,
        now,
    )
}

/// 兼容旧签名的纯内存三维度判定（不含动态 `ban_records`）。
#[must_use]
pub fn evaluate_access_policy(
    state: &HostState,
    bot_id: &str,
    actor_openid: &str,
    actor_level: PermissionLevel,
    group_or_channel_id: Option<&str>,
    raw_or_canonical_cmd: &str,
    db_rules: &[AccessPolicyRuleRecord],
) -> AccessDecision {
    evaluate_access_policy_full(
        state,
        bot_id,
        actor_openid,
        actor_level,
        group_or_channel_id,
        raw_or_canonical_cmd,
        db_rules,
        &[],
        Utc::now(),
    )
}

/// 确定性三维度访问控制判定器（融合 DB `mode=allow` 显式放行覆写、静态禁用与 `ban_records`）。
///
/// 判定顺序：
/// 1. **全局指令维度（`global`）**：DB `allow` 覆写优先放行静态禁用；保护超管的 `/cmd`/`/perm`/`/unban`。
/// 2. **群聊/频道维度（`group`）**：活跃群封禁优先拦截；DB `allow` 覆写优先放行静态群黑名单；不锁死超管保命命令。
/// 3. **用户维度（`user`）**：`SuperAdmin` 恒豁免；活跃用户封禁优先拦截；DB `allow` 覆写优先放行静态用户黑名单。
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_access_policy_full(
    state: &HostState,
    bot_id: &str,
    actor_openid: &str,
    actor_level: PermissionLevel,
    group_or_channel_id: Option<&str>,
    raw_or_canonical_cmd: &str,
    db_rules: &[AccessPolicyRuleRecord],
    active_bans: &[BanRecord],
    now: DateTime<Utc>,
) -> AccessDecision {
    let canonical_cmd = canonicalize_command(state, bot_id, raw_or_canonical_cmd);
    if canonical_cmd.is_empty() {
        return AccessDecision::Allow;
    }

    let cfg = &state.config.access_control;
    let is_super = actor_level == PermissionLevel::SuperAdmin;
    let is_lifeline = is_protected_admin_command(&canonical_cmd);

    // 1. 全局指令维度（保护超管的 /cmd /perm /unban 不被锁死）
    if !(is_super && is_lifeline)
        && let Some(d) = eval_cmd_dimension(
            state,
            bot_id,
            AccessScope::Global,
            "",
            &canonical_cmd,
            &cfg.disabled_commands,
            "config.disabled_commands",
            db_rules,
            active_bans,
            now,
        )
    {
        return d;
    }

    // 2. 群聊/频道维度（先查活跃群封禁，再查 DB 规则/Allow 覆写，最后查静态配置）
    if !(is_super && is_lifeline)
        && let Some(gid) = group_or_channel_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some(d) = eval_cmd_dimension(
            state,
            bot_id,
            AccessScope::Group,
            gid,
            &canonical_cmd,
            &cfg.disabled_groups,
            "config.disabled_groups",
            db_rules,
            active_bans,
            now,
        )
    {
        return d;
    }

    // 3. 用户维度（SuperAdmin 永不被用户维度封禁/禁用拦截）
    let uid = actor_openid.trim();
    if !is_super
        && !uid.is_empty()
        && let Some(d) = eval_cmd_dimension(
            state,
            bot_id,
            AccessScope::User,
            uid,
            &canonical_cmd,
            &cfg.disabled_users,
            "config.disabled_users",
            db_rules,
            active_bans,
            now,
        )
    {
        return d;
    }

    AccessDecision::Allow
}

#[allow(clippy::too_many_arguments)]
fn eval_cmd_dimension(
    state: &HostState,
    bot_id: &str,
    scope: AccessScope,
    target_id: &str,
    canonical_cmd: &str,
    static_list: &[String],
    static_source: &'static str,
    db_rules: &[AccessPolicyRuleRecord],
    active_bans: &[BanRecord],
    now: DateTime<Utc>,
) -> Option<AccessDecision> {
    if scope != AccessScope::Global
        && let Some(d) = match_active_ban(active_bans, scope, target_id, now)
    {
        return Some(d);
    }
    match match_db_scope(state, bot_id, db_rules, scope, target_id, canonical_cmd) {
        Some(DbScopeOutcome::Blocked(d)) => return Some(d),
        Some(DbScopeOutcome::AllowOverride) => return None,
        None => {}
    }
    if let Some(d) = match_static_rules(state, bot_id, scope, target_id, canonical_cmd) {
        return Some(d);
    }
    let static_hit = if scope == AccessScope::Global {
        static_list
            .iter()
            .any(|c| canonicalize_command(state, bot_id, c) == canonical_cmd)
    } else {
        static_list.iter().any(|x| x.trim() == target_id)
    };
    static_hit.then_some(AccessDecision::Blocked {
        scope,
        mode: state.config.access_control.disabled_command_mode,
        reason: None,
        source: static_source,
    })
}

enum DbScopeOutcome {
    AllowOverride,
    Blocked(AccessDecision),
}

fn match_active_ban(
    bans: &[BanRecord],
    scope: AccessScope,
    target_id: &str,
    now: DateTime<Utc>,
) -> Option<AccessDecision> {
    bans.iter()
        .find(|b| b.scope_type == scope && b.scope_id.trim() == target_id && b.is_active_at(now))
        .map(|b| AccessDecision::Blocked {
            scope,
            mode: b.mode,
            reason: (!b.reason.trim().is_empty()).then(|| b.reason.trim().to_owned()),
            source: "db.ban_records",
        })
}

fn rule_to_db_outcome(scope: AccessScope, rule: &AccessPolicyRuleRecord) -> DbScopeOutcome {
    if rule.mode == DisableActionMode::Allow {
        DbScopeOutcome::AllowOverride
    } else {
        DbScopeOutcome::Blocked(AccessDecision::Blocked {
            scope,
            mode: rule.mode,
            reason: rule.reason.clone(),
            source: "db.access_policy_rules",
        })
    }
}

fn match_db_scope(
    state: &HostState,
    bot_id: &str,
    db_rules: &[AccessPolicyRuleRecord],
    scope: AccessScope,
    target_id: &str,
    canonical_cmd: &str,
) -> Option<DbScopeOutcome> {
    let mut wildcard_hit: Option<&AccessPolicyRuleRecord> = None;
    for rule in db_rules {
        if rule.scope_type != scope {
            continue;
        }
        if scope != AccessScope::Global && rule.scope_id.trim() != target_id {
            continue;
        }
        let rule_cmd = rule.command.trim();
        if rule_cmd == "*" {
            if wildcard_hit.is_none() {
                wildcard_hit = Some(rule);
            }
            continue;
        }
        if canonicalize_command(state, bot_id, rule_cmd) == canonical_cmd {
            return Some(rule_to_db_outcome(scope, rule));
        }
    }
    wildcard_hit.map(|rule| rule_to_db_outcome(scope, rule))
}

fn match_static_rules(
    state: &HostState,
    bot_id: &str,
    scope: AccessScope,
    target_id: &str,
    canonical_cmd: &str,
) -> Option<AccessDecision> {
    let mut wildcard_hit = None;
    for rule in &state.config.access_control.rules {
        if rule.scope != scope {
            continue;
        }
        if scope != AccessScope::Global && rule.target.trim() != target_id {
            continue;
        }
        let rule_cmd = rule.command.trim();
        if rule_cmd == "*" {
            if wildcard_hit.is_none() {
                wildcard_hit = Some(rule);
            }
            continue;
        }
        if canonicalize_command(state, bot_id, rule_cmd) == canonical_cmd {
            return Some(AccessDecision::Blocked {
                scope,
                mode: rule.mode,
                reason: rule.reason.clone(),
                source: "config.rules",
            });
        }
    }
    wildcard_hit.map(|rule| AccessDecision::Blocked {
        scope,
        mode: rule.mode,
        reason: rule.reason.clone(),
        source: "config.rules",
    })
}

/// 严格权限等级支配校验（用于 `/perm set` / `/perm revoke`）。
///
/// 安全不变量：
/// - 严禁修改静态 `SuperAdmin`；
/// - 严禁修改自己；
/// - 严禁调整当前有效等级 `>= 自己` 的目标用户；
/// - 严禁授予 `SuperAdmin` 或 `>= 自己` 的权限等级。
pub fn validate_level_dominance(
    actor_id: &str,
    actor_level: PermissionLevel,
    target_id: &str,
    target_static_level: PermissionLevel,
    target_effective_level: PermissionLevel,
    desired_level: Option<PermissionLevel>,
) -> Result<(), &'static str> {
    if actor_level < PermissionLevel::Admin {
        return Err("需要管理员及以上权限才能调整用户权限。");
    }
    if target_id.trim().is_empty() {
        return Err("目标用户 ID 不能为空。");
    }
    if actor_id.trim() == target_id.trim() {
        return Err("严禁修改自己的权限等级，请联系更高级别管理员操作。");
    }
    if target_static_level == PermissionLevel::SuperAdmin {
        return Err("严禁修改静态超级管理员的权限（请直接编辑 bot.toml）。");
    }
    if target_effective_level >= actor_level {
        return Err("权限不足：不可调整与自己同级或更高等级用户的权限。");
    }
    if let Some(desired) = desired_level {
        if desired == PermissionLevel::SuperAdmin {
            return Err("超级管理员仅支持在 bot.toml 中静态声明，禁止动态授予。");
        }
        if desired >= actor_level {
            return Err("权限不足：不可授予与自己同级或更高的权限等级。");
        }
    }
    Ok(())
}

/// 严格用户级禁用支配校验（用于 `/cmd user-disable` / `/cmd user-enable`）。
pub fn validate_user_policy_dominance(
    actor_id: &str,
    actor_level: PermissionLevel,
    target_id: &str,
    target_static_level: PermissionLevel,
    target_effective_level: PermissionLevel,
) -> Result<(), &'static str> {
    if actor_level < PermissionLevel::Admin {
        return Err("需要管理员及以上权限才能管理用户禁用规则。");
    }
    if target_id.trim().is_empty() {
        return Err("目标用户 ID 不能为空。");
    }
    if actor_id.trim() == target_id.trim() {
        return Err("不可对自己设置用户级禁用规则。");
    }
    if target_static_level == PermissionLevel::SuperAdmin {
        return Err("不可对静态超级管理员设置用户级禁用规则。");
    }
    if target_effective_level >= actor_level {
        return Err("权限不足：不可对同级或更高等级用户设置禁用规则。");
    }
    Ok(())
}

/// 对已归一化指令执行访问控制拦截：命中时统一记录全局 `skipped`、单指令当日 `skipped`、
/// 结构化日志并在 `Deny` 模式下回复拦截卡；返回 `true` 表示已被拦截（调用方应立即中止分发）。
pub async fn enforce_command_access_policy(
    state: &HostState,
    envelope: &EventEnvelope,
    actor: &str,
    actor_level: PermissionLevel,
    canonical_cmd: &str,
) -> bool {
    let decision = evaluate_access_policy_async(
        state,
        &envelope.bot_id,
        actor,
        actor_level,
        extract_group_or_channel_id(envelope.source_target.as_ref()),
        canonical_cmd,
    )
    .await;
    let AccessDecision::Blocked {
        scope,
        mode,
        reason,
        source,
    } = decision
    else {
        return false;
    };

    let _ = state
        .store
        .increment_metric(&envelope.bot_id, METRIC_SKIPPED, 1)
        .await;
    let _ = state.store.try_record_command_stat(
        &envelope.bot_id,
        &beijing_today_str(),
        canonical_cmd,
        0,
        0,
        0,
        1,
    );
    tracing::info!(
        bot_id = %envelope.bot_id,
        command = %canonical_cmd,
        scope = scope.as_str(),
        mode = mode.as_str(),
        source,
        "command blocked by access policy"
    );

    if mode == DisableActionMode::Deny
        && let Some(target) = envelope.source_target.clone()
    {
        let card = build_access_denied_card(canonical_cmd, scope, reason.as_deref());
        send_passive_card(state, envelope, target, card).await;
    }
    true
}

/// 针对无前缀非指令事件评估群聊级与用户级通配禁用（`*`）、活跃 `ban_records` 与 DB `allow` 覆写。
#[must_use]
pub fn evaluate_wildcard_access_policy(
    state: &HostState,
    actor_openid: &str,
    actor_level: PermissionLevel,
    group_or_channel_id: Option<&str>,
    db_rules: &[AccessPolicyRuleRecord],
    active_bans: &[BanRecord],
    now: DateTime<Utc>,
) -> AccessDecision {
    let cfg = &state.config.access_control;
    if let Some(gid) = group_or_channel_id.map(str::trim).filter(|s| !s.is_empty())
        && let Some(d) = eval_wildcard_scope(
            cfg,
            AccessScope::Group,
            gid,
            &cfg.disabled_groups,
            "config.disabled_groups",
            db_rules,
            active_bans,
            now,
        )
    {
        return d;
    }

    let uid = actor_openid.trim();
    if actor_level != PermissionLevel::SuperAdmin
        && !uid.is_empty()
        && let Some(d) = eval_wildcard_scope(
            cfg,
            AccessScope::User,
            uid,
            &cfg.disabled_users,
            "config.disabled_users",
            db_rules,
            active_bans,
            now,
        )
    {
        return d;
    }

    AccessDecision::Allow
}

#[allow(clippy::too_many_arguments)]
fn eval_wildcard_scope(
    cfg: &bot_core::AccessControlConfig,
    scope: AccessScope,
    target_id: &str,
    static_list: &[String],
    static_source: &'static str,
    db_rules: &[AccessPolicyRuleRecord],
    active_bans: &[BanRecord],
    now: DateTime<Utc>,
) -> Option<AccessDecision> {
    if let Some(d) = match_active_ban(active_bans, scope, target_id, now) {
        return Some(d);
    }
    match db_rules.iter().find(|r| {
        r.scope_type == scope && r.scope_id.trim() == target_id && r.command.trim() == "*"
    }) {
        Some(r) if r.mode == DisableActionMode::Allow => None,
        Some(r) => Some(AccessDecision::Blocked {
            scope,
            mode: r.mode,
            reason: r.reason.clone(),
            source: "db.access_policy_rules",
        }),
        None => {
            if let Some(rule) = cfg.rules.iter().find(|r| {
                r.scope == scope && r.target.trim() == target_id && r.command.trim() == "*"
            }) {
                return Some(AccessDecision::Blocked {
                    scope,
                    mode: rule.mode,
                    reason: rule.reason.clone(),
                    source: "config.rules",
                });
            }
            static_list
                .iter()
                .any(|x| x.trim() == target_id)
                .then_some(AccessDecision::Blocked {
                    scope,
                    mode: cfg.disabled_command_mode,
                    reason: None,
                    source: static_source,
                })
        }
    }
}

/// 对无前缀非指令事件（`Session` / `Interaction` / `Fallback`）执行群聊/用户级通配禁用与封禁拦截。
pub async fn enforce_non_command_access_policy(
    state: &HostState,
    envelope: &EventEnvelope,
    actor: &str,
    actor_level: PermissionLevel,
) -> bool {
    let now = Utc::now();
    let db_rules = state
        .store
        .list_access_rules(&envelope.bot_id)
        .await
        .unwrap_or_default();
    let active_bans = state
        .store
        .list_active_bans(&envelope.bot_id, now)
        .await
        .unwrap_or_default();
    let decision = evaluate_wildcard_access_policy(
        state,
        actor,
        actor_level,
        extract_group_or_channel_id(envelope.source_target.as_ref()),
        &db_rules,
        &active_bans,
        now,
    );
    let AccessDecision::Blocked {
        scope,
        mode,
        reason,
        source,
    } = decision
    else {
        return false;
    };

    let _ = state
        .store
        .increment_metric(&envelope.bot_id, METRIC_SKIPPED, 1)
        .await;
    tracing::info!(
        bot_id = %envelope.bot_id,
        event_type = %envelope.event_type,
        scope = scope.as_str(),
        mode = mode.as_str(),
        source,
        "non-command event blocked by wildcard access policy"
    );

    if mode == DisableActionMode::Deny {
        if let Some(interaction_id) = envelope
            .interaction_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = state
                .sender
                .ack_interaction(&QqInteractionAckParams {
                    bot_id: envelope.bot_id.clone(),
                    interaction_id: interaction_id.to_owned(),
                    code: InteractionAckCode::NoPermission,
                })
                .await;
        } else if let Some(target) = envelope.source_target.clone() {
            let card = build_access_denied_card("当前交互", scope, reason.as_deref());
            send_passive_card(state, envelope, target, card).await;
        }
    }
    true
}

async fn send_passive_card(
    state: &HostState,
    envelope: &EventEnvelope,
    target: MessageTarget,
    card: CardSpec,
) {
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

/// 构造 `DisableActionMode::Deny` 时的简洁中文拦截提示卡。
#[must_use]
pub fn build_access_denied_card(
    canonical_cmd: &str,
    scope: AccessScope,
    reason: Option<&str>,
) -> CardSpec {
    let scope_desc = match scope {
        AccessScope::Global => format!("指令 {canonical_cmd} 当前已全局停用。"),
        AccessScope::Group => format!("指令 {canonical_cmd} 在当前群聊/频道已停用。"),
        AccessScope::User => format!("当前账号暂不可使用指令 {canonical_cmd}。"),
    };
    let mut builder = CardSpec::builder("指令暂不可用")
        .tone(CardTone::Warning)
        .badge("已停用")
        .summary_quote(scope_desc);
    if let Some(r) = reason.map(str::trim).filter(|s| !s.is_empty()) {
        builder = builder.code_field("说明", r);
    }
    builder.footnote("发送 /help 查看当前可用指令").build()
}

/// 构造四级权限不足时的统一中文拒绝提示卡。
#[must_use]
pub fn build_level_denied_card(cmd: &str, required: PermissionLevel) -> CardSpec {
    let badge = match required {
        PermissionLevel::SuperAdmin => "仅超管",
        PermissionLevel::Admin => "仅管理员",
        PermissionLevel::Trusted => "需进阶权限",
        PermissionLevel::User => "权限不足",
    };
    CardSpec::builder("权限不足")
        .tone(CardTone::Danger)
        .badge(badge)
        .summary_quote(format!(
            "指令 {cmd} 需要「{}（{}级）」及以上权限，发送 /perm 查看当前身份。",
            required.display_zh(),
            required.numeric()
        ))
        .footnote("发送 /help 查看当前可用指令")
        .build()
}
