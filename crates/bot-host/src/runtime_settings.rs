//! 宿主持久化运行期触发设置（免 `@` 响应 & 免 `/` 前缀触发）与分发前归一化护栏。
//!
//! 复用现有 SQLite `plugin_kv` 表（保留命名空间 `"__host_settings__"`，无需新增迁移），
//! 生效优先级：`单群/频道动态覆写 > 全局动态覆写 > bot.toml [routing] 静态默认`。

use bot_core::PrimaryRoute;
use bot_rpc_schema::EventEnvelope;
use chrono::{DateTime, SecondsFormat, Utc};
use qq_official_types::QqEvent;
use serde::{Deserialize, Serialize};

use crate::access_policy::{
    extract_group_or_channel_id, extract_prefixed_command, strip_leading_mentions,
};
use crate::builtin_cmds::is_builtin_command_token_for_state;
use crate::state::HostState;

/// 宿主触发设置在 `plugin_kv` 中使用的保留命名空间。
pub const HOST_SETTINGS_NAMESPACE: &str = "__host_settings__";

/// 存储于 SQLite KV 的全局或单群/频道触发开关动态覆写记录。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeTriggerOverride {
    #[serde(default)]
    pub respond_without_at: Option<bool>,
    #[serde(default)]
    pub allow_bare_command: Option<bool>,
    #[serde(default)]
    pub updated_by: String,
    #[serde(default)]
    pub updated_at: String,
}

impl RuntimeTriggerOverride {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.respond_without_at.is_none() && self.allow_bare_command.is_none()
    }
}

/// 合并静态默认、全局动态覆写与单群/频道覆写后的最终生效配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveTriggerSettings {
    pub respond_without_at: bool,
    pub allow_bare_command: bool,
    pub global_respond_without_at: bool,
    pub global_allow_bare_command: bool,
    pub global_override: Option<RuntimeTriggerOverride>,
    pub group_override: Option<RuntimeTriggerOverride>,
}

fn global_key(bot_id: &str) -> String {
    format!("{bot_id}:global")
}

fn group_key(bot_id: &str, group_or_channel_id: &str) -> String {
    format!("{bot_id}:group:{group_or_channel_id}")
}

/// 读取指定键的覆写记录（反序列化失败时记录告警并安全回退 `None`）。
async fn load_override(state: &HostState, key: &str) -> Option<RuntimeTriggerOverride> {
    let now_unix = Utc::now().timestamp();
    let rec = state
        .store
        .kv_get(HOST_SETTINGS_NAMESPACE, key, now_unix)
        .await
        .ok()??;
    match serde_json::from_value::<RuntimeTriggerOverride>(rec.value) {
        Ok(ov) => Some(ov),
        Err(err) => {
            tracing::warn!(key, error = %err, "corrupt runtime trigger override JSON; ignoring");
            None
        }
    }
}

/// 解析最终生效的触发配置（优先级：`单群/频道覆写 > 全局动态覆写 > [routing] 静态默认`）。
pub async fn resolve_trigger_settings(
    state: &HostState,
    bot_id: &str,
    group_or_channel_id: Option<&str>,
) -> EffectiveTriggerSettings {
    let global_override = load_override(state, &global_key(bot_id)).await;
    let group_override = match group_or_channel_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(gid) => load_override(state, &group_key(bot_id, gid)).await,
        None => None,
    };

    let global_respond_without_at = global_override
        .as_ref()
        .and_then(|o| o.respond_without_at)
        .unwrap_or(state.config.routing.respond_without_at);
    let global_allow_bare_command = global_override
        .as_ref()
        .and_then(|o| o.allow_bare_command)
        .unwrap_or(state.config.routing.allow_bare_command);

    let respond_without_at = group_override
        .as_ref()
        .and_then(|o| o.respond_without_at)
        .unwrap_or(global_respond_without_at);
    let allow_bare_command = group_override
        .as_ref()
        .and_then(|o| o.allow_bare_command)
        .unwrap_or(global_allow_bare_command);

    EffectiveTriggerSettings {
        respond_without_at,
        allow_bare_command,
        global_respond_without_at,
        global_allow_bare_command,
        global_override,
        group_override,
    }
}

/// 更新全局动态触发覆写（外层 `Option` 为 `Some` 表示更新该字段，内层 `None` 表示恢复静态默认）。
pub async fn update_global_trigger_override(
    state: &HostState,
    bot_id: &str,
    respond_without_at: Option<Option<bool>>,
    allow_bare_command: Option<Option<bool>>,
    actor: &str,
) -> Result<RuntimeTriggerOverride, bot_core::CoreError> {
    let key = global_key(bot_id);
    update_override_by_key(state, &key, respond_without_at, allow_bare_command, actor).await
}

/// 更新单群/单频道动态触发覆写（内层 `None` 表示跟随全局；两项均跟随全局时清理 KV 键）。
pub async fn update_group_trigger_override(
    state: &HostState,
    bot_id: &str,
    group_or_channel_id: &str,
    respond_without_at: Option<Option<bool>>,
    allow_bare_command: Option<Option<bool>>,
    actor: &str,
) -> Result<RuntimeTriggerOverride, bot_core::CoreError> {
    let key = group_key(bot_id, group_or_channel_id.trim());
    update_override_by_key(state, &key, respond_without_at, allow_bare_command, actor).await
}

async fn update_override_by_key(
    state: &HostState,
    key: &str,
    respond_without_at: Option<Option<bool>>,
    allow_bare_command: Option<Option<bool>>,
    actor: &str,
) -> Result<RuntimeTriggerOverride, bot_core::CoreError> {
    let mut current = load_override(state, key).await.unwrap_or_default();
    if let Some(val) = respond_without_at {
        current.respond_without_at = val;
    }
    if let Some(val) = allow_bare_command {
        current.allow_bare_command = val;
    }
    let now = Utc::now();
    current.updated_by = actor.to_owned();
    current.updated_at = now.to_rfc3339_opts(SecondsFormat::Secs, true);

    if current.is_empty() {
        let _ = state.store.kv_delete(HOST_SETTINGS_NAMESPACE, key).await?;
    } else {
        let val = serde_json::to_value(&current)
            .map_err(|e| bot_core::CoreError::Validation(e.to_string()))?;
        state
            .store
            .kv_set(HOST_SETTINGS_NAMESPACE, key, &val, now.timestamp(), None)
            .await?;
    }
    Ok(current)
}

/// 判断入站事件是否为群聊/频道全量事件（`GROUP_MESSAGE_CREATE` / `MESSAGE_CREATE`）。
#[must_use]
pub const fn is_non_at_group_or_channel_event(event: &QqEvent) -> bool {
    matches!(
        event,
        QqEvent::GroupMessageCreate(_) | QqEvent::MessageCreate(_)
    )
}

/// 判断入站群聊/频道消息是否属于「未显式 `@` 当前 Bot」的事件。
///
/// 在开启群全量消息（`GROUP_MESSAGE_CREATE`）后，QQ 平台即使在用户 `@` 机器人时也只推
/// `GROUP_MESSAGE_CREATE`（不再推 `GROUP_AT_MESSAGE_CREATE`），并在 `mentions[].is_you`
/// 标记当前 Bot。因此必须先检查 `mentions_current_bot`，避免将真正的 `@Bot` 误判为免 `@` 消息。
#[must_use]
pub fn is_unmentioned_group_or_channel_event(envelope: &EventEnvelope) -> bool {
    match &envelope.event {
        QqEvent::GroupMessageCreate(ev) => !ev.mentions_current_bot(&envelope.app_id),
        QqEvent::MessageCreate(ev) => {
            let app_id = envelope.app_id.trim();
            if app_id.is_empty() {
                return true;
            }
            let tag_plain = format!("<@{app_id}>");
            let tag_bang = format!("<@!{app_id}>");
            !(ev.content.contains(&tag_plain) || ev.content.contains(&tag_bang))
        }
        _ => false,
    }
}

fn is_bot_authored_group_message(event: &QqEvent) -> bool {
    matches!(event, QqEvent::GroupMessageCreate(ev) if ev.author.bot == Some(true))
}

fn mentions_other_bot_in_group(event: &QqEvent) -> bool {
    matches!(event, QqEvent::GroupMessageCreate(ev) if ev.mentions_other_bot())
}

fn strip_prefix_case_insensitive<'a>(haystack: &'a str, prefix: &str) -> Option<&'a str> {
    let mut h_chars = haystack.char_indices();
    for p_ch in prefix.chars() {
        let (_, h_ch) = h_chars.next()?;
        if !h_ch.to_lowercase().eq(p_ch.to_lowercase()) {
            return None;
        }
    }
    let next_byte = h_chars.next().map_or(haystack.len(), |(idx, _)| idx);
    Some(&haystack[next_byte..])
}

/// 检查消息开头是否以纯文本 `@昵称` / `＠昵称` 提及当前 Bot；命中时返回剥离该前缀后的剩余文本。
///
/// 边界保护：昵称后必须紧跟空白、`/`、冒号、逗号或行尾，防止 `@ExampleBot` 误匹配 `@ExampleBotBot`。
#[must_use]
pub fn strip_leading_plain_at_alias<'a>(raw: &'a str, aliases: &[String]) -> Option<&'a str> {
    let trimmed = raw.trim_start();
    let after_at = trimmed
        .strip_prefix('@')
        .or_else(|| trimmed.strip_prefix('＠'))?;

    for alias in aliases {
        let alias = alias.trim();
        if alias.is_empty() {
            continue;
        }
        if let Some(rest) = strip_prefix_case_insensitive(after_at, alias) {
            let boundary_ok = match rest.chars().next() {
                None => true,
                Some(ch) => ch.is_whitespace() || matches!(ch, '/' | ':' | '：' | ',' | '，'),
            };
            if boundary_ok {
                return Some(rest.trim_start_matches([':', '：', ',', '，']).trim_start());
            }
        }
    }
    None
}

/// 判断事件文本是否已带配置指令前缀且命中宿主内置指令 token。
#[must_use]
pub fn is_prefixed_builtin_envelope(state: &HostState, envelope: &EventEnvelope) -> bool {
    let Some(text) = envelope.text_content.as_deref() else {
        return false;
    };
    extract_prefixed_command(text, &state.config.routing.command_prefixes)
        .is_some_and(|(cmd_lower, _)| is_builtin_command_token_for_state(state, &cmd_lower))
}

/// 当 `allow_bare_command = true` 且文本未带前缀时，尝试对首个词与所有已注册内置/插件指令及别名做精确匹配；
/// 命中时将 `envelope.text_content` 规范化补齐前导前缀（如 `"图鉴 草莓"` -> `"/图鉴 草莓"`）并返回 `true`。
///
/// 安全保证：普通闲聊绝不误触；改写后进入完整的访问控制、封禁、四级权限、速率限制与统计管线。
pub fn try_rewrite_bare_command(state: &HostState, envelope: &mut EventEnvelope) -> bool {
    let Some(raw_text) = envelope.text_content.as_deref() else {
        return false;
    };
    if extract_prefixed_command(raw_text, &state.config.routing.command_prefixes).is_some() {
        return false;
    }
    let cleaned = strip_leading_mentions(raw_text).trim_start();
    if cleaned.is_empty() {
        return false;
    }
    let (head, tail) = match cleaned.find(char::is_whitespace) {
        Some(idx) => (&cleaned[..idx], cleaned[idx..].trim()),
        None => (cleaned, ""),
    };
    let key = head.trim_start_matches('/').to_ascii_lowercase();
    if key.is_empty() {
        return false;
    }

    let matched = is_builtin_command_token_for_state(state, &key)
        || key == "cancel"
        || state
            .router
            .resolve_canonical_command(&envelope.bot_id, &key)
            .is_some();
    if !matched {
        return false;
    }

    let prefix = state
        .config
        .routing
        .command_prefixes
        .first()
        .map(String::as_str)
        .unwrap_or("/");
    let bare_head = head.trim_start_matches('/');
    let rewritten = if tail.is_empty() {
        format!("{prefix}{bare_head}")
    } else {
        format!("{prefix}{bare_head} {tail}")
    };
    envelope.text_content = Some(rewritten);
    true
}

/// 在事件分发前统一执行免 `@` 响应判定、免 `/` 前缀精确改写与防非 `@` 群闲聊 `Fallback` 护栏。
///
/// 返回 `None` 表示事件应被静默忽略（调用方记 `METRIC_SKIPPED` 并中止分发）。
pub async fn prepare_event_for_trigger_policy(
    state: &HostState,
    envelope: &mut EventEnvelope,
    now: DateTime<Utc>,
) -> Option<bot_core::RoutePlan> {
    if is_bot_authored_group_message(&envelope.event) {
        return None;
    }

    let is_full_stream_event = is_non_at_group_or_channel_event(&envelope.event);
    let mut is_non_at = is_unmentioned_group_or_channel_event(envelope);
    let mut plain_alias_hit = false;

    if is_non_at
        && !state.config.routing.mention_aliases.is_empty()
        && let Some(stripped) = envelope.text_content.as_deref().and_then(|t| {
            strip_leading_plain_at_alias(t, &state.config.routing.mention_aliases)
        })
    {
        envelope.text_content = Some(stripped.to_owned());
        is_non_at = false;
        plain_alias_hit = true;
    }

    if !is_non_at && envelope.text_content.is_none() {
        return Some(state.router.resolve(envelope, now));
    }

    let group_id = extract_group_or_channel_id(envelope.source_target.as_ref());
    let effective = resolve_trigger_settings(state, &envelope.bot_id, group_id).await;
    let starts_with_mention_tag = envelope
        .text_content
        .as_deref()
        .is_some_and(|t| t.trim_start().starts_with("<@"));
    let mentions_other_bot = mentions_other_bot_in_group(&envelope.event);

    let (mentions_len, mentions_is_you) = match &envelope.event {
        QqEvent::GroupMessageCreate(ev) => (
            ev.mentions.len(),
            ev.mentions.iter().any(|m| m.is_you == Some(true)),
        ),
        _ => (0, false),
    };

    if is_non_at && !effective.respond_without_at {
        tracing::info!(
            bot_id = %envelope.bot_id,
            event_type = %envelope.event_type,
            mentions_len,
            mentions_is_you,
            mentions_other_bot,
            starts_with_mention_tag,
            plain_alias_hit,
            respond_without_at = effective.respond_without_at,
            "skipping unmentioned group/channel event (require @)"
        );
        return None;
    }
    // 未 @ 本 Bot 但消息开头 @ 了其他成员或提及了其他机器人：用户是在叫别人，静默忽略，避免多个 Bot 同时响应。
    if is_non_at && (starts_with_mention_tag || mentions_other_bot) {
        tracing::info!(
            bot_id = %envelope.bot_id,
            event_type = %envelope.event_type,
            mentions_len,
            mentions_is_you,
            mentions_other_bot,
            starts_with_mention_tag,
            "skipping group/channel event addressed to another mention"
        );
        return None;
    }

    if is_full_stream_event && (!is_non_at || mentions_len > 0) {
        tracing::info!(
            bot_id = %envelope.bot_id,
            event_type = %envelope.event_type,
            mentions_len,
            mentions_is_you,
            plain_alias_hit,
            starts_with_mention_tag,
            respond_without_at = effective.respond_without_at,
            "accepted full-stream group/channel event"
        );
    }

    let mut plan = state.router.resolve(envelope, now);
    if effective.allow_bare_command
        && !matches!(
            plan.primary,
            PrimaryRoute::Session { .. } | PrimaryRoute::SessionCancelled { .. }
        )
        && try_rewrite_bare_command(state, envelope)
    {
        plan = state.router.resolve(envelope, now);
    }

    if is_non_at {
        // 免 @ 群/频道事件仅放行已注册内置/插件指令或活跃多轮 Session，严禁对普通群闲聊触发 Fallback。
        let eligible = matches!(
            plan.primary,
            PrimaryRoute::Session { .. }
                | PrimaryRoute::SessionCancelled { .. }
                | PrimaryRoute::Command { .. }
        ) || is_prefixed_builtin_envelope(state, envelope);
        if !eligible {
            return None;
        }
    }

    Some(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_at_alias_strips_case_insensitively_with_boundary_guard() {
        let aliases = vec!["BotHelper".to_owned(), "ExampleBot".to_owned(), "星布喵".to_owned()];
        assert_eq!(
            strip_leading_plain_at_alias("@BotHelper /help", &aliases),
            Some("/help")
        );
        assert_eq!(
            strip_leading_plain_at_alias("  @bothelper/gh check", &aliases),
            Some("/gh check")
        );
        assert_eq!(
            strip_leading_plain_at_alias("＠星布喵：/图鉴 草莓", &aliases),
            Some("/图鉴 草莓")
        );
        assert_eq!(
            strip_leading_plain_at_alias("@BotHelperBot /help", &aliases),
            None
        );
        assert_eq!(
            strip_leading_plain_at_alias("<@OTHER> @BotHelper /help", &aliases),
            None
        );
    }
}
