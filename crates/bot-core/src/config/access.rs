//! `[access_control]` 三维度指令禁用/忽略静态配置（用户 × 群聊 × 指令本身）与归一化辅助函数。

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// 指令命中禁用/放行规则后的处理模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DisableActionMode {
    /// 完全静默忽略（零回复、零转发、记录 `skipped` 与日志）。
    #[default]
    Ignore,
    /// 回复简洁中文拒绝提示卡（可附原因）、不转发给插件。
    Deny,
    /// 显式放行覆写（仅允许由超级管理员经解禁/解封写入数据库覆写静态禁用）。
    Allow,
}

impl DisableActionMode {
    /// 返回稳定协议 `snake_case` 字符串。
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Deny => "deny",
            Self::Allow => "allow",
        }
    }

    /// 返回中文展示名称。
    #[must_use]
    pub const fn display_zh(&self) -> &'static str {
        match self {
            Self::Ignore => "静默忽略",
            Self::Deny => "拒绝提示",
            Self::Allow => "放行覆写",
        }
    }

    /// 宽松解析动作模式（支持中英文）。
    #[must_use]
    pub fn from_str_loose(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "ignore" | "silent" | "静默" | "忽略" | "静默忽略" => Some(Self::Ignore),
            "deny" | "reject" | "block" | "拒绝" | "提示" | "拒绝提示" => Some(Self::Deny),
            "allow" | "permit" | "放行" | "放行覆写" => Some(Self::Allow),
            _ => None,
        }
    }
}

/// 三维度访问控制规则作用域。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessScope {
    /// 全局指令维度（`target` 为空）。
    Global,
    /// 群聊 / 子频道维度（`target` 为 `group_openid` 或 `channel_id`）。
    Group,
    /// 单个用户维度（`target` 为 `user_openid`）。
    User,
}

impl AccessScope {
    /// 返回稳定协议/SQLite `scope_type` 字符串。
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Group => "group",
            Self::User => "user",
        }
    }

    /// 返回中文展示名称。
    #[must_use]
    pub const fn display_zh(&self) -> &'static str {
        match self {
            Self::Global => "全局指令",
            Self::Group => "群聊/频道",
            Self::User => "用户",
        }
    }

    /// 宽松解析作用域（支持中英文）。
    #[must_use]
    pub fn from_str_loose(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "global" | "全局" | "指令" => Some(Self::Global),
            "group" | "channel" | "群" | "群聊" | "频道" => Some(Self::Group),
            "user" | "member" | "用户" | "成员" => Some(Self::User),
            _ => None,
        }
    }
}

/// `[[access_control.rules]]` 精细化静态访问控制规则条目。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaticAccessRule {
    pub scope: AccessScope,
    #[serde(default)]
    pub target: String,
    pub command: String,
    #[serde(default)]
    pub mode: DisableActionMode,
    #[serde(default)]
    pub reason: Option<String>,
}

/// `[access_control]` 三维度静态指令访问控制配置。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccessControlConfig {
    /// 全局禁用指令列表（默认采用 `disabled_command_mode` 处理）。
    #[serde(default)]
    pub disabled_commands: Vec<String>,
    /// `disabled_commands` / `disabled_users` / `disabled_groups` 的默认处理模式（默认 `ignore`）。
    #[serde(default)]
    pub disabled_command_mode: DisableActionMode,
    /// 全局禁用/忽略用户 `openid` 列表。
    #[serde(default)]
    pub disabled_users: Vec<String>,
    /// 全局禁用/忽略群聊或频道 ID（`group_openid` / `channel_id`）列表。
    #[serde(default)]
    pub disabled_groups: Vec<String>,
    /// 精细化规则列表（可组合 `global` / `group` / `user` × 具体指令或 `*`）。
    #[serde(default)]
    pub rules: Vec<StaticAccessRule>,
}

impl AccessControlConfig {
    /// 校验 `[access_control]` 静态配置完整性并防止全局锁死保命管理指令 `/cmd`、`/perm` 与 `/unban`。
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.disabled_command_mode == DisableActionMode::Allow {
            return Err(CoreError::Config(
                "access_control.disabled_command_mode must be `ignore` or `deny` (`allow` is reserved for dynamic SuperAdmin overrides)"
                    .to_owned(),
            ));
        }
        for raw in &self.disabled_commands {
            let norm = validate_rule_command("access_control.disabled_commands", raw, false)?;
            if is_protected_admin_command(&norm) {
                return Err(CoreError::Config(format!(
                    "access_control.disabled_commands must not globally disable protected command `{raw}`"
                )));
            }
        }
        for user in &self.disabled_users {
            if user.trim().is_empty() {
                return Err(CoreError::Config(
                    "access_control.disabled_users entries must not be empty".to_owned(),
                ));
            }
        }
        for group in &self.disabled_groups {
            if group.trim().is_empty() {
                return Err(CoreError::Config(
                    "access_control.disabled_groups entries must not be empty".to_owned(),
                ));
            }
        }
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.mode == DisableActionMode::Allow {
                return Err(CoreError::Config(format!(
                    "access_control.rules[{idx}].mode: static rules only support `ignore` or `deny`"
                )));
            }
            let norm_cmd = validate_rule_command(
                &format!("access_control.rules[{idx}].command"),
                &rule.command,
                true,
            )?;
            match rule.scope {
                AccessScope::Global => {
                    let t = rule.target.trim();
                    if !t.is_empty() && t != "*" {
                        return Err(CoreError::Config(format!(
                            "access_control.rules[{idx}]: global scope target must be empty (got `{t}`)"
                        )));
                    }
                    if is_protected_admin_command(&norm_cmd) {
                        return Err(CoreError::Config(format!(
                            "access_control.rules[{idx}]: cannot globally disable protected command `{}`",
                            rule.command
                        )));
                    }
                }
                AccessScope::Group | AccessScope::User => {
                    if rule.target.trim().is_empty() {
                        return Err(CoreError::Config(format!(
                            "access_control.rules[{idx}]: scope `{}` requires a non-empty target",
                            rule.scope.as_str()
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

/// 将指令名归一化为统一规范形式（`"*"` 原样保留，其余为前导 `/` + 小写，如 `"/图鉴"` / `"/ping"`）。
#[must_use]
pub fn normalize_command_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "*" {
        return "*".to_owned();
    }
    let body = trimmed.trim_start_matches('/').trim();
    if body.is_empty() {
        return String::new();
    }
    format!("/{}", body.to_ascii_lowercase())
}

/// 判断指令（含别名）是否属于不可在全局禁用的保命管理指令（`/cmd`、`/perm`、`/unban`、`/settings`）。
#[must_use]
pub fn is_protected_admin_command(raw: &str) -> bool {
    matches!(
        normalize_command_name(raw).as_str(),
        "/cmd"
            | "/禁用"
            | "/disable"
            | "/perm"
            | "/权限"
            | "/role"
            | "/unban"
            | "/解封"
            | "/解禁"
            | "/解ban"
            | "/settings"
            | "/设置"
            | "/config"
    )
}

fn validate_rule_command(
    field: &str,
    raw: &str,
    allow_wildcard: bool,
) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(CoreError::Config(format!(
            "{field}: invalid command `{raw}` (must be non-empty and contain no whitespace)"
        )));
    }
    if trimmed == "*" {
        if allow_wildcard {
            return Ok("*".to_owned());
        }
        return Err(CoreError::Config(format!(
            "{field}: wildcard `*` is not allowed here"
        )));
    }
    let norm = normalize_command_name(trimmed);
    if norm.is_empty() {
        return Err(CoreError::Config(format!(
            "{field}: invalid command `{raw}`"
        )));
    }
    Ok(norm)
}
