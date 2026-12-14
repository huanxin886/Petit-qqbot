//! `[rate_limit]` 命令速率限制与超限自动短封静态配置。

use serde::{Deserialize, Serialize};

use crate::config::{DisableActionMode, normalize_command_name};
use crate::error::CoreError;

/// 默认单用户限流次数（每分钟 10 次）。
pub const DEFAULT_RL_USER_LIMIT: u32 = 10;
/// 默认单群聊限流次数（每分钟 30 次）。
pub const DEFAULT_RL_GROUP_LIMIT: u32 = 30;
/// 默认限流窗口时长（60 秒）。
pub const DEFAULT_RL_WINDOW_SECS: u64 = 60;
/// 默认受信任成员配额倍率（2 倍）。
pub const DEFAULT_RL_TRUSTED_MULTIPLIER: u32 = 2;
/// 默认管理员配额倍率（5 倍）。
pub const DEFAULT_RL_ADMIN_MULTIPLIER: u32 = 5;
/// 默认自动短封时长（300 秒 / 5 分钟）。
pub const DEFAULT_RL_VIOLATION_BAN_SECS: u64 = 300;

/// `[[rate_limit.commands]]` 单指令静态限流覆盖条目。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaticCommandRateLimit {
    /// 指令名（支持规范名、别名或 `*`）。
    pub command: String,
    /// 单用户窗口内允许的最大调用次数（`0` 表示该维度不限流）。
    #[serde(default)]
    pub user_limit: u32,
    /// 单用户窗口时长（秒）。
    #[serde(default = "default_window_secs")]
    pub user_window_secs: u64,
    /// 单群聊/频道窗口内允许的最大调用次数（`0` 表示该维度不限流）。
    #[serde(default)]
    pub group_limit: u32,
    /// 单群聊/频道窗口时长（秒）。
    #[serde(default = "default_window_secs")]
    pub group_window_secs: u64,
    /// 命中限流时的处理方式（仅允许 `deny` 或 `ignore`，默认 `deny`）。
    #[serde(default = "default_rl_mode")]
    pub mode: DisableActionMode,
}

/// `[rate_limit]` 全局命令速率限制配置。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// 是否启用命令速率限制（默认 `true`）。
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 默认单用户窗口配额（`0` 表示不限流，默认 `10`）。
    #[serde(default = "default_user_limit")]
    pub default_user_limit: u32,
    /// 默认单用户窗口秒数（默认 `60`）。
    #[serde(default = "default_window_secs")]
    pub default_user_window_secs: u64,
    /// 默认单群聊窗口配额（`0` 表示不限流，默认 `30`）。
    #[serde(default = "default_group_limit")]
    pub default_group_limit: u32,
    /// 默认单群聊窗口秒数（默认 `60`）。
    #[serde(default = "default_window_secs")]
    pub default_group_window_secs: u64,
    /// `Trusted`（1级）配额倍率（默认 `2`，必须 `>= 1`）。
    #[serde(default = "default_trusted_multiplier")]
    pub trusted_multiplier: u32,
    /// `Admin`（2级）配额倍率（默认 `5`，必须 `>= 1`）。
    #[serde(default = "default_admin_multiplier")]
    pub admin_multiplier: u32,
    /// 超级管理员（3级）是否免受限流（默认 `true`）。
    #[serde(default = "default_true")]
    pub exempt_super_admin: bool,
    /// 连续超限触发自动限时封禁的次数阈值（`0` 表示关闭自动短封）。
    #[serde(default)]
    pub violation_ban_threshold: u32,
    /// 触发自动短封时的封禁秒数（默认 `300`）。
    #[serde(default = "default_violation_ban_secs")]
    pub violation_ban_secs: u64,
    /// 单指令静态限流覆盖列表。
    #[serde(default)]
    pub commands: Vec<StaticCommandRateLimit>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_user_limit: DEFAULT_RL_USER_LIMIT,
            default_user_window_secs: DEFAULT_RL_WINDOW_SECS,
            default_group_limit: DEFAULT_RL_GROUP_LIMIT,
            default_group_window_secs: DEFAULT_RL_WINDOW_SECS,
            trusted_multiplier: DEFAULT_RL_TRUSTED_MULTIPLIER,
            admin_multiplier: DEFAULT_RL_ADMIN_MULTIPLIER,
            exempt_super_admin: true,
            violation_ban_threshold: 0,
            violation_ban_secs: DEFAULT_RL_VIOLATION_BAN_SECS,
            commands: Vec::new(),
        }
    }
}

impl RateLimitConfig {
    /// 校验 `[rate_limit]` 配置约束（`limit > 0` 时 `window_secs >= 1`，倍率 `>= 1`，单指令配置合法）。
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.default_user_limit > 0 && self.default_user_window_secs == 0 {
            return Err(CoreError::Config(
                "rate_limit.default_user_window_secs must be >= 1 when default_user_limit > 0"
                    .to_owned(),
            ));
        }
        if self.default_group_limit > 0 && self.default_group_window_secs == 0 {
            return Err(CoreError::Config(
                "rate_limit.default_group_window_secs must be >= 1 when default_group_limit > 0"
                    .to_owned(),
            ));
        }
        if self.trusted_multiplier == 0 {
            return Err(CoreError::Config(
                "rate_limit.trusted_multiplier must be >= 1".to_owned(),
            ));
        }
        if self.admin_multiplier == 0 {
            return Err(CoreError::Config(
                "rate_limit.admin_multiplier must be >= 1".to_owned(),
            ));
        }
        if self.violation_ban_threshold > 0 && self.violation_ban_secs == 0 {
            return Err(CoreError::Config(
                "rate_limit.violation_ban_secs must be >= 1 when violation_ban_threshold > 0"
                    .to_owned(),
            ));
        }
        for (idx, item) in self.commands.iter().enumerate() {
            let trimmed = item.command.trim();
            if trimmed.is_empty()
                || trimmed.chars().any(char::is_whitespace)
                || normalize_command_name(trimmed).is_empty()
            {
                return Err(CoreError::Config(format!(
                    "rate_limit.commands[{idx}].command `{}` is invalid",
                    item.command
                )));
            }
            if item.user_limit > 0 && item.user_window_secs == 0 {
                return Err(CoreError::Config(format!(
                    "rate_limit.commands[{idx}].user_window_secs must be >= 1 when user_limit > 0"
                )));
            }
            if item.group_limit > 0 && item.group_window_secs == 0 {
                return Err(CoreError::Config(format!(
                    "rate_limit.commands[{idx}].group_window_secs must be >= 1 when group_limit > 0"
                )));
            }
            if item.mode == DisableActionMode::Allow {
                return Err(CoreError::Config(format!(
                    "rate_limit.commands[{idx}].mode only supports `deny` or `ignore`"
                )));
            }
        }
        Ok(())
    }
}

const fn default_true() -> bool {
    true
}
const fn default_user_limit() -> u32 {
    DEFAULT_RL_USER_LIMIT
}
const fn default_group_limit() -> u32 {
    DEFAULT_RL_GROUP_LIMIT
}
const fn default_window_secs() -> u64 {
    DEFAULT_RL_WINDOW_SECS
}
const fn default_trusted_multiplier() -> u32 {
    DEFAULT_RL_TRUSTED_MULTIPLIER
}
const fn default_admin_multiplier() -> u32 {
    DEFAULT_RL_ADMIN_MULTIPLIER
}
const fn default_violation_ban_secs() -> u64 {
    DEFAULT_RL_VIOLATION_BAN_SECS
}
const fn default_rl_mode() -> DisableActionMode {
    DisableActionMode::Deny
}
