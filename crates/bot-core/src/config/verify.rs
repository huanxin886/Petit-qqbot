//! 独立「只读 GitHub 身份与活跃度校验」通道配置（`[github_verify]`）。
//!
//! 与主读写 `[github]` 配置彻底隔离：
//! - 默认仅申请最小只读 `oauth_scopes = ["read:user"]`（**严禁**默认申请 `repo` 写 scope）；
//! - 回调换取的 OAuth token 仅在内存短暂使用后 `Zeroizing` 清零，绝不落盘；
//! - `Debug` 严格脱敏 `client_secret`。

use std::collections::HashSet;
use std::fmt;

use bot_rpc_schema::{
    DEFAULT_VERIFY_PUBLIC_REPOS_MIN, DEFAULT_VERIFY_RECENT_ACTIVITY_MIN, DEFAULT_VERIFY_RECENT_DAYS,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    SecretString, env_non_empty, parse_env_bool, parse_env_num, split_csv,
    validate_https_or_loopback_url,
};
use crate::error::CoreError;

/// 只读校验 OAuth Client Secret 默认环境变量名。
pub const DEFAULT_GITHUB_VERIFY_CLIENT_SECRET_ENV: &str = "HX_QQBOT_GITHUB_VERIFY_CLIENT_SECRET";
const DEFAULT_VERIFY_API_BASE_URL: &str = "https://api.github.com";
const DEFAULT_VERIFY_OAUTH_BASE_URL: &str = "https://github.com";
const DEFAULT_VERIFY_MAX_CHECKED_REPOS: usize = 20;
const DEFAULT_VERIFY_TTL_SECS: u64 = 300;
const DEFAULT_VERIFY_BOT_DISPLAY_NAME: &str = "Hx-qqbot";
/// 默认入群自动禁言时长（29 天 23 小时 50 分钟，避免与腾讯 30 天上限出现时钟偏差报错）。
pub const DEFAULT_JOIN_GATE_MUTE_SECS: u64 = 2_591_400;
/// 入群自动禁言允许的最大时长（与 QQ API v2 30 天上限留出 10 分钟余量）。
pub const MAX_JOIN_GATE_MUTE_SECS: u64 = 2_591_400;
/// 默认入群未验证超时移出时长（1 小时）。
pub const DEFAULT_JOIN_GATE_VERIFY_TIMEOUT_SECS: u64 = 3_600;
const DEFAULT_JOIN_GATE_GROUP_NAME: &str = "开发群";
const DEFAULT_JOIN_GATE_FALLBACK_HINT: &str = "日常使用交流请移步用户交流群。";

/// 新成员入群自动 GitHub 身份守卫配置（`[github_verify.join_gate]`）。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupJoinGateConfig {
    /// 总开关：启用后对目标群聊的 `GROUP_MEMBER_ADD` 自动执行禁言 + 发验证链接 + 通过解禁 + 超时移出。
    #[serde(default)]
    pub enabled: bool,
    /// 为 `true` 时默认对本 Bot 所在全部群聊生效（可由 `/入群验证 关闭` 单群动态覆写）。
    #[serde(default)]
    pub apply_to_all_groups: bool,
    /// 静态指定启用入群守卫的群 `group_openid` 列表（也可在群内使用 `/入群验证 开启` 动态开启）。
    #[serde(default)]
    pub group_openids: Vec<String>,
    /// 群聊展示名称（用于入群提醒与欢迎语）。
    #[serde(default = "default_join_gate_group_name")]
    pub group_display_name: String,
    /// 入群提示末尾附加的普通用户分流引导文案。
    #[serde(default = "default_join_gate_fallback_hint")]
    pub fallback_group_hint: String,
    /// 新成员入群立即禁言时长（秒，默认 29 天 23 小时 50 分钟，最大 `2_591_400`）。
    #[serde(default = "default_join_gate_mute_secs")]
    pub mute_duration_secs: u64,
    /// 超时未验证且仍处于禁言状态时自动移出的等待时长（秒，默认 3600 = 1 小时）。
    #[serde(default = "default_join_gate_verify_timeout_secs")]
    pub verify_timeout_secs: u64,
    /// 若新成员此前已通过本 Bot 的 GitHub 只读校验，入群时是否免禁言直接放行并欢迎。
    #[serde(default = "default_true")]
    pub skip_if_already_verified: bool,
    /// 自定义验证通过后的欢迎语模板（支持 `{mention}`、`{github_login}`、`{group_name}` 占位符）。
    #[serde(default)]
    pub welcome_template: Option<String>,
}

impl Default for GroupJoinGateConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            apply_to_all_groups: false,
            group_openids: Vec::new(),
            group_display_name: default_join_gate_group_name(),
            fallback_group_hint: default_join_gate_fallback_hint(),
            mute_duration_secs: DEFAULT_JOIN_GATE_MUTE_SECS,
            verify_timeout_secs: DEFAULT_JOIN_GATE_VERIFY_TIMEOUT_SECS,
            skip_if_already_verified: true,
            welcome_template: None,
        }
    }
}

impl GroupJoinGateConfig {
    /// 判断指定 `group_openid` 在静态配置下是否处于守卫范围（动态 SQLite 开关优先级更高）。
    #[must_use]
    pub fn matches_static_group(&self, group_openid: &str) -> bool {
        if !self.enabled {
            return false;
        }
        if self.apply_to_all_groups {
            return true;
        }
        let target = group_openid.trim();
        !target.is_empty() && self.group_openids.iter().any(|g| g.trim() == target)
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if !(60..=MAX_JOIN_GATE_MUTE_SECS).contains(&self.mute_duration_secs) {
            return Err(CoreError::Config(format!(
                "github_verify.join_gate.mute_duration_secs must be in 60..={MAX_JOIN_GATE_MUTE_SECS}"
            )));
        }
        if !(60..=86_400).contains(&self.verify_timeout_secs) {
            return Err(CoreError::Config(
                "github_verify.join_gate.verify_timeout_secs must be in 60..=86400".to_owned(),
            ));
        }
        Ok(())
    }
}

/// `[github_verify]` 只读 GitHub 身份与活跃度校验配置。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GithubVerifyConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<SecretString>,
    #[serde(default = "default_client_secret_env")]
    pub client_secret_env: Option<String>,
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,
    #[serde(default = "default_oauth_base_url")]
    pub oauth_base_url: String,
    #[serde(default = "default_readonly_scopes")]
    pub oauth_scopes: Vec<String>,
    #[serde(default = "default_public_repos_min")]
    pub public_repos_min: u32,
    #[serde(default = "default_recent_days")]
    pub recent_days: u32,
    #[serde(default = "default_recent_activity_min")]
    pub recent_activity_min: u32,
    #[serde(default)]
    pub target_repos: Vec<String>,
    #[serde(default = "default_true")]
    pub include_dynamic_repos: bool,
    #[serde(default = "default_max_checked_repos")]
    pub max_checked_repos: usize,
    #[serde(default = "default_ttl_secs")]
    pub oauth_state_ttl_secs: u64,
    #[serde(default = "default_ttl_secs")]
    pub short_code_ttl_secs: u64,
    /// 群聊/频道 `/gh verify` 是否要求回填 6 位确认短码（设为 `false` 时授权通过即直接落库生效，无需 `/gh verify-confirm`）。
    #[serde(default = "default_true")]
    pub require_confirm_code: bool,
    #[serde(default = "default_bot_display_name")]
    pub bot_display_name: String,
    #[serde(default)]
    pub join_gate: GroupJoinGateConfig,
}

impl Default for GithubVerifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_id: None,
            client_secret: None,
            client_secret_env: default_client_secret_env(),
            api_base_url: default_api_base_url(),
            oauth_base_url: default_oauth_base_url(),
            oauth_scopes: default_readonly_scopes(),
            public_repos_min: default_public_repos_min(),
            recent_days: default_recent_days(),
            recent_activity_min: default_recent_activity_min(),
            target_repos: Vec::new(),
            include_dynamic_repos: true,
            max_checked_repos: default_max_checked_repos(),
            oauth_state_ttl_secs: default_ttl_secs(),
            short_code_ttl_secs: default_ttl_secs(),
            require_confirm_code: true,
            bot_display_name: default_bot_display_name(),
            join_gate: GroupJoinGateConfig::default(),
        }
    }
}

impl GithubVerifyConfig {
    /// 解析 `client_secret`（环境变量优先，绝不写入日志）。
    #[must_use]
    pub fn resolve_client_secret(&self) -> Option<Zeroizing<String>> {
        if let Some(name) = &self.client_secret_env {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                if let Ok(val) = std::env::var(trimmed) {
                    if !val.trim().is_empty() {
                        return Some(Zeroizing::new(val));
                    }
                }
            }
        }
        self.client_secret
            .as_ref()
            .filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()))
    }

    /// 校验 `[github_verify]` 合法性（非本机回环禁止明文 `http://`，校验 `target_repos` 格式）。
    pub fn validate(&self) -> Result<(), CoreError> {
        validate_https_or_loopback_url("github_verify.api_base_url", &self.api_base_url)?;
        validate_https_or_loopback_url("github_verify.oauth_base_url", &self.oauth_base_url)?;
        if self.recent_days == 0 {
            return Err(CoreError::Config(
                "github_verify.recent_days must be >= 1".to_owned(),
            ));
        }
        if self.max_checked_repos == 0 {
            return Err(CoreError::Config(
                "github_verify.max_checked_repos must be >= 1".to_owned(),
            ));
        }
        if self.oauth_state_ttl_secs == 0 || self.short_code_ttl_secs == 0 {
            return Err(CoreError::Config(
                "github_verify.oauth_state_ttl_secs and short_code_ttl_secs must be > 0".to_owned(),
            ));
        }
        let _ = normalize_repo_list(&self.target_repos)?;
        self.join_gate.validate()?;
        if self.enabled
            && self
                .client_id
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(CoreError::Config(
                "github_verify.client_id is required when github_verify.enabled = true".to_owned(),
            ));
        }
        Ok(())
    }

    /// 返回归一化小写并保序去重后的静态绑定仓库列表。
    #[must_use]
    pub fn normalized_target_repos(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for raw in &self.target_repos {
            if let Ok(norm) = normalize_github_repo(raw) {
                if seen.insert(norm.clone()) {
                    out.push(norm);
                }
            }
        }
        out
    }

    /// 应用 `HX_QQBOT__GITHUB_VERIFY__*` 环境变量覆盖。
    pub(super) fn apply_env_overrides<F>(&mut self, env_get: &F) -> Result<(), CoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__ENABLED") {
            self.enabled = parse_env_bool("HX_QQBOT__GITHUB_VERIFY__ENABLED", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__CLIENT_ID") {
            self.client_id = Some(v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__CLIENT_SECRET") {
            self.client_secret = Some(SecretString::new(v));
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__CLIENT_SECRET_ENV") {
            self.client_secret_env = Some(v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__API_BASE_URL") {
            self.api_base_url = v;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__OAUTH_BASE_URL") {
            self.oauth_base_url = v;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__OAUTH_SCOPES") {
            self.oauth_scopes = split_csv(&v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__PUBLIC_REPOS_MIN") {
            self.public_repos_min = parse_env_num("HX_QQBOT__GITHUB_VERIFY__PUBLIC_REPOS_MIN", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__RECENT_DAYS") {
            self.recent_days = parse_env_num("HX_QQBOT__GITHUB_VERIFY__RECENT_DAYS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__RECENT_ACTIVITY_MIN") {
            self.recent_activity_min =
                parse_env_num("HX_QQBOT__GITHUB_VERIFY__RECENT_ACTIVITY_MIN", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__TARGET_REPOS") {
            self.target_repos = split_csv(&v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__INCLUDE_DYNAMIC_REPOS") {
            self.include_dynamic_repos =
                parse_env_bool("HX_QQBOT__GITHUB_VERIFY__INCLUDE_DYNAMIC_REPOS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__MAX_CHECKED_REPOS") {
            self.max_checked_repos =
                parse_env_num("HX_QQBOT__GITHUB_VERIFY__MAX_CHECKED_REPOS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__OAUTH_STATE_TTL_SECS") {
            self.oauth_state_ttl_secs =
                parse_env_num("HX_QQBOT__GITHUB_VERIFY__OAUTH_STATE_TTL_SECS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__SHORT_CODE_TTL_SECS") {
            self.short_code_ttl_secs =
                parse_env_num("HX_QQBOT__GITHUB_VERIFY__SHORT_CODE_TTL_SECS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__REQUIRE_CONFIRM_CODE") {
            self.require_confirm_code =
                parse_env_bool("HX_QQBOT__GITHUB_VERIFY__REQUIRE_CONFIRM_CODE", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__BOT_DISPLAY_NAME") {
            self.bot_display_name = v;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__JOIN_GATE__ENABLED") {
            self.join_gate.enabled =
                parse_env_bool("HX_QQBOT__GITHUB_VERIFY__JOIN_GATE__ENABLED", &v)?;
        }
        if let Some(v) = env_non_empty(
            env_get,
            "HX_QQBOT__GITHUB_VERIFY__JOIN_GATE__APPLY_TO_ALL_GROUPS",
        ) {
            self.join_gate.apply_to_all_groups = parse_env_bool(
                "HX_QQBOT__GITHUB_VERIFY__JOIN_GATE__APPLY_TO_ALL_GROUPS",
                &v,
            )?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB_VERIFY__JOIN_GATE__GROUP_OPENIDS")
        {
            self.join_gate.group_openids = split_csv(&v);
        }
        if let Some(v) = env_non_empty(
            env_get,
            "HX_QQBOT__GITHUB_VERIFY__JOIN_GATE__VERIFY_TIMEOUT_SECS",
        ) {
            self.join_gate.verify_timeout_secs = parse_env_num(
                "HX_QQBOT__GITHUB_VERIFY__JOIN_GATE__VERIFY_TIMEOUT_SECS",
                &v,
            )?;
        }
        Ok(())
    }
}

impl fmt::Debug for GithubVerifyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubVerifyConfig")
            .field("enabled", &self.enabled)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_secret_env", &self.client_secret_env)
            .field("api_base_url", &self.api_base_url)
            .field("oauth_base_url", &self.oauth_base_url)
            .field("oauth_scopes", &self.oauth_scopes)
            .field("public_repos_min", &self.public_repos_min)
            .field("recent_days", &self.recent_days)
            .field("recent_activity_min", &self.recent_activity_min)
            .field("target_repos", &self.target_repos)
            .field("include_dynamic_repos", &self.include_dynamic_repos)
            .field("max_checked_repos", &self.max_checked_repos)
            .field("oauth_state_ttl_secs", &self.oauth_state_ttl_secs)
            .field("short_code_ttl_secs", &self.short_code_ttl_secs)
            .field("require_confirm_code", &self.require_confirm_code)
            .field("bot_display_name", &self.bot_display_name)
            .field("join_gate", &self.join_gate)
            .finish()
    }
}

/// 严格校验并归一化 GitHub 仓库标识为小写 `owner/repo`（防路径穿越与 Search 语法注入）。
pub fn normalize_github_repo(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(CoreError::Validation(format!(
            "invalid GitHub repo `{raw}`: expected `owner/repo`"
        )));
    };
    if repo.contains('/') {
        return Err(CoreError::Validation(format!(
            "invalid GitHub repo `{raw}`: expected single `/` separator"
        )));
    }
    let owner_ok = !owner.is_empty()
        && owner.len() <= 39
        && !owner.starts_with('-')
        && !owner.ends_with('-')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !owner_ok {
        return Err(CoreError::Validation(format!(
            "invalid GitHub repo owner `{owner}` in `{raw}`"
        )));
    }
    let repo_ok = !repo.is_empty()
        && repo.len() <= 100
        && repo != "."
        && repo != ".."
        && !repo.contains("..")
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !repo_ok {
        return Err(CoreError::Validation(format!(
            "invalid GitHub repo name `{repo}` in `{raw}`"
        )));
    }
    Ok(format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    ))
}

/// 批量校验、归一化小写并保序去重 `owner/repo` 列表。
pub fn normalize_repo_list<I, S>(items: I) -> Result<Vec<String>, CoreError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let norm = normalize_github_repo(item.as_ref())?;
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

fn default_client_secret_env() -> Option<String> {
    Some(DEFAULT_GITHUB_VERIFY_CLIENT_SECRET_ENV.to_owned())
}
fn default_api_base_url() -> String {
    DEFAULT_VERIFY_API_BASE_URL.to_owned()
}
fn default_oauth_base_url() -> String {
    DEFAULT_VERIFY_OAUTH_BASE_URL.to_owned()
}
fn default_readonly_scopes() -> Vec<String> {
    vec!["read:user".to_owned()]
}
const fn default_public_repos_min() -> u32 {
    DEFAULT_VERIFY_PUBLIC_REPOS_MIN
}
const fn default_recent_days() -> u32 {
    DEFAULT_VERIFY_RECENT_DAYS
}
const fn default_recent_activity_min() -> u32 {
    DEFAULT_VERIFY_RECENT_ACTIVITY_MIN
}
const fn default_true() -> bool {
    true
}
const fn default_max_checked_repos() -> usize {
    DEFAULT_VERIFY_MAX_CHECKED_REPOS
}
const fn default_ttl_secs() -> u64 {
    DEFAULT_VERIFY_TTL_SECS
}
fn default_bot_display_name() -> String {
    DEFAULT_VERIFY_BOT_DISPLAY_NAME.to_owned()
}
fn default_join_gate_group_name() -> String {
    DEFAULT_JOIN_GATE_GROUP_NAME.to_owned()
}
fn default_join_gate_fallback_hint() -> String {
    DEFAULT_JOIN_GATE_FALLBACK_HINT.to_owned()
}
const fn default_join_gate_mute_secs() -> u64 {
    DEFAULT_JOIN_GATE_MUTE_SECS
}
const fn default_join_gate_verify_timeout_secs() -> u64 {
    DEFAULT_JOIN_GATE_VERIFY_TIMEOUT_SECS
}
