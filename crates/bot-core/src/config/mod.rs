//! 宿主强类型配置体系（纯 `toml` + `serde(deny_unknown_fields)` + `HX_QQBOT__*` 环境变量覆盖）。
//!
//! 安全不变量：
//! - 所有密钥、令牌、私钥字段均以 [`SecretString`] 持有并在 `Drop` 时清零。
//! - 所有配置结构体的 `Debug` 输出严格脱敏，绝不打印任何 secret / token / private_key / master_key。
//! - 环境变量读取支持注入查找函数，测试无需调用 Edition 2024 下 `unsafe` 的 `std::env::set_var`。

mod access;
mod content_guard;
mod rate_limit;
mod release_push;
mod sections;
mod verify;

pub use access::{
    AccessControlConfig, AccessScope, DisableActionMode, StaticAccessRule,
    is_protected_admin_command, normalize_command_name,
};
pub use content_guard::{
    ContentGuardConfig, DEFAULT_CONTENT_GUARD_MUTE_SECS, DEFAULT_DOC_SCAN_MAX_BYTES,
    DEFAULT_DOC_SCAN_TIMEOUT_MS, MAX_CONTENT_GUARD_MUTE_SECS, MAX_DOC_SCAN_MAX_BYTES,
    MAX_DOC_SCAN_TIMEOUT_MS, MIN_DOC_SCAN_TIMEOUT_MS,
};
pub use rate_limit::{
    DEFAULT_RL_ADMIN_MULTIPLIER, DEFAULT_RL_GROUP_LIMIT, DEFAULT_RL_TRUSTED_MULTIPLIER,
    DEFAULT_RL_USER_LIMIT, DEFAULT_RL_VIOLATION_BAN_SECS, DEFAULT_RL_WINDOW_SECS, RateLimitConfig,
    StaticCommandRateLimit,
};
pub use release_push::{
    MAX_RELEASE_PUSH_FILE_BYTES, ReleasePushConfig,
    is_valid_group_openid as is_valid_release_push_group_openid,
};
pub use sections::{
    AdminIdentity, BotConfig, GithubConfig, GuardFailPolicy, MediaConfig, QuotaConfig,
    QuotaOverride, QuotaTargetKind, RbacConfig, RoutingConfig, S3MediaConfig, ServerConfig,
    StorageConfig,
};
pub use verify::{
    DEFAULT_GITHUB_VERIFY_CLIENT_SECRET_ENV, DEFAULT_JOIN_GATE_MUTE_SECS,
    DEFAULT_JOIN_GATE_VERIFY_TIMEOUT_SECS, GithubVerifyConfig, GroupJoinGateConfig,
    MAX_JOIN_GATE_MUTE_SECS, normalize_github_repo, normalize_repo_list,
};

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::error::CoreError;

/// 自动清零且 `Debug` / `Serialize` 严格脱敏的敏感字符串包装类型。
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// 构造敏感字符串包装器。
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// 显式读取明文值（调用方须确保不写入日志或错误响应）。
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// 判断去空白后是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::new)
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("[REDACTED]")
    }
}

/// 宿主根配置。
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub bots: Vec<BotConfig>,
    #[serde(default)]
    pub quota: QuotaConfig,
    #[serde(default)]
    pub media: MediaConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub github: GithubConfig,
    #[serde(default)]
    pub github_verify: GithubVerifyConfig,
    #[serde(default)]
    pub rbac: RbacConfig,
    #[serde(default)]
    pub access_control: AccessControlConfig,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub content_guard: ContentGuardConfig,
    #[serde(default)]
    pub release_push: ReleasePushConfig,
}

impl fmt::Debug for HostConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostConfig")
            .field("server", &self.server)
            .field("storage", &self.storage)
            .field("bots", &self.bots)
            .field("quota", &self.quota)
            .field("media", &self.media)
            .field("routing", &self.routing)
            .field("github", &self.github)
            .field("github_verify", &self.github_verify)
            .field("rbac", &self.rbac)
            .field("access_control", &self.access_control)
            .field("rate_limit", &self.rate_limit)
            .field("content_guard", &self.content_guard)
            .field("release_push", &self.release_push)
            .finish()
    }
}

impl HostConfig {
    /// 从 TOML 文件加载配置，应用宿主 `HX_QQBOT__*` 环境变量覆盖并执行 [`Self::validate`]。
    pub fn load_from_file(path: &Path) -> Result<Self, CoreError> {
        let content = std::fs::read_to_string(path).map_err(|err| {
            CoreError::Config(format!(
                "failed to read config file `{}`: {err}",
                path.display()
            ))
        })?;
        Self::load_from_toml_str(&content)
    }

    /// 从 TOML 字符串加载配置并应用当前进程环境变量覆盖。
    pub fn load_from_toml_str(input: &str) -> Result<Self, CoreError> {
        Self::load_from_toml_with_env(input, |key| std::env::var(key).ok())
    }

    /// 从 TOML 字符串加载配置并通过自定义查找器应用 `HX_QQBOT__*` 覆盖（便于无副作用单测）。
    pub fn load_from_toml_with_env<F>(input: &str, env_get: F) -> Result<Self, CoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg: Self = toml::from_str(input)
            .map_err(|err| CoreError::Config(format!("failed to parse TOML config: {err}")))?;
        cfg.apply_env_overrides(&env_get)?;
        cfg.server.oauth_ui_base_url = cfg.server.normalized_oauth_ui_base_url();
        cfg.validate()?;
        cfg.github_verify.target_repos = cfg.github_verify.normalized_target_repos();
        Ok(cfg)
    }

    /// 执行配置完整性校验（重复 `bot_id`/`app_id`、非法地址/URL/CIDR 与非零约束）。
    pub fn validate(&self) -> Result<(), CoreError> {
        self.server.bind_addr.parse::<SocketAddr>().map_err(|err| {
            CoreError::Config(format!(
                "invalid server.bind_addr `{}`: {err}",
                self.server.bind_addr
            ))
        })?;
        self.server
            .rpc_bind_addr
            .parse::<SocketAddr>()
            .map_err(|err| {
                CoreError::Config(format!(
                    "invalid server.rpc_bind_addr `{}`: {err}",
                    self.server.rpc_bind_addr
                ))
            })?;
        if let Some(base) = &self.server.public_base_url {
            validate_http_url("server.public_base_url", base)?;
        }
        if let Some(ui_base) = self.server.normalized_oauth_ui_base_url() {
            validate_oauth_ui_base_url("server.oauth_ui_base_url", &ui_base)?;
        }
        for cidr in &self.server.trusted_proxy_cidrs {
            validate_cidr(cidr)?;
        }
        if self.server.max_body_bytes == 0 {
            return Err(CoreError::Config(
                "server.max_body_bytes must be > 0".to_owned(),
            ));
        }
        if self.storage.read_pool_size == 0 {
            return Err(CoreError::Config(
                "storage.read_pool_size must be > 0".to_owned(),
            ));
        }
        if self.storage.master_key_env.trim().is_empty() {
            return Err(CoreError::Config(
                "storage.master_key_env must not be empty".to_owned(),
            ));
        }
        if self.media.max_upload_bytes == 0 {
            return Err(CoreError::Config(
                "media.max_upload_bytes must be > 0".to_owned(),
            ));
        }
        if self.media.signed_url_ttl_secs == 0 {
            return Err(CoreError::Config(
                "media.signed_url_ttl_secs must be > 0".to_owned(),
            ));
        }
        if let Some(s3) = &self.media.s3 {
            validate_http_url("media.s3.endpoint", &s3.endpoint)?;
            if s3.bucket.trim().is_empty() {
                return Err(CoreError::Config(
                    "media.s3.bucket must not be empty".to_owned(),
                ));
            }
            if let Some(pub_url) = &s3.public_base_url {
                validate_http_url("media.s3.public_base_url", pub_url)?;
            }
        }
        if self.routing.guard_timeout_ms == 0 {
            return Err(CoreError::Config(
                "routing.guard_timeout_ms must be > 0".to_owned(),
            ));
        }
        if self.routing.default_session_ttl_secs == 0 {
            return Err(CoreError::Config(
                "routing.default_session_ttl_secs must be > 0".to_owned(),
            ));
        }
        if self.routing.command_prefixes.is_empty()
            || self
                .routing
                .command_prefixes
                .iter()
                .any(|p| p.trim().is_empty())
        {
            return Err(CoreError::Config(
                "routing.command_prefixes must contain at least one non-empty prefix".to_owned(),
            ));
        }

        let mut seen_ids = HashSet::new();
        let mut seen_app_ids = HashSet::new();
        for bot in &self.bots {
            if bot.id.trim().is_empty() {
                return Err(CoreError::Config("bots[].id must not be empty".to_owned()));
            }
            if bot.app_id.trim().is_empty() {
                return Err(CoreError::Config(format!(
                    "bots[id={}].app_id must not be empty",
                    bot.id
                )));
            }
            if !seen_ids.insert(bot.id.clone()) {
                return Err(CoreError::Config(format!("duplicate bot id `{}`", bot.id)));
            }
            if !seen_app_ids.insert(bot.app_id.clone()) {
                return Err(CoreError::Config(format!(
                    "duplicate bot app_id `{}`",
                    bot.app_id
                )));
            }
            if let Some(url) = &bot.api_base_url {
                validate_http_url("bots[].api_base_url", url)?;
            }
            if let Some(url) = &bot.token_url {
                validate_http_url("bots[].token_url", url)?;
            }
            if bot.enabled
                && bot.app_secret.as_ref().is_none_or(SecretString::is_empty)
                && bot
                    .app_secret_env
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err(CoreError::Config(format!(
                    "enabled bot `{}` must set either `app_secret` or `app_secret_env`",
                    bot.id
                )));
            }
        }

        validate_https_or_loopback_url("github.api_base_url", &self.github.api_base_url)?;
        validate_https_or_loopback_url("github.oauth_base_url", &self.github.oauth_base_url)?;
        if self.github.short_code_ttl_secs == 0 || self.github.confirm_ttl_secs == 0 {
            return Err(CoreError::Config(
                "github.short_code_ttl_secs and confirm_ttl_secs must be > 0".to_owned(),
            ));
        }
        if self.github.enabled
            && self
                .github
                .client_id
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(CoreError::Config(
                "github.client_id is required when github.enabled = true".to_owned(),
            ));
        }

        self.github_verify.validate()?;
        self.access_control.validate()?;
        self.rate_limit.validate()?;
        self.content_guard.validate()?;
        self.release_push.validate()?;
        if self.release_push.enabled && !self.bots.iter().any(|b| b.id == self.release_push.bot_id)
        {
            return Err(CoreError::Config(format!(
                "release_push.bot_id `{}` does not match any [[bots]].id",
                self.release_push.bot_id
            )));
        }

        Ok(())
    }

    fn apply_env_overrides<F>(&mut self, env_get: &F) -> Result<(), CoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__SERVER__BIND_ADDR") {
            self.server.bind_addr = v;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__SERVER__RPC_BIND_ADDR") {
            self.server.rpc_bind_addr = v;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__SERVER__PUBLIC_BASE_URL") {
            self.server.public_base_url = Some(v);
        }
        if let Some(raw) = env_get("HX_QQBOT__SERVER__OAUTH_UI_BASE_URL") {
            let trimmed = raw.trim().trim_end_matches('/');
            self.server.oauth_ui_base_url = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            };
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__SERVER__TRUSTED_PROXY_CIDRS") {
            self.server.trusted_proxy_cidrs = split_csv(&v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__SERVER__MAX_BODY_BYTES") {
            self.server.max_body_bytes = parse_env_num("HX_QQBOT__SERVER__MAX_BODY_BYTES", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__SERVER__WEBHOOK_MAX_SKEW_SECS") {
            self.server.webhook_max_skew_secs =
                parse_env_num("HX_QQBOT__SERVER__WEBHOOK_MAX_SKEW_SECS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__SERVER__ENABLE_OPENAPI") {
            self.server.enable_openapi = parse_env_bool("HX_QQBOT__SERVER__ENABLE_OPENAPI", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__SERVER__ADMIN_TOKENS") {
            self.server.admin_tokens = split_csv(&v).into_iter().map(SecretString::new).collect();
        }
        // 兼容简写变量 `HX_QQBOT__ADMIN_TOKEN`（便于单令牌容器部署）。
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__ADMIN_TOKEN") {
            let tokens: Vec<SecretString> =
                split_csv(&v).into_iter().map(SecretString::new).collect();
            if !tokens.is_empty() {
                self.server.admin_tokens = tokens;
            }
        }

        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__STORAGE__DB_PATH") {
            self.storage.db_path = PathBuf::from(v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__STORAGE__PLUGINS_DIR") {
            self.storage.plugins_dir = PathBuf::from(v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__STORAGE__PLUGINS_DATA_DIR") {
            self.storage.plugins_data_dir = PathBuf::from(v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__STORAGE__MEDIA_DIR") {
            self.storage.media_dir = PathBuf::from(v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__STORAGE__MASTER_KEY_ENV") {
            self.storage.master_key_env = v;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__STORAGE__READ_POOL_SIZE") {
            self.storage.read_pool_size = parse_env_num("HX_QQBOT__STORAGE__READ_POOL_SIZE", &v)?;
        }

        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__QUOTA__GROUP_MONTHLY_LIMIT") {
            self.quota.group_monthly_limit =
                parse_env_num("HX_QQBOT__QUOTA__GROUP_MONTHLY_LIMIT", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__QUOTA__C2C_MONTHLY_LIMIT") {
            self.quota.c2c_monthly_limit = parse_env_num("HX_QQBOT__QUOTA__C2C_MONTHLY_LIMIT", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__QUOTA__CHANNEL_DAILY_LIMIT") {
            self.quota.channel_daily_limit =
                parse_env_num("HX_QQBOT__QUOTA__CHANNEL_DAILY_LIMIT", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__QUOTA__DIGEST_WINDOW_SECS") {
            self.quota.digest_window_secs =
                parse_env_num("HX_QQBOT__QUOTA__DIGEST_WINDOW_SECS", &v)?;
        }

        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__MEDIA__MAX_UPLOAD_BYTES") {
            self.media.max_upload_bytes = parse_env_num("HX_QQBOT__MEDIA__MAX_UPLOAD_BYTES", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__MEDIA__SIGNED_URL_TTL_SECS") {
            self.media.signed_url_ttl_secs =
                parse_env_num("HX_QQBOT__MEDIA__SIGNED_URL_TTL_SECS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__MEDIA__SIGNING_SECRET_ENV") {
            self.media.signing_secret_env = v;
        }

        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__ROUTING__GUARD_TIMEOUT_MS") {
            self.routing.guard_timeout_ms =
                parse_env_num("HX_QQBOT__ROUTING__GUARD_TIMEOUT_MS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__ROUTING__GUARD_FAIL_POLICY") {
            self.routing.guard_fail_policy = match v.to_ascii_lowercase().as_str() {
                "open" => GuardFailPolicy::Open,
                "closed" => GuardFailPolicy::Closed,
                other => {
                    return Err(CoreError::Config(format!(
                        "invalid HX_QQBOT__ROUTING__GUARD_FAIL_POLICY `{other}`: expected `open` or `closed`"
                    )));
                }
            };
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__ROUTING__DEFAULT_SESSION_TTL_SECS") {
            self.routing.default_session_ttl_secs =
                parse_env_num("HX_QQBOT__ROUTING__DEFAULT_SESSION_TTL_SECS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__ROUTING__COMMAND_PREFIXES") {
            self.routing.command_prefixes = split_csv(&v);
        }

        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__ENABLED") {
            self.github.enabled = parse_env_bool("HX_QQBOT__GITHUB__ENABLED", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__APP_ID") {
            self.github.app_id = Some(parse_env_num("HX_QQBOT__GITHUB__APP_ID", &v)?);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__CLIENT_ID") {
            self.github.client_id = Some(v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__CLIENT_SECRET") {
            self.github.client_secret = Some(SecretString::new(v));
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__WEBHOOK_SECRET") {
            self.github.webhook_secret = Some(SecretString::new(v));
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__WEBHOOK_SECRET_PREVIOUS") {
            self.github.webhook_secret_previous = Some(SecretString::new(v));
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__API_BASE_URL") {
            self.github.api_base_url = v;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__OAUTH_BASE_URL") {
            self.github.oauth_base_url = v;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__APP_PRIVATE_KEY_PEM") {
            self.github.app_private_key_pem = Some(SecretString::new(v));
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__OAUTH_SCOPES") {
            self.github.oauth_scopes = split_csv(&v);
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__SHORT_CODE_TTL_SECS") {
            self.github.short_code_ttl_secs =
                parse_env_num("HX_QQBOT__GITHUB__SHORT_CODE_TTL_SECS", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__GITHUB__CONFIRM_TTL_SECS") {
            self.github.confirm_ttl_secs = parse_env_num("HX_QQBOT__GITHUB__CONFIRM_TTL_SECS", &v)?;
        }

        self.github_verify.apply_env_overrides(env_get)?;

        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__CONTENT_GUARD__ENABLED") {
            self.content_guard.enabled = parse_env_bool("HX_QQBOT__CONTENT_GUARD__ENABLED", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__CONTENT_GUARD__ACTIVE") {
            self.content_guard.active = parse_env_bool("HX_QQBOT__CONTENT_GUARD__ACTIVE", &v)?;
        }
        if let Some(v) = env_non_empty(env_get, "HX_QQBOT__CONTENT_GUARD__MUTE_SECS") {
            self.content_guard.mute_secs =
                parse_env_num("HX_QQBOT__CONTENT_GUARD__MUTE_SECS", &v)?;
        }

        self.release_push.apply_env_overrides(env_get)?;

        Ok(())
    }
}

fn validate_http_url(field: &str, raw: &str) -> Result<(), CoreError> {
    let parsed = reqwest::Url::parse(raw)
        .map_err(|err| CoreError::Config(format!("invalid URL in `{field}` (`{raw}`): {err}")))?;
    match parsed.scheme() {
        "http" | "https" => Ok(()),
        other => Err(CoreError::Config(format!(
            "invalid URL scheme `{other}` in `{field}`: must be `http` or `https`"
        ))),
    }
}

/// 校验敏感外部 API/OAuth 基地址：要求 `https://`，仅对本机回环地址放行明文 `http://`（便于本地 mock/测试），
/// 同时禁止 URL 内嵌 `username:password` 防凭据泄露与解析歧义。
pub fn validate_https_or_loopback_url(field: &str, raw: &str) -> Result<(), CoreError> {
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|err| CoreError::Config(format!("invalid URL in `{field}` (`{raw}`): {err}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::Config(format!(
            "URL in `{field}` must not embed userinfo credentials"
        )));
    }
    let Some(host) = parsed.host_str() else {
        return Err(CoreError::Config(format!(
            "URL in `{field}` is missing host"
        )));
    };
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            if matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
                Ok(())
            } else {
                Err(CoreError::Config(format!(
                    "plaintext `http://` in `{field}` is only permitted for loopback hosts (127.0.0.1, localhost, [::1]); got `{host}`"
                )))
            }
        }
        other => Err(CoreError::Config(format!(
            "invalid URL scheme `{other}` in `{field}`: must be `https` (or `http` for loopback)"
        ))),
    }
}

fn validate_oauth_ui_base_url(field: &str, raw: &str) -> Result<(), CoreError> {
    let trimmed = raw.trim();
    validate_https_or_loopback_url(field, trimmed)?;
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|err| CoreError::Config(format!("invalid URL in `{field}` (`{raw}`): {err}")))?;
    if parsed.query().is_some() {
        return Err(CoreError::Config(format!(
            "URL in `{field}` must not contain a query string"
        )));
    }
    if parsed.fragment().is_some() {
        return Err(CoreError::Config(format!(
            "URL in `{field}` must not contain a fragment"
        )));
    }
    Ok(())
}

fn validate_cidr(raw: &str) -> Result<(), CoreError> {
    let (ip_str, prefix_str) = raw
        .split_once('/')
        .ok_or_else(|| CoreError::Config(format!("invalid CIDR `{raw}` in trusted_proxy_cidrs")))?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|err| CoreError::Config(format!("invalid IP in CIDR `{raw}`: {err}")))?;
    let prefix: u8 = prefix_str.parse().map_err(|err| {
        CoreError::Config(format!("invalid prefix length in CIDR `{raw}`: {err}"))
    })?;
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_prefix {
        return Err(CoreError::Config(format!(
            "CIDR `{raw}` prefix length {prefix} exceeds max {max_prefix}"
        )));
    }
    Ok(())
}

fn env_non_empty<F>(env_get: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    env_get(key).filter(|v| !v.trim().is_empty())
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_env_num<T: std::str::FromStr>(key: &str, raw: &str) -> Result<T, CoreError>
where
    T::Err: fmt::Display,
{
    raw.trim()
        .parse::<T>()
        .map_err(|err| CoreError::Config(format!("invalid integer in env `{key}`: {err}")))
}

fn parse_env_bool(key: &str, raw: &str) -> Result<bool, CoreError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(CoreError::Config(format!(
            "invalid boolean `{other}` in env `{key}`"
        ))),
    }
}
