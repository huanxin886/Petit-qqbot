//! 宿主配置各分节结构体定义、默认值与敏感字段脱敏 Debug 实现。

use std::fmt;
use std::path::PathBuf;

use bot_rpc_schema::PermissionLevel;
use qq_official_client::QqClientConfig;
use qq_official_types::{MessageTarget, RenderMode, TemplateParamMapping};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::SecretString;
use crate::crypto::{SecretCipher, decode_32byte_key};
use crate::error::CoreError;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_RPC_BIND_ADDR: &str = "127.0.0.1:18790";
const DEFAULT_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_WEBHOOK_MAX_SKEW_SECS: u64 = 300;
const DEFAULT_DB_PATH: &str = "data/host.db";
const DEFAULT_PLUGINS_DIR: &str = "plugins";
const DEFAULT_PLUGINS_DATA_DIR: &str = "data/plugins";
const DEFAULT_MEDIA_DIR: &str = "data/media";
const DEFAULT_MASTER_KEY_ENV: &str = "HX_QQBOT_MASTER_KEY";
const DEFAULT_READ_POOL_SIZE: usize = 4;
const DEFAULT_GROUP_MONTHLY_LIMIT: u32 = 4;
const DEFAULT_C2C_MONTHLY_LIMIT: u32 = 4;
const DEFAULT_CHANNEL_DAILY_LIMIT: u32 = 100;
const DEFAULT_DIGEST_WINDOW_SECS: u64 = 60;
const DEFAULT_MAX_UPLOAD_BYTES: u64 = 10 * 1024 * 1024;
const DEFAULT_SIGNED_URL_TTL_SECS: u64 = 600;
const DEFAULT_MEDIA_OBJECT_TTL_SECS: u64 = 86_400;
const DEFAULT_MEDIA_SIGNING_SECRET_ENV: &str = "HX_QQBOT_MEDIA_SIGNING_SECRET";
const DEFAULT_GUARD_TIMEOUT_MS: u64 = 200;
const DEFAULT_SESSION_TTL_SECS: u64 = 120;
const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";
const DEFAULT_GITHUB_OAUTH_BASE_URL: &str = "https://github.com";
const DEFAULT_SHORT_CODE_TTL_SECS: u64 = 300;
const DEFAULT_CONFIRM_TTL_SECS: u64 = 300;

/// `[server]` HTTP 网关与本地 RPC 监听配置。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_rpc_bind_addr")]
    pub rpc_bind_addr: String,
    #[serde(default)]
    pub public_base_url: Option<String>,
    /// 可选前后端分离 OAuth 网页基地址（如 `https://verify.example.com`）。
    ///
    /// 配置后宿主所有 `/oauth/github*` 路由不再输出内联 HTML，统一 `302 Found` 跳转至该前端站点，
    /// 并通过一次性不透明 ticket 与 `GET /api/oauth/meta` / `POST /api/oauth/result` 交互。
    #[serde(default)]
    pub oauth_ui_base_url: Option<String>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_webhook_max_skew_secs")]
    pub webhook_max_skew_secs: u64,
    #[serde(default)]
    pub admin_tokens: Vec<SecretString>,
    #[serde(default = "default_true")]
    pub enable_openapi: bool,
}

impl ServerConfig {
    /// 返回归一化后的 OAuth 前端基地址（去首尾空白、去末尾 `/`；空白字符串归一为 `None`）。
    #[must_use]
    pub fn normalized_oauth_ui_base_url(&self) -> Option<String> {
        self.oauth_ui_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty())
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            rpc_bind_addr: default_rpc_bind_addr(),
            public_base_url: None,
            oauth_ui_base_url: None,
            trusted_proxy_cidrs: Vec::new(),
            max_body_bytes: default_max_body_bytes(),
            webhook_max_skew_secs: default_webhook_max_skew_secs(),
            admin_tokens: Vec::new(),
            enable_openapi: true,
        }
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("rpc_bind_addr", &self.rpc_bind_addr)
            .field("public_base_url", &self.public_base_url)
            .field("oauth_ui_base_url", &self.oauth_ui_base_url)
            .field("trusted_proxy_cidrs", &self.trusted_proxy_cidrs)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("webhook_max_skew_secs", &self.webhook_max_skew_secs)
            .field("admin_tokens_count", &self.admin_tokens.len())
            .field("enable_openapi", &self.enable_openapi)
            .finish()
    }
}

/// `[storage]` SQLite、插件目录与主密钥环境变量配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,
    #[serde(default = "default_plugins_dir")]
    pub plugins_dir: PathBuf,
    #[serde(default = "default_plugins_data_dir")]
    pub plugins_data_dir: PathBuf,
    #[serde(default = "default_media_dir")]
    pub media_dir: PathBuf,
    #[serde(default = "default_master_key_env")]
    pub master_key_env: String,
    #[serde(default = "default_read_pool_size")]
    pub read_pool_size: usize,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_path: default_db_path(),
            plugins_dir: default_plugins_dir(),
            plugins_data_dir: default_plugins_data_dir(),
            media_dir: default_media_dir(),
            master_key_env: default_master_key_env(),
            read_pool_size: default_read_pool_size(),
        }
    }
}

impl StorageConfig {
    /// 从当前进程环境变量读取并解码 32 字节 AEAD 主密钥，缺失时附带本地开发生成提示。
    pub fn resolve_master_key(&self) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        self.resolve_master_key_with(|k| std::env::var(k).ok())
    }

    /// 使用自定义环境变量读取器解析主密钥。
    pub fn resolve_master_key_with<F>(&self, env_get: F) -> Result<Zeroizing<[u8; 32]>, CoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw = env_get(&self.master_key_env).ok_or_else(|| {
            CoreError::Config(format!(
                "missing master key environment variable `{}`. For local development, generate one with `openssl rand -hex 32` (or `SecretCipher::generate_key_hex()`).",
                self.master_key_env
            ))
        })?;
        decode_32byte_key(&raw).map_err(|err| {
            CoreError::Config(format!(
                "invalid master key in env `{}`: {err}. Expected 64-char hex or base64 encoding of 32 random bytes.",
                self.master_key_env
            ))
        })
    }

    /// 便捷构造 [`SecretCipher`]。
    pub fn build_cipher(&self) -> Result<SecretCipher, CoreError> {
        let key = self.resolve_master_key()?;
        Ok(SecretCipher::new(*key))
    }
}

/// `[[bots]]` 原生多 Bot 配置条目。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BotConfig {
    pub id: String,
    pub app_id: String,
    #[serde(default)]
    pub app_secret: Option<SecretString>,
    #[serde(default)]
    pub app_secret_env: Option<String>,
    #[serde(default)]
    pub sandbox: bool,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub default_render_mode: RenderMode,
    #[serde(default)]
    pub markdown_template_id: Option<String>,
    #[serde(default)]
    pub template_param_mapping: Option<TemplateParamMapping>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl BotConfig {
    /// 解析 `app_secret`（环境变量优先于配置文件明文，避免误提交密钥覆盖生产值）。
    pub fn resolve_app_secret(&self) -> Result<Zeroizing<String>, CoreError> {
        self.resolve_app_secret_with(|k| std::env::var(k).ok())
    }

    /// 通过自定义环境变量读取器解析 `app_secret`。
    pub fn resolve_app_secret_with<F>(&self, env_get: F) -> Result<Zeroizing<String>, CoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(env_name) = &self.app_secret_env {
            let trimmed = env_name.trim();
            if !trimmed.is_empty() {
                if let Some(val) = env_get(trimmed) {
                    if !val.trim().is_empty() {
                        return Ok(Zeroizing::new(val));
                    }
                }
            }
        }
        if let Some(secret) = &self.app_secret {
            if !secret.is_empty() {
                return Ok(Zeroizing::new(secret.expose_secret().to_owned()));
            }
        }
        Err(CoreError::Config(format!(
            "bot `{}` missing app_secret (env={:?})",
            self.id, self.app_secret_env
        )))
    }

    /// 转换为 [`QqClientConfig`]。
    pub fn to_qq_client_config(&self) -> Result<QqClientConfig, CoreError> {
        let secret = self.resolve_app_secret()?;
        let mut cfg = if let Some(custom_base) = &self.api_base_url {
            QqClientConfig::custom(self.app_id.clone(), secret.as_str(), custom_base.clone())
        } else if self.sandbox {
            QqClientConfig::sandbox(self.app_id.clone(), secret.as_str())
        } else {
            QqClientConfig::production(self.app_id.clone(), secret.as_str())
        };
        if let Some(token_url) = &self.token_url {
            cfg = cfg.token_url(token_url.clone());
        }
        Ok(cfg)
    }
}

impl fmt::Debug for BotConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BotConfig")
            .field("id", &self.id)
            .field("app_id", &self.app_id)
            .field(
                "app_secret",
                &self.app_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("app_secret_env", &self.app_secret_env)
            .field("sandbox", &self.sandbox)
            .field("api_base_url", &self.api_base_url)
            .field("token_url", &self.token_url)
            .field("default_render_mode", &self.default_render_mode)
            .field("markdown_template_id", &self.markdown_template_id)
            .field("enabled", &self.enabled)
            .finish()
    }
}

/// 配额覆盖目标类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaTargetKind {
    Group,
    C2c,
    Channel,
    DirectMessage,
}

impl QuotaTargetKind {
    #[must_use]
    pub const fn from_target(target: &MessageTarget) -> Self {
        match target {
            MessageTarget::Group { .. } => Self::Group,
            MessageTarget::C2c { .. } => Self::C2c,
            MessageTarget::Channel { .. } => Self::Channel,
            MessageTarget::DirectMessage { .. } => Self::DirectMessage,
        }
    }
}

/// 按 `bot_id` / `target_kind` / `target_id` 精细覆盖主动消息限额。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaOverride {
    #[serde(default)]
    pub bot_id: Option<String>,
    #[serde(default)]
    pub target_kind: Option<QuotaTargetKind>,
    #[serde(default)]
    pub target_id: Option<String>,
    pub limit: u32,
}

/// `[quota]` 主动消息配额与时间窗摘要配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaConfig {
    #[serde(default = "default_group_monthly_limit")]
    pub group_monthly_limit: u32,
    #[serde(default = "default_c2c_monthly_limit")]
    pub c2c_monthly_limit: u32,
    #[serde(default = "default_channel_daily_limit")]
    pub channel_daily_limit: u32,
    #[serde(default = "default_channel_daily_limit")]
    pub dm_daily_limit: u32,
    #[serde(default = "default_digest_window_secs")]
    pub digest_window_secs: u64,
    #[serde(default)]
    pub overrides: Vec<QuotaOverride>,
    /// 群聊 / C2C 主动通知（允许入队的插件推送）在无可借道的用户消息时暂存，
    /// 等群里下一条消息到达时以被动回复一并发出（不占每月主动配额）。
    #[serde(default)]
    pub defer_until_activity: bool,
    /// 主动推送明确失败（配额、权限、群主关闭主动发言等）时转入队列，
    /// 等群里下一条消息到达后以被动回复补发。
    #[serde(default)]
    pub flush_inbox_on_activity: bool,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            group_monthly_limit: default_group_monthly_limit(),
            c2c_monthly_limit: default_c2c_monthly_limit(),
            channel_daily_limit: default_channel_daily_limit(),
            dm_daily_limit: default_channel_daily_limit(),
            digest_window_secs: default_digest_window_secs(),
            overrides: Vec::new(),
            defer_until_activity: false,
            flush_inbox_on_activity: false,
        }
    }
}

impl QuotaConfig {
    /// 计算指定 Bot 与目标的有效主动消息限额；多条覆盖命中时优先采用匹配维度最多的一条。
    #[must_use]
    pub fn effective_limit(&self, bot_id: &str, target: &MessageTarget) -> u32 {
        let kind = QuotaTargetKind::from_target(target);
        let target_id = match target {
            MessageTarget::Group { group_openid } => group_openid.as_str(),
            MessageTarget::C2c { openid } => openid.as_str(),
            MessageTarget::Channel { channel_id } => channel_id.as_str(),
            MessageTarget::DirectMessage { guild_id } => guild_id.as_str(),
        };

        let mut best: Option<(u8, u32)> = None;
        for rule in &self.overrides {
            if let Some(rule_bot) = &rule.bot_id {
                if rule_bot != bot_id {
                    continue;
                }
            }
            if let Some(rule_kind) = rule.target_kind {
                if rule_kind != kind {
                    continue;
                }
            }
            if let Some(rule_target) = &rule.target_id {
                if rule_target != target_id {
                    continue;
                }
            }
            let specificity = u8::from(rule.bot_id.is_some())
                + u8::from(rule.target_kind.is_some())
                + u8::from(rule.target_id.is_some());
            if best.is_none_or(|(score, _)| specificity >= score) {
                best = Some((specificity, rule.limit));
            }
        }

        if let Some((_, limit)) = best {
            return limit;
        }
        match kind {
            QuotaTargetKind::Group => self.group_monthly_limit,
            QuotaTargetKind::C2c => self.c2c_monthly_limit,
            QuotaTargetKind::Channel => self.channel_daily_limit,
            QuotaTargetKind::DirectMessage => self.dm_daily_limit,
        }
    }
}

/// `[media.s3]` 可选对象存储后端占位配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct S3MediaConfig {
    pub endpoint: String,
    pub bucket: String,
    #[serde(default = "default_s3_region")]
    pub region: String,
    #[serde(default)]
    pub access_key_env: Option<String>,
    #[serde(default)]
    pub secret_key_env: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub public_base_url: Option<String>,
}

/// `[media]` 富媒体上传与签名 URL 配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MediaConfig {
    #[serde(default = "default_max_upload_bytes")]
    pub max_upload_bytes: u64,
    #[serde(default = "default_signed_url_ttl_secs")]
    pub signed_url_ttl_secs: u64,
    #[serde(default = "default_media_object_ttl_secs")]
    pub default_object_ttl_secs: u64,
    #[serde(default = "default_media_signing_secret_env")]
    pub signing_secret_env: String,
    #[serde(default)]
    pub s3: Option<S3MediaConfig>,
}

impl Default for MediaConfig {
    fn default() -> Self {
        Self {
            max_upload_bytes: default_max_upload_bytes(),
            signed_url_ttl_secs: default_signed_url_ttl_secs(),
            default_object_ttl_secs: default_media_object_ttl_secs(),
            signing_secret_env: default_media_signing_secret_env(),
            s3: None,
        }
    }
}

/// Guard 守卫超时或异常时的容错策略。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardFailPolicy {
    /// 放行事件继续路由（默认，优先保障可用性）。
    #[default]
    Open,
    /// 拦截事件终止路由（严格安全模式）。
    Closed,
}

/// `[routing]` 五层路由、免 `@` / 免 `/` 触发与会话锁配置。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    #[serde(default = "default_guard_timeout_ms")]
    pub guard_timeout_ms: u64,
    #[serde(default)]
    pub guard_fail_policy: GuardFailPolicy,
    #[serde(default = "default_session_ttl_secs")]
    pub default_session_ttl_secs: u64,
    #[serde(default = "default_command_prefixes")]
    pub command_prefixes: Vec<String>,
    /// 收到群/频道免 `@` 事件（`GROUP_MESSAGE_CREATE` / `MESSAGE_CREATE`）时是否响应已注册指令（默认 `true`）。
    #[serde(default = "default_true")]
    pub respond_without_at: bool,
    /// 是否允许省略 `/` 前缀直接输入已注册主指令或别名触发（默认 `false`）。
    #[serde(default)]
    pub allow_bare_command: bool,
    /// 可选纯文本 `@昵称` 兜底列表（如 `["BotHelper", "ExampleBot"]`）：当群全量消息未走 QQ 弹窗艾特、
    /// 用户手打 `@昵称 /指令` 时，仍视作 `@` 当前 Bot 并剥离该前缀（默认空数组）。
    #[serde(default)]
    pub mention_aliases: Vec<String>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            guard_timeout_ms: default_guard_timeout_ms(),
            guard_fail_policy: GuardFailPolicy::Open,
            default_session_ttl_secs: default_session_ttl_secs(),
            command_prefixes: default_command_prefixes(),
            respond_without_at: true,
            allow_bare_command: false,
            mention_aliases: Vec::new(),
        }
    }
}

/// `[github]` 内置 GitHub App OAuth 与受控身份代理配置（`Debug` 严格脱敏）。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GithubConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub app_id: Option<u64>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<SecretString>,
    #[serde(default)]
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub webhook_secret: Option<SecretString>,
    #[serde(default)]
    pub webhook_secret_env: Option<String>,
    /// 双密钥平滑轮换：保留上一版 Webhook 验签密钥。
    #[serde(default)]
    pub webhook_secret_previous: Option<SecretString>,
    #[serde(default)]
    pub webhook_secret_previous_env: Option<String>,
    #[serde(default = "default_github_api_base_url")]
    pub api_base_url: String,
    #[serde(default = "default_github_oauth_base_url")]
    pub oauth_base_url: String,
    #[serde(default)]
    pub app_private_key_pem: Option<SecretString>,
    #[serde(default)]
    pub app_private_key_pem_env: Option<String>,
    #[serde(default = "default_oauth_scopes")]
    pub oauth_scopes: Vec<String>,
    #[serde(default = "default_short_code_ttl_secs")]
    pub short_code_ttl_secs: u64,
    #[serde(default = "default_confirm_ttl_secs")]
    pub confirm_ttl_secs: u64,
    #[serde(default = "default_short_code_ttl_secs")]
    pub oauth_state_ttl_secs: u64,
    #[serde(default)]
    pub bot_display_name: Option<String>,
}

impl Default for GithubConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            app_id: None,
            client_id: None,
            client_secret: None,
            client_secret_env: None,
            webhook_secret: None,
            webhook_secret_env: None,
            webhook_secret_previous: None,
            webhook_secret_previous_env: None,
            api_base_url: default_github_api_base_url(),
            oauth_base_url: default_github_oauth_base_url(),
            app_private_key_pem: None,
            app_private_key_pem_env: None,
            oauth_scopes: default_oauth_scopes(),
            short_code_ttl_secs: default_short_code_ttl_secs(),
            confirm_ttl_secs: default_confirm_ttl_secs(),
            oauth_state_ttl_secs: default_short_code_ttl_secs(),
            bot_display_name: None,
        }
    }
}

impl GithubConfig {
    /// 解析 `client_secret`（环境变量优先）。
    #[must_use]
    pub fn resolve_client_secret(&self) -> Option<Zeroizing<String>> {
        resolve_optional_secret(&self.client_secret, &self.client_secret_env)
    }

    /// 解析当前主 `webhook_secret`（环境变量优先）。
    #[must_use]
    pub fn resolve_webhook_secret(&self) -> Option<Zeroizing<String>> {
        resolve_optional_secret(&self.webhook_secret, &self.webhook_secret_env)
    }

    /// 解析上一版 `webhook_secret_previous`（用于双密钥平滑轮换）。
    #[must_use]
    pub fn resolve_webhook_secret_previous(&self) -> Option<Zeroizing<String>> {
        resolve_optional_secret(
            &self.webhook_secret_previous,
            &self.webhook_secret_previous_env,
        )
    }

    /// 解析 GitHub App PEM 私钥（环境变量优先）。
    #[must_use]
    pub fn resolve_app_private_key_pem(&self) -> Option<Zeroizing<String>> {
        resolve_optional_secret(&self.app_private_key_pem, &self.app_private_key_pem_env)
    }
}

impl fmt::Debug for GithubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubConfig")
            .field("enabled", &self.enabled)
            .field("app_id", &self.app_id)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_secret_env", &self.client_secret_env)
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("webhook_secret_env", &self.webhook_secret_env)
            .field(
                "webhook_secret_previous",
                &self.webhook_secret_previous.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "webhook_secret_previous_env",
                &self.webhook_secret_previous_env,
            )
            .field("api_base_url", &self.api_base_url)
            .field("oauth_base_url", &self.oauth_base_url)
            .field(
                "app_private_key_pem",
                &self.app_private_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("app_private_key_pem_env", &self.app_private_key_pem_env)
            .field("oauth_scopes", &self.oauth_scopes)
            .field("short_code_ttl_secs", &self.short_code_ttl_secs)
            .field("confirm_ttl_secs", &self.confirm_ttl_secs)
            .field("oauth_state_ttl_secs", &self.oauth_state_ttl_secs)
            .field("bot_display_name", &self.bot_display_name)
            .finish()
    }
}

/// RBAC 超级管理员身份标识。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIdentity {
    pub bot_id: String,
    pub openid: String,
}

/// `[rbac]` 静态多级 RBAC 身份配置（`super_admins` > `admins` > `trusted_users` > `User`）。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RbacConfig {
    #[serde(default)]
    pub super_admins: Vec<AdminIdentity>,
    #[serde(default)]
    pub admins: Vec<AdminIdentity>,
    #[serde(default)]
    pub trusted_users: Vec<AdminIdentity>,
}

impl RbacConfig {
    /// 判断 `(bot_id, openid)` 是否属于静态配置的超级管理员。
    #[must_use]
    pub fn is_super_admin(&self, bot_id: &str, openid: &str) -> bool {
        self.super_admins
            .iter()
            .any(|a| a.bot_id == bot_id && a.openid == openid)
    }

    /// 返回 `(bot_id, openid)` 在静态配置中的最高权限等级（`SuperAdmin > Admin > Trusted > User`）。
    #[must_use]
    pub fn static_level(&self, bot_id: &str, openid: &str) -> PermissionLevel {
        if self.is_super_admin(bot_id, openid) {
            return PermissionLevel::SuperAdmin;
        }
        if self
            .admins
            .iter()
            .any(|a| a.bot_id == bot_id && a.openid == openid)
        {
            return PermissionLevel::Admin;
        }
        if self
            .trusted_users
            .iter()
            .any(|a| a.bot_id == bot_id && a.openid == openid)
        {
            return PermissionLevel::Trusted;
        }
        PermissionLevel::User
    }
}

fn resolve_optional_secret(
    inline: &Option<SecretString>,
    env_name: &Option<String>,
) -> Option<Zeroizing<String>> {
    if let Some(name) = env_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            if let Ok(val) = std::env::var(trimmed) {
                if !val.trim().is_empty() {
                    return Some(Zeroizing::new(val));
                }
            }
        }
    }
    inline
        .as_ref()
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.expose_secret().to_owned()))
}

const fn default_true() -> bool {
    true
}
fn default_bind_addr() -> String {
    DEFAULT_BIND_ADDR.to_owned()
}
fn default_rpc_bind_addr() -> String {
    DEFAULT_RPC_BIND_ADDR.to_owned()
}
const fn default_max_body_bytes() -> usize {
    DEFAULT_MAX_BODY_BYTES
}
const fn default_webhook_max_skew_secs() -> u64 {
    DEFAULT_WEBHOOK_MAX_SKEW_SECS
}
fn default_db_path() -> PathBuf {
    PathBuf::from(DEFAULT_DB_PATH)
}
fn default_plugins_dir() -> PathBuf {
    PathBuf::from(DEFAULT_PLUGINS_DIR)
}
fn default_plugins_data_dir() -> PathBuf {
    PathBuf::from(DEFAULT_PLUGINS_DATA_DIR)
}
fn default_media_dir() -> PathBuf {
    PathBuf::from(DEFAULT_MEDIA_DIR)
}
fn default_master_key_env() -> String {
    DEFAULT_MASTER_KEY_ENV.to_owned()
}
const fn default_read_pool_size() -> usize {
    DEFAULT_READ_POOL_SIZE
}
const fn default_group_monthly_limit() -> u32 {
    DEFAULT_GROUP_MONTHLY_LIMIT
}
const fn default_c2c_monthly_limit() -> u32 {
    DEFAULT_C2C_MONTHLY_LIMIT
}
const fn default_channel_daily_limit() -> u32 {
    DEFAULT_CHANNEL_DAILY_LIMIT
}
const fn default_digest_window_secs() -> u64 {
    DEFAULT_DIGEST_WINDOW_SECS
}
const fn default_max_upload_bytes() -> u64 {
    DEFAULT_MAX_UPLOAD_BYTES
}
const fn default_signed_url_ttl_secs() -> u64 {
    DEFAULT_SIGNED_URL_TTL_SECS
}
const fn default_media_object_ttl_secs() -> u64 {
    DEFAULT_MEDIA_OBJECT_TTL_SECS
}
fn default_media_signing_secret_env() -> String {
    DEFAULT_MEDIA_SIGNING_SECRET_ENV.to_owned()
}
fn default_s3_region() -> String {
    "auto".to_owned()
}
const fn default_guard_timeout_ms() -> u64 {
    DEFAULT_GUARD_TIMEOUT_MS
}
const fn default_session_ttl_secs() -> u64 {
    DEFAULT_SESSION_TTL_SECS
}
fn default_command_prefixes() -> Vec<String> {
    vec!["/".to_owned()]
}
fn default_github_api_base_url() -> String {
    DEFAULT_GITHUB_API_BASE_URL.to_owned()
}
fn default_github_oauth_base_url() -> String {
    DEFAULT_GITHUB_OAUTH_BASE_URL.to_owned()
}
fn default_oauth_scopes() -> Vec<String> {
    vec!["read:user".to_owned(), "repo".to_owned()]
}
const fn default_short_code_ttl_secs() -> u64 {
    DEFAULT_SHORT_CODE_TTL_SECS
}
const fn default_confirm_ttl_secs() -> u64 {
    DEFAULT_CONFIRM_TTL_SECS
}
