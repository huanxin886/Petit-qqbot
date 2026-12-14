//! `plugin.toml` 插件清单与 `Capability` 能力白名单模型。

use std::fmt;
use std::path::{Component, Path};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 插件细粒度能力白名单。
///
/// 序列化为 `<domain>:<action>` snake_case 字符串，默认最小权限：未声明的能力一律由宿主以
/// `CAPABILITY_DENIED (-32010)` 拒绝。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Capability {
    #[serde(rename = "qq:send_passive")]
    QqSendPassive,
    #[serde(rename = "qq:send_proactive")]
    QqSendProactive,
    #[serde(rename = "qq:moderation")]
    QqModeration,
    #[serde(rename = "qq:guild_manage")]
    QqGuildManage,
    #[serde(rename = "media:upload")]
    MediaUpload,
    #[serde(rename = "media:public_url")]
    MediaPublicUrl,
    #[serde(rename = "kv:rw")]
    KvRw,
    #[serde(rename = "cron:register")]
    CronRegister,
    #[serde(rename = "http:mount")]
    HttpMount,
    #[serde(rename = "session:lock")]
    SessionLock,
    #[serde(rename = "inbox:read")]
    InboxRead,
    #[serde(rename = "github:read")]
    GithubRead,
    #[serde(rename = "github:write_as_user")]
    GithubWriteAsUser,
    #[serde(rename = "github:verify")]
    GithubVerify,
}

impl Capability {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QqSendPassive => "qq:send_passive",
            Self::QqSendProactive => "qq:send_proactive",
            Self::QqModeration => "qq:moderation",
            Self::QqGuildManage => "qq:guild_manage",
            Self::MediaUpload => "media:upload",
            Self::MediaPublicUrl => "media:public_url",
            Self::KvRw => "kv:rw",
            Self::CronRegister => "cron:register",
            Self::HttpMount => "http:mount",
            Self::SessionLock => "session:lock",
            Self::InboxRead => "inbox:read",
            Self::GithubRead => "github:read",
            Self::GithubWriteAsUser => "github:write_as_user",
            Self::GithubVerify => "github:verify",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Capability {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "qq:send_passive" => Ok(Self::QqSendPassive),
            "qq:send_proactive" => Ok(Self::QqSendProactive),
            "qq:moderation" => Ok(Self::QqModeration),
            "qq:guild_manage" => Ok(Self::QqGuildManage),
            "media:upload" => Ok(Self::MediaUpload),
            "media:public_url" => Ok(Self::MediaPublicUrl),
            "kv:rw" => Ok(Self::KvRw),
            "cron:register" => Ok(Self::CronRegister),
            "http:mount" => Ok(Self::HttpMount),
            "session:lock" => Ok(Self::SessionLock),
            "inbox:read" => Ok(Self::InboxRead),
            "github:read" => Ok(Self::GithubRead),
            "github:write_as_user" => Ok(Self::GithubWriteAsUser),
            "github:verify" => Ok(Self::GithubVerify),
            other => Err(format!("unknown capability: {other}")),
        }
    }
}

/// 插件 HTTP 子路由挂载配置（需同时声明 `http:mount` 能力）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpMountConfig {
    /// 相对挂载前缀，必须以 `/` 开头且不含 `..`（如 `/hooks` 或 `/plugins/demo`）。
    pub prefix: String,
    /// 单次转发请求体上限（字节），宿主会与全局上限取最小值。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<usize>,
    /// 是否要求调用方携带宿主鉴权凭据。
    #[serde(default)]
    pub require_auth: bool,
    /// 允许的 HTTP 方法白名单（空表示默认仅 `GET` / `POST`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_methods: Vec<String>,
}

/// 进程异常退出后的重启策略模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartMode {
    #[default]
    OnFailure,
    Always,
    Never,
}

/// Sidecar 子进程重启退避策略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartPolicy {
    #[serde(default)]
    pub mode: RestartMode,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    #[serde(default = "default_initial_backoff_ms")]
    pub initial_backoff_ms: u64,
    #[serde(default = "default_max_backoff_ms")]
    pub max_backoff_ms: u64,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            mode: RestartMode::OnFailure,
            max_retries: default_max_retries(),
            initial_backoff_ms: default_initial_backoff_ms(),
            max_backoff_ms: default_max_backoff_ms(),
        }
    }
}

/// Sidecar 资源与超时护栏。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginLimits {
    #[serde(default = "default_max_concurrent_dispatches")]
    pub max_concurrent_dispatches: u32,
    #[serde(default = "default_rpc_timeout_ms")]
    pub rpc_timeout_ms: u64,
    #[serde(default = "default_heartbeat_interval_ms")]
    pub heartbeat_interval_ms: u64,
    #[serde(default = "default_heartbeat_timeout_ms")]
    pub heartbeat_timeout_ms: u64,
    #[serde(default = "default_max_kv_bytes")]
    pub max_kv_bytes: u64,
    #[serde(default = "default_max_media_bytes")]
    pub max_media_bytes: u64,
}

impl Default for PluginLimits {
    fn default() -> Self {
        Self {
            max_concurrent_dispatches: default_max_concurrent_dispatches(),
            rpc_timeout_ms: default_rpc_timeout_ms(),
            heartbeat_interval_ms: default_heartbeat_interval_ms(),
            heartbeat_timeout_ms: default_heartbeat_timeout_ms(),
            max_kv_bytes: default_max_kv_bytes(),
            max_media_bytes: default_max_media_bytes(),
        }
    }
}

/// `plugin.toml` 清单校验错误。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ManifestError {
    #[error("failed to parse plugin.toml: {0}")]
    TomlParse(String),
    #[error("invalid plugin id `{0}`: must match ^[a-z0-9][a-z0-9_-]{{0,47}}$")]
    InvalidPluginId(String),
    #[error("field `{field}` must not be empty or contain control characters")]
    InvalidField { field: &'static str },
    #[error("path field `{field}` contains forbidden traversal or absolute path: `{value}`")]
    UnsafePath { field: &'static str, value: String },
    #[error("`http_mount` requires declaring capability `http:mount`")]
    MissingHttpMountCapability,
    #[error("invalid `http_mount.prefix`: `{0}`")]
    InvalidHttpMountPrefix(String),
    #[error("invalid env_allowlist entry: `{0}`")]
    InvalidEnvName(String),
    #[error("invalid plugin limits: {0}")]
    InvalidLimits(&'static str),
}

/// 对应 `plugins/<id>/plugin.toml` 的强类型清单结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// 相对于插件目录的工作目录（禁止绝对路径与 `..` 穿越）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    /// 允许接收事件的 `bot_id` 列表；为空表示接收全部 Bot 事件。
    #[serde(default)]
    pub bot_filter: Vec<String>,
    /// 除宿主固定注入的 `BOT_*` 外，允许从宿主环境透传给子进程的环境变量名白名单。
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_mount: Option<HttpMountConfig>,
    #[serde(default)]
    pub restart: RestartPolicy,
    #[serde(default)]
    pub limits: PluginLimits,
}

impl PluginManifest {
    /// 解析 `plugin.toml` 文本并立即执行安全校验。
    pub fn from_toml_str(input: &str) -> Result<Self, ManifestError> {
        let manifest: Self =
            toml::from_str(input).map_err(|e| ManifestError::TomlParse(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// 判断清单是否声明了指定能力。
    #[must_use]
    pub fn has_capability(&self, cap: Capability) -> bool {
        self.capabilities.contains(&cap)
    }

    /// 执行插件 ID、防路径穿越、能力一致性与资源上限校验。
    pub fn validate(&self) -> Result<(), ManifestError> {
        if !is_valid_plugin_id(&self.id) {
            return Err(ManifestError::InvalidPluginId(self.id.clone()));
        }
        validate_single_line("name", &self.name)?;
        validate_single_line("version", &self.version)?;
        validate_single_line("command", &self.command)?;

        // 防止通过 `..` 逃逸插件目录执行任意二进制；允许 PATH 裸命令（如 `uv` / `python3`）
        // 或不含 `..` 的绝对/相对可执行路径。
        if has_parent_traversal(&self.command) {
            return Err(ManifestError::UnsafePath {
                field: "command",
                value: self.command.clone(),
            });
        }

        for arg in &self.args {
            if arg.contains('\0') {
                return Err(ManifestError::InvalidField { field: "args" });
            }
        }

        if let Some(cwd) = &self.cwd {
            validate_single_line("cwd", cwd)?;
            if is_absolute_or_rooted(cwd) || has_parent_traversal(cwd) {
                return Err(ManifestError::UnsafePath {
                    field: "cwd",
                    value: cwd.clone(),
                });
            }
        }

        for env_name in &self.env_allowlist {
            if !is_valid_env_name(env_name) {
                return Err(ManifestError::InvalidEnvName(env_name.clone()));
            }
        }

        if let Some(mount) = &self.http_mount {
            if !self.has_capability(Capability::HttpMount) {
                return Err(ManifestError::MissingHttpMountCapability);
            }
            validate_mount_prefix(&mount.prefix)?;
        }

        if self.restart.max_backoff_ms < self.restart.initial_backoff_ms {
            return Err(ManifestError::InvalidLimits(
                "restart.max_backoff_ms must be >= initial_backoff_ms",
            ));
        }
        if self.limits.max_concurrent_dispatches == 0 {
            return Err(ManifestError::InvalidLimits(
                "max_concurrent_dispatches must be > 0",
            ));
        }
        if self.limits.rpc_timeout_ms == 0 {
            return Err(ManifestError::InvalidLimits("rpc_timeout_ms must be > 0"));
        }
        if self.limits.heartbeat_interval_ms == 0 {
            return Err(ManifestError::InvalidLimits(
                "heartbeat_interval_ms must be > 0",
            ));
        }
        if self.limits.heartbeat_timeout_ms < self.limits.heartbeat_interval_ms {
            return Err(ManifestError::InvalidLimits(
                "heartbeat_timeout_ms must be >= heartbeat_interval_ms",
            ));
        }

        Ok(())
    }
}

/// 校验 `plugin_id` 是否严格匹配 `^[a-z0-9][a-z0-9_-]{0,47}$`。
#[must_use]
pub fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn validate_single_line(field: &'static str, value: &str) -> Result<(), ManifestError> {
    if value.trim().is_empty() || value.contains(['\0', '\r', '\n']) {
        return Err(ManifestError::InvalidField { field });
    }
    Ok(())
}

fn has_parent_traversal(raw: &str) -> bool {
    if Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return true;
    }
    // 跨平台防御：在非 Windows 宿主上也拦截 `..\` 分隔形式
    raw.split(['/', '\\']).any(|seg| seg == "..")
}

fn is_absolute_or_rooted(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if Path::new(raw).is_absolute() || raw.starts_with('/') || raw.starts_with('\\') {
        return true;
    }
    // 跨平台识别 Windows 盘符前缀（如 `C:foo` / `C:\foo`）
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn validate_mount_prefix(prefix: &str) -> Result<(), ManifestError> {
    if !prefix.starts_with('/')
        || prefix.contains(['\\', '?', '#', '\0'])
        || prefix.chars().any(char::is_whitespace)
        || prefix.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(ManifestError::InvalidHttpMountPrefix(prefix.to_owned()));
    }
    Ok(())
}

fn is_valid_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

const fn default_true() -> bool {
    true
}
const fn default_max_retries() -> u32 {
    10
}
const fn default_initial_backoff_ms() -> u64 {
    500
}
const fn default_max_backoff_ms() -> u64 {
    30_000
}
const fn default_max_concurrent_dispatches() -> u32 {
    16
}
const fn default_rpc_timeout_ms() -> u64 {
    10_000
}
const fn default_heartbeat_interval_ms() -> u64 {
    15_000
}
const fn default_heartbeat_timeout_ms() -> u64 {
    45_000
}
const fn default_max_kv_bytes() -> u64 {
    16 * 1024 * 1024
}
const fn default_max_media_bytes() -> u64 {
    20 * 1024 * 1024
}
