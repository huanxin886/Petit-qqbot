//! `bot-supervisor` 进程托管错误类型。

use thiserror::Error;

/// Sidecar 进程托管与生命周期错误。
#[derive(Debug, Error)]
pub enum SupervisorError {
    /// 未找到目标插件。
    #[error("plugin `{0}` not found")]
    PluginNotFound(String),

    /// 插件已在 `plugin.toml` 中禁用（`enabled = false`）。
    #[error("plugin `{0}` is disabled")]
    PluginDisabled(String),

    /// 扫描目录时发现重复的插件 ID。
    #[error("duplicate plugin id `{0}` discovered under plugins_dir")]
    DuplicatePluginId(String),

    /// `plugin.toml` 解析或安全校验失败。
    #[error("invalid manifest for `{path}`: {source}")]
    InvalidManifest {
        path: String,
        #[source]
        source: bot_rpc_schema::ManifestError,
    },

    /// CSPRNG 生成一次性 `BOT_PLUGIN_TOKEN` 失败。
    #[error("failed to generate plugin session token: {0}")]
    TokenGeneration(String),

    /// 启动子进程失败。
    #[error("failed to spawn plugin `{plugin_id}` (`{command}`): {source}")]
    Spawn {
        plugin_id: String,
        command: String,
        #[source]
        source: std::io::Error,
    },

    /// 插件当前状态不允许执行该操作。
    #[error("invalid state transition for plugin `{plugin_id}`: {reason}")]
    InvalidState { plugin_id: String, reason: String },

    /// 文件系统 I/O 错误。
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
