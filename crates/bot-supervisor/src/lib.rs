//! `Hx-qqbot` 纯托管 Sidecar 进程监督器：
//! - 扫描并校验 `plugins_dir/*/plugin.toml`（自动跳过 `enabled = false`）
//! - `env_clear()` 最小环境隔离 + 6 个 `BOT_*` 变量 + 32 字节一次性随机 `BOT_PLUGIN_TOKEN`（绝不落盘）
//! - `stdout`/`stderr` 有界流式收集（单行 `4 KiB` UTF-8 安全截断 + 令牌桶限流 + 环形诊断缓冲）
//! - 状态机、指数退避重启 + 连续崩溃熔断器、心跳超时检测与跨平台进程树回收（零 `unsafe`）

#![forbid(unsafe_code)]

pub mod error;
pub mod log_ring;
pub mod process;
pub mod supervisor;

pub use error::SupervisorError;
pub use log_ring::{
    DEFAULT_LOG_RING_CAPACITY, LogEntry, LogRateLimiter, LogRingBuffer, LogStream,
    MAX_LOG_LINE_BYTES, truncate_utf8_bytes,
};
pub use process::{
    build_sanitized_env, constant_time_token_eq, generate_session_token, kill_process_tree,
};
pub use supervisor::{
    DiscoveredPlugin, PluginState, PluginStatus, ShutdownHook, Supervisor, SupervisorConfig,
    compute_backoff_ms, discover_manifests_in,
};
