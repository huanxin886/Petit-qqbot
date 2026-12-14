//! `Hx-qqbot` Rust Sidecar 插件 SDK（基于双向 WebSocket JSON-RPC 2.0）。
//!
//! 插件通过 [`PluginRuntime::from_env`] 读取宿主注入的环境变量，使用 [`PluginBuilder`] 注册
//! 指令、互动前缀、守卫、兜底、观察者、定时任务、HTTP 路由与 GitHub Webhook 处理器，
//! 并在异步回调中通过可 `Clone` 的 [`HostClient`] 并发调用宿主能力。

#![forbid(unsafe_code)]

pub mod builder;
pub mod client;
pub mod error;
pub mod runtime;

pub use bot_rpc_schema::PermissionLevel;
pub use builder::{
    BoxFuture, CommandRouteBuilder, CronHandler, DispatchHandler, GithubWebhookHandler,
    GuardHandler, HttpHandler, PluginApp, PluginBuilder,
};
pub use client::{HEADER_MEDIA_FILE_TYPE, HEADER_MEDIA_FILENAME, HEADER_PLUGIN_ID, HostClient};
pub use error::SdkError;
pub use runtime::{PluginEnvConfig, PluginRuntime, ShutdownSummary};
