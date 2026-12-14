//! `Hx-qqbot` 宿主库：组装公网 Kastron HTTP 网关、受保护 Admin API、物理隔离回环 Sidecar Broker、
//! 内部二进制媒体上传端点、内置大厂风管理指令与后台事件/定时 Worker。

#![forbid(unsafe_code)]

pub mod access_policy;
pub mod admin_access_routes;
pub mod admin_errors_routes;
pub mod admin_routes;
pub mod admin_v7_routes;
pub mod broker;
pub mod builtin_access;
pub mod builtin_bans;
pub mod builtin_cmd_policy;
pub mod builtin_cmds;
pub mod builtin_errors;
mod builtin_errors_cards;
pub mod builtin_help;
pub mod builtin_interactions;
pub mod builtin_ratelimit;
pub mod builtin_settings;
pub mod builtin_stats;
pub mod builtin_verify;
pub mod content_guard;
pub mod dispatcher;
pub mod error_handler;
mod error_handler_cards;
pub mod http_routes;
pub mod join_gate;
pub mod media_http;
pub mod oauth_ui;
pub mod rate_limit;
pub mod release_push;
pub mod runtime_settings;
pub mod state;
pub mod verify_routes;

use kastron::{AccessPolicy, KastronApp, OpenApiConfig, OpenApiInfo, TrustedProxyConfig};

pub use state::{
    BotAuthEntry, ConstantTimeAdminVerifier, HOST_VERSION, HostRuntime, HostState,
    WEBHOOK_QUEUE_CAPACITY, build_admin_verifier,
};

/// 基于已初始化的 [`HostState`] 构建公网 Kastron HTTP 应用实例。
///
/// 安全约束：
/// - 仅挂载公网业务路由与受 `admin` 常量时间 Bearer 保护的 `/admin/*`（及可选受保护 OpenAPI）。
/// - Sidecar WS RPC Broker 与 `/internal/media` 二进制上传服务在独立 `127.0.0.1:0` 端口运行，
///   绝不挂载在此公网应用上。
pub fn build_kastron_app(
    state: HostState,
) -> Result<KastronApp, Box<dyn std::error::Error + Send + Sync>> {
    let max_body = state.config.server.max_body_bytes;
    let verifier = build_admin_verifier(&state.config);

    let mut builder = KastronApp::builder_with_state::<HostState>()
        .max_body_bytes(max_body)
        .auth_verifier("admin", verifier);

    if !state.config.server.trusted_proxy_cidrs.is_empty() {
        let proxy_cfg = TrustedProxyConfig::from_cidrs(&state.config.server.trusted_proxy_cidrs)?;
        builder = builder.trusted_proxies(proxy_cfg);
    }

    builder = http_routes::mount_public_routes(builder, max_body);
    builder = oauth_ui::mount_oauth_ui_routes(builder);
    builder = verify_routes::mount_verify_routes(builder);
    builder = admin_routes::mount_admin_routes(builder);
    builder = verify_routes::mount_admin_verify_routes(builder);
    builder = release_push::admin_api::mount_release_push_routes(builder);

    if state.config.server.enable_openapi {
        let info = OpenApiInfo::new("Hx-qqbot Host Control Plane", HOST_VERSION)
            .summary("QQ Official Bot Gateway & Protected Admin API");
        // OpenAPI 文档受 `admin` 方案保护，避免向公网暴露内部管理面 schema。
        builder = builder.mount_openapi(OpenApiConfig::new(info, AccessPolicy::protected("admin")));
    }

    let app = builder.build_with_state(state)?;
    Ok(app)
}
