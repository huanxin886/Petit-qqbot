//! QQ 官方 Bot 异步 OpenAPI v2 客户端、Singleflight AccessToken 管理器与 Ed25519 Webhook 验签。
//!
//! 本 crate 与 Web 框架（如 `kastron`、`axum`）零耦合，且 `#![forbid(unsafe_code)]`。

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod token;
pub mod webhook;

pub use client::{
    HEADER_TRACE_ID, HEADER_UNION_APPID, ModerationEndpoints, PRODUCTION_API_BASE, QqClient,
    QqClientConfig, QqEnvironment, SANDBOX_API_BASE,
};
pub use error::{QqApiError, WebhookAuthError};
pub use token::{
    ALT_TOKEN_URL, DEFAULT_REFRESH_MARGIN_SECS, DEFAULT_TOKEN_URL, TokenManager,
    TokenManagerConfig, TokenStatus,
};
pub use webhook::{
    DEFAULT_MAX_SKEW_SECS, HEADER_BOT_APPID, HEADER_SIGNATURE, HEADER_TIMESTAMP,
    derive_signing_key, sign_callback_verify, sign_webhook_request, try_derive_signing_key,
    verify_bot_appid, verify_webhook_request,
};
