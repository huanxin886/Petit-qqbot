//! `bot-identity-github` 错误类型及 JSON-RPC 2.0 错误映射。

use bot_core::CoreError;
use bot_rpc_schema::{RpcError, error_codes};
use serde_json::json;
use thiserror::Error;

/// GitHub 身份绑定、短码确认与受控代理错误（绝不包含明文 token 或私钥）。
#[derive(Debug, Error)]
pub enum GithubIdentityError {
    /// 宿主配置未启用 GitHub 身份模块。
    #[error("GitHub identity module is disabled")]
    Disabled,

    /// 配置缺失或不完整（如未配置 `client_id` / `client_secret`）。
    #[error("GitHub configuration error: {0}")]
    Config(String),

    /// 目标 `(bot_id, openid)` 尚未绑定 GitHub 账号。
    #[error("QQ user is not bound to a GitHub account")]
    NotBound,

    /// 高危写操作缺少有效二次确认令牌（RPC 映射为 `-32014 CONFIRMATION_REQUIRED`）。
    #[error("high-risk GitHub action requires user confirmation: {summary}")]
    ConfirmationRequired {
        confirmation_token: String,
        summary: String,
        expires_at: String,
    },

    /// 二次确认令牌无效、已过期、已被消费或发起者/动作不匹配。
    #[error("invalid, expired, or mismatched confirmation token")]
    InvalidConfirmation,

    /// OAuth `state` 无效、已过期或已被重复消费。
    #[error("invalid or expired OAuth state")]
    InvalidState,

    /// 用户在 GitHub 授权页拒绝授权或回调缺少 `code`。
    #[error("OAuth authorization failed: {0}")]
    OauthDenied(String),

    /// 群聊 6 位确认短码不匹配。
    #[error("invalid confirmation short code")]
    InvalidShortCode { remaining_attempts: Option<u32> },

    /// 连续错误达到上限（5 次），短码已作废锁定。
    #[error("short code invalidated after exceeding maximum attempts")]
    ShortCodeLocked,

    /// GitHub API 路径或路径段不合法（防 SSRF / 路径穿越）。
    #[error("invalid GitHub API path or segment: {0}")]
    InvalidPath(String),

    /// `installation_request` 请求了未被允许的 HTTP 方法。
    #[error("HTTP method `{0}` is not allowed for installation_request")]
    MethodNotAllowed(String),

    /// GitHub 上游返回异常状态码或错误响应（已脱敏）。
    #[error("GitHub API error (status={status}): {message}")]
    Upstream { status: u16, message: String },

    /// 底层 HTTP 传输失败。
    #[error("HTTP request to GitHub failed: {0}")]
    Http(#[from] reqwest::Error),

    /// 宿主核心存储或加解密错误。
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl GithubIdentityError {
    /// 映射为标准 JSON-RPC 2.0 [`RpcError`]（高危确认错误在 `data` 中附带令牌与摘要）。
    #[must_use]
    pub fn to_rpc_error(&self) -> RpcError {
        match self {
            Self::NotBound => RpcError::new(error_codes::NOT_BOUND, self.to_string()),
            Self::ConfirmationRequired {
                confirmation_token,
                summary,
                expires_at,
            } => RpcError::with_data(
                error_codes::CONFIRMATION_REQUIRED,
                format!("confirmation required: {summary}"),
                json!({
                    "needs_confirmation": true,
                    "confirmation_id": confirmation_token,
                    "confirmation_token": confirmation_token,
                    "summary": summary,
                    "expires_at": expires_at,
                }),
            ),
            Self::InvalidConfirmation
            | Self::InvalidState
            | Self::OauthDenied(_)
            | Self::InvalidPath(_)
            | Self::MethodNotAllowed(_)
            | Self::Disabled => RpcError::invalid_params(self.to_string()),
            Self::InvalidShortCode { remaining_attempts } => RpcError::with_data(
                error_codes::UNAUTHORIZED,
                self.to_string(),
                json!({ "remaining_attempts": remaining_attempts }),
            ),
            Self::ShortCodeLocked => RpcError::new(error_codes::RATE_LIMITED, self.to_string()),
            Self::Upstream {
                status: 429,
                message,
            } => RpcError::new(error_codes::RATE_LIMITED, message.clone()),
            Self::Upstream { .. } | Self::Http(_) | Self::Config(_) => {
                RpcError::internal(self.to_string())
            }
            Self::Core(err) => err.to_rpc_error(),
        }
    }
}
