//! `bot-core` 统一错误类型及向 JSON-RPC 2.0 错误码的映射。

use bot_rpc_schema::{RpcError, error_codes};
use thiserror::Error;

/// 宿主核心运行时错误。
#[derive(Debug, Error)]
pub enum CoreError {
    /// 配置文件解析、环境变量覆盖或字段校验失败。
    #[error("configuration error: {0}")]
    Config(String),

    /// AEAD 加解密、密钥解码或随机数生成失败。
    #[error("crypto error: {0}")]
    Crypto(String),

    /// SQLite 存储访问或迁移失败。
    #[error("store error: {0}")]
    Store(String),

    /// 内部写线程或异步通道已关闭。
    #[error("internal store channel closed")]
    ChannelClosed,

    /// 插件声明的指令或互动前缀与已有插件冲突。
    #[error("route conflict ({kind} `{key}`): already registered by plugin `{existing_plugin}`")]
    RouteConflict {
        kind: &'static str,
        key: String,
        existing_plugin: String,
    },

    /// 路由声明不合法（如空指令名或空前缀）。
    #[error("invalid route: {0}")]
    InvalidRoute(String),

    /// 被动回复关联的 `msg_id` 已超过 QQ 官方 5 分钟有效窗口。
    #[error("passive reply window expired for msg_id `{msg_id}`")]
    PassiveReplyExpired { msg_id: String },

    /// 主动消息配额已耗尽。
    #[error(
        "proactive quota exceeded for `{bot_id}` `{target_key}` in `{period_key}` (limit={limit})"
    )]
    QuotaExceeded {
        bot_id: String,
        target_key: String,
        period_key: String,
        limit: u32,
    },

    /// 富媒体校验、路径沙箱或存储失败。
    #[error("media error: {0}")]
    Media(String),

    /// 跨插件或越权访问受保护宿主资源。
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// 目标资源不存在（如 `bot_id` 或 `media_id` 未找到）。
    #[error("not found: {0}")]
    NotFound(String),

    /// 通用参数或输入边界校验失败。
    #[error("validation error: {0}")]
    Validation(String),

    /// Cron 表达式解析失败。
    #[error("invalid cron expression `{expr}`: {reason}")]
    Cron { expr: String, reason: String },

    /// 幂等发信正在进行或上次尝试送达结果未确认（阻断自动重复投递）。
    #[error("delivery status uncertain for idempotency_key `{idempotency_key}`")]
    DeliveryUncertain { idempotency_key: String },

    /// QQ OpenAPI 上游调用失败。
    #[error("QQ API error: {0}")]
    QqApi(#[from] qq_official_client::QqApiError),

    /// 本地文件系统 I/O 错误。
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl CoreError {
    /// 将核心错误转换为对外 JSON-RPC 2.0 错误对象，不泄露敏感凭据。
    #[must_use]
    pub fn to_rpc_error(&self) -> RpcError {
        match self {
            Self::RouteConflict { .. } => {
                RpcError::new(error_codes::ROUTE_CONFLICT, self.to_string())
            }
            Self::QuotaExceeded { .. } | Self::PassiveReplyExpired { .. } => {
                RpcError::new(error_codes::QUOTA_EXCEEDED, self.to_string())
            }
            Self::InvalidRoute(_) | Self::Validation(_) | Self::Cron { .. } => {
                RpcError::invalid_params(self.to_string())
            }
            Self::Media(msg) => RpcError::invalid_params(msg.clone()),
            Self::Forbidden(msg) => RpcError::new(error_codes::CAPABILITY_DENIED, msg.clone()),
            Self::NotFound(msg) => RpcError::invalid_params(msg.clone()),
            Self::QqApi(err) if err.is_quota_exceeded() => {
                RpcError::new(error_codes::QUOTA_EXCEEDED, err.to_string())
            }
            Self::QqApi(err) => RpcError::internal(err.to_string()),
            Self::Config(_)
            | Self::Crypto(_)
            | Self::Store(_)
            | Self::ChannelClosed
            | Self::DeliveryUncertain { .. }
            | Self::Io(_) => RpcError::internal(self.to_string()),
        }
    }
}
