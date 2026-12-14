//! `bot-plugin-sdk` 错误类型定义。

use bot_rpc_schema::RpcError;
use thiserror::Error;

/// Rust Sidecar SDK 运行与 RPC 调用错误。
#[derive(Debug, Error)]
pub enum SdkError {
    /// 缺少宿主必须注入的环境变量。
    #[error("missing required environment variable `{name}`")]
    MissingEnv { name: &'static str },

    /// 配置值非法。
    #[error("invalid SDK configuration: {0}")]
    InvalidConfig(String),

    /// WebSocket 建连或传输失败。
    #[error("WebSocket transport error: {0}")]
    WebSocket(Box<tokio_tungstenite::tungstenite::Error>),

    /// HTTP 富媒体上传传输失败。
    #[error("HTTP upload error: {0}")]
    Http(#[from] reqwest::Error),

    /// 宿主富媒体上传端点返回非成功状态码。
    #[error("media upload failed (status={status}): {message}")]
    MediaUpload { status: u16, message: String },

    /// JSON 序列化/反序列化失败。
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// 对端返回 JSON-RPC 2.0 错误对象。
    #[error(transparent)]
    Rpc(#[from] RpcError),

    /// 单次 RPC 调用超过等待超时时间。
    #[error("RPC call `{method}` timed out after {timeout_ms}ms")]
    Timeout { method: String, timeout_ms: u64 },

    /// WebSocket 连接在等待响应前已关闭。
    #[error("RPC connection closed")]
    ConnectionClosed,

    /// 调用 `reply_*` 时事件信封缺少可回信的 `source_target`。
    #[error("event envelope `{event_type}` has no reply `source_target`")]
    MissingTarget { event_type: String },

    /// 插件业务处理器返回的通用错误。
    #[error("handler error: {0}")]
    Handler(String),
}

impl From<tokio_tungstenite::tungstenite::Error> for SdkError {
    fn from(value: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::WebSocket(Box::new(value))
    }
}
