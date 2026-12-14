//! `qq-official-client` 错误类型定义与 QQ 业务错误码分类辅助方法。

use qq_official_types::ValidationError;
use thiserror::Error;

/// Webhook Ed25519 验签与头校验错误。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebhookAuthError {
    #[error("app_secret must not be empty")]
    EmptySecret,
    #[error("missing or empty signature header")]
    MissingSignature,
    #[error("invalid signature hex encoding")]
    InvalidSignatureHex,
    #[error("invalid Ed25519 signature length: expected 64 bytes, got {actual}")]
    InvalidSignatureLength { actual: usize },
    #[error("missing or invalid X-Signature-Timestamp header")]
    InvalidTimestamp,
    #[error("webhook timestamp skew {skew_secs}s exceeds allowed maximum {max_skew_secs}s")]
    TimestampSkewExceeded { skew_secs: u64, max_skew_secs: u64 },
    #[error("Ed25519 signature verification failed")]
    SignatureMismatch,
    #[error("X-Bot-Appid header does not match configured bot app_id")]
    AppIdMismatch,
}

/// QQ OpenAPI v2 REST 与 Token 刷新错误。
#[derive(Debug, Error)]
pub enum QqApiError {
    /// 底层网络传输、TLS 或超时错误。
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    /// 客户端配置或路径参数非法（如包含路径分隔符）。
    #[error("invalid client config or parameter: {0}")]
    InvalidConfig(String),

    /// 本地请求载荷校验失败。
    #[error("request validation failed: {0}")]
    Validation(#[from] ValidationError),

    /// 获取或刷新 `access_token` 失败（绝不包含 secret/token 原文）。
    #[error(
        "failed to fetch QQ access token (status={status:?}, code={code:?}, trace_id={trace_id:?}): {message}"
    )]
    TokenFetch {
        status: Option<u16>,
        code: Option<i64>,
        message: String,
        trace_id: Option<String>,
    },

    /// QQ OpenAPI 返回非成功 HTTP 状态码或业务错误码。
    #[error(
        "QQ OpenAPI error (status={status}, code={code:?}, err_code={err_code:?}, trace_id={trace_id:?}): {message}"
    )]
    Api {
        status: u16,
        code: Option<i64>,
        err_code: Option<i64>,
        message: String,
        trace_id: Option<String>,
        raw_body: Option<String>,
    },

    /// 响应 JSON 反序列化失败。
    #[error(
        "failed to decode QQ OpenAPI response (status={status}, trace_id={trace_id:?}): {message}"
    )]
    Deserialize {
        status: u16,
        message: String,
        trace_id: Option<String>,
    },
}

impl QqApiError {
    /// 提取腾讯链路追踪头 `X-Tps-trace-Id`（如存在）。
    #[must_use]
    pub fn trace_id(&self) -> Option<&str> {
        match self {
            Self::TokenFetch { trace_id, .. }
            | Self::Api { trace_id, .. }
            | Self::Deserialize { trace_id, .. } => trace_id.as_deref(),
            Self::Http(_) | Self::InvalidConfig(_) | Self::Validation(_) => None,
        }
    }

    /// 判断是否属于认证失效 / Token 过期错误（用于触发清缓存重试）。
    #[must_use]
    pub fn is_auth_expired(&self) -> bool {
        matches!(
            self,
            Self::Api { status: 401, .. }
                | Self::Api {
                    code: Some(11242 | 11244),
                    ..
                }
                | Self::Api {
                    err_code: Some(40014001 | 40014002),
                    ..
                }
        )
    }

    /// 判断是否属于**月/日主动消息配额耗尽**错误（供宿主转入待读收件箱队列）。
    ///
    /// 注意：与瞬时 HTTP `429` / 频控（[`Self::is_rate_limited`]）明确区分，避免把短时限流误判为配额耗尽。
    /// 匹配 QQ 官方配额错误码（`22009`、`40034029`、`40034101`）及明确的配额耗尽描述。
    #[must_use]
    pub fn is_quota_exceeded(&self) -> bool {
        let Self::Api {
            status,
            code,
            err_code,
            message,
            ..
        } = self
        else {
            return false;
        };
        // HTTP 5xx 属于网关/服务端故障（无法确认上游是否已拒收），绝不按文案关键字误判为明确配额拒收。
        if *status >= 500 {
            return false;
        }
        if matches!(code, Some(22009 | 40034029 | 40034101)) {
            return true;
        }
        if matches!(err_code, Some(40034029 | 40034101)) {
            return true;
        }
        let lower = message.to_ascii_lowercase();
        lower.contains("quota")
            || lower.contains("push limit")
            || lower.contains("limit exceed")
            || message.contains("额度不足")
            || message.contains("达到上限")
            || message.contains("次数超限")
    }

    /// 判断是否属于**瞬时请求频控 / HTTP 429** 错误（适合退避重试而非耗尽配额记账）。
    ///
    /// 若响应已明确携带配额耗尽业务码（如 `22009`），优先归类为 [`Self::is_quota_exceeded`]。
    #[must_use]
    pub fn is_rate_limited(&self) -> bool {
        if self.is_quota_exceeded() {
            return false;
        }
        let Self::Api {
            status,
            code,
            err_code,
            message,
            ..
        } = self
        else {
            return false;
        };
        if *status == 429 {
            return true;
        }
        if matches!(code, Some(11253 | 11254 | 304045..=304049)) {
            return true;
        }
        if matches!(err_code, Some(40054002)) {
            return true;
        }
        let lower = message.to_ascii_lowercase();
        lower.contains("rate limit")
            || lower.contains("too many")
            || message.contains("频控")
            || message.contains("频率")
    }

    /// 判断是否因 Bot 缺少原生/模板 Markdown 或 Keyboard 权限导致失败（供宿主自动降级渲染）。
    #[must_use]
    pub fn is_markdown_unsupported(&self) -> bool {
        let Self::Api {
            status,
            code,
            err_code,
            message,
            ..
        } = self
        else {
            return false;
        };
        if matches!(
            code,
            Some(11290 | 11291 | 11292 | 304008 | 304014 | 50056 | 1100301 | 40054014..=40054017)
        ) {
            return true;
        }
        if matches!(err_code, Some(40054014..=40054017 | 40034014)) {
            return true;
        }
        if *status == 400 || *status == 403 {
            let lower = message.to_ascii_lowercase();
            let mentions_feature = lower.contains("markdown")
                || lower.contains("keyboard")
                || lower.contains("template")
                || message.contains("模板")
                || message.contains("按钮");
            let mentions_denied = lower.contains("not allow")
                || lower.contains("permission")
                || lower.contains("unauth")
                || lower.contains("not support")
                || lower.contains("unsupported")
                || lower.contains("forbidden")
                || message.contains("权限")
                || message.contains("不支持")
                || message.contains("不允许")
                || message.contains("白名单");
            return mentions_feature && mentions_denied;
        }
        false
    }
}
