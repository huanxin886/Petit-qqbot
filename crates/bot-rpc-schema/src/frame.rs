//! JSON-RPC 2.0 帧模型与自定义错误码定义。

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::JSONRPC_VERSION;

/// JSON-RPC 2.0 标准错误码与 `Hx-qqbot` 扩展业务错误码。
pub mod error_codes {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    /// 插件未声明或未被授予所需 `Capability`。
    pub const CAPABILITY_DENIED: i32 = -32010;
    /// 握手令牌缺失、过期或不匹配。
    pub const UNAUTHORIZED: i32 = -32011;
    /// 触发宿主本地或上游频控限制。
    pub const RATE_LIMITED: i32 = -32012;
    /// QQ 主动/被动消息配额已耗尽。
    pub const QUOTA_EXCEEDED: i32 = -32013;
    /// 高危写操作需要二次确认令牌或用户点击确认。
    pub const CONFIRMATION_REQUIRED: i32 = -32014;
    /// QQ 用户尚未绑定外部账号（如 GitHub）。
    pub const NOT_BOUND: i32 = -32015;
    /// 指令名、互动前缀或 HTTP 挂载路由与其他插件冲突。
    pub const ROUTE_CONFLICT: i32 = -32016;
}

/// JSON-RPC 2.0 请求 ID（兼容字符串与 64 位有符号整数）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    String(String),
    Number(i64),
}

impl From<String> for RpcId {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for RpcId {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<i64> for RpcId {
    fn from(value: i64) -> Self {
        Self::Number(value)
    }
}

impl fmt::Display for RpcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(s) => f.write_str(s),
            Self::Number(n) => write!(f, "{n}"),
        }
    }
}

/// JSON-RPC 2.0 请求 / 通知对象（`id` 为 `None` 时表示无需回复的通知）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<RpcId>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl RpcRequest {
    /// 构造带 `id` 的标准请求。
    #[must_use]
    pub fn request(id: impl Into<RpcId>, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: Some(id.into()),
            method: method.into(),
            params,
        }
    }

    /// 构造无 `id` 的单向通知。
    #[must_use]
    pub fn notification(method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: None,
            method: method.into(),
            params,
        }
    }

    #[must_use]
    pub const fn is_notification(&self) -> bool {
        self.id.is_none()
    }
}

/// JSON-RPC 2.0 错误对象。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, thiserror::Error)]
#[error("JSON-RPC error {code}: {message}")]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    #[must_use]
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    #[must_use]
    pub fn with_data(code: i32, message: impl Into<String>, data: Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }

    #[must_use]
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            error_codes::METHOD_NOT_FOUND,
            format!("method not found: {method}"),
        )
    }

    #[must_use]
    pub fn invalid_params(reason: impl Into<String>) -> Self {
        Self::new(error_codes::INVALID_PARAMS, reason)
    }

    #[must_use]
    pub fn internal(reason: impl Into<String>) -> Self {
        Self::new(error_codes::INTERNAL_ERROR, reason)
    }

    #[must_use]
    pub fn capability_denied(cap: &str) -> Self {
        Self::new(
            error_codes::CAPABILITY_DENIED,
            format!("missing required capability: {cap}"),
        )
    }
}

/// JSON-RPC 2.0 响应对象（`result` 与 `error` 互斥）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: RpcId,
    /// 使用自定义 `deserialize_with` 区分字段缺失（`None`）与显式 `"result": null`（`Some(Value::Null)`）。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_value"
    )]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

impl RpcResponse {
    /// 构造成功响应（保留 `Value::Null` 以满足 JSON-RPC 2.0 规范要求）。
    #[must_use]
    pub fn ok(id: RpcId, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// 构造失败响应。
    #[must_use]
    pub fn err(id: RpcId, error: RpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }

    /// 转换为标准 `Result<Value, RpcError>`。
    pub fn into_result(self) -> Result<Value, RpcError> {
        if let Some(err) = self.error {
            return Err(err);
        }
        Ok(self.result.unwrap_or(Value::Null))
    }
}

/// 双向 WebSocket 上的统一 JSON-RPC 2.0 帧。
///
/// 采用显式字段判别而非 `#[serde(untagged)]`，避免 `result: null` 或省略 `params` 时产生歧义，
/// 同时返回清晰的反序列化报错信息。
#[derive(Debug, Clone, PartialEq)]
pub enum RpcFrame {
    /// 携带 `method` 与 `id` 的请求（对端必须回复）。
    Request(RpcRequest),
    /// 携带 `method` 但不含 `id` 的通知（对端不得回复）。
    Notification(RpcRequest),
    /// 携带 `id` 与 `result`/`error` 的响应。
    Response(RpcResponse),
}

impl Serialize for RpcFrame {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Request(req) | Self::Notification(req) => req.serialize(serializer),
            Self::Response(resp) => resp.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for RpcFrame {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let Some(obj) = value.as_object() else {
            return Err(serde::de::Error::custom(
                "JSON-RPC frame must be a JSON object",
            ));
        };

        let version = obj.get("jsonrpc").and_then(Value::as_str);
        if version != Some(JSONRPC_VERSION) {
            return Err(serde::de::Error::custom("`jsonrpc` field must be \"2.0\""));
        }

        if obj.contains_key("method") {
            let req: RpcRequest = serde_json::from_value(value)
                .map_err(|e| serde::de::Error::custom(format!("invalid RPC request: {e}")))?;
            if req.id.is_some() {
                Ok(Self::Request(req))
            } else {
                Ok(Self::Notification(req))
            }
        } else {
            let has_result = obj.contains_key("result");
            let has_error = obj.contains_key("error");
            if has_result == has_error {
                return Err(serde::de::Error::custom(
                    "RPC response must contain exactly one of `result` or `error`",
                ));
            }
            let resp: RpcResponse = serde_json::from_value(value)
                .map_err(|e| serde::de::Error::custom(format!("invalid RPC response: {e}")))?;
            Ok(Self::Response(resp))
        }
    }
}
