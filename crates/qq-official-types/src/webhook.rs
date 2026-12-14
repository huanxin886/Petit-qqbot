//! QQ 官方 HTTP Webhook 回调信封与握手校验载荷。
//!
//! 规范参考：QQ 机器人官方文档《Webhook 接入》与 Opcode 列表：
//! - `0`：Dispatch（服务端事件推送）
//! - `12`：HttpCallbackAck（客户端 HTTP 200 回调确认）
//! - `13`：CallbackVerify（回调地址 Ed25519 签名验证）

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::events::QqEvent;

/// QQ Webhook 信封操作码。
///
/// 保留 `Other(u32)` 变体，避免官方新增控制帧 opcode 时导致整条 Webhook 解析失败。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WebhookOpcode {
    /// `0`：事件推送。
    Dispatch,
    /// `12`：HTTP 回调确认回执。
    HttpCallbackAck,
    /// `13`：回调地址配置验签挑战。
    CallbackVerify,
    /// 其他未显式建模的操作码。
    Other(u32),
}

impl WebhookOpcode {
    /// 返回对应的原始整型值。
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Dispatch => 0,
            Self::HttpCallbackAck => 12,
            Self::CallbackVerify => 13,
            Self::Other(code) => code,
        }
    }
}

impl From<u32> for WebhookOpcode {
    fn from(value: u32) -> Self {
        match value {
            0 => Self::Dispatch,
            12 => Self::HttpCallbackAck,
            13 => Self::CallbackVerify,
            other => Self::Other(other),
        }
    }
}

impl Serialize for WebhookOpcode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u32(self.as_u32())
    }
}

impl<'de> Deserialize<'de> for WebhookOpcode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Self::from(u32::deserialize(deserializer)?))
    }
}

/// QQ 官方 Webhook 顶层 JSON 载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebhookPayload {
    /// 操作码（`0` / `12` / `13`）。
    pub op: WebhookOpcode,
    /// 事件或挑战数据体。
    #[serde(default)]
    pub d: serde_json::Value,
    /// 事件序列号（仅部分推送携带）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s: Option<u64>,
    /// 事件类型名称（`op == 0` 时存在，如 `GROUP_AT_MESSAGE_CREATE`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t: Option<String>,
    /// 事件唯一标识（可用于去重与被动回复 `event_id`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl WebhookPayload {
    /// 当 `op == CallbackVerify (13)` 时解析验证挑战载荷。
    pub fn parse_callback_verify(&self) -> Result<CallbackVerifyPayload, serde_json::Error> {
        serde_json::from_value(self.d.clone())
    }

    /// 严格解析 Dispatch 事件；未知事件类型或被 feature 裁剪的事件会落入 `QqEvent::Unknown`。
    pub fn try_parse_event(&self) -> Result<QqEvent, serde_json::Error> {
        let event_type = self.t.as_deref().unwrap_or("");
        QqEvent::try_from_dispatch(event_type, self.d.clone())
    }

    /// 容错解析 Dispatch 事件：即使已知事件个别字段结构漂移也降级为 `QqEvent::Unknown`，
    /// 确保 Webhook 入口不会因官方字段变更而返回 500 触发风暴重试。
    #[must_use]
    pub fn parse_event(&self) -> QqEvent {
        let event_type = self.t.as_deref().unwrap_or("");
        QqEvent::from_dispatch(event_type, self.d.clone())
    }
}

/// `op = 13` 回调地址校验请求中的 `d` 字段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackVerifyPayload {
    pub plain_token: String,
    pub event_ts: String,
}

/// `op = 13` 回调地址校验响应体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackVerifyResponse {
    pub plain_token: String,
    /// 对 `event_ts + plain_token` 进行 Ed25519 签名后的小写 hex 字符串。
    pub signature: String,
}

/// `op = 12` HTTP 回调确认响应体。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpCallbackAck {
    pub op: u32,
    /// `0` 表示处理成功，非零表示失败。
    pub d: u32,
}

impl HttpCallbackAck {
    /// 标准成功回执：`{"op": 12, "d": 0}`。
    #[must_use]
    pub const fn ok() -> Self {
        Self { op: 12, d: 0 }
    }

    /// 构造指定状态码的回执。
    #[must_use]
    pub const fn with_code(code: u32) -> Self {
        Self { op: 12, d: code }
    }
}

impl Default for HttpCallbackAck {
    fn default() -> Self {
        Self::ok()
    }
}
