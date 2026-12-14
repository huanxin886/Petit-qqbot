//! SQLite V8 报错工单领域模型与枚举定义（由 `store::ops_errors` 与 `store` 共同重导出）。

use std::fmt;

use qq_official_types::MessageTarget;
use serde::{Deserialize, Serialize};

/// 报错工单列表默认返回上限。
pub const DEFAULT_ERROR_INCIDENT_LIMIT: usize = 15;
/// 报错工单列表最大返回上限。
pub const MAX_ERROR_INCIDENT_LIMIT: usize = 50;

/// 报错工单的用户隐私同意状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorConsentStatus {
    /// 等待普通用户确认是否上报诊断详情。
    Pending,
    /// 用户已同意上报（或管理员触发自动上报）。
    Reported,
    /// 用户拒绝上报（已同步清空 `error_summary` 与 `error_detail`）。
    Declined,
}

impl ErrorConsentStatus {
    /// 返回数据库与协议共用的稳定 `snake_case` 字符串。
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Reported => "reported",
            Self::Declined => "declined",
        }
    }

    /// 宽松解析状态字符串，无法识别时回退为 `Pending`。
    #[must_use]
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "reported" => Self::Reported,
            "declined" => Self::Declined,
            _ => Self::Pending,
        }
    }
}

impl fmt::Display for ErrorConsentStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 报错工单的管理员处置状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorResolutionStatus {
    /// 尚未处理。
    Open,
    /// 已修复或已解决。
    Resolved,
    /// 已标记忽略。
    Ignored,
}

impl ErrorResolutionStatus {
    /// 返回数据库与协议共用的稳定 `snake_case` 字符串。
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Resolved => "resolved",
            Self::Ignored => "ignored",
        }
    }

    /// 宽松解析处置状态字符串，无法识别时回退为 `Open`。
    #[must_use]
    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "resolved" => Self::Resolved,
            "ignored" => Self::Ignored,
            _ => Self::Open,
        }
    }
}

impl fmt::Display for ErrorResolutionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `error_incidents` 持久化行模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorIncident {
    pub incident_id: String,
    pub bot_id: String,
    pub command: String,
    pub plugin_id: String,
    pub actor_openid: String,
    pub actor_level: String,
    pub source_target_json: String,
    pub source_msg_id: Option<String>,
    pub error_code: String,
    pub error_summary: String,
    pub error_detail: String,
    pub consent_status: ErrorConsentStatus,
    pub resolution_status: ErrorResolutionStatus,
    pub handled_by: Option<String>,
    pub resolution_note: Option<String>,
    pub notified_user: bool,
    /// 上次通知投递已发出但未完成数据库确认（`notified_user >= 2`），需人工核对以防重复发信。
    #[serde(default)]
    pub notify_unconfirmed: bool,
    pub created_at: i64,
    pub updated_at: i64,
    pub resolved_at: Option<i64>,
}

impl ErrorIncident {
    /// 反序列化来源消息目标（空串或 `"null"` 视作无目标）。
    #[must_use]
    pub fn source_target(&self) -> Option<MessageTarget> {
        let trimmed = self.source_target_json.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return None;
        }
        serde_json::from_str(trimmed).ok()
    }
}

/// 报错工单列表查询过滤器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorIncidentFilter {
    pub bot_id: String,
    pub consent_status: Option<ErrorConsentStatus>,
    pub resolution_status: Option<ErrorResolutionStatus>,
    /// 查询条数上限（`0` 自动回退默认 `15`，最大钳位至 `50`）。
    pub limit: usize,
}

impl Default for ErrorIncidentFilter {
    fn default() -> Self {
        Self {
            bot_id: String::new(),
            consent_status: None,
            resolution_status: None,
            limit: DEFAULT_ERROR_INCIDENT_LIMIT,
        }
    }
}

/// 单 Bot 报错工单按状态聚合的统计快照。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorIncidentCounts {
    pub open_reported: u64,
    pub resolved: u64,
    pub ignored: u64,
    pub pending_consent: u64,
    pub declined: u64,
}

/// 用户点击同意/拒绝按钮后的原子状态迁移结果。
// 按协议契约直接返回值类型 ErrorIncident，仅作低频单次交互返回，不构成数组内存膨胀。
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentUpdateOutcome {
    /// 校验通过并成功落盘，返回更新后的完整工单。
    Updated(ErrorIncident),
    /// 工单不存在。
    NotFound,
    /// 操作者 `actor_openid` 与工单触发者不一致，拒绝越权变更。
    NotOwner,
    /// 工单已非 `Pending` 状态，返回既有决定以实现幂等提示。
    AlreadyDecided(ErrorConsentStatus),
}

/// 原子预留工单修复通知投递权的状态结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveNotifyOutcome {
    /// 成功抢占并写入本次唯一尝试令牌（`>= 2`）。
    Reserved(i64),
    /// 该工单已确认成功通知过用户（`notified_user == 1`）。
    AlreadyNotified,
    /// 上次投递尚在进行或送达后未能确认落盘（`notified_user >= 2`），禁止自动重发。
    DeliveryUnconfirmed,
    /// 工单不存在、跨 Bot、未同意上报或当前非 `Resolved` 状态。
    NotEligible,
}
