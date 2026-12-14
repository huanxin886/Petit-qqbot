//! 互动按钮回执与群管/频道禁言、入群审批模型。

#[cfg(any(feature = "interaction", feature = "moderation"))]
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// `PUT /interactions/{interaction_id}` 回执状态码。
#[cfg(any(feature = "interaction", feature = "moderation"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum InteractionAckCode {
    /// `0`：成功。
    Success = 0,
    /// `1`：操作失败。
    Failed = 1,
    /// `2`：操作过于频繁。
    TooFrequent = 2,
    /// `3`：重复操作。
    Duplicate = 3,
    /// `4`：没有权限。
    NoPermission = 4,
    /// `5`：仅管理员可操作。
    AdminOnly = 5,
}

#[cfg(any(feature = "interaction", feature = "moderation"))]
impl InteractionAckCode {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[cfg(any(feature = "interaction", feature = "moderation"))]
impl TryFrom<u8> for InteractionAckCode {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Success),
            1 => Ok(Self::Failed),
            2 => Ok(Self::TooFrequent),
            3 => Ok(Self::Duplicate),
            4 => Ok(Self::NoPermission),
            5 => Ok(Self::AdminOnly),
            other => Err(other),
        }
    }
}

#[cfg(any(feature = "interaction", feature = "moderation"))]
impl Serialize for InteractionAckCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(self.as_u8())
    }
}

#[cfg(any(feature = "interaction", feature = "moderation"))]
impl<'de> Deserialize<'de> for InteractionAckCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u8::deserialize(deserializer)?;
        Self::try_from(raw)
            .map_err(|v| serde::de::Error::custom(format!("unsupported InteractionAckCode: {v}")))
    }
}

/// 互动事件回调确认请求体。
#[cfg(any(feature = "interaction", feature = "moderation"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionAckRequest {
    pub code: InteractionAckCode,
}

#[cfg(any(feature = "interaction", feature = "moderation"))]
impl InteractionAckRequest {
    #[must_use]
    pub const fn new(code: InteractionAckCode) -> Self {
        Self { code }
    }
}

/// 频道成员/全员禁言请求体（QQ 频道 API 要求秒数与时间戳均编码为字符串）。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuteRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mute_end_timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mute_seconds: Option<String>,
}

#[cfg(feature = "moderation")]
impl MuteRequest {
    /// 禁言指定秒数（`0` 表示解除禁言）。
    #[must_use]
    pub fn for_seconds(seconds: u64) -> Self {
        Self {
            mute_end_timestamp: None,
            mute_seconds: Some(seconds.to_string()),
        }
    }

    /// 解除禁言。
    #[must_use]
    pub fn unmute() -> Self {
        Self::for_seconds(0)
    }

    /// 禁言至指定 Unix 时间戳（秒）。
    #[must_use]
    pub fn until_timestamp(unix_seconds: u64) -> Self {
        Self {
            mute_end_timestamp: Some(unix_seconds.to_string()),
            mute_seconds: None,
        }
    }
}

/// 群成员禁言请求（需 QQ 官方群管白名单权限）。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuteGroupMemberRequest {
    pub group_openid: String,
    pub member_openid: String,
    /// 禁言时长（秒），`0` 表示解除禁言。
    pub mute_seconds: u64,
}

/// 群全员禁言请求（需 QQ 官方群管白名单权限）。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuteGroupAllRequest {
    pub group_openid: String,
    pub mute: bool,
    /// 可选禁言时长（秒）；取消禁言时传 `None` 或 `Some(0)`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mute_seconds: Option<u64>,
}

/// 入群申请审批结论。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinRequestDecision {
    Approve,
    Reject,
}

/// 入群申请审批请求（需 QQ 官方群管扩展权限）。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupJoinApprovalRequest {
    pub request_id: String,
    pub group_openid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_openid: Option<String>,
    pub decision: JoinRequestDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// QQ 官方 API v2 群禁言成员操作类型（`POST /v2/groups/{group_openid}/restrict_chat_setting`）。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestrictChatMemberOp {
    Add,
    Update,
    Del,
}

/// 单条群成员禁言变更项。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestrictChatMemberMutation {
    pub op: RestrictChatMemberOp,
    pub member_openid: String,
    /// RFC3339 禁言到期时间（例如 `2026-12-08T12:00:00+08:00`）；`op = del` 时传空串 `""` 解除禁言。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mute_expire_at: Option<String>,
}

/// `POST /v2/groups/{group_openid}/restrict_chat_setting` 请求体。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestrictChatSettingRequest {
    pub members: Vec<RestrictChatMemberMutation>,
}

/// `GET /v2/groups/{group_openid}/restrict_chat_setting` 全员禁言规则。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRestrictGlobalRule {
    #[serde(default)]
    pub mode: String,
}

/// `GET /v2/groups/{group_openid}/restrict_chat_setting` 成员禁言状态项。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRestrictMemberState {
    #[serde(default)]
    pub member_openid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mute_expire_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// `GET /v2/groups/{group_openid}/restrict_chat_setting` 响应体。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRestrictChatSetting {
    #[serde(default)]
    pub global_rule: Option<GroupRestrictGlobalRule>,
    #[serde(default)]
    pub members: Vec<GroupRestrictMemberState>,
}

/// `POST /v2/groups/{group_openid}/batch_remove_members` 批量移出群成员请求体（单次上限 20 人）。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRemoveGroupMembersRequest {
    pub member_openids: Vec<String>,
}

/// `POST /v2/groups/{group_openid}/batch_remove_members` 响应体。
#[cfg(feature = "moderation")]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRemoveGroupMembersResponse {
    #[serde(default)]
    pub remove_members_result: Option<String>,
}
