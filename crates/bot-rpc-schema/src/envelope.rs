//! 宿主下发给 Sidecar 的标准化事件信封 [`EventEnvelope`]。

use qq_official_types::{MessageTarget, QqEvent};
use serde::{Deserialize, Serialize};

use crate::protocol::PermissionLevel;

const fn is_false_flag(value: &bool) -> bool {
    !*value
}

/// 标准化 QQ 事件信封，预提取常用路由字段以减少多语言 Sidecar 重复解析。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope {
    /// 宿主配置中的逻辑 Bot ID（多机器人支持）。
    pub bot_id: String,
    /// QQ 开放平台 `AppID`。
    pub app_id: String,
    /// 是否运行在沙箱环境。
    pub sandbox: bool,
    /// 宿主去重后的事件唯一 ID。
    pub event_id: String,
    /// QQ 官方事件类型名（如 `GROUP_AT_MESSAGE_CREATE`）。
    pub event_type: String,
    /// 宿主收到事件的时间（RFC 3339 字符串）。
    pub received_at: String,
    /// 预提取的回信目标（如群/单聊/子频道/私信）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_target: Option<MessageTarget>,
    /// 预提取的事件触发者 openid / user_id。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_openid: Option<String>,
    /// 由宿主根据 RBAC 权威计算的触发者管理员标记（默认 `false`，兼容旧版组件）。
    #[serde(default, skip_serializing_if = "is_false_flag")]
    pub actor_is_admin: bool,
    /// 由宿主根据 RBAC 权威计算的触发者四级权限等级（默认 `PermissionLevel::User`）。
    #[serde(default)]
    pub actor_level: PermissionLevel,
    /// 预提取的 `msg_id`（被动回复凭据）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_id: Option<String>,
    /// 预提取的 `interaction_id`（互动回执凭据）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interaction_id: Option<String>,
    /// 预提取的原始文本消息内容。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_content: Option<String>,
    /// 完整强类型事件载荷（未知事件自动落入 `QqEvent::Unknown`）。
    pub event: QqEvent,
}

impl EventEnvelope {
    /// 从 [`QqEvent`] 自动提取路由元数据构造信封。
    #[must_use]
    pub fn from_event(
        bot_id: impl Into<String>,
        app_id: impl Into<String>,
        sandbox: bool,
        event_id: impl Into<String>,
        received_at: impl Into<String>,
        event: QqEvent,
    ) -> Self {
        Self {
            bot_id: bot_id.into(),
            app_id: app_id.into(),
            sandbox,
            event_id: event_id.into(),
            event_type: event.event_type_name().to_owned(),
            received_at: received_at.into(),
            source_target: event.source_target(),
            actor_openid: event.actor_openid().map(ToOwned::to_owned),
            actor_is_admin: false,
            actor_level: PermissionLevel::User,
            msg_id: event.msg_id().map(ToOwned::to_owned),
            interaction_id: event.interaction_id().map(ToOwned::to_owned),
            text_content: event.text_content().map(ToOwned::to_owned),
            event,
        }
    }

    /// 计算生效的触发者权限等级：当 `actor_level == User` 且 `actor_is_admin == true` 时
    /// 回退返回 [`PermissionLevel::Admin`] 以兼容旧版宿主或测试夹具。
    #[must_use]
    pub const fn effective_actor_level(&self) -> PermissionLevel {
        if matches!(self.actor_level, PermissionLevel::User) && self.actor_is_admin {
            PermissionLevel::Admin
        } else {
            self.actor_level
        }
    }

    /// 判断触发者生效权限是否达到指定的最低权限等级。
    #[must_use]
    pub const fn has_level(&self, min_level: PermissionLevel) -> bool {
        self.effective_actor_level().numeric() >= min_level.numeric()
    }
}
