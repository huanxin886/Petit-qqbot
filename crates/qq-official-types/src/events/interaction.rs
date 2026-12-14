//! 互动回调事件模型（`feature = "interaction"`）。

use serde::{Deserialize, Serialize};

use crate::message::MessageTarget;
use crate::serde_helpers::deserialize_flexible_string;

/// 互动事件 `data.resolved` 解析体（主要承载 Inline Keyboard 按钮点击数据）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionResolved {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feature_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
}

/// 互动事件 `data` 载荷。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InteractionData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<InteractionResolved>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub data_type: Option<u32>,
    #[serde(default, flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// `INTERACTION_CREATE` 事件体。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InteractionEvent {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type", default)]
    pub interaction_type: u32,
    /// 场景字符串：`"guild"` / `"group"` / `"c2c"`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scene: Option<String>,
    /// 聊天类型：`0` 频道、`1` 群聊、`2` 单聊。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_type: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_flexible_string")]
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guild_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_member_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(default)]
    pub data: InteractionData,
}

impl InteractionEvent {
    /// 读取按钮携带的 `button_data`。
    #[must_use]
    pub fn button_data(&self) -> Option<&str> {
        self.data
            .resolved
            .as_ref()
            .and_then(|r| r.button_data.as_deref())
    }

    /// 读取被点击按钮的 `button_id`。
    #[must_use]
    pub fn button_id(&self) -> Option<&str> {
        self.data
            .resolved
            .as_ref()
            .and_then(|r| r.button_id.as_deref())
    }

    /// 提取触发该互动的操作者标识。
    #[must_use]
    pub fn actor_openid(&self) -> Option<&str> {
        self.group_member_openid
            .as_deref()
            .or(self.user_openid.as_deref())
            .or_else(|| {
                self.data
                    .resolved
                    .as_ref()
                    .and_then(|r| r.user_id.as_deref())
            })
    }

    /// 推导互动事件所属的统一发信目标。
    #[must_use]
    pub fn source_target(&self) -> Option<MessageTarget> {
        if let Some(group_openid) = &self.group_openid {
            if !group_openid.is_empty() {
                return Some(MessageTarget::group(group_openid.clone()));
            }
        }
        if let Some(channel_id) = &self.channel_id {
            if !channel_id.is_empty() {
                return Some(MessageTarget::channel(channel_id.clone()));
            }
        }
        if let Some(user_openid) = &self.user_openid {
            if !user_openid.is_empty() {
                return Some(MessageTarget::c2c(user_openid.clone()));
            }
        }
        if let Some(guild_id) = &self.guild_id {
            if !guild_id.is_empty() {
                return Some(MessageTarget::direct_message(guild_id.clone()));
            }
        }
        None
    }
}
