//! 单聊 C2C 场景事件模型（`feature = "c2c"`）。

use serde::{Deserialize, Serialize};

use crate::events::common::{Attachment, MessageReference, MessageScene};
use crate::serde_helpers::deserialize_flexible_string;

/// C2C 单聊发送者。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct C2cAuthor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub union_openid: Option<String>,
}

impl C2cAuthor {
    /// 优先返回 `user_openid`，缺失时回退到 `id` 或 `union_openid`。
    #[must_use]
    pub fn primary_openid(&self) -> Option<&str> {
        self.user_openid
            .as_deref()
            .or(self.id.as_deref())
            .or(self.union_openid.as_deref())
    }
}

/// `C2C_MESSAGE_CREATE` 事件体。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct C2cMessageEvent {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub content: String,
    #[serde(default, deserialize_with = "deserialize_flexible_string")]
    pub timestamp: String,
    #[serde(default)]
    pub author: C2cAuthor,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_scene: Option<MessageScene>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_reference: Option<MessageReference>,
}

/// 单聊生命周期事件（`FRIEND_ADD` / `FRIEND_DEL` / `C2C_MSG_REJECT` / `C2C_MSG_RECEIVE`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct C2cLifecycleEvent {
    #[serde(default, deserialize_with = "deserialize_flexible_string")]
    pub timestamp: String,
    #[serde(default)]
    pub openid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<C2cAuthor>,
}
