//! 群聊场景事件模型（`feature = "group"`）。

use serde::{Deserialize, Serialize};

use crate::events::common::{Attachment, MessageReference, MessageScene};
use crate::serde_helpers::{
    deserialize_flexible_string, deserialize_lenient_option, deserialize_lenient_vec,
    deserialize_opt_flexible_i64, deserialize_opt_flexible_string,
};

/// 群聊消息发送者。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupAuthor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub union_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_nickname: Option<String>,
}

/// 群聊消息中被 `@` 的用户（`GROUP_MESSAGE_CREATE` / `GROUP_AT_MESSAGE_CREATE` 的 `mentions` 元素）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMentionUser {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_role: Option<String>,
    /// 是否为 `@` 当前接收事件的机器人自身（群全量模式 `GROUP_MESSAGE_CREATE` 核心判定字段）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_you: Option<bool>,
    /// `@` 范围：`single`（指定成员）或 `all`（全体成员）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_nickname: Option<String>,
}

impl GroupAuthor {
    /// 优先返回 `member_openid`，缺失时回退到 `id` 或 `union_openid`。
    #[must_use]
    pub fn primary_openid(&self) -> Option<&str> {
        self.member_openid
            .as_deref()
            .or(self.id.as_deref())
            .or(self.union_openid.as_deref())
    }
}

/// 群聊卡片 / 小程序富媒体载荷（`ark_data`）。
///
/// 平台在不同版本与灰度期间可能返回字符串或整数 `ark_type`，以及额外结构化字段，
/// 因此全部采用宽松反序列化并保留 `extra` 防止事件反序列化失败跌入 `QqEvent::Unknown`。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ArkData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_flexible_string"
    )]
    pub ark_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ark_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<serde_json::Value>,
    #[serde(default, flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// 群聊复合消息元素（`msg_elements[]`）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MsgElement {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_flexible_string"
    )]
    pub msg_idx: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_flexible_i64"
    )]
    pub message_type: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient_option"
    )]
    pub ark_data: Option<ArkData>,
    #[serde(default, flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// `GROUP_AT_MESSAGE_CREATE` 与 `GROUP_MESSAGE_CREATE` 事件体。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GroupMessageEvent {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub content: String,
    #[serde(default, deserialize_with = "deserialize_flexible_string")]
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default)]
    pub group_openid: String,
    #[serde(default)]
    pub author: GroupAuthor,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_lenient_vec"
    )]
    pub attachments: Vec<Attachment>,
    /// 群消息中被 `@` 的用户列表（群全量模式 `GROUP_MESSAGE_CREATE` 下包含 `is_you` 标记）。
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_lenient_vec"
    )]
    pub mentions: Vec<GroupMentionUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_scene: Option<MessageScene>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_reference: Option<MessageReference>,
    /// 消息类型（如 `3` 表示卡片/富媒体消息）。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_flexible_i64"
    )]
    pub message_type: Option<i64>,
    /// 卡片 / 小程序富媒体结构体（兼容 `null` 与灰度异常标量）。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_lenient_option"
    )]
    pub ark_data: Option<ArkData>,
    /// 复合消息分段列表（兼容 `null` 并自动跳过异常元素）。
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_lenient_vec"
    )]
    pub msg_elements: Vec<MsgElement>,
}

impl GroupMessageEvent {
    /// 判断该群消息是否显式 `@` 了当前机器人。
    ///
    /// 判定优先级：
    /// 1. 官方结构化字段 `mentions[].is_you == Some(true)`（`GROUP_MESSAGE_CREATE` 权威信号）；
    /// 2. 回退扫描正文中的 `<@{app_id}>` 或 `<@!{app_id}>` 提及标签。
    #[must_use]
    pub fn mentions_current_bot(&self, app_id: &str) -> bool {
        if self.mentions.iter().any(|m| m.is_you == Some(true)) {
            return true;
        }
        let app_id = app_id.trim();
        if !app_id.is_empty() {
            let tag_plain = format!("<@{app_id}>");
            let tag_bang = format!("<@!{app_id}>");
            if self.content.contains(&tag_plain) || self.content.contains(&tag_bang) {
                return true;
            }
        }
        false
    }

    /// 判断该群消息是否 `@` 了除当前机器人之外的其他机器人。
    #[must_use]
    pub fn mentions_other_bot(&self) -> bool {
        self.mentions
            .iter()
            .any(|m| m.bot == Some(true) && m.is_you != Some(true))
    }
}

/// 群生命周期事件（`GROUP_ADD_ROBOT` / `GROUP_DEL_ROBOT` / `GROUP_MSG_REJECT` / `GROUP_MSG_RECEIVE`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupLifecycleEvent {
    #[serde(default, deserialize_with = "deserialize_flexible_string")]
    pub timestamp: String,
    #[serde(default)]
    pub group_openid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_member_openid: Option<String>,
}

/// 群成员加入 / 退出事件（`GROUP_MEMBER_ADD` / `GROUP_MEMBER_QUIT` / `GROUP_MEMBER_REMOVE`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupMemberEvent {
    #[serde(default, deserialize_with = "deserialize_flexible_string")]
    pub timestamp: String,
    #[serde(default)]
    pub group_openid: String,
    #[serde(default, alias = "openid", alias = "user_openid")]
    pub member_openid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_member_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub union_group_openid: Option<String>,
}

/// 入群审批扩展事件（`GROUP_JOIN_REQUEST`）。
///
/// 通过 `extra` 保留官方未来或灰度期间新增的扩展字段。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GroupJoinRequestEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default)]
    pub group_openid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inviter_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default, deserialize_with = "deserialize_flexible_string")]
    pub timestamp: String,
    #[serde(default, flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_full_mode_group_message_with_mentions_is_you() {
        let payload = serde_json::json!({
            "id": "ROBOT1.0_test",
            "content": "<@7A3B9C1D5E2F4A6B8C0D1E3F5A7B9C2D> /help",
            "timestamp": "2026-12-09T03:00:00+08:00",
            "group_openid": "GROUP_1",
            "author": {
                "id": "USER_1",
                "member_openid": "USER_1",
                "username": "测试用户",
                "bot": false,
                "member_role": "owner"
            },
            "mentions": [
                {
                    "id": "7A3B9C1D5E2F4A6B8C0D1E3F5A7B9C2D",
                    "member_openid": "7A3B9C1D5E2F4A6B8C0D1E3F5A7B9C2D",
                    "username": "BotHelper",
                    "bot": true,
                    "is_you": true,
                    "scope": "single"
                }
            ]
        });
        let ev: GroupMessageEvent = serde_json::from_value(payload).unwrap();
        assert_eq!(ev.author.bot, Some(false));
        assert_eq!(ev.mentions.len(), 1);
        assert_eq!(ev.mentions[0].is_you, Some(true));
        assert!(ev.mentions_current_bot("102000001"));
        assert!(!ev.mentions_other_bot());
    }

    #[test]
    fn mentions_other_bot_and_app_id_fallback() {
        let mut ev = GroupMessageEvent {
            content: "<@OTHER_BOT> /help".to_owned(),
            mentions: vec![GroupMentionUser {
                bot: Some(true),
                is_you: Some(false),
                scope: Some("single".to_owned()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(!ev.mentions_current_bot("102000001"));
        assert!(ev.mentions_other_bot());

        ev.mentions.clear();
        ev.content = "<@!102000001> /gh".to_owned();
        assert!(ev.mentions_current_bot("102000001"));
    }

    #[test]
    fn deserializes_ark_data_and_msg_elements_flexibly() {
        let payload = serde_json::json!({
            "id": "MSG_CARD_1",
            "content": "",
            "timestamp": "2026-12-09T03:00:00+08:00",
            "group_openid": "GROUP_1",
            "message_type": 3,
            "ark_data": {
                "prompt": "[QQ小程序] 广告推广",
                "ark_type": 24,
                "ark_name": "com.tencent.miniapp_01",
                "fields": { "url": "https://b23.tv/abc123" },
                "gray_field": "kept_in_extra"
            },
            "msg_elements": [
                {
                    "msg_idx": 0,
                    "message_type": "3",
                    "content": "hello",
                    "ark_data": {
                        "ark_type": "picture",
                        "prompt": "[图片]"
                    },
                    "unknown_elem_field": true
                }
            ]
        });
        let ev: GroupMessageEvent = serde_json::from_value(payload).unwrap();
        assert_eq!(ev.message_type, Some(3));
        let ark = ev.ark_data.as_ref().expect("ark_data present");
        assert_eq!(ark.ark_type.as_deref(), Some("24"));
        assert_eq!(ark.ark_name.as_deref(), Some("com.tencent.miniapp_01"));
        assert_eq!(
            ark.extra.get("gray_field").and_then(|v| v.as_str()),
            Some("kept_in_extra")
        );
        assert_eq!(ev.msg_elements.len(), 1);
        assert_eq!(ev.msg_elements[0].msg_idx.as_deref(), Some("0"));
        assert_eq!(ev.msg_elements[0].message_type, Some(3));
        assert_eq!(
            ev.msg_elements[0]
                .ark_data
                .as_ref()
                .and_then(|a| a.ark_type.as_deref()),
            Some("picture")
        );

        // 老载荷不含任何新字段时必须零损耗反序列化
        let legacy = serde_json::json!({
            "id": "MSG_LEGACY",
            "content": "hi",
            "timestamp": 1733700000,
            "group_openid": "GROUP_1"
        });
        let ev_legacy: GroupMessageEvent = serde_json::from_value(legacy).unwrap();
        assert_eq!(ev_legacy.message_type, None);
        assert!(ev_legacy.ark_data.is_none());
        assert!(ev_legacy.msg_elements.is_empty());
    }

    #[test]
    fn from_dispatch_tolerates_null_arrays_and_malformed_gray_fields() {
        use crate::events::QqEvent;

        let null_payload = serde_json::json!({
            "id": "MSG_NULL_FIELDS",
            "content": "hello",
            "timestamp": "2026-12-09T03:00:00+08:00",
            "group_openid": "G_NULL",
            "attachments": null,
            "mentions": null,
            "msg_elements": null,
            "ark_data": null
        });
        match QqEvent::from_dispatch("GROUP_MESSAGE_CREATE", null_payload) {
            QqEvent::GroupMessageCreate(ev) => {
                assert_eq!(ev.id, "MSG_NULL_FIELDS");
                assert!(ev.attachments.is_empty());
                assert!(ev.mentions.is_empty());
                assert!(ev.msg_elements.is_empty());
                assert!(ev.ark_data.is_none());
            }
            other => panic!("must not degrade to Unknown on null arrays, got {other:?}"),
        }

        let malformed_payload = serde_json::json!({
            "id": "MSG_MALFORMED_ELEMS",
            "content": "ok",
            "timestamp": "2026-12-09T03:00:00+08:00",
            "group_openid": "G_MAL",
            "ark_data": "unexpected_scalar",
            "msg_elements": [
                12345,
                { "msg_idx": 1, "content": "valid_elem", "ark_data": false }
            ],
            "mentions": [ "bad_item", { "id": "U1", "is_you": true } ]
        });
        match QqEvent::from_dispatch("GROUP_AT_MESSAGE_CREATE", malformed_payload) {
            QqEvent::GroupAtMessageCreate(ev) => {
                assert!(ev.ark_data.is_none());
                assert_eq!(ev.msg_elements.len(), 1);
                assert_eq!(ev.msg_elements[0].content.as_deref(), Some("valid_elem"));
                assert!(ev.msg_elements[0].ark_data.is_none());
                assert_eq!(ev.mentions.len(), 1);
                assert_eq!(ev.mentions[0].is_you, Some(true));
            }
            other => panic!("must skip malformed gray items without Unknown, got {other:?}"),
        }
    }
}
