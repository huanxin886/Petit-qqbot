//! 发信目标、消息类型、Markdown 与 Inline Keyboard 按钮模型。

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ValidationError;
use crate::events::MessageReference;
use crate::serde_helpers::deserialize_flexible_string;

/// 统一发信目标，屏蔽群聊 / 单聊 / 频道 / 频道私信的路径差异。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MessageTarget {
    Group { group_openid: String },
    C2c { openid: String },
    Channel { channel_id: String },
    DirectMessage { guild_id: String },
}

impl MessageTarget {
    #[must_use]
    pub fn group(group_openid: impl Into<String>) -> Self {
        Self::Group {
            group_openid: group_openid.into(),
        }
    }

    #[must_use]
    pub fn c2c(openid: impl Into<String>) -> Self {
        Self::C2c {
            openid: openid.into(),
        }
    }

    #[must_use]
    pub fn channel(channel_id: impl Into<String>) -> Self {
        Self::Channel {
            channel_id: channel_id.into(),
        }
    }

    #[must_use]
    pub fn direct_message(guild_id: impl Into<String>) -> Self {
        Self::DirectMessage {
            guild_id: guild_id.into(),
        }
    }

    /// 生成可用于配额键、会话锁键与日志聚合的稳定短键。
    #[must_use]
    pub fn target_key(&self) -> String {
        match self {
            Self::Group { group_openid } => format!("group:{group_openid}"),
            Self::C2c { openid } => format!("c2c:{openid}"),
            Self::Channel { channel_id } => format!("channel:{channel_id}"),
            Self::DirectMessage { guild_id } => format!("dm:{guild_id}"),
        }
    }
}

/// QQ OpenAPI v2 消息类型整型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MsgType {
    /// `0`：纯文本。
    Text = 0,
    /// `2`：Markdown（原生或模板）。
    Markdown = 2,
    /// `3`：Ark 模板消息。
    Ark = 3,
    /// `4`：Embed 消息。
    Embed = 4,
    /// `7`：富媒体（需先上传换取 `file_info`）。
    Media = 7,
    /// `8`：卡片消息（官方扩展）。
    Card = 8,
}

impl MsgType {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for MsgType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Text),
            2 => Ok(Self::Markdown),
            3 => Ok(Self::Ark),
            4 => Ok(Self::Embed),
            7 => Ok(Self::Media),
            8 => Ok(Self::Card),
            other => Err(other),
        }
    }
}

impl Serialize for MsgType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for MsgType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u8::deserialize(deserializer)?;
        Self::try_from(raw)
            .map_err(|v| serde::de::Error::custom(format!("unsupported QQ MsgType: {v}")))
    }
}

/// 模板 Markdown 的单个键值参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownParam {
    pub key: String,
    pub values: Vec<String>,
}

impl MarkdownParam {
    /// 构造单值模板参数（最常见场景）。
    #[must_use]
    pub fn single(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            values: vec![value.into()],
        }
    }
}

/// QQ Markdown 消息体，同时支持原生 `content` 与模板 `custom_template_id + params`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_template_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<MarkdownParam>,
}

impl MarkdownPayload {
    /// 构造原生 Markdown 载荷（需 Bot 拥有原生 Markdown 权限）。
    #[must_use]
    pub fn native(content: impl Into<String>) -> Self {
        Self {
            content: Some(content.into()),
            custom_template_id: None,
            params: Vec::new(),
        }
    }

    /// 构造模板 Markdown 载荷。
    #[must_use]
    pub fn template(template_id: impl Into<String>, params: Vec<MarkdownParam>) -> Self {
        Self {
            content: None,
            custom_template_id: Some(template_id.into()),
            params,
        }
    }
}

/// QQ Inline Keyboard 按钮视觉风格。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ButtonStyle {
    /// `0`：灰线框（次要/取消操作）。
    #[default]
    Secondary = 0,
    /// `1`：蓝线框（强调/辅助操作）。
    Outline = 1,
    /// `3`：白底红字（危险/不可逆操作）。
    Danger = 3,
    /// `4`：蓝底白字（主操作，大厂规范建议单卡 ≤ 1 个）。
    Primary = 4,
}

impl ButtonStyle {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for ButtonStyle {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Secondary),
            1 => Ok(Self::Outline),
            3 => Ok(Self::Danger),
            4 => Ok(Self::Primary),
            other => Err(other),
        }
    }
}

impl Serialize for ButtonStyle {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for ButtonStyle {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u8::deserialize(deserializer)?;
        Self::try_from(raw)
            .map_err(|v| serde::de::Error::custom(format!("unsupported ButtonStyle: {v}")))
    }
}

/// 按钮点击后的行为类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ActionType {
    /// `0`：跳转链接或小程序。
    Link = 0,
    /// `1`：触发 `INTERACTION_CREATE` 回调。
    Callback = 1,
    /// `2`：在输入框填入或直接发送指令。
    Command = 2,
}

impl ActionType {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for ActionType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Link),
            1 => Ok(Self::Callback),
            2 => Ok(Self::Command),
            other => Err(other),
        }
    }
}

impl Serialize for ActionType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for ActionType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u8::deserialize(deserializer)?;
        Self::try_from(raw)
            .map_err(|v| serde::de::Error::custom(format!("unsupported ActionType: {v}")))
    }
}

/// 按钮可点击权限范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PermissionType {
    /// `0`：仅指定用户可点击。
    SpecifyUsers = 0,
    /// `1`：仅群主/管理员可点击。
    ManagersOnly = 1,
    /// `2`：所有人可点击。
    Everyone = 2,
    /// `3`：仅指定身份组可点击（频道场景）。
    SpecifyRoles = 3,
}

impl PermissionType {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for PermissionType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::SpecifyUsers),
            1 => Ok(Self::ManagersOnly),
            2 => Ok(Self::Everyone),
            3 => Ok(Self::SpecifyRoles),
            other => Err(other),
        }
    }
}

impl Serialize for PermissionType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for PermissionType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u8::deserialize(deserializer)?;
        Self::try_from(raw)
            .map_err(|v| serde::de::Error::custom(format!("unsupported PermissionType: {v}")))
    }
}

/// 按钮权限声明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonPermission {
    #[serde(rename = "type")]
    pub permission_type: PermissionType,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub specify_role_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub specify_user_ids: Vec<String>,
}

impl ButtonPermission {
    #[must_use]
    pub const fn everyone() -> Self {
        Self {
            permission_type: PermissionType::Everyone,
            specify_role_ids: Vec::new(),
            specify_user_ids: Vec::new(),
        }
    }

    #[must_use]
    pub const fn managers_only() -> Self {
        Self {
            permission_type: PermissionType::ManagersOnly,
            specify_role_ids: Vec::new(),
            specify_user_ids: Vec::new(),
        }
    }

    #[must_use]
    pub fn specify_users(user_ids: Vec<String>) -> Self {
        Self {
            permission_type: PermissionType::SpecifyUsers,
            specify_role_ids: Vec::new(),
            specify_user_ids: user_ids,
        }
    }

    #[must_use]
    pub fn specify_roles(role_ids: Vec<String>) -> Self {
        Self {
            permission_type: PermissionType::SpecifyRoles,
            specify_role_ids: role_ids,
            specify_user_ids: Vec::new(),
        }
    }
}

impl Default for ButtonPermission {
    fn default() -> Self {
        Self::everyone()
    }
}

/// 按钮展示文案与风格。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonRenderData {
    pub label: String,
    pub visited_label: String,
    pub style: ButtonStyle,
}

/// 按钮交互动作配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonAction {
    #[serde(rename = "type")]
    pub action_type: ActionType,
    pub permission: ButtonPermission,
    pub data: String,
    /// `Command` 模式下是否在点击后自动引用原消息。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<bool>,
    /// `Command` 模式下是否点击后直接发送指令。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enter: Option<bool>,
    /// 特殊客户端锚点（如 `1` 唤起选图器）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<u32>,
    /// 旧版 QQ 客户端不支持时的提示文案。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupport_tips: Option<String>,
}

/// 单个按钮定义。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Button {
    pub id: String,
    pub render_data: ButtonRenderData,
    pub action: ButtonAction,
}

/// 单行按钮（QQ 官方限制每行 1~5 个）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ButtonRow {
    pub buttons: Vec<Button>,
}

/// 内联键盘容器（QQ 官方限制最多 5 行）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineKeyboard {
    pub rows: Vec<ButtonRow>,
}

/// QQ Keyboard 载荷，支持模板 `id` 或自定义内联 `content`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyboardPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<InlineKeyboard>,
}

impl KeyboardPayload {
    /// QQ 官方协议允许的最大行数。
    pub const MAX_ROWS: usize = 5;
    /// QQ 官方协议允许的单行最大按钮数。
    pub const MAX_BUTTONS_PER_ROW: usize = 5;

    /// 构造引用后台已审核按钮模板的 Keyboard。
    #[must_use]
    pub fn template(id: impl Into<String>) -> Self {
        Self {
            id: Some(id.into()),
            content: None,
        }
    }

    /// 构造自定义内联 Keyboard。
    #[must_use]
    pub fn inline(rows: Vec<ButtonRow>) -> Self {
        Self {
            id: None,
            content: Some(InlineKeyboard { rows }),
        }
    }

    /// 校验 Keyboard 是否满足 QQ 官方硬性约束（最多 5 行 × 每行 1~5 键，非空 `id`/`label`）。
    pub fn validate(&self) -> Result<(), ValidationError> {
        let has_template = self.id.as_deref().is_some_and(|s| !s.trim().is_empty());
        let Some(inline) = &self.content else {
            if !has_template {
                return Err(ValidationError::EmptyKeyboard);
            }
            return Ok(());
        };

        if inline.rows.len() > Self::MAX_ROWS {
            return Err(ValidationError::TooManyKeyboardRows {
                actual: inline.rows.len(),
                max: Self::MAX_ROWS,
            });
        }

        for (row_index, row) in inline.rows.iter().enumerate() {
            if row.buttons.is_empty() {
                return Err(ValidationError::EmptyKeyboardRow { row_index });
            }
            if row.buttons.len() > Self::MAX_BUTTONS_PER_ROW {
                return Err(ValidationError::TooManyButtonsInRow {
                    row_index,
                    actual: row.buttons.len(),
                    max: Self::MAX_BUTTONS_PER_ROW,
                });
            }
            for (col_index, btn) in row.buttons.iter().enumerate() {
                if btn.id.trim().is_empty() {
                    return Err(ValidationError::EmptyButtonField {
                        row_index,
                        col_index,
                        field: "id",
                    });
                }
                if btn.render_data.label.trim().is_empty() {
                    return Err(ValidationError::EmptyButtonField {
                        row_index,
                        col_index,
                        field: "label",
                    });
                }
            }
        }
        Ok(())
    }
}

/// 发信时引用已上传富媒体的凭证对象。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaRef {
    pub file_info: String,
}

/// 群聊 / C2C OpenAPI v2 发信请求体。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SendMessageRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    pub msg_type: MsgType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown: Option<MarkdownPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyboard: Option<KeyboardPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ark: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embed: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_reference: Option<MessageReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_id: Option<String>,
    /// 针对同一 `msg_id` 连续被动回复时需递增的去重序号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_seq: Option<u32>,
}

impl SendMessageRequest {
    /// 构造纯文本消息请求。
    #[must_use]
    pub fn text(content: impl Into<String>) -> Self {
        Self {
            content: Some(content.into()),
            msg_type: MsgType::Text,
            markdown: None,
            keyboard: None,
            media: None,
            ark: None,
            embed: None,
            message_reference: None,
            event_id: None,
            msg_id: None,
            msg_seq: None,
        }
    }

    /// 构造 Markdown（可选附带 Keyboard）消息请求。
    #[must_use]
    pub fn markdown(markdown: MarkdownPayload, keyboard: Option<KeyboardPayload>) -> Self {
        Self {
            content: None,
            msg_type: MsgType::Markdown,
            markdown: Some(markdown),
            keyboard,
            media: None,
            ark: None,
            embed: None,
            message_reference: None,
            event_id: None,
            msg_id: None,
            msg_seq: None,
        }
    }

    /// 构造富媒体消息请求（纯图/纯富媒体默认省略 `content`，避免 QQ 客户端包裹外层气泡）。
    #[must_use]
    pub fn media(file_info: impl Into<String>) -> Self {
        Self {
            content: None,
            msg_type: MsgType::Media,
            markdown: None,
            keyboard: None,
            media: Some(MediaRef {
                file_info: file_info.into(),
            }),
            ark: None,
            embed: None,
            message_reference: None,
            event_id: None,
            msg_id: None,
            msg_seq: None,
        }
    }

    /// 绑定被动回复的 `msg_id` 与递增 `msg_seq`。
    #[must_use]
    pub fn reply_to(mut self, msg_id: impl Into<String>, msg_seq: u32) -> Self {
        self.msg_id = Some(msg_id.into());
        self.msg_seq = Some(msg_seq);
        self
    }

    /// 绑定被动事件 `event_id`（如入群/加好友/互动事件）。
    #[must_use]
    pub fn for_event(mut self, event_id: impl Into<String>, msg_seq: u32) -> Self {
        self.event_id = Some(event_id.into());
        self.msg_seq = Some(msg_seq);
        self
    }
}

/// 频道子频道与频道私信（DMS）发信请求体。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SendChannelMessageRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embed: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ark: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_reference: Option<MessageReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown: Option<MarkdownPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyboard: Option<KeyboardPayload>,
}

/// 发信接口统一响应。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendMessageResponse {
    #[serde(default)]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_flexible_string")]
    pub timestamp: String,
}

/// `GET /users/@me` 返回的当前 Bot 身份信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BotUser {
    pub id: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub union_openid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub union_user_account: Option<String>,
}
