//! QQ 官方全场景事件枚举 `QqEvent` 与按 Cargo feature 拆分的子模块。

#[cfg(feature = "c2c")]
pub mod c2c;
pub mod common;
#[cfg(feature = "group")]
pub mod group;
#[cfg(feature = "guild")]
pub mod guild;
#[cfg(feature = "interaction")]
pub mod interaction;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[cfg(feature = "c2c")]
pub use c2c::{C2cAuthor, C2cLifecycleEvent, C2cMessageEvent};
pub use common::{Attachment, MessageReference, MessageScene};
#[cfg(feature = "group")]
pub use group::{
    ArkData, GroupAuthor, GroupJoinRequestEvent, GroupLifecycleEvent, GroupMemberEvent,
    GroupMentionUser, GroupMessageEvent, MsgElement,
};
#[cfg(feature = "guild")]
pub use guild::{
    ChannelEvent, ForumPostEvent, ForumReplyEvent, ForumThreadEvent, GuildEvent, GuildMember,
    GuildMemberEvent, GuildMessageEvent, GuildUser, MessageReactionEvent, ReactionEmoji,
    ReactionTarget,
};
#[cfg(feature = "interaction")]
pub use interaction::{InteractionData, InteractionEvent, InteractionResolved};

use crate::message::MessageTarget;

/// QQ 官方全场景事件枚举。
///
/// 使用自定义 `{"t": "<EVENT_TYPE>", "d": <payload>}` JSON 表示，与 QQ Webhook 术语保持一致，
/// 同时确保旧版 SDK 或裁剪 feature 后收到未知事件时自动落入 [`QqEvent::Unknown`] 而不会反序列化失败。
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum QqEvent {
    // ---- 群聊 ----
    #[cfg(feature = "group")]
    GroupAtMessageCreate(GroupMessageEvent),
    #[cfg(feature = "group")]
    GroupMessageCreate(GroupMessageEvent),
    #[cfg(feature = "group")]
    GroupAddRobot(GroupLifecycleEvent),
    #[cfg(feature = "group")]
    GroupDelRobot(GroupLifecycleEvent),
    #[cfg(feature = "group")]
    GroupMsgReject(GroupLifecycleEvent),
    #[cfg(feature = "group")]
    GroupMsgReceive(GroupLifecycleEvent),
    #[cfg(feature = "group")]
    GroupJoinRequest(GroupJoinRequestEvent),
    #[cfg(feature = "group")]
    GroupMemberAdd(GroupMemberEvent),
    #[cfg(feature = "group")]
    GroupMemberQuit(GroupMemberEvent),

    // ---- 单聊 C2C ----
    #[cfg(feature = "c2c")]
    C2cMessageCreate(C2cMessageEvent),
    #[cfg(feature = "c2c")]
    FriendAdd(C2cLifecycleEvent),
    #[cfg(feature = "c2c")]
    FriendDel(C2cLifecycleEvent),
    #[cfg(feature = "c2c")]
    C2cMsgReject(C2cLifecycleEvent),
    #[cfg(feature = "c2c")]
    C2cMsgReceive(C2cLifecycleEvent),

    // ---- 互动回调 ----
    #[cfg(feature = "interaction")]
    InteractionCreate(InteractionEvent),

    // ---- 频道（公域 / 私域 / 私信 / 成员 / 表态 / 论坛）----
    #[cfg(feature = "guild")]
    AtMessageCreate(GuildMessageEvent),
    #[cfg(feature = "guild")]
    MessageCreate(GuildMessageEvent),
    #[cfg(feature = "guild")]
    DirectMessageCreate(GuildMessageEvent),
    #[cfg(feature = "guild")]
    GuildCreate(GuildEvent),
    #[cfg(feature = "guild")]
    GuildUpdate(GuildEvent),
    #[cfg(feature = "guild")]
    GuildDelete(GuildEvent),
    #[cfg(feature = "guild")]
    ChannelCreate(ChannelEvent),
    #[cfg(feature = "guild")]
    ChannelUpdate(ChannelEvent),
    #[cfg(feature = "guild")]
    ChannelDelete(ChannelEvent),
    #[cfg(feature = "guild")]
    GuildMemberAdd(GuildMemberEvent),
    #[cfg(feature = "guild")]
    GuildMemberUpdate(GuildMemberEvent),
    #[cfg(feature = "guild")]
    GuildMemberRemove(GuildMemberEvent),
    #[cfg(feature = "guild")]
    MessageReactionAdd(MessageReactionEvent),
    #[cfg(feature = "guild")]
    MessageReactionRemove(MessageReactionEvent),
    #[cfg(feature = "guild")]
    ForumThreadCreate(ForumThreadEvent),
    #[cfg(feature = "guild")]
    ForumThreadUpdate(ForumThreadEvent),
    #[cfg(feature = "guild")]
    ForumThreadDelete(ForumThreadEvent),
    #[cfg(feature = "guild")]
    ForumPostCreate(ForumPostEvent),
    #[cfg(feature = "guild")]
    ForumPostDelete(ForumPostEvent),
    #[cfg(feature = "guild")]
    ForumReplyCreate(ForumReplyEvent),
    #[cfg(feature = "guild")]
    ForumReplyDelete(ForumReplyEvent),

    /// 未识别或被 feature 裁剪的兜底事件。
    Unknown {
        event_type: String,
        raw: serde_json::Value,
    },
}

impl QqEvent {
    /// 返回 QQ 官方事件类型名（例如 `"GROUP_AT_MESSAGE_CREATE"`）。
    #[must_use]
    pub fn event_type_name(&self) -> &str {
        match self {
            #[cfg(feature = "group")]
            Self::GroupAtMessageCreate(_) => "GROUP_AT_MESSAGE_CREATE",
            #[cfg(feature = "group")]
            Self::GroupMessageCreate(_) => "GROUP_MESSAGE_CREATE",
            #[cfg(feature = "group")]
            Self::GroupAddRobot(_) => "GROUP_ADD_ROBOT",
            #[cfg(feature = "group")]
            Self::GroupDelRobot(_) => "GROUP_DEL_ROBOT",
            #[cfg(feature = "group")]
            Self::GroupMsgReject(_) => "GROUP_MSG_REJECT",
            #[cfg(feature = "group")]
            Self::GroupMsgReceive(_) => "GROUP_MSG_RECEIVE",
            #[cfg(feature = "group")]
            Self::GroupJoinRequest(_) => "GROUP_JOIN_REQUEST",
            #[cfg(feature = "group")]
            Self::GroupMemberAdd(_) => "GROUP_MEMBER_ADD",
            #[cfg(feature = "group")]
            Self::GroupMemberQuit(_) => "GROUP_MEMBER_QUIT",

            #[cfg(feature = "c2c")]
            Self::C2cMessageCreate(_) => "C2C_MESSAGE_CREATE",
            #[cfg(feature = "c2c")]
            Self::FriendAdd(_) => "FRIEND_ADD",
            #[cfg(feature = "c2c")]
            Self::FriendDel(_) => "FRIEND_DEL",
            #[cfg(feature = "c2c")]
            Self::C2cMsgReject(_) => "C2C_MSG_REJECT",
            #[cfg(feature = "c2c")]
            Self::C2cMsgReceive(_) => "C2C_MSG_RECEIVE",

            #[cfg(feature = "interaction")]
            Self::InteractionCreate(_) => "INTERACTION_CREATE",

            #[cfg(feature = "guild")]
            Self::AtMessageCreate(_) => "AT_MESSAGE_CREATE",
            #[cfg(feature = "guild")]
            Self::MessageCreate(_) => "MESSAGE_CREATE",
            #[cfg(feature = "guild")]
            Self::DirectMessageCreate(_) => "DIRECT_MESSAGE_CREATE",
            #[cfg(feature = "guild")]
            Self::GuildCreate(_) => "GUILD_CREATE",
            #[cfg(feature = "guild")]
            Self::GuildUpdate(_) => "GUILD_UPDATE",
            #[cfg(feature = "guild")]
            Self::GuildDelete(_) => "GUILD_DELETE",
            #[cfg(feature = "guild")]
            Self::ChannelCreate(_) => "CHANNEL_CREATE",
            #[cfg(feature = "guild")]
            Self::ChannelUpdate(_) => "CHANNEL_UPDATE",
            #[cfg(feature = "guild")]
            Self::ChannelDelete(_) => "CHANNEL_DELETE",
            #[cfg(feature = "guild")]
            Self::GuildMemberAdd(_) => "GUILD_MEMBER_ADD",
            #[cfg(feature = "guild")]
            Self::GuildMemberUpdate(_) => "GUILD_MEMBER_UPDATE",
            #[cfg(feature = "guild")]
            Self::GuildMemberRemove(_) => "GUILD_MEMBER_REMOVE",
            #[cfg(feature = "guild")]
            Self::MessageReactionAdd(_) => "MESSAGE_REACTION_ADD",
            #[cfg(feature = "guild")]
            Self::MessageReactionRemove(_) => "MESSAGE_REACTION_REMOVE",
            #[cfg(feature = "guild")]
            Self::ForumThreadCreate(_) => "FORUM_THREAD_CREATE",
            #[cfg(feature = "guild")]
            Self::ForumThreadUpdate(_) => "FORUM_THREAD_UPDATE",
            #[cfg(feature = "guild")]
            Self::ForumThreadDelete(_) => "FORUM_THREAD_DELETE",
            #[cfg(feature = "guild")]
            Self::ForumPostCreate(_) => "FORUM_POST_CREATE",
            #[cfg(feature = "guild")]
            Self::ForumPostDelete(_) => "FORUM_POST_DELETE",
            #[cfg(feature = "guild")]
            Self::ForumReplyCreate(_) => "FORUM_REPLY_CREATE",
            #[cfg(feature = "guild")]
            Self::ForumReplyDelete(_) => "FORUM_REPLY_DELETE",

            Self::Unknown { event_type, .. } => event_type.as_str(),
        }
    }

    /// 严格按事件类型名反序列化；未识别类型返回 `Ok(QqEvent::Unknown { .. })`。
    pub fn try_from_dispatch(
        event_type: &str,
        raw: serde_json::Value,
    ) -> Result<Self, serde_json::Error> {
        let ev = match event_type {
            #[cfg(feature = "group")]
            "GROUP_AT_MESSAGE_CREATE" => Self::GroupAtMessageCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "group")]
            "GROUP_MESSAGE_CREATE" => Self::GroupMessageCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "group")]
            "GROUP_ADD_ROBOT" => Self::GroupAddRobot(serde_json::from_value(raw)?),
            #[cfg(feature = "group")]
            "GROUP_DEL_ROBOT" => Self::GroupDelRobot(serde_json::from_value(raw)?),
            #[cfg(feature = "group")]
            "GROUP_MSG_REJECT" => Self::GroupMsgReject(serde_json::from_value(raw)?),
            #[cfg(feature = "group")]
            "GROUP_MSG_RECEIVE" => Self::GroupMsgReceive(serde_json::from_value(raw)?),
            #[cfg(feature = "group")]
            "GROUP_JOIN_REQUEST" => Self::GroupJoinRequest(serde_json::from_value(raw)?),
            #[cfg(feature = "group")]
            "GROUP_MEMBER_ADD" => Self::GroupMemberAdd(serde_json::from_value(raw)?),
            #[cfg(feature = "group")]
            "GROUP_MEMBER_QUIT" | "GROUP_MEMBER_REMOVE" => {
                Self::GroupMemberQuit(serde_json::from_value(raw)?)
            }

            #[cfg(feature = "c2c")]
            "C2C_MESSAGE_CREATE" => Self::C2cMessageCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "c2c")]
            "FRIEND_ADD" => Self::FriendAdd(serde_json::from_value(raw)?),
            #[cfg(feature = "c2c")]
            "FRIEND_DEL" => Self::FriendDel(serde_json::from_value(raw)?),
            #[cfg(feature = "c2c")]
            "C2C_MSG_REJECT" => Self::C2cMsgReject(serde_json::from_value(raw)?),
            #[cfg(feature = "c2c")]
            "C2C_MSG_RECEIVE" => Self::C2cMsgReceive(serde_json::from_value(raw)?),

            #[cfg(feature = "interaction")]
            "INTERACTION_CREATE" => Self::InteractionCreate(serde_json::from_value(raw)?),

            #[cfg(feature = "guild")]
            "AT_MESSAGE_CREATE" => Self::AtMessageCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "MESSAGE_CREATE" => Self::MessageCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "DIRECT_MESSAGE_CREATE" => Self::DirectMessageCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "GUILD_CREATE" => Self::GuildCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "GUILD_UPDATE" => Self::GuildUpdate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "GUILD_DELETE" => Self::GuildDelete(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "CHANNEL_CREATE" => Self::ChannelCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "CHANNEL_UPDATE" => Self::ChannelUpdate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "CHANNEL_DELETE" => Self::ChannelDelete(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "GUILD_MEMBER_ADD" => Self::GuildMemberAdd(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "GUILD_MEMBER_UPDATE" => Self::GuildMemberUpdate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "GUILD_MEMBER_REMOVE" => Self::GuildMemberRemove(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "MESSAGE_REACTION_ADD" => Self::MessageReactionAdd(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "MESSAGE_REACTION_REMOVE" => Self::MessageReactionRemove(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "FORUM_THREAD_CREATE" => Self::ForumThreadCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "FORUM_THREAD_UPDATE" => Self::ForumThreadUpdate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "FORUM_THREAD_DELETE" => Self::ForumThreadDelete(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "FORUM_POST_CREATE" => Self::ForumPostCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "FORUM_POST_DELETE" => Self::ForumPostDelete(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "FORUM_REPLY_CREATE" => Self::ForumReplyCreate(serde_json::from_value(raw)?),
            #[cfg(feature = "guild")]
            "FORUM_REPLY_DELETE" => Self::ForumReplyDelete(serde_json::from_value(raw)?),

            _ => Self::Unknown {
                event_type: event_type.to_owned(),
                raw,
            },
        };
        Ok(ev)
    }

    /// 永不失败的事件解析入口：结构不兼容时保留原始 `raw` 降级为 [`QqEvent::Unknown`]。
    #[must_use]
    pub fn from_dispatch(event_type: &str, raw: serde_json::Value) -> Self {
        Self::try_from_dispatch(event_type, raw.clone()).unwrap_or_else(|_| Self::Unknown {
            event_type: event_type.to_owned(),
            raw,
        })
    }

    /// 提取事件对应的统一回信目标。
    #[must_use]
    pub fn source_target(&self) -> Option<MessageTarget> {
        match self {
            #[cfg(feature = "group")]
            Self::GroupAtMessageCreate(ev) | Self::GroupMessageCreate(ev) => {
                non_empty(&ev.group_openid).map(MessageTarget::group)
            }
            #[cfg(feature = "group")]
            Self::GroupAddRobot(ev)
            | Self::GroupDelRobot(ev)
            | Self::GroupMsgReject(ev)
            | Self::GroupMsgReceive(ev) => non_empty(&ev.group_openid).map(MessageTarget::group),
            #[cfg(feature = "group")]
            Self::GroupJoinRequest(ev) => non_empty(&ev.group_openid).map(MessageTarget::group),
            #[cfg(feature = "group")]
            Self::GroupMemberAdd(ev) | Self::GroupMemberQuit(ev) => {
                non_empty(&ev.group_openid).map(MessageTarget::group)
            }

            #[cfg(feature = "c2c")]
            Self::C2cMessageCreate(ev) => ev
                .author
                .primary_openid()
                .filter(|s| !s.is_empty())
                .map(MessageTarget::c2c),
            #[cfg(feature = "c2c")]
            Self::FriendAdd(ev)
            | Self::FriendDel(ev)
            | Self::C2cMsgReject(ev)
            | Self::C2cMsgReceive(ev) => non_empty(&ev.openid).map(MessageTarget::c2c),

            #[cfg(feature = "interaction")]
            Self::InteractionCreate(ev) => ev.source_target(),

            #[cfg(feature = "guild")]
            Self::AtMessageCreate(ev) | Self::MessageCreate(ev) => {
                non_empty(&ev.channel_id).map(MessageTarget::channel)
            }
            #[cfg(feature = "guild")]
            Self::DirectMessageCreate(ev) => {
                non_empty(&ev.guild_id).map(MessageTarget::direct_message)
            }
            #[cfg(feature = "guild")]
            Self::ChannelCreate(ev) | Self::ChannelUpdate(ev) | Self::ChannelDelete(ev) => {
                non_empty(&ev.id).map(MessageTarget::channel)
            }
            #[cfg(feature = "guild")]
            Self::MessageReactionAdd(ev) | Self::MessageReactionRemove(ev) => {
                non_empty(&ev.channel_id).map(MessageTarget::channel)
            }
            #[cfg(feature = "guild")]
            Self::ForumThreadCreate(ev)
            | Self::ForumThreadUpdate(ev)
            | Self::ForumThreadDelete(ev) => non_empty(&ev.channel_id).map(MessageTarget::channel),
            #[cfg(feature = "guild")]
            Self::ForumPostCreate(ev) | Self::ForumPostDelete(ev) => {
                non_empty(&ev.channel_id).map(MessageTarget::channel)
            }
            #[cfg(feature = "guild")]
            Self::ForumReplyCreate(ev) | Self::ForumReplyDelete(ev) => {
                non_empty(&ev.channel_id).map(MessageTarget::channel)
            }
            #[cfg(feature = "guild")]
            Self::GuildCreate(_)
            | Self::GuildUpdate(_)
            | Self::GuildDelete(_)
            | Self::GuildMemberAdd(_)
            | Self::GuildMemberUpdate(_)
            | Self::GuildMemberRemove(_) => None,

            Self::Unknown { .. } => None,
        }
    }

    /// 提取事件触发者的 openid / user_id。
    #[must_use]
    pub fn actor_openid(&self) -> Option<&str> {
        match self {
            #[cfg(feature = "group")]
            Self::GroupAtMessageCreate(ev) | Self::GroupMessageCreate(ev) => {
                ev.author.primary_openid().filter(|s| !s.is_empty())
            }
            #[cfg(feature = "group")]
            Self::GroupAddRobot(ev)
            | Self::GroupDelRobot(ev)
            | Self::GroupMsgReject(ev)
            | Self::GroupMsgReceive(ev) => ev.op_member_openid.as_deref().filter(|s| !s.is_empty()),
            #[cfg(feature = "group")]
            Self::GroupJoinRequest(ev) => ev.user_openid.as_deref().filter(|s| !s.is_empty()),
            #[cfg(feature = "group")]
            Self::GroupMemberAdd(ev) | Self::GroupMemberQuit(ev) => non_empty(&ev.member_openid),

            #[cfg(feature = "c2c")]
            Self::C2cMessageCreate(ev) => ev.author.primary_openid().filter(|s| !s.is_empty()),
            #[cfg(feature = "c2c")]
            Self::FriendAdd(ev)
            | Self::FriendDel(ev)
            | Self::C2cMsgReject(ev)
            | Self::C2cMsgReceive(ev) => non_empty(&ev.openid),

            #[cfg(feature = "interaction")]
            Self::InteractionCreate(ev) => ev.actor_openid().filter(|s| !s.is_empty()),

            #[cfg(feature = "guild")]
            Self::AtMessageCreate(ev) | Self::MessageCreate(ev) | Self::DirectMessageCreate(ev) => {
                ev.author
                    .union_openid
                    .as_deref()
                    .or(non_empty(&ev.author.id))
            }
            #[cfg(feature = "guild")]
            Self::GuildCreate(ev) | Self::GuildUpdate(ev) | Self::GuildDelete(ev) => {
                ev.op_user_id.as_deref().filter(|s| !s.is_empty())
            }
            #[cfg(feature = "guild")]
            Self::ChannelCreate(ev) | Self::ChannelUpdate(ev) | Self::ChannelDelete(ev) => {
                ev.op_user_id.as_deref().filter(|s| !s.is_empty())
            }
            #[cfg(feature = "guild")]
            Self::GuildMemberAdd(ev)
            | Self::GuildMemberUpdate(ev)
            | Self::GuildMemberRemove(ev) => ev
                .user
                .as_ref()
                .and_then(|u| non_empty(&u.id))
                .or(ev.op_user_id.as_deref()),
            #[cfg(feature = "guild")]
            Self::MessageReactionAdd(ev) | Self::MessageReactionRemove(ev) => {
                non_empty(&ev.user_id)
            }
            #[cfg(feature = "guild")]
            Self::ForumThreadCreate(ev)
            | Self::ForumThreadUpdate(ev)
            | Self::ForumThreadDelete(ev) => non_empty(&ev.author_id),
            #[cfg(feature = "guild")]
            Self::ForumPostCreate(ev) | Self::ForumPostDelete(ev) => non_empty(&ev.author_id),
            #[cfg(feature = "guild")]
            Self::ForumReplyCreate(ev) | Self::ForumReplyDelete(ev) => non_empty(&ev.author_id),

            Self::Unknown { .. } => None,
        }
    }

    /// 若为消息类事件，返回其 `msg_id`。
    #[must_use]
    pub fn msg_id(&self) -> Option<&str> {
        match self {
            #[cfg(feature = "group")]
            Self::GroupAtMessageCreate(ev) | Self::GroupMessageCreate(ev) => non_empty(&ev.id),
            #[cfg(feature = "c2c")]
            Self::C2cMessageCreate(ev) => non_empty(&ev.id),
            #[cfg(feature = "guild")]
            Self::AtMessageCreate(ev) | Self::MessageCreate(ev) | Self::DirectMessageCreate(ev) => {
                non_empty(&ev.id)
            }
            #[cfg(feature = "interaction")]
            Self::InteractionCreate(ev) => ev
                .data
                .resolved
                .as_ref()
                .and_then(|r| r.message_id.as_deref()),
            _ => None,
        }
    }

    /// 若为互动回调事件，返回 `interaction_id`。
    #[must_use]
    pub fn interaction_id(&self) -> Option<&str> {
        match self {
            #[cfg(feature = "interaction")]
            Self::InteractionCreate(ev) => non_empty(&ev.id),
            _ => None,
        }
    }

    /// 若为消息类事件，返回原始文本内容 `content`。
    #[must_use]
    pub fn text_content(&self) -> Option<&str> {
        match self {
            #[cfg(feature = "group")]
            Self::GroupAtMessageCreate(ev) | Self::GroupMessageCreate(ev) => {
                Some(ev.content.as_str())
            }
            #[cfg(feature = "c2c")]
            Self::C2cMessageCreate(ev) => Some(ev.content.as_str()),
            #[cfg(feature = "guild")]
            Self::AtMessageCreate(ev) | Self::MessageCreate(ev) | Self::DirectMessageCreate(ev) => {
                Some(ev.content.as_str())
            }
            _ => None,
        }
    }
}

#[cfg(any(
    feature = "group",
    feature = "c2c",
    feature = "guild",
    feature = "interaction"
))]
fn non_empty(s: &str) -> Option<&str> {
    if s.is_empty() { None } else { Some(s) }
}

impl Serialize for QqEvent {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct WireEvent<'a, T: Serialize> {
            t: &'a str,
            d: &'a T,
        }

        let t = self.event_type_name();
        match self {
            #[cfg(feature = "group")]
            Self::GroupAtMessageCreate(d) | Self::GroupMessageCreate(d) => {
                WireEvent { t, d }.serialize(serializer)
            }
            #[cfg(feature = "group")]
            Self::GroupAddRobot(d)
            | Self::GroupDelRobot(d)
            | Self::GroupMsgReject(d)
            | Self::GroupMsgReceive(d) => WireEvent { t, d }.serialize(serializer),
            #[cfg(feature = "group")]
            Self::GroupJoinRequest(d) => WireEvent { t, d }.serialize(serializer),
            #[cfg(feature = "group")]
            Self::GroupMemberAdd(d) | Self::GroupMemberQuit(d) => {
                WireEvent { t, d }.serialize(serializer)
            }

            #[cfg(feature = "c2c")]
            Self::C2cMessageCreate(d) => WireEvent { t, d }.serialize(serializer),
            #[cfg(feature = "c2c")]
            Self::FriendAdd(d)
            | Self::FriendDel(d)
            | Self::C2cMsgReject(d)
            | Self::C2cMsgReceive(d) => WireEvent { t, d }.serialize(serializer),

            #[cfg(feature = "interaction")]
            Self::InteractionCreate(d) => WireEvent { t, d }.serialize(serializer),

            #[cfg(feature = "guild")]
            Self::AtMessageCreate(d) | Self::MessageCreate(d) | Self::DirectMessageCreate(d) => {
                WireEvent { t, d }.serialize(serializer)
            }
            #[cfg(feature = "guild")]
            Self::GuildCreate(d) | Self::GuildUpdate(d) | Self::GuildDelete(d) => {
                WireEvent { t, d }.serialize(serializer)
            }
            #[cfg(feature = "guild")]
            Self::ChannelCreate(d) | Self::ChannelUpdate(d) | Self::ChannelDelete(d) => {
                WireEvent { t, d }.serialize(serializer)
            }
            #[cfg(feature = "guild")]
            Self::GuildMemberAdd(d) | Self::GuildMemberUpdate(d) | Self::GuildMemberRemove(d) => {
                WireEvent { t, d }.serialize(serializer)
            }
            #[cfg(feature = "guild")]
            Self::MessageReactionAdd(d) | Self::MessageReactionRemove(d) => {
                WireEvent { t, d }.serialize(serializer)
            }
            #[cfg(feature = "guild")]
            Self::ForumThreadCreate(d)
            | Self::ForumThreadUpdate(d)
            | Self::ForumThreadDelete(d) => WireEvent { t, d }.serialize(serializer),
            #[cfg(feature = "guild")]
            Self::ForumPostCreate(d) | Self::ForumPostDelete(d) => {
                WireEvent { t, d }.serialize(serializer)
            }
            #[cfg(feature = "guild")]
            Self::ForumReplyCreate(d) | Self::ForumReplyDelete(d) => {
                WireEvent { t, d }.serialize(serializer)
            }

            Self::Unknown { raw, .. } => WireEvent { t, d: raw }.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for QqEvent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct WireEventOwned {
            t: String,
            #[serde(default)]
            d: serde_json::Value,
        }

        let wire = WireEventOwned::deserialize(deserializer)?;
        Ok(Self::from_dispatch(&wire.t, wire.d))
    }
}
