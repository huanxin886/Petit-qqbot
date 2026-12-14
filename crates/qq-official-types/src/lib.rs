//! QQ 官方 Bot OpenAPI v2 零框架强类型模型。
//!
//! 本 crate 严格禁止 `unsafe` 代码，且不依赖任何 HTTP/Web 框架（如 `kastron`、`axum`），
//! 供宿主、REST 客户端与 Rust Sidecar 插件共享。

#![forbid(unsafe_code)]

pub mod card;
pub mod error;
pub mod events;
pub mod media;
pub mod message;
pub mod moderation;
pub mod serde_helpers;
pub mod upload;
pub mod webhook;

pub use card::{
    CardBuilder, CardButton, CardField, CardImage, CardSpec, CardTone, DEFAULT_BODY_MAX_CHARS,
    EnterpriseWarning, RenderMode, TemplateParamMapping, TonePalette, escape_qq_markdown,
    qq_cmd_input_tag, truncate_chars,
};
pub use error::ValidationError;
pub use events::{
    ArkData, Attachment, GroupMemberEvent, GroupMentionUser, MessageReference, MessageScene,
    MsgElement, QqEvent,
};
pub use media::{FileType, UploadMediaRequest, UploadMediaResponse};
pub use message::{
    ActionType, BotUser, Button, ButtonAction, ButtonPermission, ButtonRenderData, ButtonRow,
    ButtonStyle, InlineKeyboard, KeyboardPayload, MarkdownParam, MarkdownPayload, MediaRef,
    MessageTarget, MsgType, SendChannelMessageRequest, SendMessageRequest, SendMessageResponse,
};
#[cfg(feature = "moderation")]
pub use moderation::{
    BatchRemoveGroupMembersRequest, BatchRemoveGroupMembersResponse, GroupJoinApprovalRequest,
    GroupRestrictChatSetting, GroupRestrictGlobalRule, GroupRestrictMemberState,
    JoinRequestDecision, MuteGroupAllRequest, MuteGroupMemberRequest, MuteRequest,
    RestrictChatMemberMutation, RestrictChatMemberOp, RestrictChatSettingRequest,
};
#[cfg(any(feature = "interaction", feature = "moderation"))]
pub use moderation::{InteractionAckCode, InteractionAckRequest};
pub use upload::{
    MD5_10M_PREFIX_BYTES, UploadCompleteRequest, UploadConfig, UploadPart, UploadPartFinishRequest,
    UploadPrepareRequest, UploadPrepareResponse,
};
pub use webhook::{
    CallbackVerifyPayload, CallbackVerifyResponse, HttpCallbackAck, WebhookOpcode, WebhookPayload,
};
