//! QQ 官方 Bot REST OpenAPI v2 异步客户端。
//!
//! 实测协议细节：
//! - 每次请求同时附带 `Authorization: QQBot <access_token>` 与 `X-Union-Appid: <app_id>`。
//! - HTTP `200` / `202` / `204` 均视为成功状态码（`204` 无响应体正常返回）。
//! - 大小写不敏感提取 `X-Tps-trace-Id` 写入 [`QqApiError`]。
//! - 群聊与 C2C 发送 `msg_type = 7`（富媒体）且未提供文字说明时，省略 `content` 字段以纯图直出（避免 QQ 客户端渲染多余空白气泡）。

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use qq_official_types::events::guild::{ChannelEvent, GuildEvent};
use qq_official_types::{
    BotUser, FileType, GroupJoinApprovalRequest, InteractionAckCode, InteractionAckRequest,
    MsgType, MuteGroupAllRequest, MuteGroupMemberRequest, MuteRequest, SendChannelMessageRequest,
    SendMessageRequest, SendMessageResponse, UploadMediaRequest, UploadMediaResponse,
};
use reqwest::{Client, Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

mod chunked_upload;

use crate::error::QqApiError;
use crate::token::{
    DEFAULT_REFRESH_MARGIN_SECS, DEFAULT_TOKEN_URL, TokenManager, TokenManagerConfig, TokenStatus,
    extract_trace_id,
};

/// 正式环境 OpenAPI 根地址。
pub const PRODUCTION_API_BASE: &str = "https://api.sgroup.qq.com";
/// 沙箱环境 OpenAPI 根地址。
pub const SANDBOX_API_BASE: &str = "https://sandbox.api.sgroup.qq.com";
/// 每次 REST 调用附带的机器人 AppID 头。
pub const HEADER_UNION_APPID: &str = "X-Union-Appid";
/// 腾讯链路追踪响应头（`HeaderMap::get` 大小写不敏感）。
pub const HEADER_TRACE_ID: &str = "x-tps-trace-id";

/// OpenAPI 目标环境。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QqEnvironment {
    Production,
    Sandbox,
    Custom(String),
}

impl QqEnvironment {
    #[must_use]
    pub fn base_url(&self) -> &str {
        match self {
            Self::Production => PRODUCTION_API_BASE,
            Self::Sandbox => SANDBOX_API_BASE,
            Self::Custom(url) => url.as_str(),
        }
    }
}

/// 群管扩展接口路径模板配置。
///
/// QQ 官方群聊禁言与入群审批接口属于白名单/灰度扩展能力，不同应用阶段或网关版本路径可能调整，
/// 因此支持通过配置覆盖默认路径模板。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModerationEndpoints {
    /// 群成员禁言路径模板，支持 `{group_openid}` 与 `{member_openid}` 占位符。
    pub mute_group_member_path: String,
    /// 群全员禁言路径模板，支持 `{group_openid}` 占位符。
    pub mute_group_all_path: String,
    /// 入群审批路径模板，支持 `{group_openid}` 与 `{request_id}` 占位符。
    pub handle_join_request_path: String,
    /// QQ 官方 API v2 群禁言查询与设置路径模板（GET/POST），支持 `{group_openid}` 占位符。
    pub restrict_chat_setting_path: String,
    /// QQ 官方 API v2 群成员批量移除路径模板（POST），支持 `{group_openid}` 占位符。
    pub batch_remove_members_path: String,
}

impl Default for ModerationEndpoints {
    fn default() -> Self {
        Self {
            mute_group_member_path: "/v2/groups/{group_openid}/members/{member_openid}/mute"
                .to_owned(),
            mute_group_all_path: "/v2/groups/{group_openid}/mute".to_owned(),
            handle_join_request_path: "/v2/groups/{group_openid}/join_requests/{request_id}"
                .to_owned(),
            restrict_chat_setting_path: "/v2/groups/{group_openid}/restrict_chat_setting"
                .to_owned(),
            batch_remove_members_path: "/v2/groups/{group_openid}/batch_remove_members".to_owned(),
        }
    }
}

/// [`QqClient`] 配置项（`Debug` 脱敏 `client_secret`）。
#[derive(Clone)]
pub struct QqClientConfig {
    pub app_id: String,
    pub client_secret: Zeroizing<String>,
    pub environment: QqEnvironment,
    pub token_url: String,
    pub refresh_margin: Duration,
    pub timeout: Duration,
    pub moderation_endpoints: ModerationEndpoints,
}

impl QqClientConfig {
    #[must_use]
    pub fn production(app_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self::with_env(app_id, client_secret, QqEnvironment::Production)
    }

    #[must_use]
    pub fn sandbox(app_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self::with_env(app_id, client_secret, QqEnvironment::Sandbox)
    }

    #[must_use]
    pub fn custom(
        app_id: impl Into<String>,
        client_secret: impl Into<String>,
        api_base_url: impl Into<String>,
    ) -> Self {
        Self::with_env(
            app_id,
            client_secret,
            QqEnvironment::Custom(api_base_url.into()),
        )
    }

    fn with_env(
        app_id: impl Into<String>,
        client_secret: impl Into<String>,
        environment: QqEnvironment,
    ) -> Self {
        Self {
            app_id: app_id.into(),
            client_secret: Zeroizing::new(client_secret.into()),
            environment,
            token_url: DEFAULT_TOKEN_URL.to_owned(),
            refresh_margin: Duration::from_secs(DEFAULT_REFRESH_MARGIN_SECS),
            timeout: Duration::from_secs(15),
            moderation_endpoints: ModerationEndpoints::default(),
        }
    }

    #[must_use]
    pub fn token_url(mut self, url: impl Into<String>) -> Self {
        self.token_url = url.into();
        self
    }

    #[must_use]
    pub const fn refresh_margin(mut self, margin: Duration) -> Self {
        self.refresh_margin = margin;
        self
    }

    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub fn moderation_endpoints(mut self, endpoints: ModerationEndpoints) -> Self {
        self.moderation_endpoints = endpoints;
        self
    }
}

impl fmt::Debug for QqClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QqClientConfig")
            .field("app_id", &self.app_id)
            .field("client_secret", &"[REDACTED]")
            .field("environment", &self.environment)
            .field("token_url", &self.token_url)
            .field("refresh_margin", &self.refresh_margin)
            .field("timeout", &self.timeout)
            .field("moderation_endpoints", &self.moderation_endpoints)
            .finish()
    }
}

/// `last_api_rtt_ms` 哨兵值：表示尚未收到任何上游 HTTP 响应（用以区分真实 `0 ms` 与无数据）。
const NO_RTT_SENTINEL: u64 = u64::MAX;

/// 异步 QQ OpenAPI v2 REST 客户端（可廉价 `Clone` 跨任务共享）。
#[derive(Clone)]
pub struct QqClient {
    http: Client,
    base_url: String,
    token_manager: TokenManager,
    moderation_endpoints: ModerationEndpoints,
    last_api_rtt_ms: Arc<AtomicU64>,
}

impl QqClient {
    /// 根据配置构建新的 REST 客户端与内部 [`TokenManager`]。
    pub fn new(config: QqClientConfig) -> Result<Self, QqApiError> {
        let http = Client::builder().timeout(config.timeout).build()?;
        Self::with_http_client(http, config)
    }

    /// 使用调用方自定义的 `reqwest::Client` 构建（便于复用连接池或配置代理）。
    pub fn with_http_client(http: Client, config: QqClientConfig) -> Result<Self, QqApiError> {
        let base_url = config
            .environment
            .base_url()
            .trim()
            .trim_end_matches('/')
            .to_owned();
        if base_url.is_empty() {
            return Err(QqApiError::InvalidConfig(
                "api_base_url must not be empty".to_owned(),
            ));
        }

        let token_cfg = TokenManagerConfig {
            app_id: config.app_id,
            client_secret: config.client_secret,
            token_url: config.token_url,
            refresh_margin: config.refresh_margin,
        };
        let token_manager = TokenManager::new(http.clone(), token_cfg)?;

        Ok(Self {
            http,
            base_url,
            token_manager,
            moderation_endpoints: config.moderation_endpoints,
            last_api_rtt_ms: Arc::new(AtomicU64::new(NO_RTT_SENTINEL)),
        })
    }

    /// 返回关联的 `app_id`。
    #[must_use]
    pub fn app_id(&self) -> &str {
        self.token_manager.app_id()
    }

    /// 返回规范化后的 API 根地址（无尾斜杠）。
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// 返回底层 [`TokenManager`] 引用。
    #[must_use]
    pub fn token_manager(&self) -> &TokenManager {
        &self.token_manager
    }

    /// 返回最近一次收到 QQ OpenAPI HTTP 响应的往返延迟（毫秒）；尚无记录时返回 `None`。
    #[must_use]
    pub fn last_api_rtt_ms(&self) -> Option<u64> {
        let raw = self.last_api_rtt_ms.load(Ordering::Relaxed);
        (raw != NO_RTT_SENTINEL).then_some(raw)
    }

    /// 只读查询当前 `AccessToken` 缓存状态（绝不暴露明文令牌）。
    #[must_use]
    pub fn token_status(&self) -> TokenStatus {
        self.token_manager.status()
    }

    /// `GET /users/@me`：查询当前机器人身份信息。
    pub async fn get_me(&self) -> Result<BotUser, QqApiError> {
        self.request_json(Method::GET, "/users/@me", Option::<&()>::None)
            .await
    }

    // ---- 群聊 ----

    /// `POST /v2/groups/{group_openid}/messages`：发送群聊消息。
    pub async fn send_group_message(
        &self,
        group_openid: &str,
        req: &SendMessageRequest,
    ) -> Result<SendMessageResponse, QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        let normalized = normalize_v2_message(req)?;
        let path = format!("/v2/groups/{group_openid}/messages");
        self.request_json(Method::POST, &path, Some(&normalized))
            .await
    }

    /// `POST /v2/groups/{group_openid}/files`：上传群聊富媒体（`srv_send_msg` 默认为 `false`）。
    pub async fn upload_group_file(
        &self,
        group_openid: &str,
        req: &UploadMediaRequest,
    ) -> Result<UploadMediaResponse, QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        req.validate()?;
        let path = format!("/v2/groups/{group_openid}/files");
        self.request_json(Method::POST, &path, Some(req)).await
    }

    /// 便捷方法：将原始字节 Base64 编码后上传到群聊富媒体接口（`srv_send_msg = false`）。
    pub async fn upload_group_bytes(
        &self,
        group_openid: &str,
        file_type: FileType,
        bytes: &[u8],
    ) -> Result<UploadMediaResponse, QqApiError> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let req = UploadMediaRequest::from_base64(file_type, encoded);
        self.upload_group_file(group_openid, &req).await
    }

    /// `DELETE /v2/groups/{group_openid}/messages/{message_id}`：撤回群聊消息。
    pub async fn recall_group_message(
        &self,
        group_openid: &str,
        message_id: &str,
    ) -> Result<(), QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        validate_path_segment("message_id", message_id)?;
        let path = format!("/v2/groups/{group_openid}/messages/{message_id}");
        self.request_empty(Method::DELETE, &path, Option::<&()>::None)
            .await
    }

    // ---- 单聊 C2C ----

    /// `POST /v2/users/{openid}/messages`：发送单聊消息。
    pub async fn send_c2c_message(
        &self,
        openid: &str,
        req: &SendMessageRequest,
    ) -> Result<SendMessageResponse, QqApiError> {
        validate_path_segment("openid", openid)?;
        let normalized = normalize_v2_message(req)?;
        let path = format!("/v2/users/{openid}/messages");
        self.request_json(Method::POST, &path, Some(&normalized))
            .await
    }

    /// `POST /v2/users/{openid}/files`：上传单聊富媒体（`srv_send_msg` 默认为 `false`）。
    pub async fn upload_c2c_file(
        &self,
        openid: &str,
        req: &UploadMediaRequest,
    ) -> Result<UploadMediaResponse, QqApiError> {
        validate_path_segment("openid", openid)?;
        req.validate()?;
        let path = format!("/v2/users/{openid}/files");
        self.request_json(Method::POST, &path, Some(req)).await
    }

    /// 便捷方法：将原始字节 Base64 编码后上传到单聊富媒体接口（`srv_send_msg = false`）。
    pub async fn upload_c2c_bytes(
        &self,
        openid: &str,
        file_type: FileType,
        bytes: &[u8],
    ) -> Result<UploadMediaResponse, QqApiError> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        let req = UploadMediaRequest::from_base64(file_type, encoded);
        self.upload_c2c_file(openid, &req).await
    }

    /// `DELETE /v2/users/{openid}/messages/{message_id}`：撤回单聊消息。
    pub async fn recall_c2c_message(
        &self,
        openid: &str,
        message_id: &str,
    ) -> Result<(), QqApiError> {
        validate_path_segment("openid", openid)?;
        validate_path_segment("message_id", message_id)?;
        let path = format!("/v2/users/{openid}/messages/{message_id}");
        self.request_empty(Method::DELETE, &path, Option::<&()>::None)
            .await
    }

    // ---- 频道 / 频道私信 ----

    /// `POST /channels/{channel_id}/messages`：发送子频道消息。
    pub async fn send_channel_message(
        &self,
        channel_id: &str,
        req: &SendChannelMessageRequest,
    ) -> Result<SendMessageResponse, QqApiError> {
        validate_path_segment("channel_id", channel_id)?;
        if let Some(kb) = &req.keyboard {
            kb.validate()?;
        }
        let path = format!("/channels/{channel_id}/messages");
        self.request_json(Method::POST, &path, Some(req)).await
    }

    /// `DELETE /channels/{channel_id}/messages/{message_id}?hidetip={hide_tip}`：撤回子频道消息。
    pub async fn recall_channel_message(
        &self,
        channel_id: &str,
        message_id: &str,
        hide_tip: bool,
    ) -> Result<(), QqApiError> {
        validate_path_segment("channel_id", channel_id)?;
        validate_path_segment("message_id", message_id)?;
        let path = format!("/channels/{channel_id}/messages/{message_id}?hidetip={hide_tip}");
        self.request_empty(Method::DELETE, &path, Option::<&()>::None)
            .await
    }

    /// `POST /dms/{guild_id}/messages`：发送频道私信。
    pub async fn send_dms_message(
        &self,
        guild_id: &str,
        req: &SendChannelMessageRequest,
    ) -> Result<SendMessageResponse, QqApiError> {
        validate_path_segment("guild_id", guild_id)?;
        if let Some(kb) = &req.keyboard {
            kb.validate()?;
        }
        let path = format!("/dms/{guild_id}/messages");
        self.request_json(Method::POST, &path, Some(req)).await
    }

    /// `GET /guilds/{guild_id}`：查询频道详情。
    pub async fn get_guild(&self, guild_id: &str) -> Result<GuildEvent, QqApiError> {
        validate_path_segment("guild_id", guild_id)?;
        let path = format!("/guilds/{guild_id}");
        self.request_json(Method::GET, &path, Option::<&()>::None)
            .await
    }

    /// `GET /guilds/{guild_id}/channels`：获取频道下所有子频道列表。
    pub async fn list_channels(&self, guild_id: &str) -> Result<Vec<ChannelEvent>, QqApiError> {
        validate_path_segment("guild_id", guild_id)?;
        let path = format!("/guilds/{guild_id}/channels");
        self.request_json(Method::GET, &path, Option::<&()>::None)
            .await
    }

    /// `PATCH /guilds/{guild_id}/members/{user_id}/mute`：禁言指定频道成员。
    pub async fn mute_guild_member(
        &self,
        guild_id: &str,
        user_id: &str,
        req: &MuteRequest,
    ) -> Result<(), QqApiError> {
        validate_path_segment("guild_id", guild_id)?;
        validate_path_segment("user_id", user_id)?;
        let path = format!("/guilds/{guild_id}/members/{user_id}/mute");
        self.request_empty(Method::PATCH, &path, Some(req)).await
    }

    /// `PATCH /guilds/{guild_id}/mute`：频道全员禁言。
    pub async fn mute_guild_all(
        &self,
        guild_id: &str,
        req: &MuteRequest,
    ) -> Result<(), QqApiError> {
        validate_path_segment("guild_id", guild_id)?;
        let path = format!("/guilds/{guild_id}/mute");
        self.request_empty(Method::PATCH, &path, Some(req)).await
    }

    // ---- 互动回调 ----

    /// `PUT /interactions/{interaction_id}`：响应按钮等互动事件（body `{"code": N}`）。
    pub async fn ack_interaction(
        &self,
        interaction_id: &str,
        code: InteractionAckCode,
    ) -> Result<(), QqApiError> {
        validate_path_segment("interaction_id", interaction_id)?;
        let path = format!("/interactions/{interaction_id}");
        let body = InteractionAckRequest::new(code);
        self.request_empty(Method::PUT, &path, Some(&body)).await
    }

    // ---- 群管扩展（需 QQ 官方白名单权限，路径可通过 ModerationEndpoints 覆盖）----

    /// 群成员禁言。
    ///
    /// **官方权限约束**：QQ 官方 Bot 群管接口仅对开通群管权限白名单的机器人开放，
    /// 未开通时腾讯接口会返回 `403` / 权限不足错误。
    pub async fn mute_group_member(&self, req: &MuteGroupMemberRequest) -> Result<(), QqApiError> {
        validate_path_segment("group_openid", &req.group_openid)?;
        validate_path_segment("member_openid", &req.member_openid)?;
        let path = self
            .moderation_endpoints
            .mute_group_member_path
            .replace("{group_openid}", &req.group_openid)
            .replace("{member_openid}", &req.member_openid);
        let body = MuteRequest::for_seconds(req.mute_seconds);
        self.request_empty(Method::PATCH, &path, Some(&body)).await
    }

    /// 群全员禁言 / 解除全员禁言。
    ///
    /// **官方权限约束**：需 QQ 官方群管白名单权限。
    pub async fn mute_group_all(&self, req: &MuteGroupAllRequest) -> Result<(), QqApiError> {
        validate_path_segment("group_openid", &req.group_openid)?;
        let path = self
            .moderation_endpoints
            .mute_group_all_path
            .replace("{group_openid}", &req.group_openid);
        let secs = if req.mute {
            req.mute_seconds.unwrap_or(0)
        } else {
            0
        };
        #[derive(Serialize)]
        struct GroupMuteAllBody {
            mute: bool,
            mute_seconds: String,
        }
        let body = GroupMuteAllBody {
            mute: req.mute,
            mute_seconds: secs.to_string(),
        };
        self.request_empty(Method::PATCH, &path, Some(&body)).await
    }

    /// 审批入群申请（同意或拒绝）。
    ///
    /// **官方权限约束**：需 QQ 官方入群审批扩展白名单权限。
    pub async fn handle_group_join_request(
        &self,
        req: &GroupJoinApprovalRequest,
    ) -> Result<(), QqApiError> {
        validate_path_segment("group_openid", &req.group_openid)?;
        validate_path_segment("request_id", &req.request_id)?;
        let path = self
            .moderation_endpoints
            .handle_join_request_path
            .replace("{group_openid}", &req.group_openid)
            .replace("{request_id}", &req.request_id);
        self.request_empty(Method::POST, &path, Some(req)).await
    }

    /// `GET /v2/groups/{group_openid}/restrict_chat_setting`：查询群禁言状态与受限成员列表。
    pub async fn get_group_restrict_chat_setting(
        &self,
        group_openid: &str,
    ) -> Result<qq_official_types::GroupRestrictChatSetting, QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        let path = self
            .moderation_endpoints
            .restrict_chat_setting_path
            .replace("{group_openid}", group_openid);
        self.request_json(Method::GET, &path, Option::<&()>::None)
            .await
    }

    /// `POST /v2/groups/{group_openid}/restrict_chat_setting`：按 RFC3339 到期时间禁言群成员（上限 30 天）。
    pub async fn restrict_group_member_mute(
        &self,
        group_openid: &str,
        member_openid: &str,
        mute_expire_at_rfc3339: &str,
    ) -> Result<(), QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        validate_path_segment("member_openid", member_openid)?;
        let path = self
            .moderation_endpoints
            .restrict_chat_setting_path
            .replace("{group_openid}", group_openid);
        let body = qq_official_types::RestrictChatSettingRequest {
            members: vec![qq_official_types::RestrictChatMemberMutation {
                op: qq_official_types::RestrictChatMemberOp::Add,
                member_openid: member_openid.to_owned(),
                mute_expire_at: Some(mute_expire_at_rfc3339.to_owned()),
            }],
        };
        self.request_empty(Method::POST, &path, Some(&body)).await
    }

    /// `POST /v2/groups/{group_openid}/restrict_chat_setting`：解除指定群成员禁言（`op = del`）。
    pub async fn unmute_group_member_v2(
        &self,
        group_openid: &str,
        member_openid: &str,
    ) -> Result<(), QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        validate_path_segment("member_openid", member_openid)?;
        let path = self
            .moderation_endpoints
            .restrict_chat_setting_path
            .replace("{group_openid}", group_openid);
        let body = qq_official_types::RestrictChatSettingRequest {
            members: vec![qq_official_types::RestrictChatMemberMutation {
                op: qq_official_types::RestrictChatMemberOp::Del,
                member_openid: member_openid.to_owned(),
                mute_expire_at: Some(String::new()),
            }],
        };
        self.request_empty(Method::POST, &path, Some(&body)).await
    }

    /// `POST /v2/groups/{group_openid}/batch_remove_members`：将指定成员移出群聊（单次最多 20 人）。
    pub async fn batch_remove_group_members(
        &self,
        group_openid: &str,
        member_openids: &[String],
    ) -> Result<qq_official_types::BatchRemoveGroupMembersResponse, QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        if member_openids.is_empty() || member_openids.len() > 20 {
            return Err(QqApiError::InvalidConfig(
                "member_openids must contain between 1 and 20 entries".to_owned(),
            ));
        }
        for uid in member_openids {
            validate_path_segment("member_openid", uid)?;
        }
        let path = self
            .moderation_endpoints
            .batch_remove_members_path
            .replace("{group_openid}", group_openid);
        let body = qq_official_types::BatchRemoveGroupMembersRequest {
            member_openids: member_openids.to_vec(),
        };
        self.request_json(Method::POST, &path, Some(&body)).await
    }

    async fn request_json<B, T>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, QqApiError>
    where
        B: Serialize + Sync + ?Sized,
        T: DeserializeOwned,
    {
        let (status, trace_id, text) = self.execute_with_auth_retry(method, path, body).await?;
        check_business_error(status, trace_id.as_deref(), &text)?;
        serde_json::from_str(&text).map_err(|err| QqApiError::Deserialize {
            status: status.as_u16(),
            message: err.to_string(),
            trace_id,
        })
    }

    async fn request_empty<B>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<(), QqApiError>
    where
        B: Serialize + Sync + ?Sized,
    {
        let (status, trace_id, text) = self.execute_with_auth_retry(method, path, body).await?;
        if status == StatusCode::NO_CONTENT || text.trim().is_empty() {
            return Ok(());
        }
        check_business_error(status, trace_id.as_deref(), &text)
    }

    async fn execute_with_auth_retry<B>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<(StatusCode, Option<String>, String), QqApiError>
    where
        B: Serialize + Sync + ?Sized,
    {
        let (auth, token_gen) = self
            .token_manager
            .authorization_header_with_generation()
            .await?;
        match self.execute_once(method.clone(), path, body, &auth).await {
            Ok(ok) => Ok(ok),
            Err(err) if err.is_auth_expired() => {
                // 仅在缓存仍为本次使用的代际号时才失效，避免迟到的旧 401 误清刚刷新的新 token。
                self.token_manager.invalidate_if_generation(token_gen).await;
                let (fresh_auth, _) = self
                    .token_manager
                    .authorization_header_with_generation()
                    .await?;
                self.execute_once(method, path, body, &fresh_auth).await
            }
            Err(err) => Err(err),
        }
    }

    async fn execute_once<B>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        auth: &str,
    ) -> Result<(StatusCode, Option<String>, String), QqApiError>
    where
        B: Serialize + Sync + ?Sized,
    {
        let url = if path.starts_with('/') {
            format!("{}{path}", self.base_url)
        } else {
            format!("{}/{path}", self.base_url)
        };

        let mut builder = self
            .http
            .request(method, &url)
            .header(reqwest::header::AUTHORIZATION, auth)
            .header(HEADER_UNION_APPID, self.token_manager.app_id());

        if let Some(payload) = body {
            builder = builder.json(payload);
        }

        let started = Instant::now();
        let resp = builder.send().await?;
        let rtt_ms = u64::try_from(started.elapsed().as_millis())
            .unwrap_or(NO_RTT_SENTINEL - 1)
            .min(NO_RTT_SENTINEL - 1);
        self.last_api_rtt_ms.store(rtt_ms, Ordering::Relaxed);
        let status = resp.status();
        let trace_id = extract_trace_id(resp.headers());
        let text = resp.text().await?;

        if is_success_status(status) {
            return Ok((status, trace_id, text));
        }

        Err(parse_error_response(status, trace_id, text))
    }
}

impl fmt::Debug for QqClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QqClient")
            .field("base_url", &self.base_url)
            .field("token_manager", &self.token_manager)
            .field("moderation_endpoints", &self.moderation_endpoints)
            .finish()
    }
}

fn is_success_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::OK | StatusCode::ACCEPTED | StatusCode::NO_CONTENT
    )
}

fn normalize_v2_message(req: &SendMessageRequest) -> Result<SendMessageRequest, QqApiError> {
    if let Some(kb) = &req.keyboard {
        kb.validate()?;
    }
    let mut normalized = req.clone();
    // QQ OpenAPI v2 发送纯富媒体（msg_type = 7）时若传入空字符串或仅空白字符，
    // QQ NT 客户端会包裹外层文字气泡并留空行；此处剥离空白 content 仅在存在实际说明文本时下发。
    if normalized.msg_type == MsgType::Media
        && normalized
            .content
            .as_deref()
            .is_some_and(|s| s.trim().is_empty())
    {
        normalized.content = None;
    }
    Ok(normalized)
}

fn validate_path_segment(name: &'static str, value: &str) -> Result<(), QqApiError> {
    if value.trim().is_empty()
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains("..")
    {
        return Err(QqApiError::InvalidConfig(format!(
            "invalid path segment `{name}`"
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
struct RawApiErrorBody {
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    err_code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
}

fn check_business_error(
    status: StatusCode,
    trace_id: Option<&str>,
    text: &str,
) -> Result<(), QqApiError> {
    // 仅当响应体是 JSON 对象且显式包含非零 `code` 或 `err_code` 时判为业务错误。
    let Ok(parsed) = serde_json::from_str::<RawApiErrorBody>(text) else {
        return Ok(());
    };
    let non_zero_code = parsed.code.is_some_and(|c| c != 0);
    let non_zero_err = parsed.err_code.is_some_and(|c| c != 0);
    if non_zero_code || non_zero_err {
        return Err(QqApiError::Api {
            status: status.as_u16(),
            code: parsed.code,
            err_code: parsed.err_code,
            message: parsed
                .message
                .unwrap_or_else(|| "QQ OpenAPI returned error code".to_owned()),
            trace_id: trace_id.map(ToOwned::to_owned),
            raw_body: Some(text.to_owned()),
        });
    }
    Ok(())
}

fn parse_error_response(status: StatusCode, trace_id: Option<String>, text: String) -> QqApiError {
    if let Ok(parsed) = serde_json::from_str::<RawApiErrorBody>(&text) {
        return QqApiError::Api {
            status: status.as_u16(),
            code: parsed.code,
            err_code: parsed.err_code,
            message: parsed
                .message
                .unwrap_or_else(|| format!("HTTP {} from QQ OpenAPI", status.as_u16())),
            trace_id,
            raw_body: if text.is_empty() { None } else { Some(text) },
        };
    }

    QqApiError::Api {
        status: status.as_u16(),
        code: None,
        err_code: None,
        message: format!("HTTP {} from QQ OpenAPI", status.as_u16()),
        trace_id,
        raw_body: if text.is_empty() { None } else { Some(text) },
    }
}
