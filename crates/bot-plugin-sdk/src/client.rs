//! 线程安全、可并发的双向 WebSocket JSON-RPC 2.0 [`HostClient`]。

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bot_rpc_schema::{
    Capability, EventEnvelope, GithubAsUserActionParams, GithubAsUserActionResult,
    GithubBindingStatusParams, GithubBindingStatusResult, GithubConfirmCodeParams,
    GithubConfirmCodeResult, GithubInstallationRequestParams, GithubInstallationRequestResult,
    GithubStartBindParams, GithubStartBindResult, GithubUnbindParams, GithubUnbindResult,
    GithubUserAction, GithubVerifyConfirmParams, GithubVerifyRecord, GithubVerifyRepoMutateParams,
    GithubVerifyRepoMutateResult, GithubVerifyReposListParams, GithubVerifyReposListResult,
    GithubVerifyStartParams, GithubVerifyStartResult, GithubVerifyStatusParams,
    GithubVerifyStatusResult, InboxDrainParams, InboxDrainResult, InboxListParams, InboxListResult,
    KvDeleteParams, KvDeleteResult, KvGetParams, KvGetResult, KvListParams, KvListResult,
    KvSetParams, KvSetResult, MediaPublicUrlParams, MediaPublicUrlResult, MediaRegisterFileParams,
    MediaRegisterFileResult, MessageBody, QqInteractionAckParams, QqInteractionAckResult,
    QqModerateParams, QqModerateResult, QqRecallParams, QqRecallResult, QqSendParams, QqSendResult,
    RpcFrame, RpcId, RpcRequest, RpcResponse, SessionAcquireParams, SessionAcquireResult,
    SessionReleaseParams, SessionReleaseResult, methods,
};
use bytes::Bytes;
use qq_official_types::{CardSpec, FileType, InteractionAckCode, MessageTarget, RenderMode};
use reqwest::Client;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{Mutex, RwLock, mpsc, oneshot};
use uuid::Uuid;

use crate::error::SdkError;
use crate::runtime::PluginEnvConfig;

/// 富媒体 HTTP 上传附带的插件标识头。
pub const HEADER_PLUGIN_ID: &str = "X-Plugin-Id";
/// 富媒体 HTTP 上传附带的文件类型整型头（`1`=Image, `2`=Video, `3`=Voice, `4`=File）。
pub const HEADER_MEDIA_FILE_TYPE: &str = "X-Media-File-Type";
/// 富媒体 HTTP 上传附带的建议文件名头。
pub const HEADER_MEDIA_FILENAME: &str = "X-Media-Filename";

pub(crate) enum OutboundMessage {
    Frame(RpcFrame),
    Pong(Vec<u8>),
    /// 保证在所有先前排队的响应帧 flush 之后再发送 WebSocket Close 帧。
    Close,
}

pub(crate) type PendingMap = Arc<Mutex<HashMap<RpcId, oneshot::Sender<RpcResponse>>>>;

struct HostClientInner {
    env: PluginEnvConfig,
    http: Client,
    outbound_tx: mpsc::Sender<OutboundMessage>,
    pending: PendingMap,
    default_timeout: Duration,
    granted_capabilities: RwLock<Vec<Capability>>,
}

/// 供插件处理器调用宿主能力的并发客户端（可廉价 `Clone`）。
#[derive(Clone)]
pub struct HostClient {
    inner: Arc<HostClientInner>,
}

impl HostClient {
    pub(crate) fn new(
        env: PluginEnvConfig,
        http: Client,
        outbound_tx: mpsc::Sender<OutboundMessage>,
        pending: PendingMap,
        default_timeout: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(HostClientInner {
                env,
                http,
                outbound_tx,
                pending,
                default_timeout,
                granted_capabilities: RwLock::new(Vec::new()),
            }),
        }
    }

    pub(crate) async fn set_granted_capabilities(&self, caps: Vec<Capability>) {
        *self.inner.granted_capabilities.write().await = caps;
    }

    #[must_use]
    pub fn plugin_id(&self) -> &str {
        &self.inner.env.plugin_id
    }

    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.inner.env.data_dir
    }

    #[must_use]
    pub fn tmp_dir(&self) -> &Path {
        &self.inner.env.tmp_dir
    }

    /// 返回 `plugin.hello` 握手后宿主实际授予的能力列表。
    pub async fn granted_capabilities(&self) -> Vec<Capability> {
        self.inner.granted_capabilities.read().await.clone()
    }

    /// 发送任意 JSON-RPC 2.0 请求并等待带超时的类型化响应。
    pub async fn call<P, R>(&self, method: &str, params: &P) -> Result<R, SdkError>
    where
        P: Serialize + Sync + ?Sized,
        R: DeserializeOwned,
    {
        self.call_with_timeout(method, params, self.inner.default_timeout)
            .await
    }

    /// 使用自定义超时发送 JSON-RPC 2.0 请求。
    pub async fn call_with_timeout<P, R>(
        &self,
        method: &str,
        params: &P,
        timeout: Duration,
    ) -> Result<R, SdkError>
    where
        P: Serialize + Sync + ?Sized,
        R: DeserializeOwned,
    {
        let id = RpcId::String(Uuid::new_v4().to_string());
        let params_val = serde_json::to_value(params)?;
        let req = RpcRequest::request(id.clone(), method, params_val);

        let (tx, rx) = oneshot::channel();
        // 先登记 pending 再入队发送，避免极快响应在登记前到达而被丢弃。
        self.inner.pending.lock().await.insert(id.clone(), tx);

        if self
            .inner
            .outbound_tx
            .send(OutboundMessage::Frame(RpcFrame::Request(req)))
            .await
            .is_err()
        {
            self.inner.pending.lock().await.remove(&id);
            return Err(SdkError::ConnectionClosed);
        }

        let resp = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(_)) => {
                self.inner.pending.lock().await.remove(&id);
                return Err(SdkError::ConnectionClosed);
            }
            Err(_) => {
                self.inner.pending.lock().await.remove(&id);
                return Err(SdkError::Timeout {
                    method: method.to_owned(),
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                });
            }
        };

        let result_val = resp.into_result()?;
        Ok(serde_json::from_value(result_val)?)
    }

    // ---- QQ 发信与互动 ----

    /// 完整参数的 `qq.send` 调用入口。
    pub async fn send(&self, params: QqSendParams) -> Result<QqSendResult, SdkError> {
        self.call(methods::QQ_SEND, &params).await
    }

    /// 发送被动/普通纯文本消息。
    pub async fn send_text(
        &self,
        bot_id: impl Into<String>,
        target: MessageTarget,
        text: impl Into<String>,
        reply_to_msg_id: Option<String>,
    ) -> Result<QqSendResult, SdkError> {
        let proactive = reply_to_msg_id.is_none();
        self.send(QqSendParams {
            bot_id: bot_id.into(),
            target,
            body: MessageBody::Text(text.into()),
            render_mode: RenderMode::PlainText,
            reply_to_msg_id,
            reply_to_event_id: None,
            proactive,
            enqueue_on_quota_exceeded: false,
            idempotency_key: None,
        })
        .await
    }

    /// 发送卡片消息（默认 `RenderMode::Auto` 由宿主三级降级渲染）。
    pub async fn send_card(
        &self,
        bot_id: impl Into<String>,
        target: MessageTarget,
        card: CardSpec,
        reply_to_msg_id: Option<String>,
    ) -> Result<QqSendResult, SdkError> {
        let proactive = reply_to_msg_id.is_none();
        self.send(QqSendParams {
            bot_id: bot_id.into(),
            target,
            body: MessageBody::Card(card),
            render_mode: RenderMode::Auto,
            reply_to_msg_id,
            reply_to_event_id: None,
            proactive,
            enqueue_on_quota_exceeded: false,
            idempotency_key: None,
        })
        .await
    }

    /// 主动推送卡片消息（需 `qq:send_proactive` 能力，可选配额耗尽时自动入队待读收件箱）。
    pub async fn send_proactive_card(
        &self,
        bot_id: impl Into<String>,
        target: MessageTarget,
        card: CardSpec,
        enqueue_on_quota_exceeded: bool,
    ) -> Result<QqSendResult, SdkError> {
        self.send(QqSendParams {
            bot_id: bot_id.into(),
            target,
            body: MessageBody::Card(card),
            render_mode: RenderMode::Auto,
            reply_to_msg_id: None,
            reply_to_event_id: None,
            proactive: true,
            enqueue_on_quota_exceeded,
            idempotency_key: None,
        })
        .await
    }

    /// 基于事件信封自动绑定 `bot_id` / `target` / `msg_id` / `event_id` 被动回复卡片。
    pub async fn reply_card(
        &self,
        envelope: &EventEnvelope,
        card: CardSpec,
    ) -> Result<QqSendResult, SdkError> {
        let target = envelope
            .source_target
            .clone()
            .ok_or_else(|| SdkError::MissingTarget {
                event_type: envelope.event_type.clone(),
            })?;
        self.send(QqSendParams {
            bot_id: envelope.bot_id.clone(),
            target,
            body: MessageBody::Card(card),
            render_mode: RenderMode::Auto,
            reply_to_msg_id: envelope.msg_id.clone(),
            reply_to_event_id: Some(envelope.event_id.clone()),
            proactive: false,
            enqueue_on_quota_exceeded: false,
            idempotency_key: None,
        })
        .await
    }

    /// 基于事件信封被动回复纯文本。
    pub async fn reply_text(
        &self,
        envelope: &EventEnvelope,
        text: impl Into<String>,
    ) -> Result<QqSendResult, SdkError> {
        let target = envelope
            .source_target
            .clone()
            .ok_or_else(|| SdkError::MissingTarget {
                event_type: envelope.event_type.clone(),
            })?;
        self.send(QqSendParams {
            bot_id: envelope.bot_id.clone(),
            target,
            body: MessageBody::Text(text.into()),
            render_mode: RenderMode::PlainText,
            reply_to_msg_id: envelope.msg_id.clone(),
            reply_to_event_id: Some(envelope.event_id.clone()),
            proactive: false,
            enqueue_on_quota_exceeded: false,
            idempotency_key: None,
        })
        .await
    }

    /// 确认按钮互动事件（`qq.interaction_ack`）。
    pub async fn ack_interaction(
        &self,
        bot_id: impl Into<String>,
        interaction_id: impl Into<String>,
        code: InteractionAckCode,
    ) -> Result<QqInteractionAckResult, SdkError> {
        let params = QqInteractionAckParams {
            bot_id: bot_id.into(),
            interaction_id: interaction_id.into(),
            code,
        };
        self.call(methods::QQ_INTERACTION_ACK, &params).await
    }

    /// 撤回消息（`qq.recall`）。
    pub async fn recall(&self, params: QqRecallParams) -> Result<QqRecallResult, SdkError> {
        self.call(methods::QQ_RECALL, &params).await
    }

    /// 执行群管或频道禁言/审批动作（`qq.moderate`）。
    pub async fn moderate(&self, params: QqModerateParams) -> Result<QqModerateResult, SdkError> {
        self.call(methods::QQ_MODERATE, &params).await
    }

    // ---- 富媒体 ----

    /// 直接通过宿主本地 HTTP 端点（`POST BOT_MEDIA_HTTP_URL` + Bearer Token）上传二进制媒体字节，
    /// 避免大体积图片/视频经 WebSocket JSON Base64 传输造成内存膨胀。
    pub async fn upload_media_bytes(
        &self,
        file_type: FileType,
        filename: &str,
        content_type: &str,
        data: impl Into<Bytes>,
    ) -> Result<MediaRegisterFileResult, SdkError> {
        self.upload_media_bytes_with_ttl(file_type, filename, content_type, data, None)
            .await
    }

    /// 同 [`Self::upload_media_bytes`]，支持可选对象 TTL（`Some(0)` 表示持久化不过期）。
    pub async fn upload_media_bytes_with_ttl(
        &self,
        file_type: FileType,
        filename: &str,
        content_type: &str,
        data: impl Into<Bytes>,
        ttl_seconds: Option<u64>,
    ) -> Result<MediaRegisterFileResult, SdkError> {
        let sanitized_name = filename.replace(['\r', '\n'], "");
        let mut req = self
            .inner
            .http
            .post(&self.inner.env.media_http_url)
            .bearer_auth(&self.inner.env.plugin_token)
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .header(HEADER_PLUGIN_ID, &self.inner.env.plugin_id)
            .header(HEADER_MEDIA_FILE_TYPE, file_type.as_u8().to_string())
            .header(HEADER_MEDIA_FILENAME, sanitized_name);
        if let Some(ttl) = ttl_seconds {
            req = req.header("x-media-ttl-seconds", ttl.to_string());
        }
        let resp = req.body(data.into()).send().await?;

        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(SdkError::MediaUpload {
                status: status.as_u16(),
                message: text,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    /// 登记插件数据/临时目录下的本地文件为媒体资产（`media.register_file`）。
    pub async fn register_media_file(
        &self,
        params: MediaRegisterFileParams,
    ) -> Result<MediaRegisterFileResult, SdkError> {
        self.call(methods::MEDIA_REGISTER_FILE, &params).await
    }

    /// 为已登记媒体签发短期公网访问 URL（`media.public_url`）。
    pub async fn media_public_url(
        &self,
        media_id: impl Into<String>,
        ttl_seconds: Option<u64>,
    ) -> Result<MediaPublicUrlResult, SdkError> {
        let params = MediaPublicUrlParams {
            media_id: media_id.into(),
            ttl_seconds,
        };
        self.call(methods::MEDIA_PUBLIC_URL, &params).await
    }

    // ---- KV 存储 ----

    pub async fn kv_get(&self, key: impl Into<String>) -> Result<KvGetResult, SdkError> {
        self.call(methods::KV_GET, &KvGetParams { key: key.into() })
            .await
    }

    pub async fn kv_set(
        &self,
        key: impl Into<String>,
        value: Value,
        ttl_seconds: Option<u64>,
    ) -> Result<KvSetResult, SdkError> {
        self.call(
            methods::KV_SET,
            &KvSetParams {
                key: key.into(),
                value,
                ttl_seconds,
            },
        )
        .await
    }

    pub async fn kv_delete(&self, key: impl Into<String>) -> Result<KvDeleteResult, SdkError> {
        self.call(methods::KV_DELETE, &KvDeleteParams { key: key.into() })
            .await
    }

    pub async fn kv_list(
        &self,
        prefix: Option<String>,
        limit: Option<u32>,
        cursor: Option<String>,
    ) -> Result<KvListResult, SdkError> {
        self.call(
            methods::KV_LIST,
            &KvListParams {
                prefix,
                limit,
                cursor,
            },
        )
        .await
    }

    // ---- 会话锁与待读收件箱 ----

    pub async fn acquire_session(
        &self,
        session_key: impl Into<String>,
        ttl_seconds: u64,
        metadata: Option<Value>,
    ) -> Result<SessionAcquireResult, SdkError> {
        let params = SessionAcquireParams {
            session_key: session_key.into(),
            ttl_seconds,
            metadata,
        };
        self.call(methods::SESSION_ACQUIRE, &params).await
    }

    pub async fn release_session(
        &self,
        session_key: impl Into<String>,
        lease_token: Option<String>,
    ) -> Result<SessionReleaseResult, SdkError> {
        let params = SessionReleaseParams {
            session_key: session_key.into(),
            lease_token,
        };
        self.call(methods::SESSION_RELEASE, &params).await
    }

    pub async fn inbox_list(
        &self,
        bot_id: impl Into<String>,
        target: MessageTarget,
        limit: Option<u32>,
    ) -> Result<InboxListResult, SdkError> {
        let params = InboxListParams {
            bot_id: bot_id.into(),
            target,
            limit,
        };
        self.call(methods::INBOX_LIST, &params).await
    }

    pub async fn inbox_drain(
        &self,
        bot_id: impl Into<String>,
        target: MessageTarget,
        limit: Option<u32>,
    ) -> Result<InboxDrainResult, SdkError> {
        let params = InboxDrainParams {
            bot_id: bot_id.into(),
            target,
            limit,
        };
        self.call(methods::INBOX_DRAIN, &params).await
    }

    // ---- GitHub 无 token 身份代理 ----

    pub async fn github_binding_status(
        &self,
        bot_id: impl Into<String>,
        qq_openid: impl Into<String>,
    ) -> Result<GithubBindingStatusResult, SdkError> {
        let params = GithubBindingStatusParams {
            bot_id: bot_id.into(),
            qq_openid: qq_openid.into(),
        };
        self.call(methods::GITHUB_BINDING_STATUS, &params).await
    }

    pub async fn github_start_bind(
        &self,
        bot_id: impl Into<String>,
        qq_openid: impl Into<String>,
        display_hint: Option<String>,
    ) -> Result<GithubStartBindResult, SdkError> {
        let params = GithubStartBindParams {
            bot_id: bot_id.into(),
            qq_openid: qq_openid.into(),
            display_hint,
        };
        self.call(methods::GITHUB_START_BIND, &params).await
    }

    pub async fn github_confirm_code(
        &self,
        bot_id: impl Into<String>,
        qq_openid: impl Into<String>,
        code: impl Into<String>,
    ) -> Result<GithubConfirmCodeResult, SdkError> {
        let params = GithubConfirmCodeParams {
            bot_id: bot_id.into(),
            qq_openid: qq_openid.into(),
            code: code.into(),
        };
        self.call(methods::GITHUB_CONFIRM_CODE, &params).await
    }

    pub async fn github_unbind(
        &self,
        bot_id: impl Into<String>,
        qq_openid: impl Into<String>,
    ) -> Result<GithubUnbindResult, SdkError> {
        let params = GithubUnbindParams {
            bot_id: bot_id.into(),
            qq_openid: qq_openid.into(),
        };
        self.call(methods::GITHUB_UNBIND, &params).await
    }

    pub async fn github_as_user_action(
        &self,
        bot_id: impl Into<String>,
        qq_openid: impl Into<String>,
        action: GithubUserAction,
        confirmation_id: Option<String>,
    ) -> Result<GithubAsUserActionResult, SdkError> {
        let params = GithubAsUserActionParams {
            bot_id: bot_id.into(),
            qq_openid: qq_openid.into(),
            action,
            confirmation_id,
        };
        self.call(methods::GITHUB_AS_USER_ACTION, &params).await
    }

    pub async fn github_installation_request(
        &self,
        params: GithubInstallationRequestParams,
    ) -> Result<GithubInstallationRequestResult, SdkError> {
        self.call(methods::GITHUB_INSTALLATION_REQUEST, &params)
            .await
    }

    // ---- GitHub 只读身份与活跃度校验（独立隔离通道，零 token） ----

    pub async fn github_verify_start(
        &self,
        bot_id: impl Into<String>,
        qq_openid: impl Into<String>,
        display_hint: Option<String>,
        scope_id: Option<String>,
        target_repos: Vec<String>,
    ) -> Result<GithubVerifyStartResult, SdkError> {
        let params = GithubVerifyStartParams {
            bot_id: bot_id.into(),
            qq_openid: qq_openid.into(),
            display_hint,
            scope_id,
            target_repos,
        };
        self.call(methods::GITHUB_VERIFY_START, &params).await
    }

    pub async fn github_verify_confirm(
        &self,
        bot_id: impl Into<String>,
        qq_openid: impl Into<String>,
        code: impl Into<String>,
    ) -> Result<GithubVerifyRecord, SdkError> {
        let params = GithubVerifyConfirmParams {
            bot_id: bot_id.into(),
            qq_openid: qq_openid.into(),
            code: code.into(),
        };
        self.call(methods::GITHUB_VERIFY_CONFIRM, &params).await
    }

    pub async fn github_verify_status(
        &self,
        bot_id: impl Into<String>,
        qq_openid: impl Into<String>,
    ) -> Result<GithubVerifyStatusResult, SdkError> {
        let params = GithubVerifyStatusParams {
            bot_id: bot_id.into(),
            qq_openid: qq_openid.into(),
        };
        self.call(methods::GITHUB_VERIFY_STATUS, &params).await
    }

    pub async fn github_verify_repos_list(&self) -> Result<GithubVerifyReposListResult, SdkError> {
        self.call(
            methods::GITHUB_VERIFY_REPOS_LIST,
            &GithubVerifyReposListParams {},
        )
        .await
    }

    pub async fn github_verify_repos_add(
        &self,
        repo: impl Into<String>,
        source: Option<String>,
        bot_id: Option<String>,
        added_by: Option<String>,
    ) -> Result<GithubVerifyRepoMutateResult, SdkError> {
        let params = GithubVerifyRepoMutateParams {
            repo: repo.into(),
            source,
            bot_id,
            added_by,
        };
        self.call(methods::GITHUB_VERIFY_REPOS_ADD, &params).await
    }

    pub async fn github_verify_repos_remove(
        &self,
        repo: impl Into<String>,
        source: Option<String>,
        bot_id: Option<String>,
        added_by: Option<String>,
    ) -> Result<GithubVerifyRepoMutateResult, SdkError> {
        let params = GithubVerifyRepoMutateParams {
            repo: repo.into(),
            source,
            bot_id,
            added_by,
        };
        self.call(methods::GITHUB_VERIFY_REPOS_REMOVE, &params)
            .await
    }
}

impl fmt::Debug for HostClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostClient")
            .field("plugin_id", &self.inner.env.plugin_id)
            .field("rpc_ws_url", &self.inner.env.rpc_ws_url)
            .field("media_http_url", &self.inner.env.media_http_url)
            .field("default_timeout", &self.inner.default_timeout)
            .finish()
    }
}
