//! 统一发信管线（`SendPipeline`）：多 Bot 分发、被动 `msg_seq` 递增、主动配额账本、
//! 时间窗摘要聚合、三级卡片渲染自动降级与超额待读收件箱转存。

mod cmd_ctx;
mod digest;
mod idempotency;

pub use cmd_ctx::{current_active_command, with_active_command_ctx};
pub use digest::{DigestBuffer, DigestNotice};
pub use idempotency::{is_delivery_uncertain, is_qq_api_uncertain};

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use bot_rpc_schema::{
    MessageBody, ModerateAction, QqInteractionAckParams, QqInteractionAckResult, QqModerateParams,
    QqModerateResult, QqRecallParams, QqRecallResult, QqSendParams, QqSendResult,
};
use chrono::{DateTime, Datelike, Utc};
use qq_official_client::QqClient;
use qq_official_types::{
    CardSpec, GroupJoinApprovalRequest, KeyboardPayload, MarkdownPayload, MessageTarget,
    MuteGroupAllRequest, MuteGroupMemberRequest, MuteRequest, RenderMode,
    SendChannelMessageRequest, SendMessageRequest, SendMessageResponse, TemplateParamMapping,
};
use uuid::Uuid;

use crate::config::{BotConfig, QuotaConfig};
use crate::error::CoreError;
use crate::media::MediaService;
use crate::store::models::{NewPendingNotification, QuotaConsumeOutcome};
use crate::store::{
    HostStore, METRIC_ERRORS, METRIC_MSG_SENT, METRIC_WARNINGS, SendIdempotencyReserve,
};
use idempotency::{parse_render_mode, render_mode_to_str};

/// QQ 官方被动回复 `msg_id` 有效窗口（5 分钟）。
pub const PASSIVE_MSG_TTL_SECS: u64 = 300;
/// 借道被动回复时锚点消息的保守有效期（官方 300s，留 30s 余量）。
const PASSIVE_ANCHOR_SAFE_SECS: i64 = 270;
/// 单条锚点消息最多借道的被动回复序号（官方上限 5 次，预留 1 次给指令回复）。
const PASSIVE_ANCHOR_MAX_SEQ: u32 = 4;
/// 暂存等待群活跃的通知最长保留时长（3 天），超时丢弃避免推送过期内容。
const DEFERRED_MAX_AGE_SECS: i64 = 3 * 86_400;

/// 最近一条可借道被动回复的用户消息锚点。
#[derive(Debug, Clone)]
struct PassiveAnchor {
    msg_id: String,
    recorded_at: i64,
}

type PassiveAnchorMap = Arc<Mutex<HashMap<(String, String), PassiveAnchor>>>;

/// 主动通知发送优先级。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SendPriority {
    /// 实时推送（受主动配额账本约束）。
    #[default]
    Realtime,
    /// 进入时间窗摘要缓冲，按 `(bot_id, target, plugin_id)` 合并后推送。
    Digest,
}

impl SendPriority {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Realtime => "realtime",
            Self::Digest => "digest",
        }
    }
}

/// 单个逻辑 Bot 的运行时发信客户端与渲染配置。
#[derive(Debug, Clone)]
pub struct BotRuntime {
    pub id: String,
    pub client: QqClient,
    pub default_render_mode: RenderMode,
    pub markdown_template_id: Option<String>,
    pub template_param_mapping: TemplateParamMapping,
}

impl BotRuntime {
    /// 从 [`BotConfig`] 构建运行时条目。
    pub fn from_config(cfg: &BotConfig) -> Result<Self, CoreError> {
        let client_cfg = cfg.to_qq_client_config()?;
        let client = QqClient::new(client_cfg)?;
        Ok(Self {
            id: cfg.id.clone(),
            client,
            default_render_mode: cfg.default_render_mode,
            markdown_template_id: cfg.markdown_template_id.clone(),
            template_param_mapping: cfg.template_param_mapping.clone().unwrap_or_default(),
        })
    }
}

/// 统一发信管线句柄（线程安全，可廉价 `Clone`）。
#[derive(Clone)]
pub struct SendPipeline {
    store: HostStore,
    quota: QuotaConfig,
    bots: Arc<HashMap<String, BotRuntime>>,
    media: Option<Arc<MediaService>>,
    digest: Arc<DigestBuffer>,
    anchors: PassiveAnchorMap,
    flushing: Arc<Mutex<HashSet<(String, String)>>>,
}

impl fmt::Debug for SendPipeline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendPipeline")
            .field("bot_ids", &self.bots.keys().collect::<Vec<_>>())
            .field("quota", &self.quota)
            .field("has_media_service", &self.media.is_some())
            .finish()
    }
}

impl SendPipeline {
    /// 构建多 Bot 发信管线。
    #[must_use]
    pub fn new(
        store: HostStore,
        quota: QuotaConfig,
        bots: Vec<BotRuntime>,
        media: Option<Arc<MediaService>>,
    ) -> Self {
        let map = bots.into_iter().map(|b| (b.id.clone(), b)).collect();
        Self {
            store,
            quota,
            bots: Arc::new(map),
            media,
            digest: Arc::new(DigestBuffer::new()),
            anchors: Arc::new(Mutex::new(HashMap::new())),
            flushing: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// 群 / C2C 有新用户消息时，把暂存的通知以被动回复一并发出（每条消息最多借道 4 次，其余等下一条）。
    pub async fn flush_deferred_on_activity(
        &self,
        bot_id: &str,
        target: &MessageTarget,
        msg_id: &str,
        now: DateTime<Utc>,
    ) {
        if !(self.quota.defer_until_activity || self.quota.flush_inbox_on_activity)
            || !matches!(target, MessageTarget::Group { .. } | MessageTarget::C2c { .. })
        {
            return;
        }
        let key = (bot_id.to_owned(), target.target_key());
        {
            let mut guard = self.flushing.lock().unwrap_or_else(PoisonError::into_inner);
            if !guard.insert(key.clone()) {
                return;
            }
        }
        self.flush_deferred_inner(bot_id, target, msg_id, now).await;
        self.flushing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
    }

    async fn flush_deferred_inner(
        &self,
        bot_id: &str,
        target: &MessageTarget,
        msg_id: &str,
        now: DateTime<Utc>,
    ) {
        let Ok(target_json) = serde_json::to_string(target) else {
            return;
        };
        let Ok((items, _total)) = self
            .store
            .list_pending_notifications(bot_id, &target_json, PASSIVE_ANCHOR_MAX_SEQ)
            .await
        else {
            return;
        };
        let now_unix = now.timestamp();
        let mut done: Vec<String> = Vec::new();
        for item in items {
            if now_unix.saturating_sub(item.created_at) > DEFERRED_MAX_AGE_SECS {
                done.push(item.id);
                continue;
            }
            let Ok(body) = serde_json::from_str::<MessageBody>(&item.body_json) else {
                done.push(item.id);
                continue;
            };
            let params = QqSendParams {
                bot_id: bot_id.to_owned(),
                target: target.clone(),
                body,
                render_mode: RenderMode::Auto,
                reply_to_msg_id: Some(msg_id.to_owned()),
                reply_to_event_id: None,
                proactive: false,
                enqueue_on_quota_exceeded: false,
                idempotency_key: None,
            };
            match self.send_at(&item.plugin_id, &params, now).await {
                Ok(res) if !res.queued_to_inbox => done.push(item.id),
                Ok(_) => {}
                Err(err) => {
                    tracing::debug!(
                        bot_id,
                        error = %err,
                        "deferred notice passive send failed; will retry on next message"
                    );
                    break;
                }
            }
        }
        if !done.is_empty()
            && let Err(err) = self
                .store
                .mark_pending_notifications_drained(bot_id, &target_json, &done, now_unix)
                .await
        {
            tracing::warn!(bot_id, error = %err, "failed to mark deferred notices drained");
        }
    }

    /// 记录群聊 / C2C 最近一条用户消息，供主动推送借道被动回复（不占每月主动消息配额）。
    pub fn record_passive_anchor(
        &self,
        bot_id: &str,
        target: &MessageTarget,
        msg_id: &str,
        now_unix: i64,
    ) {
        if !matches!(
            target,
            MessageTarget::Group { .. } | MessageTarget::C2c { .. }
        ) {
            return;
        }
        let msg_id = msg_id.trim();
        if msg_id.is_empty() {
            return;
        }
        let mut guard = self.anchors.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() > 1024 {
            guard.retain(|_, a| now_unix.saturating_sub(a.recorded_at) <= PASSIVE_ANCHOR_SAFE_SECS);
        }
        guard.insert(
            (bot_id.to_owned(), target.target_key()),
            PassiveAnchor {
                msg_id: msg_id.to_owned(),
                recorded_at: now_unix,
            },
        );
    }

    /// 若目标会话 270s 内有用户消息锚点且未用尽回复次数，尝试以被动回复投递主动消息。
    async fn try_send_via_passive_anchor(
        &self,
        bot: &BotRuntime,
        params: &QqSendParams,
        effective_mode: RenderMode,
        now_unix: i64,
    ) -> Option<(SendMessageResponse, RenderMode)> {
        if !matches!(
            params.target,
            MessageTarget::Group { .. } | MessageTarget::C2c { .. }
        ) {
            return None;
        }
        let anchor = {
            let guard = self.anchors.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .get(&(params.bot_id.clone(), params.target.target_key()))
                .cloned()?
        };
        if now_unix.saturating_sub(anchor.recorded_at) > PASSIVE_ANCHOR_SAFE_SECS {
            return None;
        }
        let seq_key = format!("msg:{}", anchor.msg_id);
        let seq = self
            .store
            .next_msg_seq(&params.bot_id, &seq_key, PASSIVE_MSG_TTL_SECS, now_unix)
            .await
            .ok()?;
        if seq > PASSIVE_ANCHOR_MAX_SEQ {
            return None;
        }
        let reply = ReplyContext {
            msg_id: Some(anchor.msg_id.as_str()),
            event_id: None,
            msg_seq: Some(seq),
        };
        match self.dispatch_body(bot, params, effective_mode, reply).await {
            Ok(pair) => Some(pair),
            Err(err) => {
                tracing::debug!(
                    bot_id = %params.bot_id,
                    error = %err,
                    "passive anchor borrow failed; falling back to proactive send"
                );
                None
            }
        }
    }

    /// 获取已注册的逻辑 `bot_id` 列表（按字典序）。
    #[must_use]
    pub fn bot_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.bots.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// 查找指定 Bot 的 [`QqClient`]。
    pub fn client(&self, bot_id: &str) -> Result<&QqClient, CoreError> {
        self.bot(bot_id).map(|b| &b.client)
    }

    /// 访问时间窗摘要缓冲区。
    #[must_use]
    pub fn digest_buffer(&self) -> &DigestBuffer {
        &self.digest
    }

    /// 将到期的时间窗聚合通知合并为单张摘要卡片并尝试推送（配额耗尽时自动转存待读队列）。
    pub async fn flush_ready_digests(
        &self,
        now: DateTime<Utc>,
    ) -> Vec<Result<QqSendResult, CoreError>> {
        let ready = self.digest.drain_ready(self.quota.digest_window_secs, now);
        let mut results = Vec::with_capacity(ready.len());
        for (plugin_id, bot_id, target, card) in ready {
            let params = QqSendParams {
                bot_id,
                target,
                body: MessageBody::Card(card),
                render_mode: RenderMode::Auto,
                reply_to_msg_id: None,
                reply_to_event_id: None,
                proactive: true,
                enqueue_on_quota_exceeded: true,
                idempotency_key: None,
            };
            results.push(self.send_at(&plugin_id, &params, now).await);
        }
        results
    }

    /// 执行标准 `qq.send` 发信流程（使用当前 UTC 时间）。
    pub async fn send(
        &self,
        plugin_id: &str,
        params: &QqSendParams,
    ) -> Result<QqSendResult, CoreError> {
        self.send_at(plugin_id, params, Utc::now()).await
    }

    /// 使用显式 UTC 时间执行 `qq.send`（便于单测精确覆盖月/日配额周期与 TTL 边界）。
    pub async fn send_at(
        &self,
        plugin_id: &str,
        params: &QqSendParams,
        now: DateTime<Utc>,
    ) -> Result<QqSendResult, CoreError> {
        let bot = self.bot(&params.bot_id)?;
        let now_unix = now.timestamp();
        let reply_msg_id = params
            .reply_to_msg_id
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let reply_event_id = params
            .reply_to_event_id
            .as_deref()
            .filter(|s| !s.trim().is_empty());
        let is_proactive = params.proactive || (reply_msg_id.is_none() && reply_event_id.is_none());

        let effective_mode = resolve_render_mode(&params.body, params.render_mode, bot);
        let target_key = params.target.target_key();

        // 0. 直发路径幂等去重：先于配额扣减与上游调用原子抢占，已送达直接复用回执，进行中/不确定态阻断重发。
        let idem_key = params
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(key) = idem_key {
            match self
                .store
                .reserve_send_idempotency(&params.bot_id, plugin_id, &target_key, key, now_unix)
                .await?
            {
                SendIdempotencyReserve::Acquired => {}
                SendIdempotencyReserve::AlreadySent(rec) => {
                    return Ok(QqSendResult {
                        message_id: rec.message_id,
                        timestamp: rec.timestamp,
                        rendered_mode: parse_render_mode(&rec.rendered_mode),
                        queued_to_inbox: false,
                        inbox_item_id: None,
                    });
                }
                SendIdempotencyReserve::InFlightOrUncertain => {
                    return Err(CoreError::DeliveryUncertain {
                        idempotency_key: key.to_owned(),
                    });
                }
            }
        }

        // 0.5 借道被动回复：群/C2C 主动推送若有 270s 内的用户消息锚点，优先被动投递，不占主动配额。
        if is_proactive
            && let Some((resp, actual_mode)) = self
                .try_send_via_passive_anchor(bot, params, effective_mode, now_unix)
                .await
        {
            return Ok(self
                .finish_send_success(
                    plugin_id,
                    params,
                    &target_key,
                    idem_key,
                    resp,
                    actual_mode,
                    effective_mode,
                    now,
                )
                .await);
        }

        // 0.6 暂存等待：群/C2C 允许入队的主动通知在无可借道的消息时先暂存，等有人说话再一并发出。
        if is_proactive
            && params.enqueue_on_quota_exceeded
            && self.quota.defer_until_activity
            && matches!(
                params.target,
                MessageTarget::Group { .. } | MessageTarget::C2c { .. }
            )
        {
            if let Some(key) = idem_key {
                let _ = self
                    .store
                    .release_send_idempotency(&params.bot_id, plugin_id, &target_key, key)
                    .await;
            }
            return self
                .enqueue_inbox(
                    plugin_id,
                    params,
                    effective_mode,
                    SendPriority::Realtime,
                    now_unix,
                )
                .await;
        }

        // 1. 被动回复：原子递增 `msg_seq` 并校验 5min 窗口；主动推送：校验并预扣周期配额。
        let mut consumed_quota: Option<(String, String)> = None;
        let msg_seq = if is_proactive {
            let period_key = proactive_period_key(&params.target, now);
            let limit = self.quota.effective_limit(&params.bot_id, &params.target);
            let quota_res = self
                .store
                .try_consume_quota(&params.bot_id, &target_key, &period_key, limit, now_unix)
                .await;
            let outcome = match quota_res {
                Ok(o) => o,
                Err(err) => {
                    if let Some(key) = idem_key {
                        let _ = self
                            .store
                            .release_send_idempotency(&params.bot_id, plugin_id, &target_key, key)
                            .await;
                    }
                    return Err(err);
                }
            };
            match outcome {
                QuotaConsumeOutcome::Allowed { .. } => {
                    consumed_quota = Some((target_key.clone(), period_key));
                }
                QuotaConsumeOutcome::Exceeded { .. } => {
                    if let Some(key) = idem_key {
                        let _ = self
                            .store
                            .release_send_idempotency(&params.bot_id, plugin_id, &target_key, key)
                            .await;
                    }
                    if params.enqueue_on_quota_exceeded {
                        self.record_metric_at(&params.bot_id, METRIC_WARNINGS, now)
                            .await;
                        return self
                            .enqueue_inbox(
                                plugin_id,
                                params,
                                effective_mode,
                                SendPriority::Realtime,
                                now_unix,
                            )
                            .await;
                    }
                    self.record_metric_at(&params.bot_id, METRIC_ERRORS, now)
                        .await;
                    return Err(CoreError::QuotaExceeded {
                        bot_id: params.bot_id.clone(),
                        target_key,
                        period_key,
                        limit,
                    });
                }
            }
            None
        } else {
            let seq_key = reply_msg_id
                .map(|m| format!("msg:{m}"))
                .or_else(|| reply_event_id.map(|e| format!("evt:{e}")))
                .expect("passive branch requires msg_id or event_id");
            let seq = match self
                .store
                .next_msg_seq(&params.bot_id, &seq_key, PASSIVE_MSG_TTL_SECS, now_unix)
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    if let Some(key) = idem_key {
                        let _ = self
                            .store
                            .release_send_idempotency(&params.bot_id, plugin_id, &target_key, key)
                            .await;
                    }
                    return Err(err);
                }
            };
            Some(seq)
        };

        let reply_ctx = ReplyContext {
            msg_id: if is_proactive { None } else { reply_msg_id },
            event_id: if is_proactive { None } else { reply_event_id },
            msg_seq,
        };

        let send_res = self
            .dispatch_body(bot, params, effective_mode, reply_ctx)
            .await;

        match send_res {
            Ok((resp, actual_mode)) => Ok(self
                .finish_send_success(
                    plugin_id,
                    params,
                    &target_key,
                    idem_key,
                    resp,
                    actual_mode,
                    effective_mode,
                    now,
                )
                .await),
            Err(err) => {
                let uncertain = is_delivery_uncertain(&err);
                if let Some(key) = idem_key {
                    if uncertain {
                        let _ = self
                            .store
                            .mark_send_idempotency_uncertain(
                                &params.bot_id,
                                plugin_id,
                                &target_key,
                                key,
                                now_unix,
                            )
                            .await;
                    } else {
                        let _ = self
                            .store
                            .release_send_idempotency(&params.bot_id, plugin_id, &target_key, key)
                            .await;
                    }
                }
                // 上游返回配额/频控错误且允许入队：自动转存待读收件箱；
                // 若为明确未送达的瞬时故障（非不确定送达），退还预扣的 1 次本地配额。
                if let Some((q_target_key, period_key)) = consumed_quota {
                    if is_upstream_quota_error(&err) {
                        if params.enqueue_on_quota_exceeded {
                            self.record_metric_at(&params.bot_id, METRIC_WARNINGS, now)
                                .await;
                            return self
                                .enqueue_inbox(
                                    plugin_id,
                                    params,
                                    effective_mode,
                                    SendPriority::Realtime,
                                    now_unix,
                                )
                                .await;
                        }
                    } else if !uncertain {
                        let _ = self
                            .store
                            .refund_quota(&params.bot_id, &q_target_key, &period_key, now_unix)
                            .await;
                        // 失败回退：群/C2C 主动推送明确失败时转入队列，等有人说话再以被动回复补发。
                        if params.enqueue_on_quota_exceeded
                            && self.quota.flush_inbox_on_activity
                            && matches!(
                                params.target,
                                MessageTarget::Group { .. } | MessageTarget::C2c { .. }
                            )
                        {
                            tracing::warn!(
                                bot_id = %params.bot_id,
                                error = %err,
                                "proactive send failed; queued for passive retry on next message"
                            );
                            self.record_metric_at(&params.bot_id, METRIC_WARNINGS, now)
                                .await;
                            return self
                                .enqueue_inbox(
                                    plugin_id,
                                    params,
                                    effective_mode,
                                    SendPriority::Realtime,
                                    now_unix,
                                )
                                .await;
                        }
                    }
                }
                self.record_metric_at(&params.bot_id, METRIC_ERRORS, now)
                    .await;
                Err(err)
            }
        }
    }

    /// 发信成功收尾：提交幂等回执、记录发信与降级指标。
    #[allow(clippy::too_many_arguments)]
    async fn finish_send_success(
        &self,
        plugin_id: &str,
        params: &QqSendParams,
        target_key: &str,
        idem_key: Option<&str>,
        resp: SendMessageResponse,
        actual_mode: RenderMode,
        effective_mode: RenderMode,
        now: DateTime<Utc>,
    ) -> QqSendResult {
        let now_unix = now.timestamp();
        let message_id = (!resp.id.is_empty()).then_some(resp.id);
        let timestamp = (!resp.timestamp.is_empty()).then_some(resp.timestamp);
        if let Some(key) = idem_key
            && let Err(err) = self
                .store
                .complete_send_idempotency(
                    &params.bot_id,
                    plugin_id,
                    target_key,
                    key,
                    message_id.clone(),
                    timestamp.clone(),
                    render_mode_to_str(actual_mode),
                    now_unix,
                )
                .await
        {
            tracing::error!(
                bot_id = %params.bot_id,
                plugin_id,
                error = %err,
                "sent message but failed to commit send_idempotency=sent; keeping in_flight fence"
            );
        }
        self.record_metric_at(&params.bot_id, METRIC_MSG_SENT, now)
            .await;
        if matches!(params.body, MessageBody::Card(_))
            && effective_mode == RenderMode::Auto
            && actual_mode != RenderMode::NativeMarkdown
        {
            self.record_metric_at(&params.bot_id, METRIC_WARNINGS, now)
                .await;
        }
        QqSendResult {
            message_id,
            timestamp,
            rendered_mode: actual_mode,
            queued_to_inbox: false,
            inbox_item_id: None,
        }
    }

    /// 透传 `qq.interaction_ack`。
    pub async fn ack_interaction(
        &self,
        params: &QqInteractionAckParams,
    ) -> Result<QqInteractionAckResult, CoreError> {
        let client = self.client(&params.bot_id)?;
        client
            .ack_interaction(&params.interaction_id, params.code)
            .await?;
        Ok(QqInteractionAckResult { ack: true })
    }

    /// 透传 `qq.recall`。
    pub async fn recall(&self, params: &QqRecallParams) -> Result<QqRecallResult, CoreError> {
        let client = self.client(&params.bot_id)?;
        match &params.target {
            MessageTarget::Group { group_openid } => {
                client
                    .recall_group_message(group_openid, &params.message_id)
                    .await?;
            }
            MessageTarget::C2c { openid } => {
                client
                    .recall_c2c_message(openid, &params.message_id)
                    .await?;
            }
            MessageTarget::Channel { channel_id } => {
                client
                    .recall_channel_message(channel_id, &params.message_id, params.hide_tip)
                    .await?;
            }
            MessageTarget::DirectMessage { .. } => {
                return Err(CoreError::Validation(
                    "direct_message recall is not supported by QQ OpenAPI v2".to_owned(),
                ));
            }
        }
        Ok(QqRecallResult { recalled: true })
    }

    /// 透传 `qq.moderate`（群管/频道禁言与入群审批）。
    pub async fn moderate(&self, params: &QqModerateParams) -> Result<QqModerateResult, CoreError> {
        let client = self.client(&params.bot_id)?;
        match &params.action {
            ModerateAction::MuteGroupMember {
                group_openid,
                member_openid,
                mute_seconds,
            } => {
                client
                    .mute_group_member(&MuteGroupMemberRequest {
                        group_openid: group_openid.clone(),
                        member_openid: member_openid.clone(),
                        mute_seconds: *mute_seconds,
                    })
                    .await?;
            }
            ModerateAction::MuteGroupAll {
                group_openid,
                mute,
                mute_seconds,
            } => {
                client
                    .mute_group_all(&MuteGroupAllRequest {
                        group_openid: group_openid.clone(),
                        mute: *mute,
                        mute_seconds: *mute_seconds,
                    })
                    .await?;
            }
            ModerateAction::HandleGroupJoinRequest {
                group_openid,
                request_id,
                user_openid,
                decision,
                reason,
            } => {
                client
                    .handle_group_join_request(&GroupJoinApprovalRequest {
                        request_id: request_id.clone(),
                        group_openid: group_openid.clone(),
                        user_openid: user_openid.clone(),
                        decision: *decision,
                        reason: reason.clone(),
                    })
                    .await?;
            }
            ModerateAction::MuteGuildMember {
                guild_id,
                user_id,
                mute_seconds,
            } => {
                client
                    .mute_guild_member(guild_id, user_id, &MuteRequest::for_seconds(*mute_seconds))
                    .await?;
            }
            ModerateAction::MuteGuildAll {
                guild_id,
                mute_seconds,
            } => {
                client
                    .mute_guild_all(guild_id, &MuteRequest::for_seconds(*mute_seconds))
                    .await?;
            }
        }
        Ok(QqModerateResult { ok: true })
    }

    fn bot(&self, bot_id: &str) -> Result<&BotRuntime, CoreError> {
        self.bots.get(bot_id).ok_or_else(|| {
            CoreError::NotFound(format!("bot `{bot_id}` not configured or disabled"))
        })
    }

    async fn dispatch_body(
        &self,
        bot: &BotRuntime,
        params: &QqSendParams,
        effective_mode: RenderMode,
        reply: ReplyContext<'_>,
    ) -> Result<(SendMessageResponse, RenderMode), CoreError> {
        match &params.body {
            MessageBody::Text(text) => {
                let resp = send_text_target(&bot.client, &params.target, text, reply).await?;
                Ok((resp, RenderMode::PlainText))
            }
            MessageBody::RawMarkdown { markdown, keyboard } => {
                let resp = send_markdown_target(
                    &bot.client,
                    &params.target,
                    markdown.clone(),
                    keyboard.clone(),
                    reply,
                )
                .await?;
                let mode = if markdown.custom_template_id.is_some() {
                    RenderMode::TemplateMarkdown
                } else {
                    RenderMode::NativeMarkdown
                };
                Ok((resp, mode))
            }
            MessageBody::Media { media_id, caption } => {
                let media_svc = self.media.as_ref().ok_or_else(|| {
                    CoreError::Media("MediaService is not attached to SendPipeline".to_owned())
                })?;
                let resp = match &params.target {
                    MessageTarget::Group { group_openid } => {
                        let file_info = media_svc
                            .resolve_file_info(&bot.id, &params.target, media_id, &bot.client)
                            .await?;
                        let mut req = SendMessageRequest::media(file_info);
                        if let Some(cap) = caption.as_deref().filter(|s| !s.is_empty()) {
                            req.content = Some(cap.to_owned());
                        }
                        apply_reply_v2(&mut req, reply);
                        bot.client.send_group_message(group_openid, &req).await?
                    }
                    MessageTarget::C2c { openid } => {
                        let file_info = media_svc
                            .resolve_file_info(&bot.id, &params.target, media_id, &bot.client)
                            .await?;
                        let mut req = SendMessageRequest::media(file_info);
                        if let Some(cap) = caption.as_deref().filter(|s| !s.is_empty()) {
                            req.content = Some(cap.to_owned());
                        }
                        apply_reply_v2(&mut req, reply);
                        bot.client.send_c2c_message(openid, &req).await?
                    }
                    MessageTarget::Channel { channel_id } => {
                        let signed = media_svc.create_signed_url(media_id, None).await?;
                        let req = SendChannelMessageRequest {
                            content: caption.clone(),
                            image: Some(signed.url),
                            msg_id: reply.msg_id.map(ToOwned::to_owned),
                            event_id: reply.event_id.map(ToOwned::to_owned),
                            ..Default::default()
                        };
                        bot.client.send_channel_message(channel_id, &req).await?
                    }
                    MessageTarget::DirectMessage { guild_id } => {
                        let signed = media_svc.create_signed_url(media_id, None).await?;
                        let req = SendChannelMessageRequest {
                            content: caption.clone(),
                            image: Some(signed.url),
                            msg_id: reply.msg_id.map(ToOwned::to_owned),
                            event_id: reply.event_id.map(ToOwned::to_owned),
                            ..Default::default()
                        };
                        bot.client.send_dms_message(guild_id, &req).await?
                    }
                };
                Ok((resp, RenderMode::PlainText))
            }
            MessageBody::Card(card) => {
                card.validate()
                    .map_err(|e| CoreError::Validation(e.to_string()))?;
                send_card_with_downgrade(bot, &params.target, card, effective_mode, reply).await
            }
        }
    }

    async fn record_metric_at(&self, bot_id: &str, metric_key: &str, now: DateTime<Utc>) {
        if let Err(err) = self.store.increment_metric(bot_id, metric_key, 1).await {
            tracing::debug!(bot_id, metric_key, error = %err, "failed to record sender metric");
        }
        cmd_ctx::attribute_sender_metric(&self.store, bot_id, metric_key, now);
    }

    async fn enqueue_inbox(
        &self,
        plugin_id: &str,
        params: &QqSendParams,
        rendered_mode: RenderMode,
        priority: SendPriority,
        now_unix: i64,
    ) -> Result<QqSendResult, CoreError> {
        let target_json = serde_json::to_string(&params.target)
            .map_err(|e| CoreError::Validation(format!("serialize target: {e}")))?;
        let body_json = serde_json::to_string(&params.body)
            .map_err(|e| CoreError::Validation(format!("serialize body: {e}")))?;
        let title = extract_body_title(&params.body);
        let id = format!("inb_{}", Uuid::new_v4().simple());

        let stored_id = self
            .store
            .enqueue_pending_notification(NewPendingNotification {
                id,
                bot_id: params.bot_id.clone(),
                target_json,
                plugin_id: plugin_id.to_owned(),
                priority: priority.as_str().to_owned(),
                title,
                body_json,
                dedup_key: params.idempotency_key.clone(),
                created_at: now_unix,
            })
            .await?;

        Ok(QqSendResult {
            message_id: None,
            timestamp: None,
            rendered_mode,
            queued_to_inbox: true,
            inbox_item_id: Some(stored_id),
        })
    }
}

#[derive(Clone, Copy)]
struct ReplyContext<'a> {
    msg_id: Option<&'a str>,
    event_id: Option<&'a str>,
    msg_seq: Option<u32>,
}

/// 计算主动消息配额周期键：群/C2C 为 `month:YYYY-MM`，频道/私信为 `day:YYYY-MM-DD`。
#[must_use]
pub fn proactive_period_key(target: &MessageTarget, now: DateTime<Utc>) -> String {
    match target {
        MessageTarget::Group { .. } | MessageTarget::C2c { .. } => {
            format!("month:{:04}-{:02}", now.year(), now.month())
        }
        MessageTarget::Channel { .. } | MessageTarget::DirectMessage { .. } => {
            format!("day:{:04}-{:02}-{:02}", now.year(), now.month(), now.day())
        }
    }
}

fn resolve_render_mode(body: &MessageBody, requested: RenderMode, bot: &BotRuntime) -> RenderMode {
    match body {
        MessageBody::Card(_) => {
            if requested == RenderMode::Auto {
                bot.default_render_mode
            } else {
                requested
            }
        }
        MessageBody::RawMarkdown { markdown, .. } => {
            if markdown.custom_template_id.is_some() {
                RenderMode::TemplateMarkdown
            } else {
                RenderMode::NativeMarkdown
            }
        }
        MessageBody::Text(_) | MessageBody::Media { .. } => RenderMode::PlainText,
    }
}

/// 三级自动渲染降级：`NativeMarkdown` → `TemplateMarkdown`（若配置模板）→ `PlainText`。
async fn send_card_with_downgrade(
    bot: &BotRuntime,
    target: &MessageTarget,
    card: &CardSpec,
    mode: RenderMode,
    reply: ReplyContext<'_>,
) -> Result<(SendMessageResponse, RenderMode), CoreError> {
    match mode {
        RenderMode::PlainText => {
            let text = card.render_plain_text();
            let resp = send_text_target(&bot.client, target, &text, reply).await?;
            Ok((resp, RenderMode::PlainText))
        }
        RenderMode::NativeMarkdown => {
            let (md, kb) = card.render_native_markdown();
            let resp = send_markdown_target(&bot.client, target, md, kb, reply).await?;
            Ok((resp, RenderMode::NativeMarkdown))
        }
        RenderMode::TemplateMarkdown => {
            let tid = bot.markdown_template_id.as_deref().ok_or_else(|| {
                CoreError::Config(format!(
                    "bot `{}` requires `markdown_template_id` for TemplateMarkdown mode",
                    bot.id
                ))
            })?;
            let (md, kb) = card.render_template_markdown(tid, &bot.template_param_mapping);
            let resp = send_markdown_target(&bot.client, target, md, kb, reply).await?;
            Ok((resp, RenderMode::TemplateMarkdown))
        }
        RenderMode::Auto => {
            let (native_md, native_kb) = card.render_native_markdown();
            match send_markdown_target(&bot.client, target, native_md, native_kb, reply).await {
                Ok(resp) => Ok((resp, RenderMode::NativeMarkdown)),
                Err(err) if err.is_markdown_unsupported() => {
                    tracing::debug!(
                        bot_id = %bot.id,
                        "native markdown rejected by QQ API, attempting downgrade"
                    );
                    if let Some(tid) = bot.markdown_template_id.as_deref() {
                        let (tpl_md, tpl_kb) =
                            card.render_template_markdown(tid, &bot.template_param_mapping);
                        match send_markdown_target(&bot.client, target, tpl_md, tpl_kb, reply).await
                        {
                            Ok(resp) => return Ok((resp, RenderMode::TemplateMarkdown)),
                            Err(tpl_err) if tpl_err.is_markdown_unsupported() => {
                                tracing::debug!(
                                    bot_id = %bot.id,
                                    "template markdown rejected by QQ API, falling back to plain_text"
                                );
                            }
                            Err(tpl_err) => return Err(CoreError::QqApi(tpl_err)),
                        }
                    }
                    let text = card.render_plain_text();
                    let resp = send_text_target(&bot.client, target, &text, reply).await?;
                    Ok((resp, RenderMode::PlainText))
                }
                Err(err) => Err(CoreError::QqApi(err)),
            }
        }
    }
}

async fn send_text_target(
    client: &QqClient,
    target: &MessageTarget,
    text: &str,
    reply: ReplyContext<'_>,
) -> Result<SendMessageResponse, qq_official_client::QqApiError> {
    match target {
        MessageTarget::Group { group_openid } => {
            let mut req = SendMessageRequest::text(text);
            apply_reply_v2(&mut req, reply);
            client.send_group_message(group_openid, &req).await
        }
        MessageTarget::C2c { openid } => {
            let mut req = SendMessageRequest::text(text);
            apply_reply_v2(&mut req, reply);
            client.send_c2c_message(openid, &req).await
        }
        MessageTarget::Channel { channel_id } => {
            let req = SendChannelMessageRequest {
                content: Some(text.to_owned()),
                msg_id: reply.msg_id.map(ToOwned::to_owned),
                event_id: reply.event_id.map(ToOwned::to_owned),
                ..Default::default()
            };
            client.send_channel_message(channel_id, &req).await
        }
        MessageTarget::DirectMessage { guild_id } => {
            let req = SendChannelMessageRequest {
                content: Some(text.to_owned()),
                msg_id: reply.msg_id.map(ToOwned::to_owned),
                event_id: reply.event_id.map(ToOwned::to_owned),
                ..Default::default()
            };
            client.send_dms_message(guild_id, &req).await
        }
    }
}

async fn send_markdown_target(
    client: &QqClient,
    target: &MessageTarget,
    markdown: MarkdownPayload,
    keyboard: Option<KeyboardPayload>,
    reply: ReplyContext<'_>,
) -> Result<SendMessageResponse, qq_official_client::QqApiError> {
    match target {
        MessageTarget::Group { group_openid } => {
            let mut req = SendMessageRequest::markdown(markdown, keyboard);
            apply_reply_v2(&mut req, reply);
            client.send_group_message(group_openid, &req).await
        }
        MessageTarget::C2c { openid } => {
            let mut req = SendMessageRequest::markdown(markdown, keyboard);
            apply_reply_v2(&mut req, reply);
            client.send_c2c_message(openid, &req).await
        }
        MessageTarget::Channel { channel_id } => {
            let req = SendChannelMessageRequest {
                markdown: Some(markdown),
                keyboard,
                msg_id: reply.msg_id.map(ToOwned::to_owned),
                event_id: reply.event_id.map(ToOwned::to_owned),
                ..Default::default()
            };
            client.send_channel_message(channel_id, &req).await
        }
        MessageTarget::DirectMessage { guild_id } => {
            let req = SendChannelMessageRequest {
                markdown: Some(markdown),
                keyboard,
                msg_id: reply.msg_id.map(ToOwned::to_owned),
                event_id: reply.event_id.map(ToOwned::to_owned),
                ..Default::default()
            };
            client.send_dms_message(guild_id, &req).await
        }
    }
}

fn apply_reply_v2(req: &mut SendMessageRequest, reply: ReplyContext<'_>) {
    if let Some(msg_id) = reply.msg_id {
        req.msg_id = Some(msg_id.to_owned());
    }
    if let Some(event_id) = reply.event_id {
        req.event_id = Some(event_id.to_owned());
    }
    if let Some(seq) = reply.msg_seq {
        req.msg_seq = Some(seq);
    }
}

fn is_upstream_quota_error(err: &CoreError) -> bool {
    matches!(err, CoreError::QqApi(api_err) if api_err.is_quota_exceeded())
}

fn extract_body_title(body: &MessageBody) -> String {
    match body {
        MessageBody::Card(card) => card.title.clone(),
        MessageBody::Text(text) => text.chars().take(80).collect(),
        MessageBody::Media { media_id, caption } => caption
            .clone()
            .unwrap_or_else(|| format!("[media:{media_id}]")),
        MessageBody::RawMarkdown { markdown, .. } => markdown
            .content
            .as_deref()
            .and_then(|c| c.lines().next())
            .map(|l| l.chars().take(80).collect())
            .unwrap_or_else(|| "[markdown]".to_owned()),
    }
}
