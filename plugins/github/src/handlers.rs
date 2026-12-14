//! 插件事件调度上下文、三通道通知投递、聚合推送与公共辅助函数。

mod commands;
mod identity;
mod interactions;
mod verify;
mod workflow_batch;

pub use workflow_batch::BatchTiming;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bot_plugin_sdk::{HostClient, SdkError};
use bot_rpc_schema::{
    CronTriggerParams, CronTriggerResult, DispatchOutcome, EventDispatchParams, EventEnvelope,
    GithubAsUserActionResult, HttpForwardParams, HttpForwardResult, WebhookGithubParams,
    WebhookGithubResult, error_codes,
};
use chrono::Utc;
use qq_official_types::{CardSpec, CardTone, MessageTarget, truncate_chars};
use reqwest::Client;
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::cards::{CommentCardData, PushCommit, build_notice_card};
use crate::command::TargetRef;
use crate::diffstat::{CompareCache, fetch_compare};
use crate::image_render::{GithubImageCardPayload, send_proactive_github_image_or_card};
use crate::poller::{PollOutcome, poll_subscription};
use crate::store::{GithubStore, ShortRefKind, Subscription};
use crate::target_filter::ReleaseOnlyTargets;
use crate::webhook::{
    ManualWebhookVerdict, ParsedEventKind, ParsedGithubEvent, json_http_response,
    parse_webhook_event, verify_and_parse_manual_webhook,
};
use workflow_batch::{BufferedRun, WorkflowBatcher};

pub(super) const DEFAULT_CONFIRM_TTL_SECS: i64 = 300;
pub(super) const QUICK_REPLY_TTL_SECS: u64 = 120;
/// 发布 Release 时 GitHub 会同时推送 `create`(tag)；新 tag 通知延迟该时长后再发，以便与 Release 去重。
const TAG_RELEASE_DEDUP_DELAY: Duration = Duration::from_secs(20);
/// Release 已通知记录的保留时长（秒）。
const RELEASE_TAG_MEMO_SECS: i64 = 600;
/// 通过 `/gh r` 发出回复后的回调去重窗口（秒），覆盖 Webhook 与轮询延迟。
const BOT_REPLY_DEDUP_MEMO_SECS: i64 = 600;

/// 插件共享上下文。
#[derive(Clone)]
pub struct PluginContext {
    pub store: GithubStore,
    pub http: Client,
    pub github_api_base: String,
    /// push 卡片 compare 统计缓存（key 含 repo 与两端 SHA，事件重复投递时复用）。
    compare_cache: CompareCache,
    /// 只收发版的群（交流群）：除 release 外的事件在投递口直接拦掉。
    release_only: ReleaseOnlyTargets,
    released_tags: Arc<Mutex<HashMap<String, i64>>>,
    /// 机器人刚通过 `/gh r` 发出的回复去重表（按目标会话 + 评论 URL / 正文去重，避免与 Webhook 回调重复刷屏）。
    recent_bot_replies: Arc<Mutex<HashMap<String, i64>>>,
    /// 同提交 workflow_run 合并缓冲（内部为 `Arc<Mutex<..>>`，克隆共享）。
    workflow_batches: WorkflowBatcher<BufferedRun>,
}

impl PluginContext {
    #[must_use]
    pub fn new(store: GithubStore, http: Client, github_api_base: String) -> Self {
        Self::with_workflow_batch_timing(store, http, github_api_base, BatchTiming::default())
    }

    /// 与 [`Self::new`] 相同，但可注入工作流合并的防抖时长（供测试使用短时长）。
    #[must_use]
    pub fn with_workflow_batch_timing(
        store: GithubStore,
        http: Client,
        github_api_base: String,
        timing: BatchTiming,
    ) -> Self {
        Self {
            store,
            http,
            github_api_base,
            compare_cache: CompareCache::default(),
            release_only: ReleaseOnlyTargets::from_env(),
            released_tags: Arc::new(Mutex::new(HashMap::new())),
            recent_bot_replies: Arc::new(Mutex::new(HashMap::new())),
            workflow_batches: WorkflowBatcher::new(timing),
        }
    }

    pub(super) fn mark_bot_reply_keys(&self, keys: &[String]) {
        if keys.is_empty() {
            return;
        }
        let now = Utc::now().timestamp();
        let mut guard = self
            .recent_bot_replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|_, ts| now.saturating_sub(*ts) <= BOT_REPLY_DEDUP_MEMO_SECS);
        for key in keys {
            guard.insert(key.clone(), now);
        }
    }

    pub(super) fn unmark_bot_reply_keys(&self, keys: &[String]) {
        if keys.is_empty() {
            return;
        }
        let mut guard = self
            .recent_bot_replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for key in keys {
            guard.remove(key);
        }
    }

    fn is_recent_bot_reply(&self, target: &MessageTarget, data: &CommentCardData) -> bool {
        let now = Utc::now().timestamp();
        let mut guard = self
            .recent_bot_replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|_, ts| now.saturating_sub(*ts) <= BOT_REPLY_DEDUP_MEMO_SECS);
        if !data.html_url.trim().is_empty() {
            let url_key = bot_reply_url_key(target, &data.html_url);
            if guard.contains_key(&url_key) {
                return true;
            }
        }
        let body_key = bot_reply_body_key(target, &data.repo, data.number, &data.body);
        guard.contains_key(&body_key)
    }

    fn mark_release_notified(&self, key: String) {
        let now = Utc::now().timestamp();
        let mut guard = self
            .released_tags
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|_, ts| now.saturating_sub(*ts) <= RELEASE_TAG_MEMO_SECS);
        guard.insert(key, now);
    }

    fn was_release_notified(&self, key: &str) -> bool {
        let now = Utc::now().timestamp();
        let guard = self
            .released_tags
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(key)
            .is_some_and(|ts| now.saturating_sub(*ts) <= RELEASE_TAG_MEMO_SECS)
    }

    /// 处理无空格顶层快捷指令（如 `/gh-verify`、`/gh-confirm`、`/gh-check`、`/gh-repos`），
    /// 直接复用既有 `/gh` 分发与纵深 RBAC 逻辑，避免复制业务代码。
    pub async fn handle_shortcut_command(
        &self,
        client: HostClient,
        mut params: EventDispatchParams,
        subcommand: &str,
        forward_args: bool,
    ) -> Result<DispatchOutcome, SdkError> {
        let composed = if forward_args {
            let extra = params.command_args.as_deref().unwrap_or("").trim();
            if extra.is_empty() {
                subcommand.to_owned()
            } else {
                format!("{subcommand} {extra}")
            }
        } else {
            subcommand.to_owned()
        };
        params.command_args = Some(composed);
        self.handle_command(client, params).await
    }

    /// 处理宿主转发的 GitHub App Installation Webhook（`webhook.github`）。
    pub async fn handle_app_webhook(
        &self,
        client: HostClient,
        params: WebhookGithubParams,
    ) -> Result<WebhookGithubResult, SdkError> {
        let ts = if params.received_at.is_empty() {
            Utc::now().format("%Y-%m-%d %H:%M UTC").to_string()
        } else {
            params.received_at.clone()
        };
        let Some(parsed) = parse_webhook_event(&params.event, &params.payload, &ts) else {
            // 线上排查「为什么没推送」时需要区分「事件未解析」与「无匹配订阅」，故两条路径都留 info 日志。
            info!(
                event = %params.event,
                delivery_id = %params.delivery_id,
                parsed = false,
                "app webhook ignored: event not parsed into a notice"
            );
            return Ok(WebhookGithubResult { accepted: true });
        };

        let subs = self
            .store
            .find_app_webhook_subscriptions(&parsed.repo_full_name)
            .map_err(|e| SdkError::Handler(e.to_string()))?;
        let matched: Vec<_> = subs
            .into_iter()
            .filter(|sub| sub.accepts_event(&parsed.event_type))
            .collect();
        info!(
            event = %params.event,
            delivery_id = %params.delivery_id,
            repo = %parsed.repo_full_name,
            parsed = true,
            matched_subscriptions = matched.len(),
            "app webhook parsed"
        );
        for sub in matched {
            self.deliver_event(&client, &sub, &parsed).await;
        }
        Ok(WebhookGithubResult { accepted: true })
    }

    /// 处理单仓手工 Webhook（`http.forward`: `POST /webhook/{sub_id}`）。
    pub async fn handle_http_forward(
        &self,
        client: HostClient,
        params: HttpForwardParams,
    ) -> Result<HttpForwardResult, SdkError> {
        match verify_and_parse_manual_webhook(&self.store, &params) {
            ManualWebhookVerdict::Rejected(resp) => Ok(resp),
            ManualWebhookVerdict::Accepted {
                subscription,
                event,
            } => {
                if let Some(parsed) = event {
                    if subscription.accepts_event(&parsed.event_type) {
                        self.deliver_event(&client, &subscription, &parsed).await;
                    }
                }
                Ok(json_http_response(200, json!({ "accepted": true })))
            }
        }
    }

    /// 处理定时任务（公开仓 ETag 轮询 & 聚合摘要推送）。
    pub async fn handle_cron(
        &self,
        client: HostClient,
        params: CronTriggerParams,
    ) -> Result<CronTriggerResult, SdkError> {
        match params.cron_id.as_str() {
            "poll_public" => self.run_poll_cycle(&client).await,
            "flush_digests" => self.flush_pending_digests(&client).await,
            other => warn!(cron_id = %other, "ignoring unknown cron trigger"),
        }
        Ok(CronTriggerResult { ok: true })
    }

    /// 轮询所有公开仓订阅并投递新事件。
    pub async fn run_poll_cycle(&self, client: &HostClient) {
        let subs = match self.store.list_poll_subscriptions() {
            Ok(s) => s,
            Err(err) => {
                warn!(error = %err, "failed to load poll subscriptions");
                return;
            }
        };
        for sub in subs {
            match poll_subscription(&self.http, &self.github_api_base, &self.store, &sub).await {
                Ok(PollOutcome::NotModified) => {}
                Ok(PollOutcome::Seeded {
                    latest_event_id, ..
                }) => {
                    info!(repo = %sub.repo_full_name, latest = ?latest_event_id, "seeded public poll cursor");
                }
                Ok(PollOutcome::NewEvents { events, .. }) => {
                    for ev in events {
                        self.deliver_event(client, &sub, &ev).await;
                    }
                }
                Err(err) => {
                    warn!(repo = %sub.repo_full_name, error = %err, "public repo ETag poll failed");
                }
            }
        }
    }

    /// 历史遗留的聚合摘要队列：已改为全量实时推送，残留条目直接标记完成，不再发送「订阅动态汇总」。
    pub async fn flush_pending_digests(&self, _client: &HostClient) {
        let items = match self.store.list_unflushed_digests() {
            Ok(v) if !v.is_empty() => v,
            Ok(_) => return,
            Err(err) => {
                warn!(error = %err, "failed to list pending digests");
                return;
            }
        };
        let ids: Vec<i64> = items.iter().map(|i| i.id).collect();
        if let Err(err) = self.store.mark_digests_flushed(&ids) {
            warn!(error = %err, "failed to discard legacy digest items");
        } else {
            info!(
                count = ids.len(),
                "discarded legacy digest items (realtime-only delivery)"
            );
        }
    }

    async fn deliver_event(&self, client: &HostClient, sub: &Subscription, ev: &ParsedGithubEvent) {
        // 交流群只收发版通知：在进入标签延迟、workflow 合并缓冲之前就拦掉。
        if !self.release_only.allows(&sub.target, &ev.event_type) {
            info!(
                sub_id = sub.id,
                repo = %ev.repo_full_name,
                event = %ev.event_type,
                "skip notice: target group is release-only"
            );
            return;
        }
        // 分支过滤（支持 `/gh watch owner/repo --branches main,!wip/*`）
        let branch_opt = match &ev.kind {
            ParsedEventKind::Push(d) => Some(d.branch.as_str()),
            ParsedEventKind::Workflow(d) => Some(d.branch.as_str()),
            _ => None,
        };
        if let Some(branch) = branch_opt
            && !sub.accepts_branch(branch)
        {
            info!(
                sub_id = sub.id,
                repo = %ev.repo_full_name,
                event = %ev.event_type,
                branch,
                "skip notice: branch filtered by subscription"
            );
            return;
        }
        match &ev.kind {
            ParsedEventKind::Tag(tag) => {
                let key = release_tag_key(&ev.repo_full_name, &tag.tag_name);
                let ctx = self.clone();
                let client = client.clone();
                let sub = sub.clone();
                let ev = ev.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(TAG_RELEASE_DEDUP_DELAY).await;
                    if ctx.was_release_notified(&key) {
                        info!(tag = %key, "skip tag notice: covered by release notice");
                        return;
                    }
                    ctx.deliver_event_now(&client, &sub, &ev).await;
                });
                return;
            }
            ParsedEventKind::Release(rel) => {
                self.mark_release_notified(release_tag_key(&ev.repo_full_name, &rel.tag_name));
            }
            // 守卫有副作用：返回 true 表示已入同提交合并缓冲，由定时任务稍后投递。
            ParsedEventKind::Workflow(data)
                if self.buffer_workflow_event(client, sub, ev, data) =>
            {
                return;
            }
            _ => {}
        }
        self.deliver_event_now(client, sub, ev).await;
    }

    /// 立即投递单条事件：统一实时推送，优先发送 GitHub 风格图片，失败自动降级卡片。
    async fn deliver_event_now(
        &self,
        client: &HostClient,
        sub: &Subscription,
        ev: &ParsedGithubEvent,
    ) {
        let _ = self.deliver_event_now_checked(client, sub, ev).await;
    }

    /// 补齐 push 事件的行级变更统计与缺失的提交列表。
    ///
    /// Public Events 的 PushEvent 只剩 `ref/before/head`，Webhook 虽然有 `commits`
    /// 却不带行级增删；两条通道都只能靠 compare 接口补，拿不到时返回 `None`，
    /// 调用方保留原事件，卡片退化为只显示文件数。
    async fn enrich_push_event(
        &self,
        client: &HostClient,
        ev: &ParsedGithubEvent,
    ) -> Option<ParsedGithubEvent> {
        let ParsedEventKind::Push(data) = &ev.kind else {
            return None;
        };
        if data.has_line_stats() && !data.commits.is_empty() {
            return None;
        }
        let summary = match fetch_compare(
            client,
            &self.compare_cache,
            &data.repo,
            &data.before_sha,
            &data.after_sha,
        )
        .await
        {
            Some(s) => s,
            None => {
                warn!(
                    repo = %data.repo,
                    before = %data.before_sha,
                    after = %data.after_sha,
                    "push compare enrichment failed; card falls back to file count only"
                );
                return None;
            }
        };
        let mut enriched = ev.clone();
        if let ParsedEventKind::Push(push) = &mut enriched.kind {
            push.additions = Some(summary.stat.additions);
            push.deletions = Some(summary.stat.deletions);
            push.changed_files = Some(summary.stat.changed_files);
            push.files_truncated = summary.stat.truncated;
            if push.commits.is_empty() {
                push.commits = summary
                    .commits
                    .iter()
                    .map(|c| PushCommit {
                        sha: c.sha.clone(),
                        message: c.message.clone(),
                        author: c.author.clone(),
                    })
                    .collect();
                push.commits_preview = push
                    .commits
                    .iter()
                    .take(5)
                    .map(|c| format!("• {} {}", c.sha, truncate_chars(&c.message, 64)))
                    .collect();
            }
            push.commit_count = push.commit_count.max(summary.commit_total);
        }
        Some(enriched)
    }

    /// 立即投递单条事件并返回是否已成功送达宿主，供持久化批次清理判断。
    pub(super) async fn deliver_event_now_checked(
        &self,
        client: &HostClient,
        sub: &Subscription,
        ev: &ParsedGithubEvent,
    ) -> bool {
        // 标签延迟投递与 workflow 批次刷新会绕过 `deliver_event`，这里再拦一次。
        if !self.release_only.allows(&sub.target, &ev.event_type) {
            info!(
                sub_id = sub.id,
                repo = %ev.repo_full_name,
                event = %ev.event_type,
                "skip notice: target group is release-only"
            );
            // 返回 true 表示按策略已处理，避免 workflow 批次反复重试同一事件。
            return true;
        }
        // 机器人刚通过 `/gh r` 发出的回复已在指令回执里合并展示「回复成功 + 评论内容 + 链接」，
        // 同一群收到对应的 Webhook/轮询评论回调时直接去重，避免刷两次。
        if let ParsedEventKind::Comment(data) = &ev.kind
            && self.is_recent_bot_reply(&sub.target, data)
        {
            info!(
                sub_id = sub.id,
                repo = %ev.repo_full_name,
                number = data.number,
                "skip comment callback: already confirmed via /gh r reply"
            );
            return true;
        }
        // push 的行级增删与（轮询通道）提交列表都要靠 compare 接口补齐，
        // 补不齐也不阻塞投递，渲染层会降级为只显示文件数。
        let enriched = if matches!(&ev.kind, ParsedEventKind::Push(_)) {
            self.enrich_push_event(client, ev).await
        } else {
            None
        };
        let ev = enriched.as_ref().unwrap_or(ev);
        let (short_id, card) = match ev.materialize_card(&self.store) {
            Ok(pair) => pair,
            Err(err) => {
                warn!(repo = %ev.repo_full_name, error = %err, "failed to materialize event card");
                return true;
            }
        };
        let sid = short_id.unwrap_or(0);
        let payload = match &ev.kind {
            ParsedEventKind::Pr(data) => {
                let mut cloned = data.clone();
                cloned.short_id = sid;
                GithubImageCardPayload::from_pr(&cloned)
            }
            ParsedEventKind::Issue(data) => {
                let mut cloned = data.clone();
                cloned.short_id = sid;
                GithubImageCardPayload::from_issue(&cloned)
            }
            ParsedEventKind::Comment(data) => {
                let mut cloned = data.clone();
                cloned.short_id = sid;
                GithubImageCardPayload::from_comment(&cloned)
            }
            ParsedEventKind::Push(data) => GithubImageCardPayload::from_push(data),
            ParsedEventKind::Workflow(data) => GithubImageCardPayload::from_workflow(data),
            ParsedEventKind::Release(data) => GithubImageCardPayload::from_release(data),
            ParsedEventKind::Tag(data) => GithubImageCardPayload::from_tag(data),
        };
        if let Err(err) = send_proactive_github_image_or_card(
            client,
            &sub.bot_id,
            sub.target.clone(),
            &payload,
            card,
            true,
        )
        .await
        {
            warn!(
                sub_id = sub.id,
                repo = %sub.repo_full_name,
                event = %ev.event_type,
                error = %err,
                "realtime GitHub notice send failed"
            );
            false
        } else {
            info!(
                sub_id = sub.id,
                repo = %sub.repo_full_name,
                event = %ev.event_type,
                "realtime GitHub notice delivered"
            );
            true
        }
    }

    pub(super) fn resolve_ref(
        &self,
        tref: &TargetRef,
        default_kind: ShortRefKind,
    ) -> Result<ResolvedRef, Box<CardSpec>> {
        match tref {
            TargetRef::ShortId(id) => {
                let sref = self
                    .store
                    .get_short_ref(*id)
                    .map_err(|e| {
                        Box::new(build_notice_card(
                            CardTone::Danger,
                            "存储异常",
                            "查询短 ID 失败",
                            e.to_string(),
                            None,
                        ))
                    })?
                    .ok_or_else(|| {
                        Box::new(build_notice_card(
                            CardTone::Warning,
                            "未找到",
                            format!("未找到短 ID #r{id}"),
                            "请核对卡片眉标中的 #rID，或直接使用 owner/repo#编号。",
                            None,
                        ))
                    })?;
                let (owner, repo) = sref.split_repo().ok_or_else(|| {
                    Box::new(build_notice_card(
                        CardTone::Danger,
                        "异常",
                        "短 ID 仓库名异常",
                        &sref.repo_full_name,
                        None,
                    ))
                })?;
                Ok(ResolvedRef {
                    owner: owner.to_owned(),
                    repo: repo.to_owned(),
                    number: sref.number,
                    kind: sref.kind,
                    comment_id: sref.comment_id,
                    short_id: Some(sref.short_id),
                })
            }
            TargetRef::RepoNumber {
                owner,
                repo,
                number,
            } => Ok(ResolvedRef {
                owner: owner.clone(),
                repo: repo.clone(),
                number: *number,
                kind: default_kind,
                comment_id: None,
                short_id: None,
            }),
        }
    }
}

/// Release / Tag 去重键（仓库名小写 + 标签名）。
fn release_tag_key(repo: &str, tag: &str) -> String {
    format!("{}@{}", repo.to_ascii_lowercase(), tag.trim())
}

/// `/gh r` 回复回调去重键（按目标会话 + 评论链接）。
pub(super) fn bot_reply_url_key(target: &MessageTarget, html_url: &str) -> String {
    format!("url|{}|{}", target.target_key(), html_url.trim())
}

/// `/gh r` 回复回调预登记去重键（按目标会话 + 仓库 + 编号 + 正文），用于兜底 Webhook 先于 HTTP 响应到达的竞态。
pub(super) fn bot_reply_body_key(
    target: &MessageTarget,
    repo: &str,
    number: u64,
    body: &str,
) -> String {
    format!(
        "body|{}|{}#{}|{}",
        target.target_key(),
        repo.to_ascii_lowercase(),
        number,
        body.trim()
    )
}

pub(super) struct ResolvedRef {
    pub owner: String,
    pub repo: String,
    pub number: u64,
    pub kind: ShortRefKind,
    pub comment_id: Option<u64>,
    pub short_id: Option<i64>,
}

impl ResolvedRef {
    pub fn short_tag(&self) -> Option<String> {
        self.short_id.map(|id| format!("短编号 #r{id}"))
    }
}

pub(super) struct ConfirmationChallenge {
    pub token: String,
    pub summary: String,
    pub ttl_secs: i64,
    pub expires_hint: String,
}

/// 同时兼容两种宿主二次确认契约：
/// 1. `Ok(result)` 且 `data.needs_confirmation == true`
/// 2. `Err(RpcError { code: CONFIRMATION_REQUIRED (-32014), data: { confirmation_token|confirmation_id, ... } })`
pub(super) fn extract_confirmation_challenge(
    res: &Result<GithubAsUserActionResult, SdkError>,
    fallback_summary: &str,
) -> Option<ConfirmationChallenge> {
    let data = match res {
        Ok(ok) if ok.data.get("needs_confirmation").and_then(Value::as_bool) == Some(true) => {
            &ok.data
        }
        Err(SdkError::Rpc(rpc)) if rpc.code == error_codes::CONFIRMATION_REQUIRED => {
            rpc.data.as_ref()?
        }
        _ => return None,
    };

    let token = data
        .get("confirmation_token")
        .or_else(|| data.get("confirmation_id"))
        .or_else(|| data.get("token"))
        .and_then(Value::as_str)?
        .trim()
        .to_owned();
    if token.is_empty() {
        return None;
    }

    let summary = data
        .get("summary")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback_summary)
        .to_owned();
    let ttl_secs = data
        .get("ttl_seconds")
        .and_then(Value::as_i64)
        .filter(|&v| v > 0 && v <= 3600)
        .unwrap_or(DEFAULT_CONFIRM_TTL_SECS);
    let expires_hint = data
        .get("expires_at")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("{ttl_secs} 秒"));

    Some(ConfirmationChallenge {
        token,
        summary,
        ttl_secs,
        expires_hint,
    })
}

pub(super) fn format_action_done_card(summary: &str, res: &GithubAsUserActionResult) -> CardSpec {
    let who = res.actor_login.as_deref().unwrap_or("已绑定用户");
    build_notice_card(
        CardTone::Success,
        "完成",
        format!("已完成：{summary}"),
        format!("执行身份：@{who} · HTTP {}", res.status),
        Some("已记录至宿主审计日志"),
    )
}

pub(super) fn format_rpc_error_card(title: &str, err: SdkError) -> CardSpec {
    if let SdkError::Rpc(rpc) = &err {
        if rpc.code == error_codes::NOT_BOUND {
            return build_notice_card(
                CardTone::Warning,
                "未绑定",
                "尚未绑定 GitHub 账号",
                "请先发送 /gh bind 完成 OAuth 授权后再执行本人身份操作。",
                None,
            );
        }
        return build_notice_card(
            CardTone::Danger,
            "错误",
            title,
            truncate_chars(&rpc.message, 220),
            Some(&format!("错误码：{}", rpc.code)),
        );
    }
    build_notice_card(
        CardTone::Danger,
        "错误",
        title,
        truncate_chars(&err.to_string(), 220),
        None,
    )
}

pub(super) fn reply_session_key(bot_id: &str, target: &MessageTarget, actor: &str) -> String {
    format!("gh:reply:{bot_id}:{}:{actor}", target.target_key())
}

pub(super) async fn reply_if_target(
    client: &HostClient,
    env: &EventEnvelope,
    card: CardSpec,
) -> Result<(), SdkError> {
    if env.source_target.is_some() {
        client.reply_card(env, card).await?;
    }
    Ok(())
}
