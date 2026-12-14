//! 入站事件异步分发 Worker（内置指令 → 五层 `EventRouter`）与后台定时维护任务。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bot_core::{
    GuardFailPolicy, METRIC_ERRORS, METRIC_SKIPPED, METRIC_WARNINGS, PrimaryRoute,
    beijing_today_str,
};
use bot_rpc_schema::{
    CronTriggerParams, CronTriggerResult, EventDispatchParams, EventDispatchResult, EventEnvelope,
    EventGuardParams, EventGuardResult, GuardAction, MessageBody, PermissionLevel, QqSendParams,
    methods,
};
use chrono::Utc;
use qq_official_types::{CardSpec, CardTone, MessageTarget, QqEvent, RenderMode};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use crate::access_policy::{
    build_level_denied_card, canonicalize_command, enforce_command_access_policy,
    enforce_non_command_access_policy, extract_prefixed_command,
};
use crate::builtin_cmds::try_handle_builtin_checked;
use crate::builtin_interactions::{
    extract_interaction_button_data, is_host_interaction_data, is_super_lifeline_interaction,
    try_handle_host_interaction,
};
use crate::error_handler::{ErrorHandler, HandleCommandErrorInput};
use crate::rate_limit::enforce_command_rate_limit;
use crate::runtime_settings::prepare_event_for_trigger_policy;
use crate::state::HostState;

/// 历史事件去重记录保留时长（7 天）。
const DEDUP_RETENTION_SECS: i64 = 7 * 86_400;
/// 宿主事件分发全局并发上限（防止突发事件无界 `tokio::spawn` 撑爆内存或连接池）。
pub const GLOBAL_MAX_CONCURRENT_DISPATCHES: usize = 64;
/// 停机时等待在途事件与旁路 Observer 排空的最长时间。
const DISPATCH_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// 单插件 manifest 缺失时的保守默认并发上限。
const DEFAULT_PLUGIN_MAX_CONCURRENT: usize = 16;

type PluginSemaphoreMap = Arc<Mutex<HashMap<String, (usize, Arc<Semaphore>)>>>;

/// 全局 + 单插件 `max_concurrent_dispatches` 信号量并发限制器。
#[derive(Clone)]
pub struct DispatchLimiter {
    global_limit: u32,
    global: Arc<Semaphore>,
    per_plugin: PluginSemaphoreMap,
}

impl Default for DispatchLimiter {
    fn default() -> Self {
        Self::new(GLOBAL_MAX_CONCURRENT_DISPATCHES)
    }
}

impl DispatchLimiter {
    /// 创建指定全局并发上限的分发限制器。
    #[must_use]
    pub fn new(global_max: usize) -> Self {
        let clamped = global_max.clamp(1, u32::MAX as usize);
        Self {
            global_limit: u32::try_from(clamped).unwrap_or(64),
            global: Arc::new(Semaphore::new(clamped)),
            per_plugin: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 异步获取 1 张全局并发许可。
    pub async fn acquire_global_owned(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.global).acquire_owned().await.ok()
    }

    /// 非阻塞尝试获取 1 张全局并发许可（用于旁路 Observer，满载时优先保障主路由）。
    #[must_use]
    pub fn try_acquire_global_owned(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.global).try_acquire_owned().ok()
    }

    /// 在超时范围内获取指定插件的 `max_concurrent_dispatches` 许可。
    pub async fn acquire_plugin_owned(
        &self,
        plugin_id: &str,
        max_concurrent: usize,
        timeout: Duration,
    ) -> Option<OwnedSemaphorePermit> {
        let sem = self.plugin_semaphore(plugin_id, max_concurrent.max(1));
        match tokio::time::timeout(timeout, sem.acquire_owned()).await {
            Ok(Ok(permit)) => Some(permit),
            _ => None,
        }
    }

    /// 等待所有通过本限制器借出的全局许可（含主路由与旁路 Observer）全部归还。
    pub async fn drain_all(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.global.acquire_many(self.global_limit))
            .await
            .is_ok_and(|res| res.is_ok())
    }

    fn plugin_semaphore(&self, plugin_id: &str, limit: usize) -> Arc<Semaphore> {
        let mut guard = self
            .per_plugin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((existing_limit, sem)) = guard.get(plugin_id) {
            if *existing_limit == limit {
                return Arc::clone(sem);
            }
        }
        let sem = Arc::new(Semaphore::new(limit));
        guard.insert(plugin_id.to_owned(), (limit, Arc::clone(&sem)));
        sem
    }
}

/// 启动事件分发 Worker（带全局/单插件有界并发与停机排空）、每分钟 Cron/Digest 调度器与巡检任务。
pub fn spawn_background_workers(
    state: HostState,
    mut event_rx: mpsc::Receiver<EventEnvelope>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Vec<JoinHandle<()>> {
    let (cron_stop_tx, mut cron_stop_rx) = oneshot::channel::<()>();
    let limiter = DispatchLimiter::new(GLOBAL_MAX_CONCURRENT_DISPATCHES);

    // 1. Webhook 事件异步消费 Worker（受 `Semaphore` 限流并在停机时有界排空 `JoinSet`）
    let st_disp = state.clone();
    let lim_disp = limiter;
    let event_worker = tokio::spawn(async move {
        let mut in_flight: JoinSet<()> = JoinSet::new();
        loop {
            while in_flight.try_join_next().is_some() {}
            tokio::select! {
                _ = &mut shutdown_rx => {
                    let _ = cron_stop_tx.send(());
                    break;
                }
                maybe_env = event_rx.recv() => {
                    let Some(envelope) = maybe_env else {
                        let _ = cron_stop_tx.send(());
                        break;
                    };
                    let permit = tokio::select! {
                        _ = &mut shutdown_rx => {
                            let _ = cron_stop_tx.send(());
                            break;
                        }
                        p = lim_disp.acquire_global_owned() => match p {
                            Some(ok) => ok,
                            None => break,
                        }
                    };
                    let st = st_disp.clone();
                    let lim = lim_disp.clone();
                    in_flight.spawn(async move {
                        let _global_permit = permit;
                        dispatch_single_event_with_limiter(&st, &lim, envelope).await;
                    });
                }
            }
        }

        // 有界排空所有在途主事件任务与旁路 Observer 任务。
        let drained_primary = tokio::time::timeout(DISPATCH_DRAIN_TIMEOUT, async {
            while in_flight.join_next().await.is_some() {}
        })
        .await
        .is_ok();
        if !drained_primary {
            tracing::warn!(
                remaining = in_flight.len(),
                "event dispatcher drain timed out; aborting remaining tasks"
            );
            in_flight.abort_all();
        } else if !lim_disp.drain_all(Duration::from_secs(2)).await {
            tracing::warn!("observer dispatch tasks did not fully drain within grace timeout");
        }
    });

    // 2. 统一后台周期任务：Cron（按分钟去重）、Digest 刷盘、过期媒体/去重清理、心跳巡检
    let st_sched = state;
    let scheduler_worker = tokio::spawn(async move {
        let mut tick_10s = tokio::time::interval(Duration::from_secs(10));
        tick_10s.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_cleanup_unix: i64 = Utc::now().timestamp();
        let mut last_join_gate_sweep_unix: i64 = 0;

        loop {
            tokio::select! {
                _ = &mut cron_stop_rx => break,
                _ = tick_10s.tick() => {
                    let now = Utc::now();

                    // Cron 每分钟触发（CronScheduler 内部按分钟桶去重）
                    let due_jobs = {
                        let mut sched = st_sched
                            .cron
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        sched.tick(now)
                    };
                    for job in due_jobs {
                        let broker = st_sched.broker.clone();
                        let scheduled_at = now.to_rfc3339();
                        tokio::spawn(async move {
                            let params = CronTriggerParams {
                                cron_id: job.cron_id.clone(),
                                scheduled_at,
                            };
                            if let Err(err) = broker
                                .call_plugin::<_, CronTriggerResult>(
                                    &job.plugin_id,
                                    methods::CRON_TRIGGER,
                                    &params,
                                )
                                .await
                            {
                                let safe_err =
                                    bot_core::redact_diagnostic_text(&err.to_string(), 240);
                                tracing::warn!(
                                    plugin_id = %job.plugin_id,
                                    cron_id = %job.cron_id,
                                    error = %safe_err,
                                    "cron.trigger RPC failed"
                                );
                            }
                        });
                    }

                    // 刷出到期的时间窗 Digest 聚合摘要
                    let _ = st_sched.sender.flush_ready_digests(now).await;

                    // 心跳超时检测并自动重启失联 Sidecar
                    let stale = st_sched.supervisor.stale_heartbeat_plugins(now);
                    for id in stale {
                        tracing::warn!(plugin_id = %id, "sidecar heartbeat timed out; restarting");
                        let sup = st_sched.supervisor.clone();
                        tokio::spawn(async move {
                            let _ = sup.stop_plugin(&id, "heartbeat_timeout").await;
                            let _ = sup.start_plugin(&id).await;
                        });
                    }

                    // 每 30 秒巡检到期未验证的新成员入群守卫任务（核实仍禁言后移出）。
                    let now_unix = now.timestamp();
                    if now_unix.saturating_sub(last_join_gate_sweep_unix) >= 30 {
                        last_join_gate_sweep_unix = now_unix;
                        crate::join_gate::sweep_expired_join_gates(&st_sched, now).await;
                    }

                    // 每 10 分钟清理过期媒体、去重表、msg_seq 计数器与过期会话锁
                    if now_unix.saturating_sub(last_cleanup_unix) >= 600 {
                        last_cleanup_unix = now_unix;
                        let _ = st_sched.media.cleanup_expired(now_unix).await;
                        let _ = st_sched
                            .store
                            .cleanup_expired_events(now_unix.saturating_sub(DEDUP_RETENTION_SECS))
                            .await;
                        let _ = st_sched.store.cleanup_expired_msg_seqs(now_unix).await;
                        let now_iso = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = st_sched.store.cleanup_expired_github_verify(&now_iso).await;
                        let _ = st_sched.store.cleanup_expired_bans(&now_iso).await;
                        let _ = st_sched.store.cleanup_expired_oauth_ui_tickets().await;
                        let _ = st_sched.router.purge_expired_sessions(now);
                        let _ = st_sched.rate_limiter.purge_stale();
                    }
                }
            }
        }
    });

    vec![event_worker, scheduler_worker]
}

/// 执行单条事件的完整分发管线：Guard → SessionLease(`/cancel`) → 内置指令 → Exact/Fallback → Observer。
pub async fn dispatch_single_event(state: &HostState, envelope: EventEnvelope) {
    let limiter = DispatchLimiter::default();
    dispatch_single_event_with_limiter(state, &limiter, envelope).await;
}

/// 使用共享 [`DispatchLimiter`] 执行单条事件分发（强制单插件 `max_concurrent_dispatches` 上限）。
pub async fn dispatch_single_event_with_limiter(
    state: &HostState,
    limiter: &DispatchLimiter,
    mut envelope: EventEnvelope,
) {
    // 在任何 Guard / Observer / Builtin / Sidecar 分发前，由宿主权威解析四级权限并覆盖 `actor_level` / `actor_is_admin`。
    let actor = envelope
        .actor_openid
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    let actor_level = if actor.is_empty() {
        PermissionLevel::User
    } else {
        state
            .resolve_permission_level(&envelope.bot_id, &actor)
            .await
    };
    envelope.actor_level = actor_level;
    envelope.actor_is_admin = actor_level.is_admin();

    // 记录加群/退群/加好友/删好友生命周期事件，并对普通消息幂等补录活跃群聊与用户。
    track_install_target(state, &envelope).await;

    // 群聊外链/未放行卡片/含外链文档实时守卫：必须在写入被动回复锚点与触发策略过滤前执行，
    // 命中违规后立即撤回并短路返回，避免已撤回消息成为被动回复锚点或流入插件。
    if crate::content_guard::inspect_and_enforce(state, &envelope).await {
        return;
    }

    // 记录群聊 / C2C 最近一条用户消息锚点，供 GitHub 等主动通知借道被动回复（不占每月 4 条主动配额）。
    if matches!(
        &envelope.event,
        QqEvent::GroupAtMessageCreate(_)
            | QqEvent::GroupMessageCreate(_)
            | QqEvent::C2cMessageCreate(_)
    ) && let (Some(target), Some(msg_id)) =
        (envelope.source_target.as_ref(), envelope.msg_id.as_deref())
    {
        state.sender.record_passive_anchor(
            &envelope.bot_id,
            target,
            msg_id,
            Utc::now().timestamp(),
        );
        let sender = state.sender.clone();
        let bot_id = envelope.bot_id.clone();
        let target = target.clone();
        let msg_id = msg_id.to_owned();
        tokio::spawn(async move {
            sender
                .flush_deferred_on_activity(&bot_id, &target, &msg_id, Utc::now())
                .await;
        });
    }

    // 宿主内置新成员入群 GitHub 验证守卫：必须在文本触发策略过滤前执行，防止非消息事件被拦截。
    match &envelope.event {
        QqEvent::GroupMemberAdd(ev) => {
            crate::join_gate::handle_group_member_add(state, &envelope, ev).await;
        }
        QqEvent::GroupMemberQuit(ev) => {
            crate::join_gate::handle_group_member_quit(state, &envelope.bot_id, ev).await;
        }
        _ => {}
    }

    let now = Utc::now();
    let Some(plan) = prepare_event_for_trigger_policy(state, &mut envelope, now).await else {
        record_dispatch_metric(state, &envelope.bot_id, METRIC_SKIPPED).await;
        return;
    };

    // Layer 1: Guards（按 priority 升序执行，短超时 + fail_open/fail_closed）
    let guard_timeout = Duration::from_millis(state.config.routing.guard_timeout_ms.max(10));
    for g in &plan.guards {
        let params = EventGuardParams {
            guard_id: g.guard_id.clone(),
            envelope: envelope.clone(),
        };
        match state
            .broker
            .call_plugin_with_timeout::<_, EventGuardResult>(
                &g.plugin_id,
                methods::EVENT_GUARD,
                &params,
                guard_timeout,
            )
            .await
        {
            Ok(res) if res.action == GuardAction::Block => {
                record_dispatch_metric(state, &envelope.bot_id, METRIC_SKIPPED).await;
                let safe_reason = res
                    .reason
                    .as_deref()
                    .map(|r| bot_core::redact_diagnostic_text(r, 120));
                tracing::info!(
                    plugin_id = %g.plugin_id,
                    guard_id = %g.guard_id,
                    reason = ?safe_reason,
                    event_id = %envelope.event_id,
                    "event blocked by guard"
                );
                return;
            }
            Ok(_) => {}
            Err(err) => {
                record_dispatch_metric(state, &envelope.bot_id, METRIC_WARNINGS).await;
                let safe_err = bot_core::redact_diagnostic_text(&err.to_string(), 240);
                tracing::warn!(
                    plugin_id = %g.plugin_id,
                    guard_id = %g.guard_id,
                    policy = ?state.config.routing.guard_fail_policy,
                    error = %safe_err,
                    "event.guard RPC failed or timed out"
                );
                if state.config.routing.guard_fail_policy == GuardFailPolicy::Closed {
                    record_dispatch_metric(state, &envelope.bot_id, METRIC_SKIPPED).await;
                    return;
                }
            }
        }
    }

    // Layer 5: Observers（旁路并发，受全局与单插件并发信号量保护，停机时由 `drain_all` 排空）
    for obs in plan.observers {
        let Some(obs_global_permit) = limiter.try_acquire_global_owned() else {
            record_dispatch_metric(state, &envelope.bot_id, METRIC_WARNINGS).await;
            tracing::warn!(
                plugin_id = %obs.plugin_id,
                observer_id = %obs.observer_id,
                "global dispatch concurrency full; skipping observer"
            );
            continue;
        };
        let broker = state.broker.clone();
        let store_obs = state.store.clone();
        let lim = limiter.clone();
        let max_conc = plugin_max_concurrent(state, &obs.plugin_id);
        let wait = plugin_acquire_timeout(state, &obs.plugin_id);
        let bot_id_obs = envelope.bot_id.clone();
        let params = EventDispatchParams {
            route_kind: "observer".to_owned(),
            route_key: Some(obs.observer_id.clone()),
            command_args: None,
            envelope: envelope.clone(),
        };
        tokio::spawn(async move {
            let _global = obs_global_permit;
            let Some(_plugin_permit) = lim
                .acquire_plugin_owned(&obs.plugin_id, max_conc, wait)
                .await
            else {
                let _ = store_obs
                    .increment_metric(&bot_id_obs, METRIC_WARNINGS, 1)
                    .await;
                tracing::warn!(
                    plugin_id = %obs.plugin_id,
                    observer_id = %obs.observer_id,
                    max_concurrent = max_conc,
                    "plugin concurrency limit reached; skipping observer"
                );
                return;
            };
            let _ = broker
                .call_plugin::<_, EventDispatchResult>(
                    &obs.plugin_id,
                    methods::EVENT_DISPATCH,
                    &params,
                )
                .await;
        });
    }

    let host_btn_data =
        extract_interaction_button_data(&envelope).filter(|d| is_host_interaction_data(d));
    let is_super_lifeline_btn = actor_level == PermissionLevel::SuperAdmin
        && host_btn_data.is_some_and(is_super_lifeline_interaction);

    // 三维度访问控制闸口（指令本身 × 群聊/频道 × 用户 + 封禁记录）：
    if let Some((raw_cmd, _)) = envelope
        .text_content
        .as_deref()
        .and_then(|t| extract_prefixed_command(t, &state.config.routing.command_prefixes))
    {
        let canonical_cmd = canonicalize_command(state, &envelope.bot_id, &raw_cmd);
        if enforce_command_access_policy(state, &envelope, &actor, actor_level, &canonical_cmd)
            .await
        {
            return;
        }
    } else if !is_super_lifeline_btn
        && (host_btn_data.is_some()
            || matches!(
                plan.primary,
                PrimaryRoute::Session { .. }
                    | PrimaryRoute::Interaction { .. }
                    | PrimaryRoute::Fallback { .. }
            ))
        && enforce_non_command_access_policy(state, &envelope, &actor, actor_level).await
    {
        return;
    }

    // Layer 2: 仅在 Layer 1 `Guard` 全部放行后，才对 `/cancel` 执行真实删锁；
    // 若命中活跃会话锁则优先交锁持有插件。
    match &plan.primary {
        PrimaryRoute::SessionCancelled {
            plugin_id,
            session_key,
        } => {
            if state
                .router
                .cancel_session(session_key, Some(plugin_id))
                .is_none()
            {
                return;
            }
            let _ = state.store.try_record_command_stat(
                &envelope.bot_id,
                &beijing_today_str(),
                "/cancel",
                1,
                0,
                0,
                0,
            );
            if let Some(target) = envelope.source_target.clone() {
                let card = CardSpec::builder("已退出当前交互会话")
                    .tone(CardTone::Neutral)
                    .eyebrow("会话 · 已取消")
                    .badge("完成")
                    .summary_quote(format!("已释放插件 {plugin_id} 持有的多轮对话会话锁。"))
                    .build();
                let _ = state
                    .sender
                    .send(
                        "__host__",
                        &QqSendParams {
                            bot_id: envelope.bot_id.clone(),
                            target,
                            body: MessageBody::Card(card),
                            render_mode: RenderMode::Auto,
                            reply_to_msg_id: envelope.msg_id.clone(),
                            reply_to_event_id: Some(envelope.event_id.clone()),
                            proactive: false,
                            enqueue_on_quota_exceeded: false,
                            idempotency_key: None,
                        },
                    )
                    .await;
            }
            return;
        }
        PrimaryRoute::Session {
            plugin_id,
            session_key,
            ..
        } => {
            dispatch_primary(
                state,
                limiter,
                plugin_id,
                "session",
                Some(session_key.clone()),
                None,
                None,
                envelope,
            )
            .await;
            return;
        }
        _ => {}
    }

    // 宿主内置管理/基础指令（含 /ban /bans /unban /ratelimit 等）
    if try_handle_builtin_checked(state, &envelope, true).await {
        return;
    }

    // 宿主内置 `host:` 互动按钮回调（服务端强制 RBAC 校验与回执）
    if host_btn_data.is_some()
        && try_handle_host_interaction(state, &envelope, &actor, actor_level).await
    {
        return;
    }

    // Layer 3 & 4: 独占 Interaction / Command / Fallback
    match plan.primary {
        PrimaryRoute::Interaction {
            plugin_id, prefix, ..
        } => {
            dispatch_primary(
                state,
                limiter,
                &plugin_id,
                "interaction",
                Some(prefix),
                None,
                None,
                envelope,
            )
            .await;
        }
        PrimaryRoute::Command {
            plugin_id,
            command,
            args,
            min_level,
            ..
        } => {
            let canonical_cmd = canonicalize_command(state, &envelope.bot_id, &command);
            let today = beijing_today_str();
            if actor_level < min_level {
                record_dispatch_metric(state, &envelope.bot_id, METRIC_SKIPPED).await;
                let _ = state.store.try_record_command_stat(
                    &envelope.bot_id,
                    &today,
                    &canonical_cmd,
                    0,
                    0,
                    0,
                    1,
                );
                tracing::info!(
                    plugin_id = %plugin_id,
                    command = %canonical_cmd,
                    bot_id = %envelope.bot_id,
                    actor_level = actor_level.as_str(),
                    min_level = min_level.as_str(),
                    "blocked invocation below command min_level"
                );
                if let Some(target) = envelope.source_target.clone() {
                    let card = build_level_denied_card(&canonical_cmd, min_level);
                    let _ = state
                        .sender
                        .send(
                            "__host__",
                            &QqSendParams {
                                bot_id: envelope.bot_id.clone(),
                                target,
                                body: MessageBody::Card(card),
                                render_mode: RenderMode::Auto,
                                reply_to_msg_id: envelope.msg_id.clone(),
                                reply_to_event_id: Some(envelope.event_id.clone()),
                                proactive: false,
                                enqueue_on_quota_exceeded: false,
                                idempotency_key: None,
                            },
                        )
                        .await;
                }
                return;
            }
            if enforce_command_rate_limit(state, &envelope, &actor, actor_level, &canonical_cmd)
                .await
            {
                return;
            }
            let _ = state.store.try_record_command_stat(
                &envelope.bot_id,
                &today,
                &canonical_cmd,
                1,
                0,
                0,
                0,
            );
            dispatch_primary(
                state,
                limiter,
                &plugin_id,
                "command",
                Some(command),
                Some(args),
                Some(&canonical_cmd),
                envelope,
            )
            .await;
        }
        PrimaryRoute::Fallback { plugin_id } => {
            dispatch_primary(
                state, limiter, &plugin_id, "fallback", None, None, None, envelope,
            )
            .await;
        }
        PrimaryRoute::None => {
            record_dispatch_metric(state, &envelope.bot_id, METRIC_SKIPPED).await;
        }
        PrimaryRoute::Session { .. } | PrimaryRoute::SessionCancelled { .. } => {}
    }
}

async fn track_install_target(state: &HostState, envelope: &EventEnvelope) {
    let bot_id = envelope.bot_id.as_str();
    let res = match &envelope.event {
        QqEvent::GroupAddRobot(ev) => {
            state
                .store
                .upsert_install_target(bot_id, "group", &ev.group_openid, true)
                .await
        }
        QqEvent::GroupDelRobot(ev) => {
            state
                .store
                .upsert_install_target(bot_id, "group", &ev.group_openid, false)
                .await
        }
        QqEvent::FriendAdd(ev) => {
            state
                .store
                .upsert_install_target(bot_id, "c2c", &ev.openid, true)
                .await
        }
        QqEvent::FriendDel(ev) => {
            state
                .store
                .upsert_install_target(bot_id, "c2c", &ev.openid, false)
                .await
        }
        _ => match &envelope.source_target {
            Some(MessageTarget::Group { group_openid }) => {
                state
                    .store
                    .upsert_install_target(bot_id, "group", group_openid, true)
                    .await
            }
            Some(MessageTarget::C2c { openid }) => {
                state
                    .store
                    .upsert_install_target(bot_id, "c2c", openid, true)
                    .await
            }
            _ => Ok(()),
        },
    };
    if let Err(err) = res {
        tracing::debug!(bot_id, error = %err, "failed to track install target");
    }
}

async fn record_dispatch_metric(state: &HostState, bot_id: &str, metric_key: &str) {
    if let Err(err) = state.store.increment_metric(bot_id, metric_key, 1).await {
        tracing::debug!(bot_id, metric_key, error = %err, "failed to record dispatch metric");
    }
}

struct ActiveCommandGuard<'a> {
    state: &'a HostState,
    bot_id: String,
    event_id: String,
}

impl<'a> ActiveCommandGuard<'a> {
    fn register(state: &'a HostState, bot_id: &str, event_id: &str, cmd: &str) -> Self {
        state.register_active_command(bot_id, event_id, cmd);
        Self {
            state,
            bot_id: bot_id.to_owned(),
            event_id: event_id.to_owned(),
        }
    }
}

impl Drop for ActiveCommandGuard<'_> {
    fn drop(&mut self) {
        self.state
            .unregister_active_command(&self.bot_id, &self.event_id);
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_primary(
    state: &HostState,
    limiter: &DispatchLimiter,
    plugin_id: &str,
    route_kind: &str,
    route_key: Option<String>,
    command_args: Option<String>,
    canonical_cmd: Option<&str>,
    envelope: EventEnvelope,
) {
    let max_conc = plugin_max_concurrent(state, plugin_id);
    let wait = plugin_acquire_timeout(state, plugin_id);
    let Some(_plugin_permit) = limiter
        .acquire_plugin_owned(plugin_id, max_conc, wait)
        .await
    else {
        record_dispatch_metric(state, &envelope.bot_id, METRIC_ERRORS).await;
        if let Some(cmd) = canonical_cmd {
            let _ = state.store.try_record_command_stat(
                &envelope.bot_id,
                &beijing_today_str(),
                cmd,
                0,
                1,
                0,
                0,
            );
            if route_kind == "command" {
                let _ = ErrorHandler::handle_command_error(
                    state,
                    HandleCommandErrorInput {
                        bot_id: envelope.bot_id.clone(),
                        command: cmd.to_owned(),
                        plugin_id: plugin_id.to_owned(),
                        actor_openid: envelope.actor_openid.clone().unwrap_or_default(),
                        source_target: envelope.source_target.clone(),
                        reply_msg_id: envelope.msg_id.clone(),
                        reply_event_id: Some(envelope.event_id.clone()),
                        error_code: "PLUGIN_BUSY".to_owned(),
                        error_summary: "插件并发槽位已满，本次指令调度超时".to_owned(),
                        error_detail: format!(
                            "plugin={plugin_id} route_kind={route_kind} max_concurrent={max_conc}"
                        ),
                        send_card: true,
                        record_metrics: false,
                        trusted_actor_identity: true,
                        allow_proactive_fallback: true,
                    },
                )
                .await;
            }
        }
        tracing::warn!(
            plugin_id = %plugin_id,
            route_kind = %route_kind,
            max_concurrent = max_conc,
            "plugin max_concurrent_dispatches exhausted; dropping dispatch"
        );
        return;
    };

    let bot_id = envelope.bot_id.clone();
    let actor_openid_for_err = envelope.actor_openid.clone().unwrap_or_default();
    let target_for_err = envelope.source_target.clone();
    let msg_id_for_err = envelope.msg_id.clone();
    let event_id_for_err = envelope.event_id.clone();
    let _active_guard = canonical_cmd
        .map(|cmd| ActiveCommandGuard::register(state, &bot_id, &envelope.event_id, cmd));
    let state_for_bind = state.clone();
    let plugin_for_bind = plugin_id.to_owned();
    let cmd_for_bind = canonical_cmd.map(ToOwned::to_owned);
    let env_for_bind = envelope.clone();
    let params = EventDispatchParams {
        route_kind: route_kind.to_owned(),
        route_key,
        command_args,
        envelope,
    };
    if let Err(err) = state
        .broker
        .call_plugin_with_enqueue_hook::<_, EventDispatchResult, _>(
            plugin_id,
            methods::EVENT_DISPATCH,
            &params,
            move |conn_gen| {
                state_for_bind.record_plugin_event(
                    &plugin_for_bind,
                    conn_gen,
                    &env_for_bind,
                    cmd_for_bind.as_deref(),
                );
            },
        )
        .await
    {
        record_dispatch_metric(state, &bot_id, METRIC_ERRORS).await;
        if let Some(cmd) = canonical_cmd {
            let _ =
                state
                    .store
                    .try_record_command_stat(&bot_id, &beijing_today_str(), cmd, 0, 1, 0, 0);
            if route_kind == "command" {
                let _ = ErrorHandler::handle_command_error(
                    state,
                    HandleCommandErrorInput {
                        bot_id: bot_id.clone(),
                        command: cmd.to_owned(),
                        plugin_id: plugin_id.to_owned(),
                        actor_openid: actor_openid_for_err,
                        source_target: target_for_err,
                        reply_msg_id: msg_id_for_err,
                        reply_event_id: Some(event_id_for_err),
                        error_code: "PLUGIN_RPC_ERROR".to_owned(),
                        error_summary: "插件执行指令时连接异常或发生内部错误".to_owned(),
                        error_detail: format!("plugin={plugin_id} rpc_err={err}"),
                        send_card: true,
                        record_metrics: false,
                        trusted_actor_identity: true,
                        allow_proactive_fallback: true,
                    },
                )
                .await;
            }
        }
        let safe_err = bot_core::redact_diagnostic_text(&err.to_string(), 240);
        tracing::warn!(
            plugin_id = %plugin_id,
            route_kind = %route_kind,
            error = %safe_err,
            "event.dispatch RPC failed"
        );
    }
}

fn plugin_max_concurrent(state: &HostState, plugin_id: &str) -> usize {
    state
        .supervisor
        .manifest(plugin_id)
        .map_or(DEFAULT_PLUGIN_MAX_CONCURRENT, |m| {
            usize::try_from(m.limits.max_concurrent_dispatches)
                .unwrap_or(DEFAULT_PLUGIN_MAX_CONCURRENT)
                .max(1)
        })
}

fn plugin_acquire_timeout(state: &HostState, plugin_id: &str) -> Duration {
    let ms = state
        .supervisor
        .manifest(plugin_id)
        .map_or(2_000, |m| m.limits.rpc_timeout_ms.clamp(200, 10_000));
    Duration::from_millis(ms)
}
