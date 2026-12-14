//! 同一提交的 `workflow_run` 完成事件防抖合并推送。
//!
//! 背景：一次发版常由 push 触发的主工作流在结束时再 `workflow_dispatch` 若干后续工作流，
//! 它们共享同一个 `head_sha`、在几十秒内相继完成，逐条推送会在群里刷出多张几乎相同的卡片。
//! 这里按 `(订阅, 仓库小写, head_sha)` 分组缓冲：距该组最后一条到达满 `quiet` 无新事件、
//! 或距第一条到达满 `max_wait`，就把整组交给 flush 回调；1 条时保持原单卡，≥2 条发汇总卡。

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bot_plugin_sdk::HostClient;
use qq_official_types::CardSpec;
use tokio::time::Instant;
use tracing::{info, warn};

use super::PluginContext;
use crate::cards::{WorkflowCardData, build_workflow_batch_card};
use crate::image_render::{GithubImageCardPayload, send_proactive_github_image_or_card};
use crate::store::Subscription;
use crate::webhook::{ParsedEventKind, ParsedGithubEvent};

/// 组内最后一条到达后静默该时长即 flush（覆盖「主工作流结束后再派发子工作流」的间隔）。
pub const WORKFLOW_BATCH_QUIET: Duration = Duration::from_secs(90);
/// 组内第一条到达后最多等待该时长强制 flush，防止持续有新运行时无限推迟。
pub const WORKFLOW_BATCH_MAX_WAIT: Duration = Duration::from_secs(300);
/// 重投去重记录保留时长：GitHub 手动/自动重投通常在数分钟内，1 小时足够且内存有界。
const RUN_DEDUP_RETENTION: Duration = Duration::from_secs(3600);
/// 内存去重表最大容量，防止恶意或高频事件导致无界增长与全表扫描开销。
const MAX_SEEN_RUNS: usize = 2048;
/// 启动恢复时超过该年龄的遗留缓冲（例如长期停机前残留）不再补发，直接清理。
const PENDING_RECOVERY_MAX_AGE_SECS: i64 = 24 * 3600;

/// 防抖时长参数；生产用 [`BatchTiming::default`]，单测注入毫秒级时长。
#[derive(Debug, Clone, Copy)]
pub struct BatchTiming {
    pub quiet: Duration,
    pub max_wait: Duration,
}

impl Default for BatchTiming {
    fn default() -> Self {
        Self {
            quiet: WORKFLOW_BATCH_QUIET,
            max_wait: WORKFLOW_BATCH_MAX_WAIT,
        }
    }
}

/// 合并分组键。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BatchKey {
    pub sub_id: i64,
    pub repo: String,
    pub head_sha: String,
}

/// 重投去重键。带 `sub_id` 是因为同一条投递会扇出给多个订阅，只能在订阅内去重。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RunKey {
    pub sub_id: i64,
    pub repo: String,
    pub run_id: u64,
    pub run_attempt: u64,
}

/// [`WorkflowBatcher::submit`] 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submit {
    /// 同一运行（同 attempt）已收过，丢弃。
    Duplicate,
    /// 已入缓冲，`flush_at` 为按当前组状态计算的最早 flush 时刻。
    Buffered { flush_at: Instant },
}

struct Group<T> {
    deadline: Instant,
    hard_deadline: Instant,
    items: Vec<T>,
}

struct BatchState<T> {
    groups: HashMap<BatchKey, Group<T>>,
    seen_runs: HashMap<RunKey, Instant>,
}

/// 按键分组的防抖缓冲（可克隆，内部共享同一份状态）。
pub struct WorkflowBatcher<T> {
    timing: BatchTiming,
    state: Arc<Mutex<BatchState<T>>>,
}

impl<T> Clone for WorkflowBatcher<T> {
    fn clone(&self) -> Self {
        Self {
            timing: self.timing,
            state: Arc::clone(&self.state),
        }
    }
}

impl<T: Send + 'static> WorkflowBatcher<T> {
    #[must_use]
    pub fn new(timing: BatchTiming) -> Self {
        Self {
            timing,
            state: Arc::new(Mutex::new(BatchState {
                groups: HashMap::new(),
                seen_runs: HashMap::new(),
            })),
        }
    }

    /// 检查给定运行在内存去重窗内是否已存在（同时顺带清理过期项）。
    pub fn has_seen_run(&self, run: &RunKey) -> bool {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        st.seen_runs
            .retain(|_, at| now.saturating_duration_since(*at) < RUN_DEDUP_RETENTION);
        st.seen_runs.contains_key(run)
    }

    /// 入缓冲；`run` 为 `None`（载荷缺 run_id）时不做重投去重。
    #[cfg(test)]
    pub fn submit(&self, key: BatchKey, run: Option<RunKey>, item: T) -> Submit {
        self.submit_with_deadlines(key, run, item, None)
    }

    fn submit_with_deadlines(
        &self,
        key: BatchKey,
        run: Option<RunKey>,
        item: T,
        custom_delays: Option<(Duration, Duration)>,
    ) -> Submit {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // 必须在拿到互斥锁后再读取单调时钟，防止并发请求按进入前旧时间戳回退 `deadline`。
        let now = Instant::now();
        st.seen_runs
            .retain(|_, at| now.saturating_duration_since(*at) < RUN_DEDUP_RETENTION);
        if let Some(run) = run {
            if st.seen_runs.contains_key(&run) {
                return Submit::Duplicate;
            }
            while st.seen_runs.len() >= MAX_SEEN_RUNS {
                let Some(oldest) = st
                    .seen_runs
                    .iter()
                    .min_by_key(|(_, at)| *at)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                st.seen_runs.remove(&oldest);
            }
            st.seen_runs.insert(run, now);
        }
        let (quiet_dur, max_dur) = custom_delays.unwrap_or((self.timing.quiet, self.timing.max_wait));
        let next_hard = now + max_dur;
        let group = st.groups.entry(key).or_insert_with(|| Group {
            deadline: (now + quiet_dur).min(next_hard),
            hard_deadline: next_hard,
            items: Vec::new(),
        });
        let candidate = (now + quiet_dur).min(group.hard_deadline);
        group.deadline = group.deadline.max(candidate);
        group.items.push(item);
        Submit::Buffered {
            flush_at: group.deadline,
        }
    }

    /// 若该组已到期则整组取出；未到期（期间又有新事件推迟了 flush）返回 `None`。
    pub fn take_due(&self, key: &BatchKey, now: Instant) -> Option<Vec<T>> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let group = st.groups.get(key)?;
        if now < group.deadline {
            return None;
        }
        st.groups.remove(key).map(|g| g.items)
    }

    /// 取出全部未 flush 的组（退出时使用）。
    pub fn drain(&self) -> Vec<(BatchKey, Vec<T>)> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.groups.drain().map(|(k, g)| (k, g.items)).collect()
    }

    /// 入缓冲并为本次提交挂一个定时检查；返回 `false` 表示重投被丢弃。
    ///
    /// 每次提交都各自挂定时器、到点用 [`Self::take_due`] 复核：较早的定时器发现组被后续事件
    /// 推迟就直接退出，最后一次提交的定时器负责真正 flush，因此无需取消旧任务。
    pub fn submit_and_schedule<F, Fut>(
        &self,
        key: BatchKey,
        run: Option<RunKey>,
        item: T,
        flush: F,
    ) -> bool
    where
        F: FnOnce(Vec<T>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.submit_and_schedule_with_delays(key, run, item, None, flush)
    }

    fn submit_and_schedule_with_delays<F, Fut>(
        &self,
        key: BatchKey,
        run: Option<RunKey>,
        item: T,
        custom_delays: Option<(Duration, Duration)>,
        flush: F,
    ) -> bool
    where
        F: FnOnce(Vec<T>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let Submit::Buffered { flush_at } =
            self.submit_with_deadlines(key.clone(), run, item, custom_delays)
        else {
            return false;
        };
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(flush_at).await;
            if let Some(items) = me.take_due(&key, Instant::now()) {
                flush(items).await;
            }
        });
        true
    }
}

/// 生产缓冲条目：携带订阅 ID 与持久化行 ID（若写库成功），flush 前回表校验订阅依然有效。
pub struct BufferedRun {
    pub client: HostClient,
    pub sub_id: i64,
    pub row_id: Option<i64>,
    pub event: ParsedGithubEvent,
}

/// flush 决策：单条保持原单卡；多条合并为一张汇总卡。
pub enum WorkflowFlush {
    Single(Box<ParsedGithubEvent>),
    Summary {
        payload: Box<GithubImageCardPayload>,
        card: Box<CardSpec>,
        size: usize,
    },
}

/// 由同组事件生成 flush 决策；空输入返回 `None`。
#[must_use]
pub fn plan_workflow_flush(mut events: Vec<ParsedGithubEvent>) -> Option<WorkflowFlush> {
    if events.len() <= 1 {
        return events.pop().map(|ev| WorkflowFlush::Single(Box::new(ev)));
    }
    let runs: Vec<WorkflowCardData> = events
        .iter()
        .filter_map(|ev| match &ev.kind {
            ParsedEventKind::Workflow(d) => Some(d.clone()),
            _ => None,
        })
        .collect();
    Some(WorkflowFlush::Summary {
        payload: Box::new(GithubImageCardPayload::from_workflow_batch(&runs)),
        card: Box::new(build_workflow_batch_card(&runs)),
        size: runs.len(),
    })
}

/// 从解析后的 workflow 事件提取分组键与去重键；缺 `head_sha` 时不参与合并（返回 `None`）。
#[must_use]
pub fn batch_keys(
    sub_id: i64,
    repo: &str,
    d: &WorkflowCardData,
) -> Option<(BatchKey, Option<RunKey>)> {
    let head_sha = d.head_sha.trim().to_ascii_lowercase();
    if head_sha.is_empty() {
        return None;
    }
    let repo = repo.to_ascii_lowercase();
    let run = d.run_id.map(|run_id| RunKey {
        sub_id,
        repo: repo.clone(),
        run_id,
        // 旧版载荷可能缺 run_attempt，按首次运行处理。
        run_attempt: d.run_attempt.unwrap_or(1),
    });
    Some((
        BatchKey {
            sub_id,
            repo,
            head_sha,
        },
        run,
    ))
}

/// 从已持久化的 [`WorkflowCardData`] 重建完整单卡事件。
fn workflow_card_to_parsed_event(d: WorkflowCardData) -> ParsedGithubEvent {
    let tone = if d.passed {
        qq_official_types::CardTone::Success
    } else {
        qq_official_types::CardTone::Danger
    };
    let summary = format!(
        "@{} 工作流 {} · {}",
        d.actor, d.workflow_name, d.conclusion
    );
    let html_url = (!d.html_url.is_empty()).then(|| d.html_url.clone());
    ParsedGithubEvent {
        event_type: "workflow_run".to_owned(),
        repo_full_name: d.repo.clone(),
        tone,
        digest_summary: summary,
        html_url,
        short_ref_seed: None,
        kind: ParsedEventKind::Workflow(d),
    }
}

impl PluginContext {
    /// 尝试把 workflow 完成事件放入合并缓冲（先落盘防重启丢失）；返回 `false` 表示不参与合并。
    pub(super) fn buffer_workflow_event(
        &self,
        client: &HostClient,
        sub: &Subscription,
        ev: &ParsedGithubEvent,
        data: &WorkflowCardData,
    ) -> bool {
        let Some((key, run)) = batch_keys(sub.id, &ev.repo_full_name, data) else {
            return false;
        };
        if let Some(r) = &run
            && self.workflow_batches.has_seen_run(r)
        {
            info!(
                sub_id = sub.id,
                repo = %ev.repo_full_name,
                run_id = ?data.run_id,
                run_attempt = ?data.run_attempt,
                "skip duplicate workflow_run delivery"
            );
            return true;
        }
        let now_unix = chrono::Utc::now().timestamp();
        let row_id = match serde_json::to_string(data) {
            Ok(json) => match self.store.insert_pending_workflow_if_new(
                sub.id,
                &key.repo,
                &key.head_sha,
                data.run_id,
                data.run_attempt.unwrap_or(1),
                &json,
                now_unix,
            ) {
                Ok(Some(id)) => Some(id),
                Ok(None) => {
                    info!(
                        sub_id = sub.id,
                        repo = %ev.repo_full_name,
                        run_id = ?data.run_id,
                        "skip workflow_run already persisted in pending batch"
                    );
                    return true;
                }
                Err(err) => {
                    warn!(error = %err, "failed to persist pending workflow_run; continuing in-memory");
                    None
                }
            },
            Err(err) => {
                warn!(error = %err, "failed to serialize workflow_run for persistence");
                None
            }
        };
        let item = BufferedRun {
            client: client.clone(),
            sub_id: sub.id,
            row_id,
            event: ev.clone(),
        };
        let ctx = self.clone();
        let accepted =
            self.workflow_batches
                .submit_and_schedule(key, run, item, move |items| async move {
                    ctx.flush_workflow_batch(items).await;
                });
        if !accepted {
            if let Some(id) = row_id {
                let _ = self.store.delete_pending_workflow_ids(&[id]);
            }
            info!(
                sub_id = sub.id,
                repo = %ev.repo_full_name,
                run_id = ?data.run_id,
                run_attempt = ?data.run_attempt,
                "skip duplicate workflow_run delivery"
            );
        }
        true
    }

    /// 插件重启握手就绪后从 `github.db` 恢复未 flush 的工作流缓冲，按剩余静默/最大等待时间调度。
    pub fn resume_pending_workflow_batches(&self, client: &HostClient) {
        let now_unix = chrono::Utc::now().timestamp();
        let rows = match self
            .store
            .list_pending_workflows(now_unix - PENDING_RECOVERY_MAX_AGE_SECS)
        {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "failed to load pending workflow batches on startup");
                return;
            }
        };
        if rows.is_empty() {
            return;
        }
        let mut bad_ids = Vec::new();
        let mut grouped: HashMap<BatchKey, Vec<(i64, i64, WorkflowCardData)>> = HashMap::new();
        for row in rows {
            match serde_json::from_str::<WorkflowCardData>(&row.event_json) {
                Ok(data) => {
                    let key = BatchKey {
                        sub_id: row.sub_id,
                        repo: row.repo,
                        head_sha: row.head_sha,
                    };
                    grouped
                        .entry(key)
                        .or_default()
                        .push((row.id, row.created_at_unix, data));
                }
                Err(err) => {
                    warn!(row_id = row.id, error = %err, "discarding corrupt pending workflow row");
                    bad_ids.push(row.id);
                }
            }
        }
        if !bad_ids.is_empty() {
            let _ = self.store.delete_pending_workflow_ids(&bad_ids);
        }
        let timing = self.workflow_batches.timing;
        let recovered_groups = grouped.len();
        for (key, entries) in grouped {
            let first_unix = entries
                .iter()
                .map(|(_, ts, _)| *ts)
                .min()
                .unwrap_or(now_unix);
            let last_unix = entries
                .iter()
                .map(|(_, ts, _)| *ts)
                .max()
                .unwrap_or(now_unix);
            let since_first = Duration::from_secs(u64::try_from((now_unix - first_unix).max(0)).unwrap_or(0));
            let since_last = Duration::from_secs(u64::try_from((now_unix - last_unix).max(0)).unwrap_or(0));
            let rem_quiet = timing.quiet.saturating_sub(since_last);
            let rem_max = timing.max_wait.saturating_sub(since_first);
            let total = entries.len();
            for (idx, (row_id, _, data)) in entries.into_iter().enumerate() {
                let run = data.run_id.map(|run_id| RunKey {
                    sub_id: key.sub_id,
                    repo: key.repo.clone(),
                    run_id,
                    run_attempt: data.run_attempt.unwrap_or(1),
                });
                let item = BufferedRun {
                    client: client.clone(),
                    sub_id: key.sub_id,
                    row_id: Some(row_id),
                    event: workflow_card_to_parsed_event(data),
                };
                let delays = if idx + 1 == total {
                    Some((rem_quiet, rem_max))
                } else {
                    Some((timing.quiet, rem_max))
                };
                let ctx = self.clone();
                let _ = self.workflow_batches.submit_and_schedule_with_delays(
                    key.clone(),
                    run,
                    item,
                    delays,
                    move |items| async move {
                        ctx.flush_workflow_batch(items).await;
                    },
                );
            }
        }
        info!(groups = recovered_groups, "resumed pending workflow batches from database");
    }

    async fn flush_workflow_batch(&self, items: Vec<BufferedRun>) {
        let Some(last) = items.last() else {
            return;
        };
        let client = last.client.clone();
        let sub_id = last.sub_id;
        let row_ids: Vec<i64> = items.iter().filter_map(|b| b.row_id).collect();
        let events: Vec<ParsedGithubEvent> = items.into_iter().map(|b| b.event).collect();

        // 发送前重新回查订阅：若用户已退订/禁用/移除 workflow_run，直接作废并清库。
        let sub = match self.store.get_subscription(sub_id) {
            Ok(Some(s)) if s.enabled && s.accepts_event("workflow_run") => s,
            Ok(_) => {
                info!(sub_id, "skip workflow batch: subscription removed, disabled or unsubscribed");
                let _ = self.store.delete_pending_workflow_ids(&row_ids);
                return;
            }
            Err(err) => {
                warn!(sub_id, error = %err, "failed to verify subscription before workflow flush");
                return;
            }
        };

        // 交流群等「只收发版」目标不投 CI 汇总（workflow_run 不是 release）。
        if !self.release_only.allows(&sub.target, "workflow_run") {
            info!(sub_id, "skip workflow batch: target group is release-only");
            let _ = self.store.delete_pending_workflow_ids(&row_ids);
            return;
        }

        let delivered = match plan_workflow_flush(events) {
            None => true,
            Some(WorkflowFlush::Single(ev)) => {
                self.deliver_event_now_checked(&client, &sub, &ev).await
            }
            Some(WorkflowFlush::Summary {
                payload,
                card,
                size,
            }) => {
                match send_proactive_github_image_or_card(
                    &client,
                    &sub.bot_id,
                    sub.target.clone(),
                    &payload,
                    *card,
                    true,
                )
                .await
                {
                    Ok(()) => {
                        info!(
                            sub_id = sub.id,
                            repo = %sub.repo_full_name,
                            event = "workflow_run",
                            group_size = size,
                            "workflow summary notice delivered"
                        );
                        true
                    }
                    Err(err) => {
                        warn!(
                            sub_id = sub.id,
                            repo = %sub.repo_full_name,
                            group_size = size,
                            error = %err,
                            "workflow summary notice send failed"
                        );
                        false
                    }
                }
            }
        };
        if delivered
            && !row_ids.is_empty()
            && let Err(err) = self.store.delete_pending_workflow_ids(&row_ids)
        {
            warn!(sub_id, error = %err, "failed to delete flushed pending workflow rows");
        }
    }

    /// 插件退出时调用：未发出的条目仍持久化在 `github.db`，下次启动自动恢复，这里清理内存并留 log。
    pub fn report_unflushed_workflow_batches(&self) {
        for (key, items) in self.workflow_batches.drain() {
            warn!(
                sub_id = key.sub_id,
                repo = %key.repo,
                head_sha = %key.head_sha,
                pending = items.len(),
                "workflow batch parked in database for resume after restart"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use qq_official_types::CardTone;

    fn timing() -> BatchTiming {
        BatchTiming {
            quiet: Duration::from_millis(100),
            max_wait: Duration::from_millis(250),
        }
    }

    fn key(sha: &str) -> BatchKey {
        BatchKey {
            sub_id: 1,
            repo: "o/r".to_owned(),
            head_sha: sha.to_owned(),
        }
    }

    fn run(id: u64, attempt: u64) -> Option<RunKey> {
        Some(RunKey {
            sub_id: 1,
            repo: "o/r".to_owned(),
            run_id: id,
            run_attempt: attempt,
        })
    }

    type Sink = Arc<Mutex<Vec<Vec<u32>>>>;

    fn submit(
        b: &WorkflowBatcher<u32>,
        sink: &Sink,
        k: BatchKey,
        r: Option<RunKey>,
        v: u32,
    ) -> bool {
        let sink = Arc::clone(sink);
        b.submit_and_schedule(k, r, v, move |items| async move {
            sink.lock().unwrap().push(items);
        })
    }

    fn flushed(sink: &Sink) -> Vec<Vec<u32>> {
        sink.lock().unwrap().clone()
    }

    #[tokio::test(start_paused = true)]
    async fn same_sha_within_window_flushes_once() {
        let b = WorkflowBatcher::new(timing());
        let sink: Sink = Arc::default();
        assert!(submit(&b, &sink, key("a"), run(1, 1), 1));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(submit(&b, &sink, key("a"), run(2, 1), 2));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(submit(&b, &sink, key("a"), run(3, 1), 3));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(flushed(&sink).is_empty(), "静默期未满不应 flush");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(flushed(&sink), vec![vec![1, 2, 3]]);
    }

    #[tokio::test(start_paused = true)]
    async fn different_sha_flush_separately() {
        let b = WorkflowBatcher::new(timing());
        let sink: Sink = Arc::default();
        submit(&b, &sink, key("a"), run(1, 1), 1);
        submit(&b, &sink, key("b"), run(2, 1), 2);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let mut got = flushed(&sink);
        got.sort();
        assert_eq!(got, vec![vec![1], vec![2]]);
    }

    #[tokio::test(start_paused = true)]
    async fn redelivered_run_attempt_is_deduped() {
        let b = WorkflowBatcher::new(timing());
        let sink: Sink = Arc::default();
        assert!(submit(&b, &sink, key("a"), run(7, 1), 1));
        assert!(
            !submit(&b, &sink, key("a"), run(7, 1), 1),
            "同 run_id+attempt 重投应丢弃"
        );
        assert!(
            submit(&b, &sink, key("a"), run(7, 2), 2),
            "重跑（新 attempt）应保留"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(flushed(&sink), vec![vec![1, 2]]);
        // flush 之后的迟到重投同样丢弃。
        assert!(!submit(&b, &sink, key("a"), run(7, 1), 1));
    }

    #[tokio::test(start_paused = true)]
    async fn max_wait_forces_flush() {
        let b = WorkflowBatcher::new(timing());
        let sink: Sink = Arc::default();
        // 每 80ms 来一条，静默期永远等不满；必须在 first+250ms 时强制 flush。
        for i in 0..5u32 {
            submit(&b, &sink, key("a"), run(u64::from(i), 1), i);
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        // 此时已过 400ms：第一组应在 250ms 时被强制 flush（含前 4 条）。
        let got = flushed(&sink);
        assert_eq!(got.first(), Some(&vec![0, 1, 2, 3]));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(flushed(&sink), vec![vec![0, 1, 2, 3], vec![4]]);
    }

    #[test]
    fn drain_returns_pending_groups() {
        let b: WorkflowBatcher<u32> = WorkflowBatcher::new(timing());
        b.submit(key("a"), None, 1);
        b.submit(key("a"), None, 2);
        let drained = b.drain();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].1, vec![1, 2]);
        assert!(b.drain().is_empty());
    }

    fn wf_event(name: &str, conclusion: &str, run_id: u64) -> ParsedGithubEvent {
        let passed = conclusion == "success";
        ParsedGithubEvent {
            event_type: "workflow_run".to_owned(),
            repo_full_name: "MistEO/ExampleApp".to_owned(),
            tone: if passed {
                CardTone::Success
            } else {
                CardTone::Danger
            },
            digest_summary: String::new(),
            html_url: None,
            short_ref_seed: None,
            kind: ParsedEventKind::Workflow(WorkflowCardData {
                repo: "MistEO/ExampleApp".to_owned(),
                workflow_name: name.to_owned(),
                branch: "v0.3.2".to_owned(),
                head_sha: "57370eaabcdef".to_owned(),
                head_sha_short: "57370ea".to_owned(),
                run_id: Some(run_id),
                run_attempt: Some(1),
                conclusion: conclusion.to_owned(),
                passed,
                actor: "alice".to_owned(),
                html_url: format!("https://github.com/runs/{run_id}"),
                timestamp: "2026-12-09 04:00 UTC".to_owned(),
                run_number: Some(run_id),
                event: "workflow_dispatch".to_owned(),
                duration_secs: Some(30),
                commit_message: "release v0.3.2".to_owned(),
            }),
        }
    }

    #[test]
    fn single_run_keeps_original_card() {
        let plan = plan_workflow_flush(vec![wf_event("Tag Release", "success", 1)]);
        assert!(matches!(plan, Some(WorkflowFlush::Single(_))));
        assert!(plan_workflow_flush(Vec::new()).is_none());
    }

    #[test]
    fn summary_is_success_only_when_all_pass() {
        let ok = plan_workflow_flush(vec![
            wf_event("Tag Release", "success", 1),
            wf_event("mirrorchyan_release", "success", 2),
        ]);
        let Some(WorkflowFlush::Summary {
            payload,
            card,
            size,
        }) = ok
        else {
            panic!("expected summary");
        };
        assert_eq!(size, 2);
        assert_eq!(payload.tone, "success");
        assert_eq!(card.tone, CardTone::Success);
        assert_eq!(payload.title, "工作流汇总 · 2 个");
        assert_eq!(payload.rows.len(), 2);

        let mixed = plan_workflow_flush(vec![
            wf_event("Tag Release", "success", 1),
            wf_event("mirrorchyan_release_note", "cancelled", 2),
            wf_event("mirrorchyan_release", "success", 3),
        ]);
        let Some(WorkflowFlush::Summary {
            payload,
            card,
            size,
        }) = mixed
        else {
            panic!("expected summary");
        };
        assert_eq!(size, 3);
        assert_eq!(payload.tone, "danger");
        assert_eq!(payload.state_label, "1 个取消");
        assert_eq!(payload.rows[0].icon, "fail");
        assert!(payload.stats.iter().any(|s| s.label == "取消" && s.value == "1"));
        assert_eq!(card.tone, CardTone::Danger);
        assert_eq!(card.validate_enterprise().unwrap(), vec![]);
        let body = card.body_markdown.as_deref().unwrap_or("");
        assert!(body.contains("mirrorchyan_release_note · 已取消 · workflow_dispatch · 30秒 · #2"));
    }

    #[test]
    fn failures_sort_before_successes_when_truncated() {
        let mut events = Vec::new();
        for i in 1..=6u64 {
            events.push(wf_event(&format!("ok_{i}"), "success", i));
        }
        events.push(wf_event("broken_last", "failure", 7));
        let Some(WorkflowFlush::Summary { payload, card, .. }) = plan_workflow_flush(events) else {
            panic!("expected summary");
        };
        assert_eq!(payload.rows[0].name, "broken_last");
        assert_eq!(payload.rows[0].icon, "fail");
        assert!(payload.stats.iter().any(|s| s.label == "失败" && s.value == "1"));
        let first_line = card.body_markdown.unwrap_or_default().lines().next().unwrap_or("").to_owned();
        assert!(first_line.contains("broken_last"));
    }

    #[tokio::test(start_paused = true)]
    async fn seen_runs_map_is_bounded_and_evicts_oldest() {
        let b: WorkflowBatcher<u32> = WorkflowBatcher::new(timing());
        for i in 0..(MAX_SEEN_RUNS as u64 + 10) {
            let _ = b.submit(key("a"), Some(RunKey { sub_id: 1, repo: "o/r".to_owned(), run_id: i, run_attempt: 1 }), i as u32);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let st = b.state.lock().unwrap();
        assert!(st.seen_runs.len() <= MAX_SEEN_RUNS);
    }

    #[test]
    fn persistent_pending_workflow_dedups_and_recovers() {
        let store = crate::store::GithubStore::open_in_memory().unwrap();
        let ParsedEventKind::Workflow(d) = wf_event("Tag Release", "success", 77).kind else {
            unreachable!()
        };
        let json = serde_json::to_string(&d).unwrap();
        let id1 = store
            .insert_pending_workflow_if_new(1, "example-org/example-app", "abc", Some(77), 1, &json, 1_700_000_000)
            .unwrap();
        assert!(id1.is_some());
        let dup = store
            .insert_pending_workflow_if_new(1, "EXAMPLE-ORG/Example-App", "abc", Some(77), 1, &json, 1_700_000_005)
            .unwrap();
        assert!(dup.is_none());
        let rows = store.list_pending_workflows(1_700_000_000 - 60).unwrap();
        assert_eq!(rows.len(), 1);
        store.delete_pending_workflow_ids(&[rows[0].id]).unwrap();
        assert!(store.list_pending_workflows(0).unwrap().is_empty());
    }

    #[test]
    fn batch_keys_normalize_and_skip_missing_sha() {
        let ParsedEventKind::Workflow(mut d) = wf_event("x", "success", 9).kind else {
            unreachable!()
        };
        let (k, r) = batch_keys(3, "MistEO/ExampleApp", &d).unwrap();
        assert_eq!(k.repo, "misteo/exampleapp");
        assert_eq!(r.unwrap().run_attempt, 1);
        d.run_attempt = None;
        assert_eq!(batch_keys(3, "o/r", &d).unwrap().1.unwrap().run_attempt, 1);
        d.head_sha.clear();
        assert!(batch_keys(3, "o/r", &d).is_none());
    }
}
