//! 运行时有界内存滑动窗口命令速率限制器（`RateLimitEngine`）与超限自动短封触发器。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bot_core::{
    AccessScope, BanRecord, CommandRateLimitRecord, DisableActionMode, METRIC_SKIPPED,
    METRIC_WARNINGS, RateLimitConfig, beijing_today_str,
};
use bot_rpc_schema::{EventEnvelope, MessageBody, PermissionLevel, QqSendParams};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use qq_official_types::{CardSpec, CardTone, RenderMode};

use crate::access_policy::{canonicalize_command, extract_group_or_channel_id};
use crate::state::HostState;

/// 内存滑动窗口桶数量上限（超出时自动清理过期桶防止内存无限增长）。
const MAX_RATE_LIMIT_BUCKETS: usize = 16_384;
/// 桶未活跃超过该时长后视为过期可清理（1 小时）。
const STALE_BUCKET_SECS: u64 = 3_600;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BucketKey {
    bot_id: String,
    scope: AccessScope,
    scope_id: String,
    command: String,
}

#[derive(Debug, Clone)]
struct BucketEntry {
    timestamps: VecDeque<Instant>,
    last_seen: Instant,
}

#[derive(Debug, Clone)]
struct ViolationEntry {
    count: u32,
    last_violation: Instant,
}

/// 合并 DB 动态覆盖 > 静态单指令覆盖 > 全局默认后的生效限流规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveRateLimit {
    pub user_limit: u32,
    pub user_window_secs: u64,
    pub group_limit: u32,
    pub group_window_secs: u64,
    pub mode: DisableActionMode,
}

/// 速率限制判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Limited {
        scope: AccessScope,
        retry_after_secs: u64,
        limit: u32,
        window_secs: u64,
        mode: DisableActionMode,
        auto_banned_secs: Option<u64>,
    },
}

/// 线程安全、可廉价 `Clone` 的有界内存滑动窗口速率限制引擎。
#[derive(Clone)]
pub struct RateLimitEngine {
    max_buckets: usize,
    buckets: Arc<Mutex<HashMap<BucketKey, BucketEntry>>>,
    violations: Arc<Mutex<HashMap<(String, String), ViolationEntry>>>,
}

impl Default for RateLimitEngine {
    fn default() -> Self {
        Self::with_capacity(MAX_RATE_LIMIT_BUCKETS)
    }
}

impl std::fmt::Debug for RateLimitEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.buckets.lock().map(|g| g.len()).unwrap_or_default();
        f.debug_struct("RateLimitEngine")
            .field("max_buckets", &self.max_buckets)
            .field("active_buckets", &count)
            .finish()
    }
}

impl RateLimitEngine {
    /// 创建默认容量的速率限制引擎（硬上限 `16_384`）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 创建指定硬容量上限的速率限制引擎（`buckets` 与 `violations` 均严格受该上限保护）。
    #[must_use]
    pub fn with_capacity(max_buckets: usize) -> Self {
        Self {
            max_buckets: max_buckets.max(1),
            buckets: Arc::new(Mutex::new(HashMap::new())),
            violations: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// 清理过期滑动窗口桶与过期违规计数，防止内存持续增长。
    pub fn purge_stale(&self) -> usize {
        let now = Instant::now();
        let max_idle = Duration::from_secs(STALE_BUCKET_SECS);
        let removed_buckets = {
            let mut guard = self
                .buckets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = guard.len();
            guard.retain(|_, e| now.saturating_duration_since(e.last_seen) < max_idle);
            before.saturating_sub(guard.len())
        };
        {
            let mut v_guard = self
                .violations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            v_guard.retain(|_, v| now.saturating_duration_since(v.last_violation) < max_idle);
        }
        removed_buckets
    }

    /// 清空指定 `bot_id` 下某用户或群 ID 的全部滑动窗口桶与连续违规计数（用于 `/unban` 与 `/ratelimit reset`）。
    pub fn reset_target(&self, bot_id: &str, target_id: &str) -> usize {
        let tid = target_id.trim();
        if tid.is_empty() {
            return 0;
        }
        let cleared_buckets = {
            let mut guard = self
                .buckets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = guard.len();
            guard.retain(|k, _| !(k.bot_id == bot_id && k.scope_id == tid));
            before.saturating_sub(guard.len())
        };
        let cleared_v = {
            let mut v_guard = self
                .violations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            usize::from(
                v_guard
                    .remove(&(bot_id.to_owned(), tid.to_owned()))
                    .is_some(),
            )
        };
        cleared_buckets + cleared_v
    }

    /// 清空指定 `bot_id`（或 `None` 表示全宿主）的全部滑动窗口桶与连续违规计数。
    pub fn reset_all(&self, bot_id: Option<&str>) -> usize {
        let cleared_buckets = {
            let mut guard = self
                .buckets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = guard.len();
            match bot_id {
                Some(bid) => guard.retain(|k, _| k.bot_id != bid),
                None => guard.clear(),
            }
            before.saturating_sub(guard.len())
        };
        let cleared_v = {
            let mut v_guard = self
                .violations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = v_guard.len();
            match bot_id {
                Some(bid) => v_guard.retain(|(b, _), _| b != bid),
                None => v_guard.clear(),
            }
            before.saturating_sub(v_guard.len())
        };
        cleared_buckets + cleared_v
    }

    /// 返回当前活跃桶数量（供诊断与单测观察）。
    #[must_use]
    pub fn active_bucket_count(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// 返回当前连续违规计数表条目数（供诊断与单测观察）。
    #[must_use]
    pub fn active_violation_count(&self) -> usize {
        self.violations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// 评估滑动窗口限流并在放行时原子写入时间戳；返回判定结果及是否需要触发自动短封。
    #[allow(clippy::too_many_arguments)]
    pub fn check_and_record(
        &self,
        cfg: &RateLimitConfig,
        effective: EffectiveRateLimit,
        bot_id: &str,
        actor_openid: &str,
        actor_level: PermissionLevel,
        group_id: Option<&str>,
        canonical_cmd: &str,
    ) -> RateLimitDecision {
        if !cfg.enabled {
            return RateLimitDecision::Allowed;
        }
        if actor_level == PermissionLevel::SuperAdmin
            && (cfg.exempt_super_admin || is_super_exempt_lifeline(canonical_cmd))
        {
            return RateLimitDecision::Allowed;
        }

        let eff_user_limit = scale_limit(effective.user_limit, actor_level, cfg);
        let eff_group_limit = scale_limit(effective.group_limit, actor_level, cfg);
        let now = Instant::now();

        let uid = actor_openid.trim();
        let gid = group_id.map(str::trim).filter(|s| !s.is_empty());

        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // 1. 先只读探测单用户与单群聊窗口（任一超限时绝不消耗另一维度配额）
        let user_key = (!uid.is_empty() && eff_user_limit > 0 && effective.user_window_secs > 0)
            .then(|| BucketKey {
                bot_id: bot_id.to_owned(),
                scope: AccessScope::User,
                scope_id: uid.to_owned(),
                command: canonical_cmd.to_owned(),
            });
        if let Some(ref key) = user_key
            && let Some(retry) = probe_bucket(
                &mut guard,
                key,
                eff_user_limit,
                effective.user_window_secs,
                now,
            )
        {
            drop(guard);
            let auto_banned_secs = self.bump_violation(cfg, bot_id, uid, actor_level, now);
            return RateLimitDecision::Limited {
                scope: AccessScope::User,
                retry_after_secs: retry,
                limit: eff_user_limit,
                window_secs: effective.user_window_secs,
                mode: effective.mode,
                auto_banned_secs,
            };
        }

        let group_key = gid
            .filter(|_| eff_group_limit > 0 && effective.group_window_secs > 0)
            .map(|g| BucketKey {
                bot_id: bot_id.to_owned(),
                scope: AccessScope::Group,
                scope_id: g.to_owned(),
                command: canonical_cmd.to_owned(),
            });
        if let Some(ref key) = group_key
            && let Some(retry) = probe_bucket(
                &mut guard,
                key,
                eff_group_limit,
                effective.group_window_secs,
                now,
            )
        {
            drop(guard);
            return RateLimitDecision::Limited {
                scope: AccessScope::Group,
                retry_after_secs: retry,
                limit: eff_group_limit,
                window_secs: effective.group_window_secs,
                mode: effective.mode,
                auto_banned_secs: None,
            };
        }

        // 2. 两维度均未超限 -> 按硬容量上限淘汰后原子记入本次调用时间戳
        if let Some(key) = user_key {
            push_timestamp(&mut guard, self.max_buckets, key, now);
        }
        if let Some(key) = group_key {
            push_timestamp(&mut guard, self.max_buckets, key, now);
        }

        RateLimitDecision::Allowed
    }

    fn bump_violation(
        &self,
        cfg: &RateLimitConfig,
        bot_id: &str,
        uid: &str,
        actor_level: PermissionLevel,
        now: Instant,
    ) -> Option<u64> {
        if cfg.violation_ban_threshold == 0
            || uid.is_empty()
            || actor_level == PermissionLevel::SuperAdmin
        {
            return None;
        }
        let decay = Duration::from_secs(cfg.violation_ban_secs.max(300));
        let mut v_guard = self
            .violations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let v_key = (bot_id.to_owned(), uid.to_owned());
        ensure_violation_capacity(&mut v_guard, self.max_buckets, &v_key, decay, now);
        let entry = v_guard.entry(v_key).or_insert(ViolationEntry {
            count: 0,
            last_violation: now,
        });
        if now.saturating_duration_since(entry.last_violation) >= decay {
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        entry.last_violation = now;
        if entry.count >= cfg.violation_ban_threshold {
            entry.count = 0;
            Some(cfg.violation_ban_secs.max(1))
        } else {
            None
        }
    }
}

/// 合并 DB 动态限流覆盖 > 静态单指令覆盖 > 全局默认，计算指定规范指令的生效限流参数。
#[must_use]
pub fn resolve_effective_rate_limit(
    state: &HostState,
    bot_id: &str,
    canonical_cmd: &str,
    db_rules: &[CommandRateLimitRecord],
) -> EffectiveRateLimit {
    // 1. DB 精确指令匹配 -> DB 通配 `*`
    if let Some(r) = db_rules.iter().find(|r| {
        r.command != "*" && canonicalize_command(state, bot_id, &r.command) == canonical_cmd
    }) {
        return EffectiveRateLimit {
            user_limit: r.user_limit,
            user_window_secs: r.user_window_secs,
            group_limit: r.group_limit,
            group_window_secs: r.group_window_secs,
            mode: r.mode,
        };
    }
    if let Some(r) = db_rules.iter().find(|r| r.command == "*") {
        return EffectiveRateLimit {
            user_limit: r.user_limit,
            user_window_secs: r.user_window_secs,
            group_limit: r.group_limit,
            group_window_secs: r.group_window_secs,
            mode: r.mode,
        };
    }

    // 2. 静态单指令覆盖精确匹配 -> 静态通配 `*`
    let cfg = &state.config.rate_limit;
    if let Some(r) = cfg.commands.iter().find(|r| {
        r.command.trim() != "*" && canonicalize_command(state, bot_id, &r.command) == canonical_cmd
    }) {
        return EffectiveRateLimit {
            user_limit: r.user_limit,
            user_window_secs: r.user_window_secs,
            group_limit: r.group_limit,
            group_window_secs: r.group_window_secs,
            mode: r.mode,
        };
    }
    if let Some(r) = cfg.commands.iter().find(|r| r.command.trim() == "*") {
        return EffectiveRateLimit {
            user_limit: r.user_limit,
            user_window_secs: r.user_window_secs,
            group_limit: r.group_limit,
            group_window_secs: r.group_window_secs,
            mode: r.mode,
        };
    }

    // 3. 全局默认
    EffectiveRateLimit {
        user_limit: cfg.default_user_limit,
        user_window_secs: cfg.default_user_window_secs,
        group_limit: cfg.default_group_limit,
        group_window_secs: cfg.default_group_window_secs,
        mode: DisableActionMode::Deny,
    }
}

/// 在指令执行前统一执行速率限制校验；命中时记录指标、可选自动短封并按模式回复提示卡，返回 `true` 中止执行。
pub async fn enforce_command_rate_limit(
    state: &HostState,
    envelope: &EventEnvelope,
    actor: &str,
    actor_level: PermissionLevel,
    canonical_cmd: &str,
) -> bool {
    let cfg = &state.config.rate_limit;
    if !cfg.enabled {
        return false;
    }
    if actor_level == PermissionLevel::SuperAdmin
        && (cfg.exempt_super_admin || is_super_exempt_lifeline(canonical_cmd))
    {
        return false;
    }

    let db_rules = state
        .store
        .list_command_rate_limits(&envelope.bot_id)
        .await
        .unwrap_or_default();
    let effective = resolve_effective_rate_limit(state, &envelope.bot_id, canonical_cmd, &db_rules);
    let decision = state.rate_limiter.check_and_record(
        cfg,
        effective,
        &envelope.bot_id,
        actor,
        actor_level,
        extract_group_or_channel_id(envelope.source_target.as_ref()),
        canonical_cmd,
    );

    let RateLimitDecision::Limited {
        scope,
        retry_after_secs,
        limit,
        window_secs,
        mode,
        auto_banned_secs,
    } = decision
    else {
        return false;
    };

    let _ = state
        .store
        .increment_metric(&envelope.bot_id, METRIC_WARNINGS, 1)
        .await;
    let _ = state
        .store
        .increment_metric(&envelope.bot_id, METRIC_SKIPPED, 1)
        .await;
    let _ = state.store.try_record_command_stat(
        &envelope.bot_id,
        &beijing_today_str(),
        canonical_cmd,
        0,
        0,
        1,
        1,
    );

    // 连续违规达到阈值 -> 自动写入限时 `ban_records`
    if let Some(ban_secs) = auto_banned_secs
        && !actor.trim().is_empty()
    {
        let now = Utc::now();
        let expires = (now + ChronoDuration::seconds(i64::try_from(ban_secs).unwrap_or(300)))
            .to_rfc3339_opts(SecondsFormat::Secs, true);
        let _ = state
            .store
            .upsert_ban(BanRecord {
                bot_id: envelope.bot_id.clone(),
                scope_type: AccessScope::User,
                scope_id: actor.trim().to_owned(),
                mode,
                reason: format!("连续触发 {canonical_cmd} 速率限制自动短封"),
                banned_by: "rate_limiter".to_owned(),
                expires_at: Some(expires),
                updated_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            })
            .await;
    }

    tracing::warn!(
        bot_id = %envelope.bot_id,
        command = %canonical_cmd,
        scope = scope.as_str(),
        retry_after_secs,
        auto_banned_secs = ?auto_banned_secs,
        "command blocked by rate limit"
    );

    if mode == DisableActionMode::Deny
        && let Some(target) = envelope.source_target.clone()
    {
        let card = build_rate_limited_card(
            canonical_cmd,
            scope,
            retry_after_secs,
            limit,
            window_secs,
            auto_banned_secs,
        );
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
    true
}

/// 构造限流命中时的中文 Markdown 提示卡片（通过 `validate_enterprise()` 零告警）。
#[must_use]
pub fn build_rate_limited_card(
    canonical_cmd: &str,
    scope: AccessScope,
    retry_after_secs: u64,
    limit: u32,
    window_secs: u64,
    auto_banned_secs: Option<u64>,
) -> CardSpec {
    let scope_zh = match scope {
        AccessScope::Group => "当前群聊",
        _ => "当前账号",
    };
    let quote = match auto_banned_secs {
        Some(secs) => {
            format!("{scope_zh}调用 {canonical_cmd} 连续触发速率限制，已自动临时封禁 {secs} 秒。")
        }
        None => {
            format!("{scope_zh}调用 {canonical_cmd} 过于频繁，请等待 {retry_after_secs} 秒后再试。")
        }
    };
    CardSpec::builder("请求过于频繁")
        .tone(CardTone::Warning)
        .badge(format!("冷却 {retry_after_secs}s"))
        .summary_quote(quote)
        .code_field("触发指令", canonical_cmd)
        .code_field("当前限额", format!("{limit} 次 / {window_secs} 秒"))
        .code_field("剩余等待", format!("{retry_after_secs} 秒"))
        .footnote("请稍后再试 · 超级管理员可通过 /ratelimit reset 清除冷却")
        .build()
}

fn is_super_exempt_lifeline(canonical_cmd: &str) -> bool {
    matches!(
        canonical_cmd,
        "/unban" | "/cmd" | "/perm" | "/ratelimit" | "/settings"
    )
}

fn scale_limit(base: u32, level: PermissionLevel, cfg: &RateLimitConfig) -> u32 {
    if base == 0 {
        return 0;
    }
    match level {
        PermissionLevel::User => base,
        PermissionLevel::Trusted => base.saturating_mul(cfg.trusted_multiplier.max(1)),
        PermissionLevel::Admin | PermissionLevel::SuperAdmin => {
            base.saturating_mul(cfg.admin_multiplier.max(1))
        }
    }
}

fn probe_bucket(
    map: &mut HashMap<BucketKey, BucketEntry>,
    key: &BucketKey,
    limit: u32,
    window_secs: u64,
    now: Instant,
) -> Option<u64> {
    let window = Duration::from_secs(window_secs.max(1));
    let entry = map.get_mut(key)?;
    while let Some(&front) = entry.timestamps.front() {
        if now.saturating_duration_since(front) >= window {
            entry.timestamps.pop_front();
        } else {
            break;
        }
    }
    entry.last_seen = now;
    if entry.timestamps.len() >= limit as usize {
        let oldest = entry.timestamps.front().copied().unwrap_or(now);
        let elapsed = now.saturating_duration_since(oldest);
        let remain = window.saturating_sub(elapsed);
        let secs = remain.as_secs() + u64::from(remain.subsec_nanos() > 0);
        Some(secs.max(1))
    } else {
        None
    }
}

fn push_timestamp(
    map: &mut HashMap<BucketKey, BucketEntry>,
    max_buckets: usize,
    key: BucketKey,
    now: Instant,
) {
    if !map.contains_key(&key) && map.len() >= max_buckets {
        let idle = Duration::from_secs(STALE_BUCKET_SECS);
        map.retain(|_, e| {
            !e.timestamps.is_empty() && now.saturating_duration_since(e.last_seen) < idle
        });
        if map.len() >= max_buckets {
            evict_oldest_entries(map, max_buckets, |e| e.last_seen);
        }
    }
    let entry = map.entry(key).or_insert_with(|| BucketEntry {
        timestamps: VecDeque::new(),
        last_seen: now,
    });
    entry.timestamps.push_back(now);
    entry.last_seen = now;
}

fn ensure_violation_capacity(
    map: &mut HashMap<(String, String), ViolationEntry>,
    max_buckets: usize,
    incoming_key: &(String, String),
    decay: Duration,
    now: Instant,
) {
    if map.contains_key(incoming_key) || map.len() < max_buckets {
        return;
    }
    map.retain(|_, v| now.saturating_duration_since(v.last_violation) < decay);
    if map.len() >= max_buckets {
        evict_oldest_entries(map, max_buckets, |v| v.last_violation);
    }
}

/// 当哈希表达到硬上限时，以 O(N) 分区批量驱逐最旧 10%（且至少 1 条）条目，
/// 严格维持 `map.len() < max_buckets` 并为后续插入预留余量，避免每次请求全表空扫。
fn evict_oldest_entries<K, V, F>(map: &mut HashMap<K, V>, max_buckets: usize, ts_of: F)
where
    K: Clone + Eq + std::hash::Hash,
    F: Fn(&V) -> Instant,
{
    let len = map.len();
    if len < max_buckets || len == 0 {
        return;
    }
    let batch = (max_buckets / 10).max(1);
    let min_needed = len.saturating_sub(max_buckets).saturating_add(1);
    let evict_count = batch.max(min_needed).min(len);

    let mut entries: Vec<(K, Instant)> = map.iter().map(|(k, v)| (k.clone(), ts_of(v))).collect();
    if evict_count < entries.len() {
        entries.select_nth_unstable_by_key(evict_count - 1, |(_, ts)| *ts);
    }
    for (k, _) in entries.into_iter().take(evict_count) {
        map.remove(&k);
    }
}
