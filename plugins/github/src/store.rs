//! 插件专属 SQLite（WAL 模式）订阅、短 ID（`#r1`）、聚合摘要与二次确认存储。
//!
//! 仅保存订阅元数据、短 ID 映射与单仓手工 Webhook 的 HMAC 验证 secret（`Debug` 脱敏、绝不打日志）；
//! **绝不**存储任何 GitHub 用户 OAuth token 或 GitHub App 私钥。

mod records;

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use bot_rpc_schema::GithubUserAction;
use chrono::Utc;
use qq_official_types::{CardTone, MessageTarget};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// 订阅数据来源通道。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionSource {
    /// 宿主转发的 GitHub App Installation Webhook。
    #[default]
    AppWebhook,
    /// 单仓手工配置的 HMAC-SHA256 Webhook（`POST /ext/github/webhook/{sub_id}`）。
    ManualWebhook,
    /// 第三方公开仓 ETag 轮询。
    PollPublic,
}

impl SubscriptionSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AppWebhook => "app_webhook",
            Self::ManualWebhook => "manual_webhook",
            Self::PollPublic => "poll_public",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "app" | "app_webhook" => Some(Self::AppWebhook),
            "manual" | "manual_webhook" => Some(Self::ManualWebhook),
            "poll" | "poll_public" => Some(Self::PollPublic),
            _ => None,
        }
    }
}

/// 通知投递模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    Realtime,
    Digest,
}

impl DeliveryMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Realtime => "realtime",
            Self::Digest => "digest",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "realtime" | "rt" => Some(Self::Realtime),
            "digest" | "batch" => Some(Self::Digest),
            _ => None,
        }
    }

    /// 群聊 / C2C / 频道统一默认 `realtime`：宿主会优先借道被动回复，不占主动配额时即时送达。
    #[must_use]
    pub const fn default_for_target(_target: &MessageTarget) -> Self {
        Self::Realtime
    }
}

/// 短 ID 指向的 GitHub 实体类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShortRefKind {
    Issue,
    Pr,
    ReviewComment,
}

impl ShortRefKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Pr => "pr",
            Self::ReviewComment => "review_comment",
        }
    }

    #[must_use]
    pub fn from_db(raw: &str) -> Self {
        match raw {
            "pr" => Self::Pr,
            "review_comment" => Self::ReviewComment,
            _ => Self::Issue,
        }
    }
}

/// 仓库订阅记录（`Debug` 脱敏 `webhook_secret`）。
#[derive(Clone)]
pub struct Subscription {
    pub id: i64,
    pub bot_id: String,
    pub target: MessageTarget,
    pub repo_full_name: String,
    pub source: SubscriptionSource,
    pub events: Vec<String>,
    pub delivery_mode: DeliveryMode,
    /// 仅单仓 `manual_webhook` 使用的 HMAC 校验密钥；严禁写入日志或返回给群聊。
    pub webhook_secret: Option<String>,
    /// `webhook_secret` 的 SHA-256 指纹，供审计与状态核对。
    pub webhook_secret_hash: Option<String>,
    pub etag: Option<String>,
    pub last_event_id: Option<String>,
    pub enabled: bool,
    pub created_by: String,
    pub created_at: String,
}

impl Subscription {
    /// 纯事件名过滤项（排除 `branch:` / `!branch:` 分支规则）。
    #[must_use]
    pub fn event_filters(&self) -> Vec<&str> {
        self.events
            .iter()
            .map(String::as_str)
            .filter(|e| !e.starts_with("branch:") && !e.starts_with("!branch:"))
            .collect()
    }

    /// 分支过滤规则（`branch:main` / `!branch:wip/*` 去掉前缀后展示为 `main` / `!wip/*`）。
    #[must_use]
    pub fn branch_filters(&self) -> Vec<String> {
        self.events
            .iter()
            .filter_map(|e| {
                if let Some(pat) = e.strip_prefix("branch:") {
                    Some(pat.to_owned())
                } else {
                    e.strip_prefix("!branch:").map(|pat| format!("!{pat}"))
                }
            })
            .collect()
    }

    /// 判断该订阅是否关心指定 GitHub 事件名（事件过滤为空或含 `"*"` 时表示全订阅）。
    #[must_use]
    pub fn accepts_event(&self, event: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let evs = self.event_filters();
        evs.is_empty()
            || evs
                .iter()
                .any(|e| *e == "*" || e.eq_ignore_ascii_case(event))
    }

    /// 判断该订阅是否关心指定分支（用于 Push / Workflow 过滤；未配置分支规则时全部放行）。
    ///
    /// 支持 `branch:main`、`branch:release/*` 白名单与 `!branch:wip/*` 黑名单；黑名单优先。
    #[must_use]
    pub fn accepts_branch(&self, branch: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let b = branch.trim();
        if b.is_empty() {
            return true;
        }
        let mut allows: Vec<&str> = Vec::new();
        for rule in &self.events {
            if let Some(pat) = rule.strip_prefix("!branch:") {
                if branch_glob_matches(pat, b) {
                    return false;
                }
            } else if let Some(pat) = rule.strip_prefix("branch:") {
                allows.push(pat);
            }
        }
        allows.is_empty() || allows.iter().any(|pat| branch_glob_matches(pat, b))
    }
}

fn branch_glob_matches(pattern: &str, branch: &str) -> bool {
    let p = pattern.trim();
    if p == "*" {
        return true;
    }
    if let Some(prefix) = p.strip_suffix('*') {
        branch
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
    } else {
        branch.eq_ignore_ascii_case(p)
    }
}

impl fmt::Debug for Subscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subscription")
            .field("id", &self.id)
            .field("bot_id", &self.bot_id)
            .field("target", &self.target)
            .field("repo_full_name", &self.repo_full_name)
            .field("source", &self.source)
            .field("events", &self.events)
            .field("delivery_mode", &self.delivery_mode)
            .field(
                "webhook_secret",
                &self.webhook_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("webhook_secret_hash", &self.webhook_secret_hash)
            .field("etag", &self.etag)
            .field("last_event_id", &self.last_event_id)
            .field("enabled", &self.enabled)
            .field("created_by", &self.created_by)
            .finish()
    }
}

/// 新建/更新订阅入参。
#[derive(Clone)]
pub struct NewSubscription {
    pub bot_id: String,
    pub target: MessageTarget,
    pub repo_full_name: String,
    pub source: SubscriptionSource,
    pub events: Vec<String>,
    pub delivery_mode: DeliveryMode,
    pub webhook_secret: Option<String>,
    pub created_by: String,
}

/// 短 ID 映射记录（展示为 `#r{short_id}`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShortRef {
    pub short_id: i64,
    pub repo_full_name: String,
    pub kind: ShortRefKind,
    pub number: u64,
    pub comment_id: Option<u64>,
    pub html_url: String,
    pub title: String,
    pub created_at: String,
}

impl ShortRef {
    /// 拆分 `owner/repo`。
    #[must_use]
    pub fn split_repo(&self) -> Option<(&str, &str)> {
        self.repo_full_name.split_once('/')
    }

    /// 格式化展示用短标签（如 `#r12`）。
    #[must_use]
    pub fn tag(&self) -> String {
        format!("#r{}", self.short_id)
    }
}

/// 待聚合推送的摘要条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDigest {
    pub id: i64,
    pub subscription_id: i64,
    pub bot_id: String,
    pub target: MessageTarget,
    pub repo_full_name: String,
    pub short_id: Option<i64>,
    pub event_type: String,
    pub tone: CardTone,
    pub summary: String,
    pub html_url: Option<String>,
    pub created_at: String,
}

/// 新建待聚合摘要条目。
#[derive(Debug, Clone)]
pub struct NewPendingDigest {
    pub subscription_id: i64,
    pub bot_id: String,
    pub target: MessageTarget,
    pub repo_full_name: String,
    pub short_id: Option<i64>,
    pub event_type: String,
    pub tone: CardTone,
    pub summary: String,
    pub html_url: Option<String>,
}

/// 待二次确认的高危写操作记录（`MergePullRequest` / `CloseIssue` / `ClosePullRequest`）。
#[derive(Debug, Clone)]
pub struct PendingConfirmation {
    pub token: String,
    pub bot_id: String,
    pub actor_openid: String,
    pub repo_full_name: String,
    pub short_id: Option<i64>,
    pub action: GithubUserAction,
    pub summary: String,
    pub expires_at_unix: i64,
}

/// 快速回复会话绑定记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplySession {
    pub session_key: String,
    pub bot_id: String,
    pub actor_openid: String,
    pub short_id: i64,
    pub lease_token: Option<String>,
    pub expires_at_unix: i64,
}

/// 持久化待合并的 `workflow_run` 完成记录（防止插件在 90s 静默期内重启丢失事件）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWorkflowRow {
    pub id: i64,
    pub sub_id: i64,
    pub repo: String,
    pub head_sha: String,
    pub run_id: Option<u64>,
    pub run_attempt: u64,
    pub event_json: String,
    pub created_at_unix: i64,
}

/// 存储错误类型。
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store mutex poisoned")]
    LockPoisoned,
}

/// 线程安全的插件专属 SQLite WAL 存储句柄。
#[derive(Clone)]
pub struct GithubStore {
    conn: Arc<Mutex<Connection>>,
}

impl GithubStore {
    /// 打开或创建 `BOT_PLUGIN_DATA_DIR/github.db` 并启用 WAL 与外键约束。
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    /// 打开内存数据库（专供单元测试）。
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;

             CREATE TABLE IF NOT EXISTS subscriptions (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 bot_id TEXT NOT NULL,
                 target_json TEXT NOT NULL,
                 target_key TEXT NOT NULL,
                 repo_full_name TEXT NOT NULL,
                 source TEXT NOT NULL,
                 events_json TEXT NOT NULL,
                 delivery_mode TEXT NOT NULL,
                 webhook_secret TEXT,
                 webhook_secret_hash TEXT,
                 etag TEXT,
                 last_event_id TEXT,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 created_by TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 UNIQUE(bot_id, target_key, repo_full_name, source)
             );

             CREATE INDEX IF NOT EXISTS idx_sub_repo_source
                 ON subscriptions(repo_full_name, source, enabled);

             CREATE TABLE IF NOT EXISTS short_refs (
                 short_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 repo_full_name TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 number INTEGER NOT NULL,
                 comment_id INTEGER,
                 html_url TEXT NOT NULL,
                 title TEXT NOT NULL,
                 created_at TEXT NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_short_refs_lookup
                 ON short_refs(repo_full_name, kind, number, comment_id);

             CREATE TABLE IF NOT EXISTS pending_digests (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 subscription_id INTEGER NOT NULL,
                 bot_id TEXT NOT NULL,
                 target_json TEXT NOT NULL,
                 repo_full_name TEXT NOT NULL,
                 short_id INTEGER,
                 event_type TEXT NOT NULL,
                 tone TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 html_url TEXT,
                 created_at TEXT NOT NULL,
                 flushed_at TEXT
             );

             CREATE INDEX IF NOT EXISTS idx_pending_digests_unflushed
                 ON pending_digests(flushed_at, bot_id);

             CREATE TABLE IF NOT EXISTS pending_confirmations (
                 token TEXT PRIMARY KEY,
                 bot_id TEXT NOT NULL,
                 actor_openid TEXT NOT NULL,
                 repo_full_name TEXT NOT NULL,
                 short_id INTEGER,
                 action_json TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 expires_at_unix INTEGER NOT NULL,
                 consumed INTEGER NOT NULL DEFAULT 0
             );

             CREATE TABLE IF NOT EXISTS reply_sessions (
                 session_key TEXT PRIMARY KEY,
                 bot_id TEXT NOT NULL,
                 actor_openid TEXT NOT NULL,
                 short_id INTEGER NOT NULL,
                 lease_token TEXT,
                 expires_at_unix INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS pending_workflow_batches (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 sub_id INTEGER NOT NULL,
                 repo TEXT NOT NULL,
                 head_sha TEXT NOT NULL,
                 run_id INTEGER,
                 run_attempt INTEGER NOT NULL DEFAULT 1,
                 event_json TEXT NOT NULL,
                 created_at_unix INTEGER NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_pending_wf_group
                 ON pending_workflow_batches(sub_id, repo, head_sha);
             CREATE INDEX IF NOT EXISTS idx_pending_wf_dedup
                 ON pending_workflow_batches(sub_id, repo, run_id, run_attempt);",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub(super) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::LockPoisoned)
    }

    /// 新增或更新仓库订阅（按 `(bot_id, target_key, repo_full_name, source)` 幂等 upsert）。
    pub fn upsert_subscription(&self, input: &NewSubscription) -> Result<Subscription, StoreError> {
        let now = Utc::now().to_rfc3339();
        let repo = input.repo_full_name.trim().to_ascii_lowercase();
        let target_json = serde_json::to_string(&input.target)?;
        let target_key = input.target.target_key();
        let events_json = serde_json::to_string(&input.events)?;
        let secret_hash = input.webhook_secret.as_deref().map(sha256_hex);

        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO subscriptions (
                 bot_id, target_json, target_key, repo_full_name, source,
                 events_json, delivery_mode, webhook_secret, webhook_secret_hash,
                 enabled, created_by, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11, ?11)
             ON CONFLICT(bot_id, target_key, repo_full_name, source) DO UPDATE SET
                 events_json = excluded.events_json,
                 delivery_mode = excluded.delivery_mode,
                 webhook_secret = COALESCE(excluded.webhook_secret, subscriptions.webhook_secret),
                 webhook_secret_hash = COALESCE(excluded.webhook_secret_hash, subscriptions.webhook_secret_hash),
                 enabled = 1,
                 updated_at = excluded.updated_at",
            params![
                input.bot_id,
                target_json,
                target_key,
                repo,
                input.source.as_str(),
                events_json,
                input.delivery_mode.as_str(),
                input.webhook_secret,
                secret_hash,
                input.created_by,
                now,
            ],
        )?;

        conn.query_row(
            "SELECT id, bot_id, target_json, repo_full_name, source, events_json, delivery_mode,
                    webhook_secret, webhook_secret_hash, etag, last_event_id, enabled, created_by, created_at
             FROM subscriptions
             WHERE bot_id = ?1 AND target_key = ?2 AND repo_full_name = ?3 AND source = ?4",
            params![input.bot_id, target_key, repo, input.source.as_str()],
            row_to_subscription,
        )
        .map_err(StoreError::from)
    }

    /// 取消当前会话对指定仓库的全部订阅，返回删除条数。
    pub fn remove_subscription(
        &self,
        bot_id: &str,
        target: &MessageTarget,
        repo_full_name: &str,
    ) -> Result<usize, StoreError> {
        let repo = repo_full_name.trim().to_ascii_lowercase();
        let conn = self.lock()?;
        let affected = conn.execute(
            "DELETE FROM subscriptions WHERE bot_id = ?1 AND target_key = ?2 AND repo_full_name = ?3",
            params![bot_id, target.target_key(), repo],
        )?;
        Ok(affected)
    }

    /// 按主键查询订阅（用于单仓手工 Webhook 路由）。
    pub fn get_subscription(&self, id: i64) -> Result<Option<Subscription>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, bot_id, target_json, repo_full_name, source, events_json, delivery_mode,
                    webhook_secret, webhook_secret_hash, etag, last_event_id, enabled, created_by, created_at
             FROM subscriptions WHERE id = ?1",
            params![id],
            row_to_subscription,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// 列出指定聊天目标下的所有启用订阅。
    pub fn list_subscriptions_for_target(
        &self,
        bot_id: &str,
        target: &MessageTarget,
    ) -> Result<Vec<Subscription>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, bot_id, target_json, repo_full_name, source, events_json, delivery_mode,
                    webhook_secret, webhook_secret_hash, etag, last_event_id, enabled, created_by, created_at
             FROM subscriptions
             WHERE bot_id = ?1 AND target_key = ?2 AND enabled = 1
             ORDER BY repo_full_name ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![bot_id, target.target_key()], row_to_subscription)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// 查找关注指定仓库的所有启用 App Webhook 订阅。
    pub fn find_app_webhook_subscriptions(
        &self,
        repo_full_name: &str,
    ) -> Result<Vec<Subscription>, StoreError> {
        let repo = repo_full_name.trim().to_ascii_lowercase();
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, bot_id, target_json, repo_full_name, source, events_json, delivery_mode,
                    webhook_secret, webhook_secret_hash, etag, last_event_id, enabled, created_by, created_at
             FROM subscriptions
             WHERE repo_full_name = ?1 AND source = 'app_webhook' AND enabled = 1",
        )?;
        let rows = stmt.query_map(params![repo], row_to_subscription)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// 列出全部启用的公开仓轮询订阅。
    pub fn list_poll_subscriptions(&self) -> Result<Vec<Subscription>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, bot_id, target_json, repo_full_name, source, events_json, delivery_mode,
                    webhook_secret, webhook_secret_hash, etag, last_event_id, enabled, created_by, created_at
             FROM subscriptions
             WHERE source = 'poll_public' AND enabled = 1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], row_to_subscription)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// 更新公开仓轮询的 ETag 与最新事件水位线。
    pub fn update_poll_cursor(
        &self,
        sub_id: i64,
        etag: Option<&str>,
        last_event_id: Option<&str>,
    ) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.lock()?;
        conn.execute(
            "UPDATE subscriptions
             SET etag = COALESCE(?2, etag),
                 last_event_id = COALESCE(?3, last_event_id),
                 updated_at = ?4
             WHERE id = ?1",
            params![sub_id, etag, last_event_id, now],
        )?;
        Ok(())
    }

    /// 统计指定仓库在所有会话中仍处于启用状态的订阅数量（用于 unwatch 联动清理校验白名单）。
    pub fn count_enabled_subscriptions_for_repo(
        &self,
        repo_full_name: &str,
    ) -> Result<usize, StoreError> {
        let repo = repo_full_name.trim().to_ascii_lowercase();
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM subscriptions WHERE repo_full_name = ?1 AND enabled = 1",
            params![repo],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// 列出全部去重后的启用订阅仓库名。
    pub fn list_distinct_enabled_repos(&self) -> Result<Vec<String>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT repo_full_name FROM subscriptions
             WHERE enabled = 1
             ORDER BY repo_full_name ASC",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// 列出全部去重后的启用订阅 `(repo_full_name, bot_id, created_by)` 元组，
    /// 供启动握手后携带原始创建者身份同步至宿主只读校验白名单（跳过缺失 `bot_id`/`created_by` 的旧记录）。
    pub fn list_distinct_enabled_repo_owners(
        &self,
    ) -> Result<Vec<(String, String, String)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT repo_full_name, TRIM(bot_id), TRIM(created_by)
             FROM subscriptions
             WHERE enabled = 1 AND TRIM(bot_id) != '' AND TRIM(created_by) != ''
             ORDER BY repo_full_name ASC, TRIM(bot_id) ASC, TRIM(created_by) ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// 持久化待合并的 `workflow_run` 完成事件；若同 `(sub_id, repo, run_id, run_attempt)` 已在库中返回 `Ok(None)`。
    #[allow(clippy::too_many_arguments)]
    pub fn insert_pending_workflow_if_new(
        &self,
        sub_id: i64,
        repo: &str,
        head_sha: &str,
        run_id: Option<u64>,
        run_attempt: u64,
        event_json: &str,
        created_at_unix: i64,
    ) -> Result<Option<i64>, StoreError> {
        let repo = repo.trim().to_ascii_lowercase();
        let sha = head_sha.trim().to_ascii_lowercase();
        let run_id_i64 = run_id.and_then(|v| i64::try_from(v).ok());
        let attempt_i64 = i64::try_from(run_attempt).unwrap_or(1);
        let conn = self.lock()?;
        if let Some(rid) = run_id_i64 {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT id FROM pending_workflow_batches
                     WHERE sub_id = ?1 AND repo = ?2 AND run_id = ?3 AND run_attempt = ?4
                     LIMIT 1",
                    params![sub_id, repo, rid, attempt_i64],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_some() {
                return Ok(None);
            }
        }
        conn.execute(
            "INSERT INTO pending_workflow_batches
             (sub_id, repo, head_sha, run_id, run_attempt, event_json, created_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                sub_id,
                repo,
                sha,
                run_id_i64,
                attempt_i64,
                event_json,
                created_at_unix
            ],
        )?;
        Ok(Some(conn.last_insert_rowid()))
    }

    /// 列出未过期的待合并工作流记录（同时清理超过阈值的陈旧残余，避免死信无限重放）。
    pub fn list_pending_workflows(
        &self,
        min_created_at_unix: i64,
    ) -> Result<Vec<PendingWorkflowRow>, StoreError> {
        let conn = self.lock()?;
        let _ = conn.execute(
            "DELETE FROM pending_workflow_batches WHERE created_at_unix < ?1",
            params![min_created_at_unix],
        )?;
        let mut stmt = conn.prepare(
            "SELECT id, sub_id, repo, head_sha, run_id, run_attempt, event_json, created_at_unix
             FROM pending_workflow_batches
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let run_id_opt: Option<i64> = row.get(4)?;
            let attempt_i64: i64 = row.get(5)?;
            Ok(PendingWorkflowRow {
                id: row.get(0)?,
                sub_id: row.get(1)?,
                repo: row.get(2)?,
                head_sha: row.get(3)?,
                run_id: run_id_opt.and_then(|v| u64::try_from(v).ok()),
                run_attempt: u64::try_from(attempt_i64.max(1)).unwrap_or(1),
                event_json: row.get(6)?,
                created_at_unix: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// 按行 ID 批量删除已完成或已作废的待合并工作流记录。
    pub fn delete_pending_workflow_ids(&self, ids: &[i64]) -> Result<(), StoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        {
            let mut stmt =
                tx.prepare_cached("DELETE FROM pending_workflow_batches WHERE id = ?1")?;
            for id in ids {
                stmt.execute(params![id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

fn row_to_subscription(row: &rusqlite::Row<'_>) -> rusqlite::Result<Subscription> {
    let target_json: String = row.get(2)?;
    let source_str: String = row.get(4)?;
    let events_json: String = row.get(5)?;
    let mode_str: String = row.get(6)?;
    let enabled_i: i64 = row.get(11)?;

    let target: MessageTarget = serde_json::from_str(&target_json)
        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
    let events: Vec<String> = serde_json::from_str(&events_json).unwrap_or_default();

    Ok(Subscription {
        id: row.get(0)?,
        bot_id: row.get(1)?,
        target,
        repo_full_name: row.get(3)?,
        source: SubscriptionSource::parse(&source_str).unwrap_or(SubscriptionSource::AppWebhook),
        events,
        delivery_mode: DeliveryMode::parse(&mode_str).unwrap_or(DeliveryMode::Digest),
        webhook_secret: row.get(7)?,
        webhook_secret_hash: row.get(8)?,
        etag: row.get(9)?,
        last_event_id: row.get(10)?,
        enabled: enabled_i != 0,
        created_by: row.get(12)?,
        created_at: row.get(13)?,
    })
}

/// 计算单仓手工 Webhook secret 的 SHA-256 hex 指纹。
#[must_use]
pub fn sha256_hex(secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hex::encode(hasher.finalize())
}

/// 生成 32 字节密码学随机 hex 字符串（用于单仓手工 Webhook 密钥）。
pub fn generate_webhook_secret() -> String {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).expect("OS CSPRNG unavailable");
    hex::encode(bytes)
}
