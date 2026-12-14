//! SQLite 存储行模型与查询结果类型。

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 将 Unix 秒时间戳安全转换为 RFC 3339 UTC 字符串。
#[must_use]
pub fn unix_to_rfc3339(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map_or_else(|| "1970-01-01T00:00:00Z".to_owned(), |dt| dt.to_rfc3339())
}

/// 主动消息配额原子扣减结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaConsumeOutcome {
    /// 扣减成功，返回当前周期累计已用次数。
    Allowed { used_count: u32, limit: u32 },
    /// 已达或超过上限，未执行递增。
    Exceeded { used_count: u32, limit: u32 },
}

/// 新建超额待读通知的入参。
#[derive(Debug, Clone)]
pub struct NewPendingNotification {
    pub id: String,
    pub bot_id: String,
    pub target_json: String,
    pub plugin_id: String,
    pub priority: String,
    pub title: String,
    pub body_json: String,
    pub dedup_key: Option<String>,
    pub created_at: i64,
}

/// `pending_notifications` 行记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingNotificationRecord {
    pub id: String,
    pub bot_id: String,
    pub target_json: String,
    pub plugin_id: String,
    pub priority: String,
    pub title: String,
    pub body_json: String,
    pub dedup_key: Option<String>,
    pub created_at: i64,
    pub drained_at: Option<i64>,
}

/// `media_objects` 行记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaObjectRecord {
    pub media_id: String,
    pub plugin_id: String,
    pub sha256: String,
    pub filename: String,
    pub content_type: String,
    pub file_type: u8,
    pub size_bytes: u64,
    pub local_path: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

/// `plugin_kv` 单条记录。
#[derive(Debug, Clone, PartialEq)]
pub struct KvRecord {
    pub key: String,
    pub value: Value,
    pub updated_at: i64,
    pub expires_at: Option<i64>,
}

/// `rbac_bindings` 行记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacBinding {
    pub bot_id: String,
    pub openid: String,
    pub role: String,
    pub granted_by: String,
    pub granted_at: i64,
}

/// `github_accounts` 行记录（`Debug` 脱敏加密后的令牌字段）。
#[derive(Clone, PartialEq, Eq)]
pub struct GithubAccountRecord {
    pub github_id: u64,
    pub github_login: String,
    pub avatar_url: Option<String>,
    pub scopes: Vec<String>,
    pub access_token_enc: String,
    pub refresh_token_enc: Option<String>,
    pub expires_at: Option<i64>,
    pub updated_at: i64,
}

impl fmt::Debug for GithubAccountRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubAccountRecord")
            .field("github_id", &self.github_id)
            .field("github_login", &self.github_login)
            .field("avatar_url", &self.avatar_url)
            .field("scopes", &self.scopes)
            .field("access_token_enc", &"[REDACTED]")
            .field(
                "refresh_token_enc",
                &self.refresh_token_enc.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// `github_qq_links` 联表 `github_accounts` 的完整绑定视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubLinkWithAccount {
    pub bot_id: String,
    pub user_openid: String,
    pub linked_at: i64,
    pub account: GithubAccountRecord,
}

/// `github_oauth_states` 行记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubOauthStateRecord {
    pub state: String,
    pub bot_id: String,
    pub user_openid: String,
    pub scope_id: String,
    pub is_group: bool,
    pub expires_at: i64,
    pub consumed_at: Option<i64>,
}

/// `github_short_codes` 校验与原子消费结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortCodeVerifyOutcome {
    /// 短码校验通过并已完成 `(bot_id, user_openid) -> github_id` 绑定。
    Bound {
        github_id: u64,
        github_login: String,
    },
    /// 未命中任何有效短码；返回受影响有效短码中最小的剩余可试次数（若存在）。
    Mismatch { min_remaining_attempts: Option<u32> },
    /// 因连续错误达到 `max_attempts`，当前作用域内有效短码已被作废锁定。
    LockedOut,
}

/// `github_action_confirmations` 行记录（绑定签发时的 `github_id` 防止换绑后误用他号执行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubConfirmationRecord {
    pub token_hash: String,
    pub bot_id: String,
    pub actor_openid: String,
    pub plugin_id: String,
    pub github_id: u64,
    pub action_json: String,
    pub summary: String,
    pub expires_at: i64,
    pub consumed_at: Option<i64>,
}

/// 新建审计日志入参。
#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub ts: i64,
    pub actor_kind: String,
    pub actor_id: String,
    pub bot_id: Option<String>,
    pub action: String,
    pub target: String,
    pub result: String,
    pub detail_json: Option<String>,
}

/// `audit_logs` 行记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub ts: i64,
    pub actor_kind: String,
    pub actor_id: String,
    pub bot_id: Option<String>,
    pub action: String,
    pub target: String,
    pub result: String,
    pub detail_json: Option<String>,
}
