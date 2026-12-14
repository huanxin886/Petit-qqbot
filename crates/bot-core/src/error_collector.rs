//! 报错工单收集器（`ErrorCollector`）与脱敏入口。
//!
//! 安全不变量：
//! - 任何落盘或外显的 `error_summary`、`error_detail` 与处置备注均强制经过 [`redact_diagnostic_text`]
//!   脱敏并按 Unicode 字符安全截断，杜绝 Cookie / Token / Secret / Password 明文进入 SQLite。
//! - 管理员（`Admin` / `SuperAdmin`）触发的错误自动置为 `Reported`；普通/受信任用户触发的错误默认置为
//!   `Pending`，须由本人显式同意后方对管理员可见。

use bot_rpc_schema::PermissionLevel;
use chrono::{DateTime, FixedOffset, Utc};
use qq_official_types::MessageTarget;

use crate::crypto::random_hex;
use crate::error::CoreError;
pub use crate::error_redact::redact_diagnostic_text;
use crate::store::{
    ConsentUpdateOutcome, ErrorConsentStatus, ErrorIncident, ErrorIncidentCounts,
    ErrorIncidentFilter, ErrorResolutionStatus, HostStore, ReserveNotifyOutcome,
};

/// 报错摘要落盘字符上限。
pub const MAX_ERROR_SUMMARY_CHARS: usize = 240;
/// 报错诊断详情落盘字符上限。
pub const MAX_ERROR_DETAIL_CHARS: usize = 2000;
const MAX_RESOLUTION_NOTE_CHARS: usize = 500;
const BEIJING_OFFSET_SECS: i32 = 8 * 3600;
const MAX_INCIDENT_ID_RETRIES: usize = 8;

/// 收集一条报错工单的入参。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectErrorInput {
    pub bot_id: String,
    pub command: String,
    pub plugin_id: String,
    pub actor_openid: String,
    pub actor_level: PermissionLevel,
    pub source_target: Option<MessageTarget>,
    pub source_msg_id: Option<String>,
    pub error_code: String,
    pub error_summary: String,
    pub error_detail: String,
}

/// 宿主报错收集与工单生命周期管理器。
///
/// 内部持有可廉价 `Clone` 的 [`HostStore`]（已封装 `Arc` 写线程与只读连接池），
/// 因此可直接 `Clone` 并在异步任务与 RPC 处理器间共享。
#[derive(Debug, Clone)]
pub struct ErrorCollector {
    store: HostStore,
}

impl ErrorCollector {
    /// 基于现有 [`HostStore`] 构造报错收集器。
    #[must_use]
    pub fn new(store: HostStore) -> Self {
        Self { store }
    }

    /// 收集一条报错工单：自动脱敏、按字符安全截断、生成北京时间短工单号（冲突重试）并落盘。
    pub async fn collect(&self, input: CollectErrorInput) -> Result<ErrorIncident, CoreError> {
        let bot_id = input.bot_id.trim().to_owned();
        if bot_id.is_empty() {
            return Err(CoreError::Validation("bot_id must not be empty".to_owned()));
        }

        let command = sanitize_command_token(&input.command);
        let plugin_id = sanitize_slug(&input.plugin_id, "host", 48);
        let actor_openid = sanitize_slug(&input.actor_openid, "", 96);
        let error_code = sanitize_error_code(&input.error_code);
        let redacted_summary =
            redact_diagnostic_text(input.error_summary.trim(), MAX_ERROR_SUMMARY_CHARS);
        let error_summary = if redacted_summary.is_empty() {
            "未知错误".to_owned()
        } else {
            redacted_summary
        };
        let error_detail =
            redact_diagnostic_text(input.error_detail.trim(), MAX_ERROR_DETAIL_CHARS);

        let source_target_json = match &input.source_target {
            Some(target) => serde_json::to_string(target).map_err(|err| {
                CoreError::Validation(format!("failed to serialize source_target: {err}"))
            })?,
            None => String::new(),
        };
        let source_msg_id = input
            .source_msg_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let consent_status = if input.actor_level.is_admin() {
            ErrorConsentStatus::Reported
        } else {
            ErrorConsentStatus::Pending
        };

        let now = Utc::now();
        let now_unix = now.timestamp();

        let mut incident = ErrorIncident {
            incident_id: String::new(),
            bot_id,
            command,
            plugin_id,
            actor_openid,
            actor_level: input.actor_level.as_str().to_owned(),
            source_target_json,
            source_msg_id,
            error_code,
            error_summary,
            error_detail,
            consent_status,
            resolution_status: ErrorResolutionStatus::Open,
            handled_by: None,
            resolution_note: None,
            notified_user: false,
            notify_unconfirmed: false,
            created_at: now_unix,
            updated_at: now_unix,
            resolved_at: None,
        };

        for _ in 0..MAX_INCIDENT_ID_RETRIES {
            incident.incident_id = generate_incident_id_at(now)?;
            if self.store.try_insert_error_incident(&incident).await? {
                return Ok(incident);
            }
        }

        Err(CoreError::Store(
            "failed to allocate unique error incident_id after retries".to_owned(),
        ))
    }

    /// 触发者确认同意上报报错诊断信息（仅允许原触发者由 `Pending -> Reported`）。
    pub async fn approve_consent(
        &self,
        incident_id: &str,
        actor_openid: &str,
    ) -> Result<ConsentUpdateOutcome, CoreError> {
        self.store
            .update_error_consent(incident_id, actor_openid, ErrorConsentStatus::Reported)
            .await
    }

    /// 触发者拒绝上报报错诊断信息（仅允许原触发者由 `Pending -> Declined` 并同步清空 `error_detail`）。
    pub async fn decline_consent(
        &self,
        incident_id: &str,
        actor_openid: &str,
    ) -> Result<ConsentUpdateOutcome, CoreError> {
        self.store
            .update_error_consent(incident_id, actor_openid, ErrorConsentStatus::Declined)
            .await
    }

    /// 查询单条报错工单详情。
    pub async fn get(&self, incident_id: &str) -> Result<Option<ErrorIncident>, CoreError> {
        self.store.get_error_incident(incident_id).await
    }

    /// 按条件倒序查询报错工单列表。
    pub async fn list(
        &self,
        filter: &ErrorIncidentFilter,
    ) -> Result<Vec<ErrorIncident>, CoreError> {
        self.store.list_error_incidents(filter).await
    }

    /// 统计指定 `bot_id` 各状态维度的报错工单计数。
    pub async fn counts(&self, bot_id: &str) -> Result<ErrorIncidentCounts, CoreError> {
        self.store.count_error_incidents(bot_id).await
    }

    /// 更新工单处置状态、处理人与说明（备注同步经过脱敏截断）。
    pub async fn resolve(
        &self,
        incident_id: &str,
        status: ErrorResolutionStatus,
        handled_by: &str,
        resolution_note: Option<&str>,
    ) -> Result<Option<ErrorIncident>, CoreError> {
        let sanitized_note = resolution_note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|note| redact_diagnostic_text(note, MAX_RESOLUTION_NOTE_CHARS));
        self.store
            .resolve_error_incident(incident_id, status, handled_by, sanitized_note.as_deref())
            .await
    }

    /// 原子抢占该工单的用户通知标记（仅首次返回 `true`，防止重复通知）。
    pub async fn mark_notified(&self, incident_id: &str) -> Result<bool, CoreError> {
        self.store.mark_error_incident_notified(incident_id).await
    }

    /// 原子预留已上报且已修复工单的通知投递权（`notified_user: 0 -> token`；已有未确认尝试时绝不盲目重发）。
    pub async fn reserve_notify(
        &self,
        bot_id: &str,
        incident_id: &str,
    ) -> Result<ReserveNotifyOutcome, CoreError> {
        self.store
            .reserve_error_incident_notify(bot_id, incident_id)
            .await
    }

    /// 通知投递成功后仅针对本次 `attempt_token` 原子落盘为最终已送达状态（`token -> 1`）。
    pub async fn confirm_notified(
        &self,
        incident_id: &str,
        attempt_token: i64,
    ) -> Result<bool, CoreError> {
        self.store
            .confirm_error_incident_notified(incident_id, attempt_token)
            .await
    }

    /// 瞬时发信失败时仅针对本次 `attempt_token` 回滚通知占位（`token -> 0`），不干扰新尝试或已送达态。
    pub async fn reset_notify_attempt(
        &self,
        incident_id: &str,
        attempt_token: i64,
    ) -> Result<bool, CoreError> {
        self.store
            .reset_error_incident_notify_attempt(incident_id, attempt_token)
            .await
    }

    /// 显式将非零通知标记复位为 `0`（管理复位/单测辅助）。
    pub async fn reset_notified(&self, incident_id: &str) -> Result<bool, CoreError> {
        self.store.reset_error_incident_notified(incident_id).await
    }

    /// 清理早于 `older_than_unix` 且非活跃上报（`reported + open`）的历史工单。
    pub async fn prune(&self, older_than_unix: i64) -> Result<u64, CoreError> {
        self.store.prune_error_incidents(older_than_unix).await
    }

    /// 仅清理指定 `bot_id` 下早于 `older_than_unix` 的历史工单（多 Bot 隔离）。
    pub async fn prune_for_bot(
        &self,
        bot_id: &str,
        older_than_unix: i64,
    ) -> Result<u64, CoreError> {
        self.store
            .prune_error_incidents_for_bot(bot_id, older_than_unix)
            .await
    }
}

/// 生成 `ERR-YYMMDD-XXXX` 格式的易读短工单号（北京时间日期 + 4 位大写随机十六进制）。
fn generate_incident_id_at(now: DateTime<Utc>) -> Result<String, CoreError> {
    let offset = FixedOffset::east_opt(BEIJING_OFFSET_SECS).expect("UTC+8 offset is always valid");
    let date_part = now.with_timezone(&offset).format("%y%m%d");
    let rand_part = random_hex(2)?.to_ascii_uppercase();
    Ok(format!("ERR-{date_part}-{rand_part}"))
}

/// 清洗并校验指令名：仅接受以 `/` 开头、无参数/键值/特殊分隔符的单段指令（`<= 24` 字符），否则回退 `/unknown`。
#[must_use]
pub fn sanitize_command_token(raw: &str) -> String {
    let token = raw.split_whitespace().next().unwrap_or("").trim();
    if !token.starts_with('/') || token.len() < 2 || token.chars().count() > 24 {
        return "/unknown".to_owned();
    }
    let rest = &token[1..];
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
    {
        return "/unknown".to_owned();
    }
    token.to_owned()
}

fn sanitize_error_code(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return "PLUGIN_ERROR".to_owned();
    }
    trimmed.to_ascii_uppercase()
}

fn sanitize_slug(raw: &str, fallback: &str, max_chars: usize) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        .take(max_chars)
        .collect();
    if clean.is_empty() {
        fallback.to_owned()
    } else {
        clean
    }
}
