//! SQLite V8 报错工单（`error_incidents`）持久化存储操作。
//!
//! 隐私与并发不变量：
//! - `update_error_consent` 在 `IMMEDIATE` 事务中强校验 `actor_openid` 所有权，防止他人点击按钮越权修改；
//!   拒绝上报（`Declined`）时同步将 `error_detail` 清空为空串。
//! - `mark_error_incident_notified` 使用条件 `UPDATE ... WHERE notified_user = 0` 原子抢占通知权，
//!   杜绝多路径并发向同一用户重复发送修复回执。
//! - `prune_error_incidents` 永不删除 `consent_status = 'reported' AND resolution_status = 'open'` 的活跃待处理工单。

use std::sync::atomic::{AtomicI64, Ordering};

use chrono::Utc;
use rusqlite::{OptionalExtension, Row, TransactionBehavior, ffi, params};

use crate::error::CoreError;
pub use crate::store::error_models::{
    ConsentUpdateOutcome, DEFAULT_ERROR_INCIDENT_LIMIT, ErrorConsentStatus, ErrorIncident,
    ErrorIncidentCounts, ErrorIncidentFilter, ErrorResolutionStatus, MAX_ERROR_INCIDENT_LIMIT,
    ReserveNotifyOutcome,
};
use crate::store::{HostStore, map_sql_err};

static LAST_NOTIFY_TOKEN: AtomicI64 = AtomicI64::new(2);

/// 生成严格递增且以毫秒时间戳为下界的通知尝试令牌（同毫秒重试亦不复用，同时支持 120s 崩溃超时回收）。
fn next_notify_attempt_token(now_ms: i64, prev_row: i64) -> i64 {
    let min_val = now_ms.max(prev_row.saturating_add(1)).max(2);
    loop {
        let cur = LAST_NOTIFY_TOKEN.load(Ordering::Relaxed);
        let next = min_val.max(cur.saturating_add(1));
        if LAST_NOTIFY_TOKEN
            .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return next;
        }
    }
}

/// `error_incidents` 主键列选择集。
const INCIDENT_SELECT_COLS: &str = "incident_id, bot_id, command, plugin_id, actor_openid, \
    actor_level, source_target_json, source_msg_id, error_code, error_summary, error_detail, \
    consent_status, resolution_status, handled_by, resolution_note, notified_user, created_at, \
    updated_at, resolved_at";

fn row_to_error_incident(row: &Row<'_>) -> rusqlite::Result<ErrorIncident> {
    let consent_raw: String = row.get(11)?;
    let resolution_raw: String = row.get(12)?;
    let notified_int: i64 = row.get(15)?;
    Ok(ErrorIncident {
        incident_id: row.get(0)?,
        bot_id: row.get(1)?,
        command: row.get(2)?,
        plugin_id: row.get(3)?,
        actor_openid: row.get(4)?,
        actor_level: row.get(5)?,
        source_target_json: row.get(6)?,
        source_msg_id: row.get(7)?,
        error_code: row.get(8)?,
        error_summary: row.get(9)?,
        error_detail: row.get(10)?,
        consent_status: ErrorConsentStatus::from_str_lossy(&consent_raw),
        resolution_status: ErrorResolutionStatus::from_str_lossy(&resolution_raw),
        handled_by: row.get(13)?,
        resolution_note: row.get(14)?,
        notified_user: notified_int == 1,
        notify_unconfirmed: notified_int >= 2,
        created_at: row.get(16)?,
        updated_at: row.get(17)?,
        resolved_at: row.get(18)?,
    })
}

fn validate_incident_for_insert(incident: &ErrorIncident) -> Result<(), CoreError> {
    for (field, value) in [
        ("incident_id", incident.incident_id.as_str()),
        ("bot_id", incident.bot_id.as_str()),
        ("command", incident.command.as_str()),
        ("plugin_id", incident.plugin_id.as_str()),
        ("error_code", incident.error_code.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(CoreError::Validation(format!("{field} must not be empty")));
        }
    }
    Ok(())
}

fn select_incident_by_id(
    conn: &rusqlite::Connection,
    id: &str,
    ctx: &'static str,
) -> Result<Option<ErrorIncident>, CoreError> {
    let sql = format!("SELECT {INCIDENT_SELECT_COLS} FROM error_incidents WHERE incident_id = ?1");
    conn.query_row(&sql, params![id], row_to_error_incident)
        .optional()
        .map_err(|e| map_sql_err(ctx, e))
}

fn is_primary_key_conflict(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(sql_err, _)
            if sql_err.extended_code == ffi::SQLITE_CONSTRAINT_PRIMARYKEY
                || sql_err.extended_code == ffi::SQLITE_CONSTRAINT_UNIQUE
    )
}

impl HostStore {
    /// 写入一条新的报错工单记录；若 `incident_id` 已存在则返回存储错误。
    pub async fn insert_error_incident(&self, incident: &ErrorIncident) -> Result<(), CoreError> {
        let inserted = self.try_insert_error_incident(incident).await?;
        if !inserted {
            return Err(CoreError::Store(format!(
                "insert_error_incident: duplicate incident_id `{}`",
                incident.incident_id
            )));
        }
        Ok(())
    }

    /// 尝试写入一条报错工单；若命中 `incident_id` 主键冲突返回 `Ok(false)` 以便调用方重新生成短 ID。
    pub(crate) async fn try_insert_error_incident(
        &self,
        incident: &ErrorIncident,
    ) -> Result<bool, CoreError> {
        validate_incident_for_insert(incident)?;
        let rec = incident.clone();
        self.write(move |conn| {
            let res = conn.execute(
                "INSERT INTO error_incidents (incident_id, bot_id, command, plugin_id, \
                 actor_openid, actor_level, source_target_json, source_msg_id, error_code, \
                 error_summary, error_detail, consent_status, resolution_status, handled_by, \
                 resolution_note, notified_user, created_at, updated_at, resolved_at) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
                params![
                    rec.incident_id,
                    rec.bot_id,
                    rec.command,
                    rec.plugin_id,
                    rec.actor_openid,
                    rec.actor_level,
                    rec.source_target_json,
                    rec.source_msg_id,
                    rec.error_code,
                    rec.error_summary,
                    rec.error_detail,
                    rec.consent_status.as_str(),
                    rec.resolution_status.as_str(),
                    rec.handled_by,
                    rec.resolution_note,
                    i64::from(rec.notified_user),
                    rec.created_at,
                    rec.updated_at,
                    rec.resolved_at,
                ],
            );
            match res {
                Ok(_) => Ok(true),
                Err(err) if is_primary_key_conflict(&err) => Ok(false),
                Err(err) => Err(map_sql_err("insert_error_incident", err)),
            }
        })
        .await
    }

    /// 按工单号查询单条报错工单详情。
    pub async fn get_error_incident(
        &self,
        incident_id: &str,
    ) -> Result<Option<ErrorIncident>, CoreError> {
        let id = incident_id.trim().to_owned();
        if id.is_empty() {
            return Ok(None);
        }
        self.read(move |conn| select_incident_by_id(conn, &id, "get_error_incident"))
            .await
    }

    /// 原子更新用户同意状态（仅允许 `Pending -> Reported | Declined`）。
    ///
    /// 强校验 `actor_openid` 所有权；若目标状态为 `Declined`，同步清空 `error_detail` 保护隐私。
    pub async fn update_error_consent(
        &self,
        incident_id: &str,
        actor_openid: &str,
        target_status: ErrorConsentStatus,
    ) -> Result<ConsentUpdateOutcome, CoreError> {
        if target_status == ErrorConsentStatus::Pending {
            return Err(CoreError::Validation(
                "target consent status must be `reported` or `declined`".to_owned(),
            ));
        }
        let id = incident_id.trim().to_owned();
        if id.is_empty() {
            return Ok(ConsentUpdateOutcome::NotFound);
        }
        let actor = actor_openid.trim().to_owned();
        let now = Utc::now().timestamp();

        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("update_error_consent tx", e))?;

            let Some(mut incident) =
                select_incident_by_id(&tx, &id, "update_error_consent select")?
            else {
                return Ok(ConsentUpdateOutcome::NotFound);
            };

            // 空白 actor_openid 禁止匹配匿名工单，防止绕过所有权检查。
            if actor.is_empty()
                || incident.actor_openid.is_empty()
                || incident.actor_openid != actor
            {
                return Ok(ConsentUpdateOutcome::NotOwner);
            }

            if incident.consent_status != ErrorConsentStatus::Pending {
                return Ok(ConsentUpdateOutcome::AlreadyDecided(
                    incident.consent_status,
                ));
            }

            let affected = tx
                .execute(
                    "UPDATE error_incidents
                     SET consent_status = ?1,
                         error_summary = CASE WHEN ?1 = 'declined' THEN '' ELSE error_summary END,
                         error_detail = CASE WHEN ?1 = 'declined' THEN '' ELSE error_detail END,
                         updated_at = ?2
                     WHERE incident_id = ?3 AND actor_openid = ?4 AND consent_status = 'pending'",
                    params![target_status.as_str(), now, id, actor],
                )
                .map_err(|e| map_sql_err("update_error_consent update", e))?;

            tx.commit()
                .map_err(|e| map_sql_err("update_error_consent commit", e))?;

            if affected == 1 {
                incident.consent_status = target_status;
                if target_status == ErrorConsentStatus::Declined {
                    incident.error_summary.clear();
                    incident.error_detail.clear();
                }
                incident.updated_at = now;
                Ok(ConsentUpdateOutcome::Updated(incident))
            } else {
                Ok(ConsentUpdateOutcome::AlreadyDecided(
                    incident.consent_status,
                ))
            }
        })
        .await
    }

    /// 按 `bot_id` 与可选同意/处置状态倒序分页列出报错工单（默认 15 条，上限 50 条）。
    pub async fn list_error_incidents(
        &self,
        filter: &ErrorIncidentFilter,
    ) -> Result<Vec<ErrorIncident>, CoreError> {
        let bot_id = filter.bot_id.trim().to_owned();
        if bot_id.is_empty() {
            return Ok(Vec::new());
        }
        let consent = filter.consent_status.map(|s| s.as_str().to_owned());
        let resolution = filter.resolution_status.map(|s| s.as_str().to_owned());
        let effective_limit = if filter.limit == 0 {
            DEFAULT_ERROR_INCIDENT_LIMIT
        } else {
            filter.limit.min(MAX_ERROR_INCIDENT_LIMIT)
        };
        let limit_i64 = i64::try_from(effective_limit).unwrap_or(MAX_ERROR_INCIDENT_LIMIT as i64);

        self.read(move |conn| {
            let sql = format!(
                "SELECT {INCIDENT_SELECT_COLS} FROM error_incidents WHERE bot_id = ?1 \
                 AND (?2 IS NULL OR consent_status = ?2) AND (?3 IS NULL OR resolution_status = ?3) \
                 ORDER BY created_at DESC, incident_id DESC LIMIT ?4"
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| map_sql_err("list_error_incidents prepare", e))?;
            let rows = stmt
                .query_map(
                    params![bot_id, consent, resolution, limit_i64],
                    row_to_error_incident,
                )
                .map_err(|e| map_sql_err("list_error_incidents query", e))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_sql_err("list_error_incidents row", e))
        })
        .await
    }

    /// 更新工单处置状态、处理人、备注及可选 `resolved_at` 时间戳（重开为 `Open` 时清空 `resolved_at`）。
    pub async fn resolve_error_incident(
        &self,
        incident_id: &str,
        resolution_status: ErrorResolutionStatus,
        handled_by: &str,
        resolution_note: Option<&str>,
    ) -> Result<Option<ErrorIncident>, CoreError> {
        let id = incident_id.trim().to_owned();
        if id.is_empty() {
            return Ok(None);
        }
        let handler = if handled_by.trim().is_empty() {
            "system".to_owned()
        } else {
            handled_by.trim().to_owned()
        };
        let note = resolution_note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let now = Utc::now().timestamp();
        let resolved_at = match resolution_status {
            ErrorResolutionStatus::Open => None,
            ErrorResolutionStatus::Resolved | ErrorResolutionStatus::Ignored => Some(now),
        };

        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("resolve_error_incident tx", e))?;

            // 防止正在投递通知（`notified_user = 2`）或已通知用户（`notified_user = 1`）的工单被并发改为 `Ignored`。
            let affected = tx
                .execute(
                    "UPDATE error_incidents
                     SET resolution_status = ?1,
                         handled_by = ?2,
                         resolution_note = ?3,
                         updated_at = ?4,
                         resolved_at = ?5
                     WHERE incident_id = ?6
                       AND NOT (?1 = 'ignored' AND notified_user != 0)",
                    params![
                        resolution_status.as_str(),
                        handler,
                        note,
                        now,
                        resolved_at,
                        id,
                    ],
                )
                .map_err(|e| map_sql_err("resolve_error_incident update", e))?;

            if affected == 0 {
                return Ok(None);
            }
            let updated = select_incident_by_id(&tx, &id, "resolve_error_incident select")?;
            tx.commit()
                .map_err(|e| map_sql_err("resolve_error_incident commit", e))?;
            Ok(updated)
        })
        .await
    }

    /// 两阶段原子预留通知投递权：仅当 `notified_user == 0` 时原子写入本次唯一尝试令牌（`>= 2`）。
    ///
    /// 若此前已有未完成确认的尝试（`notified_user >= 2`），绝不因超时而自动覆盖并重复发信，
    /// 而是返回 [`ReserveNotifyOutcome::DeliveryUnconfirmed`] 交由上层显式提示人工核对。
    pub async fn reserve_error_incident_notify(
        &self,
        bot_id: &str,
        incident_id: &str,
    ) -> Result<ReserveNotifyOutcome, CoreError> {
        let bot = bot_id.trim().to_owned();
        let id = incident_id.trim().to_owned();
        if bot.is_empty() || id.is_empty() {
            return Ok(ReserveNotifyOutcome::NotEligible);
        }
        let now_sec = Utc::now().timestamp();
        let now_ms = Utc::now().timestamp_millis().max(2);
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("reserve_error_incident_notify tx", e))?;
            let cur: Option<i64> = tx
                .query_row(
                    "SELECT notified_user FROM error_incidents \
                     WHERE incident_id = ?1 AND bot_id = ?2 \
                       AND consent_status = 'reported' AND resolution_status = 'resolved'",
                    params![id, bot],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_sql_err("reserve_error_incident_notify select", e))?;
            let Some(prev) = cur else {
                return Ok(ReserveNotifyOutcome::NotEligible);
            };
            if prev == 1 {
                return Ok(ReserveNotifyOutcome::AlreadyNotified);
            }
            if prev >= 2 {
                return Ok(ReserveNotifyOutcome::DeliveryUnconfirmed);
            }
            let token = next_notify_attempt_token(now_ms, prev);
            let affected = tx
                .execute(
                    "UPDATE error_incidents SET notified_user = ?1, updated_at = ?2 \
                     WHERE incident_id = ?3 AND bot_id = ?4 AND consent_status = 'reported' \
                       AND resolution_status = 'resolved' AND notified_user = 0",
                    params![token, now_sec, id, bot],
                )
                .map_err(|e| map_sql_err("reserve_error_incident_notify update", e))?;
            tx.commit()
                .map_err(|e| map_sql_err("reserve_error_incident_notify commit", e))?;
            if affected == 1 {
                Ok(ReserveNotifyOutcome::Reserved(token))
            } else {
                Ok(ReserveNotifyOutcome::NotEligible)
            }
        })
        .await
    }

    /// 仅针对本次 `attempt_token` 原子提交最终送达标记（`attempt_token -> 1`），旧尝试绝不干扰新尝试。
    pub async fn confirm_error_incident_notified(
        &self,
        incident_id: &str,
        attempt_token: i64,
    ) -> Result<bool, CoreError> {
        if attempt_token < 2 {
            return Ok(false);
        }
        self.flip_error_incident_notified(incident_id, attempt_token, 1)
            .await
    }

    /// 仅针对本次 `attempt_token` 原子回滚失败预留（`attempt_token -> 0`），绝不覆盖更新尝试的预留或已送达 `1`。
    pub async fn reset_error_incident_notify_attempt(
        &self,
        incident_id: &str,
        attempt_token: i64,
    ) -> Result<bool, CoreError> {
        if attempt_token < 2 {
            return Ok(false);
        }
        self.flip_error_incident_notified(incident_id, attempt_token, 0)
            .await
    }

    /// 原子标记该工单已向用户发送处理回执（`WHERE notified_user = 0` 保证防重）。
    pub async fn mark_error_incident_notified(&self, incident_id: &str) -> Result<bool, CoreError> {
        self.flip_error_incident_notified(incident_id, 0, 1).await
    }

    /// 兼容辅助：将非零通知状态重置为 `0`（仅用于单测/显式管理复位，运行期请用带令牌的 `reset_error_incident_notify_attempt`）。
    pub async fn reset_error_incident_notified(
        &self,
        incident_id: &str,
    ) -> Result<bool, CoreError> {
        let id = incident_id.trim().to_owned();
        if id.is_empty() {
            return Ok(false);
        }
        let now = Utc::now().timestamp();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE error_incidents SET notified_user = 0, updated_at = ?1 \
                     WHERE incident_id = ?2 AND notified_user != 0",
                    params![now, id],
                )
                .map_err(|e| map_sql_err("reset_error_incident_notified", e))?;
            Ok(affected == 1)
        })
        .await
    }

    async fn flip_error_incident_notified(
        &self,
        incident_id: &str,
        expected: i64,
        next: i64,
    ) -> Result<bool, CoreError> {
        let id = incident_id.trim().to_owned();
        if id.is_empty() {
            return Ok(false);
        }
        let now = Utc::now().timestamp();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE error_incidents SET notified_user = ?1, updated_at = ?2 \
                     WHERE incident_id = ?3 AND notified_user = ?4",
                    params![next, now, id, expected],
                )
                .map_err(|e| map_sql_err("flip_error_incident_notified", e))?;
            Ok(affected == 1)
        })
        .await
    }

    /// 统计指定 `bot_id` 各状态维度的报错工单数量。
    pub async fn count_error_incidents(
        &self,
        bot_id: &str,
    ) -> Result<ErrorIncidentCounts, CoreError> {
        let bot = bot_id.trim().to_owned();
        if bot.is_empty() {
            return Ok(ErrorIncidentCounts::default());
        }
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT consent_status, resolution_status, COUNT(*) FROM error_incidents \
                     WHERE bot_id = ?1 GROUP BY consent_status, resolution_status",
                )
                .map_err(|e| map_sql_err("count_error_incidents prepare", e))?;
            let rows = stmt
                .query_map(params![bot], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .map_err(|e| map_sql_err("count_error_incidents query", e))?;

            let mut counts = ErrorIncidentCounts::default();
            for row in rows {
                let (consent_raw, res_raw, cnt_i64) =
                    row.map_err(|e| map_sql_err("count_error_incidents row", e))?;
                let cnt = u64::try_from(cnt_i64.max(0)).unwrap_or(0);
                match (
                    ErrorConsentStatus::from_str_lossy(&consent_raw),
                    ErrorResolutionStatus::from_str_lossy(&res_raw),
                ) {
                    (ErrorConsentStatus::Declined, _) => {
                        counts.declined = counts.declined.saturating_add(cnt)
                    }
                    (ErrorConsentStatus::Pending, ErrorResolutionStatus::Open) => {
                        counts.pending_consent = counts.pending_consent.saturating_add(cnt);
                    }
                    (ErrorConsentStatus::Reported, ErrorResolutionStatus::Open) => {
                        counts.open_reported = counts.open_reported.saturating_add(cnt);
                    }
                    (ErrorConsentStatus::Reported, ErrorResolutionStatus::Resolved) => {
                        counts.resolved = counts.resolved.saturating_add(cnt);
                    }
                    (ErrorConsentStatus::Reported, ErrorResolutionStatus::Ignored) => {
                        counts.ignored = counts.ignored.saturating_add(cnt);
                    }
                    (ErrorConsentStatus::Pending, _) => {
                        counts.pending_consent = counts.pending_consent.saturating_add(cnt);
                    }
                }
            }
            Ok(counts)
        })
        .await
    }

    /// 清理早于 `older_than_unix` 的历史工单，保留 `reported + open` 活跃工单。
    pub async fn prune_error_incidents(&self, older_than_unix: i64) -> Result<u64, CoreError> {
        self.prune_error_incidents_scoped(None, older_than_unix)
            .await
    }

    /// 仅清理指定 `bot_id` 下早于 `older_than_unix` 的历史工单（多 Bot 隔离，保留活跃工单）。
    pub async fn prune_error_incidents_for_bot(
        &self,
        bot_id: &str,
        older_than_unix: i64,
    ) -> Result<u64, CoreError> {
        let bot = bot_id.trim().to_owned();
        if bot.is_empty() {
            return Ok(0);
        }
        self.prune_error_incidents_scoped(Some(bot), older_than_unix)
            .await
    }

    async fn prune_error_incidents_scoped(
        &self,
        bot_id: Option<String>,
        older_than_unix: i64,
    ) -> Result<u64, CoreError> {
        self.write(move |conn| {
            let deleted = match bot_id {
                Some(bot) => conn.execute(
                    "DELETE FROM error_incidents WHERE bot_id = ?1 AND created_at < ?2 \
                     AND NOT (consent_status = 'reported' AND resolution_status = 'open')",
                    params![bot, older_than_unix],
                ),
                None => conn.execute(
                    "DELETE FROM error_incidents WHERE created_at < ?1 \
                     AND NOT (consent_status = 'reported' AND resolution_status = 'open')",
                    params![older_than_unix],
                ),
            }
            .map_err(|e| map_sql_err("prune_error_incidents", e))?;
            Ok(u64::try_from(deleted).unwrap_or(0))
        })
        .await
    }
}
