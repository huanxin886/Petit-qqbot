//! 核心事件流表异步 CRUD：事件去重、msg_seq、主动配额账本与超额待读收件箱。

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::error::CoreError;
use crate::store::models::{
    NewPendingNotification, PendingNotificationRecord, QuotaConsumeOutcome,
};
use crate::store::{HostStore, map_sql_err};

/// 直发幂等键已确认送达的持久化回执快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendIdempotencyRecord {
    pub message_id: Option<String>,
    pub timestamp: Option<String>,
    pub rendered_mode: String,
}

/// 直发幂等表原子抢占结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendIdempotencyReserve {
    /// 成功抢占发送权并写入 `'in_flight'` 记录。
    Acquired,
    /// 同 `(bot_id, plugin_id, target_key, idempotency_key)` 已确认送达，直接复用缓存回执。
    AlreadySent(SendIdempotencyRecord),
    /// 已有并发尝试正在进行或上次发送结果未确认（`'in_flight'` / `'uncertain'`），阻断重复发信。
    InFlightOrUncertain,
}

impl HostStore {
    // ========================================================================
    // event_dedup
    // ========================================================================

    /// 原子记录事件 ID；若是首次见到返回 `Ok(true)`，重复事件返回 `Ok(false)`。
    pub async fn record_event_if_new(
        &self,
        bot_id: &str,
        event_id: &str,
        received_at: i64,
    ) -> Result<bool, CoreError> {
        let bot_id = bot_id.to_owned();
        let event_id = event_id.to_owned();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "INSERT OR IGNORE INTO event_dedup (bot_id, event_id, received_at)
                     VALUES (?1, ?2, ?3)",
                    params![bot_id, event_id, received_at],
                )
                .map_err(|e| map_sql_err("record_event_if_new", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 清理早于 `before_unix` 的历史去重记录，返回删除行数。
    pub async fn cleanup_expired_events(&self, before_unix: i64) -> Result<usize, CoreError> {
        self.write(move |conn| {
            conn.execute(
                "DELETE FROM event_dedup WHERE received_at < ?1",
                [before_unix],
            )
            .map_err(|e| map_sql_err("cleanup_expired_events", e))
        })
        .await
    }

    // ========================================================================
    // msg_seq_counters（被动回复递增序号 + 5min TTL 校验）
    // ========================================================================

    /// 为指定 `(bot_id, msg_id)` 原子分配下一个被动回复 `msg_seq`（从 `1` 起递增）。
    ///
    /// 若该 `msg_id` 已有记录且 `expires_at <= now_unix`，说明已超过 QQ 官方 5 分钟被动回复窗口，
    /// 返回 [`CoreError::PassiveReplyExpired`]。
    pub async fn next_msg_seq(
        &self,
        bot_id: &str,
        msg_id: &str,
        ttl_secs: u64,
        now_unix: i64,
    ) -> Result<u32, CoreError> {
        let bot_id = bot_id.to_owned();
        let msg_id = msg_id.to_owned();
        let ttl_i64 = i64::try_from(ttl_secs).unwrap_or(300);
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("next_msg_seq tx", e))?;

            let existing: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT next_seq, expires_at FROM msg_seq_counters
                     WHERE bot_id = ?1 AND msg_id = ?2",
                    params![bot_id, msg_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|e| map_sql_err("next_msg_seq select", e))?;

            let allocated = match existing {
                None => {
                    let expires_at = now_unix.saturating_add(ttl_i64);
                    tx.execute(
                        "INSERT INTO msg_seq_counters (bot_id, msg_id, next_seq, expires_at)
                         VALUES (?1, ?2, 2, ?3)",
                        params![bot_id, msg_id, expires_at],
                    )
                    .map_err(|e| map_sql_err("next_msg_seq insert", e))?;
                    1u32
                }
                Some((_, expires_at)) if expires_at <= now_unix => {
                    return Err(CoreError::PassiveReplyExpired { msg_id });
                }
                Some((seq, _)) => {
                    let next_val = seq.saturating_add(1);
                    tx.execute(
                        "UPDATE msg_seq_counters SET next_seq = ?3
                         WHERE bot_id = ?1 AND msg_id = ?2",
                        params![bot_id, msg_id, next_val],
                    )
                    .map_err(|e| map_sql_err("next_msg_seq update", e))?;
                    u32::try_from(seq).unwrap_or(u32::MAX)
                }
            };

            tx.commit()
                .map_err(|e| map_sql_err("next_msg_seq commit", e))?;
            Ok(allocated)
        })
        .await
    }

    /// 清理已过期的 `msg_seq_counters` 行。
    pub async fn cleanup_expired_msg_seqs(&self, now_unix: i64) -> Result<usize, CoreError> {
        self.write(move |conn| {
            conn.execute(
                "DELETE FROM msg_seq_counters WHERE expires_at <= ?1",
                [now_unix],
            )
            .map_err(|e| map_sql_err("cleanup_expired_msg_seqs", e))
        })
        .await
    }

    // ========================================================================
    // proactive_quota_ledger
    // ========================================================================

    /// 原子校验并扣减 1 次主动消息配额。
    pub async fn try_consume_quota(
        &self,
        bot_id: &str,
        target_key: &str,
        period_key: &str,
        limit: u32,
        now_unix: i64,
    ) -> Result<QuotaConsumeOutcome, CoreError> {
        let bot_id = bot_id.to_owned();
        let target_key = target_key.to_owned();
        let period_key = period_key.to_owned();
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("try_consume_quota tx", e))?;

            let current: u32 = tx
                .query_row(
                    "SELECT used_count FROM proactive_quota_ledger
                     WHERE bot_id = ?1 AND target_key = ?2 AND period_key = ?3",
                    params![bot_id, target_key, period_key],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .map_err(|e| map_sql_err("try_consume_quota select", e))?
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);

            if current >= limit {
                tx.commit().map_err(|e| map_sql_err("try_consume_quota commit", e))?;
                return Ok(QuotaConsumeOutcome::Exceeded { used_count: current, limit });
            }

            let next_used = current.saturating_add(1);
            tx.execute(
                "INSERT INTO proactive_quota_ledger (bot_id, target_key, period_key, used_count, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(bot_id, target_key, period_key)
                 DO UPDATE SET used_count = excluded.used_count, updated_at = excluded.updated_at",
                params![bot_id, target_key, period_key, i64::from(next_used), now_unix],
            )
            .map_err(|e| map_sql_err("try_consume_quota upsert", e))?;

            tx.commit().map_err(|e| map_sql_err("try_consume_quota commit", e))?;
            Ok(QuotaConsumeOutcome::Allowed { used_count: next_used, limit })
        })
        .await
    }

    /// 退还 1 次已预扣的主动消息配额（用于上游非配额类瞬时故障回滚，下限为 `0`）。
    pub async fn refund_quota(
        &self,
        bot_id: &str,
        target_key: &str,
        period_key: &str,
        now_unix: i64,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.to_owned();
        let target_key = target_key.to_owned();
        let period_key = period_key.to_owned();
        self.write(move |conn| {
            conn.execute(
                "UPDATE proactive_quota_ledger
                 SET used_count = MAX(used_count - 1, 0), updated_at = ?4
                 WHERE bot_id = ?1 AND target_key = ?2 AND period_key = ?3",
                params![bot_id, target_key, period_key, now_unix],
            )
            .map_err(|e| map_sql_err("refund_quota", e))?;
            Ok(())
        })
        .await
    }

    /// 查询当前周期已使用的主动消息次数。
    pub async fn get_quota_used(
        &self,
        bot_id: &str,
        target_key: &str,
        period_key: &str,
    ) -> Result<u32, CoreError> {
        let bot_id = bot_id.to_owned();
        let target_key = target_key.to_owned();
        let period_key = period_key.to_owned();
        self.read(move |conn| {
            let val: Option<i64> = conn
                .query_row(
                    "SELECT used_count FROM proactive_quota_ledger
                     WHERE bot_id = ?1 AND target_key = ?2 AND period_key = ?3",
                    params![bot_id, target_key, period_key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| map_sql_err("get_quota_used", e))?;
            Ok(val.and_then(|v| u32::try_from(v).ok()).unwrap_or(0))
        })
        .await
    }

    // ========================================================================
    // pending_notifications（超额待读收件箱）
    // ========================================================================

    /// 写入待读通知；若存在未出队的相同 `(bot_id, target_json, plugin_id, dedup_key)` 则复用既有 ID 避免重复堆积。
    pub async fn enqueue_pending_notification(
        &self,
        item: NewPendingNotification,
    ) -> Result<String, CoreError> {
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("enqueue_pending tx", e))?;

            if let Some(dedup) = &item.dedup_key {
                let existing: Option<String> = tx
                    .query_row(
                        "SELECT id FROM pending_notifications
                         WHERE bot_id = ?1 AND target_json = ?2 AND plugin_id = ?3 AND dedup_key = ?4
                           AND drained_at IS NULL",
                        params![item.bot_id, item.target_json, item.plugin_id, dedup],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|e| map_sql_err("enqueue_pending dedup lookup", e))?;
                if let Some(existing_id) = existing {
                    tx.commit().map_err(|e| map_sql_err("enqueue_pending commit", e))?;
                    return Ok(existing_id);
                }
            }

            tx.execute(
                "INSERT INTO pending_notifications
                 (id, bot_id, target_json, plugin_id, priority, title, body_json, dedup_key, created_at, drained_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
                params![
                    item.id,
                    item.bot_id,
                    item.target_json,
                    item.plugin_id,
                    item.priority,
                    item.title,
                    item.body_json,
                    item.dedup_key,
                    item.created_at,
                ],
            )
            .map_err(|e| map_sql_err("enqueue_pending insert", e))?;

            tx.commit().map_err(|e| map_sql_err("enqueue_pending commit", e))?;
            Ok(item.id)
        })
        .await
    }

    /// 列出指定目标未出队的待读通知及总数。
    pub async fn list_pending_notifications(
        &self,
        bot_id: &str,
        target_json: &str,
        limit: u32,
    ) -> Result<(Vec<PendingNotificationRecord>, u64), CoreError> {
        let bot_id = bot_id.to_owned();
        let target_json = target_json.to_owned();
        let limit_i64 = i64::from(limit.clamp(1, 500));
        self.read(move |conn| {
            let total: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pending_notifications
                     WHERE bot_id = ?1 AND target_json = ?2 AND drained_at IS NULL",
                    params![bot_id, target_json],
                    |row| row.get(0),
                )
                .map_err(|e| map_sql_err("list_pending count", e))?;

            let mut stmt = conn
                .prepare(
                    "SELECT id, bot_id, target_json, plugin_id, priority, title, body_json, dedup_key, created_at, drained_at
                     FROM pending_notifications
                     WHERE bot_id = ?1 AND target_json = ?2 AND drained_at IS NULL
                     ORDER BY created_at ASC, id ASC
                     LIMIT ?3",
                )
                .map_err(|e| map_sql_err("list_pending prepare", e))?;

            let rows = stmt
                .query_map(params![bot_id, target_json, limit_i64], map_pending_row)
                .map_err(|e| map_sql_err("list_pending query", e))?;

            let mut items = Vec::new();
            for r in rows {
                items.push(r.map_err(|e| map_sql_err("list_pending row", e))?);
            }
            Ok((items, u64::try_from(total).unwrap_or(0)))
        })
        .await
    }

    /// 原子取出并标记最多 `limit` 条待读通知为已读（`drained_at = now_unix`），返回 `(items, remaining)`。
    pub async fn drain_pending_notifications(
        &self,
        bot_id: &str,
        target_json: &str,
        limit: u32,
        now_unix: i64,
    ) -> Result<(Vec<PendingNotificationRecord>, u64), CoreError> {
        let bot_id = bot_id.to_owned();
        let target_json = target_json.to_owned();
        let limit_i64 = i64::from(limit.clamp(1, 500));
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("drain_pending tx", e))?;

            let mut items = Vec::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT id, bot_id, target_json, plugin_id, priority, title, body_json, dedup_key, created_at, drained_at
                         FROM pending_notifications
                         WHERE bot_id = ?1 AND target_json = ?2 AND drained_at IS NULL
                         ORDER BY created_at ASC, id ASC
                         LIMIT ?3",
                    )
                    .map_err(|e| map_sql_err("drain_pending prepare", e))?;
                let rows = stmt
                    .query_map(params![bot_id, target_json, limit_i64], map_pending_row)
                    .map_err(|e| map_sql_err("drain_pending query", e))?;
                for r in rows {
                    items.push(r.map_err(|e| map_sql_err("drain_pending row", e))?);
                }
            }

            {
                let mut upd = tx
                    .prepare("UPDATE pending_notifications SET drained_at = ?2 WHERE id = ?1")
                    .map_err(|e| map_sql_err("drain_pending upd prepare", e))?;
                for item in &mut items {
                    upd.execute(params![item.id, now_unix])
                        .map_err(|e| map_sql_err("drain_pending upd exec", e))?;
                    item.drained_at = Some(now_unix);
                }
            }

            let remaining: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM pending_notifications
                     WHERE bot_id = ?1 AND target_json = ?2 AND drained_at IS NULL",
                    params![bot_id, target_json],
                    |row| row.get(0),
                )
                .map_err(|e| map_sql_err("drain_pending remaining", e))?;

            tx.commit().map_err(|e| map_sql_err("drain_pending commit", e))?;
            Ok((items, u64::try_from(remaining).unwrap_or(0)))
        })
        .await
    }

    /// 按通知 ID 列表原子标记指定目标下的未读通知为已读（供 `/inbox` 先成功发信再落 `drained_at`）。
    pub async fn mark_pending_notifications_drained(
        &self,
        bot_id: &str,
        target_json: &str,
        ids: &[String],
        now_unix: i64,
    ) -> Result<u64, CoreError> {
        if ids.is_empty() {
            return Ok(0);
        }
        let bot_id = bot_id.to_owned();
        let target_json = target_json.to_owned();
        let ids = ids.to_vec();
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("mark_pending_drained tx", e))?;
            let mut updated: u64 = 0;
            {
                let mut stmt = tx
                    .prepare(
                        "UPDATE pending_notifications
                         SET drained_at = ?4
                         WHERE id = ?1 AND bot_id = ?2 AND target_json = ?3 AND drained_at IS NULL",
                    )
                    .map_err(|e| map_sql_err("mark_pending_drained prepare", e))?;
                for id in &ids {
                    let n = stmt
                        .execute(params![id, bot_id, target_json, now_unix])
                        .map_err(|e| map_sql_err("mark_pending_drained exec", e))?;
                    updated = updated.saturating_add(u64::try_from(n).unwrap_or(0));
                }
            }
            tx.commit()
                .map_err(|e| map_sql_err("mark_pending_drained commit", e))?;
            Ok(updated)
        })
        .await
    }

    // ========================================================================
    // send_idempotency（直发路径幂等去重与不确定态防护）
    // ========================================================================

    /// 原子抢占直发幂等键：首次写入 `'in_flight'`，已送达返回缓存回执，进行中/不确定态阻断重发。
    pub async fn reserve_send_idempotency(
        &self,
        bot_id: &str,
        plugin_id: &str,
        target_key: &str,
        idempotency_key: &str,
        now_unix: i64,
    ) -> Result<SendIdempotencyReserve, CoreError> {
        let bot_id = bot_id.to_owned();
        let plugin_id = plugin_id.to_owned();
        let target_key = target_key.to_owned();
        let idempotency_key = idempotency_key.to_owned();
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("reserve_send_idempotency tx", e))?;
            let existing: Option<(String, Option<String>, Option<String>, String)> = tx
                .query_row(
                    "SELECT status, message_id, timestamp, rendered_mode FROM send_idempotency
                     WHERE bot_id = ?1 AND plugin_id = ?2 AND target_key = ?3 AND idempotency_key = ?4",
                    params![bot_id, plugin_id, target_key, idempotency_key],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()
                .map_err(|e| map_sql_err("reserve_send_idempotency select", e))?;
            if let Some((status, message_id, timestamp, rendered_mode)) = existing {
                if status == "sent" {
                    return Ok(SendIdempotencyReserve::AlreadySent(SendIdempotencyRecord {
                        message_id,
                        timestamp,
                        rendered_mode,
                    }));
                }
                return Ok(SendIdempotencyReserve::InFlightOrUncertain);
            }
            tx.execute(
                "INSERT INTO send_idempotency
                 (bot_id, plugin_id, target_key, idempotency_key, status, rendered_mode, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'in_flight', 'plain_text', ?5, ?5)",
                params![bot_id, plugin_id, target_key, idempotency_key, now_unix],
            )
            .map_err(|e| map_sql_err("reserve_send_idempotency insert", e))?;
            tx.commit()
                .map_err(|e| map_sql_err("reserve_send_idempotency commit", e))?;
            Ok(SendIdempotencyReserve::Acquired)
        })
        .await
    }

    /// 直发成功后将 `'in_flight'` 原子提交为 `'sent'` 并持久化回执，后续重放直接命中去重。
    #[allow(clippy::too_many_arguments)]
    pub async fn complete_send_idempotency(
        &self,
        bot_id: &str,
        plugin_id: &str,
        target_key: &str,
        idempotency_key: &str,
        message_id: Option<String>,
        timestamp: Option<String>,
        rendered_mode: &str,
        now_unix: i64,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.to_owned();
        let plugin_id = plugin_id.to_owned();
        let target_key = target_key.to_owned();
        let idempotency_key = idempotency_key.to_owned();
        let rendered_mode = rendered_mode.to_owned();
        self.write(move |conn| {
            conn.execute(
                "UPDATE send_idempotency
                 SET status = 'sent', message_id = ?5, timestamp = ?6, rendered_mode = ?7, updated_at = ?8
                 WHERE bot_id = ?1 AND plugin_id = ?2 AND target_key = ?3 AND idempotency_key = ?4",
                params![
                    bot_id,
                    plugin_id,
                    target_key,
                    idempotency_key,
                    message_id,
                    timestamp,
                    rendered_mode,
                    now_unix
                ],
            )
            .map_err(|e| map_sql_err("complete_send_idempotency", e))?;
            Ok(())
        })
        .await
    }

    /// 传输超时或响应解码异常等无法确认上游是否已接收时，将幂等记录标记为 `'uncertain'` 阻断盲目重发。
    pub async fn mark_send_idempotency_uncertain(
        &self,
        bot_id: &str,
        plugin_id: &str,
        target_key: &str,
        idempotency_key: &str,
        now_unix: i64,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.to_owned();
        let plugin_id = plugin_id.to_owned();
        let target_key = target_key.to_owned();
        let idempotency_key = idempotency_key.to_owned();
        self.write(move |conn| {
            conn.execute(
                "UPDATE send_idempotency
                 SET status = 'uncertain', updated_at = ?5
                 WHERE bot_id = ?1 AND plugin_id = ?2 AND target_key = ?3 AND idempotency_key = ?4
                   AND status = 'in_flight'",
                params![bot_id, plugin_id, target_key, idempotency_key, now_unix],
            )
            .map_err(|e| map_sql_err("mark_send_idempotency_uncertain", e))?;
            Ok(())
        })
        .await
    }

    /// 明确未送达（如本地校验/配额拒绝/4xx 上游拒收）时释放 `'in_flight'` 占位以允许后续重试。
    pub async fn release_send_idempotency(
        &self,
        bot_id: &str,
        plugin_id: &str,
        target_key: &str,
        idempotency_key: &str,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.to_owned();
        let plugin_id = plugin_id.to_owned();
        let target_key = target_key.to_owned();
        let idempotency_key = idempotency_key.to_owned();
        self.write(move |conn| {
            conn.execute(
                "DELETE FROM send_idempotency
                 WHERE bot_id = ?1 AND plugin_id = ?2 AND target_key = ?3 AND idempotency_key = ?4
                   AND status = 'in_flight'",
                params![bot_id, plugin_id, target_key, idempotency_key],
            )
            .map_err(|e| map_sql_err("release_send_idempotency", e))?;
            Ok(())
        })
        .await
    }
}

fn map_pending_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PendingNotificationRecord> {
    Ok(PendingNotificationRecord {
        id: row.get(0)?,
        bot_id: row.get(1)?,
        target_json: row.get(2)?,
        plugin_id: row.get(3)?,
        priority: row.get(4)?,
        title: row.get(5)?,
        body_json: row.get(6)?,
        dedup_key: row.get(7)?,
        created_at: row.get(8)?,
        drained_at: row.get(9)?,
    })
}
