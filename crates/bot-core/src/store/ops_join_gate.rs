//! 新成员入群自动 GitHub 身份守卫存储操作（SQLite V10）。

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::store::{HostStore, map_sql_err};

/// `group_join_verifications` 表行记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupJoinVerificationRecord {
    pub id: i64,
    pub bot_id: String,
    pub group_openid: String,
    pub member_openid: String,
    pub verify_state: String,
    pub join_event_id: Option<String>,
    /// `pending` | `verified` | `kicked` | `exempted_unmuted` | `left` | `superseded` | `check_failed` | `kick_failed`。
    pub status: String,
    pub muted_until_rfc3339: String,
    pub deadline_unix: i64,
    pub next_check_unix: i64,
    pub check_attempts: u32,
    pub github_login: Option<String>,
    pub last_error: Option<String>,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

/// 新建入群守卫任务入参。
#[derive(Debug, Clone)]
pub struct NewGroupJoinVerification {
    pub bot_id: String,
    pub group_openid: String,
    pub member_openid: String,
    pub verify_state: String,
    pub join_event_id: Option<String>,
    pub muted_until_rfc3339: String,
    pub deadline_unix: i64,
    pub created_at_unix: i64,
}

/// 单群动态入群守卫开关记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupJoinGateGroupOverride {
    pub bot_id: String,
    pub group_openid: String,
    pub enabled: bool,
    pub updated_by: String,
    pub updated_at: i64,
}

impl HostStore {
    /// 创建入群守卫验证记录，并自动将同一 `(bot_id, group_openid, member_openid)` 下旧 `pending` 记录置为 `superseded`。
    pub async fn create_group_join_verification(
        &self,
        input: NewGroupJoinVerification,
    ) -> Result<i64, CoreError> {
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("create_group_join_verification tx", e))?;
            tx.execute(
                "UPDATE group_join_verifications
                 SET status = 'superseded', updated_at_unix = ?4
                 WHERE bot_id = ?1 AND group_openid = ?2 AND member_openid = ?3 AND status = 'pending'",
                params![
                    input.bot_id,
                    input.group_openid,
                    input.member_openid,
                    input.created_at_unix,
                ],
            )
            .map_err(|e| map_sql_err("create_group_join_verification supersede", e))?;
            tx.execute(
                "INSERT INTO group_join_verifications (
                     bot_id, group_openid, member_openid, verify_state, join_event_id,
                     status, muted_until_rfc3339, deadline_unix, next_check_unix,
                     check_attempts, github_login, last_error, created_at_unix, updated_at_unix
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?7, 0, NULL, NULL, ?8, ?8)",
                params![
                    input.bot_id,
                    input.group_openid,
                    input.member_openid,
                    input.verify_state,
                    input.join_event_id,
                    input.muted_until_rfc3339,
                    input.deadline_unix,
                    input.created_at_unix,
                ],
            )
            .map_err(|e| map_sql_err("create_group_join_verification insert", e))?;
            let id = tx.last_insert_rowid();
            tx.commit()
                .map_err(|e| map_sql_err("create_group_join_verification commit", e))?;
            Ok(id)
        })
        .await
    }

    /// 列出指定 `(bot_id, member_openid)` 当前所有仍处于 `pending` 状态的入群验证记录（按最新优先）。
    pub async fn list_pending_join_gates_for_member(
        &self,
        bot_id: &str,
        member_openid: &str,
    ) -> Result<Vec<GroupJoinVerificationRecord>, CoreError> {
        let bot_id = bot_id.to_owned();
        let member_openid = member_openid.to_owned();
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, bot_id, group_openid, member_openid, verify_state, join_event_id,
                            status, muted_until_rfc3339, deadline_unix, next_check_unix,
                            check_attempts, github_login, last_error, created_at_unix, updated_at_unix
                     FROM group_join_verifications
                     WHERE bot_id = ?1 AND member_openid = ?2 AND status = 'pending'
                     ORDER BY id DESC",
                )
                .map_err(|e| map_sql_err("list_pending_join_gates_for_member prepare", e))?;
            let rows = stmt
                .query_map(params![bot_id, member_openid], map_join_gate_row)
                .map_err(|e| map_sql_err("list_pending_join_gates_for_member query", e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sql_err("list_pending_join_gates_for_member row", e))?);
            }
            Ok(out)
        })
        .await
    }

    /// 原子将 `pending` 入群验证记录标记为 `verified`；仅状态确实从 `pending` 跃迁时返回 `true`（防重复欢迎/竞态）。
    pub async fn mark_join_gate_verified(
        &self,
        id: i64,
        github_login: &str,
        now_unix: i64,
    ) -> Result<bool, CoreError> {
        let github_login = github_login.to_owned();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE group_join_verifications
                     SET status = 'verified', github_login = ?2, last_error = NULL, updated_at_unix = ?3
                     WHERE id = ?1 AND status = 'pending'",
                    params![id, github_login, now_unix],
                )
                .map_err(|e| map_sql_err("mark_join_gate_verified", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 成员主动退群或被提前移出时，将其在该群的 `pending` 记录标记为 `left`。
    pub async fn mark_join_gate_member_left(
        &self,
        bot_id: &str,
        group_openid: &str,
        member_openid: &str,
        now_unix: i64,
    ) -> Result<usize, CoreError> {
        let bot_id = bot_id.to_owned();
        let group_openid = group_openid.to_owned();
        let member_openid = member_openid.to_owned();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE group_join_verifications
                     SET status = 'left', updated_at_unix = ?4
                     WHERE bot_id = ?1 AND group_openid = ?2 AND member_openid = ?3 AND status = 'pending'",
                    params![bot_id, group_openid, member_openid, now_unix],
                )
                .map_err(|e| map_sql_err("mark_join_gate_member_left", e))?;
            Ok(affected)
        })
        .await
    }

    /// 将到期巡检后的 `pending` 记录终态化（`kicked` / `exempted_unmuted` / `check_failed` / `kick_failed`）。
    pub async fn resolve_join_gate_pending(
        &self,
        id: i64,
        new_status: &str,
        last_error: Option<&str>,
        now_unix: i64,
    ) -> Result<bool, CoreError> {
        let new_status = new_status.to_owned();
        let last_error = last_error.map(ToOwned::to_owned);
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE group_join_verifications
                     SET status = ?2, last_error = ?3, updated_at_unix = ?4
                     WHERE id = ?1 AND status = 'pending'",
                    params![id, new_status, last_error, now_unix],
                )
                .map_err(|e| map_sql_err("resolve_join_gate_pending", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 巡检遇到瞬时错误时递增 `check_attempts` 并推迟 `next_check_unix`（绝不误踢）。
    pub async fn bump_join_gate_check_retry(
        &self,
        id: i64,
        next_check_unix: i64,
        last_error: &str,
        now_unix: i64,
    ) -> Result<bool, CoreError> {
        let last_error = last_error.to_owned();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE group_join_verifications
                     SET check_attempts = check_attempts + 1,
                         next_check_unix = ?2,
                         last_error = ?3,
                         updated_at_unix = ?4
                     WHERE id = ?1 AND status = 'pending'",
                    params![id, next_check_unix, last_error, now_unix],
                )
                .map_err(|e| map_sql_err("bump_join_gate_check_retry", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 查询已到达检查时间（`status = 'pending' AND next_check_unix <= now_unix`）的待处理任务。
    pub async fn list_due_group_join_verifications(
        &self,
        now_unix: i64,
        limit: u32,
    ) -> Result<Vec<GroupJoinVerificationRecord>, CoreError> {
        let cap = i64::from(limit.clamp(1, 200));
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, bot_id, group_openid, member_openid, verify_state, join_event_id,
                            status, muted_until_rfc3339, deadline_unix, next_check_unix,
                            check_attempts, github_login, last_error, created_at_unix, updated_at_unix
                     FROM group_join_verifications
                     WHERE status = 'pending' AND next_check_unix <= ?1
                     ORDER BY next_check_unix ASC, id ASC
                     LIMIT ?2",
                )
                .map_err(|e| map_sql_err("list_due_group_join_verifications prepare", e))?;
            let rows = stmt
                .query_map(params![now_unix, cap], map_join_gate_row)
                .map_err(|e| map_sql_err("list_due_group_join_verifications query", e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(
                    row.map_err(|e| map_sql_err("list_due_group_join_verifications row", e))?,
                );
            }
            Ok(out)
        })
        .await
    }

    /// 统计某群当前待验证人数（供 `/入群验证 状态` 展示）。
    pub async fn count_pending_join_gates_in_group(
        &self,
        bot_id: &str,
        group_openid: &str,
    ) -> Result<u64, CoreError> {
        let bot_id = bot_id.to_owned();
        let group_openid = group_openid.to_owned();
        self.read(move |conn| {
            let cnt: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM group_join_verifications
                     WHERE bot_id = ?1 AND group_openid = ?2 AND status = 'pending'",
                    params![bot_id, group_openid],
                    |r| r.get(0),
                )
                .map_err(|e| map_sql_err("count_pending_join_gates_in_group", e))?;
            Ok(u64::try_from(cnt.max(0)).unwrap_or(0))
        })
        .await
    }

    /// 列出某群当前待验证的新成员记录（按入群时间升序，供 `/入群验证 放行` 使用）。
    pub async fn list_pending_join_gates_in_group(
        &self,
        bot_id: &str,
        group_openid: &str,
        limit: u32,
    ) -> Result<Vec<GroupJoinVerificationRecord>, CoreError> {
        let bot_id = bot_id.to_owned();
        let group_openid = group_openid.to_owned();
        let cap = i64::from(limit.clamp(1, 100));
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, bot_id, group_openid, member_openid, verify_state, join_event_id,
                            muted_until_rfc3339, deadline_unix, next_check_unix, status,
                            check_attempts, github_login, last_error, created_at_unix, updated_at_unix
                     FROM group_join_verifications
                     WHERE bot_id = ?1 AND group_openid = ?2 AND status = 'pending'
                     ORDER BY created_at_unix ASC, id ASC
                     LIMIT ?3",
                )
                .map_err(|e| map_sql_err("list_pending_join_gates_in_group prepare", e))?;
            let rows = stmt
                .query_map(params![bot_id, group_openid, cap], map_join_gate_row)
                .map_err(|e| map_sql_err("list_pending_join_gates_in_group query", e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(
                    row.map_err(|e| map_sql_err("list_pending_join_gates_in_group row", e))?,
                );
            }
            Ok(out)
        })
        .await
    }

    /// 设置单群动态入群守卫开关（优先级高于 `bot.toml` 静态列表）。
    pub async fn set_group_join_gate_override(
        &self,
        bot_id: &str,
        group_openid: &str,
        enabled: bool,
        updated_by: &str,
        now_unix: i64,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.to_owned();
        let group_openid = group_openid.to_owned();
        let updated_by = updated_by.to_owned();
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO group_join_gate_groups (bot_id, group_openid, enabled, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(bot_id, group_openid) DO UPDATE SET
                     enabled = excluded.enabled,
                     updated_by = excluded.updated_by,
                     updated_at = excluded.updated_at",
                params![bot_id, group_openid, i64::from(enabled), updated_by, now_unix],
            )
            .map_err(|e| map_sql_err("set_group_join_gate_override", e))?;
            Ok(())
        })
        .await
    }

    /// 查询单群动态入群守卫覆写（未设置返回 `None`，回落到静态配置）。
    pub async fn get_group_join_gate_override(
        &self,
        bot_id: &str,
        group_openid: &str,
    ) -> Result<Option<GroupJoinGateGroupOverride>, CoreError> {
        let bot_id = bot_id.to_owned();
        let group_openid = group_openid.to_owned();
        self.read(move |conn| {
            conn.query_row(
                "SELECT bot_id, group_openid, enabled, updated_by, updated_at
                 FROM group_join_gate_groups
                 WHERE bot_id = ?1 AND group_openid = ?2",
                params![bot_id, group_openid],
                |r| {
                    Ok(GroupJoinGateGroupOverride {
                        bot_id: r.get(0)?,
                        group_openid: r.get(1)?,
                        enabled: r.get::<_, i64>(2)? != 0,
                        updated_by: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| map_sql_err("get_group_join_gate_override", e))
        })
        .await
    }
}

fn map_join_gate_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<GroupJoinVerificationRecord> {
    let attempts: i64 = r.get(10)?;
    Ok(GroupJoinVerificationRecord {
        id: r.get(0)?,
        bot_id: r.get(1)?,
        group_openid: r.get(2)?,
        member_openid: r.get(3)?,
        verify_state: r.get(4)?,
        join_event_id: r.get(5)?,
        status: r.get(6)?,
        muted_until_rfc3339: r.get(7)?,
        deadline_unix: r.get(8)?,
        next_check_unix: r.get(9)?,
        check_attempts: u32::try_from(attempts.max(0)).unwrap_or(0),
        github_login: r.get(11)?,
        last_error: r.get(12)?,
        created_at_unix: r.get(13)?,
        updated_at_unix: r.get(14)?,
    })
}
