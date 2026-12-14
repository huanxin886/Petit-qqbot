//! 只读 GitHub 身份与活跃度校验独立存储操作（`MIGRATION_V3` 4 张表，**零 token 落盘**）。

use bot_rpc_schema::{GithubVerifyRecord, GithubVerifyRepoMatch, VerifyPassReason};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::CoreError;
use crate::store::{HostStore, map_sql_err};

/// `github_verify_repos` 动态绑定仓库行记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyRepoEntry {
    pub repo: String,
    /// `"manual"` | `"subscription"`。
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by: Option<String>,
    pub created_at: String,
}

/// `github_verify_states` 一次性 OAuth CSRF 状态行记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GithubVerifyStateRow {
    pub state: String,
    pub bot_id: String,
    pub qq_openid: String,
    pub scope_id: Option<String>,
    pub is_group: bool,
    pub target_repos: Vec<String>,
    pub expires_at: String,
    pub consumed_at: Option<String>,
}

/// `github_verify_codes` 6 位短码校验与原子消费结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyCodeConfirmOutcome {
    /// 校验命中并已原子写入 `github_verify_records`。
    Confirmed(Box<GithubVerifyRecord>),
    /// 未命中任何活跃短码；返回受影响短码中最小剩余可试次数。
    Mismatch { min_remaining_attempts: Option<u32> },
    /// 连续错误达到 `max_attempts`（5 次），短码已立即作废锁定。
    LockedOut,
}

impl HostStore {
    // ========================================================================
    // github_verify_repos（动态校验仓库白名单）
    // ========================================================================

    /// 列出全部动态绑定校验仓库（按 `repo` 字典序）。
    pub async fn list_github_verify_repos(&self) -> Result<Vec<GithubVerifyRepoEntry>, CoreError> {
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT repo, source, added_by, created_at
                     FROM github_verify_repos
                     ORDER BY repo ASC",
                )
                .map_err(|e| map_sql_err("list_github_verify_repos prepare", e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(GithubVerifyRepoEntry {
                        repo: r.get(0)?,
                        source: r.get(1)?,
                        added_by: r.get(2)?,
                        created_at: r.get(3)?,
                    })
                })
                .map_err(|e| map_sql_err("list_github_verify_repos query", e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sql_err("list_github_verify_repos row", e))?);
            }
            Ok(out)
        })
        .await
    }

    /// 添加动态绑定校验仓库（`source` 为 `"manual"` 或 `"subscription"`）。
    ///
    /// 优先级规则：若已存在 `'subscription'` 记录且本次以 `'manual'` 添加，升级为 `'manual'`
    /// 以免后续取消订阅误删；反之 `'manual'` 不会被 `'subscription'` 降级。
    pub async fn add_github_verify_repo(
        &self,
        repo: &str,
        source: &str,
        added_by: Option<&str>,
        now_rfc3339: &str,
    ) -> Result<bool, CoreError> {
        let repo = repo.to_owned();
        let source = normalize_repo_source(source)?.to_owned();
        let added_by = added_by.map(ToOwned::to_owned);
        let now_rfc3339 = now_rfc3339.to_owned();

        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("add_github_verify_repo tx", e))?;

            let existing_source: Option<String> = tx
                .query_row(
                    "SELECT source FROM github_verify_repos WHERE repo = ?1",
                    [&repo],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| map_sql_err("add_github_verify_repo select", e))?;

            let changed = match existing_source.as_deref() {
                None => {
                    tx.execute(
                        "INSERT INTO github_verify_repos (repo, source, added_by, created_at)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![repo, source, added_by, now_rfc3339],
                    )
                    .map_err(|e| map_sql_err("add_github_verify_repo insert", e))?;
                    true
                }
                Some("subscription") if source == "manual" => {
                    tx.execute(
                        "UPDATE github_verify_repos
                         SET source = 'manual', added_by = COALESCE(?2, added_by)
                         WHERE repo = ?1",
                        params![repo, added_by],
                    )
                    .map_err(|e| map_sql_err("add_github_verify_repo upgrade", e))?;
                    true
                }
                Some(_) => false,
            };

            tx.commit()
                .map_err(|e| map_sql_err("add_github_verify_repo commit", e))?;
            Ok(changed)
        })
        .await
    }

    /// 移除动态绑定校验仓库；当 `source == Some("subscription")` 时**绝不误删** `'manual'` 记录。
    pub async fn remove_github_verify_repo(
        &self,
        repo: &str,
        source: Option<&str>,
    ) -> Result<bool, CoreError> {
        let repo = repo.to_owned();
        let subscription_only = match source.map(str::trim).filter(|s| !s.is_empty()) {
            None => false,
            Some(s) => normalize_repo_source(s)? == "subscription",
        };
        self.write(move |conn| {
            let affected = if subscription_only {
                conn.execute(
                    "DELETE FROM github_verify_repos WHERE repo = ?1 AND source = 'subscription'",
                    [repo],
                )
            } else {
                conn.execute("DELETE FROM github_verify_repos WHERE repo = ?1", [repo])
            }
            .map_err(|e| map_sql_err("remove_github_verify_repo", e))?;
            Ok(affected > 0)
        })
        .await
    }

    // ========================================================================
    // github_verify_states（一次性 OAuth CSRF state）
    // ========================================================================

    /// 持久化只读校验 OAuth `state`。
    pub async fn create_github_verify_state(
        &self,
        row: GithubVerifyStateRow,
    ) -> Result<(), CoreError> {
        let repos_json = serde_json::to_string(&row.target_repos)
            .map_err(|e| CoreError::Validation(format!("failed to serialize target_repos: {e}")))?;
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO github_verify_states
                 (state, bot_id, qq_openid, scope_id, is_group, target_repos_json, expires_at, consumed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                params![
                    row.state,
                    row.bot_id,
                    row.qq_openid,
                    row.scope_id,
                    i64::from(row.is_group),
                    repos_json,
                    row.expires_at,
                ],
            )
            .map_err(|e| map_sql_err("create_github_verify_state", e))?;
            Ok(())
        })
        .await
    }

    /// 只读查看尚未消费且未过期的校验 `state`（供引导页渲染）。
    pub async fn peek_github_verify_state(
        &self,
        state: &str,
        now_rfc3339: &str,
    ) -> Result<Option<GithubVerifyStateRow>, CoreError> {
        let state = state.to_owned();
        let now_rfc3339 = now_rfc3339.to_owned();
        self.read(move |conn| {
            conn.query_row(
                "SELECT state, bot_id, qq_openid, scope_id, is_group, target_repos_json, expires_at, consumed_at
                 FROM github_verify_states
                 WHERE state = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                params![state, now_rfc3339],
                map_verify_state_row,
            )
            .optional()
            .map_err(|e| map_sql_err("peek_github_verify_state", e))
        })
        .await
    }

    /// 原子校验并一次性消费只读校验 OAuth `state`（防重放与 CSRF）。
    pub async fn consume_github_verify_state(
        &self,
        state: &str,
        now_rfc3339: &str,
    ) -> Result<Option<GithubVerifyStateRow>, CoreError> {
        let state = state.to_owned();
        let now_rfc3339 = now_rfc3339.to_owned();
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("consume_github_verify_state tx", e))?;
            let rec = tx
                .query_row(
                    "SELECT state, bot_id, qq_openid, scope_id, is_group, target_repos_json, expires_at, consumed_at
                     FROM github_verify_states
                     WHERE state = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                    params![state, now_rfc3339],
                    map_verify_state_row,
                )
                .optional()
                .map_err(|e| map_sql_err("consume_github_verify_state select", e))?;
            let Some(mut rec) = rec else {
                tx.commit()
                    .map_err(|e| map_sql_err("consume_github_verify_state commit", e))?;
                return Ok(None);
            };
            let updated = tx
                .execute(
                    "UPDATE github_verify_states SET consumed_at = ?2
                     WHERE state = ?1 AND consumed_at IS NULL",
                    params![rec.state, now_rfc3339],
                )
                .map_err(|e| map_sql_err("consume_github_verify_state update", e))?;
            tx.commit()
                .map_err(|e| map_sql_err("consume_github_verify_state commit", e))?;
            if updated == 0 {
                return Ok(None);
            }
            rec.consumed_at = Some(now_rfc3339);
            Ok(Some(rec))
        })
        .await
    }

    // ========================================================================
    // github_verify_codes（群聊防抢绑 6 位短码：仅存 SHA-256 哈希与无 token 结果快照）
    // ========================================================================

    /// 写入只读校验通过后的 6 位短码记录（仅存 `sha256_hex(code)`，按 `user:<openid>` 隔离）。
    pub async fn create_github_verify_code(
        &self,
        code_hash: &str,
        bot_id: &str,
        target_scope_id: &str,
        record: &GithubVerifyRecord,
        max_attempts: u32,
        expires_at_rfc3339: &str,
    ) -> Result<(), CoreError> {
        let code_hash = code_hash.to_owned();
        let bot_id = bot_id.to_owned();
        let target_scope_id = target_scope_id.to_owned();
        let record_json = serde_json::to_string(record).map_err(|e| {
            CoreError::Validation(format!("failed to serialize verify record: {e}"))
        })?;
        let expires_at = expires_at_rfc3339.to_owned();
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO github_verify_codes
                 (code_hash, bot_id, target_scope_id, record_json, attempts, max_attempts, expires_at, consumed_at)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, NULL)",
                params![
                    code_hash,
                    bot_id,
                    target_scope_id,
                    record_json,
                    i64::from(max_attempts.max(1)),
                    expires_at,
                ],
            )
            .map_err(|e| map_sql_err("create_github_verify_code", e))?;
            Ok(())
        })
        .await
    }

    /// 常量时间比对 6 位短码哈希，命中后原子消费短码并 upsert `github_verify_records`；
    /// 仅扫描 `target_scope_id`（`user:<qq_openid>`），防抢绑及跨用户乱猜锁死 DoS。
    pub async fn verify_and_consume_github_verify_code(
        &self,
        bot_id: &str,
        target_scope_id: &str,
        qq_openid: &str,
        candidate_hash: &str,
        now_rfc3339: &str,
    ) -> Result<VerifyCodeConfirmOutcome, CoreError> {
        let bot_id = bot_id.to_owned();
        let target_scope_id = target_scope_id.to_owned();
        let qq_openid = qq_openid.to_owned();
        let candidate_hash = candidate_hash.to_owned();
        let now_rfc3339 = now_rfc3339.to_owned();

        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("verify_code tx", e))?;

            let mut active: Vec<(String, String, i64, i64)> = Vec::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT code_hash, record_json, attempts, max_attempts
                         FROM github_verify_codes
                         WHERE bot_id = ?1
                           AND target_scope_id = ?2
                           AND consumed_at IS NULL
                           AND expires_at > ?3",
                    )
                    .map_err(|e| map_sql_err("verify_code prepare", e))?;
                let rows = stmt
                    .query_map(params![bot_id, target_scope_id, now_rfc3339], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .map_err(|e| map_sql_err("verify_code query", e))?;
                for r in rows {
                    active.push(r.map_err(|e| map_sql_err("verify_code row", e))?);
                }
            }

            if active.is_empty() {
                tx.commit()
                    .map_err(|e| map_sql_err("verify_code commit", e))?;
                return Ok(VerifyCodeConfirmOutcome::Mismatch {
                    min_remaining_attempts: None,
                });
            }

            let cand_bytes = candidate_hash.as_bytes();
            let mut matched: Option<(String, String)> = None;
            for (stored_hash, rec_json, attempts, max_attempts) in &active {
                let is_eq = stored_hash.len() == cand_bytes.len()
                    && bool::from(stored_hash.as_bytes().ct_eq(cand_bytes));
                if is_eq && attempts < max_attempts {
                    matched = Some((stored_hash.clone(), rec_json.clone()));
                }
            }

            if let Some((matched_hash, rec_json)) = matched {
                let mut record: GithubVerifyRecord =
                    serde_json::from_str(&rec_json).map_err(|e| {
                        CoreError::Store(format!("corrupt verify code record_json: {e}"))
                    })?;
                record.bot_id = bot_id.clone();
                record.qq_openid = qq_openid;
                tx.execute(
                    "UPDATE github_verify_codes SET consumed_at = ?2 WHERE code_hash = ?1",
                    params![matched_hash, now_rfc3339],
                )
                .map_err(|e| map_sql_err("verify_code consume", e))?;
                upsert_verify_record_in_tx(&tx, &record)?;
                tx.commit()
                    .map_err(|e| map_sql_err("verify_code commit", e))?;
                return Ok(VerifyCodeConfirmOutcome::Confirmed(Box::new(record)));
            }

            let mut any_locked = false;
            let mut min_rem: Option<u32> = None;
            for (stored_hash, _, attempts, max_attempts) in &active {
                let next_attempts = attempts.saturating_add(1);
                if next_attempts >= *max_attempts {
                    any_locked = true;
                    tx.execute(
                        "UPDATE github_verify_codes
                         SET attempts = ?2, consumed_at = ?3
                         WHERE code_hash = ?1",
                        params![stored_hash, next_attempts, now_rfc3339],
                    )
                    .map_err(|e| map_sql_err("verify_code lock", e))?;
                    min_rem = Some(0);
                } else {
                    tx.execute(
                        "UPDATE github_verify_codes SET attempts = ?2 WHERE code_hash = ?1",
                        params![stored_hash, next_attempts],
                    )
                    .map_err(|e| map_sql_err("verify_code inc", e))?;
                    let rem = u32::try_from(max_attempts - next_attempts).unwrap_or(0);
                    min_rem = Some(min_rem.map_or(rem, |m| m.min(rem)));
                }
            }

            tx.commit()
                .map_err(|e| map_sql_err("verify_code commit", e))?;
            if any_locked && min_rem == Some(0) {
                Ok(VerifyCodeConfirmOutcome::LockedOut)
            } else {
                Ok(VerifyCodeConfirmOutcome::Mismatch {
                    min_remaining_attempts: min_rem,
                })
            }
        })
        .await
    }

    // ========================================================================
    // github_verify_records（只读校验结果记录，不含任何 token）
    // ========================================================================

    /// 写入或覆盖 `(bot_id, qq_openid)` 的最新只读 GitHub 校验结果记录。
    pub async fn upsert_github_verify_record(
        &self,
        record: GithubVerifyRecord,
    ) -> Result<(), CoreError> {
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("upsert_github_verify_record tx", e))?;
            upsert_verify_record_in_tx(&tx, &record)?;
            tx.commit()
                .map_err(|e| map_sql_err("upsert_github_verify_record commit", e))?;
            Ok(())
        })
        .await
    }

    /// 查询单个 `(bot_id, qq_openid)` 的最新只读校验记录。
    pub async fn get_github_verify_record(
        &self,
        bot_id: &str,
        qq_openid: &str,
    ) -> Result<Option<GithubVerifyRecord>, CoreError> {
        let bot_id = bot_id.to_owned();
        let qq_openid = qq_openid.to_owned();
        self.read(move |conn| {
            conn.query_row(
                "SELECT bot_id, qq_openid, github_id, github_login, avatar_url,
                        public_repos, recent_days, recent_pr_count, recent_issue_count,
                        path_a_passed, path_b_passed, passed, pass_reason,
                        checked_repos_json, matched_repos_json, verified_at
                 FROM github_verify_records
                 WHERE bot_id = ?1 AND qq_openid = ?2",
                params![bot_id, qq_openid],
                map_verify_record_row,
            )
            .optional()
            .map_err(|e| map_sql_err("get_github_verify_record", e))
        })
        .await
    }

    /// 按 `verified_at DESC` 列出最近只读校验记录（供 Admin API 查询）。
    pub async fn list_github_verify_records(
        &self,
        limit: u32,
    ) -> Result<Vec<GithubVerifyRecord>, CoreError> {
        let limit_i64 = i64::from(limit.clamp(1, 500));
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT bot_id, qq_openid, github_id, github_login, avatar_url,
                            public_repos, recent_days, recent_pr_count, recent_issue_count,
                            path_a_passed, path_b_passed, passed, pass_reason,
                            checked_repos_json, matched_repos_json, verified_at
                     FROM github_verify_records
                     ORDER BY verified_at DESC, bot_id ASC, qq_openid ASC
                     LIMIT ?1",
                )
                .map_err(|e| map_sql_err("list_github_verify_records prepare", e))?;
            let rows = stmt
                .query_map([limit_i64], map_verify_record_row)
                .map_err(|e| map_sql_err("list_github_verify_records query", e))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| map_sql_err("list_github_verify_records row", e))?);
            }
            Ok(out)
        })
        .await
    }

    /// 清理已过期的只读校验 `state` 与 6 位短码记录。
    pub async fn cleanup_expired_github_verify(
        &self,
        now_rfc3339: &str,
    ) -> Result<usize, CoreError> {
        let now_rfc3339 = now_rfc3339.to_owned();
        self.write(move |conn| {
            let n1 = conn
                .execute(
                    "DELETE FROM github_verify_states WHERE expires_at <= ?1",
                    [&now_rfc3339],
                )
                .map_err(|e| map_sql_err("cleanup_verify_states", e))?;
            let n2 = conn
                .execute(
                    "DELETE FROM github_verify_codes WHERE expires_at <= ?1",
                    [&now_rfc3339],
                )
                .map_err(|e| map_sql_err("cleanup_verify_codes", e))?;
            Ok(n1.saturating_add(n2))
        })
        .await
    }
}

fn upsert_verify_record_in_tx(
    tx: &rusqlite::Transaction<'_>,
    rec: &GithubVerifyRecord,
) -> Result<(), CoreError> {
    let github_id_i64 = i64::try_from(rec.github_id)
        .map_err(|_| CoreError::Validation("github_id exceeds i64::MAX".to_owned()))?;
    let pass_reason = pass_reason_to_str(rec.pass_reason);
    let checked_json = serde_json::to_string(&rec.checked_repos)
        .map_err(|e| CoreError::Validation(format!("failed to serialize checked_repos: {e}")))?;
    let matched_json = serde_json::to_string(&rec.matched_repos)
        .map_err(|e| CoreError::Validation(format!("failed to serialize matched_repos: {e}")))?;
    tx.execute(
        "INSERT INTO github_verify_records
         (bot_id, qq_openid, github_id, github_login, avatar_url,
          public_repos, recent_days, recent_pr_count, recent_issue_count,
          path_a_passed, path_b_passed, passed, pass_reason,
          checked_repos_json, matched_repos_json, verified_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
         ON CONFLICT(bot_id, qq_openid) DO UPDATE SET
           github_id = excluded.github_id,
           github_login = excluded.github_login,
           avatar_url = excluded.avatar_url,
           public_repos = excluded.public_repos,
           recent_days = excluded.recent_days,
           recent_pr_count = excluded.recent_pr_count,
           recent_issue_count = excluded.recent_issue_count,
           path_a_passed = excluded.path_a_passed,
           path_b_passed = excluded.path_b_passed,
           passed = excluded.passed,
           pass_reason = excluded.pass_reason,
           checked_repos_json = excluded.checked_repos_json,
           matched_repos_json = excluded.matched_repos_json,
           verified_at = excluded.verified_at",
        params![
            rec.bot_id,
            rec.qq_openid,
            github_id_i64,
            rec.github_login,
            rec.avatar_url,
            i64::from(rec.public_repos),
            i64::from(rec.recent_days),
            i64::from(rec.recent_pr_count),
            i64::from(rec.recent_issue_count),
            i64::from(rec.path_a_passed),
            i64::from(rec.path_b_passed),
            i64::from(rec.passed),
            pass_reason,
            checked_json,
            matched_json,
            rec.verified_at,
        ],
    )
    .map_err(|e| map_sql_err("upsert_verify_record", e))?;
    Ok(())
}

fn map_verify_state_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GithubVerifyStateRow> {
    let is_group_i64: i64 = row.get(4)?;
    let repos_raw: String = row.get(5)?;
    let target_repos: Vec<String> = serde_json::from_str(&repos_raw).unwrap_or_default();
    Ok(GithubVerifyStateRow {
        state: row.get(0)?,
        bot_id: row.get(1)?,
        qq_openid: row.get(2)?,
        scope_id: row.get(3)?,
        is_group: is_group_i64 != 0,
        target_repos,
        expires_at: row.get(6)?,
        consumed_at: row.get(7)?,
    })
}

fn map_verify_record_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GithubVerifyRecord> {
    let github_id_i64: i64 = row.get(2)?;
    let public_repos_i64: i64 = row.get(5)?;
    let recent_days_i64: i64 = row.get(6)?;
    let recent_pr_i64: i64 = row.get(7)?;
    let recent_issue_i64: i64 = row.get(8)?;
    let path_a_i64: i64 = row.get(9)?;
    let path_b_i64: i64 = row.get(10)?;
    let passed_i64: i64 = row.get(11)?;
    let reason_raw: String = row.get(12)?;
    let checked_raw: String = row.get(13)?;
    let matched_raw: String = row.get(14)?;

    let checked_repos: Vec<String> = serde_json::from_str(&checked_raw).unwrap_or_default();
    let matched_repos: Vec<GithubVerifyRepoMatch> =
        serde_json::from_str(&matched_raw).unwrap_or_default();

    Ok(GithubVerifyRecord {
        bot_id: row.get(0)?,
        qq_openid: row.get(1)?,
        github_id: u64::try_from(github_id_i64).unwrap_or(0),
        github_login: row.get(3)?,
        avatar_url: row.get(4)?,
        public_repos: u32::try_from(public_repos_i64).unwrap_or(0),
        recent_days: u32::try_from(recent_days_i64).unwrap_or(14),
        recent_pr_count: u32::try_from(recent_pr_i64).unwrap_or(0),
        recent_issue_count: u32::try_from(recent_issue_i64).unwrap_or(0),
        path_a_passed: path_a_i64 != 0,
        path_b_passed: path_b_i64 != 0,
        passed: passed_i64 != 0,
        pass_reason: parse_pass_reason(&reason_raw),
        checked_repos,
        matched_repos,
        verified_at: row.get(15)?,
    })
}

fn normalize_repo_source(raw: &str) -> Result<&'static str, CoreError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "manual" => Ok("manual"),
        "subscription" => Ok("subscription"),
        other => Err(CoreError::Validation(format!(
            "invalid verify repo source `{other}`: expected `manual` or `subscription`"
        ))),
    }
}

const fn pass_reason_to_str(reason: VerifyPassReason) -> &'static str {
    match reason {
        VerifyPassReason::ActiveDeveloper => "active_developer",
        VerifyPassReason::BoundRepoContributor => "bound_repo_contributor",
        VerifyPassReason::Both => "both",
        VerifyPassReason::None => "none",
    }
}

fn parse_pass_reason(raw: &str) -> VerifyPassReason {
    match raw {
        "active_developer" => VerifyPassReason::ActiveDeveloper,
        "bound_repo_contributor" => VerifyPassReason::BoundRepoContributor,
        "both" => VerifyPassReason::Both,
        _ => VerifyPassReason::None,
    }
}
