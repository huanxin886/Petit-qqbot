//! 短 ID（`#rN`）、聚合摘要队列、高危二次确认与快速回复会话的 SQLite CRUD 操作。

use bot_rpc_schema::GithubUserAction;
use chrono::Utc;
use qq_official_types::{CardTone, MessageTarget};
use rusqlite::{OptionalExtension, params};

use crate::store::{
    GithubStore, NewPendingDigest, PendingConfirmation, PendingDigest, ReplySession, ShortRef,
    ShortRefKind, StoreError,
};

impl GithubStore {
    /// 为同一 GitHub 实体复用或分配自增短 ID（`#r1`、`#r2`…）。
    ///
    /// 复用策略确保同一 PR 从 `opened` 到 `merged` 在群聊中始终对应同一个短 ID。
    pub fn get_or_create_short_ref(
        &self,
        repo_full_name: &str,
        kind: ShortRefKind,
        number: u64,
        comment_id: Option<u64>,
        html_url: &str,
        title: &str,
    ) -> Result<ShortRef, StoreError> {
        let repo = repo_full_name.trim().to_ascii_lowercase();
        let num_i64 = i64::try_from(number).unwrap_or(i64::MAX);
        let comment_i64 = comment_id.map(|c| i64::try_from(c).unwrap_or(i64::MAX));
        let conn = self.lock()?;

        let existing: Option<ShortRef> = conn
            .query_row(
                "SELECT short_id, repo_full_name, kind, number, comment_id, html_url, title, created_at
                 FROM short_refs
                 WHERE repo_full_name = ?1 AND kind = ?2 AND number = ?3 AND comment_id IS ?4
                 LIMIT 1",
                params![repo, kind.as_str(), num_i64, comment_i64],
                row_to_short_ref,
            )
            .optional()?;

        if let Some(mut found) = existing {
            let new_url = if html_url.is_empty() {
                found.html_url.as_str()
            } else {
                html_url
            };
            let new_title = if title.is_empty() {
                found.title.as_str()
            } else {
                title
            };
            if new_url != found.html_url || new_title != found.title {
                conn.execute(
                    "UPDATE short_refs SET html_url = ?2, title = ?3 WHERE short_id = ?1",
                    params![found.short_id, new_url, new_title],
                )?;
                found.html_url = new_url.to_owned();
                found.title = new_title.to_owned();
            }
            return Ok(found);
        }

        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO short_refs (repo_full_name, kind, number, comment_id, html_url, title, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![repo, kind.as_str(), num_i64, comment_i64, html_url, title, now],
        )?;
        let short_id = conn.last_insert_rowid();
        Ok(ShortRef {
            short_id,
            repo_full_name: repo,
            kind,
            number,
            comment_id,
            html_url: html_url.to_owned(),
            title: title.to_owned(),
            created_at: now,
        })
    }

    /// 根据短 ID 数字查询映射记录。
    pub fn get_short_ref(&self, short_id: i64) -> Result<Option<ShortRef>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT short_id, repo_full_name, kind, number, comment_id, html_url, title, created_at
             FROM short_refs WHERE short_id = ?1",
            params![short_id],
            row_to_short_ref,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// 写入待聚合摘要队列。
    pub fn enqueue_digest(&self, item: &NewPendingDigest) -> Result<i64, StoreError> {
        let now = Utc::now().to_rfc3339();
        let target_json = serde_json::to_string(&item.target)?;
        let tone_str = serde_json::to_string(&item.tone)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO pending_digests (
                 subscription_id, bot_id, target_json, repo_full_name, short_id,
                 event_type, tone, summary, html_url, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                item.subscription_id,
                item.bot_id,
                target_json,
                item.repo_full_name.to_ascii_lowercase(),
                item.short_id,
                item.event_type,
                tone_str,
                item.summary,
                item.html_url,
                now,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// 读取全部尚未推送的聚合摘要条目。
    pub fn list_unflushed_digests(&self) -> Result<Vec<PendingDigest>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, subscription_id, bot_id, target_json, repo_full_name, short_id,
                    event_type, tone, summary, html_url, created_at
             FROM pending_digests
             WHERE flushed_at IS NULL
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let target_json: String = row.get(3)?;
            let tone_json: String = row.get(7)?;
            let target: MessageTarget = serde_json::from_str(&target_json)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            let tone: CardTone = serde_json::from_str(&tone_json).unwrap_or(CardTone::Neutral);
            Ok(PendingDigest {
                id: row.get(0)?,
                subscription_id: row.get(1)?,
                bot_id: row.get(2)?,
                target,
                repo_full_name: row.get(4)?,
                short_id: row.get(5)?,
                event_type: row.get(6)?,
                tone,
                summary: row.get(8)?,
                html_url: row.get(9)?,
                created_at: row.get(10)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// 标记一批聚合条目已发送。
    pub fn mark_digests_flushed(&self, ids: &[i64]) -> Result<(), StoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        for id in ids {
            tx.execute(
                "UPDATE pending_digests SET flushed_at = ?2 WHERE id = ?1",
                params![id, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// 保存待二次确认的高危操作上下文。
    pub fn save_confirmation(&self, cfm: &PendingConfirmation) -> Result<(), StoreError> {
        let action_json = serde_json::to_string(&cfm.action)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR REPLACE INTO pending_confirmations (
                 token, bot_id, actor_openid, repo_full_name, short_id,
                 action_json, summary, expires_at_unix, consumed
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0)",
            params![
                cfm.token,
                cfm.bot_id,
                cfm.actor_openid,
                cfm.repo_full_name,
                cfm.short_id,
                action_json,
                cfm.summary,
                cfm.expires_at_unix,
            ],
        )?;
        Ok(())
    }

    /// 读取尚未消费的确认记录（用于校验发起者身份与 TTL，不立即消费）。
    pub fn get_confirmation(&self, token: &str) -> Result<Option<PendingConfirmation>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT token, bot_id, actor_openid, repo_full_name, short_id,
                    action_json, summary, expires_at_unix
             FROM pending_confirmations
             WHERE token = ?1 AND consumed = 0",
            params![token],
            |row| {
                let action_json: String = row.get(5)?;
                let action: GithubUserAction = serde_json::from_str(&action_json)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                Ok(PendingConfirmation {
                    token: row.get(0)?,
                    bot_id: row.get(1)?,
                    actor_openid: row.get(2)?,
                    repo_full_name: row.get(3)?,
                    short_id: row.get(4)?,
                    action,
                    summary: row.get(6)?,
                    expires_at_unix: row.get(7)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// 原子标记确认记录为已消费（仅当 `consumed = 0` 且 `actor_openid` 匹配时返回 `true`）。
    pub fn consume_confirmation(
        &self,
        token: &str,
        actor_openid: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "UPDATE pending_confirmations SET consumed = 1
             WHERE token = ?1 AND actor_openid = ?2 AND consumed = 0",
            params![token, actor_openid],
        )?;
        Ok(affected == 1)
    }

    /// 保存快速回复会话绑定。
    pub fn save_reply_session(&self, session: &ReplySession) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR REPLACE INTO reply_sessions (
                 session_key, bot_id, actor_openid, short_id, lease_token, expires_at_unix
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                session.session_key,
                session.bot_id,
                session.actor_openid,
                session.short_id,
                session.lease_token,
                session.expires_at_unix,
            ],
        )?;
        Ok(())
    }

    /// 读取并弹出未过期的快速回复会话。
    pub fn take_active_reply_session(
        &self,
        session_key: &str,
        now_unix: i64,
    ) -> Result<Option<ReplySession>, StoreError> {
        let conn = self.lock()?;
        let row: Option<ReplySession> = conn
            .query_row(
                "SELECT session_key, bot_id, actor_openid, short_id, lease_token, expires_at_unix
                 FROM reply_sessions WHERE session_key = ?1",
                params![session_key],
                |r| {
                    Ok(ReplySession {
                        session_key: r.get(0)?,
                        bot_id: r.get(1)?,
                        actor_openid: r.get(2)?,
                        short_id: r.get(3)?,
                        lease_token: r.get(4)?,
                        expires_at_unix: r.get(5)?,
                    })
                },
            )
            .optional()?;
        if row.is_some() {
            conn.execute(
                "DELETE FROM reply_sessions WHERE session_key = ?1",
                params![session_key],
            )?;
        }
        Ok(row.filter(|s| s.expires_at_unix >= now_unix))
    }
}

fn row_to_short_ref(row: &rusqlite::Row<'_>) -> rusqlite::Result<ShortRef> {
    let kind_str: String = row.get(2)?;
    let number_i: i64 = row.get(3)?;
    let comment_i: Option<i64> = row.get(4)?;
    Ok(ShortRef {
        short_id: row.get(0)?,
        repo_full_name: row.get(1)?,
        kind: ShortRefKind::from_db(&kind_str),
        number: u64::try_from(number_i).unwrap_or(0),
        comment_id: comment_i.and_then(|c| u64::try_from(c).ok()),
        html_url: row.get(5)?,
        title: row.get(6)?,
        created_at: row.get(7)?,
    })
}
