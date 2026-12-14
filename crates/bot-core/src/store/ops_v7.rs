//! SQLite V7 封禁记录（`ban_records`）与动态命令速率限制（`command_rate_limits`）持久层。

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::config::{AccessScope, DisableActionMode, normalize_command_name};
use crate::error::CoreError;
use crate::store::{HostStore, map_sql_err};

/// `ban_records` 持久化行记录（支持永久与限时封禁）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BanRecord {
    pub bot_id: String,
    pub scope_type: AccessScope,
    pub scope_id: String,
    pub mode: DisableActionMode,
    pub reason: String,
    pub banned_by: String,
    /// RFC 3339 UTC 过期时间；`None` 表示永久封禁。
    pub expires_at: Option<String>,
    pub updated_at: String,
}

impl BanRecord {
    /// 判断该封禁记录在给定 `now` 时刻是否仍生效（`expires_at <= now` 视为已过期）。
    #[must_use]
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        match self
            .expires_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => true,
            Some(ts) => DateTime::parse_from_rfc3339(ts)
                .map(|dt| dt.with_timezone(&Utc) > now)
                .unwrap_or(false),
        }
    }
}

/// `command_rate_limits` 持久化行记录（按规范指令名或 `*` 动态覆盖速率限制）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRateLimitRecord {
    pub bot_id: String,
    pub command: String,
    pub user_limit: u32,
    pub user_window_secs: u64,
    pub group_limit: u32,
    pub group_window_secs: u64,
    pub mode: DisableActionMode,
    pub updated_by: String,
    pub updated_at: String,
}

impl HostStore {
    // ========================================================================
    // ban_records（封禁记录 CRUD）
    // ========================================================================

    /// 幂等写入或更新一条用户/群聊封禁记录。
    pub async fn upsert_ban(&self, mut ban: BanRecord) -> Result<BanRecord, CoreError> {
        ban.bot_id = ban.bot_id.trim().to_owned();
        ban.scope_id = ban.scope_id.trim().to_owned();
        if ban.bot_id.is_empty() || ban.scope_id.is_empty() {
            return Err(CoreError::Validation(
                "bot_id and scope_id must not be empty".to_owned(),
            ));
        }
        if !matches!(ban.scope_type, AccessScope::User | AccessScope::Group) {
            return Err(CoreError::Validation(
                "ban scope_type must be `user` or `group`".to_owned(),
            ));
        }
        if ban.mode == DisableActionMode::Allow {
            return Err(CoreError::Validation(
                "ban mode must be `ignore` or `deny`".to_owned(),
            ));
        }
        if let Some(exp) = ban
            .expires_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let parsed = DateTime::parse_from_rfc3339(exp)
                .map_err(|e| CoreError::Validation(format!("invalid expires_at `{exp}`: {e}")))?;
            ban.expires_at = Some(
                parsed
                    .with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::Secs, true),
            );
        } else {
            ban.expires_at = None;
        }
        ban.reason = ban.reason.trim().to_owned();
        ban.banned_by = if ban.banned_by.trim().is_empty() {
            "system".to_owned()
        } else {
            ban.banned_by.trim().to_owned()
        };
        if ban.updated_at.trim().is_empty() {
            ban.updated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        }

        let stored = ban.clone();
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO ban_records
                     (bot_id, scope_type, scope_id, mode, reason, banned_by, expires_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(bot_id, scope_type, scope_id)
                 DO UPDATE SET mode = excluded.mode,
                               reason = excluded.reason,
                               banned_by = excluded.banned_by,
                               expires_at = excluded.expires_at,
                               updated_at = excluded.updated_at",
                params![
                    ban.bot_id,
                    ban.scope_type.as_str(),
                    ban.scope_id,
                    ban.mode.as_str(),
                    ban.reason,
                    ban.banned_by,
                    ban.expires_at,
                    ban.updated_at
                ],
            )
            .map_err(|e| map_sql_err("upsert_ban", e))?;
            Ok(())
        })
        .await?;

        Ok(stored)
    }

    /// 删除指定 `(bot_id, scope_type, scope_id)` 的封禁记录，返回是否实际删除。
    pub async fn delete_ban(
        &self,
        bot_id: &str,
        scope_type: AccessScope,
        scope_id: &str,
    ) -> Result<bool, CoreError> {
        let bot_owned = bot_id.trim().to_owned();
        let scope_owned = scope_id.trim().to_owned();
        if bot_owned.is_empty()
            || scope_owned.is_empty()
            || !matches!(scope_type, AccessScope::User | AccessScope::Group)
        {
            return Ok(false);
        }
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "DELETE FROM ban_records
                     WHERE bot_id = ?1 AND scope_type = ?2 AND scope_id = ?3",
                    params![bot_owned, scope_type.as_str(), scope_owned],
                )
                .map_err(|e| map_sql_err("delete_ban", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 列出指定 `bot_id` 下当前生效（永久或尚未过期）的封禁记录。
    pub async fn list_active_bans(
        &self,
        bot_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<BanRecord>, CoreError> {
        let all = self.list_all_bans(bot_id).await?;
        Ok(all.into_iter().filter(|b| b.is_active_at(now)).collect())
    }

    /// 列出指定 `bot_id` 下的全部 `ban_records` 行（含尚未清理的已过期记录）。
    pub async fn list_all_bans(&self, bot_id: &str) -> Result<Vec<BanRecord>, CoreError> {
        let bot_owned = bot_id.trim().to_owned();
        if bot_owned.is_empty() {
            return Ok(Vec::new());
        }
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT bot_id, scope_type, scope_id, mode, reason, banned_by, expires_at, updated_at
                     FROM ban_records
                     WHERE bot_id = ?1
                     ORDER BY updated_at DESC, scope_type ASC, scope_id ASC",
                )
                .map_err(|e| map_sql_err("list_all_bans prepare", e))?;
            let rows = stmt
                .query_map([bot_owned], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                })
                .map_err(|e| map_sql_err("list_all_bans query", e))?;

            let mut out = Vec::new();
            for r in rows {
                let (
                    bot_id,
                    scope_raw,
                    scope_id,
                    mode_raw,
                    reason,
                    banned_by,
                    expires_at,
                    updated_at,
                ) = r.map_err(|e| map_sql_err("list_all_bans row", e))?;
                let Some(scope_type) = AccessScope::from_str_loose(&scope_raw) else {
                    continue;
                };
                if !matches!(scope_type, AccessScope::User | AccessScope::Group) {
                    continue;
                }
                let mode = match DisableActionMode::from_str_loose(&mode_raw) {
                    Some(DisableActionMode::Deny) => DisableActionMode::Deny,
                    _ => DisableActionMode::Ignore,
                };
                out.push(BanRecord {
                    bot_id,
                    scope_type,
                    scope_id,
                    mode,
                    reason,
                    banned_by,
                    expires_at,
                    updated_at,
                });
            }
            Ok(out)
        })
        .await
    }

    /// 清理 `expires_at <= now_iso` 的已过期限时封禁记录。
    pub async fn cleanup_expired_bans(&self, now_iso: &str) -> Result<usize, CoreError> {
        let cutoff = now_iso.trim().to_owned();
        self.write(move |conn| {
            conn.execute(
                "DELETE FROM ban_records WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                [cutoff],
            )
            .map_err(|e| map_sql_err("cleanup_expired_bans", e))
        })
        .await
    }

    // ========================================================================
    // command_rate_limits（动态命令速率限制覆盖 CRUD）
    // ========================================================================

    /// 幂等新增或更新一条单指令（或 `*`）动态速率限制覆盖记录。
    pub async fn upsert_command_rate_limit(
        &self,
        mut rule: CommandRateLimitRecord,
    ) -> Result<CommandRateLimitRecord, CoreError> {
        rule.bot_id = rule.bot_id.trim().to_owned();
        if rule.bot_id.is_empty() {
            return Err(CoreError::Validation("bot_id must not be empty".to_owned()));
        }
        let norm_cmd = normalize_command_name(&rule.command);
        if norm_cmd.is_empty() || norm_cmd.chars().any(char::is_whitespace) {
            return Err(CoreError::Validation(format!(
                "invalid command `{}`",
                rule.command
            )));
        }
        if rule.user_limit > 0 && rule.user_window_secs == 0 {
            return Err(CoreError::Validation(
                "user_window_secs must be >= 1 when user_limit > 0".to_owned(),
            ));
        }
        if rule.group_limit > 0 && rule.group_window_secs == 0 {
            return Err(CoreError::Validation(
                "group_window_secs must be >= 1 when group_limit > 0".to_owned(),
            ));
        }
        if rule.mode == DisableActionMode::Allow {
            return Err(CoreError::Validation(
                "rate limit mode must be `deny` or `ignore`".to_owned(),
            ));
        }
        rule.command = norm_cmd;
        rule.updated_by = if rule.updated_by.trim().is_empty() {
            "system".to_owned()
        } else {
            rule.updated_by.trim().to_owned()
        };
        if rule.updated_at.trim().is_empty() {
            rule.updated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        }

        let stored = rule.clone();
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO command_rate_limits
                     (bot_id, command, user_limit, user_window_secs, group_limit, group_window_secs, mode, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(bot_id, command)
                 DO UPDATE SET user_limit = excluded.user_limit,
                               user_window_secs = excluded.user_window_secs,
                               group_limit = excluded.group_limit,
                               group_window_secs = excluded.group_window_secs,
                               mode = excluded.mode,
                               updated_by = excluded.updated_by,
                               updated_at = excluded.updated_at",
                params![
                    rule.bot_id,
                    rule.command,
                    i64::from(rule.user_limit),
                    i64::try_from(rule.user_window_secs).unwrap_or(60),
                    i64::from(rule.group_limit),
                    i64::try_from(rule.group_window_secs).unwrap_or(60),
                    rule.mode.as_str(),
                    rule.updated_by,
                    rule.updated_at
                ],
            )
            .map_err(|e| map_sql_err("upsert_command_rate_limit", e))?;
            Ok(())
        })
        .await?;

        Ok(stored)
    }

    /// 删除指定 `(bot_id, command)` 的动态速率限制覆盖记录。
    pub async fn delete_command_rate_limit(
        &self,
        bot_id: &str,
        command: &str,
    ) -> Result<bool, CoreError> {
        let bot_owned = bot_id.trim().to_owned();
        let cmd_owned = normalize_command_name(command);
        if bot_owned.is_empty() || cmd_owned.is_empty() {
            return Ok(false);
        }
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "DELETE FROM command_rate_limits WHERE bot_id = ?1 AND command = ?2",
                    params![bot_owned, cmd_owned],
                )
                .map_err(|e| map_sql_err("delete_command_rate_limit", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 列出指定 `bot_id` 下的全部动态命令速率限制覆盖。
    pub async fn list_command_rate_limits(
        &self,
        bot_id: &str,
    ) -> Result<Vec<CommandRateLimitRecord>, CoreError> {
        let bot_owned = bot_id.trim().to_owned();
        if bot_owned.is_empty() {
            return Ok(Vec::new());
        }
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT bot_id, command, user_limit, user_window_secs, group_limit, group_window_secs, mode, updated_by, updated_at
                     FROM command_rate_limits
                     WHERE bot_id = ?1
                     ORDER BY command ASC",
                )
                .map_err(|e| map_sql_err("list_command_rate_limits prepare", e))?;
            let rows = stmt
                .query_map([bot_owned], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                })
                .map_err(|e| map_sql_err("list_command_rate_limits query", e))?;

            let mut out = Vec::new();
            for r in rows {
                let (
                    bot_id,
                    command,
                    u_lim,
                    u_win,
                    g_lim,
                    g_win,
                    mode_raw,
                    updated_by,
                    updated_at,
                ) = r.map_err(|e| map_sql_err("list_command_rate_limits row", e))?;
                let mode = match DisableActionMode::from_str_loose(&mode_raw) {
                    Some(DisableActionMode::Ignore) => DisableActionMode::Ignore,
                    _ => DisableActionMode::Deny,
                };
                out.push(CommandRateLimitRecord {
                    bot_id,
                    command,
                    user_limit: u32::try_from(u_lim.max(0)).unwrap_or(0),
                    user_window_secs: u64::try_from(u_win.max(0)).unwrap_or(60),
                    group_limit: u32::try_from(g_lim.max(0)).unwrap_or(0),
                    group_window_secs: u64::try_from(g_win.max(0)).unwrap_or(60),
                    mode,
                    updated_by,
                    updated_at,
                });
            }
            Ok(out)
        })
        .await
    }
}
