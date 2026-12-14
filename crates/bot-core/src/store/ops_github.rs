//! GitHub 账号加密凭据、多 Bot 绑定、OAuth state、防爆破短码与高危二次确认表操作。

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use subtle::ConstantTimeEq;

use crate::error::CoreError;
use crate::store::models::{
    GithubAccountRecord, GithubConfirmationRecord, GithubLinkWithAccount, GithubOauthStateRecord,
    ShortCodeVerifyOutcome,
};
use crate::store::{HostStore, map_sql_err};

impl HostStore {
    // ========================================================================
    // github_accounts & github_qq_links
    // ========================================================================

    /// 写入或更新已加密的 GitHub 账号记录（仅接受 AEAD `enc:v1:...` 密文）。
    pub async fn upsert_github_account(&self, rec: GithubAccountRecord) -> Result<(), CoreError> {
        let scopes_json = serde_json::to_string(&rec.scopes)
            .map_err(|e| CoreError::Validation(format!("failed to serialize scopes: {e}")))?;
        let github_id_i64 = i64::try_from(rec.github_id)
            .map_err(|_| CoreError::Validation("github_id exceeds i64::MAX".to_owned()))?;
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO github_accounts
                 (github_id, github_login, avatar_url, scopes, access_token_enc, refresh_token_enc, expires_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(github_id)
                 DO UPDATE SET github_login = excluded.github_login,
                               avatar_url = excluded.avatar_url,
                               scopes = excluded.scopes,
                               access_token_enc = excluded.access_token_enc,
                               refresh_token_enc = COALESCE(excluded.refresh_token_enc, github_accounts.refresh_token_enc),
                               expires_at = excluded.expires_at,
                               updated_at = excluded.updated_at",
                params![
                    github_id_i64,
                    rec.github_login,
                    rec.avatar_url,
                    scopes_json,
                    rec.access_token_enc,
                    rec.refresh_token_enc,
                    rec.expires_at,
                    rec.updated_at,
                ],
            )
            .map_err(|e| map_sql_err("upsert_github_account", e))?;
            Ok(())
        })
        .await
    }

    /// 建立或覆盖 `(bot_id, user_openid) -> github_id` 关联（支持多 Bot 绑定同一 GitHub 账号）。
    pub async fn link_github_qq(
        &self,
        bot_id: &str,
        user_openid: &str,
        github_id: u64,
        linked_at: i64,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.to_owned();
        let user_openid = user_openid.to_owned();
        let github_id_i64 = i64::try_from(github_id)
            .map_err(|_| CoreError::Validation("github_id exceeds i64::MAX".to_owned()))?;
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO github_qq_links (bot_id, user_openid, github_id, linked_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(bot_id, user_openid)
                 DO UPDATE SET github_id = excluded.github_id, linked_at = excluded.linked_at",
                params![bot_id, user_openid, github_id_i64, linked_at],
            )
            .map_err(|e| map_sql_err("link_github_qq", e))?;
            Ok(())
        })
        .await
    }

    /// 解除 `(bot_id, user_openid)` 的 GitHub 绑定（保留同一 `github_id` 在其他 Bot 上的关联）。
    pub async fn unlink_github_qq(
        &self,
        bot_id: &str,
        user_openid: &str,
    ) -> Result<bool, CoreError> {
        let bot_id = bot_id.to_owned();
        let user_openid = user_openid.to_owned();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "DELETE FROM github_qq_links WHERE bot_id = ?1 AND user_openid = ?2",
                    params![bot_id, user_openid],
                )
                .map_err(|e| map_sql_err("unlink_github_qq", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 查询 `(bot_id, user_openid)` 绑定的 GitHub 账号及加密凭据。
    pub async fn get_github_binding(
        &self,
        bot_id: &str,
        user_openid: &str,
    ) -> Result<Option<GithubLinkWithAccount>, CoreError> {
        let bot_id = bot_id.to_owned();
        let user_openid = user_openid.to_owned();
        self.read(move |conn| {
            let row = conn
                .query_row(
                    "SELECT l.bot_id, l.user_openid, l.linked_at,
                            a.github_id, a.github_login, a.avatar_url, a.scopes,
                            a.access_token_enc, a.refresh_token_enc, a.expires_at, a.updated_at
                     FROM github_qq_links l
                     INNER JOIN github_accounts a ON a.github_id = l.github_id
                     WHERE l.bot_id = ?1 AND l.user_openid = ?2",
                    params![bot_id, user_openid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, String>(7)?,
                            r.get::<_, Option<String>>(8)?,
                            r.get::<_, Option<i64>>(9)?,
                            r.get::<_, i64>(10)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sql_err("get_github_binding", e))?;

            let Some((
                bot_id,
                user_openid,
                linked_at,
                github_id_i64,
                github_login,
                avatar_url,
                scopes_raw,
                access_token_enc,
                refresh_token_enc,
                expires_at,
                updated_at,
            )) = row
            else {
                return Ok(None);
            };

            let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_else(|_| {
                scopes_raw
                    .split([',', ' '])
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            });

            Ok(Some(GithubLinkWithAccount {
                bot_id,
                user_openid,
                linked_at,
                account: GithubAccountRecord {
                    github_id: u64::try_from(github_id_i64).unwrap_or(0),
                    github_login,
                    avatar_url,
                    scopes,
                    access_token_enc,
                    refresh_token_enc,
                    expires_at,
                    updated_at,
                },
            }))
        })
        .await
    }

    /// 按 `github_id` 读取最新加密账号凭据（用于按 `github_id` 加锁刷新 token 时的双重检查）。
    pub async fn get_github_account(
        &self,
        github_id: u64,
    ) -> Result<Option<GithubAccountRecord>, CoreError> {
        let github_id_i64 = i64::try_from(github_id)
            .map_err(|_| CoreError::Validation("github_id exceeds i64::MAX".to_owned()))?;
        self.read(move |conn| {
            let row = conn
                .query_row(
                    "SELECT github_id, github_login, avatar_url, scopes,
                            access_token_enc, refresh_token_enc, expires_at, updated_at
                     FROM github_accounts
                     WHERE github_id = ?1",
                    [github_id_i64],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, Option<i64>>(6)?,
                            r.get::<_, i64>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sql_err("get_github_account", e))?;
            let Some((
                id_i64,
                github_login,
                avatar_url,
                scopes_raw,
                access_token_enc,
                refresh_token_enc,
                expires_at,
                updated_at,
            )) = row
            else {
                return Ok(None);
            };
            let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_else(|_| {
                scopes_raw
                    .split([',', ' '])
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            });
            Ok(Some(GithubAccountRecord {
                github_id: u64::try_from(id_i64).unwrap_or(0),
                github_login,
                avatar_url,
                scopes,
                access_token_enc,
                refresh_token_enc,
                expires_at,
                updated_at,
            }))
        })
        .await
    }

    // ========================================================================
    // github_oauth_states
    // ========================================================================

    /// 持久化一次性的 OAuth CSRF `state`。
    pub async fn create_oauth_state(&self, rec: GithubOauthStateRecord) -> Result<(), CoreError> {
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO github_oauth_states
                 (state, bot_id, user_openid, scope_id, is_group, expires_at, consumed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
                params![
                    rec.state,
                    rec.bot_id,
                    rec.user_openid,
                    rec.scope_id,
                    i64::from(rec.is_group),
                    rec.expires_at,
                ],
            )
            .map_err(|e| map_sql_err("create_oauth_state", e))?;
            Ok(())
        })
        .await
    }

    /// 只读查看尚未消费且未过期的 OAuth `state`（供授权前引导页渲染）。
    pub async fn peek_oauth_state(
        &self,
        state: &str,
        now_unix: i64,
    ) -> Result<Option<GithubOauthStateRecord>, CoreError> {
        let state = state.to_owned();
        self.read(move |conn| {
            conn.query_row(
                "SELECT state, bot_id, user_openid, scope_id, is_group, expires_at, consumed_at
                 FROM github_oauth_states
                 WHERE state = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                params![state, now_unix],
                map_oauth_state_row,
            )
            .optional()
            .map_err(|e| map_sql_err("peek_oauth_state", e))
        })
        .await
    }

    /// 原子校验并一次性消费 OAuth `state`（防重放与 CSRF）。
    pub async fn consume_oauth_state(
        &self,
        state: &str,
        now_unix: i64,
    ) -> Result<Option<GithubOauthStateRecord>, CoreError> {
        let state = state.to_owned();
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("consume_oauth_state tx", e))?;

            let rec = tx
                .query_row(
                    "SELECT state, bot_id, user_openid, scope_id, is_group, expires_at, consumed_at
                     FROM github_oauth_states
                     WHERE state = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                    params![state, now_unix],
                    map_oauth_state_row,
                )
                .optional()
                .map_err(|e| map_sql_err("consume_oauth_state select", e))?;

            let Some(mut rec) = rec else {
                tx.commit()
                    .map_err(|e| map_sql_err("consume_oauth_state commit", e))?;
                return Ok(None);
            };

            let updated = tx
                .execute(
                    "UPDATE github_oauth_states SET consumed_at = ?2
                     WHERE state = ?1 AND consumed_at IS NULL",
                    params![rec.state, now_unix],
                )
                .map_err(|e| map_sql_err("consume_oauth_state update", e))?;
            tx.commit()
                .map_err(|e| map_sql_err("consume_oauth_state commit", e))?;

            if updated == 0 {
                return Ok(None);
            }
            rec.consumed_at = Some(now_unix);
            Ok(Some(rec))
        })
        .await
    }

    // ========================================================================
    // github_short_codes（群聊防抢绑 6 位短码：仅存 SHA-256 哈希，限 5 次尝试）
    // ========================================================================

    /// 创建新的群聊一次性确认短码记录（调用方仅传入 `sha256_hex(code)`）。
    pub async fn create_short_code(
        &self,
        code_hash: &str,
        github_id: u64,
        bot_id: &str,
        target_scope_id: &str,
        max_attempts: u32,
        expires_at: i64,
    ) -> Result<(), CoreError> {
        let code_hash = code_hash.to_owned();
        let bot_id = bot_id.to_owned();
        let target_scope_id = target_scope_id.to_owned();
        let github_id_i64 = i64::try_from(github_id)
            .map_err(|_| CoreError::Validation("github_id exceeds i64::MAX".to_owned()))?;
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO github_short_codes
                 (code_hash, github_id, bot_id, target_scope_id, attempts, max_attempts, expires_at, consumed_at)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, NULL)",
                params![
                    code_hash,
                    github_id_i64,
                    bot_id,
                    target_scope_id,
                    i64::from(max_attempts.max(1)),
                    expires_at,
                ],
            )
            .map_err(|e| map_sql_err("create_short_code", e))?;
            Ok(())
        })
        .await
    }

    /// 常量时间比对短码 SHA-256 哈希并在命中时原子绑定到**发指令者自己的 `(bot_id, user_openid)`**。
    ///
    /// 防爆破设计：若候选短码未命中，对当前 `bot_id`（以及指定 `scope_id` 若提供）下全部活跃短码
    /// 递增 `attempts`；一旦达到 `max_attempts`（默认 5 次）立即置 `consumed_at` 作废，
    /// 彻底阻断攻击者通过反复猜测 6 位数字穷举有效短码。
    pub async fn verify_and_consume_short_code(
        &self,
        bot_id: &str,
        scope_id: Option<&str>,
        user_openid: &str,
        candidate_hash: &str,
        now_unix: i64,
    ) -> Result<ShortCodeVerifyOutcome, CoreError> {
        let bot_id = bot_id.to_owned();
        let scope_id = scope_id.map(ToOwned::to_owned);
        let user_openid = user_openid.to_owned();
        let candidate_hash = candidate_hash.to_owned();

        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("verify_short_code tx", e))?;

            let mut active: Vec<(String, i64, i64, i64)> = Vec::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT code_hash, github_id, attempts, max_attempts
                         FROM github_short_codes
                         WHERE bot_id = ?1
                           AND (?2 IS NULL OR target_scope_id = ?2)
                           AND consumed_at IS NULL
                           AND expires_at > ?3",
                    )
                    .map_err(|e| map_sql_err("verify_short_code prepare", e))?;
                let rows = stmt
                    .query_map(params![bot_id, scope_id, now_unix], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .map_err(|e| map_sql_err("verify_short_code query", e))?;
                for r in rows {
                    active.push(r.map_err(|e| map_sql_err("verify_short_code row", e))?);
                }
            }

            if active.is_empty() {
                tx.commit()
                    .map_err(|e| map_sql_err("verify_short_code commit", e))?;
                return Ok(ShortCodeVerifyOutcome::Mismatch {
                    min_remaining_attempts: None,
                });
            }

            // 完整扫描全部活跃短码并使用 subtle 常量时间比对，避免早退暴露匹配位置。
            let cand_bytes = candidate_hash.as_bytes();
            let mut matched: Option<(String, i64)> = None;
            for (stored_hash, github_id, attempts, max_attempts) in &active {
                let is_eq = stored_hash.len() == cand_bytes.len()
                    && bool::from(stored_hash.as_bytes().ct_eq(cand_bytes));
                if is_eq && attempts < max_attempts {
                    matched = Some((stored_hash.clone(), *github_id));
                }
            }

            if let Some((matched_hash, github_id_i64)) = matched {
                tx.execute(
                    "UPDATE github_short_codes SET consumed_at = ?2 WHERE code_hash = ?1",
                    params![matched_hash, now_unix],
                )
                .map_err(|e| map_sql_err("verify_short_code consume", e))?;
                tx.execute(
                    "INSERT INTO github_qq_links (bot_id, user_openid, github_id, linked_at)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(bot_id, user_openid)
                     DO UPDATE SET github_id = excluded.github_id, linked_at = excluded.linked_at",
                    params![bot_id, user_openid, github_id_i64, now_unix],
                )
                .map_err(|e| map_sql_err("verify_short_code link", e))?;

                let login: String = tx
                    .query_row(
                        "SELECT github_login FROM github_accounts WHERE github_id = ?1",
                        [github_id_i64],
                        |r| r.get(0),
                    )
                    .map_err(|e| map_sql_err("verify_short_code login", e))?;

                tx.commit()
                    .map_err(|e| map_sql_err("verify_short_code commit", e))?;
                return Ok(ShortCodeVerifyOutcome::Bound {
                    github_id: u64::try_from(github_id_i64).unwrap_or(0),
                    github_login: login,
                });
            }

            // 未命中：递增所有候选活跃短码尝试次数，超限者立即作废。
            let mut any_locked = false;
            let mut min_rem: Option<u32> = None;
            for (stored_hash, _, attempts, max_attempts) in &active {
                let next_attempts = attempts.saturating_add(1);
                if next_attempts >= *max_attempts {
                    any_locked = true;
                    tx.execute(
                        "UPDATE github_short_codes
                         SET attempts = ?2, consumed_at = ?3
                         WHERE code_hash = ?1",
                        params![stored_hash, next_attempts, now_unix],
                    )
                    .map_err(|e| map_sql_err("verify_short_code lock", e))?;
                    min_rem = Some(0);
                } else {
                    tx.execute(
                        "UPDATE github_short_codes SET attempts = ?2 WHERE code_hash = ?1",
                        params![stored_hash, next_attempts],
                    )
                    .map_err(|e| map_sql_err("verify_short_code inc", e))?;
                    let rem = u32::try_from(max_attempts - next_attempts).unwrap_or(0);
                    min_rem = Some(min_rem.map_or(rem, |m| m.min(rem)));
                }
            }

            tx.commit()
                .map_err(|e| map_sql_err("verify_short_code commit", e))?;
            if any_locked && min_rem == Some(0) {
                Ok(ShortCodeVerifyOutcome::LockedOut)
            } else {
                Ok(ShortCodeVerifyOutcome::Mismatch {
                    min_remaining_attempts: min_rem,
                })
            }
        })
        .await
    }

    // ========================================================================
    // github_action_confirmations（高危操作一次性二次确认）
    // ========================================================================

    /// 写入高危 GitHub 写操作的一次性二次确认记录（仅存令牌 SHA-256 哈希，绑定签发时的 `github_id`）。
    pub async fn create_action_confirmation(
        &self,
        rec: GithubConfirmationRecord,
    ) -> Result<(), CoreError> {
        let github_id_i64 = i64::try_from(rec.github_id)
            .map_err(|_| CoreError::Validation("github_id exceeds i64::MAX".to_owned()))?;
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO github_action_confirmations
                 (token_hash, bot_id, actor_openid, plugin_id, github_id, action_json, summary, expires_at, consumed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)",
                params![
                    rec.token_hash,
                    rec.bot_id,
                    rec.actor_openid,
                    rec.plugin_id,
                    github_id_i64,
                    rec.action_json,
                    rec.summary,
                    rec.expires_at,
                ],
            )
            .map_err(|e| map_sql_err("create_action_confirmation", e))?;
            Ok(())
        })
        .await
    }

    /// 原子校验并消费二次确认令牌，严格绑定 `(bot_id, actor_openid, plugin_id, github_id, action_json)`。
    #[allow(clippy::too_many_arguments)]
    pub async fn consume_action_confirmation(
        &self,
        token_hash: &str,
        bot_id: &str,
        actor_openid: &str,
        plugin_id: &str,
        expected_github_id: u64,
        expected_action_json: &str,
        now_unix: i64,
    ) -> Result<Option<GithubConfirmationRecord>, CoreError> {
        let token_hash = token_hash.to_owned();
        let bot_id = bot_id.to_owned();
        let actor_openid = actor_openid.to_owned();
        let plugin_id = plugin_id.to_owned();
        let expected_action_json = expected_action_json.to_owned();

        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("consume_confirmation tx", e))?;

            let rec = tx
                .query_row(
                    "SELECT token_hash, bot_id, actor_openid, plugin_id, github_id, action_json, summary, expires_at, consumed_at
                     FROM github_action_confirmations
                     WHERE token_hash = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                    params![token_hash, now_unix],
                    |r| {
                        let gid_i64: i64 = r.get(4)?;
                        Ok(GithubConfirmationRecord {
                            token_hash: r.get(0)?,
                            bot_id: r.get(1)?,
                            actor_openid: r.get(2)?,
                            plugin_id: r.get(3)?,
                            github_id: u64::try_from(gid_i64).unwrap_or(0),
                            action_json: r.get(5)?,
                            summary: r.get(6)?,
                            expires_at: r.get(7)?,
                            consumed_at: r.get(8)?,
                        })
                    },
                )
                .optional()
                .map_err(|e| map_sql_err("consume_confirmation select", e))?;

            let Some(mut rec) = rec else {
                tx.commit().map_err(|e| map_sql_err("consume_confirmation commit", e))?;
                return Ok(None);
            };

            // 必须由同一 Bot、同一发起者、同一插件、同一已绑定 GitHub 账号针对完全一致的动作载荷确认，
            // 防止跨用户/换绑账号/篡改参数复用旧令牌。
            let action_matches = rec.action_json.len() == expected_action_json.len()
                && bool::from(rec.action_json.as_bytes().ct_eq(expected_action_json.as_bytes()));
            if rec.bot_id != bot_id
                || rec.actor_openid != actor_openid
                || rec.plugin_id != plugin_id
                || rec.github_id != expected_github_id
                || !action_matches
            {
                tx.commit().map_err(|e| map_sql_err("consume_confirmation commit", e))?;
                return Ok(None);
            }

            tx.execute(
                "UPDATE github_action_confirmations SET consumed_at = ?2
                 WHERE token_hash = ?1 AND consumed_at IS NULL",
                params![rec.token_hash, now_unix],
            )
            .map_err(|e| map_sql_err("consume_confirmation update", e))?;

            tx.commit().map_err(|e| map_sql_err("consume_confirmation commit", e))?;
            rec.consumed_at = Some(now_unix);
            Ok(Some(rec))
        })
        .await
    }

    /// 由原发起者主动取消尚未消费的二次确认令牌。
    pub async fn cancel_action_confirmation(
        &self,
        token_hash: &str,
        bot_id: &str,
        actor_openid: &str,
        now_unix: i64,
    ) -> Result<bool, CoreError> {
        let token_hash = token_hash.to_owned();
        let bot_id = bot_id.to_owned();
        let actor_openid = actor_openid.to_owned();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "UPDATE github_action_confirmations
                     SET consumed_at = ?4
                     WHERE token_hash = ?1 AND bot_id = ?2 AND actor_openid = ?3
                       AND consumed_at IS NULL",
                    params![token_hash, bot_id, actor_openid, now_unix],
                )
                .map_err(|e| map_sql_err("cancel_action_confirmation", e))?;
            Ok(affected > 0)
        })
        .await
    }
}

fn map_oauth_state_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GithubOauthStateRecord> {
    let is_group_i64: i64 = row.get(4)?;
    Ok(GithubOauthStateRecord {
        state: row.get(0)?,
        bot_id: row.get(1)?,
        user_openid: row.get(2)?,
        scope_id: row.get(3)?,
        is_group: is_group_i64 != 0,
        expires_at: row.get(5)?,
        consumed_at: row.get(6)?,
    })
}
