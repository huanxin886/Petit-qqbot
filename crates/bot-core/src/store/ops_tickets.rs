//! 前后端分离 OAuth UI 一次性不透明 Ticket 存储操作（`MIGRATION_V4`）。
//!
//! 安全不变量：
//! - 原始 `ticket` 为 256-bit（32 字节）操作系统 CSPRNG `base64url`（无 padding，43 字符），
//!   数据库**仅存储 `sha256_hex(&raw_ticket)`**，绝不落盘明文凭证。
//! - 消费采用 `IMMEDIATE` 事务 + 原子条件 `UPDATE`，消费瞬间将 `payload_json` 擦除为 `{}`，
//!   防止后续数据库转储暴露一次性 6 位短码或展示数据。
//! - 过期清理仅删除 `expires_at <= now` 的行，保留未过期已消费占位行以确保重复刷新准确返回 `410`。

use base64::Engine as _;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use zeroize::Zeroizing;

use crate::crypto::sha256_hex;
use crate::error::CoreError;
use crate::store::{HostStore, map_sql_err};

/// 默认一次性 Ticket 有效期（秒）。
pub const DEFAULT_OAUTH_UI_TICKET_TTL_SECS: u64 = 60;
/// 允许的最短 Ticket 有效期（秒）。
pub const MIN_OAUTH_UI_TICKET_TTL_SECS: u64 = 10;
/// 允许的最长 Ticket 有效期（秒）。
pub const MAX_OAUTH_UI_TICKET_TTL_SECS: u64 = 300;
const TICKET_RANDOM_BYTES: usize = 32;

/// 一次性 OAuth UI Ticket 消费结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OauthUiTicketConsumeOutcome {
    /// 原始 `ticket` 格式不符合 `/^[A-Za-z0-9_-]{16,128}$/`。
    InvalidFormat,
    /// 数据库中不存在对应哈希记录。
    NotFound,
    /// 凭证已过期、已被消费或在并发竞争中落败。
    ExpiredOrUsed,
    /// 首次原子消费成功（数据库内 `payload_json` 已被同步擦除为 `{}`）。
    Consumed {
        kind: String,
        payload_json: String,
        created_at: String,
    },
}

/// 校验原始 `ticket` 格式：仅允许 `16..=128` 位 `base64url` 字符（`[A-Za-z0-9_-]`）。
#[must_use]
pub fn is_valid_oauth_ui_ticket_format(raw: &str) -> bool {
    let len = raw.len();
    (16..=128).contains(&len)
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl HostStore {
    /// 签发一次性不透明 OAuth UI Ticket：返回 43 字符原始 `base64url` 凭证，仅将 SHA-256 哈希写入 SQLite。
    ///
    /// `ttl_secs` 自动钳位至 `10..=300` 秒（常用默认值 [`DEFAULT_OAUTH_UI_TICKET_TTL_SECS`] = `60`）。
    pub async fn create_oauth_ui_ticket(
        &self,
        kind: &str,
        payload_json: &str,
        ttl_secs: u64,
    ) -> Result<String, CoreError> {
        let kind_trimmed = kind.trim();
        if kind_trimmed.is_empty() {
            return Err(CoreError::Validation(
                "oauth_ui_ticket kind must not be empty".to_owned(),
            ));
        }

        let mut raw_bytes = Zeroizing::new([0u8; TICKET_RANDOM_BYTES]);
        getrandom::getrandom(raw_bytes.as_mut()).map_err(|err| {
            CoreError::Crypto(format!("failed to generate oauth ui ticket entropy: {err}"))
        })?;
        let raw_ticket =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw_bytes.as_ref());
        let ticket_hash = sha256_hex(raw_ticket.as_bytes());

        let clamped_ttl =
            ttl_secs.clamp(MIN_OAUTH_UI_TICKET_TTL_SECS, MAX_OAUTH_UI_TICKET_TTL_SECS);
        let now = Utc::now();
        let created_at = format_utc_rfc3339(now);
        let expires_at =
            format_utc_rfc3339(now + Duration::seconds(i64::try_from(clamped_ttl).unwrap_or(60)));
        let kind_owned = kind_trimmed.to_owned();
        let payload_owned = payload_json.to_owned();

        self.write(move |conn| {
            conn.execute(
                "INSERT INTO oauth_ui_tickets
                     (ticket_hash, kind, payload_json, created_at, expires_at, consumed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
                params![
                    ticket_hash,
                    kind_owned,
                    payload_owned,
                    created_at,
                    expires_at
                ],
            )
            .map_err(|e| map_sql_err("create_oauth_ui_ticket", e))?;
            Ok(())
        })
        .await?;

        Ok(raw_ticket)
    }

    /// 校验并原子消费一次性 OAuth UI Ticket；消费成功后立即将库中 `payload_json` 擦除为 `{}`。
    pub async fn consume_oauth_ui_ticket(
        &self,
        raw_ticket: &str,
    ) -> Result<OauthUiTicketConsumeOutcome, CoreError> {
        if !is_valid_oauth_ui_ticket_format(raw_ticket) {
            return Ok(OauthUiTicketConsumeOutcome::InvalidFormat);
        }
        let ticket_hash = sha256_hex(raw_ticket.as_bytes());
        let now_str = format_utc_rfc3339(Utc::now());

        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("consume_oauth_ui_ticket tx", e))?;

            let existing: Option<(String, String, String, String, Option<String>)> = tx
                .query_row(
                    "SELECT kind, payload_json, created_at, expires_at, consumed_at
                     FROM oauth_ui_tickets
                     WHERE ticket_hash = ?1",
                    params![ticket_hash],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get(1)?,
                            row.get(2)?,
                            row.get(3)?,
                            row.get(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| map_sql_err("consume_oauth_ui_ticket select", e))?;

            let Some((kind, payload_json, created_at, expires_at, consumed_at)) = existing else {
                return Ok(OauthUiTicketConsumeOutcome::NotFound);
            };

            if consumed_at.is_some() || expires_at <= now_str {
                return Ok(OauthUiTicketConsumeOutcome::ExpiredOrUsed);
            }

            let updated = tx
                .execute(
                    "UPDATE oauth_ui_tickets
                     SET consumed_at = ?1, payload_json = '{}'
                     WHERE ticket_hash = ?2 AND consumed_at IS NULL AND expires_at > ?1",
                    params![now_str, ticket_hash],
                )
                .map_err(|e| map_sql_err("consume_oauth_ui_ticket update", e))?;

            tx.commit()
                .map_err(|e| map_sql_err("consume_oauth_ui_ticket commit", e))?;

            if updated == 1 {
                Ok(OauthUiTicketConsumeOutcome::Consumed {
                    kind,
                    payload_json,
                    created_at,
                })
            } else {
                Ok(OauthUiTicketConsumeOutcome::ExpiredOrUsed)
            }
        })
        .await
    }

    /// 清理已过期的 OAuth UI Ticket（仅删除 `expires_at <= now` 的行，保留未过期已消费占位行以维持 `410` 语义）。
    pub async fn cleanup_expired_oauth_ui_tickets(&self) -> Result<u64, CoreError> {
        let now_str = format_utc_rfc3339(Utc::now());
        self.write(move |conn| {
            let deleted = conn
                .execute(
                    "DELETE FROM oauth_ui_tickets WHERE expires_at <= ?1",
                    params![now_str],
                )
                .map_err(|e| map_sql_err("cleanup_expired_oauth_ui_tickets", e))?;
            Ok(u64::try_from(deleted).unwrap_or(0))
        })
        .await
    }
}

fn format_utc_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}
