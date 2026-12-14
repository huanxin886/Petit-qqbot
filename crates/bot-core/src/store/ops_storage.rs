//! 核心状态表异步 CRUD：富媒体对象、ile_info 缓存、插件隔离 KV、RBAC 与审计日志。

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde_json::Value;

use crate::error::CoreError;
use crate::store::models::{AuditLogEntry, KvRecord, MediaObjectRecord, NewAuditLog, RbacBinding};
use crate::store::{HostStore, map_sql_err};

impl HostStore {
    // ========================================================================
    // media_objects & media_file_info_cache
    // ========================================================================

    /// 插入新的富媒体元数据记录。
    pub async fn insert_media_object(&self, rec: MediaObjectRecord) -> Result<(), CoreError> {
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO media_objects
                 (media_id, plugin_id, sha256, filename, content_type, file_type, size_bytes, local_path, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    rec.media_id,
                    rec.plugin_id,
                    rec.sha256,
                    rec.filename,
                    rec.content_type,
                    i64::from(rec.file_type),
                    i64::try_from(rec.size_bytes).unwrap_or(i64::MAX),
                    rec.local_path,
                    rec.created_at,
                    rec.expires_at,
                ],
            )
            .map_err(|e| map_sql_err("insert_media_object", e))?;
            Ok(())
        })
        .await
    }

    /// 在同一 `plugin_id` 命名空间内按 `sha256` 查找未过期的已上传媒体（去重复用）。
    pub async fn find_media_by_plugin_sha256(
        &self,
        plugin_id: &str,
        sha256: &str,
        file_type: u8,
        now_unix: i64,
    ) -> Result<Option<MediaObjectRecord>, CoreError> {
        let plugin_id = plugin_id.to_owned();
        let sha256 = sha256.to_owned();
        self.read(move |conn| {
            conn.query_row(
                "SELECT media_id, plugin_id, sha256, filename, content_type, file_type, size_bytes, local_path, created_at, expires_at
                 FROM media_objects
                 WHERE plugin_id = ?1 AND sha256 = ?2 AND file_type = ?3
                   AND (expires_at IS NULL OR expires_at > ?4)
                 ORDER BY created_at DESC
                 LIMIT 1",
                params![plugin_id, sha256, i64::from(file_type), now_unix],
                map_media_row,
            )
            .optional()
            .map_err(|e| map_sql_err("find_media_by_plugin_sha256", e))
        })
        .await
    }

    /// 按 `media_id` 读取富媒体元数据。
    pub async fn get_media_object(
        &self,
        media_id: &str,
    ) -> Result<Option<MediaObjectRecord>, CoreError> {
        let media_id = media_id.to_owned();
        self.read(move |conn| {
            conn.query_row(
                "SELECT media_id, plugin_id, sha256, filename, content_type, file_type, size_bytes, local_path, created_at, expires_at
                 FROM media_objects WHERE media_id = ?1",
                [media_id],
                map_media_row,
            )
            .optional()
            .map_err(|e| map_sql_err("get_media_object", e))
        })
        .await
    }

    /// 列出已过期且待清理的富媒体记录。
    pub async fn list_expired_media_objects(
        &self,
        now_unix: i64,
        limit: u32,
    ) -> Result<Vec<MediaObjectRecord>, CoreError> {
        let limit_i64 = i64::from(limit.clamp(1, 500));
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT media_id, plugin_id, sha256, filename, content_type, file_type, size_bytes, local_path, created_at, expires_at
                     FROM media_objects
                     WHERE expires_at IS NOT NULL AND expires_at <= ?1
                     LIMIT ?2",
                )
                .map_err(|e| map_sql_err("list_expired_media prepare", e))?;
            let rows = stmt
                .query_map(params![now_unix, limit_i64], map_media_row)
                .map_err(|e| map_sql_err("list_expired_media query", e))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| map_sql_err("list_expired_media row", e))?);
            }
            Ok(out)
        })
        .await
    }

    /// 删除指定 `media_id` 记录，并返回是否已无其他记录引用同一 `local_path`（便于安全删文件）。
    pub async fn delete_media_object_check_orphan(
        &self,
        media_id: &str,
        local_path: &str,
    ) -> Result<bool, CoreError> {
        let media_id = media_id.to_owned();
        let local_path = local_path.to_owned();
        self.write(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| map_sql_err("delete_media tx", e))?;
            tx.execute("DELETE FROM media_objects WHERE media_id = ?1", [&media_id])
                .map_err(|e| map_sql_err("delete_media delete", e))?;
            let remaining: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM media_objects WHERE local_path = ?1",
                    [&local_path],
                    |row| row.get(0),
                )
                .map_err(|e| map_sql_err("delete_media count", e))?;
            tx.commit()
                .map_err(|e| map_sql_err("delete_media commit", e))?;
            Ok(remaining == 0)
        })
        .await
    }

    /// 查询未过期的 QQ `file_info` 缓存。
    pub async fn get_cached_file_info(
        &self,
        bot_id: &str,
        target_key: &str,
        sha256: &str,
        file_type: u8,
        now_unix: i64,
    ) -> Result<Option<String>, CoreError> {
        let bot_id = bot_id.to_owned();
        let target_key = target_key.to_owned();
        let sha256 = sha256.to_owned();
        self.read(move |conn| {
            conn.query_row(
                "SELECT file_info FROM media_file_info_cache
                 WHERE bot_id = ?1 AND target_key = ?2 AND sha256 = ?3 AND file_type = ?4
                   AND expires_at > ?5",
                params![bot_id, target_key, sha256, i64::from(file_type), now_unix],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| map_sql_err("get_cached_file_info", e))
        })
        .await
    }

    /// 写入或更新 QQ `file_info` 缓存。
    pub async fn upsert_cached_file_info(
        &self,
        bot_id: &str,
        target_key: &str,
        sha256: &str,
        file_type: u8,
        file_info: &str,
        expires_at: i64,
    ) -> Result<(), CoreError> {
        let bot_id = bot_id.to_owned();
        let target_key = target_key.to_owned();
        let sha256 = sha256.to_owned();
        let file_info = file_info.to_owned();
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO media_file_info_cache (bot_id, target_key, sha256, file_type, file_info, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(bot_id, target_key, sha256, file_type)
                 DO UPDATE SET file_info = excluded.file_info, expires_at = excluded.expires_at",
                params![bot_id, target_key, sha256, i64::from(file_type), file_info, expires_at],
            )
            .map_err(|e| map_sql_err("upsert_cached_file_info", e))?;
            Ok(())
        })
        .await
    }

    /// 清理已过期的 `media_file_info_cache` 项。
    pub async fn cleanup_expired_file_info(&self, now_unix: i64) -> Result<usize, CoreError> {
        self.write(move |conn| {
            conn.execute(
                "DELETE FROM media_file_info_cache WHERE expires_at <= ?1",
                [now_unix],
            )
            .map_err(|e| map_sql_err("cleanup_expired_file_info", e))
        })
        .await
    }

    // ========================================================================
    // plugin_kv（按 plugin_id 严格分区）
    // ========================================================================

    /// 读取指定插件分区下的 KV 键（已过期项视为不存在）。
    pub async fn kv_get(
        &self,
        plugin_id: &str,
        key: &str,
        now_unix: i64,
    ) -> Result<Option<KvRecord>, CoreError> {
        let plugin_id = plugin_id.to_owned();
        let key = key.to_owned();
        self.read(move |conn| {
            let row: Option<(String, i64, Option<i64>)> = conn
                .query_row(
                    "SELECT value_json, updated_at, expires_at FROM plugin_kv
                     WHERE plugin_id = ?1 AND key = ?2
                       AND (expires_at IS NULL OR expires_at > ?3)",
                    params![plugin_id, key, now_unix],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| map_sql_err("kv_get", e))?;

            match row {
                None => Ok(None),
                Some((raw, updated_at, expires_at)) => {
                    let value: Value = serde_json::from_str(&raw).map_err(|err| {
                        CoreError::Store(format!("corrupt plugin_kv JSON for `{key}`: {err}"))
                    })?;
                    Ok(Some(KvRecord {
                        key,
                        value,
                        updated_at,
                        expires_at,
                    }))
                }
            }
        })
        .await
    }

    /// 写入指定插件分区下的 KV 键（支持可选过期时间）。
    pub async fn kv_set(
        &self,
        plugin_id: &str,
        key: &str,
        value: &Value,
        updated_at: i64,
        expires_at: Option<i64>,
    ) -> Result<(), CoreError> {
        let plugin_id = plugin_id.to_owned();
        let key = key.to_owned();
        let value_json = serde_json::to_string(value)
            .map_err(|err| CoreError::Validation(format!("failed to serialize kv value: {err}")))?;
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO plugin_kv (plugin_id, key, value_json, updated_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(plugin_id, key)
                 DO UPDATE SET value_json = excluded.value_json,
                               updated_at = excluded.updated_at,
                               expires_at = excluded.expires_at",
                params![plugin_id, key, value_json, updated_at, expires_at],
            )
            .map_err(|e| map_sql_err("kv_set", e))?;
            Ok(())
        })
        .await
    }

    /// 删除指定插件分区下的 KV 键。
    pub async fn kv_delete(&self, plugin_id: &str, key: &str) -> Result<bool, CoreError> {
        let plugin_id = plugin_id.to_owned();
        let key = key.to_owned();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "DELETE FROM plugin_kv WHERE plugin_id = ?1 AND key = ?2",
                    params![plugin_id, key],
                )
                .map_err(|e| map_sql_err("kv_delete", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 按前缀与游标分页列举指定插件分区下的未过期 KV 记录。
    pub async fn kv_list(
        &self,
        plugin_id: &str,
        prefix: Option<&str>,
        cursor: Option<&str>,
        limit: u32,
        now_unix: i64,
    ) -> Result<(Vec<KvRecord>, Option<String>), CoreError> {
        let plugin_id = plugin_id.to_owned();
        let prefix = prefix.unwrap_or_default().to_owned();
        let cursor = cursor.map(ToOwned::to_owned);
        let page_size = usize::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let fetch_limit = i64::try_from(page_size + 1).unwrap_or(51);

        self.read(move |conn| {
            // 使用 ESCAPE '\' 转义 LIKE 通配符，防止插件前缀含 `%` / `_` 造成越界匹配。
            let escaped_prefix = escape_like_prefix(&prefix);
            let like_pattern = format!("{escaped_prefix}%");

            let mut stmt = conn
                .prepare(
                    "SELECT key, value_json, updated_at, expires_at FROM plugin_kv
                     WHERE plugin_id = ?1
                       AND key LIKE ?2 ESCAPE '\\'
                       AND (?3 IS NULL OR key > ?3)
                       AND (expires_at IS NULL OR expires_at > ?4)
                     ORDER BY key ASC
                     LIMIT ?5",
                )
                .map_err(|e| map_sql_err("kv_list prepare", e))?;

            let rows = stmt
                .query_map(
                    params![plugin_id, like_pattern, cursor, now_unix, fetch_limit],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Option<i64>>(3)?,
                        ))
                    },
                )
                .map_err(|e| map_sql_err("kv_list query", e))?;

            let mut out = Vec::with_capacity(page_size);
            let mut has_more = false;
            for r in rows {
                let (key, raw, updated_at, expires_at) =
                    r.map_err(|e| map_sql_err("kv_list row", e))?;
                if out.len() == page_size {
                    has_more = true;
                    break;
                }
                let value: Value = serde_json::from_str(&raw).map_err(|err| {
                    CoreError::Store(format!("corrupt plugin_kv JSON for `{key}`: {err}"))
                })?;
                out.push(KvRecord {
                    key,
                    value,
                    updated_at,
                    expires_at,
                });
            }

            let next_cursor = if has_more {
                out.last().map(|e| e.key.clone())
            } else {
                None
            };
            Ok((out, next_cursor))
        })
        .await
    }

    // ========================================================================
    // rbac_bindings
    // ========================================================================

    /// 授予 `(bot_id, openid)` 指定 RBAC 角色（幂等更新 `granted_by` / `granted_at`）。
    ///
    /// 安全红线：严禁通过数据库动态授予 `super_admin`（仅允许 `bot.toml` 静态声明）。
    pub async fn rbac_grant(&self, binding: RbacBinding) -> Result<(), CoreError> {
        if bot_rpc_schema::PermissionLevel::from_str_loose(&binding.role)
            == Some(bot_rpc_schema::PermissionLevel::SuperAdmin)
        {
            return Err(CoreError::Validation(
                "super_admin cannot be granted dynamically via database; configure statically in bot.toml"
                    .to_owned(),
            ));
        }
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO rbac_bindings (bot_id, openid, role, granted_by, granted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(bot_id, openid, role)
                 DO UPDATE SET granted_by = excluded.granted_by, granted_at = excluded.granted_at",
                params![
                    binding.bot_id,
                    binding.openid,
                    binding.role,
                    binding.granted_by,
                    binding.granted_at
                ],
            )
            .map_err(|e| map_sql_err("rbac_grant", e))?;
            Ok(())
        })
        .await
    }

    /// 撤销 `(bot_id, openid)` 的指定角色。
    pub async fn rbac_revoke(
        &self,
        bot_id: &str,
        openid: &str,
        role: &str,
    ) -> Result<bool, CoreError> {
        let bot_id = bot_id.to_owned();
        let openid = openid.to_owned();
        let role = role.to_owned();
        self.write(move |conn| {
            let affected = conn
                .execute(
                    "DELETE FROM rbac_bindings WHERE bot_id = ?1 AND openid = ?2 AND role = ?3",
                    params![bot_id, openid, role],
                )
                .map_err(|e| map_sql_err("rbac_revoke", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 查询 `(bot_id, openid)` 拥有的全部角色名。
    pub async fn rbac_list_roles(
        &self,
        bot_id: &str,
        openid: &str,
    ) -> Result<Vec<String>, CoreError> {
        let bot_id = bot_id.to_owned();
        let openid = openid.to_owned();
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT role FROM rbac_bindings WHERE bot_id = ?1 AND openid = ?2 ORDER BY role ASC",
                )
                .map_err(|e| map_sql_err("rbac_list_roles prepare", e))?;
            let rows = stmt
                .query_map(params![bot_id, openid], |row| row.get::<_, String>(0))
                .map_err(|e| map_sql_err("rbac_list_roles query", e))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| map_sql_err("rbac_list_roles row", e))?);
            }
            Ok(out)
        })
        .await
    }

    // ========================================================================
    // audit_logs
    // ========================================================================

    /// 写入一条不可变审计日志，返回自增 ID。
    pub async fn insert_audit_log(&self, entry: NewAuditLog) -> Result<i64, CoreError> {
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO audit_logs (ts, actor_kind, actor_id, bot_id, action, target, result, detail_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    entry.ts,
                    entry.actor_kind,
                    entry.actor_id,
                    entry.bot_id,
                    entry.action,
                    entry.target,
                    entry.result,
                    entry.detail_json,
                ],
            )
            .map_err(|e| map_sql_err("insert_audit_log", e))?;
            Ok(conn.last_insert_rowid())
        })
        .await
    }

    /// 按时间倒序列举最近的审计日志。
    pub async fn list_audit_logs(&self, limit: u32) -> Result<Vec<AuditLogEntry>, CoreError> {
        let limit_i64 = i64::from(limit.clamp(1, 500));
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, ts, actor_kind, actor_id, bot_id, action, target, result, detail_json
                     FROM audit_logs
                     ORDER BY id DESC
                     LIMIT ?1",
                )
                .map_err(|e| map_sql_err("list_audit_logs prepare", e))?;
            let rows = stmt
                .query_map([limit_i64], |r| {
                    Ok(AuditLogEntry {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        actor_kind: r.get(2)?,
                        actor_id: r.get(3)?,
                        bot_id: r.get(4)?,
                        action: r.get(5)?,
                        target: r.get(6)?,
                        result: r.get(7)?,
                        detail_json: r.get(8)?,
                    })
                })
                .map_err(|e| map_sql_err("list_audit_logs query", e))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| map_sql_err("list_audit_logs row", e))?);
            }
            Ok(out)
        })
        .await
    }
}

fn map_media_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MediaObjectRecord> {
    let ft_i64: i64 = row.get(5)?;
    let size_i64: i64 = row.get(6)?;
    Ok(MediaObjectRecord {
        media_id: row.get(0)?,
        plugin_id: row.get(1)?,
        sha256: row.get(2)?,
        filename: row.get(3)?,
        content_type: row.get(4)?,
        file_type: u8::try_from(ft_i64).unwrap_or(1),
        size_bytes: u64::try_from(size_i64).unwrap_or(0),
        local_path: row.get(7)?,
        created_at: row.get(8)?,
        expires_at: row.get(9)?,
    })
}

fn escape_like_prefix(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}
