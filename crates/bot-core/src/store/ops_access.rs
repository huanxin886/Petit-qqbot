//! 四级动态 RBAC 权限存储与三维度指令访问控制规则持久化（`MIGRATION_V6`）。

use bot_rpc_schema::PermissionLevel;
use chrono::{SecondsFormat, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::config::{
    AccessScope, DisableActionMode, is_protected_admin_command, normalize_command_name,
};
use crate::error::CoreError;
use crate::store::models::RbacBinding;
use crate::store::{HostStore, map_sql_err};

/// `access_policy_rules` 持久化行记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPolicyRuleRecord {
    pub bot_id: String,
    pub scope_type: AccessScope,
    pub scope_id: String,
    pub command: String,
    pub mode: DisableActionMode,
    pub reason: Option<String>,
    pub updated_by: String,
    pub updated_at: String,
}

impl HostStore {
    // ========================================================================
    // 四级动态 RBAC（复用既有 `rbac_bindings` 表，每用户仅保留一条清晰动态等级）
    // ========================================================================

    /// 原子设置 `(bot_id, openid)` 的动态权限等级。
    ///
    /// 安全约束：
    /// - 严禁通过 DB 授予 [`PermissionLevel::SuperAdmin`]（超管仅限 `bot.toml` 静态声明）。
    /// - `User` 在事务内清空全部动态绑定；`Trusted` / `Admin` 原子替换写入 `"trusted"` / `"admin"`。
    pub async fn rbac_set_user_level(
        &self,
        bot_id: &str,
        openid: &str,
        level: PermissionLevel,
        granted_by: &str,
    ) -> Result<(), CoreError> {
        if level == PermissionLevel::SuperAdmin {
            return Err(CoreError::Validation(
                "super_admin cannot be granted dynamically via database; configure statically in bot.toml"
                    .to_owned(),
            ));
        }
        let bot_id = bot_id.trim();
        let openid = openid.trim();
        if bot_id.is_empty() || openid.is_empty() {
            return Err(CoreError::Validation(
                "bot_id and openid must not be empty".to_owned(),
            ));
        }
        let granted_by = if granted_by.trim().is_empty() {
            "system".to_owned()
        } else {
            granted_by.trim().to_owned()
        };
        let bot_owned = bot_id.to_owned();
        let openid_owned = openid.to_owned();
        let now_unix = Utc::now().timestamp();

        self.write(move |conn| {
            let tx = conn
                .transaction()
                .map_err(|e| map_sql_err("rbac_set_user_level begin tx", e))?;
            tx.execute(
                "DELETE FROM rbac_bindings WHERE bot_id = ?1 AND openid = ?2",
                params![bot_owned, openid_owned],
            )
            .map_err(|e| map_sql_err("rbac_set_user_level delete", e))?;

            if level != PermissionLevel::User {
                tx.execute(
                    "INSERT INTO rbac_bindings (bot_id, openid, role, granted_by, granted_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        bot_owned,
                        openid_owned,
                        level.as_str(),
                        granted_by,
                        now_unix
                    ],
                )
                .map_err(|e| map_sql_err("rbac_set_user_level insert", e))?;
            }

            tx.commit()
                .map_err(|e| map_sql_err("rbac_set_user_level commit", e))?;
            Ok(())
        })
        .await
    }

    /// 读取 `(bot_id, openid)` 在数据库中的最高动态权限等级。
    ///
    /// 纵深防御：`PermissionLevel::SuperAdmin` 唯一合法来源只能是 `bot.toml` 静态声明；
    /// 若数据库历史脏数据存在 `"super_admin"` 行，最高钳制为 `Admin` 并记录告警日志。
    pub async fn rbac_get_dynamic_level(
        &self,
        bot_id: &str,
        openid: &str,
    ) -> Result<PermissionLevel, CoreError> {
        let bot_id = bot_id.trim();
        let openid = openid.trim();
        if bot_id.is_empty() || openid.is_empty() {
            return Ok(PermissionLevel::User);
        }
        let bot_owned = bot_id.to_owned();
        let openid_owned = openid.to_owned();

        self.read(move |conn| {
            let mut stmt = conn
                .prepare("SELECT role FROM rbac_bindings WHERE bot_id = ?1 AND openid = ?2")
                .map_err(|e| map_sql_err("rbac_get_dynamic_level prepare", e))?;
            let rows = stmt
                .query_map(params![bot_owned, openid_owned], |r| r.get::<_, String>(0))
                .map_err(|e| map_sql_err("rbac_get_dynamic_level query", e))?;

            let mut best = PermissionLevel::User;
            for r in rows {
                let role = r.map_err(|e| map_sql_err("rbac_get_dynamic_level row", e))?;
                let parsed = match role.trim().to_ascii_lowercase().as_str() {
                    "super_admin" | "superadmin" | "super-admin" => {
                        tracing::warn!(
                            bot_id = %bot_owned,
                            openid = %openid_owned,
                            "clamped legacy dynamic super_admin row in rbac_bindings to Admin; super_admin must be declared statically in bot.toml"
                        );
                        PermissionLevel::Admin
                    }
                    "admin" => PermissionLevel::Admin,
                    "trusted" => PermissionLevel::Trusted,
                    _ => PermissionLevel::User,
                };
                if parsed > best {
                    best = parsed;
                }
            }
            Ok(best)
        })
        .await
    }

    /// 列举指定 `bot_id` 下的全部动态 RBAC 绑定记录。
    pub async fn rbac_list_all_bindings(
        &self,
        bot_id: &str,
    ) -> Result<Vec<RbacBinding>, CoreError> {
        let bot_id = bot_id.trim().to_owned();
        if bot_id.is_empty() {
            return Ok(Vec::new());
        }
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT bot_id, openid, role, granted_by, granted_at
                     FROM rbac_bindings
                     WHERE bot_id = ?1
                     ORDER BY granted_at DESC, openid ASC, role ASC",
                )
                .map_err(|e| map_sql_err("rbac_list_all_bindings prepare", e))?;
            let rows = stmt
                .query_map([bot_id], |r| {
                    Ok(RbacBinding {
                        bot_id: r.get(0)?,
                        openid: r.get(1)?,
                        role: r.get(2)?,
                        granted_by: r.get(3)?,
                        granted_at: r.get(4)?,
                    })
                })
                .map_err(|e| map_sql_err("rbac_list_all_bindings query", e))?;

            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| map_sql_err("rbac_list_all_bindings row", e))?);
            }
            Ok(out)
        })
        .await
    }

    // ========================================================================
    // 三维度指令访问控制动态规则（`access_policy_rules`）
    // ========================================================================

    /// 幂等新增或更新一条动态访问控制规则。
    pub async fn upsert_access_rule(
        &self,
        mut rule: AccessPolicyRuleRecord,
    ) -> Result<AccessPolicyRuleRecord, CoreError> {
        rule.bot_id = rule.bot_id.trim().to_owned();
        if rule.bot_id.is_empty() {
            return Err(CoreError::Validation("bot_id must not be empty".to_owned()));
        }
        let norm_cmd = normalize_command_name(&rule.command);
        if norm_cmd.is_empty() || norm_cmd.chars().any(char::is_whitespace) {
            return Err(CoreError::Validation(format!(
                "invalid rule command `{}`",
                rule.command
            )));
        }
        rule.command = norm_cmd;
        match rule.scope_type {
            AccessScope::Global => {
                rule.scope_id.clear();
                if rule.mode != DisableActionMode::Allow
                    && is_protected_admin_command(&rule.command)
                {
                    return Err(CoreError::Validation(format!(
                        "cannot globally disable protected command `{}`",
                        rule.command
                    )));
                }
            }
            AccessScope::Group | AccessScope::User => {
                rule.scope_id = rule.scope_id.trim().to_owned();
                if rule.scope_id.is_empty() {
                    return Err(CoreError::Validation(format!(
                        "scope `{}` requires non-empty scope_id",
                        rule.scope_type.as_str()
                    )));
                }
            }
        }
        rule.reason = rule
            .reason
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty());
        if rule.updated_by.trim().is_empty() {
            rule.updated_by = "system".to_owned();
        } else {
            rule.updated_by = rule.updated_by.trim().to_owned();
        }
        if rule.updated_at.trim().is_empty() {
            rule.updated_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        }

        let stored = rule.clone();
        self.write(move |conn| {
            conn.execute(
                "INSERT INTO access_policy_rules
                     (bot_id, scope_type, scope_id, command, mode, reason, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(bot_id, scope_type, scope_id, command)
                 DO UPDATE SET mode = excluded.mode,
                               reason = excluded.reason,
                               updated_by = excluded.updated_by,
                               updated_at = excluded.updated_at",
                params![
                    rule.bot_id,
                    rule.scope_type.as_str(),
                    rule.scope_id,
                    rule.command,
                    rule.mode.as_str(),
                    rule.reason,
                    rule.updated_by,
                    rule.updated_at
                ],
            )
            .map_err(|e| map_sql_err("upsert_access_rule", e))?;
            Ok(())
        })
        .await?;

        Ok(stored)
    }

    /// 删除指定主键的动态访问控制规则，返回是否实际删除了记录。
    pub async fn delete_access_rule(
        &self,
        bot_id: &str,
        scope_type: AccessScope,
        scope_id: &str,
        command: &str,
    ) -> Result<bool, CoreError> {
        let bot_owned = bot_id.trim().to_owned();
        let scope_owned = if scope_type == AccessScope::Global {
            String::new()
        } else {
            scope_id.trim().to_owned()
        };
        let cmd_owned = normalize_command_name(command);
        if bot_owned.is_empty() || cmd_owned.is_empty() {
            return Ok(false);
        }

        self.write(move |conn| {
            let affected = conn
                .execute(
                    "DELETE FROM access_policy_rules
                     WHERE bot_id = ?1 AND scope_type = ?2 AND scope_id = ?3 AND command = ?4",
                    params![bot_owned, scope_type.as_str(), scope_owned, cmd_owned],
                )
                .map_err(|e| map_sql_err("delete_access_rule", e))?;
            Ok(affected > 0)
        })
        .await
    }

    /// 列举指定 `bot_id` 下的全部动态访问控制规则。
    pub async fn list_access_rules(
        &self,
        bot_id: &str,
    ) -> Result<Vec<AccessPolicyRuleRecord>, CoreError> {
        let bot_owned = bot_id.trim().to_owned();
        if bot_owned.is_empty() {
            return Ok(Vec::new());
        }
        self.read(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT bot_id, scope_type, scope_id, command, mode, reason, updated_by, updated_at
                     FROM access_policy_rules
                     WHERE bot_id = ?1
                     ORDER BY scope_type ASC, scope_id ASC, command ASC",
                )
                .map_err(|e| map_sql_err("list_access_rules prepare", e))?;
            let rows = stmt
                .query_map([bot_owned], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                })
                .map_err(|e| map_sql_err("list_access_rules query", e))?;

            let mut out = Vec::new();
            for r in rows {
                let (bot_id, scope_raw, scope_id, command, mode_raw, reason, updated_by, updated_at) =
                    r.map_err(|e| map_sql_err("list_access_rules row", e))?;
                let Some(scope_type) = AccessScope::from_str_loose(&scope_raw) else {
                    continue;
                };
                let mode = DisableActionMode::from_str_loose(&mode_raw).unwrap_or_default();
                out.push(AccessPolicyRuleRecord {
                    bot_id,
                    scope_type,
                    scope_id,
                    command,
                    mode,
                    reason,
                    updated_by,
                    updated_at,
                });
            }
            Ok(out)
        })
        .await
    }
}
