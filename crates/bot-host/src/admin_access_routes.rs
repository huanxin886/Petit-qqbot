//! 受 `AccessPolicy::protected("admin")` 保护的四级 RBAC、访问控制规则与指令按日统计 Admin HTTP 路由。

use bot_core::{
    AccessPolicyRuleRecord, AccessScope, DisableActionMode, NewAuditLog, beijing_today_str,
    is_protected_admin_command,
};
use bot_rpc_schema::PermissionLevel;
use chrono::{SecondsFormat, Utc};
use kastron::{
    AccessPolicy, ApiOk, KastronAppBuilder, KastronError, KastronQuery, KastronResult, RawRequest,
    RouteSpec, State,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::access_policy::canonicalize_command;
use crate::builtin_stats::validate_date_range;
use crate::state::HostState;

/// 挂载四级 RBAC 角色管理、三维度访问控制规则与指令统计受保护 Admin 路由。
pub fn mount_admin_access_routes(
    builder: KastronAppBuilder<HostState>,
) -> KastronAppBuilder<HostState> {
    let admin = AccessPolicy::protected("admin");
    builder
        .route(
            RouteSpec::get("admin.rbac.roles.list", "/admin/rbac/roles", admin.clone()),
            get_rbac_roles,
        )
        .route(
            RouteSpec::put("admin.rbac.roles.set", "/admin/rbac/roles", admin.clone()),
            put_rbac_role,
        )
        .route(
            RouteSpec::delete(
                "admin.rbac.roles.delete",
                "/admin/rbac/roles",
                admin.clone(),
            ),
            delete_rbac_role,
        )
        .route(
            RouteSpec::get(
                "admin.access.rules.list",
                "/admin/access/rules",
                admin.clone(),
            ),
            get_access_rules,
        )
        .route(
            RouteSpec::put(
                "admin.access.rules.upsert",
                "/admin/access/rules",
                admin.clone(),
            ),
            put_access_rule,
        )
        .route(
            RouteSpec::delete(
                "admin.access.rules.delete",
                "/admin/access/rules",
                admin.clone(),
            ),
            delete_access_rule,
        )
        .route(
            RouteSpec::get("admin.stats.commands", "/admin/stats/commands", admin),
            get_command_stats,
        )
}

#[derive(Debug, Default, Deserialize)]
struct BotIdQuery {
    #[serde(default)]
    bot_id: Option<String>,
}

async fn get_rbac_roles(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<BotIdQuery>,
) -> KastronResult<ApiOk<Value>> {
    let bot_id = require_bot_id(&state, q.bot_id.as_deref())?;
    let bindings = state
        .store
        .rbac_list_all_bindings(&bot_id)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;

    let super_admins: Vec<&str> = state
        .config
        .rbac
        .super_admins
        .iter()
        .filter(|a| a.bot_id == bot_id)
        .map(|a| a.openid.as_str())
        .collect();
    let admins: Vec<&str> = state
        .config
        .rbac
        .admins
        .iter()
        .filter(|a| a.bot_id == bot_id)
        .map(|a| a.openid.as_str())
        .collect();
    let trusted_users: Vec<&str> = state
        .config
        .rbac
        .trusted_users
        .iter()
        .filter(|a| a.bot_id == bot_id)
        .map(|a| a.openid.as_str())
        .collect();

    Ok(ApiOk::new(json!({
        "bot_id": bot_id,
        "static_roles": {
            "super_admins": super_admins,
            "admins": admins,
            "trusted_users": trusted_users,
        },
        "dynamic_bindings": bindings,
    })))
}

#[derive(Debug, Deserialize)]
struct PutRbacRoleBody {
    bot_id: String,
    openid: String,
    level: String,
}

async fn put_rbac_role(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body: PutRbacRoleBody = read_json_body(req, 16 * 1024).await?;
    let bot_id = body.bot_id.trim();
    let openid = body.openid.trim();
    if bot_id.is_empty() || openid.is_empty() {
        return Err(KastronError::bad_request(
            "bot_id and openid must not be empty",
        ));
    }
    let Some(level) = PermissionLevel::from_str_loose(&body.level) else {
        return Err(KastronError::bad_request(format!(
            "invalid permission level `{}`: expected user|trusted|admin",
            body.level
        )));
    };
    if level == PermissionLevel::SuperAdmin {
        return Err(KastronError::bad_request(
            "super_admin cannot be granted via dynamic API; configure statically in bot.toml",
        ));
    }
    if state.config.rbac.is_super_admin(bot_id, openid) {
        return Err(KastronError::bad_request(
            "cannot modify static super_admin via dynamic RBAC API",
        ));
    }

    state
        .store
        .rbac_set_user_level(bot_id, openid, level, "admin_api")
        .await
        .map_err(|e| KastronError::bad_request(e.to_string()))?;

    record_audit(
        &state,
        bot_id,
        "admin.rbac.set_level",
        &format!("{bot_id}:{openid}"),
        "ok",
        json!({ "level": level.as_str() }),
    )
    .await;

    Ok(ApiOk::new(json!({
        "updated": true,
        "bot_id": bot_id,
        "openid": openid,
        "level": level.as_str(),
    })))
}

#[derive(Debug, Default, Deserialize)]
struct DeleteRbacRoleParams {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    openid: Option<String>,
}

async fn delete_rbac_role(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<DeleteRbacRoleParams>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body_opt = read_optional_json_body::<DeleteRbacRoleParams>(req, 16 * 1024).await?;
    let bot_id = body_opt
        .as_ref()
        .and_then(|b| b.bot_id.as_deref())
        .or(q.bot_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KastronError::bad_request("missing `bot_id`"))?;
    let openid = body_opt
        .as_ref()
        .and_then(|b| b.openid.as_deref())
        .or(q.openid.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KastronError::bad_request("missing `openid`"))?;

    if state.config.rbac.is_super_admin(bot_id, openid) {
        return Err(KastronError::bad_request(
            "cannot revoke static super_admin via dynamic RBAC API",
        ));
    }

    state
        .store
        .rbac_set_user_level(bot_id, openid, PermissionLevel::User, "admin_api")
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;

    record_audit(
        &state,
        bot_id,
        "admin.rbac.delete_level",
        &format!("{bot_id}:{openid}"),
        "ok",
        json!({ "level": "user" }),
    )
    .await;

    Ok(ApiOk::new(json!({
        "revoked": true,
        "bot_id": bot_id,
        "openid": openid,
        "level": "user",
    })))
}

async fn get_access_rules(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<BotIdQuery>,
) -> KastronResult<ApiOk<Value>> {
    let bot_id = require_bot_id(&state, q.bot_id.as_deref())?;
    let dynamic_rules = state
        .store
        .list_access_rules(&bot_id)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    Ok(ApiOk::new(json!({
        "bot_id": bot_id,
        "static_config": &state.config.access_control,
        "dynamic_rules": dynamic_rules,
    })))
}

#[derive(Debug, Deserialize)]
struct PutAccessRuleBody {
    bot_id: String,
    scope: String,
    #[serde(default)]
    target: String,
    command: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

async fn put_access_rule(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body: PutAccessRuleBody = read_json_body(req, 16 * 1024).await?;
    let bot_id = body.bot_id.trim();
    if bot_id.is_empty() {
        return Err(KastronError::bad_request("bot_id must not be empty"));
    }
    let Some(scope) = AccessScope::from_str_loose(&body.scope) else {
        return Err(KastronError::bad_request(format!(
            "invalid scope `{}`: expected global|group|user",
            body.scope
        )));
    };
    let mode = match body
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => DisableActionMode::Ignore,
        Some(raw) => DisableActionMode::from_str_loose(raw).ok_or_else(|| {
            KastronError::bad_request(format!("invalid mode `{raw}`: expected ignore|deny|allow"))
        })?,
    };
    let canonical_cmd = canonicalize_command(&state, bot_id, &body.command);
    if canonical_cmd.is_empty() {
        return Err(KastronError::bad_request("command must not be empty"));
    }
    if scope == AccessScope::Global
        && mode != DisableActionMode::Allow
        && is_protected_admin_command(&canonical_cmd)
    {
        return Err(KastronError::bad_request(format!(
            "cannot globally disable protected command `{canonical_cmd}`"
        )));
    }
    if scope == AccessScope::User && state.config.rbac.is_super_admin(bot_id, body.target.trim()) {
        return Err(KastronError::bad_request(
            "cannot apply user-level disable rule to static super_admin",
        ));
    }

    let rule = AccessPolicyRuleRecord {
        bot_id: bot_id.to_owned(),
        scope_type: scope,
        scope_id: if scope == AccessScope::Global {
            String::new()
        } else {
            body.target.trim().to_owned()
        },
        command: canonical_cmd,
        mode,
        reason: body.reason,
        updated_by: "admin_api".to_owned(),
        updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    let saved = state
        .store
        .upsert_access_rule(rule)
        .await
        .map_err(|e| KastronError::bad_request(e.to_string()))?;

    record_audit(
        &state,
        bot_id,
        "admin.access.upsert",
        &format!(
            "{}:{}:{}",
            saved.scope_type.as_str(),
            saved.scope_id,
            saved.command
        ),
        "ok",
        json!({ "mode": saved.mode.as_str() }),
    )
    .await;

    Ok(ApiOk::new(json!({ "saved": true, "rule": saved })))
}

#[derive(Debug, Default, Deserialize)]
struct DeleteAccessRuleParams {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    command: Option<String>,
}

async fn delete_access_rule(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<DeleteAccessRuleParams>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body_opt = read_optional_json_body::<DeleteAccessRuleParams>(req, 16 * 1024).await?;
    let bot_id = body_opt
        .as_ref()
        .and_then(|b| b.bot_id.as_deref())
        .or(q.bot_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KastronError::bad_request("missing `bot_id`"))?;
    let scope_raw = body_opt
        .as_ref()
        .and_then(|b| b.scope.as_deref())
        .or(q.scope.as_deref())
        .ok_or_else(|| KastronError::bad_request("missing `scope`"))?;
    let Some(scope) = AccessScope::from_str_loose(scope_raw) else {
        return Err(KastronError::bad_request(format!(
            "invalid scope `{scope_raw}`: expected global|group|user"
        )));
    };
    let target = body_opt
        .as_ref()
        .and_then(|b| b.target.as_deref())
        .or(q.target.as_deref())
        .unwrap_or("")
        .trim();
    let cmd_raw = body_opt
        .as_ref()
        .and_then(|b| b.command.as_deref())
        .or(q.command.as_deref())
        .ok_or_else(|| KastronError::bad_request("missing `command`"))?;
    let canonical_cmd = canonicalize_command(&state, bot_id, cmd_raw);

    let deleted = state
        .store
        .delete_access_rule(bot_id, scope, target, &canonical_cmd)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;

    record_audit(
        &state,
        bot_id,
        "admin.access.delete",
        &format!("{}:{target}:{canonical_cmd}", scope.as_str()),
        if deleted { "ok" } else { "noop" },
        json!({}),
    )
    .await;

    Ok(ApiOk::new(json!({
        "deleted": deleted,
        "bot_id": bot_id,
        "scope": scope.as_str(),
        "target": if scope == AccessScope::Global { "" } else { target },
        "command": canonical_cmd,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct CommandStatsQuery {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    start: Option<String>,
    #[serde(default)]
    end: Option<String>,
    #[serde(default)]
    command: Option<String>,
}

async fn get_command_stats(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<CommandStatsQuery>,
) -> KastronResult<ApiOk<Value>> {
    let bot_id = require_bot_id(&state, q.bot_id.as_deref())?;
    let today = beijing_today_str();
    let start_raw = q
        .start
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&today);
    let end_raw = q
        .end
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(start_raw);
    let (start_date, end_date) =
        validate_date_range(start_raw, end_raw).map_err(KastronError::bad_request)?;
    let command_filter = q
        .command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|c| canonicalize_command(&state, &bot_id, c))
        .filter(|s| !s.is_empty() && s != "*");

    let report = state
        .store
        .query_command_daily_stats(&bot_id, &start_date, &end_date, command_filter.as_deref())
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;

    Ok(ApiOk::new(json!({
        "bot_id": bot_id,
        "start_date": report.start_date,
        "end_date": report.end_date,
        "command_filter": command_filter,
        "daily": report.daily,
        "aggregates": report.aggregates,
    })))
}

pub(crate) fn require_bot_id(state: &HostState, raw: Option<&str>) -> KastronResult<String> {
    if let Some(id) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(id.to_owned());
    }
    state
        .bot_ids()
        .into_iter()
        .next()
        .ok_or_else(|| KastronError::bad_request("missing query param `bot_id`"))
}

pub(crate) async fn read_json_body<T: serde::de::DeserializeOwned>(
    req: RawRequest,
    max_bytes: usize,
) -> KastronResult<T> {
    let bytes = req.into_limited_bytes(max_bytes).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| KastronError::bad_request(format!("invalid JSON body: {e}")))
}

pub(crate) async fn read_optional_json_body<T: serde::de::DeserializeOwned>(
    req: RawRequest,
    max_bytes: usize,
) -> KastronResult<Option<T>> {
    let bytes = req.into_limited_bytes(max_bytes).await?;
    if bytes.is_empty() || bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| KastronError::bad_request(format!("invalid JSON body: {e}")))
}

pub(crate) async fn record_audit(
    state: &HostState,
    bot_id: &str,
    action: &str,
    target: &str,
    result: &str,
    detail: Value,
) {
    let _ = state
        .store
        .insert_audit_log(NewAuditLog {
            ts: Utc::now().timestamp(),
            actor_kind: "admin_api".to_owned(),
            actor_id: "bearer".to_owned(),
            bot_id: Some(bot_id.to_owned()),
            action: action.to_owned(),
            target: target.to_owned(),
            result: result.to_owned(),
            detail_json: serde_json::to_string(&detail).ok(),
        })
        .await;
}
