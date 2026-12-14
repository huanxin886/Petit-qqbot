//! 受 `AccessPolicy::protected("admin")` 保护的管理控制面 HTTP 路由（`/admin/*`）。

use bot_core::{NewAuditLog, proactive_period_key, unix_to_rfc3339};
use bot_rpc_schema::PermissionLevel;
use chrono::Utc;
use kastron::{
    AccessPolicy, ApiOk, KastronAppBuilder, KastronError, KastronPath, KastronQuery, KastronResult,
    LevelFilter, RawRequest, RouteSpec, State, StatusCode,
};
use qq_official_types::MessageTarget;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::state::HostState;

/// 挂载全部受 `admin` Bearer 令牌保护的管理面路由。
pub fn mount_admin_routes(builder: KastronAppBuilder<HostState>) -> KastronAppBuilder<HostState> {
    let admin = AccessPolicy::protected("admin");
    let builder = builder
        .route(
            RouteSpec::get("admin.plugins.list", "/admin/plugins", admin.clone()),
            list_plugins,
        )
        .route(
            RouteSpec::post(
                "admin.plugins.start",
                "/admin/plugins/{id}/start",
                admin.clone(),
            ),
            start_plugin,
        )
        .route(
            RouteSpec::post(
                "admin.plugins.stop",
                "/admin/plugins/{id}/stop",
                admin.clone(),
            ),
            stop_plugin,
        )
        .route(
            RouteSpec::post(
                "admin.plugins.reload",
                "/admin/plugins/{id}/reload",
                admin.clone(),
            ),
            reload_plugin,
        )
        .route(
            RouteSpec::get(
                "admin.plugins.logs",
                "/admin/plugins/{id}/logs",
                admin.clone(),
            ),
            plugin_logs,
        )
        .route(
            RouteSpec::get("admin.quota", "/admin/quota", admin.clone()),
            get_quota,
        )
        .route(
            RouteSpec::get("admin.inbox", "/admin/inbox", admin.clone()),
            get_inbox,
        )
        .route(
            RouteSpec::get("admin.audit", "/admin/audit", admin.clone()),
            get_audit,
        )
        .route(
            RouteSpec::get("admin.rbac.list", "/admin/rbac", admin.clone()),
            get_rbac,
        )
        .route(
            RouteSpec::post("admin.rbac.grant", "/admin/rbac/grant", admin.clone()),
            grant_rbac,
        )
        .route(
            RouteSpec::post("admin.rbac.revoke", "/admin/rbac/revoke", admin.clone()),
            revoke_rbac,
        )
        .route(
            RouteSpec::put("admin.log_level", "/admin/log-level", admin),
            set_log_level,
        );
    let builder = crate::admin_access_routes::mount_admin_access_routes(builder);
    let builder = crate::admin_v7_routes::mount_admin_v7_routes(builder);
    crate::admin_errors_routes::mount_admin_errors_routes(builder)
}

async fn list_plugins(State(state): State<HostState>) -> ApiOk<Value> {
    let statuses = state.supervisor.list_statuses();
    let connected = state.broker.connected_plugins();
    ApiOk::new(json!({
        "plugins": statuses,
        "connected": connected,
    }))
}

async fn start_plugin(
    State(state): State<HostState>,
    KastronPath(id): KastronPath<String>,
) -> KastronResult<ApiOk<Value>> {
    state
        .supervisor
        .start_plugin(&id)
        .await
        .map_err(map_supervisor_err)?;
    record_admin_audit(&state, "admin.plugin.start", &id, "ok", None).await;
    Ok(ApiOk::new(
        json!({ "id": id, "status": state.supervisor.plugin_status(&id) }),
    ))
}

async fn stop_plugin(
    State(state): State<HostState>,
    KastronPath(id): KastronPath<String>,
) -> KastronResult<ApiOk<Value>> {
    state
        .supervisor
        .stop_plugin(&id, "admin_stop")
        .await
        .map_err(map_supervisor_err)?;
    record_admin_audit(&state, "admin.plugin.stop", &id, "ok", None).await;
    Ok(ApiOk::new(
        json!({ "id": id, "status": state.supervisor.plugin_status(&id) }),
    ))
}

async fn reload_plugin(
    State(state): State<HostState>,
    KastronPath(id): KastronPath<String>,
) -> KastronResult<ApiOk<Value>> {
    state
        .supervisor
        .reload_plugin(&id)
        .await
        .map_err(map_supervisor_err)?;
    record_admin_audit(&state, "admin.plugin.reload", &id, "ok", None).await;
    Ok(ApiOk::new(
        json!({ "id": id, "status": state.supervisor.plugin_status(&id) }),
    ))
}

#[derive(Debug, Default, Deserialize)]
struct LogsQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn plugin_logs(
    State(state): State<HostState>,
    KastronPath(id): KastronPath<String>,
    KastronQuery(q): KastronQuery<LogsQuery>,
) -> KastronResult<ApiOk<Value>> {
    if state.supervisor.plugin_status(&id).is_none() {
        return Err(KastronError::new(
            StatusCode::NOT_FOUND,
            "plugin_not_found",
            format!("plugin `{id}` not found"),
        ));
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let entries = state.supervisor.recent_logs(&id, limit);
    Ok(ApiOk::new(json!({ "id": id, "entries": entries })))
}

#[derive(Debug, Default, Deserialize)]
struct TargetQuery {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    target_kind: Option<String>,
    #[serde(default)]
    target_id: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

async fn get_quota(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<TargetQuery>,
) -> KastronResult<ApiOk<Value>> {
    let defaults = json!({
        "group_monthly_limit": state.config.quota.group_monthly_limit,
        "c2c_monthly_limit": state.config.quota.c2c_monthly_limit,
        "channel_daily_limit": state.config.quota.channel_daily_limit,
        "dm_daily_limit": state.config.quota.dm_daily_limit,
        "digest_window_secs": state.config.quota.digest_window_secs,
        "overrides_count": state.config.quota.overrides.len(),
    });

    if let (Some(bot_id), Some(kind), Some(tid)) = (
        q.bot_id.as_deref(),
        q.target_kind.as_deref(),
        q.target_id.as_deref(),
    ) {
        let target = parse_target(kind, tid)?;
        let now = Utc::now();
        let target_key = target.target_key();
        let period_key = proactive_period_key(&target, now);
        let used = state
            .store
            .get_quota_used(bot_id, &target_key, &period_key)
            .await
            .map_err(|e| KastronError::internal(e.to_string()))?;
        let limit = state.config.quota.effective_limit(bot_id, &target);
        return Ok(ApiOk::new(json!({
            "bot_id": bot_id,
            "target_key": target_key,
            "period_key": period_key,
            "used": used,
            "limit": limit,
            "remaining": limit.saturating_sub(used),
            "defaults": defaults,
        })));
    }

    Ok(ApiOk::new(json!({ "defaults": defaults })))
}

async fn get_inbox(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<TargetQuery>,
) -> KastronResult<ApiOk<Value>> {
    let bot_id = q
        .bot_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| KastronError::bad_request("missing query param `bot_id`"))?;
    let kind = q
        .target_kind
        .as_deref()
        .ok_or_else(|| KastronError::bad_request("missing query param `target_kind`"))?;
    let tid = q
        .target_id
        .as_deref()
        .ok_or_else(|| KastronError::bad_request("missing query param `target_id`"))?;

    let target = parse_target(kind, tid)?;
    let target_json =
        serde_json::to_string(&target).map_err(|e| KastronError::internal(e.to_string()))?;
    let (items, total) = state
        .store
        .list_pending_notifications(bot_id, &target_json, q.limit.unwrap_or(20))
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    Ok(ApiOk::new(json!({ "items": items, "total": total })))
}

#[derive(Debug, Default, Deserialize)]
struct AuditQuery {
    #[serde(default)]
    limit: Option<u32>,
}

async fn get_audit(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<AuditQuery>,
) -> KastronResult<ApiOk<Value>> {
    let entries = state
        .store
        .list_audit_logs(q.limit.unwrap_or(50))
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    Ok(ApiOk::new(json!({ "entries": entries })))
}

#[derive(Debug, Default, Deserialize)]
struct RbacQuery {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    openid: Option<String>,
}

async fn get_rbac(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<RbacQuery>,
) -> KastronResult<ApiOk<Value>> {
    let roles = match (q.bot_id.as_deref(), q.openid.as_deref()) {
        (Some(bot_id), Some(openid)) => state
            .store
            .rbac_list_roles(bot_id, openid)
            .await
            .map_err(|e| KastronError::internal(e.to_string()))?,
        _ => Vec::new(),
    };
    Ok(ApiOk::new(json!({
        "super_admins": state.config.rbac.super_admins,
        "roles": roles,
    })))
}

#[derive(Debug, Deserialize)]
struct RbacMutateBody {
    bot_id: String,
    openid: String,
    role: String,
}

async fn grant_rbac(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body: RbacMutateBody = read_json_body(req, 16 * 1024).await?;
    let bot_id = body.bot_id.trim();
    let openid = body.openid.trim();
    if bot_id.is_empty() || openid.is_empty() || body.role.trim().is_empty() {
        return Err(KastronError::bad_request(
            "bot_id, openid, and role must not be empty",
        ));
    }
    let Some(level) = PermissionLevel::from_str_loose(&body.role) else {
        return Err(KastronError::bad_request(format!(
            "invalid role `{}`: expected user|trusted|admin",
            body.role
        )));
    };
    if level == PermissionLevel::SuperAdmin {
        return Err(KastronError::bad_request(
            "super_admin cannot be granted dynamically; configure statically in bot.toml",
        ));
    }
    if state.config.rbac.is_super_admin(bot_id, openid) {
        return Err(KastronError::bad_request(
            "cannot modify static super_admin via dynamic RBAC API",
        ));
    }

    let now = Utc::now().timestamp();
    state
        .store
        .rbac_set_user_level(bot_id, openid, level, "admin_api")
        .await
        .map_err(|e| KastronError::bad_request(e.to_string()))?;
    record_admin_audit(
        &state,
        "admin.rbac.grant",
        &format!("{bot_id}:{openid}"),
        "ok",
        Some(json!({ "role": level.as_str() })),
    )
    .await;
    Ok(ApiOk::new(json!({
        "granted": true,
        "role": level.as_str(),
        "granted_at": unix_to_rfc3339(now),
    })))
}

async fn revoke_rbac(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body: RbacMutateBody = read_json_body(req, 16 * 1024).await?;
    let bot_id = body.bot_id.trim();
    let openid = body.openid.trim();
    if bot_id.is_empty() || openid.is_empty() || body.role.trim().is_empty() {
        return Err(KastronError::bad_request(
            "bot_id, openid, and role must not be empty",
        ));
    }
    if state.config.rbac.is_super_admin(bot_id, openid) {
        return Err(KastronError::bad_request(
            "cannot revoke static super_admin via dynamic RBAC API",
        ));
    }
    let Some(level) = PermissionLevel::from_str_loose(&body.role) else {
        return Err(KastronError::bad_request(format!(
            "invalid role `{}`: expected user|trusted|admin",
            body.role
        )));
    };
    if level == PermissionLevel::SuperAdmin {
        return Err(KastronError::bad_request(
            "super_admin is static-only and cannot be revoked via dynamic RBAC API",
        ));
    }

    let revoked = state
        .store
        .rbac_revoke(bot_id, openid, level.as_str())
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    record_admin_audit(
        &state,
        "admin.rbac.revoke",
        &format!("{bot_id}:{openid}"),
        if revoked { "ok" } else { "noop" },
        Some(json!({ "role": level.as_str() })),
    )
    .await;
    Ok(ApiOk::new(json!({ "revoked": revoked })))
}

#[derive(Debug, Deserialize)]
struct LogLevelBody {
    level: String,
}

async fn set_log_level(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body: LogLevelBody = read_json_body(req, 4 * 1024).await?;
    let filter = match body.level.trim().to_ascii_lowercase().as_str() {
        "trace" => LevelFilter::TRACE,
        "debug" => LevelFilter::DEBUG,
        "info" => LevelFilter::INFO,
        "warn" => LevelFilter::WARN,
        "error" => LevelFilter::ERROR,
        "off" => LevelFilter::OFF,
        other => {
            return Err(KastronError::bad_request(format!(
                "invalid log level `{other}`: expected trace|debug|info|warn|error|off"
            )));
        }
    };
    let Some(handle) = &state.log_handle else {
        return Err(KastronError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "log_reload_unavailable",
            "dynamic log level reload handle is not attached",
        ));
    };
    handle
        .set_level(filter)
        .map_err(|e| KastronError::internal(format!("failed to update log level: {e}")))?;
    record_admin_audit(&state, "admin.log_level", &body.level, "ok", None).await;
    Ok(ApiOk::new(
        json!({ "level": body.level.to_ascii_lowercase() }),
    ))
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    req: RawRequest,
    max_bytes: usize,
) -> KastronResult<T> {
    let bytes = req.into_limited_bytes(max_bytes).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| KastronError::bad_request(format!("invalid JSON body: {e}")))
}

fn parse_target(kind: &str, id: &str) -> KastronResult<MessageTarget> {
    if id.trim().is_empty() {
        return Err(KastronError::bad_request("target_id must not be empty"));
    }
    match kind.trim().to_ascii_lowercase().as_str() {
        "group" => Ok(MessageTarget::group(id)),
        "c2c" => Ok(MessageTarget::c2c(id)),
        "channel" => Ok(MessageTarget::channel(id)),
        "direct_message" | "dm" => Ok(MessageTarget::direct_message(id)),
        other => Err(KastronError::bad_request(format!(
            "invalid target_kind `{other}`: expected group|c2c|channel|direct_message"
        ))),
    }
}

fn map_supervisor_err(err: bot_supervisor::SupervisorError) -> KastronError {
    match err {
        bot_supervisor::SupervisorError::PluginNotFound(id) => KastronError::new(
            StatusCode::NOT_FOUND,
            "plugin_not_found",
            format!("plugin `{id}` not found"),
        ),
        bot_supervisor::SupervisorError::PluginDisabled(id) => {
            KastronError::bad_request(format!("plugin `{id}` is disabled"))
        }
        bot_supervisor::SupervisorError::InvalidState { reason, .. } => {
            KastronError::new(StatusCode::CONFLICT, "invalid_state", reason)
        }
        other => KastronError::internal(other.to_string()),
    }
}

async fn record_admin_audit(
    state: &HostState,
    action: &str,
    target: &str,
    result: &str,
    detail: Option<Value>,
) {
    let _ = state
        .store
        .insert_audit_log(NewAuditLog {
            ts: Utc::now().timestamp(),
            actor_kind: "admin_api".to_owned(),
            actor_id: "bearer".to_owned(),
            bot_id: None,
            action: action.to_owned(),
            target: target.to_owned(),
            result: result.to_owned(),
            detail_json: detail.and_then(|v| serde_json::to_string(&v).ok()),
        })
        .await;
}
