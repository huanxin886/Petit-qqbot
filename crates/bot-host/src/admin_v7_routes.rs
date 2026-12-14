//! 受 `AccessPolicy::protected("admin")` 保护的 V7 封禁管理、手动解禁覆写与命令速率限制 Admin HTTP 路由。

use bot_core::{
    AccessPolicyRuleRecord, AccessScope, BanRecord, CommandRateLimitRecord, DisableActionMode,
};
use chrono::{Duration, SecondsFormat, Utc};
use kastron::{
    AccessPolicy, ApiOk, KastronAppBuilder, KastronError, KastronQuery, KastronResult, RawRequest,
    RouteSpec, State,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::access_policy::canonicalize_command;
use crate::admin_access_routes::{
    read_json_body, read_optional_json_body, record_audit, require_bot_id,
};
use crate::builtin_bans::is_command_statically_disabled;
use crate::content_guard::admin_api::{get_content_guard, put_content_guard};
use crate::runtime_settings::{
    resolve_trigger_settings, update_global_trigger_override, update_group_trigger_override,
};
use crate::state::HostState;

/// 限时封禁最大允许秒数（10 年）。
const MAX_ADMIN_BAN_SECS: u64 = 3_650 * 86_400;

/// 挂载 V7 封禁、解禁与速率限制受保护 Admin 路由。
pub fn mount_admin_v7_routes(
    builder: KastronAppBuilder<HostState>,
) -> KastronAppBuilder<HostState> {
    let admin = AccessPolicy::protected("admin");
    builder
        .route(
            RouteSpec::get("admin.bans.list", "/admin/bans", admin.clone()),
            get_bans,
        )
        .route(
            RouteSpec::post("admin.bans.upsert", "/admin/bans", admin.clone()),
            post_ban,
        )
        .route(
            RouteSpec::delete("admin.bans.delete", "/admin/bans", admin.clone()),
            delete_ban,
        )
        .route(
            RouteSpec::post("admin.unban", "/admin/unban", admin.clone()),
            post_unban,
        )
        .route(
            RouteSpec::get("admin.ratelimits.list", "/admin/ratelimits", admin.clone()),
            get_ratelimits,
        )
        .route(
            RouteSpec::put(
                "admin.ratelimits.upsert",
                "/admin/ratelimits",
                admin.clone(),
            ),
            put_ratelimit,
        )
        .route(
            RouteSpec::delete(
                "admin.ratelimits.delete",
                "/admin/ratelimits",
                admin.clone(),
            ),
            delete_ratelimit,
        )
        .route(
            RouteSpec::post(
                "admin.ratelimits.reset",
                "/admin/ratelimits/reset",
                admin.clone(),
            ),
            post_ratelimit_reset,
        )
        .route(
            RouteSpec::get("admin.settings.get", "/admin/settings", admin.clone()),
            get_settings,
        )
        .route(
            RouteSpec::put("admin.settings.put", "/admin/settings", admin.clone()),
            put_settings,
        )
        .route(
            RouteSpec::get(
                "admin.content_guard.get",
                "/admin/content-guard",
                admin.clone(),
            ),
            get_content_guard,
        )
        .route(
            RouteSpec::put("admin.content_guard.put", "/admin/content-guard", admin),
            put_content_guard,
        )
}

#[derive(Debug, Default, Deserialize)]
struct BansQuery {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    include_expired: bool,
}

async fn get_bans(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<BansQuery>,
) -> KastronResult<ApiOk<Value>> {
    let bot_id = require_bot_id(&state, q.bot_id.as_deref())?;
    let bans = if q.include_expired {
        state.store.list_all_bans(&bot_id).await
    } else {
        state.store.list_active_bans(&bot_id, Utc::now()).await
    }
    .map_err(|e| KastronError::internal(e.to_string()))?;
    Ok(ApiOk::new(json!({
        "bot_id": bot_id,
        "include_expired": q.include_expired,
        "bans": bans,
    })))
}

#[derive(Debug, Deserialize)]
struct PostBanBody {
    bot_id: String,
    scope: String,
    target: String,
    #[serde(default)]
    duration_secs: Option<u64>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

async fn post_ban(State(state): State<HostState>, req: RawRequest) -> KastronResult<ApiOk<Value>> {
    let body: PostBanBody = read_json_body(req, 16 * 1024).await?;
    let bot_id = body.bot_id.trim();
    let target = body.target.trim();
    if bot_id.is_empty() || target.is_empty() {
        return Err(KastronError::bad_request(
            "bot_id and target must not be empty",
        ));
    }
    let Some(scope) = AccessScope::from_str_loose(&body.scope) else {
        return Err(KastronError::bad_request(format!(
            "invalid scope `{}`: expected user|group",
            body.scope
        )));
    };
    if !matches!(scope, AccessScope::User | AccessScope::Group) {
        return Err(KastronError::bad_request("scope must be `user` or `group`"));
    }
    if scope == AccessScope::User && state.config.rbac.is_super_admin(bot_id, target) {
        return Err(KastronError::bad_request(
            "cannot ban static super_admin via Admin API",
        ));
    }
    let mode = match body
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => DisableActionMode::Deny,
        Some(raw) => match DisableActionMode::from_str_loose(raw) {
            Some(m @ (DisableActionMode::Deny | DisableActionMode::Ignore)) => m,
            _ => {
                return Err(KastronError::bad_request(format!(
                    "invalid mode `{raw}`: expected deny|ignore"
                )));
            }
        },
    };
    let now = Utc::now();
    let expires_at = body.duration_secs.filter(|&s| s > 0).map(|s| {
        let clamped = s.min(MAX_ADMIN_BAN_SECS);
        (now + Duration::seconds(i64::try_from(clamped).unwrap_or(i64::MAX)))
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    });
    let record = BanRecord {
        bot_id: bot_id.to_owned(),
        scope_type: scope,
        scope_id: target.to_owned(),
        mode,
        reason: body.reason.unwrap_or_default().trim().to_owned(),
        banned_by: "admin_api".to_owned(),
        expires_at,
        updated_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    let saved = state
        .store
        .upsert_ban(record)
        .await
        .map_err(|e| KastronError::bad_request(e.to_string()))?;

    record_audit(
        &state,
        bot_id,
        "admin.ban.upsert",
        &format!("{}:{}", saved.scope_type.as_str(), saved.scope_id),
        "ok",
        json!({ "mode": saved.mode.as_str(), "expires_at": saved.expires_at }),
    )
    .await;

    Ok(ApiOk::new(json!({ "saved": true, "ban": saved })))
}

#[derive(Debug, Default, Deserialize)]
struct DeleteBanParams {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    target: Option<String>,
}

async fn delete_ban(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<DeleteBanParams>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body_opt: Option<DeleteBanParams> = read_optional_json_body(req, 8 * 1024).await?;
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
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KastronError::bad_request("missing `scope`"))?;
    let target = body_opt
        .as_ref()
        .and_then(|b| b.target.as_deref())
        .or(q.target.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KastronError::bad_request("missing `target`"))?;
    let Some(scope) = AccessScope::from_str_loose(scope_raw) else {
        return Err(KastronError::bad_request(format!(
            "invalid scope `{scope_raw}`: expected user|group"
        )));
    };
    if !matches!(scope, AccessScope::User | AccessScope::Group) {
        return Err(KastronError::bad_request("scope must be `user` or `group`"));
    }

    let deleted = state
        .store
        .delete_ban(bot_id, scope, target)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;

    record_audit(
        &state,
        bot_id,
        "admin.ban.delete",
        &format!("{}:{target}", scope.as_str()),
        if deleted { "ok" } else { "noop" },
        json!({}),
    )
    .await;

    Ok(ApiOk::new(json!({
        "deleted": deleted,
        "bot_id": bot_id,
        "scope": scope.as_str(),
        "target": target,
    })))
}

#[derive(Debug, Deserialize)]
struct PostUnbanBody {
    bot_id: String,
    target: String,
    #[serde(default)]
    scope: Option<String>,
}

async fn post_unban(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body: PostUnbanBody = read_json_body(req, 16 * 1024).await?;
    let bot_id = body.bot_id.trim();
    let target = body.target.trim();
    if bot_id.is_empty() || target.is_empty() {
        return Err(KastronError::bad_request(
            "bot_id and target must not be empty",
        ));
    }

    let scope_opt = match body
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => Some(AccessScope::from_str_loose(raw).ok_or_else(|| {
            KastronError::bad_request(format!("invalid scope `{raw}`: expected global|group|user"))
        })?),
    };

    if scope_opt == Some(AccessScope::Global) || target.starts_with('/') {
        let canonical = canonicalize_command(&state, bot_id, target);
        if canonical.is_empty() || canonical == "*" {
            return Err(KastronError::bad_request("invalid command target"));
        }
        let deleted_db = state
            .store
            .delete_access_rule(bot_id, AccessScope::Global, "", &canonical)
            .await
            .map_err(|e| KastronError::internal(e.to_string()))?;
        let mut wrote_allow_override = false;
        if is_command_statically_disabled(&state, bot_id, &canonical) {
            state
                .store
                .upsert_access_rule(AccessPolicyRuleRecord {
                    bot_id: bot_id.to_owned(),
                    scope_type: AccessScope::Global,
                    scope_id: String::new(),
                    command: canonical.clone(),
                    mode: DisableActionMode::Allow,
                    reason: Some("Admin API 手动解禁覆写静态禁用".to_owned()),
                    updated_by: "admin_api".to_owned(),
                    updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                })
                .await
                .map_err(|e| KastronError::internal(e.to_string()))?;
            wrote_allow_override = true;
        }
        record_audit(
            &state,
            bot_id,
            "admin.unban.command",
            &canonical,
            "ok",
            json!({
                "deleted_db": deleted_db,
                "wrote_allow_override": wrote_allow_override,
            }),
        )
        .await;
        return Ok(ApiOk::new(json!({
            "ok": true,
            "kind": "command",
            "bot_id": bot_id,
            "command": canonical,
            "deleted_db": deleted_db,
            "wrote_allow_override": wrote_allow_override,
        })));
    }

    let scopes = match scope_opt {
        Some(sc @ (AccessScope::User | AccessScope::Group)) => vec![sc],
        _ => vec![AccessScope::User, AccessScope::Group],
    };
    let db_rules = state
        .store
        .list_access_rules(bot_id)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    let mut actions = Vec::new();
    for sc in &scopes {
        if state
            .store
            .delete_ban(bot_id, *sc, target)
            .await
            .map_err(|e| KastronError::internal(e.to_string()))?
        {
            actions.push(format!("deleted_{}_ban", sc.as_str()));
        }
        for r in db_rules.iter().filter(|r| {
            r.scope_type == *sc && r.scope_id.trim() == target && r.mode != DisableActionMode::Allow
        }) {
            let _ = state
                .store
                .delete_access_rule(bot_id, *sc, target, &r.command)
                .await;
        }
        let cfg = &state.config.access_control;
        let statically_blocked = match sc {
            AccessScope::User => cfg.disabled_users.iter().any(|u| u.trim() == target),
            AccessScope::Group => cfg.disabled_groups.iter().any(|g| g.trim() == target),
            AccessScope::Global => false,
        } || cfg
            .rules
            .iter()
            .any(|r| r.scope == *sc && r.target.trim() == target);
        if statically_blocked {
            state
                .store
                .upsert_access_rule(AccessPolicyRuleRecord {
                    bot_id: bot_id.to_owned(),
                    scope_type: *sc,
                    scope_id: target.to_owned(),
                    command: "*".to_owned(),
                    mode: DisableActionMode::Allow,
                    reason: Some("Admin API 手动解封覆写静态黑名单".to_owned()),
                    updated_by: "admin_api".to_owned(),
                    updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                })
                .await
                .map_err(|e| KastronError::internal(e.to_string()))?;
            actions.push(format!("override_static_{}", sc.as_str()));
        }
    }
    let cleared_rate_limits = state.rate_limiter.reset_target(bot_id, target);
    record_audit(
        &state,
        bot_id,
        "admin.unban.target",
        target,
        "ok",
        json!({ "actions": actions, "cleared_rate_limits": cleared_rate_limits }),
    )
    .await;

    Ok(ApiOk::new(json!({
        "ok": true,
        "kind": "target",
        "bot_id": bot_id,
        "target": target,
        "actions": actions,
        "cleared_rate_limits": cleared_rate_limits,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct BotIdQuery {
    #[serde(default)]
    bot_id: Option<String>,
}

async fn get_ratelimits(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<BotIdQuery>,
) -> KastronResult<ApiOk<Value>> {
    let bot_id = require_bot_id(&state, q.bot_id.as_deref())?;
    let dynamic_rules = state
        .store
        .list_command_rate_limits(&bot_id)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    Ok(ApiOk::new(json!({
        "bot_id": bot_id,
        "static_config": &state.config.rate_limit,
        "dynamic_rules": dynamic_rules,
        "active_buckets": state.rate_limiter.active_bucket_count(),
    })))
}

#[derive(Debug, Deserialize)]
struct PutRateLimitBody {
    bot_id: String,
    command: String,
    user_limit: u32,
    user_window_secs: u64,
    group_limit: u32,
    group_window_secs: u64,
    #[serde(default)]
    mode: Option<String>,
}

async fn put_ratelimit(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body: PutRateLimitBody = read_json_body(req, 16 * 1024).await?;
    let bot_id = body.bot_id.trim();
    if bot_id.is_empty() {
        return Err(KastronError::bad_request("bot_id must not be empty"));
    }
    if body.user_limit > 0 && body.user_window_secs == 0 {
        return Err(KastronError::bad_request(
            "user_window_secs must be >= 1 when user_limit > 0",
        ));
    }
    if body.group_limit > 0 && body.group_window_secs == 0 {
        return Err(KastronError::bad_request(
            "group_window_secs must be >= 1 when group_limit > 0",
        ));
    }
    let mode = match body
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => DisableActionMode::Deny,
        Some(raw) => match DisableActionMode::from_str_loose(raw) {
            Some(m @ (DisableActionMode::Deny | DisableActionMode::Ignore)) => m,
            _ => {
                return Err(KastronError::bad_request(format!(
                    "invalid mode `{raw}`: expected deny|ignore"
                )));
            }
        },
    };
    let canonical_cmd = canonicalize_command(&state, bot_id, &body.command);
    if canonical_cmd.is_empty() {
        return Err(KastronError::bad_request("command must not be empty"));
    }
    let saved = state
        .store
        .upsert_command_rate_limit(CommandRateLimitRecord {
            bot_id: bot_id.to_owned(),
            command: canonical_cmd,
            user_limit: body.user_limit,
            user_window_secs: body.user_window_secs,
            group_limit: body.group_limit,
            group_window_secs: body.group_window_secs,
            mode,
            updated_by: "admin_api".to_owned(),
            updated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        })
        .await
        .map_err(|e| KastronError::bad_request(e.to_string()))?;

    record_audit(
        &state,
        bot_id,
        "admin.ratelimit.upsert",
        &saved.command,
        "ok",
        json!({
            "user_limit": saved.user_limit,
            "user_window_secs": saved.user_window_secs,
            "group_limit": saved.group_limit,
            "group_window_secs": saved.group_window_secs,
            "mode": saved.mode.as_str(),
        }),
    )
    .await;

    Ok(ApiOk::new(json!({ "saved": true, "rule": saved })))
}

#[derive(Debug, Default, Deserialize)]
struct DeleteRateLimitParams {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    command: Option<String>,
}

async fn delete_ratelimit(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<DeleteRateLimitParams>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body_opt: Option<DeleteRateLimitParams> = read_optional_json_body(req, 8 * 1024).await?;
    let bot_id = body_opt
        .as_ref()
        .and_then(|b| b.bot_id.as_deref())
        .or(q.bot_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KastronError::bad_request("missing `bot_id`"))?;
    let raw_cmd = body_opt
        .as_ref()
        .and_then(|b| b.command.as_deref())
        .or(q.command.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| KastronError::bad_request("missing `command`"))?;
    let canonical = canonicalize_command(&state, bot_id, raw_cmd);

    let deleted = state
        .store
        .delete_command_rate_limit(bot_id, &canonical)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;

    record_audit(
        &state,
        bot_id,
        "admin.ratelimit.delete",
        &canonical,
        if deleted { "ok" } else { "noop" },
        json!({}),
    )
    .await;

    Ok(ApiOk::new(json!({
        "deleted": deleted,
        "bot_id": bot_id,
        "command": canonical,
    })))
}

#[derive(Debug, Deserialize)]
struct ResetRateLimitBody {
    bot_id: String,
    target: String,
}

async fn post_ratelimit_reset(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body: ResetRateLimitBody = read_json_body(req, 8 * 1024).await?;
    let bot_id = body.bot_id.trim();
    let target = body.target.trim();
    if bot_id.is_empty() || target.is_empty() {
        return Err(KastronError::bad_request(
            "bot_id and target must not be empty",
        ));
    }
    let is_all = matches!(target.to_ascii_lowercase().as_str(), "all" | "*");
    let cleared = if is_all {
        state.rate_limiter.reset_all(Some(bot_id))
    } else {
        state.rate_limiter.reset_target(bot_id, target)
    };
    record_audit(
        &state,
        bot_id,
        "admin.ratelimit.reset",
        if is_all { "all" } else { target },
        "ok",
        json!({ "cleared": cleared }),
    )
    .await;

    Ok(ApiOk::new(json!({
        "ok": true,
        "bot_id": bot_id,
        "target": target,
        "cleared": cleared,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct SettingsQuery {
    #[serde(default)]
    bot_id: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
}

async fn get_settings(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<SettingsQuery>,
) -> KastronResult<ApiOk<Value>> {
    let bot_id = require_bot_id(&state, q.bot_id.as_deref())?;
    let group_id = q
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let eff = resolve_trigger_settings(&state, &bot_id, group_id).await;
    Ok(ApiOk::new(json!({
        "bot_id": bot_id,
        "group_id": group_id,
        "static_defaults": {
            "respond_without_at": state.config.routing.respond_without_at,
            "allow_bare_command": state.config.routing.allow_bare_command,
        },
        "effective": eff,
    })))
}

#[derive(Debug, Deserialize)]
struct PutSettingsBody {
    bot_id: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    respond_without_at: Option<Option<bool>>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    allow_bare_command: Option<Option<bool>>,
}

fn deserialize_double_option<'de, D>(deserializer: D) -> Result<Option<Option<bool>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<bool>::deserialize(deserializer).map(Some)
}

async fn put_settings(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let body: PutSettingsBody = read_json_body(req, 16 * 1024).await?;
    let bot_id = body.bot_id.trim();
    if bot_id.is_empty() {
        return Err(KastronError::bad_request("bot_id must not be empty"));
    }
    let scope_raw = body
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if body
                .group_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
            {
                "group"
            } else {
                "global"
            }
        });
    let is_group = match scope_raw.to_ascii_lowercase().as_str() {
        "global" | "全局" => false,
        "group" | "channel" | "群" | "群聊" | "频道" => true,
        other => {
            return Err(KastronError::bad_request(format!(
                "invalid scope `{other}`: expected global|group"
            )));
        }
    };

    let group_id = body
        .group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let saved = if is_group {
        let Some(gid) = group_id else {
            return Err(KastronError::bad_request(
                "missing `group_id` for scope `group`",
            ));
        };
        update_group_trigger_override(
            &state,
            bot_id,
            gid,
            body.respond_without_at,
            body.allow_bare_command,
            "admin_api",
        )
        .await
    } else {
        update_global_trigger_override(
            &state,
            bot_id,
            body.respond_without_at,
            body.allow_bare_command,
            "admin_api",
        )
        .await
    }
    .map_err(|e| KastronError::internal(e.to_string()))?;

    let eff =
        resolve_trigger_settings(&state, bot_id, if is_group { group_id } else { None }).await;
    record_audit(
        &state,
        bot_id,
        "admin.settings.update",
        if is_group {
            group_id.unwrap_or("group")
        } else {
            "global"
        },
        "ok",
        json!({
            "respond_without_at": saved.respond_without_at,
            "allow_bare_command": saved.allow_bare_command,
        }),
    )
    .await;

    Ok(ApiOk::new(json!({
        "saved": true,
        "bot_id": bot_id,
        "scope": if is_group { "group" } else { "global" },
        "group_id": if is_group { group_id } else { None },
        "override": saved,
        "effective": eff,
    })))
}
