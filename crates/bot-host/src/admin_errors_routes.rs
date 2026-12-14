//! 受 `AccessPolicy::protected("admin")` 保护的报错工单管理面 HTTP 路由（`/admin/errors*`）。

use bot_core::{
    ErrorConsentStatus, ErrorIncidentFilter, ErrorResolutionStatus, MAX_ERROR_INCIDENT_LIMIT,
    NewAuditLog,
};
use chrono::Utc;
use kastron::{
    AccessPolicy, ApiOk, KastronAppBuilder, KastronError, KastronPath, KastronQuery, KastronResult,
    RawRequest, RouteSpec, State, StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::admin_access_routes::read_json_body;
use crate::error_handler::ErrorHandler;
use crate::state::HostState;

/// 挂载 V8 报错工单查询与处置管理面路由。
pub fn mount_admin_errors_routes(
    builder: KastronAppBuilder<HostState>,
) -> KastronAppBuilder<HostState> {
    let admin = AccessPolicy::protected("admin");
    builder
        .route(
            RouteSpec::get("admin.errors.list", "/admin/errors", admin.clone()),
            get_errors,
        )
        .route(
            RouteSpec::get(
                "admin.errors.detail",
                "/admin/errors/{incident_id}",
                admin.clone(),
            ),
            get_error_detail,
        )
        .route(
            RouteSpec::post(
                "admin.errors.resolve",
                "/admin/errors/{incident_id}/resolve",
                admin,
            ),
            post_resolve_error,
        )
}

#[derive(Debug, Deserialize)]
struct ErrorsListQuery {
    #[serde(default = "default_bot_id")]
    bot_id: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "default_limit")]
    limit: usize,
}

#[derive(Debug, Deserialize)]
struct BotIdQuery {
    #[serde(default = "default_bot_id")]
    bot_id: String,
}

#[derive(Debug, Deserialize)]
struct ResolveErrorBody {
    #[serde(default = "default_bot_id")]
    bot_id: String,
    #[serde(default = "default_resolved")]
    status: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    notify_user: bool,
    #[serde(default = "default_handler")]
    handled_by: String,
}

fn default_bot_id() -> String {
    "main".to_owned()
}

const fn default_limit() -> usize {
    20
}

fn default_resolved() -> String {
    "resolved".to_owned()
}

fn default_handler() -> String {
    "admin_http".to_owned()
}

/// 约束管理面请求体传入的可选操作人标识（仅允许 ASCII 安全字符，防日志伪造或注入）。
fn sanitize_handler_slug(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(32)
        .collect();
    if cleaned.is_empty() || cleaned.eq_ignore_ascii_case("admin_http") {
        "admin_http".to_owned()
    } else {
        format!("admin_http:{cleaned}")
    }
}

async fn get_errors(
    State(state): State<HostState>,
    KastronQuery(query): KastronQuery<ErrorsListQuery>,
) -> KastronResult<ApiOk<Value>> {
    let resolution_status = match query.status.as_deref().map(str::trim) {
        None | Some("") | Some("open") => Some(ErrorResolutionStatus::Open),
        Some("resolved") => Some(ErrorResolutionStatus::Resolved),
        Some("ignored") => Some(ErrorResolutionStatus::Ignored),
        Some("all") => None,
        Some(other) => {
            return Err(KastronError::new(
                StatusCode::BAD_REQUEST,
                "invalid_status",
                format!("unsupported status filter: {other}"),
            ));
        }
    };
    // 隐私硬约束：管理面仅暴露用户已同意上报（`Reported`）的工单，严禁查看 `Pending` / `Declined`。
    let filter = ErrorIncidentFilter {
        bot_id: query.bot_id.clone(),
        consent_status: Some(ErrorConsentStatus::Reported),
        resolution_status,
        limit: query.limit.clamp(1, MAX_ERROR_INCIDENT_LIMIT),
    };
    let counts = state
        .error_collector
        .counts(&query.bot_id)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    let incidents = state
        .error_collector
        .list(&filter)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    Ok(ApiOk::new(json!({
        "bot_id": query.bot_id,
        "counts": {
            "open_reported": counts.open_reported,
            "resolved": counts.resolved,
            "ignored": counts.ignored,
        },
        "incidents": incidents,
    })))
}

async fn get_error_detail(
    State(state): State<HostState>,
    KastronPath(incident_id): KastronPath<String>,
    KastronQuery(query): KastronQuery<BotIdQuery>,
) -> KastronResult<ApiOk<Value>> {
    let inc = state
        .error_collector
        .get(&incident_id)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?
        .filter(|i| i.bot_id == query.bot_id && i.consent_status == ErrorConsentStatus::Reported)
        .ok_or_else(|| {
            KastronError::new(StatusCode::NOT_FOUND, "not_found", "incident not found")
        })?;
    Ok(ApiOk::new(json!({ "incident": inc })))
}

async fn post_resolve_error(
    State(state): State<HostState>,
    KastronPath(incident_id): KastronPath<String>,
    raw_req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let req: ResolveErrorBody = read_json_body(raw_req, 16 * 1024).await?;
    let status = match req.status.trim().to_ascii_lowercase().as_str() {
        "resolved" => ErrorResolutionStatus::Resolved,
        "ignored" => ErrorResolutionStatus::Ignored,
        other => {
            return Err(KastronError::new(
                StatusCode::BAD_REQUEST,
                "invalid_status",
                format!("status must be resolved or ignored, got: {other}"),
            ));
        }
    };
    let existing = state
        .error_collector
        .get(&incident_id)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?
        .filter(|i| i.bot_id == req.bot_id && i.consent_status == ErrorConsentStatus::Reported)
        .ok_or_else(|| {
            KastronError::new(StatusCode::NOT_FOUND, "not_found", "incident not found")
        })?;

    let handler_tag = sanitize_handler_slug(&req.handled_by);
    let updated = state
        .error_collector
        .resolve(
            &existing.incident_id,
            status,
            &handler_tag,
            req.note.as_deref().or(existing.resolution_note.as_deref()),
        )
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?
        .ok_or_else(|| {
            KastronError::new(StatusCode::NOT_FOUND, "not_found", "incident not found")
        })?;

    let notify_result = if req.notify_user && status == ErrorResolutionStatus::Resolved {
        Some(
            ErrorHandler::notify_reporter_resolved(
                &state,
                &req.bot_id,
                &updated,
                req.note.as_deref().or(updated.resolution_note.as_deref()),
            )
            .await,
        )
    } else {
        None
    };
    let notify_outcome = notify_result.map(|o| o.label_zh());
    let notify_status = notify_result.map(|o| o.as_code());
    let final_incident = if notify_result.is_some() {
        state
            .error_collector
            .get(&updated.incident_id)
            .await
            .ok()
            .flatten()
            .unwrap_or(updated)
    } else {
        updated
    };

    let _ = state
        .store
        .insert_audit_log(NewAuditLog {
            ts: Utc::now().timestamp(),
            actor_kind: "admin_http".to_owned(),
            // 强制以受认证管理面主体记账，严禁信任请求体中的 `handled_by` 伪造审计操作人。
            actor_id: "admin_http".to_owned(),
            bot_id: Some(req.bot_id),
            action: "admin.error.resolve".to_owned(),
            target: final_incident.incident_id.clone(),
            result: status.as_str().to_owned(),
            detail_json: Some(
                json!({
                    "handled_by": handler_tag,
                    "notify_user": req.notify_user,
                    "notify_status": notify_status,
                    "notify_outcome": notify_outcome,
                })
                .to_string(),
            ),
        })
        .await;

    Ok(ApiOk::new(json!({
        "incident": final_incident,
        "notify_status": notify_status,
        "notify_outcome": notify_outcome,
    })))
}
