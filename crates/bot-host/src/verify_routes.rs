//! 只读 GitHub 身份与活跃度校验的公网 OAuth 路由与受保护 Admin API 路由。
//!
//! 独立挂载于 `/oauth/github-verify/{guide,start,callback}` 与
//! `/admin/github/{verifications,verify-repos}`，与主读写 GitHub App 通道彻底隔离。

use bot_core::NewAuditLog;
use bot_identity_github::{
    GithubIdentityError, render_verify_disabled_page, render_verify_guide_page,
    render_verify_result_page,
};
use chrono::Utc;
use kastron::{
    AccessPolicy, ApiOk, HeaderMap, KastronAppBuilder, KastronError, KastronQuery, KastronResult,
    RawRequest, RouteSpec, State, StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::oauth_ui::{
    OauthChannel, html_response, is_valid_oauth_state, oauth_error_html, redirect_to_guide,
    redirect_with_error_ticket, redirect_with_verify_outcome, try_redirect_response,
};
use crate::state::HostState;

/// 挂载公开只读校验 OAuth HTML 路由（`/oauth/github-verify/{guide,start,callback}`）。
pub fn mount_verify_routes(builder: KastronAppBuilder<HostState>) -> KastronAppBuilder<HostState> {
    builder
        .route(
            RouteSpec::get(
                "oauth.github_verify.guide",
                "/oauth/github-verify/guide",
                AccessPolicy::public(),
            ),
            handle_verify_guide,
        )
        .route(
            RouteSpec::get(
                "oauth.github_verify.start",
                "/oauth/github-verify/start",
                AccessPolicy::public(),
            ),
            handle_verify_start,
        )
        .route(
            RouteSpec::get(
                "oauth.github_verify.callback",
                "/oauth/github-verify/callback",
                AccessPolicy::public(),
            ),
            handle_verify_callback,
        )
}

/// 挂载受 `admin` Bearer 保护的只读校验管理路由（`/admin/github/*`）。
pub fn mount_admin_verify_routes(
    builder: KastronAppBuilder<HostState>,
) -> KastronAppBuilder<HostState> {
    let admin = AccessPolicy::protected("admin");
    builder
        .route(
            RouteSpec::get(
                "admin.github.verifications",
                "/admin/github/verifications",
                admin.clone(),
            ),
            admin_list_verifications,
        )
        .route(
            RouteSpec::get(
                "admin.github.verify_repos.list",
                "/admin/github/verify-repos",
                admin.clone(),
            ),
            admin_list_verify_repos,
        )
        .route(
            RouteSpec::post(
                "admin.github.verify_repos.add",
                "/admin/github/verify-repos",
                admin.clone(),
            ),
            admin_add_verify_repo,
        )
        .route(
            RouteSpec::delete(
                "admin.github.verify_repos.delete",
                "/admin/github/verify-repos",
                admin,
            ),
            admin_delete_verify_repo,
        )
}

#[derive(Debug, Default, Deserialize)]
struct VerifyStartQuery {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    go: Option<String>,
    #[serde(default)]
    theme: Option<String>,
}

async fn handle_verify_guide(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<VerifyStartQuery>,
) -> (StatusCode, HeaderMap, String) {
    if let Some(ui_base) = state.config.server.normalized_oauth_ui_base_url() {
        // 即便 `github_verify.enabled == false` 也重定向到独立前端，由前端读取 `/api/oauth/meta` 展示未启用提示。
        return redirect_to_guide(
            &ui_base,
            "/verify-guide",
            q.state.as_deref(),
            q.mode.as_deref(),
            q.theme.as_deref(),
        );
    }

    let _ = (&q.theme, &q.mode);
    if !state.github_verify.is_enabled() {
        return disabled_html(&state);
    }
    if let Some(st) = q.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return match state.github_verify.get_verify_guide_data(st).await {
            Ok(data) => html_response(StatusCode::OK, render_verify_guide_page(&data)),
            Err(err) => oauth_error_html(err),
        };
    }
    let default_bot = state
        .bot_ids()
        .into_iter()
        .next()
        .unwrap_or_else(|| "main".to_owned());
    match state.github_verify.preview_guide_data(&default_bot).await {
        Ok(data) => html_response(StatusCode::OK, render_verify_guide_page(&data)),
        Err(err) => oauth_error_html(err),
    }
}

async fn handle_verify_start(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<VerifyStartQuery>,
) -> (StatusCode, HeaderMap, String) {
    let ui_base = state.config.server.normalized_oauth_ui_base_url();
    let raw_state = q.state.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if let Some(ui_base) = ui_base {
        if !state.github_verify.is_enabled() {
            return redirect_with_error_ticket(
                &state,
                &ui_base,
                OauthChannel::Verify,
                GithubIdentityError::Disabled,
            )
            .await;
        }
        let Some(st) = raw_state.filter(|s| is_valid_oauth_state(s)) else {
            return redirect_with_error_ticket(
                &state,
                &ui_base,
                OauthChannel::Verify,
                GithubIdentityError::InvalidState,
            )
            .await;
        };
        return match state.github_verify.get_verify_guide_data(st).await {
            Ok(data) => {
                if q.go.as_deref() == Some("1") {
                    if let Some(resp) = try_redirect_response(&data.authorize_url) {
                        return resp;
                    }
                    return redirect_with_error_ticket(
                        &state,
                        &ui_base,
                        OauthChannel::Verify,
                        GithubIdentityError::Config("invalid authorize_url header".to_owned()),
                    )
                    .await;
                }
                let mode = if data.is_group {
                    "short_code"
                } else {
                    "direct"
                };
                redirect_to_guide(
                    &ui_base,
                    "/verify-guide",
                    Some(st),
                    Some(mode),
                    q.theme.as_deref(),
                )
            }
            Err(err) => {
                redirect_with_error_ticket(&state, &ui_base, OauthChannel::Verify, err).await
            }
        };
    }

    if !state.github_verify.is_enabled() {
        return disabled_html(&state);
    }
    let Some(st) = raw_state else {
        return oauth_error_html(GithubIdentityError::InvalidState);
    };
    match state.github_verify.get_verify_guide_data(st).await {
        Ok(data) => {
            if q.go.as_deref() == Some("1") {
                if let Some(resp) = try_redirect_response(&data.authorize_url) {
                    return resp;
                }
            }
            html_response(StatusCode::OK, render_verify_guide_page(&data))
        }
        Err(err) => oauth_error_html(err),
    }
}

#[derive(Debug, Default, Deserialize)]
struct VerifyCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

async fn handle_verify_callback(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<VerifyCallbackQuery>,
) -> (StatusCode, HeaderMap, String) {
    let ui_base = state.config.server.normalized_oauth_ui_base_url();

    if !state.github_verify.is_enabled() {
        return match ui_base {
            Some(base) => {
                redirect_with_error_ticket(
                    &state,
                    &base,
                    OauthChannel::Verify,
                    GithubIdentityError::Disabled,
                )
                .await
            }
            None => disabled_html(&state),
        };
    }
    if let Some(err_code) = q.error.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let err = GithubIdentityError::OauthDenied(err_code.to_owned());
        return match ui_base {
            Some(base) => {
                redirect_with_error_ticket(&state, &base, OauthChannel::Verify, err).await
            }
            None => oauth_error_html(err),
        };
    }
    let Some(code) = q.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        let err = GithubIdentityError::OauthDenied("missing code".to_owned());
        return match ui_base {
            Some(base) => {
                redirect_with_error_ticket(&state, &base, OauthChannel::Verify, err).await
            }
            None => oauth_error_html(err),
        };
    };
    let Some(st) = q.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return match ui_base {
            Some(base) => {
                redirect_with_error_ticket(
                    &state,
                    &base,
                    OauthChannel::Verify,
                    GithubIdentityError::InvalidState,
                )
                .await
            }
            None => oauth_error_html(GithubIdentityError::InvalidState),
        };
    };

    match state.github_verify.handle_verify_callback(code, st).await {
        Ok(out) => {
            let join_gate_unmuted = if out.record.passed {
                crate::join_gate::on_github_verify_passed(&state, &out).await
            } else {
                false
            };
            match ui_base {
                Some(base) => {
                    redirect_with_verify_outcome(&state, &base, &out, join_gate_unmuted).await
                }
                None => html_response(StatusCode::OK, render_verify_result_page(&out.page)),
            }
        }
        Err(err) => match ui_base {
            Some(base) => {
                redirect_with_error_ticket(&state, &base, OauthChannel::Verify, err).await
            }
            None => oauth_error_html(err),
        },
    }
}

#[derive(Debug, Default, Deserialize)]
struct ListVerificationsQuery {
    #[serde(default)]
    limit: Option<u32>,
}

async fn admin_list_verifications(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<ListVerificationsQuery>,
) -> KastronResult<ApiOk<Value>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let records = state
        .github_verify
        .list_records(limit)
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    Ok(ApiOk::new(json!({
        "enabled": state.github_verify.is_enabled(),
        "count": records.len(),
        "records": records,
    })))
}

async fn admin_list_verify_repos(State(state): State<HostState>) -> KastronResult<ApiOk<Value>> {
    let list = state
        .github_verify
        .list_repos()
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    let dynamic_entries = state
        .store
        .list_github_verify_repos()
        .await
        .map_err(|e| KastronError::internal(e.to_string()))?;
    Ok(ApiOk::new(json!({
        "enabled": state.github_verify.is_enabled(),
        "include_dynamic_repos": state.config.github_verify.include_dynamic_repos,
        "max_checked_repos": state.config.github_verify.max_checked_repos,
        "static_repos": list.static_repos,
        "dynamic_repos": list.dynamic_repos,
        "dynamic_entries": dynamic_entries,
        "effective_repos": list.effective_repos,
    })))
}

#[derive(Debug, Deserialize)]
struct AdminRepoMutateBody {
    repo: String,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    added_by: Option<String>,
}

async fn admin_add_verify_repo(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let bytes = req.into_limited_bytes(64 * 1024).await?;
    let body: AdminRepoMutateBody = serde_json::from_slice(&bytes)
        .map_err(|e| KastronError::bad_request(format!("invalid JSON body: {e}")))?;
    let source = body.source.as_deref().unwrap_or("manual");
    let added_by = body.added_by.as_deref().unwrap_or("admin_api");
    let res = state
        .github_verify
        .add_repo(&body.repo, Some(source), Some(added_by))
        .await
        .map_err(map_verify_err)?;
    record_admin_audit(&state, "admin.github_verify.repo_add", &body.repo, "ok").await;
    Ok(ApiOk::new(json!(res)))
}

#[derive(Debug, Default, Deserialize)]
struct AdminRepoDeleteQuery {
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    source: Option<String>,
}

async fn admin_delete_verify_repo(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<AdminRepoDeleteQuery>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let bytes = req.into_limited_bytes(64 * 1024).await?;
    let (repo, source) = if !bytes.is_empty() {
        let body: AdminRepoMutateBody = serde_json::from_slice(&bytes)
            .map_err(|e| KastronError::bad_request(format!("invalid JSON body: {e}")))?;
        (body.repo, body.source.or(q.source))
    } else if let Some(r) = q.repo.filter(|s| !s.trim().is_empty()) {
        (r, q.source)
    } else {
        return Err(KastronError::bad_request(
            "missing `repo` in JSON body or query parameter",
        ));
    };

    let res = state
        .github_verify
        .remove_repo(&repo, source.as_deref(), Some("admin_api"))
        .await
        .map_err(map_verify_err)?;
    record_admin_audit(&state, "admin.github_verify.repo_remove", &repo, "ok").await;
    Ok(ApiOk::new(json!(res)))
}

fn disabled_html(state: &HostState) -> (StatusCode, HeaderMap, String) {
    html_response(
        StatusCode::SERVICE_UNAVAILABLE,
        render_verify_disabled_page(&state.config.github_verify.bot_display_name),
    )
}

fn map_verify_err(err: GithubIdentityError) -> KastronError {
    match err {
        GithubIdentityError::Core(bot_core::CoreError::Validation(msg)) => {
            KastronError::bad_request(msg)
        }
        GithubIdentityError::Config(msg) => KastronError::bad_request(msg),
        other => KastronError::internal(other.to_string()),
    }
}

async fn record_admin_audit(state: &HostState, action: &str, target: &str, result: &str) {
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
            detail_json: None,
        })
        .await;
}
