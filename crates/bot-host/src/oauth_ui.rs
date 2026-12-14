//! 前后端分离 OAuth UI 路由、一次性 Ticket 交换 API 与主 GitHub OAuth 端点。
//!
//! 职责与安全不变量：
//! - 始终挂载公开 JSON 路由：`GET /api/oauth/meta`（`no-cache`）与
//!   `POST /api/oauth/result`（4096B 上限、`no-store`、`Referrer-Policy: no-referrer`）。
//! - 当 `server.oauth_ui_base_url` 为 `Some(ui_base)` 时，所有 `/oauth/github*` 路由**零 HTML 输出**，
//!   统一返回 `302 Found` 跳转至 `{ui_base}/(guide|verify-guide)` 或 `{ui_base}/result#t=<ticket>`；
//!   所有透传 query 参数经严格白名单过滤，杜绝开放重定向与 CRLF/参数注入。
//! - 写入 `oauth_ui_tickets.payload_json` 的数据仅含脱敏展示字段，**严禁**写入
//!   `access_token`、`refresh_token`、`client_secret` 或原始内部错误/堆栈。
//! - 当 `server.oauth_ui_base_url` 为 `None` 时，保持原有内联磨砂玻璃 HTML 行为不变。

mod payloads;

pub(crate) use payloads::{html_response, oauth_error_html, security_header_map};

use bot_core::{DEFAULT_OAUTH_UI_TICKET_TTL_SECS, OauthUiTicketConsumeOutcome};
use bot_identity_github::{
    BindGuidePageData, GithubIdentityError, OauthCallbackOutcome, VerifyCallbackOutcome,
    render_bind_guide_page, render_bind_success_page, render_short_code_page,
};
use http::header;
use kastron::{
    AccessPolicy, HeaderMap, HeaderValue, KastronAppBuilder, KastronQuery, RawRequest, RouteSpec,
    State, StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::state::HostState;
use payloads::{
    build_bind_short_code_payload, build_bind_success_payload, build_error_payload,
    build_verify_payload, result_json_error, result_json_response,
};

const OAUTH_RESULT_MAX_BODY_BYTES: usize = 4096;
const DEFAULT_FALLBACK_BOT_NAME: &str = "ExampleBot";
const DEFAULT_VERIFY_CONFIG_BOT_NAME: &str = "Hx-qqbot";

/// OAuth 错误归属通道（用于生成准确的中文重试指令提示）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OauthChannel {
    Bind,
    Verify,
}

/// 挂载主 GitHub OAuth 路由（`/oauth/github/{guide,start,callback}`）与公开 JSON API
/// （`GET /api/oauth/meta`、`POST /api/oauth/result`）。
pub fn mount_oauth_ui_routes(
    builder: KastronAppBuilder<HostState>,
) -> KastronAppBuilder<HostState> {
    builder
        .route(
            RouteSpec::get(
                "oauth.github.guide",
                "/oauth/github/guide",
                AccessPolicy::public(),
            ),
            handle_github_oauth_guide,
        )
        .route(
            RouteSpec::get(
                "oauth.github.start",
                "/oauth/github/start",
                AccessPolicy::public(),
            ),
            handle_github_oauth_start,
        )
        .route(
            RouteSpec::get(
                "oauth.github.callback",
                "/oauth/github/callback",
                AccessPolicy::public(),
            ),
            handle_github_oauth_callback,
        )
        .route(
            RouteSpec::get("oauth.ui.meta", "/api/oauth/meta", AccessPolicy::public()),
            handle_oauth_meta,
        )
        .route(
            RouteSpec::post(
                "oauth.ui.result",
                "/api/oauth/result",
                AccessPolicy::public(),
            )
            .max_body_bytes(OAUTH_RESULT_MAX_BODY_BYTES),
            handle_oauth_result,
        )
}

#[derive(Debug, Default, Deserialize)]
struct OauthStartQuery {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    go: Option<String>,
    #[serde(default)]
    theme: Option<String>,
}

async fn handle_github_oauth_guide(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<OauthStartQuery>,
) -> (StatusCode, HeaderMap, String) {
    if let Some(ui_base) = state.config.server.normalized_oauth_ui_base_url() {
        return redirect_to_guide(
            &ui_base,
            "/guide",
            q.state.as_deref(),
            q.mode.as_deref(),
            q.theme.as_deref(),
        );
    }

    let _ = (&q.theme, &q.mode); // `?theme=light|dark` 由内联 JS 在首屏前解析生效。
    if let Some(st) = q.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return match state.github.get_bind_guide_data(st).await {
            Ok(data) => html_response(StatusCode::OK, render_bind_guide_page(&data)),
            Err(err) => oauth_error_html(err),
        };
    }

    let bot_name = state
        .config
        .github
        .bot_display_name
        .clone()
        .unwrap_or_else(|| DEFAULT_VERIFY_CONFIG_BOT_NAME.to_owned());
    let html = render_bind_guide_page(&BindGuidePageData {
        bot_name,
        bot_id: state
            .bot_ids()
            .into_iter()
            .next()
            .unwrap_or_else(|| "main".to_owned()),
        masked_openid: "在 QQ 发送 /github bind".to_owned(),
        is_group: true,
        scopes: state.config.github.oauth_scopes.clone(),
        authorize_url: "#".to_owned(),
        expires_in_secs: state.config.github.oauth_state_ttl_secs,
    });
    html_response(StatusCode::OK, html)
}

async fn handle_github_oauth_start(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<OauthStartQuery>,
) -> (StatusCode, HeaderMap, String) {
    let ui_base = state.config.server.normalized_oauth_ui_base_url();
    let raw_state = q.state.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if let Some(ui_base) = ui_base {
        let Some(st) = raw_state.filter(|s| is_valid_oauth_state(s)) else {
            return redirect_with_error_ticket(
                &state,
                &ui_base,
                OauthChannel::Bind,
                GithubIdentityError::InvalidState,
            )
            .await;
        };
        return match state.github.get_bind_guide_data(st).await {
            Ok(data) => {
                if q.go.as_deref() == Some("1") {
                    if let Some(resp) = try_redirect_response(&data.authorize_url) {
                        return resp;
                    }
                    return redirect_with_error_ticket(
                        &state,
                        &ui_base,
                        OauthChannel::Bind,
                        GithubIdentityError::Config("invalid authorize_url header".to_owned()),
                    )
                    .await;
                }
                let mode = if data.is_group {
                    "short_code"
                } else {
                    "direct"
                };
                redirect_to_guide(&ui_base, "/guide", Some(st), Some(mode), q.theme.as_deref())
            }
            Err(err) => redirect_with_error_ticket(&state, &ui_base, OauthChannel::Bind, err).await,
        };
    }

    let Some(st) = raw_state else {
        return oauth_error_html(GithubIdentityError::InvalidState);
    };
    match state.github.get_bind_guide_data(st).await {
        Ok(data) => {
            if q.go.as_deref() == Some("1") {
                if let Some(resp) = try_redirect_response(&data.authorize_url) {
                    return resp;
                }
            }
            html_response(StatusCode::OK, render_bind_guide_page(&data))
        }
        Err(err) => oauth_error_html(err),
    }
}

#[derive(Debug, Default, Deserialize)]
struct OauthCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

async fn handle_github_oauth_callback(
    State(state): State<HostState>,
    KastronQuery(q): KastronQuery<OauthCallbackQuery>,
) -> (StatusCode, HeaderMap, String) {
    let ui_base = state.config.server.normalized_oauth_ui_base_url();

    if let Some(err_code) = q.error.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let err = GithubIdentityError::OauthDenied(err_code.to_owned());
        return match ui_base {
            Some(base) => redirect_with_error_ticket(&state, &base, OauthChannel::Bind, err).await,
            None => oauth_error_html(err),
        };
    }
    let Some(code) = q.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        let err = GithubIdentityError::OauthDenied("missing code".to_owned());
        return match ui_base {
            Some(base) => redirect_with_error_ticket(&state, &base, OauthChannel::Bind, err).await,
            None => oauth_error_html(err),
        };
    };
    let Some(st) = q.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return match ui_base {
            Some(base) => {
                redirect_with_error_ticket(
                    &state,
                    &base,
                    OauthChannel::Bind,
                    GithubIdentityError::InvalidState,
                )
                .await
            }
            None => oauth_error_html(GithubIdentityError::InvalidState),
        };
    };

    match state.github.handle_oauth_callback(code, st).await {
        Ok(OauthCallbackOutcome::Bound(data)) => match ui_base {
            Some(base) => {
                let payload = build_bind_success_payload(&data);
                redirect_with_ticket(&state, &base, "bind_success", &payload).await
            }
            None => html_response(StatusCode::OK, render_bind_success_page(&data)),
        },
        Ok(OauthCallbackOutcome::ShortCode(data)) => match ui_base {
            Some(base) => {
                let payload = build_bind_short_code_payload(&data);
                redirect_with_ticket(&state, &base, "bind_short_code", &payload).await
            }
            None => html_response(StatusCode::OK, render_short_code_page(&data)),
        },
        Err(err) => match ui_base {
            Some(base) => redirect_with_error_ticket(&state, &base, OauthChannel::Bind, err).await,
            None => oauth_error_html(err),
        },
    }
}

/// `GET /api/oauth/meta`：返回脱敏的 OAuth 双通道元数据与生效校验规则（供 Cloudflare 前端渲染）。
async fn handle_oauth_meta(State(state): State<HostState>) -> (StatusCode, HeaderMap, String) {
    let verify_cfg = &state.config.github_verify;
    let cap = verify_cfg.max_checked_repos.max(1);
    let target_repos = if verify_cfg.include_dynamic_repos {
        match state.github_verify.list_repos().await {
            Ok(list) => list.effective_repos,
            Err(err) => {
                tracing::warn!(error = %err, "failed to load dynamic github verify repos for /api/oauth/meta");
                verify_cfg
                    .normalized_target_repos()
                    .into_iter()
                    .take(cap)
                    .collect()
            }
        }
    } else {
        verify_cfg
            .normalized_target_repos()
            .into_iter()
            .take(cap)
            .collect()
    };

    let base = state
        .config
        .server
        .public_base_url
        .as_deref()
        .map(str::trim)
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty());
    let (bind_url, verify_url) = match base {
        Some(b) => (
            format!("{b}/oauth/github/start"),
            format!("{b}/oauth/github-verify/start"),
        ),
        None => (
            "/oauth/github/start".to_owned(),
            "/oauth/github-verify/start".to_owned(),
        ),
    };

    let body = json!({
        "bot_name": resolve_bot_name(&state),
        "github_enabled": state.config.github.enabled,
        "github_verify_enabled": verify_cfg.enabled,
        "start_urls": {
            "bind": bind_url,
            "verify": verify_url,
        },
        "verify_rules": {
            "public_repos_min": verify_cfg.public_repos_min,
            "recent_days": verify_cfg.recent_days,
            "recent_activity_min": verify_cfg.recent_activity_min,
            "target_repos": target_repos,
        }
    });

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    (StatusCode::OK, headers, body.to_string())
}

#[derive(Debug, Deserialize)]
struct OauthResultRequest {
    ticket: String,
}

/// `POST /api/oauth/result`：一次性原子消费 OAuth UI Ticket 并返回脱敏展示 JSON。
async fn handle_oauth_result(
    State(state): State<HostState>,
    req: RawRequest,
) -> (StatusCode, HeaderMap, String) {
    let raw_body = match req.into_limited_bytes(OAUTH_RESULT_MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
                return result_json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "请求体超过允许大小限制。",
                );
            }
            return result_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_ticket",
                "校验凭证格式无效。",
            );
        }
    };

    let Ok(parsed) = serde_json::from_slice::<OauthResultRequest>(&raw_body) else {
        return result_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_ticket",
            "校验凭证格式无效。",
        );
    };

    match state.store.consume_oauth_ui_ticket(&parsed.ticket).await {
        Ok(OauthUiTicketConsumeOutcome::InvalidFormat) => result_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_ticket",
            "校验凭证格式无效。",
        ),
        Ok(OauthUiTicketConsumeOutcome::NotFound) => result_json_error(
            StatusCode::NOT_FOUND,
            "not_found",
            "校验凭证不存在或已失效，请返回 QQ 重新发起。",
        ),
        Ok(OauthUiTicketConsumeOutcome::ExpiredOrUsed) => result_json_error(
            StatusCode::GONE,
            "expired_or_used",
            "该结果页仅支持查看一次且 60 秒内有效，请返回 QQ 重新发起或使用 /gh check 查询状态。",
        ),
        Ok(OauthUiTicketConsumeOutcome::Consumed {
            kind,
            payload_json,
            created_at,
        }) => {
            let Ok(data) = serde_json::from_str::<Value>(&payload_json) else {
                tracing::error!(kind = %kind, "stored oauth_ui_ticket payload_json is corrupted");
                return result_json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "结果数据解析失败，请返回 QQ 重新发起。",
                );
            };
            let body = json!({
                "kind": kind,
                "bot_name": resolve_bot_name(&state),
                "issued_at": created_at,
                "data": data,
            });
            result_json_response(StatusCode::OK, &body)
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to consume oauth_ui_ticket");
            result_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "校验凭证服务暂时不可用，请稍后重试。",
            )
        }
    }
}

/// 校验透传 `state` 格式：仅允许 `1..=160` 位 `[A-Za-z0-9_-]`，杜绝 CRLF 与参数注入。
#[must_use]
pub(crate) fn is_valid_oauth_state(raw: &str) -> bool {
    let len = raw.len();
    (1..=160).contains(&len)
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// 构造 `302 Found` 引导页跳转响应，仅透传白名单内的 `state`、`mode`、`theme`。
#[must_use]
pub(crate) fn redirect_to_guide(
    ui_base: &str,
    path: &str,
    state: Option<&str>,
    mode: Option<&str>,
    theme: Option<&str>,
) -> (StatusCode, HeaderMap, String) {
    let base = ui_base.trim_end_matches('/');
    let mut query_parts: Vec<String> = Vec::with_capacity(3);
    if let Some(st) = state.map(str::trim).filter(|s| is_valid_oauth_state(s)) {
        query_parts.push(format!("state={st}"));
    }
    if let Some(m) = sanitize_mode(mode) {
        query_parts.push(format!("mode={m}"));
    }
    if let Some(t) = sanitize_theme(theme) {
        query_parts.push(format!("theme={t}"));
    }

    let location = if query_parts.is_empty() {
        format!("{base}{path}")
    } else {
        format!("{base}{path}?{}", query_parts.join("&"))
    };
    try_redirect_response(&location).unwrap_or_else(|| fallback_error_redirect(base))
}

/// 将只读核验回调结果写入 60s 一次性 ticket 并返回 `302 Found` → `{ui_base}/result#t=<ticket>`。
pub(crate) async fn redirect_with_verify_outcome(
    state: &HostState,
    ui_base: &str,
    out: &VerifyCallbackOutcome,
    join_gate_unmuted: bool,
) -> (StatusCode, HeaderMap, String) {
    let kind = if out.record.passed {
        if out.short_code.is_some() {
            "verify_pass_short_code"
        } else {
            "verify_pass"
        }
    } else {
        "verify_fail"
    };
    let payload = build_verify_payload(out, join_gate_unmuted);
    redirect_with_ticket(state, ui_base, kind, &payload).await
}

/// 将脱敏错误写入 60s 一次性 ticket 并返回 `302 Found` → `{ui_base}/result#t=<ticket>`。
pub(crate) async fn redirect_with_error_ticket(
    state: &HostState,
    ui_base: &str,
    channel: OauthChannel,
    err: GithubIdentityError,
) -> (StatusCode, HeaderMap, String) {
    let payload = build_error_payload(channel, &err);
    redirect_with_ticket(state, ui_base, "error", &payload).await
}

async fn redirect_with_ticket(
    state: &HostState,
    ui_base: &str,
    kind: &str,
    payload: &Value,
) -> (StatusCode, HeaderMap, String) {
    let base = ui_base.trim_end_matches('/');
    let serialized = match serde_json::to_string(payload) {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(kind = %kind, error = %err, "failed to serialize oauth_ui_ticket payload");
            return fallback_error_redirect(base);
        }
    };

    match state
        .store
        .create_oauth_ui_ticket(kind, &serialized, DEFAULT_OAUTH_UI_TICKET_TTL_SECS)
        .await
    {
        Ok(raw_ticket) => {
            let location = format!("{base}/result#t={raw_ticket}");
            try_redirect_response(&location).unwrap_or_else(|| fallback_error_redirect(base))
        }
        Err(err) => {
            tracing::error!(kind = %kind, error = %err, "failed to persist oauth_ui_ticket");
            fallback_error_redirect(base)
        }
    }
}

fn fallback_error_redirect(ui_base: &str) -> (StatusCode, HeaderMap, String) {
    let location = format!(
        "{}/result#err=internal_error",
        ui_base.trim_end_matches('/')
    );
    let mut headers = redirect_security_headers();
    if let Ok(val) = HeaderValue::from_str(&location) {
        headers.insert(header::LOCATION, val);
    }
    (StatusCode::FOUND, headers, String::new())
}

/// 构造带完整安全头（`no-store`、`no-referrer`、`security_headers()`）的 `302 Found` 零 body 响应。
#[must_use]
pub(crate) fn try_redirect_response(location: &str) -> Option<(StatusCode, HeaderMap, String)> {
    if location.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    let val = HeaderValue::from_str(location).ok()?;
    let mut headers = redirect_security_headers();
    headers.insert(header::LOCATION, val);
    Some((StatusCode::FOUND, headers, String::new()))
}

fn redirect_security_headers() -> HeaderMap {
    let mut headers = security_header_map();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers
}

/// 解析对外展示的机器人名称：优先 `github_verify.bot_display_name` / `github.bot_display_name` / `"ExampleBot"`。
#[must_use]
pub(crate) fn resolve_bot_name(state: &HostState) -> String {
    let verify_name = state.config.github_verify.bot_display_name.trim();
    let github_name = state
        .config
        .github
        .bot_display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if !verify_name.is_empty() && verify_name != DEFAULT_VERIFY_CONFIG_BOT_NAME {
        return verify_name.to_owned();
    }
    if let Some(name) = github_name {
        return name.to_owned();
    }
    if !verify_name.is_empty() {
        return verify_name.to_owned();
    }
    DEFAULT_FALLBACK_BOT_NAME.to_owned()
}

fn sanitize_mode(raw: Option<&str>) -> Option<&'static str> {
    match raw.map(str::trim) {
        Some("direct") => Some("direct"),
        Some("short_code") => Some("short_code"),
        _ => None,
    }
}

fn sanitize_theme(raw: Option<&str>) -> Option<&'static str> {
    match raw.map(str::trim) {
        Some("light") => Some("light"),
        Some("dark") => Some("dark"),
        _ => None,
    }
}
