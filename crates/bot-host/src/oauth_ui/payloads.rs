//! OAuth UI 脱敏展示 JSON payload 构造与安全头 / 内联 HTML 响应辅助函数。
//!
//! 严禁在本模块任何输出中写入 `access_token`、`refresh_token`、`client_secret` 或原始内部堆栈。

use bot_core::unix_to_rfc3339;
use bot_identity_github::{
    BindSuccessPageData, ErrorPageData, ErrorPageKind, GithubIdentityError, ShortCodePageData,
    VerifyCallbackOutcome, render_error_page, security_headers,
};
use chrono::{SecondsFormat, Utc};
use http::header::{self, HeaderName};
use kastron::{HeaderMap, HeaderValue, StatusCode};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::OauthChannel;

const GITHUB_AVATAR_PREFIX: &str = "https://avatars.githubusercontent.com/";

pub(super) fn sanitize_avatar_url(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.starts_with(GITHUB_AVATAR_PREFIX)
        && !trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

pub(super) fn build_bind_success_payload(data: &BindSuccessPageData) -> Value {
    let mut obj = Map::new();
    obj.insert("github_login".to_owned(), json!(data.github_login));
    obj.insert("github_id".to_owned(), json!(data.github_id));
    if let Some(avatar) = sanitize_avatar_url(data.avatar_url.as_deref()) {
        obj.insert("avatar_url".to_owned(), json!(avatar));
    }
    obj.insert(
        "bound_at".to_owned(),
        json!(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)),
    );
    obj.insert("masked_openid".to_owned(), json!(data.masked_openid));
    obj.insert("bot_id".to_owned(), json!(data.bot_id));
    obj.insert("scopes".to_owned(), json!(data.scopes));
    obj.insert("auto_close_secs".to_owned(), json!(data.auto_close_secs));
    Value::Object(obj)
}

pub(super) fn build_bind_short_code_payload(data: &ShortCodePageData) -> Value {
    let mut obj = Map::new();
    obj.insert("github_login".to_owned(), json!(data.github_login));
    if let Some(avatar) = sanitize_avatar_url(data.avatar_url.as_deref()) {
        obj.insert("avatar_url".to_owned(), json!(avatar));
    }
    let command = format!("{} {}", data.command_prefix, data.short_code);
    obj.insert("short_code".to_owned(), json!(data.short_code));
    obj.insert("command".to_owned(), json!(command));
    obj.insert("expires_in_secs".to_owned(), json!(data.ttl_secs));
    obj.insert(
        "expires_at".to_owned(),
        json!(unix_to_rfc3339(data.expires_at_unix)),
    );
    obj.insert("max_attempts".to_owned(), json!(data.max_attempts));
    Value::Object(obj)
}

pub(super) fn build_verify_payload(out: &VerifyCallbackOutcome, join_gate_unmuted: bool) -> Value {
    let rec = &out.record;
    let page = &out.page;
    let mut obj = Map::new();
    obj.insert("github_login".to_owned(), json!(rec.github_login));
    obj.insert("github_id".to_owned(), json!(rec.github_id));
    if let Some(avatar) = sanitize_avatar_url(rec.avatar_url.as_deref()) {
        obj.insert("avatar_url".to_owned(), json!(avatar));
    }
    obj.insert("passed".to_owned(), json!(rec.passed));
    obj.insert("pass_reason".to_owned(), json!(rec.pass_reason));
    obj.insert("path_a_passed".to_owned(), json!(rec.path_a_passed));
    obj.insert("path_b_passed".to_owned(), json!(rec.path_b_passed));
    obj.insert("public_repos".to_owned(), json!(rec.public_repos));
    obj.insert("public_repos_min".to_owned(), json!(page.public_repos_min));
    obj.insert("recent_days".to_owned(), json!(rec.recent_days));
    obj.insert("recent_pr_count".to_owned(), json!(rec.recent_pr_count));
    obj.insert(
        "recent_issue_count".to_owned(),
        json!(rec.recent_issue_count),
    );
    obj.insert(
        "recent_activity_min".to_owned(),
        json!(page.recent_activity_min),
    );
    obj.insert("checked_repos".to_owned(), json!(rec.checked_repos));
    obj.insert("matched_repos".to_owned(), json!(rec.matched_repos));
    obj.insert("verified_at".to_owned(), json!(rec.verified_at));
    if join_gate_unmuted {
        obj.insert("join_gate_unmuted".to_owned(), json!(true));
    }

    if rec.passed {
        if let Some(code) = out.short_code.as_deref() {
            obj.insert("short_code".to_owned(), json!(code));
            obj.insert(
                "command".to_owned(),
                json!(format!("/gh verify-confirm {code}")),
            );
            obj.insert(
                "expires_in_secs".to_owned(),
                json!(page.short_code_ttl_secs),
            );
            if let Some(exp_unix) = page.short_code_expires_at_unix {
                obj.insert("expires_at".to_owned(), json!(unix_to_rfc3339(exp_unix)));
            }
            obj.insert("max_attempts".to_owned(), json!(page.max_attempts));
        }
    } else {
        obj.insert("hints".to_owned(), json!(build_verify_fail_hints(out)));
    }

    Value::Object(obj)
}

fn build_verify_fail_hints(out: &VerifyCallbackOutcome) -> Vec<String> {
    let rec = &out.record;
    let page = &out.page;
    let mut hints = Vec::new();
    let recent_total = rec.recent_pr_count.saturating_add(rec.recent_issue_count);

    if rec.public_repos < page.public_repos_min {
        hints.push(format!(
            "当前公开仓库为 {} 个，路径 A 至少需要 {} 个公开仓库。",
            rec.public_repos, page.public_repos_min
        ));
    }
    if recent_total < page.recent_activity_min {
        hints.push(format!(
            "近 {} 天公开 PR / Issue 合计 {} 次，路径 A 至少需要 {} 次。",
            rec.recent_days, recent_total, page.recent_activity_min
        ));
    }
    if !rec.checked_repos.is_empty() {
        hints.push(
            "也可以前往任一绑定仓库点亮 Star，或提交 1 次公开 PR / Issue 通过路径 B。".to_owned(),
        );
    }
    hints.push("满足任意一条路径后，返回 QQ 发送 /gh verify 重新校验即可。".to_owned());
    hints
}

pub(super) fn build_error_payload(channel: OauthChannel, err: &GithubIdentityError) -> Value {
    let retry_cmd = match channel {
        OauthChannel::Bind => "/github bind",
        OauthChannel::Verify => "/gh verify",
    };
    let (code, title, message, hint) = match err {
        GithubIdentityError::InvalidState => (
            "invalid_state",
            "请求无法校验",
            "该授权链接已过期、已使用或状态无效，请勿重复刷新页面。".to_owned(),
            format!("请返回 QQ 发送 {retry_cmd} 重新获取链接。"),
        ),
        GithubIdentityError::OauthDenied(_) => (
            "oauth_denied",
            "已取消授权",
            "你取消了 GitHub 授权，或 GitHub 未返回有效授权码。".to_owned(),
            format!("如需继续，请返回 QQ 发送 {retry_cmd} 并确认同意授权。"),
        ),
        GithubIdentityError::ShortCodeLocked => (
            "short_code_locked",
            "确认码已锁定",
            "连续输入错误次数达到上限，本次确认码已自动作废。".to_owned(),
            format!("请返回 QQ 发送 {retry_cmd} 重新生成 6 位确认码。"),
        ),
        GithubIdentityError::Disabled => (
            "channel_disabled",
            "通道暂未启用",
            match channel {
                OauthChannel::Bind => "管理员尚未启用 GitHub 账号绑定通道。".to_owned(),
                OauthChannel::Verify => "管理员尚未启用只读 GitHub 活跃度校验通道。".to_owned(),
            },
            "请联系机器人管理员完成配置后再试。".to_owned(),
        ),
        _ => (
            "service_unavailable",
            "服务暂时不可用",
            "连接 GitHub 或处理请求时遇到临时异常，未保存任何凭据。".to_owned(),
            format!("请稍后返回 QQ 发送 {retry_cmd} 重试，或附参考码联系管理员。"),
        ),
    };
    let request_id = format!("req_{}", &Uuid::new_v4().simple().to_string()[..12]);
    json!({
        "code": code,
        "title": title,
        "message": message,
        "hint": hint,
        "request_id": request_id,
    })
}

pub(super) fn result_json_error(
    status: StatusCode,
    error: &str,
    message: &str,
) -> (StatusCode, HeaderMap, String) {
    result_json_response(status, &json!({ "error": error, "message": message }))
}

pub(super) fn result_json_response(
    status: StatusCode,
    body: &Value,
) -> (StatusCode, HeaderMap, String) {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    (status, headers, body.to_string())
}

/// 将 `bot_identity_github::security_headers()` 转换为 `http::HeaderMap`。
#[must_use]
pub(crate) fn security_header_map() -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (k, v) in security_headers() {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, val);
        }
    }
    headers
}

/// 构造带完整安全响应头的内联 HTML 响应（仅在 `oauth_ui_base_url` 未配置时使用）。
#[must_use]
pub(crate) fn html_response(status: StatusCode, html: String) -> (StatusCode, HeaderMap, String) {
    let mut headers = security_header_map();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    (status, headers, html)
}

/// 构造脱敏内联 HTML 错误页响应（仅在 `oauth_ui_base_url` 未配置时使用）。
#[must_use]
pub(crate) fn oauth_error_html(err: GithubIdentityError) -> (StatusCode, HeaderMap, String) {
    let (status, kind) = match err {
        GithubIdentityError::InvalidState => (StatusCode::BAD_REQUEST, ErrorPageKind::InvalidState),
        GithubIdentityError::OauthDenied(_) => {
            (StatusCode::BAD_REQUEST, ErrorPageKind::OauthDenied)
        }
        GithubIdentityError::ShortCodeLocked => (
            StatusCode::TOO_MANY_REQUESTS,
            ErrorPageKind::ShortCodeLocked,
        ),
        GithubIdentityError::Disabled => (
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorPageKind::ServiceUnavailable,
        ),
        _ => (StatusCode::BAD_GATEWAY, ErrorPageKind::ServiceUnavailable),
    };
    let request_id = format!("req_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let html = render_error_page(&ErrorPageData {
        kind,
        title_override: None,
        detail_override: None,
        request_id,
    });
    html_response(status, html)
}
