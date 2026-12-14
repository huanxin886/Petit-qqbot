use std::collections::HashSet;

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
    ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD, ORIGIN, VARY,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};

use crate::core::error::{ErrorRenderer, KastronError, finalize_response};
use crate::core::spec::BuildError;
use crate::core::types::{RawRequestTarget, RequestId};

/// 内置通用 CORS 安全策略配置。
///
/// 构建期强校验拒绝 `allow_any_origin` / `"*"` 与 `allow_credentials == true` 的不安全组合；
/// 运行期由 Edge 统一承担 `OPTIONS` 预检短路（早于路由匹配与 `AuthGate`）及全路径错误响应头注入。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorsConfig {
    pub allowed_origins: Vec<String>,
    pub allow_any_origin: bool,
    pub allowed_methods: Vec<Method>,
    pub allowed_headers: Vec<String>,
    pub expose_headers: Vec<String>,
    pub allow_credentials: bool,
    pub max_age_secs: Option<u64>,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            allow_any_origin: false,
            allowed_methods: vec![
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::HEAD,
                Method::OPTIONS,
            ],
            allowed_headers: Vec::new(),
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: None,
        }
    }
}

impl CorsConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow_origin(mut self, origin: impl Into<String>) -> Self {
        self.allowed_origins.push(origin.into());
        self
    }

    pub fn allowed_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_origins = origins.into_iter().map(Into::into).collect();
        self
    }

    pub fn allow_any_origin(mut self, allow: bool) -> Self {
        self.allow_any_origin = allow;
        self
    }

    pub fn allowed_methods<I>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = Method>,
    {
        self.allowed_methods = methods.into_iter().collect();
        self
    }

    pub fn allowed_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_headers = headers.into_iter().map(Into::into).collect();
        self
    }

    pub fn expose_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.expose_headers = headers.into_iter().map(Into::into).collect();
        self
    }

    pub fn allow_credentials(mut self, allow: bool) -> Self {
        self.allow_credentials = allow;
        self
    }

    pub fn max_age_secs(mut self, secs: u64) -> Self {
        self.max_age_secs = Some(secs);
        self
    }
}

/// 构建期校验 CORS 配置，阻断违反 Fetch 安全模型或可能注入非法响应头的配置。
pub(crate) fn validate_cors_config(cors: &CorsConfig) -> Result<(), BuildError> {
    if cors.allow_any_origin && cors.allow_credentials {
        return Err(BuildError::InvalidConfig {
            field: "cors",
            reason: "allow_any_origin cannot be enabled together with allow_credentials".to_owned(),
        });
    }

    for origin in &cors.allowed_origins {
        let trimmed = origin.trim();
        if trimmed.is_empty() || trimmed != origin.as_str() {
            return Err(BuildError::InvalidConfig {
                field: "cors.allowed_origins",
                reason: format!(
                    "origin '{origin}' must not be empty or contain surrounding spaces"
                ),
            });
        }
        if trimmed == "*" {
            if cors.allow_credentials {
                return Err(BuildError::InvalidConfig {
                    field: "cors.allowed_origins",
                    reason: "wildcard '*' origin cannot be combined with allow_credentials"
                        .to_owned(),
                });
            }
            continue;
        }
        if !is_valid_origin_literal(trimmed) {
            return Err(BuildError::InvalidConfig {
                field: "cors.allowed_origins",
                reason: format!(
                    "origin '{origin}' must be a valid 'scheme://host[:port]' literal without path"
                ),
            });
        }
    }

    // Fetch 规范在携带凭据的预检中不将 `Access-Control-Allow-Methods: *` 视为通配符，
    // 构建期直接拒绝该组合以避免运行期静默失效或安全边界误解。
    if cors.allow_credentials && cors.allowed_methods.iter().any(|m| m.as_str() == "*") {
        return Err(BuildError::InvalidConfig {
            field: "cors.allowed_methods",
            reason: "wildcard '*' method cannot be combined with allow_credentials".to_owned(),
        });
    }

    validate_header_name_list(
        "cors.allowed_headers",
        &cors.allowed_headers,
        cors.allow_credentials,
    )?;
    validate_header_name_list(
        "cors.expose_headers",
        &cors.expose_headers,
        cors.allow_credentials,
    )?;

    Ok(())
}

fn is_valid_origin_literal(origin: &str) -> bool {
    if origin.is_empty()
        || origin.bytes().any(|b| b <= 0x20 || b >= 0x7F)
        || HeaderValue::from_str(origin).is_err()
    {
        return false;
    }
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'\\' | b'@'))
    {
        return false;
    }
    true
}

fn validate_header_name_list(
    field: &'static str,
    headers: &[String],
    allow_credentials: bool,
) -> Result<(), BuildError> {
    for raw in headers {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(BuildError::InvalidConfig {
                field,
                reason: "header name must not be empty".to_owned(),
            });
        }
        if trimmed == "*" {
            if allow_credentials {
                return Err(BuildError::InvalidConfig {
                    field,
                    reason: "wildcard '*' header cannot be combined with allow_credentials"
                        .to_owned(),
                });
            }
            continue;
        }
        if HeaderName::from_bytes(trimmed.to_ascii_lowercase().as_bytes()).is_err()
            || HeaderValue::from_str(trimmed).is_err()
        {
            return Err(BuildError::InvalidConfig {
                field,
                reason: format!("invalid HTTP header name '{raw}'"),
            });
        }
    }
    Ok(())
}

/// 请求 `Origin` 头的匹配评估结果（在 Edge 入口一次性求值，供成功与所有错误路径复用）。
#[derive(Clone, Debug)]
pub(crate) enum CorsOriginDecision {
    Absent,
    Disallowed,
    Allowed(HeaderValue),
}

/// 预检请求处理结果。
#[derive(Debug)]
pub(crate) enum PreflightOutcome {
    Allowed(Response),
    ForbiddenOrigin,
    ForbiddenRequest,
}

/// 预编译的只读运行期 CORS 规则，避免每次请求重复拼接静态响应头。
#[derive(Clone, Debug)]
pub(crate) struct CompiledCors {
    allowed_origins: HashSet<String>,
    allow_any_origin: bool,
    allow_credentials: bool,
    allowed_methods: Vec<Method>,
    allow_methods_header: Option<HeaderValue>,
    allowed_headers_lower: HashSet<String>,
    allow_any_header: bool,
    allow_headers_header: Option<HeaderValue>,
    expose_headers_header: Option<HeaderValue>,
    max_age_header: Option<HeaderValue>,
}

impl CompiledCors {
    pub(crate) fn compile(cfg: &CorsConfig) -> Self {
        let mut allow_any_origin = cfg.allow_any_origin;
        let mut allowed_origins = HashSet::with_capacity(cfg.allowed_origins.len());
        for origin in &cfg.allowed_origins {
            if origin == "*" {
                allow_any_origin = true;
            } else {
                allowed_origins.insert(origin.clone());
            }
        }

        let allow_methods_header = if cfg.allowed_methods.is_empty() {
            None
        } else {
            let joined = cfg
                .allowed_methods
                .iter()
                .map(Method::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            HeaderValue::from_str(&joined).ok()
        };

        let mut allow_any_header = false;
        let mut allowed_headers_lower = HashSet::with_capacity(cfg.allowed_headers.len());
        let mut allowed_headers_display = Vec::with_capacity(cfg.allowed_headers.len());
        for h in &cfg.allowed_headers {
            let trimmed = h.trim();
            if trimmed == "*" {
                allow_any_header = true;
            } else {
                let lower = trimmed.to_ascii_lowercase();
                if allowed_headers_lower.insert(lower) {
                    allowed_headers_display.push(trimmed.to_owned());
                }
            }
        }
        let allow_headers_header = if allow_any_header {
            Some(HeaderValue::from_static("*"))
        } else if allowed_headers_display.is_empty() {
            None
        } else {
            HeaderValue::from_str(&allowed_headers_display.join(", ")).ok()
        };

        let expose_headers_header = if cfg.expose_headers.is_empty() {
            None
        } else {
            let joined = cfg
                .expose_headers
                .iter()
                .map(|h| h.trim())
                .collect::<Vec<_>>()
                .join(", ");
            HeaderValue::from_str(&joined).ok()
        };

        let max_age_header = cfg
            .max_age_secs
            .and_then(|secs| HeaderValue::from_str(&secs.to_string()).ok());

        Self {
            allowed_origins,
            allow_any_origin,
            allow_credentials: cfg.allow_credentials,
            allowed_methods: cfg.allowed_methods.clone(),
            allow_methods_header,
            allowed_headers_lower,
            allow_any_header,
            allow_headers_header,
            expose_headers_header,
            max_age_header,
        }
    }

    /// 评估入站请求的 `Origin` 头；多头或含非法字节一律判为不允许。
    pub(crate) fn evaluate_origin(&self, headers: &HeaderMap) -> CorsOriginDecision {
        let mut iter = headers.get_all(ORIGIN).iter();
        let Some(first) = iter.next() else {
            return CorsOriginDecision::Absent;
        };
        if iter.next().is_some() {
            return CorsOriginDecision::Disallowed;
        }
        let Ok(raw) = first.to_str() else {
            return CorsOriginDecision::Disallowed;
        };
        if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return CorsOriginDecision::Disallowed;
        }

        if self.allow_any_origin {
            return CorsOriginDecision::Allowed(HeaderValue::from_static("*"));
        }
        if self.allowed_origins.contains(raw) {
            if let Ok(val) = HeaderValue::from_str(raw) {
                return CorsOriginDecision::Allowed(val);
            }
        }
        CorsOriginDecision::Disallowed
    }

    /// 若当前请求为 CORS 预检请求，直接生成终态 `204`/`403` 响应供 Edge 在路由与 AuthGate 之前短路返回。
    pub(crate) fn render_preflight_response(
        &self,
        method: &Method,
        headers: &HeaderMap,
        origin_decision: &CorsOriginDecision,
        renderer: &dyn ErrorRenderer,
        request_id: &RequestId,
        raw_target: &RawRequestTarget,
    ) -> Option<Response> {
        let preflight = self.try_handle_preflight(method, headers, origin_decision)?;
        let rendered = match preflight {
            PreflightOutcome::Allowed(res) => {
                finalize_response(res, renderer, method, Some(request_id), Some(raw_target))
            }
            PreflightOutcome::ForbiddenOrigin => {
                let placeholder =
                    KastronError::forbidden("cors origin not allowed").into_response();
                let mut res = finalize_response(
                    placeholder,
                    renderer,
                    method,
                    Some(request_id),
                    Some(raw_target),
                );
                append_vary_tokens(res.headers_mut(), &["Origin"]);
                res
            }
            PreflightOutcome::ForbiddenRequest => {
                let placeholder =
                    KastronError::forbidden("cors preflight request not allowed").into_response();
                let mut res = finalize_response(
                    placeholder,
                    renderer,
                    method,
                    Some(request_id),
                    Some(raw_target),
                );
                append_vary_tokens(
                    res.headers_mut(),
                    &[
                        "Origin",
                        "Access-Control-Request-Method",
                        "Access-Control-Request-Headers",
                    ],
                );
                res
            }
        };
        Some(rendered)
    }

    /// 检测是否为合法 CORS 预检请求（`OPTIONS` + 存在 `Origin` + 存在 `Access-Control-Request-Method`）并生成短路决策。
    pub(crate) fn try_handle_preflight(
        &self,
        method: &Method,
        headers: &HeaderMap,
        origin_decision: &CorsOriginDecision,
    ) -> Option<PreflightOutcome> {
        if *method != Method::OPTIONS {
            return None;
        }
        if matches!(origin_decision, CorsOriginDecision::Absent) {
            return None;
        }
        let mut req_method_iter = headers.get_all(ACCESS_CONTROL_REQUEST_METHOD).iter();
        let first_req_method = req_method_iter.next()?;

        let allow_origin = match origin_decision {
            CorsOriginDecision::Allowed(val) => val,
            CorsOriginDecision::Disallowed => return Some(PreflightOutcome::ForbiddenOrigin),
            CorsOriginDecision::Absent => return None,
        };

        if req_method_iter.next().is_some() {
            return Some(PreflightOutcome::ForbiddenRequest);
        }
        let Ok(req_method_str) = first_req_method.to_str() else {
            return Some(PreflightOutcome::ForbiddenRequest);
        };
        let Ok(req_method) = Method::from_bytes(req_method_str.trim().as_bytes()) else {
            return Some(PreflightOutcome::ForbiddenRequest);
        };
        if !self.allowed_methods.contains(&req_method) {
            return Some(PreflightOutcome::ForbiddenRequest);
        }

        if !self.check_requested_headers(headers) {
            return Some(PreflightOutcome::ForbiddenRequest);
        }

        let mut res = Response::new(Body::empty());
        *res.status_mut() = StatusCode::NO_CONTENT;
        let out = res.headers_mut();
        out.insert(ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin.clone());
        if let Some(methods) = &self.allow_methods_header {
            out.insert(ACCESS_CONTROL_ALLOW_METHODS, methods.clone());
        }
        if let Some(allow_hdrs) = &self.allow_headers_header {
            out.insert(ACCESS_CONTROL_ALLOW_HEADERS, allow_hdrs.clone());
        }
        if self.allow_credentials {
            out.insert(
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if let Some(max_age) = &self.max_age_header {
            out.insert(ACCESS_CONTROL_MAX_AGE, max_age.clone());
        }
        append_vary_tokens(
            out,
            &[
                "Origin",
                "Access-Control-Request-Method",
                "Access-Control-Request-Headers",
            ],
        );

        Some(PreflightOutcome::Allowed(res))
    }

    fn check_requested_headers(&self, headers: &HeaderMap) -> bool {
        for raw_val in headers.get_all(ACCESS_CONTROL_REQUEST_HEADERS) {
            let Ok(text) = raw_val.to_str() else {
                return false;
            };
            for part in text.split(',') {
                let token = part.trim();
                if token.is_empty() {
                    continue;
                }
                let lower = token.to_ascii_lowercase();
                if HeaderName::from_bytes(lower.as_bytes()).is_err() {
                    return false;
                }
                if !self.allow_any_header && !self.allowed_headers_lower.contains(&lower) {
                    return false;
                }
            }
        }
        true
    }

    /// 为普通请求（含 4xx/5xx 错误响应）注入 CORS 响应头并无损追加 `Vary: Origin`。
    pub(crate) fn apply_actual_headers(
        &self,
        headers: &mut HeaderMap,
        origin_decision: &CorsOriginDecision,
    ) {
        match origin_decision {
            CorsOriginDecision::Allowed(allow_origin) => {
                headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin.clone());
                if self.allow_credentials {
                    headers.insert(
                        ACCESS_CONTROL_ALLOW_CREDENTIALS,
                        HeaderValue::from_static("true"),
                    );
                }
                if let Some(expose) = &self.expose_headers_header {
                    headers.insert(ACCESS_CONTROL_EXPOSE_HEADERS, expose.clone());
                }
                append_vary_tokens(headers, &["Origin"]);
            }
            CorsOriginDecision::Disallowed => {
                append_vary_tokens(headers, &["Origin"]);
            }
            CorsOriginDecision::Absent => {
                // 显式白名单模式下响应头会随 Origin 变化，即使当前请求不含 Origin 也必须标记 Vary: Origin，
                // 防止 CDN / 代理共享缓存把无 ACAO 头的响应错误返回给后续跨源请求。
                if !self.allow_any_origin {
                    append_vary_tokens(headers, &["Origin"]);
                }
            }
        }
    }
}

/// 无损追加 `Vary` 头令牌并合并去重，绝不覆盖 handler 或中间件已设置的 `Vary` 值。
///
/// 合并为单个逗号分隔头值（RFC 9110 §5.3），确保调用 `headers.get(VARY)` 与 `get_all(VARY)`
/// 均能观测到完整令牌集合。
pub(crate) fn append_vary_tokens(headers: &mut HeaderMap, tokens: &[&str]) {
    let mut merged: Vec<String> = Vec::new();
    for existing in headers.get_all(VARY) {
        if let Ok(text) = existing.to_str() {
            for part in text.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() && !merged.iter().any(|m| m.eq_ignore_ascii_case(trimmed)) {
                    merged.push(trimmed.to_owned());
                }
            }
        }
    }
    for &tok in tokens {
        if !merged.iter().any(|m| m.eq_ignore_ascii_case(tok)) {
            merged.push(tok.to_owned());
        }
    }
    if merged.is_empty() {
        return;
    }
    if let Ok(val) = HeaderValue::from_str(&merged.join(", ")) {
        headers.insert(VARY, val);
    }
}
