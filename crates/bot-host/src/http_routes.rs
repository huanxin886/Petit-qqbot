//! 公网 Kastron HTTP 路由：健康检查、QQ/GitHub Webhook、OAuth HTML 页、签名媒体与 `/ext` 插件转发。

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use bot_core::{
    METRIC_ERRORS, METRIC_MSG_RECEIVED, METRIC_SKIPPED, constant_time_eq_str, sha256_hex,
};
use bot_identity_github::verify_github_webhook_signature;
use bot_rpc_schema::{
    Capability, EventEnvelope, HttpForwardParams, HttpForwardResult, WebhookGithubParams,
    WebhookGithubResult, methods,
};
use bytes::Bytes;
use chrono::Utc;
use http::header::{self, HeaderName};
use kastron::{
    AccessPolicy, ApiOk, HeaderMap, HeaderValue, KastronAppBuilder, KastronError, KastronPath,
    KastronQuery, KastronResult, RawRequest, RouteSpec, State, StatusCode,
};
use qq_official_client::{
    HEADER_BOT_APPID, HEADER_SIGNATURE, HEADER_TIMESTAMP, sign_callback_verify, verify_bot_appid,
    verify_webhook_request,
};
use qq_official_types::{HttpCallbackAck, WebhookOpcode, WebhookPayload};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::state::{HOST_VERSION, HostState};

/// 注册全部公网公开 HTTP 路由到 `KastronAppBuilder`。
pub fn mount_public_routes(
    builder: KastronAppBuilder<HostState>,
    max_body_bytes: usize,
) -> KastronAppBuilder<HostState> {
    let webhook_limit = max_body_bytes.min(2 * 1024 * 1024);

    builder
        .route(
            RouteSpec::get("host.health", "/health", AccessPolicy::public()),
            handle_health,
        )
        .route(
            RouteSpec::post("webhook.qq", "/webhook/qq/{bot_id}", AccessPolicy::public())
                .max_body_bytes(webhook_limit),
            handle_qq_webhook,
        )
        .route(
            RouteSpec::post("webhook.github", "/webhook/github", AccessPolicy::public())
                .max_body_bytes(webhook_limit),
            handle_github_webhook,
        )
        .route(
            RouteSpec::get("media.signed", "/media/{media_id}", AccessPolicy::public()),
            handle_signed_media,
        )
        .route(
            RouteSpec::get(
                "ext.forward.get",
                "/ext/{plugin_id}/{*path}",
                AccessPolicy::public(),
            ),
            handle_ext_forward,
        )
        .route(
            RouteSpec::post(
                "ext.forward.post",
                "/ext/{plugin_id}/{*path}",
                AccessPolicy::public(),
            )
            .max_body_bytes(max_body_bytes),
            handle_ext_forward,
        )
        .route(
            RouteSpec::put(
                "ext.forward.put",
                "/ext/{plugin_id}/{*path}",
                AccessPolicy::public(),
            )
            .max_body_bytes(max_body_bytes),
            handle_ext_forward,
        )
        .route(
            RouteSpec::patch(
                "ext.forward.patch",
                "/ext/{plugin_id}/{*path}",
                AccessPolicy::public(),
            )
            .max_body_bytes(max_body_bytes),
            handle_ext_forward,
        )
        .route(
            RouteSpec::delete(
                "ext.forward.delete",
                "/ext/{plugin_id}/{*path}",
                AccessPolicy::public(),
            )
            .max_body_bytes(max_body_bytes),
            handle_ext_forward,
        )
}

async fn handle_health(State(state): State<HostState>) -> ApiOk<Value> {
    let statuses = state.supervisor.list_statuses();
    let active_plugins = statuses
        .iter()
        .filter(|s| matches!(s.state, bot_supervisor::PluginState::Running))
        .count();
    ApiOk::new(json!({
        "status": "ok",
        "version": HOST_VERSION,
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "bots": state.bots.len(),
        "plugins_total": statuses.len(),
        "plugins_running": active_plugins,
        "connected_sidecars": state.broker.connected_plugins().len(),
    }))
}

/// `POST /webhook/qq/{bot_id}`：原始字节 Ed25519 验签 + `X-Bot-Appid` 交叉校验 + 毫秒级 ACK。
///
/// 直接返回 raw JSON `(StatusCode, HeaderMap, String)`，确保 `op=13` 与 `op=12` 严格匹配
/// QQ 官方协议顶层字段，不引入任何外层封装。
async fn handle_qq_webhook(
    State(state): State<HostState>,
    KastronPath(bot_id): KastronPath<String>,
    req: RawRequest,
) -> KastronResult<(StatusCode, HeaderMap, String)> {
    let Some(bot) = state.bots.get(&bot_id) else {
        return Err(KastronError::new(
            StatusCode::NOT_FOUND,
            "bot_not_found",
            format!("unknown or disabled bot `{bot_id}`"),
        ));
    };

    let sig_hex = header_str(req.headers(), HEADER_SIGNATURE)
        .unwrap_or("")
        .to_owned();
    let timestamp = header_str(req.headers(), HEADER_TIMESTAMP)
        .unwrap_or("")
        .to_owned();
    let header_appid = header_str(req.headers(), HEADER_BOT_APPID).map(ToOwned::to_owned);

    verify_bot_appid(&bot.app_id, header_appid.as_deref())
        .map_err(|_| KastronError::unauthorized("X-Bot-Appid mismatch"))?;

    let limit = req.effective_hard_limit().min(2 * 1024 * 1024);
    let raw_body = req.into_limited_bytes(limit).await?;
    let now = Utc::now();
    let has_sig = !sig_hex.is_empty();
    let has_ts = !timestamp.is_empty();

    // 兼容 QQ 官方 `op=13` 回调地址校验样例：
    // - 若请求体解析为 `op=13` 且未携带签名头，允许校验 challenge 字段边界后直接签名响应；
    // - 若 `op=13` 携带了任意签名头，仍严格执行 Ed25519 + timestamp 验签；
    // - `op=0`（Dispatch）、其他所有 opcode 及非法 JSON 一律先强制验签再处理。
    let parsed_payload = serde_json::from_slice::<WebhookPayload>(&raw_body);
    let is_callback_verify = parsed_payload
        .as_ref()
        .is_ok_and(|p| p.op == WebhookOpcode::CallbackVerify);

    if (!is_callback_verify || has_sig || has_ts)
        && verify_webhook_request(
            bot.app_secret.as_str(),
            &sig_hex,
            &timestamp,
            &raw_body,
            now.timestamp(),
            state.config.server.webhook_max_skew_secs,
        )
        .is_err()
    {
        // 公网未认证 401 绝不触发 SQLite 持久化写事务，防止匿名扫描挤占单写者写队列。
        tracing::warn!(
            bot_id = %bot.id,
            "rejected QQ webhook request: invalid Ed25519 signature or timestamp"
        );
        return Err(KastronError::unauthorized(
            "invalid QQ webhook Ed25519 signature or timestamp",
        ));
    }

    let payload = parsed_payload
        .map_err(|e| KastronError::bad_request(format!("invalid webhook JSON: {e}")))?;

    match payload.op {
        WebhookOpcode::CallbackVerify => {
            let challenge = payload
                .parse_callback_verify()
                .map_err(|e| KastronError::bad_request(format!("invalid op=13 payload: {e}")))?;
            if challenge.plain_token.is_empty()
                || challenge.event_ts.is_empty()
                || challenge.plain_token.len() > 128
                || challenge.event_ts.len() > 128
            {
                return Err(KastronError::bad_request(
                    "op=13 plain_token and event_ts must be non-empty and <= 128 bytes",
                ));
            }
            let resp = sign_callback_verify(
                bot.app_secret.as_str(),
                &challenge.plain_token,
                &challenge.event_ts,
            );
            raw_json_response(StatusCode::OK, &resp)
        }
        WebhookOpcode::Dispatch => {
            // 先非阻塞预留有界队列槽位：队列满时在写入 `event_dedup` 之前即返回 503，
            // 彻底避免静默丢消息、污染永久去重表或谎称 `200 op=12`。
            let permit = match state.event_tx.try_reserve() {
                Ok(p) => p,
                Err(_) => {
                    record_webhook_metric(&state, &bot.id, METRIC_ERRORS);
                    tracing::warn!(bot_id = %bot.id, "inbound webhook queue full; rejecting with 503");
                    return Err(KastronError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "queue_full",
                        "inbound webhook queue is full",
                    ));
                }
            };

            let event = payload.parse_event();
            let event_id = payload
                .id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| event.msg_id().map(ToOwned::to_owned))
                .or_else(|| event.interaction_id().map(ToOwned::to_owned))
                .unwrap_or_else(|| format!("sha:{}", &sha256_hex(&raw_body)[..24]));

            // 控制去重写库在 QQ 官方 3s ACK 期限之内（1500ms 超时返回 503 触发腾讯安全重试）。
            let dedup_res = tokio::time::timeout(
                Duration::from_millis(1_500),
                state
                    .store
                    .record_event_if_new(&bot.id, &event_id, now.timestamp()),
            )
            .await;
            let is_new = match dedup_res {
                Ok(Ok(flag)) => flag,
                Ok(Err(e)) => {
                    record_webhook_metric(&state, &bot.id, METRIC_ERRORS);
                    tracing::error!(bot_id = %bot.id, error = %e, "event_dedup write failed");
                    return Err(KastronError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "dedup_unavailable",
                        "failed to persist event dedup state",
                    ));
                }
                Err(_) => {
                    record_webhook_metric(&state, &bot.id, METRIC_ERRORS);
                    tracing::error!(bot_id = %bot.id, event_id = %event_id, "event_dedup write timed out");
                    return Err(KastronError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "dedup_timeout",
                        "event dedup persistence timed out",
                    ));
                }
            };

            if is_new {
                record_webhook_metric(&state, &bot.id, METRIC_MSG_RECEIVED);
                let envelope = EventEnvelope::from_event(
                    bot.id.clone(),
                    bot.app_id.clone(),
                    bot.sandbox,
                    event_id,
                    now.to_rfc3339(),
                    event,
                );
                permit.send(envelope);
            } else {
                drop(permit);
                record_webhook_metric(&state, &bot.id, METRIC_SKIPPED);
                tracing::debug!(bot_id = %bot.id, event_id = %event_id, "duplicate QQ event ignored");
            }

            raw_json_response(StatusCode::OK, &HttpCallbackAck::ok())
        }
        _ => raw_json_response(StatusCode::OK, &HttpCallbackAck::ok()),
    }
}

/// `POST /webhook/github`：原始字节双密钥 `X-Hub-Signature-256` 验签 + delivery 去重 + 转发给订阅插件。
async fn handle_github_webhook(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    if !state.config.github.enabled {
        return Err(KastronError::new(
            StatusCode::NOT_FOUND,
            "github_disabled",
            "GitHub integration is disabled",
        ));
    }
    let primary_secret = state
        .config
        .github
        .resolve_webhook_secret()
        .ok_or_else(|| {
            KastronError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "webhook_secret_missing",
                "GitHub webhook secret is not configured",
            )
        })?;
    let previous_secret = state.config.github.resolve_webhook_secret_previous();

    let sig = header_str(req.headers(), "x-hub-signature-256")
        .unwrap_or("")
        .to_owned();
    let event_name = header_str(req.headers(), "x-github-event")
        .unwrap_or("")
        .to_owned();
    let delivery_id = header_str(req.headers(), "x-github-delivery")
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if event_name.is_empty() {
        return Err(KastronError::bad_request("missing X-GitHub-Event header"));
    }

    let limit = req.effective_hard_limit().min(2 * 1024 * 1024);
    let raw_body = req.into_limited_bytes(limit).await?;

    let valid = verify_github_webhook_signature(
        primary_secret.as_str(),
        previous_secret.as_deref().map(String::as_str),
        &sig,
        &raw_body,
    );
    if !valid {
        return Err(KastronError::unauthorized(
            "invalid GitHub X-Hub-Signature-256 signature",
        ));
    }

    let payload: Value = serde_json::from_slice(&raw_body)
        .map_err(|e| KastronError::bad_request(format!("invalid GitHub webhook JSON: {e}")))?;

    let now = Utc::now();
    let delivery = delivery_id.unwrap_or_else(|| format!("gh:{}", &sha256_hex(&raw_body)[..24]));
    let is_new = state
        .store
        .record_event_if_new("__github__", &delivery, now.timestamp())
        .await
        .map_err(|_| KastronError::internal("failed to persist GitHub delivery dedup"))?;
    if !is_new {
        return Ok(ApiOk::new(json!({ "accepted": true, "duplicate": true })));
    }

    // 发版推送与插件转发互不影响：内部自行 spawn，不阻塞本次 200 返回。
    crate::release_push::on_github_webhook(&state, &event_name, &payload);

    let installation_id = payload
        .get("installation")
        .and_then(|v| v.get("id"))
        .and_then(Value::as_u64);
    let subscribers = state.router.snapshot().github_webhook_plugins(&event_name);
    let rpc_params = WebhookGithubParams {
        delivery_id: delivery,
        event: event_name.clone(),
        installation_id,
        received_at: now.to_rfc3339(),
        payload,
    };

    let count = subscribers.len();
    for plugin_id in subscribers {
        let broker = state.broker.clone();
        let params = rpc_params.clone();
        tokio::spawn(async move {
            if let Err(err) = broker
                .call_plugin::<_, WebhookGithubResult>(&plugin_id, methods::WEBHOOK_GITHUB, &params)
                .await
            {
                tracing::warn!(plugin_id = %plugin_id, error = %err, "failed to forward webhook.github");
            }
        });
    }

    Ok(ApiOk::new(
        json!({ "accepted": true, "forwarded_plugins": count }),
    ))
}

#[derive(Debug, Deserialize)]
struct SignedMediaQuery {
    exp: i64,
    sig: String,
}

async fn handle_signed_media(
    State(state): State<HostState>,
    KastronPath(media_id): KastronPath<String>,
    KastronQuery(q): KastronQuery<SignedMediaQuery>,
) -> KastronResult<(StatusCode, HeaderMap, Bytes)> {
    match state
        .media
        .verify_and_load_signed_media(&media_id, q.exp, &q.sig)
        .await
    {
        Ok((rec, bytes)) => {
            let mut headers = HeaderMap::new();
            let ct = HeaderValue::from_str(&rec.content_type)
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
            headers.insert(header::CONTENT_TYPE, ct);
            headers.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'"),
            );
            headers.insert(
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            );
            headers.insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, max-age=60"),
            );
            Ok((StatusCode::OK, headers, Bytes::from(bytes)))
        }
        Err(bot_core::CoreError::NotFound(msg)) => Err(KastronError::new(
            StatusCode::NOT_FOUND,
            "media_not_found",
            msg,
        )),
        Err(err) => Err(KastronError::forbidden(err.to_string())),
    }
}

async fn handle_ext_forward(
    State(state): State<HostState>,
    KastronPath((plugin_id, rest)): KastronPath<(String, String)>,
    req: RawRequest,
) -> KastronResult<(StatusCode, HeaderMap, Bytes)> {
    if rest.split('/').any(|seg| seg == ".." || seg == ".") || rest.contains('\\') {
        return Err(KastronError::bad_request("invalid extension path"));
    }

    let manifest = state.supervisor.manifest(&plugin_id).ok_or_else(|| {
        KastronError::new(
            StatusCode::NOT_FOUND,
            "plugin_not_found",
            "plugin not found",
        )
    })?;
    if !manifest.enabled || !manifest.has_capability(Capability::HttpMount) {
        return Err(KastronError::forbidden("plugin does not expose HTTP mount"));
    }
    let Some(mount) = &manifest.http_mount else {
        return Err(KastronError::forbidden(
            "plugin missing `[http_mount]` declaration",
        ));
    };

    if mount.require_auth && !verify_optional_admin_bearer(&state, req.headers()) {
        return Err(KastronError::unauthorized(
            "missing or invalid admin bearer token",
        ));
    }

    let method = req.method().as_str().to_ascii_uppercase();
    let method_allowed = if mount.allowed_methods.is_empty() {
        matches!(method.as_str(), "GET" | "POST")
    } else {
        mount
            .allowed_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&method))
    };
    if !method_allowed {
        return Err(KastronError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            format!("HTTP method `{method}` not allowed for plugin `{plugin_id}`"),
        ));
    }

    if !state.broker.is_http_enabled(&plugin_id) {
        return Err(KastronError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "plugin_offline",
            format!("plugin `{plugin_id}` HTTP handler is not connected"),
        ));
    }

    let query = req.uri().query().unwrap_or("").to_owned();
    let mut fwd_headers = BTreeMap::new();
    for (k, v) in req.headers() {
        let lower = k.as_str().to_ascii_lowercase();
        // 剥离 hop-by-hop 头、宿主敏感凭据头与客户端可能伪造的内部鉴权标记头。
        if is_hop_by_hop_header(&lower) || is_stripped_ext_header(&lower) {
            continue;
        }
        if let Ok(s) = v.to_str() {
            fwd_headers.insert(lower, s.to_owned());
        }
    }
    if mount.require_auth {
        fwd_headers.insert("x-hx-auth-verified".to_owned(), "true".to_owned());
    }

    let route_limit = mount
        .max_body_bytes
        .unwrap_or(state.config.server.max_body_bytes);
    let max_bytes = req
        .effective_hard_limit()
        .min(state.config.server.max_body_bytes)
        .min(route_limit);
    let raw_body = req.into_limited_bytes(max_bytes).await?;

    let rpc_params = HttpForwardParams {
        method,
        path: format!("/{rest}"),
        query,
        headers: fwd_headers,
        body_base64: base64::engine::general_purpose::STANDARD.encode(&raw_body),
        remote_addr: None,
    };

    let timeout = Duration::from_millis(manifest.limits.rpc_timeout_ms.max(500));
    let res: HttpForwardResult = state
        .broker
        .call_plugin_with_timeout(&plugin_id, methods::HTTP_FORWARD, &rpc_params, timeout)
        .await
        .map_err(|err| {
            if err.message.contains("timed out") {
                KastronError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "plugin_timeout",
                    "plugin HTTP handler timed out",
                )
            } else {
                KastronError::new(
                    StatusCode::BAD_GATEWAY,
                    "plugin_error",
                    format!("plugin HTTP forward failed: {}", err.message),
                )
            }
        })?;

    let status = StatusCode::from_u16(res.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out_headers = HeaderMap::new();
    for (k, v) in res.headers {
        let lower = k.to_ascii_lowercase();
        if is_hop_by_hop_header(&lower) || lower == "content-length" {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            out_headers.insert(name, val);
        }
    }
    out_headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );

    let out_body = base64::engine::general_purpose::STANDARD
        .decode(res.body_base64.as_bytes())
        .map_err(|_| {
            KastronError::new(
                StatusCode::BAD_GATEWAY,
                "invalid_plugin_response",
                "plugin returned malformed base64 response body",
            )
        })?;

    Ok((status, out_headers, Bytes::from(out_body)))
}

fn verify_optional_admin_bearer(state: &HostState, headers: &HeaderMap) -> bool {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    let mut ok = false;
    for expected in &state.config.server.admin_tokens {
        if constant_time_eq_str(expected.expose_secret(), token) {
            ok = true;
        }
    }
    ok
}

fn raw_json_response<T: serde::Serialize>(
    status: StatusCode,
    payload: &T,
) -> KastronResult<(StatusCode, HeaderMap, String)> {
    let body = serde_json::to_string(payload)
        .map_err(|_| KastronError::internal("failed to encode JSON response"))?;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    Ok((status, headers, body))
}

fn record_webhook_metric(state: &HostState, bot_id: &str, metric_key: &str) {
    if !state.store.try_increment_metric(bot_id, metric_key, 1) {
        tracing::debug!(
            bot_id,
            metric_key,
            "dropped non-blocking webhook metric increment (write queue saturated)"
        );
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
}

fn is_stripped_ext_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "authorization" | "cookie" | "proxy-authorization" | "x-admin-token" | "x-hx-auth-verified"
    )
}

fn is_hop_by_hop_header(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
            | "host"
    )
}
