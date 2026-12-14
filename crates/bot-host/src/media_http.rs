//! 物理隔离的内部回环二进制富媒体上传端点（`POST /internal/media`）。
//!
//! 复用 `KastronServer` 监听独立 `127.0.0.1:0` 回环端口，强制校验
//! `Authorization: Bearer <BOT_PLUGIN_TOKEN>`、`X-Plugin-Id`、`Capability::MediaUpload`、
//! `X-Media-File-Type`、`Content-Type` 白名单与 `max_upload_bytes`。

use std::time::Duration;

use bot_rpc_schema::Capability;
use http::header;
use kastron::{
    AccessPolicy, ApiOk, HeaderMap, KastronApp, KastronError, KastronResult, KastronServer,
    RawRequest, RouteSpec, State, StatusCode,
};
use qq_official_types::FileType;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::state::HostState;

/// 启动独立回环 HTTP 服务承载 `POST /internal/media`。
pub fn spawn_internal_media_server(
    listener: TcpListener,
    state: HostState,
    shutdown_rx: oneshot::Receiver<()>,
) -> JoinHandle<()> {
    let hard_limit = usize::try_from(state.config.media.max_upload_bytes)
        .unwrap_or(10 * 1024 * 1024)
        .max(1024);

    let app_res = KastronApp::builder_with_state::<HostState>()
        .max_body_bytes(hard_limit)
        .route(
            RouteSpec::post(
                "internal.media.upload",
                "/internal/media",
                AccessPolicy::public(),
            )
            .max_body_bytes(hard_limit),
            handle_media_upload,
        )
        .build_with_state(state);

    tokio::spawn(async move {
        let app = match app_res {
            Ok(a) => a,
            Err(err) => {
                tracing::error!(error = %err, "failed to build internal media Kastron app");
                return;
            }
        };
        let res = KastronServer::new(listener, app)
            .drain_timeout(Duration::from_secs(2))
            .run_with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
        if let Err(err) = res {
            tracing::warn!(error = %err, "internal media HTTP server exited with error");
        }
    })
}

async fn handle_media_upload(
    State(state): State<HostState>,
    req: RawRequest,
) -> KastronResult<ApiOk<Value>> {
    let plugin_id = header_str(req.headers(), "x-plugin-id")
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| KastronError::unauthorized("missing X-Plugin-Id header"))?;

    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| KastronError::unauthorized("missing Bearer token"))?;

    if !state.supervisor.verify_session_token(&plugin_id, &token) {
        return Err(KastronError::unauthorized("invalid plugin session token"));
    }

    let manifest = state
        .supervisor
        .manifest(&plugin_id)
        .ok_or_else(|| KastronError::unauthorized("unknown plugin"))?;
    if !manifest.has_capability(Capability::MediaUpload) {
        return Err(KastronError::forbidden(
            "missing required capability: media:upload",
        ));
    }

    let raw_ft = header_str(req.headers(), "x-media-file-type")
        .and_then(|s| s.parse::<u8>().ok())
        .ok_or_else(|| KastronError::bad_request("invalid or missing X-Media-File-Type"))?;
    let file_type = FileType::try_from(raw_ft)
        .map_err(|_| KastronError::bad_request("unsupported X-Media-File-Type (expected 1..=4)"))?;

    let content_type = header_str(req.headers(), "content-type")
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| KastronError::bad_request("missing Content-Type header"))?;
    let filename = header_str(req.headers(), "x-media-filename").map(ToOwned::to_owned);
    let ttl_seconds = header_str(req.headers(), "x-media-ttl-seconds")
        .and_then(|s| s.parse::<u64>().ok());

    let max_bytes = state
        .config
        .media
        .max_upload_bytes
        .min(manifest.limits.max_media_bytes);
    let max_usize = usize::try_from(max_bytes)
        .unwrap_or(usize::MAX)
        .min(req.effective_hard_limit());
    let body = req.into_limited_bytes(max_usize).await?;
    let actual_len = u64::try_from(body.len()).unwrap_or(u64::MAX);
    if actual_len > max_bytes {
        return Err(KastronError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("media size {actual_len} exceeds limit {max_bytes}"),
        ));
    }

    let result = state
        .media
        .store_bytes(
            &plugin_id,
            &body,
            file_type,
            filename.as_deref(),
            &content_type,
            ttl_seconds,
        )
        .await
        .map_err(|err| KastronError::bad_request(err.to_string()))?;

    Ok(ApiOk::new(json!(result)))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
}
