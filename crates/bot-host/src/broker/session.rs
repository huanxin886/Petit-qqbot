//! Sidecar WebSocket 单连接生命周期管理（Upgrade 验签、`plugin.hello` 握手、严格发前钩子写循环与断连清理）。

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bot_rpc_schema::{
    Capability, PROTOCOL_VERSION, PluginHelloParams, PluginHelloResult, RpcError, RpcFrame, RpcId,
    RpcResponse, error_codes, methods,
};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

use super::{
    DEFAULT_RPC_BURST, DEFAULT_RPC_RATE_PER_SEC, OUTBOUND_QUEUE_CAP, OutboundItem, PendingMap,
    PluginConnection, RpcRateLimiter, WsBroker, handlers,
};
use crate::state::{HOST_VERSION, HostState};

impl WsBroker {
    pub(super) async fn handle_tcp(
        self,
        stream: TcpStream,
        state: HostState,
    ) -> Result<(), String> {
        let mut authed_plugin: Option<String> = None;
        let supervisor = state.supervisor.clone();

        let ws_stream =
            tokio_tungstenite::accept_hdr_async(stream, |req: &Request, resp: Response| {
                if req.uri().path() != "/internal/rpc" {
                    return Err(reject_upgrade(404, "not found"));
                }
                let plugin_id = req
                    .headers()
                    .get("x-plugin-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let bearer = req
                    .headers()
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                match (plugin_id, bearer) {
                    (Some(pid), Some(tok)) if supervisor.verify_session_token(pid, tok) => {
                        authed_plugin = Some(pid.to_owned());
                        Ok(resp)
                    }
                    _ => Err(reject_upgrade(401, "unauthorized")),
                }
            })
            .await
            .map_err(|e| e.to_string())?;

        let plugin_id =
            authed_plugin.ok_or_else(|| "missing authenticated plugin_id".to_owned())?;
        let manifest = state
            .supervisor
            .manifest(&plugin_id)
            .ok_or_else(|| format!("manifest missing for `{plugin_id}`"))?;
        let granted_set: Arc<HashSet<Capability>> =
            Arc::new(manifest.capabilities.iter().copied().collect());
        let rpc_timeout = Duration::from_millis(manifest.limits.rpc_timeout_ms.max(200));

        let (mut ws_sink, mut ws_source) = ws_stream.split();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<OutboundItem>(OUTBOUND_QUEUE_CAP);

        // 写任务严格按序在 `ws_sink.send(...)` 之前执行 `before_send` 授权登记，杜绝插件抢跑早于缓存查询。
        let writer_task = tokio::spawn(async move {
            while let Some(item) = outbound_rx.recv().await {
                if let Some(hook) = item.before_send {
                    hook();
                }
                if ws_sink.send(item.msg).await.is_err() {
                    break;
                }
            }
        });

        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let close_notify = Arc::new(Notify::new());
        let mut active_generation: Option<u64> = None;
        let limiter = Arc::new(Mutex::new(RpcRateLimiter::new(
            DEFAULT_RPC_BURST,
            DEFAULT_RPC_RATE_PER_SEC,
        )));

        loop {
            let incoming = tokio::select! {
                _ = close_notify.notified() => break,
                next = ws_source.next() => {
                    let Some(item) = next else { break };
                    item
                }
            };
            let msg = match incoming {
                Ok(m) => m,
                Err(_) => break,
            };
            match msg {
                Message::Ping(data) => {
                    let _ = outbound_tx
                        .send(OutboundItem::plain(Message::Pong(data)))
                        .await;
                }
                Message::Pong(_) => {}
                Message::Close(_) => break,
                Message::Binary(_) => {
                    let err = RpcResponse::err(
                        RpcId::Number(0),
                        RpcError::new(
                            error_codes::INVALID_REQUEST,
                            "binary frames are not supported; use POST BOT_MEDIA_HTTP_URL",
                        ),
                    );
                    send_response(&outbound_tx, err).await;
                }
                Message::Text(text) => {
                    let frame: RpcFrame = match serde_json::from_str(&text) {
                        Ok(f) => f,
                        Err(e) => {
                            let err = RpcResponse::err(
                                RpcId::Number(0),
                                RpcError::new(
                                    error_codes::PARSE_ERROR,
                                    format!("invalid JSON: {e}"),
                                ),
                            );
                            send_response(&outbound_tx, err).await;
                            continue;
                        }
                    };

                    match frame {
                        RpcFrame::Response(resp) => {
                            let waiter = pending
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(&resp.id);
                            if let Some(tx) = waiter {
                                let _ = tx.send(resp);
                            }
                        }
                        RpcFrame::Notification(_) => {}
                        RpcFrame::Request(req) => {
                            let Some(req_id) = req.id.clone() else {
                                continue;
                            };

                            let Some(generation) = active_generation else {
                                if req.method != methods::PLUGIN_HELLO {
                                    send_response(
                                        &outbound_tx,
                                        RpcResponse::err(
                                            req_id,
                                            RpcError::new(
                                                error_codes::UNAUTHORIZED,
                                                "first RPC frame must be `plugin.hello`",
                                            ),
                                        ),
                                    )
                                    .await;
                                    break;
                                }
                                match handle_hello(&state, &plugin_id, &manifest, req.params) {
                                    Ok(res) => {
                                        let gen_id =
                                            self.next_generation.fetch_add(1, Ordering::Relaxed);
                                        active_generation = Some(gen_id);
                                        let conn = PluginConnection {
                                            generation: gen_id,
                                            outbound_tx: outbound_tx.clone(),
                                            pending: Arc::clone(&pending),
                                            rpc_timeout,
                                            http_enabled: Arc::new(AtomicBool::new(false)),
                                            close_notify: Arc::clone(&close_notify),
                                        };
                                        let replaced = self
                                            .connections
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                                            .insert(plugin_id.clone(), conn);
                                        if let Some(old) = replaced {
                                            old.pending
                                                .lock()
                                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                                .clear();
                                            let _ = old.outbound_tx.try_send(OutboundItem::plain(
                                                Message::Close(None),
                                            ));
                                            old.close_notify.notify_waiters();
                                        }
                                        state.supervisor.mark_running(&plugin_id);
                                        let val = serde_json::to_value(res).unwrap_or_default();
                                        send_response(&outbound_tx, RpcResponse::ok(req_id, val))
                                            .await;
                                    }
                                    Err(err) => {
                                        send_response(&outbound_tx, RpcResponse::err(req_id, err))
                                            .await;
                                        break;
                                    }
                                }
                                continue;
                            };

                            if !self.is_current_generation(&plugin_id, generation) {
                                send_response(
                                    &outbound_tx,
                                    RpcResponse::err(
                                        req_id,
                                        RpcError::new(
                                            error_codes::UNAUTHORIZED,
                                            "stale plugin WS session superseded by newer connection",
                                        ),
                                    ),
                                )
                                .await;
                                break;
                            }

                            let allowed = limiter
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .allow(Instant::now());
                            if !allowed {
                                send_response(
                                    &outbound_tx,
                                    RpcResponse::err(
                                        req_id,
                                        RpcError::new(
                                            error_codes::RATE_LIMITED,
                                            "plugin RPC rate limit exceeded",
                                        ),
                                    ),
                                )
                                .await;
                                continue;
                            }

                            let broker_ref = self.clone();
                            let st = state.clone();
                            let pid = plugin_id.clone();
                            let mf = manifest.clone();
                            let caps = Arc::clone(&granted_set);
                            let tx = outbound_tx.clone();
                            tokio::spawn(async move {
                                if !broker_ref.is_current_generation(&pid, generation) {
                                    send_response(
                                        &tx,
                                        RpcResponse::err(
                                            req_id,
                                            RpcError::new(
                                                error_codes::UNAUTHORIZED,
                                                "stale plugin WS session superseded by newer connection",
                                            ),
                                        ),
                                    )
                                    .await;
                                    return;
                                }
                                let resp = match handlers::dispatch_sidecar_rpc(
                                    &st, &pid, generation, &mf, &caps, req,
                                )
                                .await
                                {
                                    Ok(val) => RpcResponse::ok(req_id, val),
                                    Err(err) => RpcResponse::err(req_id, err),
                                };
                                send_response(&tx, resp).await;
                            });
                        }
                    }
                }
                Message::Frame(_) => {}
            }
        }

        let was_current = if let Some(gen_id) = active_generation {
            let mut guard = self
                .connections
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .get(&plugin_id)
                .is_some_and(|c| c.generation == gen_id)
            {
                guard.remove(&plugin_id);
                true
            } else {
                false
            }
        } else {
            false
        };
        if was_current {
            state.router.unregister_plugin(&plugin_id);
            state
                .cron
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove_plugin_jobs(&plugin_id);
        }
        pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        drop(outbound_tx);
        let _ = writer_task.await;
        Ok(())
    }
}

fn handle_hello(
    state: &HostState,
    expected_plugin_id: &str,
    manifest: &bot_rpc_schema::PluginManifest,
    raw_params: serde_json::Value,
) -> Result<PluginHelloResult, RpcError> {
    let params: PluginHelloParams = serde_json::from_value(raw_params)
        .map_err(|e| RpcError::invalid_params(format!("invalid plugin.hello params: {e}")))?;

    if params.plugin_id != expected_plugin_id {
        return Err(RpcError::new(
            error_codes::UNAUTHORIZED,
            "plugin.hello plugin_id does not match X-Plugin-Id header",
        ));
    }
    if !state
        .supervisor
        .verify_session_token(&params.plugin_id, &params.token)
    {
        return Err(RpcError::new(
            error_codes::UNAUTHORIZED,
            "invalid plugin session token",
        ));
    }
    if params.protocol_version != PROTOCOL_VERSION {
        return Err(RpcError::invalid_params(format!(
            "unsupported protocol_version `{}`, expected `{PROTOCOL_VERSION}`",
            params.protocol_version
        )));
    }

    Ok(PluginHelloResult {
        host_version: HOST_VERSION.to_owned(),
        protocol_version: PROTOCOL_VERSION.to_owned(),
        granted_capabilities: manifest.capabilities.clone(),
        heartbeat_interval_ms: manifest.limits.heartbeat_interval_ms,
        bot_ids: state.bot_ids(),
    })
}

async fn send_response(tx: &mpsc::Sender<OutboundItem>, resp: RpcResponse) {
    if let Ok(text) = serde_json::to_string(&RpcFrame::Response(resp)) {
        let _ = tx.send(OutboundItem::plain(Message::Text(text))).await;
    }
}

fn reject_upgrade(status: u16, msg: &str) -> ErrorResponse {
    http::Response::builder()
        .status(status)
        .body(Some(msg.to_owned()))
        .expect("static upgrade error response")
}
