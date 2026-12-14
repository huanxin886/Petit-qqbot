//! Sidecar 插件运行时 [`PluginRuntime`]：环境加载、WS 双向事件循环、自动心跳与优雅停机。

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use bot_rpc_schema::{
    CronTriggerParams, EventDispatchParams, EventGuardParams, HostShutdownParams,
    HostShutdownResult, HttpForwardParams, PROTOCOL_VERSION, PluginHeartbeatParams,
    PluginHeartbeatResult, PluginHelloParams, PluginHelloResult, PluginRegisterResult, RpcError,
    RpcFrame, RpcRequest, RpcResponse, WebhookGithubParams, env_keys, methods,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tracing::{debug, info, warn};

use crate::builder::PluginApp;
use crate::client::{HEADER_PLUGIN_ID, HostClient, OutboundMessage, PendingMap};
use crate::error::SdkError;

const SDK_NAME: &str = "bot-plugin-sdk-rust";
const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");
const OUTBOUND_CHANNEL_CAPACITY: usize = 256;
const MIN_HEARTBEAT_MS: u64 = 500;
/// 停机排空期间拒绝新入站请求使用的 JSON-RPC 服务端错误码。
const SHUTTING_DOWN_ERROR_CODE: i32 = -32000;

/// 宿主注入的 Sidecar 运行时环境配置（`Debug` 脱敏 `plugin_token`）。
#[derive(Clone)]
pub struct PluginEnvConfig {
    pub plugin_id: String,
    pub rpc_ws_url: String,
    pub media_http_url: String,
    pub plugin_token: String,
    pub data_dir: PathBuf,
    pub tmp_dir: PathBuf,
}

impl PluginEnvConfig {
    /// 从当前进程环境变量加载。
    pub fn from_env() -> Result<Self, SdkError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// 通过自定义查找函数加载（便于测试在不修改进程全局环境的情况下构造）。
    pub fn from_lookup<F>(lookup: F) -> Result<Self, SdkError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let read_required = |name: &'static str| -> Result<String, SdkError> {
            lookup(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .ok_or(SdkError::MissingEnv { name })
        };

        Ok(Self {
            plugin_id: read_required(env_keys::BOT_PLUGIN_ID)?,
            rpc_ws_url: read_required(env_keys::BOT_RPC_WS_URL)?,
            media_http_url: read_required(env_keys::BOT_MEDIA_HTTP_URL)?,
            plugin_token: read_required(env_keys::BOT_PLUGIN_TOKEN)?,
            data_dir: PathBuf::from(read_required(env_keys::BOT_PLUGIN_DATA_DIR)?),
            tmp_dir: PathBuf::from(read_required(env_keys::BOT_PLUGIN_TMP_DIR)?),
        })
    }
}

impl fmt::Debug for PluginEnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginEnvConfig")
            .field("plugin_id", &self.plugin_id)
            .field("rpc_ws_url", &self.rpc_ws_url)
            .field("media_http_url", &self.media_http_url)
            .field("plugin_token", &"[REDACTED]")
            .field("data_dir", &self.data_dir)
            .field("tmp_dir", &self.tmp_dir)
            .finish()
    }
}

/// [`PluginRuntime::run`] 正常退出时的摘要信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownSummary {
    /// 是否由宿主显式发送 `host.shutdown` 触发优雅退出。
    pub graceful: bool,
    /// 宿主附带的停机原因。
    pub reason: Option<String>,
}

/// Sidecar 插件运行时入口。
#[derive(Debug, Clone)]
pub struct PluginRuntime {
    config: PluginEnvConfig,
}

impl PluginRuntime {
    /// 读取宿主注入的 6 个 `BOT_*` 环境变量构造运行时。
    pub fn from_env() -> Result<Self, SdkError> {
        Ok(Self {
            config: PluginEnvConfig::from_env()?,
        })
    }

    /// 使用显式配置构造运行时（适合集成测试或自定义启动器）。
    #[must_use]
    pub const fn new(config: PluginEnvConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub const fn config(&self) -> &PluginEnvConfig {
        &self.config
    }

    /// 连接宿主 WebSocket，完成 `plugin.hello` + `plugin.register` 握手，启动心跳并进入事件循环。
    ///
    /// 收到 `host.shutdown` 时自动回复 `{"ack": true}`，等待在途任务在 `grace_period_ms` 内排空并优雅退出。
    pub async fn run(&self, app: PluginApp) -> Result<ShutdownSummary, SdkError> {
        let mut ws_req = self.config.rpc_ws_url.as_str().into_client_request()?;
        let bearer = HeaderValue::from_str(&format!("Bearer {}", self.config.plugin_token))
            .map_err(|e| SdkError::InvalidConfig(format!("invalid plugin token header: {e}")))?;
        let plugin_hdr = HeaderValue::from_str(&self.config.plugin_id)
            .map_err(|e| SdkError::InvalidConfig(format!("invalid plugin_id header: {e}")))?;
        ws_req.headers_mut().insert("Authorization", bearer);
        ws_req.headers_mut().insert(HEADER_PLUGIN_ID, plugin_hdr);

        let (ws_stream, _) = connect_async(ws_req).await?;
        let (mut ws_sink, mut ws_source) = ws_stream.split();

        let (outbound_tx, mut outbound_rx) =
            mpsc::channel::<OutboundMessage>(OUTBOUND_CHANNEL_CAPACITY);
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let http = reqwest::Client::builder()
            .timeout(app.rpc_timeout)
            .build()?;
        let client = HostClient::new(
            self.config.clone(),
            http,
            outbound_tx.clone(),
            Arc::clone(&pending),
            app.rpc_timeout,
        );

        let writer_handle = tokio::spawn(async move {
            while let Some(msg) = outbound_rx.recv().await {
                match msg {
                    OutboundMessage::Frame(frame) => {
                        let Ok(text) = serde_json::to_string(&frame) else {
                            continue;
                        };
                        if ws_sink.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                    OutboundMessage::Pong(payload) => {
                        if ws_sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    OutboundMessage::Close => {
                        let _ = ws_sink.send(Message::Close(None)).await;
                        let _ = ws_sink.close().await;
                        break;
                    }
                }
            }
        });

        let app = Arc::new(app);
        let in_flight = Arc::new(AtomicU32::new(0));
        let drained_notify = Arc::new(Notify::new());
        let (shutdown_tx, mut shutdown_rx) = watch::channel::<Option<HostShutdownParams>>(None);

        let reader_pending = Arc::clone(&pending);
        let reader_outbound = outbound_tx.clone();
        let reader_client = client.clone();
        let reader_app = Arc::clone(&app);
        let reader_in_flight = Arc::clone(&in_flight);
        let reader_drained = Arc::clone(&drained_notify);
        let reader_shutdown_tx = shutdown_tx.clone();
        let reader_stop = Arc::new(Notify::new());
        let reader_stop_bg = Arc::clone(&reader_stop);

        let reader_handle = tokio::spawn(async move {
            let mut shutting_down = false;
            loop {
                let item = tokio::select! {
                    _ = reader_stop_bg.notified() => break,
                    next = ws_source.next() => next,
                };
                let Some(item) = item else {
                    break;
                };
                let msg = match item {
                    Ok(m) => m,
                    Err(err) => {
                        warn!(error = %err, "WebSocket read failed");
                        break;
                    }
                };

                match msg {
                    Message::Text(text) => {
                        let frame: RpcFrame = match serde_json::from_str(&text) {
                            Ok(f) => f,
                            Err(err) => {
                                warn!(error = %err, "ignoring invalid JSON-RPC frame from host");
                                continue;
                            }
                        };
                        match frame {
                            RpcFrame::Response(resp) => {
                                // 排空期必须继续派发 Response，避免在途 handler 反向 RPC 悬空报错。
                                if let Some(tx) = reader_pending.lock().await.remove(&resp.id) {
                                    let _ = tx.send(resp);
                                }
                            }
                            RpcFrame::Request(req) => {
                                if req.method == methods::HOST_SHUTDOWN {
                                    let params: HostShutdownParams = serde_json::from_value(
                                        req.params,
                                    )
                                    .unwrap_or(HostShutdownParams {
                                        reason: String::new(),
                                        grace_period_ms: 5_000,
                                    });
                                    if let Some(id) = req.id {
                                        let ack = RpcResponse::ok(
                                            id,
                                            serde_json::to_value(HostShutdownResult { ack: true })
                                                .unwrap_or(Value::Null),
                                        );
                                        let _ = reader_outbound
                                            .send(OutboundMessage::Frame(RpcFrame::Response(ack)))
                                            .await;
                                    }
                                    if !shutting_down {
                                        shutting_down = true;
                                        let _ = reader_shutdown_tx.send(Some(params));
                                    }
                                    continue;
                                }

                                if shutting_down {
                                    if let Some(id) = req.id {
                                        let err_resp = RpcResponse::err(
                                            id,
                                            RpcError::new(
                                                SHUTTING_DOWN_ERROR_CODE,
                                                "shutting down",
                                            ),
                                        );
                                        let _ = reader_outbound
                                            .send(OutboundMessage::Frame(RpcFrame::Response(
                                                err_resp,
                                            )))
                                            .await;
                                    }
                                    continue;
                                }

                                // 并发派生处理器，确保回调内可继续通过同一 WS 发起 `HostClient` 请求而不死锁。
                                spawn_inbound_request(
                                    req,
                                    reader_client.clone(),
                                    Arc::clone(&reader_app),
                                    reader_outbound.clone(),
                                    Arc::clone(&reader_in_flight),
                                    Arc::clone(&reader_drained),
                                );
                            }
                            RpcFrame::Notification(notif) => {
                                if notif.method == methods::HOST_SHUTDOWN {
                                    let params: HostShutdownParams = serde_json::from_value(
                                        notif.params,
                                    )
                                    .unwrap_or(HostShutdownParams {
                                        reason: String::new(),
                                        grace_period_ms: 5_000,
                                    });
                                    if !shutting_down {
                                        shutting_down = true;
                                        let _ = reader_shutdown_tx.send(Some(params));
                                    }
                                    continue;
                                }
                                debug!(method = %notif.method, "received host notification");
                            }
                        }
                    }
                    Message::Ping(payload) => {
                        let _ = reader_outbound.send(OutboundMessage::Pong(payload)).await;
                    }
                    Message::Close(_) => break,
                    Message::Binary(_) | Message::Pong(_) | Message::Frame(_) => {}
                }
            }

            // 唤醒所有仍在等待中的 RPC 调用，避免挂死至超时。
            reader_pending.lock().await.clear();
        });

        // 1. 握手：plugin.hello
        let hello_params = PluginHelloParams {
            plugin_id: self.config.plugin_id.clone(),
            token: self.config.plugin_token.clone(),
            protocol_version: PROTOCOL_VERSION.to_owned(),
            sdk_name: SDK_NAME.to_owned(),
            sdk_version: SDK_VERSION.to_owned(),
            plugin_version: app.plugin_version.clone(),
        };
        let hello: PluginHelloResult = client.call(methods::PLUGIN_HELLO, &hello_params).await?;
        client
            .set_granted_capabilities(hello.granted_capabilities.clone())
            .await;
        info!(
            plugin_id = %self.config.plugin_id,
            host_version = %hello.host_version,
            granted = hello.granted_capabilities.len(),
            "plugin.hello handshake succeeded"
        );

        // 2. 注册路由与订阅：plugin.register
        let reg_res: PluginRegisterResult = client
            .call(methods::PLUGIN_REGISTER, &app.registration)
            .await?;
        for w in &reg_res.warnings {
            warn!(plugin_id = %self.config.plugin_id, warning = %w, "plugin.register warning");
        }

        // 2.5 异步执行就绪钩子（不阻塞心跳启动与事件主循环，且计入 in_flight 避免停机中途截断）
        if let Some(on_ready) = app.on_ready_handler.clone() {
            let ready_client = client.clone();
            let ready_in_flight = Arc::clone(&in_flight);
            let ready_drained = Arc::clone(&drained_notify);
            ready_in_flight.fetch_add(1, Ordering::AcqRel);
            tokio::spawn(async move {
                on_ready(ready_client).await;
                if ready_in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
                    ready_drained.notify_waiters();
                }
            });
        }

        // 3. 启动自动心跳协程
        let hb_interval = Duration::from_millis(hello.heartbeat_interval_ms.max(MIN_HEARTBEAT_MS));
        let hb_client = client.clone();
        let hb_in_flight = Arc::clone(&in_flight);
        let mut hb_shutdown = shutdown_rx.clone();
        let heartbeat_handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(hb_interval);
            ticker.tick().await; // 跳过首次立即触发
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let params = PluginHeartbeatParams {
                            in_flight: Some(hb_in_flight.load(Ordering::Relaxed)),
                        };
                        if let Err(err) = hb_client.call::<_, PluginHeartbeatResult>(methods::PLUGIN_HEARTBEAT, &params).await {
                            warn!(error = %err, "plugin.heartbeat failed");
                            break;
                        }
                    }
                    changed = hb_shutdown.changed() => {
                        if changed.is_err() || hb_shutdown.borrow().is_some() {
                            break;
                        }
                    }
                }
            }
        });

        // 4. 等待宿主下发 host.shutdown 或底层连接先断开
        let mut reader_handle = reader_handle;
        let mut reader_finished = false;
        let shutdown_params = if let Some(params) = shutdown_rx.borrow_and_update().clone() {
            Some(params)
        } else {
            tokio::select! {
                _ = &mut reader_handle => {
                    reader_finished = true;
                    shutdown_rx.borrow_and_update().clone()
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_ok() {
                        shutdown_rx.borrow_and_update().clone()
                    } else {
                        None
                    }
                }
            }
        };
        heartbeat_handle.abort();

        let summary = if let Some(params) = shutdown_params {
            let grace = Duration::from_millis(params.grace_period_ms);
            wait_in_flight_drain(&in_flight, &drained_notify, grace).await;
            ShutdownSummary {
                graceful: true,
                reason: if params.reason.is_empty() {
                    None
                } else {
                    Some(params.reason)
                },
            }
        } else {
            ShutdownSummary {
                graceful: false,
                reason: None,
            }
        };

        // FIFO 队尾投递 Close，确保 `{ "ack": true }` 与排空期在途 handler 响应均已写完并 flush。
        let _ = outbound_tx.send(OutboundMessage::Close).await;
        let _ = writer_handle.await;

        // 在途排空且 Close 发出后，再通知读循环退出并清理残留 pending。
        if !reader_finished {
            reader_stop.notify_one();
            let _ = reader_handle.await;
        }
        pending.lock().await.clear();

        Ok(summary)
    }
}

fn spawn_inbound_request(
    req: RpcRequest,
    client: HostClient,
    app: Arc<PluginApp>,
    outbound_tx: mpsc::Sender<OutboundMessage>,
    in_flight: Arc<AtomicU32>,
    drained_notify: Arc<Notify>,
) {
    let Some(id) = req.id else {
        return;
    };
    in_flight.fetch_add(1, Ordering::AcqRel);
    tokio::spawn(async move {
        let outcome = dispatch_host_request(&app, client, &req.method, req.params).await;
        let resp = match outcome {
            Ok(val) => RpcResponse::ok(id, val),
            Err(err) => RpcResponse::err(id, err),
        };
        let _ = outbound_tx
            .send(OutboundMessage::Frame(RpcFrame::Response(resp)))
            .await;

        if in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            drained_notify.notify_waiters();
        }
    });
}

async fn dispatch_host_request(
    app: &PluginApp,
    client: HostClient,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    match method {
        methods::EVENT_GUARD => {
            let p: EventGuardParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let r = app.handle_guard(client, p).await?;
            serde_json::to_value(r).map_err(|e| RpcError::internal(e.to_string()))
        }
        methods::EVENT_DISPATCH => {
            let p: EventDispatchParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let r = app.handle_dispatch(client, p).await?;
            serde_json::to_value(r).map_err(|e| RpcError::internal(e.to_string()))
        }
        methods::CRON_TRIGGER => {
            let p: CronTriggerParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let r = app.handle_cron(client, p).await?;
            serde_json::to_value(r).map_err(|e| RpcError::internal(e.to_string()))
        }
        methods::HTTP_FORWARD => {
            let p: HttpForwardParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let r = app.handle_http(client, p).await?;
            serde_json::to_value(r).map_err(|e| RpcError::internal(e.to_string()))
        }
        methods::WEBHOOK_GITHUB => {
            let p: WebhookGithubParams = serde_json::from_value(params)
                .map_err(|e| RpcError::invalid_params(e.to_string()))?;
            let r = app.handle_github_webhook(client, p).await?;
            serde_json::to_value(r).map_err(|e| RpcError::internal(e.to_string()))
        }
        other => Err(RpcError::method_not_found(other)),
    }
}

async fn wait_in_flight_drain(in_flight: &AtomicU32, notify: &Notify, grace: Duration) {
    if in_flight.load(Ordering::Acquire) == 0 || grace.is_zero() {
        return;
    }
    let _ = tokio::time::timeout(grace, async {
        while in_flight.load(Ordering::Acquire) > 0 {
            notify.notified().await;
        }
    })
    .await;
}
