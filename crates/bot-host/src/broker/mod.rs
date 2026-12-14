//! 物理隔离的内部回环 WebSocket JSON-RPC 2.0 Sidecar Broker（`ws://127.0.0.1:<port>/internal/rpc`）。
//!
//! 安全边界：
//! - 仅绑定 `127.0.0.1:0`，绝不暴露于公网 Kastron 端口。
//! - HTTP Upgrade 阶段即强制校验 `Authorization: Bearer <BOT_PLUGIN_TOKEN>` 与 `X-Plugin-Id`。
//! - 首帧必须完成 `plugin.hello` 二次校验（协议版本、令牌与插件 ID 一致），否则拒绝其余 RPC。
//! - 内置单插件令牌桶限流（超限返回 `-32012 RATE_LIMITED`）与逐方法 `Capability` 白名单检查。

mod error_rpc;
mod handlers;
mod session;

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bot_rpc_schema::{
    HostShutdownParams, HostShutdownResult, RpcError, RpcFrame, RpcId, RpcRequest, RpcResponse,
    error_codes, methods,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

use crate::state::HostState;

pub(super) const OUTBOUND_QUEUE_CAP: usize = 256;
pub(super) const DEFAULT_RPC_BURST: u32 = 120;
pub(super) const DEFAULT_RPC_RATE_PER_SEC: u32 = 60;

pub(super) type PendingMap = Arc<Mutex<HashMap<RpcId, oneshot::Sender<RpcResponse>>>>;

/// 出站 WebSocket 帧及可选发前同步钩子（由单写者任务在 `ws_sink.send` 前原子执行）。
pub(super) struct OutboundItem {
    pub(super) msg: Message,
    pub(super) before_send: Option<Box<dyn FnOnce() + Send>>,
}

impl OutboundItem {
    pub(super) fn plain(msg: Message) -> Self {
        Self {
            msg,
            before_send: None,
        }
    }
}

#[derive(Clone)]
pub(super) struct PluginConnection {
    pub(super) generation: u64,
    pub(super) outbound_tx: mpsc::Sender<OutboundItem>,
    pub(super) pending: PendingMap,
    pub(super) rpc_timeout: Duration,
    pub(super) http_enabled: Arc<AtomicBool>,
    pub(super) close_notify: Arc<Notify>,
}

/// RAII 守卫：在 RPC 调用超时、断连或被外部 `select!` 取消时自动清理 `pending` 条目防泄漏。
struct PendingGuard {
    pending: PendingMap,
    id: RpcId,
    active: bool,
}

impl PendingGuard {
    fn new(pending: PendingMap, id: RpcId) -> Self {
        Self {
            pending,
            id,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.active {
            self.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.id);
        }
    }
}

/// 单插件轻量令牌桶 RPC 限流器，防止异常 Sidecar 刷爆宿主或 SQLite 写通道。
pub(super) struct RpcRateLimiter {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl RpcRateLimiter {
    pub(super) fn new(burst: u32, rate_per_sec: u32) -> Self {
        let cap = f64::from(burst.max(1));
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: f64::from(rate_per_sec.max(1)),
            last: Instant::now(),
        }
    }

    pub(super) fn allow(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        if dt > 0.0 {
            self.tokens = (self.tokens + dt * self.refill_per_sec).min(self.capacity);
            self.last = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// 双向全双工 Sidecar WS RPC Broker（线程安全，可廉价 `Clone`）。
#[derive(Clone)]
pub struct WsBroker {
    connections: Arc<Mutex<HashMap<String, PluginConnection>>>,
    next_generation: Arc<AtomicU64>,
}

impl Default for WsBroker {
    fn default() -> Self {
        Self {
            connections: Arc::new(Mutex::new(HashMap::new())),
            next_generation: Arc::new(AtomicU64::new(1)),
        }
    }
}

impl fmt::Debug for WsBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.connections.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("WsBroker")
            .field("connected_plugins", &count)
            .finish()
    }
}

impl WsBroker {
    /// 创建新的 Broker 实例。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 在独立回环 [`TcpListener`] 上启动接受循环，直到 `shutdown_rx` 触发。
    #[must_use]
    pub fn spawn_listener(
        self,
        listener: TcpListener,
        state: HostState,
        mut shutdown_rx: oneshot::Receiver<()>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let broker = self.clone();
                                let st = state.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = broker.handle_tcp(stream, st).await {
                                        tracing::debug!(%peer, error = %err, "sidecar WS session ended");
                                    }
                                });
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "sidecar WS accept failed");
                            }
                        }
                    }
                }
            }
        })
    }

    /// 返回当前已完成 `plugin.hello` 握手的在线插件 ID 列表。
    #[must_use]
    pub fn connected_plugins(&self) -> Vec<String> {
        let guard = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut ids: Vec<String> = guard.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// 判断指定插件是否在线且已开启 `http_enabled`。
    #[must_use]
    pub fn is_http_enabled(&self, plugin_id: &str) -> bool {
        let guard = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(plugin_id)
            .is_some_and(|c| c.http_enabled.load(Ordering::Relaxed))
    }

    /// 检查给定 `(plugin_id, generation)` 是否仍是当前活跃连接（防旧连接执行幽灵 RPC）。
    #[must_use]
    pub(super) fn is_current_generation(&self, plugin_id: &str, generation: u64) -> bool {
        let guard = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(plugin_id)
            .is_some_and(|c| c.generation == generation)
    }

    /// 仅当 `generation` 仍是当前活跃连接时更新 `http_enabled`。
    pub(super) fn set_http_enabled_if_current(
        &self,
        plugin_id: &str,
        generation: u64,
        enabled: bool,
    ) {
        let guard = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(conn) = guard.get(plugin_id).filter(|c| c.generation == generation) {
            conn.http_enabled.store(enabled, Ordering::Relaxed);
        }
    }

    /// 返回指定在线插件当前的连接代际号（供诊断与集成测试断言）。
    #[must_use]
    pub fn active_generation(&self, plugin_id: &str) -> Option<u64> {
        let guard = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(plugin_id).map(|c| c.generation)
    }

    /// 返回指定在线插件当前挂起的 `pending` RPC 条目数（供取消/超时清理回归测试断言）。
    #[must_use]
    pub fn pending_rpc_count(&self, plugin_id: &str) -> usize {
        let conn = {
            let guard = self
                .connections
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.get(plugin_id).cloned()
        };
        conn.map_or(0, |c| {
            c.pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len()
        })
    }

    /// 向指定在线 Sidecar 发起 Host → Sidecar JSON-RPC 2.0 请求（使用插件 `limits.rpc_timeout_ms`）。
    pub async fn call_plugin<P, R>(
        &self,
        plugin_id: &str,
        method: &str,
        params: &P,
    ) -> Result<R, RpcError>
    where
        P: Serialize + Sync + ?Sized,
        R: DeserializeOwned,
    {
        let timeout = {
            let guard = self
                .connections
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.get(plugin_id).map(|c| c.rpc_timeout)
        }
        .ok_or_else(|| RpcError::internal(format!("plugin `{plugin_id}` is not connected")))?;
        self.call_plugin_with_timeout(plugin_id, method, params, timeout)
            .await
    }

    /// 返回当前在线插件活跃连接的代际号（若未在线返回 `None`）。
    #[must_use]
    pub fn current_generation(&self, plugin_id: &str) -> Option<u64> {
        self.connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(plugin_id)
            .map(|c| c.generation)
    }

    /// 向指定在线 Sidecar 发起 JSON-RPC 2.0 请求，并在写任务把该帧写入 WebSocket 前执行钩子（传入连接代际号）。
    pub async fn call_plugin_with_enqueue_hook<P, R, F>(
        &self,
        plugin_id: &str,
        method: &str,
        params: &P,
        on_before_send: F,
    ) -> Result<R, RpcError>
    where
        P: Serialize + Sync + ?Sized,
        R: DeserializeOwned,
        F: FnOnce(u64) + Send + 'static,
    {
        let timeout = {
            let guard = self
                .connections
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.get(plugin_id).map(|c| c.rpc_timeout)
        }
        .ok_or_else(|| RpcError::internal(format!("plugin `{plugin_id}` is not connected")))?;
        self.call_plugin_inner(plugin_id, method, params, timeout, Some(on_before_send))
            .await
    }

    /// 向指定在线 Sidecar 发起带显式超时的 JSON-RPC 2.0 请求。
    pub async fn call_plugin_with_timeout<P, R>(
        &self,
        plugin_id: &str,
        method: &str,
        params: &P,
        timeout: Duration,
    ) -> Result<R, RpcError>
    where
        P: Serialize + Sync + ?Sized,
        R: DeserializeOwned,
    {
        self.call_plugin_inner::<P, R, fn(u64)>(plugin_id, method, params, timeout, None)
            .await
    }

    async fn call_plugin_inner<P, R, F>(
        &self,
        plugin_id: &str,
        method: &str,
        params: &P,
        timeout: Duration,
        on_before_send: Option<F>,
    ) -> Result<R, RpcError>
    where
        P: Serialize + Sync + ?Sized,
        R: DeserializeOwned,
        F: FnOnce(u64) + Send + 'static,
    {
        let conn = {
            let guard = self
                .connections
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.get(plugin_id).cloned()
        }
        .ok_or_else(|| RpcError::internal(format!("plugin `{plugin_id}` is not connected")))?;

        let id = RpcId::String(Uuid::new_v4().to_string());
        let val = serde_json::to_value(params).map_err(|e| RpcError::internal(e.to_string()))?;
        let frame = RpcFrame::Request(RpcRequest::request(id.clone(), method, val));
        let text = serde_json::to_string(&frame).map_err(|e| RpcError::internal(e.to_string()))?;

        let (tx, rx) = oneshot::channel();
        // 先登记 pending 并挂载 RAII drop guard，再把携带发前钩子的帧交由写任务顺序发出。
        conn.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), tx);
        let mut pending_guard = PendingGuard::new(Arc::clone(&conn.pending), id);
        let conn_gen = conn.generation;
        let outbound = OutboundItem {
            msg: Message::Text(text),
            before_send: on_before_send
                .map(|hook| Box::new(move || hook(conn_gen)) as Box<dyn FnOnce() + Send>),
        };

        let send_and_wait = async {
            conn.outbound_tx.send(outbound).await.map_err(|_| {
                RpcError::internal(format!("plugin `{plugin_id}` send channel closed"))
            })?;
            rx.await
                .map_err(|_| RpcError::internal(format!("plugin `{plugin_id}` disconnected")))
        };

        let resp = match tokio::time::timeout(timeout, send_and_wait).await {
            Ok(Ok(r)) => {
                pending_guard.disarm();
                r
            }
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(RpcError::new(
                    error_codes::INTERNAL_ERROR,
                    format!("RPC `{method}` to plugin `{plugin_id}` timed out"),
                ));
            }
        };

        let result = resp.into_result()?;
        serde_json::from_value(result)
            .map_err(|e| RpcError::internal(format!("bad plugin result: {e}")))
    }

    /// 供 `Supervisor` 停机钩子调用：向插件发送 `host.shutdown` 优雅停机请求（忽略离线错误）。
    pub async fn send_graceful_shutdown(&self, plugin_id: &str, reason: &str, grace_ms: u64) {
        let params = HostShutdownParams {
            reason: reason.to_owned(),
            grace_period_ms: grace_ms,
        };
        let wait = Duration::from_millis(grace_ms.clamp(100, 1_500));
        let _ = self
            .call_plugin_with_timeout::<_, HostShutdownResult>(
                plugin_id,
                methods::HOST_SHUTDOWN,
                &params,
                wait,
            )
            .await;
    }
}
