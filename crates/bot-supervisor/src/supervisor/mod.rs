//! 纯托管 Sidecar 进程管理器（`Supervisor`）。
//!
//! 并发模型：每个运行中的插件实例由独立的 actor 式 runner task 独占持有 `tokio::process::Child`，
//! 外部 `start_plugin` / `stop_plugin` / `reload_plugin` 仅通过短锁修改元数据并通过 `oneshot` 通道
//! 驱动生命周期切换，绝不在持锁期间 `.await` 子进程 I/O 或退避睡眠。

mod runner;

pub use runner::{compute_backoff_ms, discover_manifests_in};

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bot_rpc_schema::PluginManifest;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::error::SupervisorError;
use crate::log_ring::{DEFAULT_LOG_RING_CAPACITY, LogEntry, LogRingBuffer};
use crate::process::{constant_time_token_eq, generate_session_token, kill_process_tree};
use runner::spawn_child_process;

const DEFAULT_GRACE_PERIOD_MS: u64 = 5_000;
const DEFAULT_LOG_BURST: u32 = 64;
const DEFAULT_LOG_RATE_PER_SEC: u32 = 30;

/// 优雅停机前通知插件的异步钩子（供 `bot-host` 下发 RPC `host.shutdown`）。
pub type ShutdownHook =
    Arc<dyn Fn(String, String, u64) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// `Supervisor` 全局配置。
#[derive(Clone)]
pub struct SupervisorConfig {
    pub plugins_dir: PathBuf,
    pub plugins_data_dir: PathBuf,
    pub rpc_ws_url: String,
    pub media_http_url: String,
    pub default_grace_period_ms: u64,
    pub log_ring_capacity: usize,
    pub log_burst: u32,
    pub log_rate_per_sec: u32,
    /// 可选优雅停机 RPC 钩子：`(plugin_id, reason, grace_ms)`。
    pub shutdown_hook: Option<ShutdownHook>,
}

impl fmt::Debug for SupervisorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupervisorConfig")
            .field("plugins_dir", &self.plugins_dir)
            .field("plugins_data_dir", &self.plugins_data_dir)
            .field("rpc_ws_url", &self.rpc_ws_url)
            .field("media_http_url", &self.media_http_url)
            .field("default_grace_period_ms", &self.default_grace_period_ms)
            .field("log_ring_capacity", &self.log_ring_capacity)
            .field("has_shutdown_hook", &self.shutdown_hook.is_some())
            .finish()
    }
}

impl SupervisorConfig {
    /// 使用默认护栏参数构造配置。
    #[must_use]
    pub fn new(
        plugins_dir: impl Into<PathBuf>,
        plugins_data_dir: impl Into<PathBuf>,
        rpc_ws_url: impl Into<String>,
        media_http_url: impl Into<String>,
    ) -> Self {
        Self {
            plugins_dir: plugins_dir.into(),
            plugins_data_dir: plugins_data_dir.into(),
            rpc_ws_url: rpc_ws_url.into(),
            media_http_url: media_http_url.into(),
            default_grace_period_ms: DEFAULT_GRACE_PERIOD_MS,
            log_ring_capacity: DEFAULT_LOG_RING_CAPACITY,
            log_burst: DEFAULT_LOG_BURST,
            log_rate_per_sec: DEFAULT_LOG_RATE_PER_SEC,
            shutdown_hook: None,
        }
    }

    /// 绑定用于发送 JSON-RPC `host.shutdown` 的回调钩子。
    #[must_use]
    pub fn with_shutdown_hook(mut self, hook: ShutdownHook) -> Self {
        self.shutdown_hook = Some(hook);
        self
    }
}

/// 扫描并校验通过的插件清单及其所在目录。
#[derive(Debug, Clone)]
pub struct DiscoveredPlugin {
    pub plugin_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest: PluginManifest,
}

/// 托管插件生命周期状态机。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginState {
    Stopped,
    Starting,
    Running,
    Backoff,
    Stopping,
    Failed,
}

/// 面向 Admin API 与 CLI 的只读状态快照（绝不包含 `BOT_PLUGIN_TOKEN`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginStatus {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub state: PluginState,
    pub pid: Option<u32>,
    pub restart_count: u32,
    pub consecutive_failures: u32,
    pub last_exit_code: Option<i32>,
    pub last_error: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub last_heartbeat_at: Option<DateTime<Utc>>,
    pub in_flight: Option<u32>,
    pub data_dir: PathBuf,
    pub tmp_dir: PathBuf,
}

struct StopSignal {
    reason: String,
    grace_ms: u64,
}

struct PluginSlot {
    plugin_dir: PathBuf,
    manifest_path: PathBuf,
    manifest: PluginManifest,
    data_dir: PathBuf,
    tmp_dir: PathBuf,
    state: PluginState,
    generation: u64,
    pid: Option<u32>,
    /// 当前运行实例的一次性随机令牌（仅驻留内存，绝不落盘或打印）。
    session_token: Option<Zeroizing<String>>,
    restart_count: u32,
    consecutive_failures: u32,
    last_exit_code: Option<i32>,
    last_error: Option<String>,
    started_at: Option<DateTime<Utc>>,
    last_heartbeat_at: Option<DateTime<Utc>>,
    in_flight: Option<u32>,
    stop_tx: Option<oneshot::Sender<StopSignal>>,
    stopped_notify: Arc<Notify>,
    logs: Arc<Mutex<LogRingBuffer>>,
}

impl PluginSlot {
    fn new(discovered: DiscoveredPlugin, data_root: &Path, log_capacity: usize) -> Self {
        let data_dir = data_root.join(&discovered.manifest.id);
        let tmp_dir = data_dir.join("tmp");
        Self {
            plugin_dir: discovered.plugin_dir,
            manifest_path: discovered.manifest_path,
            manifest: discovered.manifest,
            data_dir,
            tmp_dir,
            state: PluginState::Stopped,
            generation: 0,
            pid: None,
            session_token: None,
            restart_count: 0,
            consecutive_failures: 0,
            last_exit_code: None,
            last_error: None,
            started_at: None,
            last_heartbeat_at: None,
            in_flight: None,
            stop_tx: None,
            stopped_notify: Arc::new(Notify::new()),
            logs: Arc::new(Mutex::new(LogRingBuffer::new(log_capacity))),
        }
    }

    fn status(&self) -> PluginStatus {
        PluginStatus {
            id: self.manifest.id.clone(),
            name: self.manifest.name.clone(),
            version: self.manifest.version.clone(),
            enabled: self.manifest.enabled,
            state: self.state,
            pid: self.pid,
            restart_count: self.restart_count,
            consecutive_failures: self.consecutive_failures,
            last_exit_code: self.last_exit_code,
            last_error: self.last_error.clone(),
            started_at: self.started_at,
            last_heartbeat_at: self.last_heartbeat_at,
            in_flight: self.in_flight,
            data_dir: self.data_dir.clone(),
            tmp_dir: self.tmp_dir.clone(),
        }
    }
}

/// 纯托管 Sidecar 进程监督器（线程安全，可廉价 `Clone`）。
#[derive(Clone)]
pub struct Supervisor {
    config: Arc<SupervisorConfig>,
    slots: Arc<Mutex<BTreeMap<String, PluginSlot>>>,
}

impl fmt::Debug for Supervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Supervisor")
            .field("config", &self.config)
            .finish()
    }
}

impl Supervisor {
    /// 创建监督器实例。
    #[must_use]
    pub fn new(config: SupervisorConfig) -> Self {
        Self {
            config: Arc::new(config),
            slots: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// 扫描 `plugins_dir/*/plugin.toml`，校验并加载全部 `enabled = true` 的插件（跳过禁用的插件）。
    pub fn discover_and_load(&self) -> Result<Vec<PluginManifest>, SupervisorError> {
        let discovered = discover_manifests_in(&self.config.plugins_dir)?;
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut loaded = Vec::with_capacity(discovered.len());
        for item in discovered {
            let id = item.manifest.id.clone();
            loaded.push(item.manifest.clone());
            if let Some(existing) = slots.get_mut(&id) {
                existing.plugin_dir = item.plugin_dir;
                existing.manifest_path = item.manifest_path;
                existing.manifest = item.manifest;
            } else {
                let slot = PluginSlot::new(
                    item,
                    &self.config.plugins_data_dir,
                    self.config.log_ring_capacity,
                );
                slots.insert(id, slot);
            }
        }
        Ok(loaded)
    }

    /// 以编程方式登记单个插件清单（便于集成测试或动态装配）。
    pub fn register_plugin(
        &self,
        plugin_dir: impl Into<PathBuf>,
        manifest: PluginManifest,
    ) -> Result<(), SupervisorError> {
        let plugin_dir = plugin_dir.into();
        let manifest_path = plugin_dir.join("plugin.toml");
        manifest
            .validate()
            .map_err(|source| SupervisorError::InvalidManifest {
                path: manifest_path.display().to_string(),
                source,
            })?;
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = manifest.id.clone();
        slots.insert(
            id,
            PluginSlot::new(
                DiscoveredPlugin {
                    plugin_dir,
                    manifest_path,
                    manifest,
                },
                &self.config.plugins_data_dir,
                self.config.log_ring_capacity,
            ),
        );
        Ok(())
    }

    /// 读取指定插件已加载的 [`PluginManifest`]。
    #[must_use]
    pub fn manifest(&self, plugin_id: &str) -> Option<PluginManifest> {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.get(plugin_id).map(|s| s.manifest.clone())
    }

    /// 启动全部已加载且 `enabled = true` 的插件，返回 `(plugin_id, Result)` 映射。
    pub async fn start_all(&self) -> HashMap<String, Result<(), SupervisorError>> {
        let ids: Vec<String> = {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots
                .values()
                .filter(|s| s.manifest.enabled)
                .map(|s| s.manifest.id.clone())
                .collect()
        };
        let mut results = HashMap::with_capacity(ids.len());
        for id in ids {
            let res = self.start_plugin(&id).await;
            results.insert(id, res);
        }
        results
    }

    /// 拉起指定插件子进程并启动后台日志收集与退避重启监控任务。
    pub async fn start_plugin(&self, plugin_id: &str) -> Result<(), SupervisorError> {
        let (plugin_dir, manifest, data_dir, tmp_dir, logs, generation, stopped_notify, stop_rx) = {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let slot = slots
                .get_mut(plugin_id)
                .ok_or_else(|| SupervisorError::PluginNotFound(plugin_id.to_owned()))?;
            if !slot.manifest.enabled {
                return Err(SupervisorError::PluginDisabled(plugin_id.to_owned()));
            }
            if matches!(
                slot.state,
                PluginState::Starting | PluginState::Running | PluginState::Backoff
            ) {
                return Ok(());
            }
            if slot.state == PluginState::Stopping {
                return Err(SupervisorError::InvalidState {
                    plugin_id: plugin_id.to_owned(),
                    reason: "plugin is currently stopping".to_owned(),
                });
            }

            slot.generation = slot.generation.wrapping_add(1);
            slot.state = PluginState::Starting;
            slot.consecutive_failures = 0;
            slot.last_error = None;
            slot.last_exit_code = None;
            slot.in_flight = None;

            let (stop_tx, stop_rx) = oneshot::channel();
            slot.stop_tx = Some(stop_tx);
            let notify = Arc::new(Notify::new());
            slot.stopped_notify = Arc::clone(&notify);

            (
                slot.plugin_dir.clone(),
                slot.manifest.clone(),
                slot.data_dir.clone(),
                slot.tmp_dir.clone(),
                Arc::clone(&slot.logs),
                slot.generation,
                notify,
                stop_rx,
            )
        };

        // 确保插件专属持久化目录与临时目录存在；任一启动步骤失败均统一回滚 `Starting -> Failed`。
        if let Err(err) = tokio::fs::create_dir_all(&data_dir).await {
            let sup_err = SupervisorError::from(err);
            self.rollback_failed_start(plugin_id, generation, &stopped_notify, sup_err.to_string());
            return Err(sup_err);
        }
        if let Err(err) = tokio::fs::create_dir_all(&tmp_dir).await {
            let sup_err = SupervisorError::from(err);
            self.rollback_failed_start(plugin_id, generation, &stopped_notify, sup_err.to_string());
            return Err(sup_err);
        }
        let abs_data_dir = std::fs::canonicalize(&data_dir).unwrap_or(data_dir);
        let abs_tmp_dir = std::fs::canonicalize(&tmp_dir).unwrap_or(tmp_dir);

        let initial_token = match generate_session_token() {
            Ok(tok) => tok,
            Err(err) => {
                self.rollback_failed_start(plugin_id, generation, &stopped_notify, err.to_string());
                return Err(err);
            }
        };
        let mut initial_child = match spawn_child_process(
            &plugin_dir,
            &manifest,
            &self.config,
            initial_token.as_str(),
            &abs_data_dir,
            &abs_tmp_dir,
        ) {
            Ok(child) => child,
            Err(err) => {
                self.rollback_failed_start(plugin_id, generation, &stopped_notify, err.to_string());
                return Err(err);
            }
        };

        let now = Utc::now();
        let stale_start = {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(slot) = slots.get_mut(plugin_id) {
                if slot.generation == generation && slot.state == PluginState::Starting {
                    slot.pid = initial_child.id();
                    slot.session_token = Some(initial_token);
                    slot.started_at = Some(now);
                    slot.last_heartbeat_at = Some(now);
                    false
                } else {
                    true
                }
            } else {
                true
            }
        };
        if stale_start {
            // 启动期间若已被并发 `stop_plugin` / 移除，立即回收刚拉起的孤儿进程并唤醒等待者。
            kill_process_tree(&mut initial_child).await;
            stopped_notify.notify_waiters();
            return Ok(());
        }

        let sup = self.clone();
        tokio::spawn(async move {
            sup.run_plugin_loop(
                plugin_dir,
                manifest,
                abs_data_dir,
                abs_tmp_dir,
                logs,
                generation,
                stopped_notify,
                initial_child,
                stop_rx,
            )
            .await;
        });

        Ok(())
    }

    /// 优雅停止指定插件：先触发可选 `host.shutdown` RPC 钩子，超时后强杀整个进程树。
    pub async fn stop_plugin(&self, plugin_id: &str, reason: &str) -> Result<(), SupervisorError> {
        let (stop_tx, notify) = {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let slot = slots
                .get_mut(plugin_id)
                .ok_or_else(|| SupervisorError::PluginNotFound(plugin_id.to_owned()))?;
            if matches!(slot.state, PluginState::Stopped | PluginState::Failed) {
                slot.session_token = None;
                slot.pid = None;
                slot.state = PluginState::Stopped;
                return Ok(());
            }
            slot.state = PluginState::Stopping;
            (slot.stop_tx.take(), Arc::clone(&slot.stopped_notify))
        };

        // 先注册 notified 再发送信号，防止 runner 极快退出导致唤醒丢失。
        let wait_fut = notify.notified();
        tokio::pin!(wait_fut);
        wait_fut.as_mut().enable();

        if let Some(tx) = stop_tx {
            let _ = tx.send(StopSignal {
                reason: reason.to_owned(),
                grace_ms: self.config.default_grace_period_ms,
            });
            wait_fut.await;
        } else {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(slot) = slots.get_mut(plugin_id) {
                slot.state = PluginState::Stopped;
                slot.session_token = None;
                slot.pid = None;
            }
        }

        Ok(())
    }

    /// 重载插件：停止当前实例 → 重新读取并校验磁盘 `plugin.toml` → 若启用则重新拉起。
    pub async fn reload_plugin(&self, plugin_id: &str) -> Result<(), SupervisorError> {
        let manifest_path = {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let slot = slots
                .get(plugin_id)
                .ok_or_else(|| SupervisorError::PluginNotFound(plugin_id.to_owned()))?;
            slot.manifest_path.clone()
        };

        self.stop_plugin(plugin_id, "reload").await?;

        if manifest_path.exists() {
            let raw = tokio::fs::read_to_string(&manifest_path).await?;
            let manifest = PluginManifest::from_toml_str(&raw).map_err(|source| {
                SupervisorError::InvalidManifest {
                    path: manifest_path.display().to_string(),
                    source,
                }
            })?;
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(slot) = slots.get_mut(plugin_id) {
                slot.manifest = manifest;
            }
        }

        let enabled = {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots.get(plugin_id).is_some_and(|s| s.manifest.enabled)
        };
        if enabled {
            self.start_plugin(plugin_id).await?;
        }
        Ok(())
    }

    /// 并发优雅停止全部托管插件。
    pub async fn shutdown_all(&self, reason: &str) {
        let ids: Vec<String> = {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots.keys().cloned().collect()
        };
        let mut handles = Vec::with_capacity(ids.len());
        for id in ids {
            let sup = self.clone();
            let reason = reason.to_owned();
            handles.push(tokio::spawn(async move {
                let _ = sup.stop_plugin(&id, &reason).await;
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }

    /// 返回所有插件的状态快照列表（按 `id` 字典序）。
    #[must_use]
    pub fn list_statuses(&self) -> Vec<PluginStatus> {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.values().map(PluginSlot::status).collect()
    }

    /// 返回单个插件的状态快照。
    #[must_use]
    pub fn plugin_status(&self, plugin_id: &str) -> Option<PluginStatus> {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.get(plugin_id).map(PluginSlot::status)
    }

    /// 读取插件最近的 stdout/stderr 诊断日志（最多 `limit` 条）。
    #[must_use]
    pub fn recent_logs(&self, plugin_id: &str, limit: usize) -> Vec<LogEntry> {
        let ring = {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots.get(plugin_id).map(|s| Arc::clone(&s.logs))
        };
        let Some(ring) = ring else {
            return Vec::new();
        };
        let guard = ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.recent(limit)
    }

    /// 常量时间校验 `plugin_id + token` 是否匹配当前活跃运行实例的一次性令牌。
    #[must_use]
    pub fn verify_session_token(&self, plugin_id: &str, candidate_token: &str) -> bool {
        if candidate_token.is_empty() {
            return false;
        }
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(slot) = slots.get(plugin_id) else {
            return false;
        };
        if !matches!(slot.state, PluginState::Starting | PluginState::Running) {
            return false;
        }
        slot.session_token
            .as_ref()
            .is_some_and(|expected| constant_time_token_eq(expected.as_str(), candidate_token))
    }

    /// 在 Sidecar 完成 `plugin.hello` 握手后调用：状态迁至 `Running` 并刷新心跳时间。
    ///
    /// 注意：**不会**在此清零 `consecutive_failures`；仅在 `plugin.register` 路由与 Cron
    /// 校验提交成功后由 [`Self::mark_registered`] 重置熔断计数，防止「握手成功但注册即崩」
    /// 的插件绕过重启熔断器无限崩溃循环。
    pub fn mark_running(&self, plugin_id: &str) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(plugin_id) {
            if matches!(slot.state, PluginState::Starting | PluginState::Running) {
                slot.state = PluginState::Running;
                slot.last_heartbeat_at = Some(Utc::now());
            }
        }
    }

    /// 在 Sidecar 完成 `plugin.register` 并成功提交路由后调用：确认就绪并清零连续崩溃熔断计数。
    pub fn mark_registered(&self, plugin_id: &str) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(plugin_id) {
            if matches!(slot.state, PluginState::Starting | PluginState::Running) {
                slot.state = PluginState::Running;
                slot.consecutive_failures = 0;
                slot.last_heartbeat_at = Some(Utc::now());
            }
        }
    }

    /// 启动阶段（建目录、生成令牌、spawn）任一失败时统一将 `Starting` 回滚至 `Failed`（若已被停止则保持 `Stopped`）。
    fn rollback_failed_start(
        &self,
        plugin_id: &str,
        generation: u64,
        stopped_notify: &Arc<Notify>,
        reason: String,
    ) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(plugin_id) {
            if slot.generation == generation {
                slot.state = if slot.state == PluginState::Stopping {
                    PluginState::Stopped
                } else {
                    PluginState::Failed
                };
                slot.last_error = Some(reason);
                slot.stop_tx = None;
                slot.session_token = None;
                slot.pid = None;
                slot.in_flight = None;
            }
        }
        drop(slots);
        stopped_notify.notify_waiters();
    }

    /// 记录插件 `plugin.heartbeat` 心跳时间与在途请求数。
    pub fn record_heartbeat(&self, plugin_id: &str, in_flight: Option<u32>) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(plugin_id) {
            if matches!(slot.state, PluginState::Starting | PluginState::Running) {
                slot.last_heartbeat_at = Some(Utc::now());
                slot.in_flight = in_flight;
            }
        }
    }

    /// 检查心跳已超过 `limits.heartbeat_timeout_ms` 的 `Starting`/`Running` 插件 ID 列表。
    #[must_use]
    pub fn stale_heartbeat_plugins(&self, now: DateTime<Utc>) -> Vec<String> {
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stale = Vec::new();
        for slot in slots.values() {
            if !matches!(slot.state, PluginState::Starting | PluginState::Running) {
                continue;
            }
            let reference = slot.last_heartbeat_at.or(slot.started_at);
            if let Some(ts) = reference {
                let elapsed_ms = now.signed_duration_since(ts).num_milliseconds();
                let limit_ms =
                    i64::try_from(slot.manifest.limits.heartbeat_timeout_ms).unwrap_or(i64::MAX);
                if elapsed_ms > limit_ms {
                    stale.push(slot.manifest.id.clone());
                }
            }
        }
        stale
    }

    /// 启动后台心跳超时巡检任务：发现失联插件后自动执行停机并重启。
    #[must_use]
    pub fn spawn_heartbeat_monitor(&self, interval: Duration) -> JoinHandle<()> {
        let sup = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(1)));
            loop {
                ticker.tick().await;
                let stale = sup.stale_heartbeat_plugins(Utc::now());
                for id in stale {
                    tracing::warn!(plugin_id = %id, "plugin heartbeat timed out; restarting");
                    let _ = sup.stop_plugin(&id, "heartbeat_timeout").await;
                    let _ = sup.start_plugin(&id).await;
                }
            }
        })
    }
}
