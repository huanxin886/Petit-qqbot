//! 宿主共享状态（`HostState`）、常量时间 Admin Bearer 鉴权器与 `HostRuntime` 装配。

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bot_core::{
    BotRuntime, CronScheduler, EventRouter, HmacSigner, HostConfig, HostStore, LocalMediaBackend,
    MediaService, SecretCipher, SendPipeline, constant_time_eq_str, sha256_hex,
};
use bot_identity_github::{GithubIdentityService, GithubVerifyService};
use bot_rpc_schema::{EventEnvelope, PermissionLevel};
use bot_supervisor::{Supervisor, SupervisorConfig};
use http::header;
use http::request::Parts;
use kastron::{AuthError, AuthFuture, AuthVerifier, LogLevelHandle, RouteId, VerifiedCaller};
use qq_official_types::MessageTarget;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::broker::WsBroker;
use crate::dispatcher::spawn_background_workers;
use crate::media_http::spawn_internal_media_server;
use crate::rate_limit::RateLimitEngine;

/// 宿主 Webhook 入站异步队列容量（保障 `POST /webhook/qq/{bot_id}` 毫秒级 ACK）。
pub const WEBHOOK_QUEUE_CAPACITY: usize = 1024;
/// 宿主版本号常量（取自 Cargo 包元数据）。
pub const HOST_VERSION: &str = env!("CARGO_PKG_VERSION");
/// 近期宿主事件缓存保留时长（与 QQ 被动回复 300s 窗口对齐）。
const RECENT_EVENT_TTL: Duration = Duration::from_secs(300);
/// 近期宿主事件缓存最大条目数（防内存无界增长）。
const MAX_RECENT_EVENTS: usize = 2048;

/// 近期实际分发至指定插件与具体 WS 连接代际的事件权威元数据（防离线/重连/跨插件借用）。
#[derive(Debug, Clone)]
pub(crate) struct RecentEventMeta {
    pub(crate) generation: u64,
    pub(crate) event_id: String,
    pub(crate) msg_id: Option<String>,
    pub(crate) actor_openid: String,
    pub(crate) source_target: Option<MessageTarget>,
    pub(crate) canonical_command: Option<String>,
    pub(crate) recorded_at: Instant,
}

type RecentEventKey = (String, String, String);
type RecentEventMap = Arc<Mutex<HashMap<RecentEventKey, RecentEventMeta>>>;

/// 单个已启用 Bot 的 Webhook 验签凭据（`Debug` 脱敏，`Drop` 清零密钥）。
#[derive(Clone)]
pub struct BotAuthEntry {
    pub id: String,
    pub app_id: String,
    pub app_secret: Zeroizing<String>,
    pub sandbox: bool,
}

impl fmt::Debug for BotAuthEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BotAuthEntry")
            .field("id", &self.id)
            .field("app_id", &self.app_id)
            .field("app_secret", &"[REDACTED]")
            .field("sandbox", &self.sandbox)
            .finish()
    }
}

/// 基于 SHA-256 + `subtle::ConstantTimeEq` 的管理面 Bearer Token 鉴权器。
///
/// 安全默认：若未配置任何 `admin_tokens`，一律返回 `401 Unauthorized`（fail-closed）。
#[derive(Clone)]
pub struct ConstantTimeAdminVerifier {
    scheme: Arc<str>,
    tokens: Arc<Vec<Zeroizing<String>>>,
}

impl ConstantTimeAdminVerifier {
    /// 构造指定 scheme（如 `"admin"`）的常量时间 Bearer 鉴权器。
    #[must_use]
    pub fn new(scheme: impl Into<Arc<str>>, tokens: Vec<Zeroizing<String>>) -> Self {
        let filtered = tokens
            .into_iter()
            .filter(|t| !t.trim().is_empty())
            .collect();
        Self {
            scheme: scheme.into(),
            tokens: Arc::new(filtered),
        }
    }
}

impl fmt::Debug for ConstantTimeAdminVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConstantTimeAdminVerifier")
            .field("scheme", &self.scheme)
            .field("token_count", &self.tokens.len())
            .finish()
    }
}

impl AuthVerifier for ConstantTimeAdminVerifier {
    fn verify<'a>(&'a self, parts: &'a Parts, _route_id: &'a RouteId) -> AuthFuture<'a> {
        let res = (|| {
            if self.tokens.is_empty() {
                return Err(AuthError::unauthenticated(
                    "admin API is disabled: no admin tokens configured",
                ));
            }
            let raw = parts
                .headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| AuthError::unauthenticated("missing Authorization header"))?;
            let candidate = raw
                .strip_prefix("Bearer ")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AuthError::unauthenticated("expected Bearer token"))?;

            // 完整扫描全部已配置令牌，避免早退暴露命中索引。
            let mut matched_idx: Option<usize> = None;
            for (idx, expected) in self.tokens.iter().enumerate() {
                if constant_time_eq_str(expected.as_str(), candidate) {
                    matched_idx = Some(idx);
                }
            }
            match matched_idx {
                Some(idx) => {
                    let sub: Arc<str> = Arc::from(format!("admin-token-{idx}"));
                    Ok(
                        VerifiedCaller::new(Arc::clone(&sub), Arc::clone(&self.scheme))
                            .with_log_subject(sub),
                    )
                }
                None => Err(AuthError::unauthenticated("invalid admin bearer token")),
            }
        })();
        Box::pin(async move { res })
    }
}

/// 跨 Kastron HTTP 处理器、WS RPC Broker 与事件 Worker 共享的宿主状态。
#[derive(Clone)]
pub struct HostState {
    pub config: Arc<HostConfig>,
    pub store: HostStore,
    pub router: EventRouter,
    pub sender: SendPipeline,
    pub media: Arc<MediaService>,
    pub supervisor: Supervisor,
    pub github: Arc<GithubIdentityService>,
    pub github_verify: Arc<GithubVerifyService>,
    pub broker: WsBroker,
    pub cron: Arc<Mutex<CronScheduler>>,
    pub bots: Arc<HashMap<String, BotAuthEntry>>,
    pub event_tx: mpsc::Sender<EventEnvelope>,
    pub log_handle: Option<LogLevelHandle>,
    pub started_at: Instant,
    pub rpc_ws_url: String,
    pub media_http_url: String,
    /// 在途插件指令归因表：`(bot_id, event_id) -> canonical_command`，用于将插件回发的 `qq.send` 失败/告警归因至对应指令。
    pub active_commands: Arc<Mutex<HashMap<(String, String), String>>>,
    /// 近期实际分发给各插件的权威事件上下文（按 `(bot_id, plugin_id, "ev:<id>"|"msg:<id>")` 隔离，300s TTL）。
    pub(crate) recent_events: RecentEventMap,
    /// 命令滑动窗口速率限制引擎（内存有界、线程安全）。
    pub rate_limiter: RateLimitEngine,
    /// 报错工单收集器（持久化至 SQLite V8 `error_incidents`，自动脱敏敏感凭据）。
    pub error_collector: bot_core::ErrorCollector,
}

impl fmt::Debug for HostState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostState")
            .field("bot_count", &self.bots.len())
            .field("rpc_ws_url", &self.rpc_ws_url)
            .field("media_http_url", &self.media_http_url)
            .finish()
    }
}

impl HostState {
    /// 解析 `(bot_id, openid)` 的最终有效四级权限：`max(静态配置等级, 数据库动态等级)`。
    pub async fn resolve_permission_level(&self, bot_id: &str, openid: &str) -> PermissionLevel {
        let openid = openid.trim();
        if openid.is_empty() {
            return PermissionLevel::User;
        }
        let static_lvl = self.config.rbac.static_level(bot_id, openid);
        let dynamic_lvl = self
            .store
            .rbac_get_dynamic_level(bot_id, openid)
            .await
            .unwrap_or(PermissionLevel::User);
        static_lvl.max(dynamic_lvl)
    }

    /// 判断指定 `(bot_id, openid)` 是否拥有管理员及以上权限（`Admin` 或 `SuperAdmin`）。
    pub async fn is_admin(&self, bot_id: &str, openid: &str) -> bool {
        self.resolve_permission_level(bot_id, openid)
            .await
            .is_admin()
    }

    /// 登记在途指令上下文，供插件异步调用 `qq.send` 时归因发信失败/降级告警。
    pub(crate) fn register_active_command(&self, bot_id: &str, event_id: &str, command: &str) {
        if event_id.trim().is_empty() || command.trim().is_empty() {
            return;
        }
        let mut guard = self
            .active_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert((bot_id.to_owned(), event_id.to_owned()), command.to_owned());
    }

    /// 移除已完成的在途指令上下文。
    pub(crate) fn unregister_active_command(&self, bot_id: &str, event_id: &str) {
        if event_id.trim().is_empty() {
            return;
        }
        let mut guard = self
            .active_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&(bot_id.to_owned(), event_id.to_owned()));
    }

    /// 按 `(bot_id, event_id)` 查询在途规范指令名。
    #[must_use]
    pub(crate) fn lookup_active_command(&self, bot_id: &str, event_id: &str) -> Option<String> {
        let guard = self
            .active_commands
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(&(bot_id.to_owned(), event_id.to_owned()))
            .cloned()
    }

    /// 仅在 Broker 成功把事件入队至活跃连接（具体 `generation`）后登记权威事件上下文（严控上限 `<= 2048`）。
    pub fn record_plugin_event(
        &self,
        plugin_id: &str,
        generation: u64,
        envelope: &EventEnvelope,
        canonical_command: Option<&str>,
    ) {
        let bot_id = envelope.bot_id.trim();
        let pid = plugin_id.trim();
        if bot_id.is_empty() || pid.is_empty() || generation == 0 {
            return;
        }
        let ev_id = envelope.event_id.trim();
        let msg_id = envelope
            .msg_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let needed = usize::from(!ev_id.is_empty()) + usize::from(msg_id.is_some());
        if needed == 0 {
            return;
        }
        let now = Instant::now();
        let meta = RecentEventMeta {
            generation,
            event_id: ev_id.to_owned(),
            msg_id: msg_id.map(ToOwned::to_owned),
            actor_openid: envelope
                .actor_openid
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_owned(),
            source_target: envelope.source_target.clone(),
            canonical_command: canonical_command
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            recorded_at: now,
        };
        let mut guard = self
            .recent_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() + needed > MAX_RECENT_EVENTS {
            guard.retain(|_, v| now.duration_since(v.recorded_at) <= RECENT_EVENT_TTL);
            if guard.len() + needed > MAX_RECENT_EVENTS {
                let mut oldest: Vec<((String, String, String), Instant)> = guard
                    .iter()
                    .map(|(k, v)| (k.clone(), v.recorded_at))
                    .collect();
                oldest.sort_by_key(|(_, ts)| *ts);
                let drop_n = (guard.len() + needed)
                    .saturating_sub(MAX_RECENT_EVENTS)
                    .max(64);
                for (k, _) in oldest.into_iter().take(drop_n) {
                    guard.remove(&k);
                }
            }
        }
        if !ev_id.is_empty() {
            guard.insert(
                (bot_id.to_owned(), pid.to_owned(), format!("ev:{ev_id}")),
                meta.clone(),
            );
        }
        if let Some(mid) = msg_id {
            guard.insert(
                (bot_id.to_owned(), pid.to_owned(), format!("msg:{mid}")),
                meta,
            );
        }
    }

    /// 按 `(bot_id, plugin_id, generation, reply_event_id, reply_msg_id)` 查找 300s 内实际入队给当前连接的同一事件上下文。
    #[must_use]
    pub(crate) fn lookup_plugin_event(
        &self,
        bot_id: &str,
        plugin_id: &str,
        generation: u64,
        reply_event_id: Option<&str>,
        reply_msg_id: Option<&str>,
    ) -> Option<RecentEventMeta> {
        let bot = bot_id.trim();
        let pid = plugin_id.trim();
        if bot.is_empty() || pid.is_empty() || generation == 0 {
            return None;
        }
        let ev_id = reply_event_id.map(str::trim).filter(|s| !s.is_empty());
        let msg_id = reply_msg_id.map(str::trim).filter(|s| !s.is_empty());
        let now = Instant::now();
        let guard = self
            .recent_events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(eid) = ev_id {
            let meta = guard
                .get(&(bot.to_owned(), pid.to_owned(), format!("ev:{eid}")))
                .filter(|m| {
                    m.generation == generation
                        && now.duration_since(m.recorded_at) <= RECENT_EVENT_TTL
                })?;
            if let Some(mid) = msg_id
                && meta.msg_id.as_deref() != Some(mid)
            {
                return None;
            }
            return Some(meta.clone());
        }
        if let Some(mid) = msg_id {
            return guard
                .get(&(bot.to_owned(), pid.to_owned(), format!("msg:{mid}")))
                .filter(|m| {
                    m.generation == generation
                        && now.duration_since(m.recorded_at) <= RECENT_EVENT_TTL
                })
                .cloned();
        }
        None
    }

    /// 获取当前所有已配置逻辑 `bot_id`（字典序）。
    #[must_use]
    pub fn bot_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.bots.keys().cloned().collect();
        ids.sort();
        ids
    }
}

/// 宿主完整运行期句柄（封装物理隔离的内部 WS / Media 回环监听与后台任务）。
pub struct HostRuntime {
    pub state: HostState,
    pub rpc_addr: SocketAddr,
    pub media_addr: SocketAddr,
    rpc_shutdown_tx: Option<oneshot::Sender<()>>,
    media_shutdown_tx: Option<oneshot::Sender<()>>,
    worker_shutdown_tx: Option<oneshot::Sender<()>>,
    worker_tasks: Vec<JoinHandle<()>>,
    server_tasks: Vec<JoinHandle<()>>,
    /// 发版推送轮询任务（模块未启用时为 `None`）；纯定时循环，停机时直接 abort。
    release_push_task: Option<JoinHandle<()>>,
}

impl HostRuntime {
    /// 初始化 SQLite WAL、加密器、物理隔离的回环 WS Broker (`127.0.0.1:0`) 与内部媒体上传端口
    /// (`127.0.0.1:0`)、Supervisor 与后台事件/定时 Worker。
    ///
    /// 注意：此方法**不会**自动拉起 Sidecar 插件；调用方可按需执行
    /// `runtime.state.supervisor.discover_and_load()` 与 `start_all().await`。
    pub async fn bootstrap(
        config: HostConfig,
        master_key: [u8; 32],
        media_signing_secret: Option<Vec<u8>>,
        log_handle: Option<LogLevelHandle>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        config.validate()?;
        let store =
            HostStore::open_with_pool_size(&config.storage.db_path, config.storage.read_pool_size)?;
        let cipher = SecretCipher::new(master_key);

        // 若未显式配置独立媒体签名密钥，从主密钥经域分离 SHA-256 派生，避免单密钥部署缺失报错。
        let signing_bytes = match media_signing_secret.filter(|b| !b.is_empty()) {
            Some(explicit) => explicit,
            None => {
                let mut domain = Zeroizing::new(Vec::with_capacity(64));
                domain.extend_from_slice(b"hx-qqbot:media-url-signing:v1:");
                domain.extend_from_slice(&master_key);
                sha256_hex(domain.as_slice()).into_bytes()
            }
        };
        let signer = HmacSigner::new(signing_bytes)?;
        let backend = Arc::new(LocalMediaBackend::new(&config.storage.media_dir)?);
        let media = Arc::new(MediaService::new(
            store.clone(),
            backend,
            signer,
            config.media.clone(),
            config.server.public_base_url.clone(),
        ));

        let mut bot_runtimes = Vec::new();
        let mut bot_auths = HashMap::new();
        for bot_cfg in &config.bots {
            if !bot_cfg.enabled {
                continue;
            }
            let secret = bot_cfg.resolve_app_secret()?;
            bot_runtimes.push(BotRuntime::from_config(bot_cfg)?);
            bot_auths.insert(
                bot_cfg.id.clone(),
                BotAuthEntry {
                    id: bot_cfg.id.clone(),
                    app_id: bot_cfg.app_id.clone(),
                    app_secret: secret,
                    sandbox: bot_cfg.sandbox,
                },
            );
        }

        let sender = SendPipeline::new(
            store.clone(),
            config.quota.clone(),
            bot_runtimes,
            Some(Arc::clone(&media)),
        );
        let router = EventRouter::new(
            config.routing.command_prefixes.clone(),
            config.routing.default_session_ttl_secs,
        );
        let oauth_ui_base_url = config.server.normalized_oauth_ui_base_url();
        let github = Arc::new(
            GithubIdentityService::new(
                store.clone(),
                cipher,
                config.github.clone(),
                config.server.public_base_url.clone(),
            )?
            .with_oauth_ui_base_url(oauth_ui_base_url.clone()),
        );
        let github_verify = Arc::new(
            GithubVerifyService::new(
                store.clone(),
                config.github_verify.clone(),
                config.server.public_base_url.clone(),
            )?
            .with_oauth_ui_base_url(oauth_ui_base_url),
        );
        let cron = Arc::new(Mutex::new(CronScheduler::new()));

        // 物理隔离：内部 Sidecar WS Broker 与二进制媒体上传分别绑定独立 `127.0.0.1:0` 回环端口，
        // 绝不挂载在公网 Kastron HTTP 端口上。
        let rpc_listener = TcpListener::bind("127.0.0.1:0").await?;
        let rpc_addr = rpc_listener.local_addr()?;
        let rpc_ws_url = format!("ws://{rpc_addr}/internal/rpc");

        let media_listener = TcpListener::bind("127.0.0.1:0").await?;
        let media_addr = media_listener.local_addr()?;
        let media_http_url = format!("http://{media_addr}/internal/media");

        let broker = WsBroker::new();
        let broker_for_hook = broker.clone();
        let sup_cfg = SupervisorConfig::new(
            &config.storage.plugins_dir,
            &config.storage.plugins_data_dir,
            rpc_ws_url.clone(),
            media_http_url.clone(),
        )
        .with_shutdown_hook(Arc::new(move |plugin_id, reason, grace_ms| {
            let b = broker_for_hook.clone();
            Box::pin(async move {
                b.send_graceful_shutdown(&plugin_id, &reason, grace_ms)
                    .await;
            })
        }));
        let supervisor = Supervisor::new(sup_cfg);

        let (event_tx, event_rx) = mpsc::channel(WEBHOOK_QUEUE_CAPACITY);
        let error_collector = bot_core::ErrorCollector::new(store.clone());
        let state = HostState {
            config: Arc::new(config),
            store,
            router,
            sender,
            media,
            supervisor,
            github,
            github_verify,
            broker,
            cron,
            bots: Arc::new(bot_auths),
            event_tx,
            log_handle,
            started_at: Instant::now(),
            rpc_ws_url,
            media_http_url,
            active_commands: Arc::new(Mutex::new(HashMap::new())),
            recent_events: Arc::new(Mutex::new(HashMap::new())),
            rate_limiter: RateLimitEngine::new(),
            error_collector,
        };

        let (rpc_shutdown_tx, rpc_shutdown_rx) = oneshot::channel();
        let (media_shutdown_tx, media_shutdown_rx) = oneshot::channel();
        let (worker_shutdown_tx, worker_shutdown_rx) = oneshot::channel();

        let rpc_task =
            state
                .broker
                .clone()
                .spawn_listener(rpc_listener, state.clone(), rpc_shutdown_rx);
        let media_task =
            spawn_internal_media_server(media_listener, state.clone(), media_shutdown_rx);
        let worker_tasks = spawn_background_workers(state.clone(), event_rx, worker_shutdown_rx);
        let server_tasks = vec![rpc_task, media_task];
        let release_push_task = crate::release_push::poller::spawn_background(state.clone());

        Ok(Self {
            state,
            rpc_addr,
            media_addr,
            rpc_shutdown_tx: Some(rpc_shutdown_tx),
            media_shutdown_tx: Some(media_shutdown_tx),
            worker_shutdown_tx: Some(worker_shutdown_tx),
            worker_tasks,
            server_tasks,
            release_push_task,
        })
    }

    /// 优雅停机：先停止接新事件并有界排空在途分发任务（此时 Sidecar 与内部 RPC 仍在线），
    /// 再下发 `host.shutdown` 停止全部 Sidecar 进程树，最后关闭内部回环监听。
    pub async fn shutdown(mut self, reason: &str) {
        if let Some(task) = self.release_push_task.take() {
            task.abort();
        }
        if let Some(tx) = self.worker_shutdown_tx.take() {
            let _ = tx.send(());
        }
        for handle in self.worker_tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(6), handle).await;
        }
        self.state.supervisor.shutdown_all(reason).await;
        if let Some(tx) = self.rpc_shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.media_shutdown_tx.take() {
            let _ = tx.send(());
        }
        for handle in self.server_tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(3), handle).await;
        }
    }
}

/// 构造 Admin 路由使用的常量时间 Bearer 鉴权器。
#[must_use]
pub fn build_admin_verifier(config: &HostConfig) -> ConstantTimeAdminVerifier {
    let tokens = config
        .server
        .admin_tokens
        .iter()
        .map(|s| Zeroizing::new(s.expose_secret().to_owned()))
        .collect();
    ConstantTimeAdminVerifier::new("admin", tokens)
}
