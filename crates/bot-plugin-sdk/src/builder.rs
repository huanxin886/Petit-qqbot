//! 插件路由与处理器注册构造器 [`PluginBuilder`]。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bot_rpc_schema::{
    CommandRoute, CommandSubroute, CronRegistration, CronTriggerParams, CronTriggerResult,
    DispatchOutcome, EventDispatchParams, EventDispatchResult, EventGuardParams, EventGuardResult,
    GuardAction, GuardRegistration, HttpForwardParams, HttpForwardResult, InteractionRoute,
    ObserverRegistration, PermissionLevel, PluginRegisterParams, RouteScope, RpcError,
    WebhookGithubParams, WebhookGithubResult,
};

use crate::client::HostClient;
use crate::error::SdkError;

/// SDK 统一异步处理器返回值类型。
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub type DispatchHandler = Arc<
    dyn Fn(HostClient, EventDispatchParams) -> BoxFuture<'static, Result<DispatchOutcome, SdkError>>
        + Send
        + Sync,
>;
pub type GuardHandler = Arc<
    dyn Fn(HostClient, EventGuardParams) -> BoxFuture<'static, Result<EventGuardResult, SdkError>>
        + Send
        + Sync,
>;
pub type CronHandler = Arc<
    dyn Fn(HostClient, CronTriggerParams) -> BoxFuture<'static, Result<CronTriggerResult, SdkError>>
        + Send
        + Sync,
>;
pub type HttpHandler = Arc<
    dyn Fn(HostClient, HttpForwardParams) -> BoxFuture<'static, Result<HttpForwardResult, SdkError>>
        + Send
        + Sync,
>;
pub type GithubWebhookHandler = Arc<
    dyn Fn(
            HostClient,
            WebhookGithubParams,
        ) -> BoxFuture<'static, Result<WebhookGithubResult, SdkError>>
        + Send
        + Sync,
>;
pub type ReadyHandler = Arc<dyn Fn(HostClient) -> BoxFuture<'static, ()> + Send + Sync>;

/// 链式构造 [`CommandRoute`] 的辅助构建器（默认 `admin_only = false`、`priority = 100`）。
#[derive(Debug, Clone)]
pub struct CommandRouteBuilder {
    route: CommandRoute,
}

impl CommandRouteBuilder {
    /// 创建指定主指令名的路由构建器（如 `"/gh"`）。
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            route: CommandRoute {
                name: name.into(),
                aliases: Vec::new(),
                description: String::new(),
                scopes: Vec::new(),
                priority: 100,
                admin_only: false,
                min_level: None,
                usage: None,
                category: None,
                subcommands: Vec::new(),
            },
        }
    }

    /// 追加单个指令别名（如 `"/github"`）。
    #[must_use]
    pub fn alias(mut self, alias: impl Into<String>) -> Self {
        self.route.aliases.push(alias.into());
        self
    }

    /// 批量设置指令别名。
    #[must_use]
    pub fn aliases<I, S>(mut self, aliases: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.route.aliases = aliases.into_iter().map(Into::into).collect();
        self
    }

    /// 设置简明中文指令说明。
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.route.description = description.into();
        self
    }

    /// 限制指令生效场景范围（为空表示全场景）。
    #[must_use]
    pub fn scopes(mut self, scopes: Vec<RouteScope>) -> Self {
        self.route.scopes = scopes;
        self
    }

    /// 设置路由匹配优先级（数值越小越优先，默认 `100`）。
    #[must_use]
    pub const fn priority(mut self, priority: i32) -> Self {
        self.route.priority = priority;
        self
    }

    /// 声明该指令是否仅管理员可见且可执行（默认 `false`；推荐使用 [`Self::min_level`]）。
    #[must_use]
    pub const fn admin_only(mut self, admin_only: bool) -> Self {
        self.route.admin_only = admin_only;
        self
    }

    /// 设置指令最低可见与可执行权限等级，并同步 `admin_only = level.is_admin()` 兼容旧组件。
    #[must_use]
    pub const fn min_level(mut self, level: PermissionLevel) -> Self {
        self.route.min_level = Some(level);
        self.route.admin_only = level.is_admin();
        self
    }

    /// 设置可选参数用法提示（如 `"[dark|light]"`）。
    #[must_use]
    pub fn usage(mut self, usage: impl Into<String>) -> Self {
        self.route.usage = Some(usage.into());
        self
    }

    /// 设置 `/help` 菜单分组名（如 `"娱乐与工具"` / `"系统运维与调试"`）。
    #[must_use]
    pub fn category(mut self, category: impl Into<String>) -> Self {
        self.route.category = Some(category.into());
        self
    }

    /// 追加单条子命令元数据。
    #[must_use]
    pub fn subcommand(
        mut self,
        name: impl Into<String>,
        description: impl Into<String>,
        admin_only: bool,
    ) -> Self {
        self.route.subcommands.push(CommandSubroute {
            name: name.into(),
            description: description.into(),
            admin_only,
            min_level: None,
        });
        self
    }

    /// 追加带显式最低权限等级的子命令元数据（自动同步 `admin_only`）。
    #[must_use]
    pub fn subcommand_with_level(
        mut self,
        name: impl Into<String>,
        description: impl Into<String>,
        min_level: PermissionLevel,
    ) -> Self {
        self.route.subcommands.push(CommandSubroute::with_min_level(
            name,
            description,
            min_level,
        ));
        self
    }

    /// 批量设置子命令元数据列表（供宿主 `/help` 按权限分组展示）。
    #[must_use]
    pub fn subcommands(mut self, subcommands: Vec<CommandSubroute>) -> Self {
        self.route.subcommands = subcommands;
        self
    }

    /// 完成构建并返回 [`CommandRoute`]。
    #[must_use]
    pub fn build(self) -> CommandRoute {
        self.route
    }
}

impl From<CommandRouteBuilder> for CommandRoute {
    fn from(builder: CommandRouteBuilder) -> Self {
        builder.build()
    }
}

/// 链式构建 [`PluginApp`] 的构造器。
pub struct PluginBuilder {
    plugin_version: String,
    rpc_timeout: Duration,
    commands: Vec<CommandRoute>,
    command_handlers: HashMap<String, DispatchHandler>,
    interactions: Vec<InteractionRoute>,
    interaction_handlers: Vec<(String, DispatchHandler)>,
    guards: Vec<GuardRegistration>,
    guard_handlers: HashMap<String, GuardHandler>,
    observers: Vec<ObserverRegistration>,
    observer_handlers: HashMap<String, DispatchHandler>,
    fallback_handler: Option<DispatchHandler>,
    crons: Vec<CronRegistration>,
    cron_handlers: HashMap<String, CronHandler>,
    http_handler: Option<HttpHandler>,
    github_events: Vec<String>,
    github_handler: Option<GithubWebhookHandler>,
    on_ready_handler: Option<ReadyHandler>,
}

impl Default for PluginBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            plugin_version: "0.1.0".to_owned(),
            rpc_timeout: Duration::from_secs(15),
            commands: Vec::new(),
            command_handlers: HashMap::new(),
            interactions: Vec::new(),
            interaction_handlers: Vec::new(),
            guards: Vec::new(),
            guard_handlers: HashMap::new(),
            observers: Vec::new(),
            observer_handlers: HashMap::new(),
            fallback_handler: None,
            crons: Vec::new(),
            cron_handlers: HashMap::new(),
            http_handler: None,
            github_events: Vec::new(),
            github_handler: None,
            on_ready_handler: None,
        }
    }

    /// 设置上报给宿主 `plugin.hello` 的插件版本号。
    #[must_use]
    pub fn plugin_version(mut self, version: impl Into<String>) -> Self {
        self.plugin_version = version.into();
        self
    }

    /// 设置 [`HostClient`] 默认单次 RPC 超时时间。
    #[must_use]
    pub const fn rpc_timeout(mut self, timeout: Duration) -> Self {
        self.rpc_timeout = timeout;
        self
    }

    /// 注册文本指令路由与处理器（同时为 `aliases` 建立本地分发映射）。
    ///
    /// 兼容直接传入 [`CommandRoute`] 或 [`CommandRouteBuilder`]。
    #[must_use]
    pub fn command<F, Fut>(mut self, route: impl Into<CommandRoute>, handler: F) -> Self
    where
        F: Fn(HostClient, EventDispatchParams) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<DispatchOutcome, SdkError>> + Send + 'static,
    {
        let route = route.into();
        let wrapped: DispatchHandler =
            Arc::new(move |client, params| Box::pin(handler(client, params)));
        self.command_handlers
            .insert(route.name.clone(), Arc::clone(&wrapped));
        for alias in &route.aliases {
            self.command_handlers
                .insert(alias.clone(), Arc::clone(&wrapped));
        }
        self.commands.push(route);
        self
    }

    /// 注册按钮/互动回调前缀路由与处理器。
    #[must_use]
    pub fn interaction_prefix<F, Fut>(
        mut self,
        prefix: impl Into<String>,
        description: impl Into<String>,
        handler: F,
    ) -> Self
    where
        F: Fn(HostClient, EventDispatchParams) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<DispatchOutcome, SdkError>> + Send + 'static,
    {
        let prefix = prefix.into();
        let wrapped: DispatchHandler =
            Arc::new(move |client, params| Box::pin(handler(client, params)));
        self.interactions.push(InteractionRoute {
            prefix: prefix.clone(),
            description: description.into(),
        });
        self.interaction_handlers.push((prefix, wrapped));
        // 按前缀长度降序排列，保证更具体的子前缀优先命中。
        self.interaction_handlers
            .sort_by_key(|b| std::cmp::Reverse(b.0.len()));
        self
    }

    /// 注册前置事件守卫（可在路由前拦截事件）。
    #[must_use]
    pub fn guard<F, Fut>(mut self, registration: GuardRegistration, handler: F) -> Self
    where
        F: Fn(HostClient, EventGuardParams) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<EventGuardResult, SdkError>> + Send + 'static,
    {
        let wrapped: GuardHandler =
            Arc::new(move |client, params| Box::pin(handler(client, params)));
        self.guard_handlers.insert(registration.id.clone(), wrapped);
        self.guards.push(registration);
        self
    }

    /// 注册未命中任何指令时的兜底处理器。
    #[must_use]
    pub fn fallback<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(HostClient, EventDispatchParams) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<DispatchOutcome, SdkError>> + Send + 'static,
    {
        self.fallback_handler = Some(Arc::new(move |client, params| {
            Box::pin(handler(client, params))
        }));
        self
    }

    /// 注册只读旁路观察者处理器。
    #[must_use]
    pub fn observer<F, Fut>(mut self, registration: ObserverRegistration, handler: F) -> Self
    where
        F: Fn(HostClient, EventDispatchParams) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<DispatchOutcome, SdkError>> + Send + 'static,
    {
        let wrapped: DispatchHandler =
            Arc::new(move |client, params| Box::pin(handler(client, params)));
        self.observer_handlers
            .insert(registration.id.clone(), wrapped);
        self.observers.push(registration);
        self
    }

    /// 注册定时任务（需在 `plugin.toml` 声明 `cron:register`）。
    #[must_use]
    pub fn cron<F, Fut>(mut self, registration: CronRegistration, handler: F) -> Self
    where
        F: Fn(HostClient, CronTriggerParams) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<CronTriggerResult, SdkError>> + Send + 'static,
    {
        let wrapped: CronHandler =
            Arc::new(move |client, params| Box::pin(handler(client, params)));
        self.cron_handlers.insert(registration.id.clone(), wrapped);
        self.crons.push(registration);
        self
    }

    /// 注册挂载子路由的 HTTP 转发处理器（需在 `plugin.toml` 声明 `http:mount`）。
    #[must_use]
    pub fn http_handler<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(HostClient, HttpForwardParams) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HttpForwardResult, SdkError>> + Send + 'static,
    {
        self.http_handler = Some(Arc::new(move |client, params| {
            Box::pin(handler(client, params))
        }));
        self
    }

    /// 注册 GitHub Webhook 事件订阅与处理器。
    #[must_use]
    pub fn github_webhook<F, Fut>(mut self, events: Vec<String>, handler: F) -> Self
    where
        F: Fn(HostClient, WebhookGithubParams) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<WebhookGithubResult, SdkError>> + Send + 'static,
    {
        self.github_events = events;
        self.github_handler = Some(Arc::new(move |client, params| {
            Box::pin(handler(client, params))
        }));
        self
    }

    /// 注册在 `plugin.register` 握手完成后异步触发一次的就绪钩子（如同步本地状态到宿主）。
    #[must_use]
    pub fn on_ready<F, Fut>(mut self, handler: F) -> Self
    where
        F: Fn(HostClient) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on_ready_handler = Some(Arc::new(move |client| Box::pin(handler(client))));
        self
    }

    /// 冻结路由表生成不可变 [`PluginApp`]。
    #[must_use]
    pub fn build(self) -> PluginApp {
        PluginApp {
            plugin_version: self.plugin_version,
            rpc_timeout: self.rpc_timeout,
            registration: PluginRegisterParams {
                commands: self.commands,
                interactions: self.interactions,
                guards: self.guards,
                observers: self.observers,
                fallback: self.fallback_handler.is_some(),
                crons: self.crons,
                github_webhook_events: self.github_events,
                http_enabled: self.http_handler.is_some(),
            },
            command_handlers: self.command_handlers,
            interaction_handlers: self.interaction_handlers,
            guard_handlers: self.guard_handlers,
            observer_handlers: self.observer_handlers,
            fallback_handler: self.fallback_handler,
            cron_handlers: self.cron_handlers,
            http_handler: self.http_handler,
            github_handler: self.github_handler,
            on_ready_handler: self.on_ready_handler,
        }
    }
}

/// 冻结后的插件路由与处理器集合，交由 [`crate::PluginRuntime::run`] 驱动。
pub struct PluginApp {
    pub(crate) plugin_version: String,
    pub(crate) rpc_timeout: Duration,
    pub(crate) registration: PluginRegisterParams,
    command_handlers: HashMap<String, DispatchHandler>,
    interaction_handlers: Vec<(String, DispatchHandler)>,
    guard_handlers: HashMap<String, GuardHandler>,
    observer_handlers: HashMap<String, DispatchHandler>,
    fallback_handler: Option<DispatchHandler>,
    cron_handlers: HashMap<String, CronHandler>,
    http_handler: Option<HttpHandler>,
    github_handler: Option<GithubWebhookHandler>,
    pub(crate) on_ready_handler: Option<ReadyHandler>,
}

impl PluginApp {
    /// 查看将要通过 `plugin.register` 上报的注册表。
    #[must_use]
    pub fn registration(&self) -> &PluginRegisterParams {
        &self.registration
    }

    pub(crate) async fn handle_guard(
        &self,
        client: HostClient,
        params: EventGuardParams,
    ) -> Result<EventGuardResult, RpcError> {
        let Some(handler) = self.guard_handlers.get(&params.guard_id) else {
            return Ok(EventGuardResult {
                action: GuardAction::Allow,
                reason: None,
            });
        };
        handler(client, params).await.map_err(sdk_err_to_rpc)
    }

    pub(crate) async fn handle_dispatch(
        &self,
        client: HostClient,
        params: EventDispatchParams,
    ) -> Result<EventDispatchResult, RpcError> {
        let handler = match params.route_kind.as_str() {
            "command" => params
                .route_key
                .as_deref()
                .and_then(|k| self.command_handlers.get(k)),
            "interaction" => params.route_key.as_deref().and_then(|k| {
                self.interaction_handlers
                    .iter()
                    .find(|(prefix, _)| k == prefix || k.starts_with(prefix.as_str()))
                    .map(|(_, h)| h)
            }),
            "observer" => params
                .route_key
                .as_deref()
                .and_then(|k| self.observer_handlers.get(k)),
            "fallback" | "session" => self.fallback_handler.as_ref(),
            _ => None,
        };

        let Some(handler) = handler else {
            return Ok(EventDispatchResult {
                outcome: DispatchOutcome::Ignored,
            });
        };
        let outcome = handler(client, params).await.map_err(sdk_err_to_rpc)?;
        Ok(EventDispatchResult { outcome })
    }

    pub(crate) async fn handle_cron(
        &self,
        client: HostClient,
        params: CronTriggerParams,
    ) -> Result<CronTriggerResult, RpcError> {
        let Some(handler) = self.cron_handlers.get(&params.cron_id) else {
            return Err(RpcError::method_not_found(&format!(
                "cron:{}",
                params.cron_id
            )));
        };
        handler(client, params).await.map_err(sdk_err_to_rpc)
    }

    pub(crate) async fn handle_http(
        &self,
        client: HostClient,
        params: HttpForwardParams,
    ) -> Result<HttpForwardResult, RpcError> {
        let Some(handler) = &self.http_handler else {
            return Err(RpcError::method_not_found("http.forward"));
        };
        handler(client, params).await.map_err(sdk_err_to_rpc)
    }

    pub(crate) async fn handle_github_webhook(
        &self,
        client: HostClient,
        params: WebhookGithubParams,
    ) -> Result<WebhookGithubResult, RpcError> {
        let Some(handler) = &self.github_handler else {
            return Err(RpcError::method_not_found("webhook.github"));
        };
        handler(client, params).await.map_err(sdk_err_to_rpc)
    }
}

fn sdk_err_to_rpc(err: SdkError) -> RpcError {
    match err {
        SdkError::Rpc(rpc) => rpc,
        other => RpcError::internal(other.to_string()),
    }
}
