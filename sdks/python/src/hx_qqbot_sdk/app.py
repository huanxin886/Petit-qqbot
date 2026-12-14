"""装饰器驱动的 `PluginApp` 与双向 WebSocket `PluginRuntime`。

生命周期严格对齐 `docs/rpc-protocol-v1.md`：
1. WS Upgrade 携带 `Authorization: Bearer <BOT_PLUGIN_TOKEN>` 与 `X-Plugin-Id: <BOT_PLUGIN_ID>`
2. 首帧发送 `plugin.hello`（`protocol_version = "1.0"`）
3. 随后发送 `plugin.register`
4. 启动后台自动 `plugin.heartbeat`
5. 双向并发处理 Host -> Sidecar 请求与 Sidecar -> Host 调用
6. 收到 `host.shutdown` 时立即回复 `{"ack": true}`，并在 `grace_period_ms` 内排空在途任务后退出
"""

from __future__ import annotations

import asyncio
import logging
import sys
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from .client import HostClient, PluginEnvConfig
from .error_handler import ErrorCollector, ErrorHandler
from .errors import RpcError
from .protocol import (
    CommandSubroute,
    CronTriggerParams,
    DispatchOutcome,
    EventDispatchParams,
    EventGuardParams,
    EventGuardResult,
    HttpForwardParams,
    HttpForwardResult,
    Methods,
    PermissionLevel,
    RouteScope,
    WebhookGithubParams,
    normalize_permission_level,
)
from .runtime import DEFAULT_MIN_HEARTBEAT_MS as _DEFAULT_MIN_HEARTBEAT_MS
from .runtime import PluginRuntime, ShutdownSummary

logger = logging.getLogger("hx_qqbot_sdk")

DispatchHandler = Callable[[HostClient, EventDispatchParams], Awaitable[Any]]
GuardHandler = Callable[[HostClient, EventGuardParams], Awaitable[Any]]
CronHandler = Callable[[HostClient, CronTriggerParams], Awaitable[Any]]
HttpHandler = Callable[[HostClient, HttpForwardParams], Awaitable[Any]]
GithubWebhookHandler = Callable[[HostClient, WebhookGithubParams], Awaitable[Any]]


@dataclass(slots=True)
class CommandEntry:
    name: str
    aliases: list[str]
    description: str
    usage: str | None
    scopes: list[RouteScope]
    priority: int
    bot_filter: frozenset[str] | None
    handler: DispatchHandler
    admin_only: bool = False
    min_level: PermissionLevel | None = None
    category: str | None = None
    subcommands: list[CommandSubroute] = field(default_factory=list)

    def effective_min_level(self) -> PermissionLevel:
        if self.min_level is not None:
            return self.min_level
        return PermissionLevel.ADMIN if self.admin_only else PermissionLevel.USER

    def to_wire_dict(self) -> dict[str, Any]:
        # 严格对齐 Rust `bot_rpc_schema::CommandRoute` 的 skip_serializing_if 规则
        out: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "priority": int(self.priority),
        }
        if self.aliases:
            out["aliases"] = list(self.aliases)
        if self.scopes:
            out["scopes"] = [str(RouteScope(s)) for s in self.scopes]
        if self.admin_only:
            out["admin_only"] = True
        if self.min_level is not None:
            out["min_level"] = str(self.min_level)
        if self.usage is not None:
            out["usage"] = self.usage
        if self.category is not None:
            out["category"] = self.category
        if self.subcommands:
            out["subcommands"] = [sub.to_dict() for sub in self.subcommands]
        return out


@dataclass(slots=True)
class _InteractionEntry:
    prefix: str
    description: str
    bot_filter: frozenset[str] | None
    handler: DispatchHandler


@dataclass(slots=True)
class _GuardEntry:
    guard_id: str
    event_types: list[str]
    priority: int
    handler: GuardHandler


@dataclass(slots=True)
class _ObserverEntry:
    observer_id: str
    event_types: list[str]
    handler: DispatchHandler


@dataclass(slots=True)
class _FallbackEntry:
    priority: int
    handler: DispatchHandler


@dataclass(slots=True)
class _CronEntry:
    cron_id: str
    schedule: str
    description: str
    handler: CronHandler


@dataclass(slots=True)
class _HttpEntry:
    mount_id: str
    path_prefix: str
    handler: HttpHandler


@dataclass(slots=True)
class _GithubWebhookEntry:
    events: frozenset[str]
    handler: GithubWebhookHandler


@dataclass(slots=True)
class PluginApp:
    """Sidecar 插件路由与应用容器。"""

    plugin_version: str = "0.1.0"
    rpc_timeout: float = 15.0
    error_collector: ErrorCollector = field(default_factory=ErrorCollector, init=False, repr=False)
    error_handler: ErrorHandler = field(init=False, repr=False)
    _commands: list[CommandEntry] = field(default_factory=list, init=False, repr=False)
    _command_map: dict[str, CommandEntry] = field(default_factory=dict, init=False, repr=False)
    _interactions: list[_InteractionEntry] = field(default_factory=list, init=False, repr=False)
    _guards: dict[str, _GuardEntry] = field(default_factory=dict, init=False, repr=False)
    _observers: dict[str, _ObserverEntry] = field(default_factory=dict, init=False, repr=False)
    _fallbacks: list[_FallbackEntry] = field(default_factory=list, init=False, repr=False)
    _session_handler: DispatchHandler | None = field(default=None, init=False, repr=False)
    _crons: dict[str, _CronEntry] = field(default_factory=dict, init=False, repr=False)
    _http_handlers: list[_HttpEntry] = field(default_factory=list, init=False, repr=False)
    _github_handlers: list[_GithubWebhookEntry] = field(
        default_factory=list, init=False, repr=False
    )

    def __post_init__(self) -> None:
        self.error_handler = ErrorHandler(self.error_collector)

    @property
    def commands(self) -> tuple[CommandEntry, ...]:
        """返回已注册指令元数据（可用于动态生成帮助卡片）。"""
        return tuple(self._commands)

    # ---- 装饰器 API ----

    def command(
        self,
        name: str,
        *,
        aliases: Sequence[str] | None = None,
        description: str = "",
        usage: str | None = None,
        scopes: Sequence[RouteScope | str] | None = None,
        priority: int = 100,
        bot_filter: Sequence[str] | None = None,
        admin_only: bool = False,
        min_level: PermissionLevel | str | None = None,
        category: str | None = None,
        subcommands: Sequence[CommandSubroute] | None = None,
    ) -> Callable[[DispatchHandler], DispatchHandler]:
        """注册文本指令路由处理器。"""
        alias_list = list(aliases) if aliases else []
        scope_list = [RouteScope(s) for s in scopes] if scopes else []
        sub_list = list(subcommands) if subcommands else []
        bots = frozenset(bot_filter) if bot_filter else None
        norm_min = normalize_permission_level(min_level) if min_level is not None else None
        # 对齐 Rust 兼容契约：min_level >= admin 时同步置 admin_only = True
        eff_admin_only = bool(admin_only) or (norm_min is not None and norm_min.is_admin())

        def decorator(fn: DispatchHandler) -> DispatchHandler:
            entry = CommandEntry(
                name=name,
                aliases=alias_list,
                description=description,
                usage=usage,
                scopes=scope_list,
                priority=priority,
                bot_filter=bots,
                handler=fn,
                admin_only=eff_admin_only,
                min_level=norm_min,
                category=category,
                subcommands=sub_list,
            )
            self._commands.append(entry)
            self._command_map[name] = entry
            for alias in alias_list:
                self._command_map[alias] = entry
            return fn

        return decorator

    def interaction(
        self,
        prefix: str,
        *,
        description: str = "",
        bot_filter: Sequence[str] | None = None,
    ) -> Callable[[DispatchHandler], DispatchHandler]:
        """注册 Inline Keyboard 按钮互动回调前缀处理器（按前缀长度降序匹配）。"""
        bots = frozenset(bot_filter) if bot_filter else None

        def decorator(fn: DispatchHandler) -> DispatchHandler:
            self._interactions.append(
                _InteractionEntry(
                    prefix=prefix,
                    description=description,
                    bot_filter=bots,
                    handler=fn,
                )
            )
            self._interactions.sort(key=lambda item: len(item.prefix), reverse=True)
            return fn

        return decorator

    def guard(
        self,
        guard_id: str | None = None,
        *,
        event_types: Sequence[str] | None = None,
        priority: int = 100,
    ) -> Callable[[GuardHandler], GuardHandler]:
        """注册前置事件守卫处理器（未显式传 `guard_id` 时使用函数名）。"""
        events = list(event_types) if event_types else []

        def decorator(fn: GuardHandler) -> GuardHandler:
            gid = guard_id or fn.__name__
            self._guards[gid] = _GuardEntry(
                guard_id=gid,
                event_types=events,
                priority=priority,
                handler=fn,
            )
            return fn

        return decorator

    def fallback(self, *, priority: int = 100) -> Callable[[DispatchHandler], DispatchHandler]:
        """注册未命中指令时的兜底处理器（多个处理器按 priority 升序尝试）。"""

        def decorator(fn: DispatchHandler) -> DispatchHandler:
            self._fallbacks.append(_FallbackEntry(priority=priority, handler=fn))
            self._fallbacks.sort(key=lambda item: item.priority)
            return fn

        return decorator

    def session(self) -> Callable[[DispatchHandler], DispatchHandler]:
        """注册独占多轮会话处理器（未注册时 `route_kind == "session"` 回退到 `fallback`）。"""

        def decorator(fn: DispatchHandler) -> DispatchHandler:
            self._session_handler = fn
            return fn

        return decorator

    def observer(
        self,
        observer_id: str | None = None,
        *,
        event_types: Sequence[str] | None = None,
    ) -> Callable[[DispatchHandler], DispatchHandler]:
        """注册只读旁路观察者处理器（未显式传 `observer_id` 时使用函数名）。"""
        events = list(event_types) if event_types else []

        def decorator(fn: DispatchHandler) -> DispatchHandler:
            oid = observer_id or fn.__name__
            self._observers[oid] = _ObserverEntry(
                observer_id=oid,
                event_types=events,
                handler=fn,
            )
            return fn

        return decorator

    def cron(
        self,
        cron_id: str,
        schedule: str,
        *,
        description: str = "",
    ) -> Callable[[CronHandler], CronHandler]:
        """注册定时任务处理器（需在 `plugin.toml` 声明 `cron:register`）。"""

        def decorator(fn: CronHandler) -> CronHandler:
            self._crons[cron_id] = _CronEntry(
                cron_id=cron_id,
                schedule=schedule,
                description=description,
                handler=fn,
            )
            return fn

        return decorator

    def http(
        self,
        mount_id: str | None = None,
        path_prefix: str = "/",
    ) -> Callable[[HttpHandler], HttpHandler]:
        """注册 HTTP 转发处理器（需在 `plugin.toml` 声明 `http:mount` 与 `[http_mount]`）。"""
        normalized_prefix = path_prefix if path_prefix.startswith("/") else f"/{path_prefix}"

        def decorator(fn: HttpHandler) -> HttpHandler:
            mid = mount_id or fn.__name__
            self._http_handlers.append(
                _HttpEntry(mount_id=mid, path_prefix=normalized_prefix, handler=fn)
            )
            self._http_handlers.sort(key=lambda item: len(item.path_prefix), reverse=True)
            return fn

        return decorator

    def github_webhook(
        self,
        events: Sequence[str] | None = None,
    ) -> Callable[[GithubWebhookHandler], GithubWebhookHandler]:
        """注册 GitHub Webhook 事件订阅处理器（`events` 为空表示接收全部转发事件）。"""
        event_set = frozenset(events) if events else frozenset()

        def decorator(fn: GithubWebhookHandler) -> GithubWebhookHandler:
            self._github_handlers.append(_GithubWebhookEntry(events=event_set, handler=fn))
            return fn

        return decorator

    # ---- 注册表与请求分发 ----

    def registration_payload(self) -> dict[str, Any]:
        """构造 `plugin.register` 线格式字典（严格对齐 Rust `PluginRegisterParams`）。"""
        guards_sorted = sorted(self._guards.values(), key=lambda g: g.priority)
        gh_events: list[str] = []
        seen_events: set[str] = set()
        for gh in self._github_handlers:
            for ev in sorted(gh.events):
                if ev not in seen_events:
                    seen_events.add(ev)
                    gh_events.append(ev)

        return {
            "commands": [cmd.to_wire_dict() for cmd in self._commands],
            "interactions": [
                {"prefix": item.prefix, "description": item.description}
                for item in self._interactions
            ],
            "guards": [_guard_to_wire(item) for item in guards_sorted],
            "observers": [_observer_to_wire(item) for item in self._observers.values()],
            "fallback": bool(self._fallbacks or self._session_handler is not None),
            "crons": [
                {"id": c.cron_id, "schedule": c.schedule, "description": c.description}
                for c in self._crons.values()
            ],
            "github_webhook_events": gh_events,
            "http_enabled": bool(self._http_handlers),
        }

    async def dispatch_rpc(self, client: HostClient, method: str, params: Any) -> Any:
        """按 Host -> Sidecar 方法名路由并执行对应处理器。"""
        if not isinstance(params, dict):
            raise RpcError.invalid_params(f"`params` for `{method}` must be a JSON object")

        if method == Methods.EVENT_GUARD:
            parsed = _parse_params(EventGuardParams.from_dict, params)
            return (await self._handle_guard(client, parsed)).to_dict()

        if method == Methods.EVENT_DISPATCH:
            parsed = _parse_params(EventDispatchParams.from_dict, params)
            outcome = await self._handle_dispatch(client, parsed)
            return {"outcome": outcome.to_dict()}

        if method == Methods.CRON_TRIGGER:
            parsed = _parse_params(CronTriggerParams.from_dict, params)
            return await self._handle_cron(client, parsed)

        if method == Methods.HTTP_FORWARD:
            parsed = _parse_params(HttpForwardParams.from_dict, params)
            return await self._handle_http(client, parsed)

        if method == Methods.WEBHOOK_GITHUB:
            parsed = _parse_params(WebhookGithubParams.from_dict, params)
            return await self._handle_github_webhook(client, parsed)

        raise RpcError.method_not_found(method)

    async def _handle_guard(self, client: HostClient, params: EventGuardParams) -> EventGuardResult:
        entry = self._guards.get(params.guard_id)
        if entry is None:
            return EventGuardResult.allow()
        raw = await entry.handler(client, params)
        if isinstance(raw, EventGuardResult):
            return raw
        if raw is None or raw is True:
            return EventGuardResult.allow()
        if raw is False:
            return EventGuardResult.block()
        if isinstance(raw, str):
            return EventGuardResult.block(raw)
        raise RpcError.internal(f"unsupported guard return type: {type(raw).__name__}")

    async def _handle_dispatch(
        self, client: HostClient, params: EventDispatchParams
    ) -> DispatchOutcome:
        kind = params.route_kind
        bot_id = params.envelope.bot_id

        if kind == "command":
            entry = self._command_map.get(params.route_key or "")
            if entry is None or (entry.bot_filter is not None and bot_id not in entry.bot_filter):
                return DispatchOutcome.ignored()
            try:
                raw_outcome = await entry.handler(client, params)
            except Exception as exc:
                await self.error_handler.handle_exception(
                    client,
                    params.envelope,
                    command=entry.name,
                    exc=exc,
                    stage="command_handler",
                )
                return DispatchOutcome.handled()
            return _coerce_dispatch_outcome(raw_outcome)

        if kind == "interaction":
            key = params.route_key or params.envelope.button_data or ""
            for item in self._interactions:
                if key == item.prefix or key.startswith(item.prefix):
                    if item.bot_filter is not None and bot_id not in item.bot_filter:
                        return DispatchOutcome.ignored()
                    return _coerce_dispatch_outcome(await item.handler(client, params))
            return DispatchOutcome.ignored()

        if kind == "observer":
            obs = self._observers.get(params.route_key or "")
            if obs is None:
                return DispatchOutcome.ignored()
            return _coerce_dispatch_outcome(await obs.handler(client, params))

        if kind == "session" and self._session_handler is not None:
            return _coerce_dispatch_outcome(await self._session_handler(client, params))

        if kind in ("fallback", "session"):
            for fb in self._fallbacks:
                outcome = _coerce_dispatch_outcome(await fb.handler(client, params))
                if outcome.kind == "handled":
                    return outcome
            return DispatchOutcome.ignored()

        return DispatchOutcome.ignored()

    async def _handle_cron(self, client: HostClient, params: CronTriggerParams) -> dict[str, bool]:
        entry = self._crons.get(params.cron_id)
        if entry is None:
            raise RpcError.method_not_found(f"cron:{params.cron_id}")
        raw = await entry.handler(client, params)
        if isinstance(raw, dict) and "ok" in raw:
            return {"ok": bool(raw["ok"])}
        return {"ok": True if raw is None else bool(raw)}

    async def _handle_http(self, client: HostClient, params: HttpForwardParams) -> dict[str, Any]:
        if not self._http_handlers:
            raise RpcError.method_not_found(Methods.HTTP_FORWARD)
        for entry in self._http_handlers:
            if _match_http_prefix(params.path, entry.path_prefix):
                raw = await entry.handler(client, params)
                if isinstance(raw, HttpForwardResult):
                    return raw.to_dict()
                if isinstance(raw, dict):
                    return raw
                raise RpcError.internal(f"unsupported http return type: {type(raw).__name__}")
        return HttpForwardResult.text("not found", status=404).to_dict()

    async def _handle_github_webhook(
        self, client: HostClient, params: WebhookGithubParams
    ) -> dict[str, bool]:
        if not self._github_handlers:
            raise RpcError.method_not_found(Methods.WEBHOOK_GITHUB)
        matched = [h for h in self._github_handlers if not h.events or params.event in h.events]
        if not matched:
            return {"accepted": False}
        accepted = False
        for entry in matched:
            raw = await entry.handler(client, params)
            if isinstance(raw, dict) and "accepted" in raw:
                accepted = accepted or bool(raw["accepted"])
            else:
                accepted = accepted or (True if raw is None else bool(raw))
        return {"accepted": accepted}

    # ---- 启动快捷入口 ----

    async def run(
        self,
        config: PluginEnvConfig | None = None,
        *,
        min_heartbeat_ms: int = _DEFAULT_MIN_HEARTBEAT_MS,
    ) -> ShutdownSummary:
        """连接宿主 WS 并运行完整 Sidecar 生命周期。"""
        env = PluginEnvConfig.from_env() if config is None else config
        runtime = PluginRuntime(env, min_heartbeat_ms=min_heartbeat_ms)
        return await runtime.run(self)

    def run_forever(self, config: PluginEnvConfig | None = None) -> None:
        """同步进程入口：收到 `host.shutdown` 优雅退出返回 0，意外断连返回 1 以触发重启。"""
        summary = asyncio.run(self.run(config))
        logger.info("plugin exited (graceful=%s, reason=%s)", summary.graceful, summary.reason)
        if not summary.graceful:
            raise SystemExit(1)
        sys.exit(0)


def _guard_to_wire(entry: _GuardEntry) -> dict[str, Any]:
    out: dict[str, Any] = {"id": entry.guard_id, "priority": int(entry.priority)}
    if entry.event_types:
        out["event_types"] = list(entry.event_types)
    return out


def _observer_to_wire(entry: _ObserverEntry) -> dict[str, Any]:
    out: dict[str, Any] = {"id": entry.observer_id}
    if entry.event_types:
        out["event_types"] = list(entry.event_types)
    return out


def _parse_params(factory: Callable[[dict[str, Any]], Any], raw: dict[str, Any]) -> Any:
    try:
        return factory(raw)
    except (KeyError, TypeError, ValueError) as exc:
        raise RpcError.invalid_params(f"invalid params: {exc}") from exc


def _coerce_dispatch_outcome(raw: Any) -> DispatchOutcome:
    if isinstance(raw, DispatchOutcome):
        return raw
    if raw is None or raw is True:
        return DispatchOutcome.handled()
    if raw is False:
        return DispatchOutcome.ignored()
    raise RpcError.internal(f"unsupported dispatch return type: {type(raw).__name__}")


def _match_http_prefix(path: str, prefix: str) -> bool:
    if prefix == "/":
        return True
    cleaned = prefix.rstrip("/")
    return path == cleaned or path.startswith(f"{cleaned}/")
