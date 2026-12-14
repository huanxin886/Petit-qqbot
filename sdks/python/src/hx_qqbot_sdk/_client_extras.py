"""`PluginEnvConfig` 环境变量加载器与 `HostClient` GitHub 代理混入。"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .errors import ConfigError
from .protocol import (
    EnvKeys,
    GithubAsUserActionResult,
    GithubBindingStatusResult,
    GithubConfirmCodeResult,
    GithubInstallationRequestResult,
    GithubStartBindResult,
    GithubVerifyRecord,
    GithubVerifyRepoMutateParams,
    GithubVerifyRepoMutateResult,
    GithubVerifyReposListResult,
    GithubVerifyStartResult,
    GithubVerifyStatusResult,
    HeaderNames,
    Methods,
)


def _has_crlf(value: str) -> bool:
    return "\r" in value or "\n" in value


@dataclass(frozen=True, slots=True)
class PluginEnvConfig:
    """宿主拉起 Sidecar 子进程时固定注入的 6 项运行时配置。"""

    plugin_id: str
    rpc_ws_url: str
    media_http_url: str
    plugin_token: str
    data_dir: Path
    tmp_dir: Path

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> PluginEnvConfig:
        """从进程环境变量（或自定义映射）加载并校验全部必填项。"""
        source = os.environ if environ is None else environ
        return cls.from_lookup(source.get)

    @classmethod
    def from_lookup(cls, lookup: Callable[[str], str | None]) -> PluginEnvConfig:
        def read_required(key: str) -> str:
            raw = lookup(key)
            val = raw.strip() if raw is not None else ""
            if not val:
                raise ConfigError(f"missing required environment variable: {key}")
            return val

        return cls(
            plugin_id=read_required(EnvKeys.BOT_PLUGIN_ID),
            rpc_ws_url=read_required(EnvKeys.BOT_RPC_WS_URL),
            media_http_url=read_required(EnvKeys.BOT_MEDIA_HTTP_URL),
            plugin_token=read_required(EnvKeys.BOT_PLUGIN_TOKEN),
            data_dir=Path(read_required(EnvKeys.BOT_PLUGIN_DATA_DIR)),
            tmp_dir=Path(read_required(EnvKeys.BOT_PLUGIN_TMP_DIR)),
        )

    def ws_headers(self) -> dict[str, str]:
        """构造 WS Upgrade 鉴权请求头（校验不含 CRLF 防止头注入）。"""
        if _has_crlf(self.plugin_token):
            raise ConfigError("BOT_PLUGIN_TOKEN must not contain CR/LF")
        if _has_crlf(self.plugin_id):
            raise ConfigError("BOT_PLUGIN_ID must not contain CR/LF")
        return {
            HeaderNames.AUTHORIZATION: f"Bearer {self.plugin_token}",
            HeaderNames.PLUGIN_ID: self.plugin_id,
        }

    def __repr__(self) -> str:
        # 安全红线：严禁在日志/repr 中回显 BOT_PLUGIN_TOKEN
        return (
            "PluginEnvConfig("
            f"plugin_id={self.plugin_id!r}, "
            f"rpc_ws_url={self.rpc_ws_url!r}, "
            f"media_http_url={self.media_http_url!r}, "
            "plugin_token='[REDACTED]', "
            f"data_dir={self.data_dir!r}, "
            f"tmp_dir={self.tmp_dir!r})"
        )


class _GithubClientMixin:
    """`HostClient` 的 GitHub 身份代理与只读校验 RPC 方法混入。"""

    if TYPE_CHECKING:

        async def call(
            self,
            method: str,
            params: Any = None,
            *,
            timeout: float | None = None,
        ) -> Any: ...

    async def github_binding_status(self, bot_id: str, qq_openid: str) -> GithubBindingStatusResult:
        raw = await self.call(
            Methods.GITHUB_BINDING_STATUS,
            {"bot_id": bot_id, "qq_openid": qq_openid},
        )
        return GithubBindingStatusResult.from_dict(raw)

    async def github_start_bind(
        self,
        bot_id: str,
        qq_openid: str,
        *,
        display_hint: str | None = None,
    ) -> GithubStartBindResult:
        params: dict[str, Any] = {"bot_id": bot_id, "qq_openid": qq_openid}
        if display_hint is not None:
            params["display_hint"] = display_hint
        raw = await self.call(Methods.GITHUB_START_BIND, params)
        return GithubStartBindResult.from_dict(raw)

    async def github_confirm_code(
        self, bot_id: str, qq_openid: str, code: str
    ) -> GithubConfirmCodeResult:
        raw = await self.call(
            Methods.GITHUB_CONFIRM_CODE,
            {"bot_id": bot_id, "qq_openid": qq_openid, "code": code},
        )
        return GithubConfirmCodeResult.from_dict(raw)

    async def github_unbind(self, bot_id: str, qq_openid: str) -> bool:
        raw = await self.call(
            Methods.GITHUB_UNBIND,
            {"bot_id": bot_id, "qq_openid": qq_openid},
        )
        return bool(raw["unbound"])

    async def github_as_user_action(
        self,
        bot_id: str,
        qq_openid: str,
        action: dict[str, Any],
        *,
        confirmation_id: str | None = None,
    ) -> GithubAsUserActionResult:
        params: dict[str, Any] = {
            "bot_id": bot_id,
            "qq_openid": qq_openid,
            "action": action,
        }
        if confirmation_id is not None:
            params["confirmation_id"] = confirmation_id
        raw = await self.call(Methods.GITHUB_AS_USER_ACTION, params)
        return GithubAsUserActionResult.from_dict(raw)

    async def github_installation_request(
        self,
        owner: str,
        method: str,
        path: str,
        *,
        repo: str | None = None,
        query: Sequence[tuple[str, str]] | None = None,
        body: Any = None,
    ) -> GithubInstallationRequestResult:
        params: dict[str, Any] = {"owner": owner, "method": method, "path": path}
        if repo is not None:
            params["repo"] = repo
        if query is not None:
            params["query"] = [[str(k), str(v)] for k, v in query]
        if body is not None:
            params["body"] = body
        raw = await self.call(Methods.GITHUB_INSTALLATION_REQUEST, params)
        return GithubInstallationRequestResult.from_dict(raw)

    async def github_verify_start(
        self,
        bot_id: str,
        qq_openid: str,
        *,
        display_hint: str | None = None,
        scope_id: str | None = None,
        target_repos: Sequence[str] | None = None,
    ) -> GithubVerifyStartResult:
        params: dict[str, Any] = {"bot_id": bot_id, "qq_openid": qq_openid}
        if display_hint is not None:
            params["display_hint"] = display_hint
        if scope_id is not None:
            params["scope_id"] = scope_id
        if target_repos is not None:
            params["target_repos"] = list(target_repos)
        return GithubVerifyStartResult.from_dict(
            await self.call(Methods.GITHUB_VERIFY_START, params)
        )

    async def github_verify_confirm(
        self, bot_id: str, qq_openid: str, code: str
    ) -> GithubVerifyRecord:
        params = {"bot_id": bot_id, "qq_openid": qq_openid, "code": code}
        return GithubVerifyRecord.from_dict(await self.call(Methods.GITHUB_VERIFY_CONFIRM, params))

    async def github_verify_status(self, bot_id: str, qq_openid: str) -> GithubVerifyStatusResult:
        params = {"bot_id": bot_id, "qq_openid": qq_openid}
        return GithubVerifyStatusResult.from_dict(
            await self.call(Methods.GITHUB_VERIFY_STATUS, params)
        )

    async def github_verify_repos_list(self) -> GithubVerifyReposListResult:
        return GithubVerifyReposListResult.from_dict(
            await self.call(Methods.GITHUB_VERIFY_REPOS_LIST, {})
        )

    async def github_verify_repos_add(
        self,
        repo: str,
        *,
        source: str | None = None,
        bot_id: str | None = None,
        added_by: str | None = None,
    ) -> GithubVerifyRepoMutateResult:
        params = GithubVerifyRepoMutateParams(
            repo=repo, source=source, bot_id=bot_id, added_by=added_by
        )
        return GithubVerifyRepoMutateResult.from_dict(
            await self.call(Methods.GITHUB_VERIFY_REPOS_ADD, params.to_dict())
        )

    async def github_verify_repos_remove(
        self,
        repo: str,
        *,
        source: str | None = None,
        bot_id: str | None = None,
        added_by: str | None = None,
    ) -> GithubVerifyRepoMutateResult:
        params = GithubVerifyRepoMutateParams(
            repo=repo, source=source, bot_id=bot_id, added_by=added_by
        )
        return GithubVerifyRepoMutateResult.from_dict(
            await self.call(Methods.GITHUB_VERIFY_REPOS_REMOVE, params.to_dict())
        )
