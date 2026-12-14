"""`utility-py` 上游 API 查询封装与 SSRF 防护。

严格限制 `HX_API_BASE_URL` 仅允许公网 `https://` 或本地测试 `http://127.0.0.1[:port]`，
禁用不受控重定向，防止通过环境变量或 302 跳转探测内网/云元数据服务。
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx

DEFAULT_API_BASE_URL = "https://api.example.com"
DEFAULT_TIMEOUT_SECONDS = 5.0
# 限制单次上游响应体大小，避免异常大包耗尽 Sidecar 内存
MAX_RESPONSE_BYTES = 64 * 1024

_BLOCKED_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "metadata.google.internal"})


class UnsafeUrlError(ValueError):
    """上游 URL 未通过 SSRF 协议或主机白名单校验。"""


@dataclass(frozen=True, slots=True)
class HitokotoResult:
    """一言接口标准化响应。"""

    content: str
    source: str
    author: str | None
    category: str | None
    item_id: str | None
    latency_ms: int


@dataclass(frozen=True, slots=True)
class HealthProbeResult:
    """`/health` 健康探针结果。"""

    ok: bool
    status_code: int | None
    latency_ms: int
    checked_at: str
    service: str | None = None
    version: str | None = None
    detail: str | None = None


def validate_api_base_url(raw_url: str) -> str:
    """校验并规范化上游 API 基址，阻断 SSRF 风险地址。

    规则：
    - 禁止空白、控制字符、嵌入凭据 (`user:pass@`)、query 与 fragment
    - `http://` 仅允许精确 `127.0.0.1`（供本地 mock / 集成测试使用）
    - `https://` 禁止环回/私网/链路本地/保留/多播/未指定 IP 及 `localhost` / 云元数据域名
    """
    if not isinstance(raw_url, str):
        raise UnsafeUrlError("API base URL must be a string")
    cleaned = raw_url.strip()
    if not cleaned:
        raise UnsafeUrlError("API base URL must not be empty")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise UnsafeUrlError("API base URL contains control characters")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise UnsafeUrlError(
            f"unsupported URL scheme `{scheme or '(empty)'}`: only https is allowed"
        )
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeUrlError("URL credentials (`user:pass@`) are forbidden")
    if parsed.query or parsed.fragment:
        raise UnsafeUrlError("API base URL must not include query or fragment")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise UnsafeUrlError("API base URL must contain a valid hostname")

    # 校验端口合法性（`parsed.port` 在非法端口时抛 ValueError）
    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeUrlError(f"invalid URL port: {exc}") from exc

    if scheme == "http":
        # 仅允许精确 IPv4 回环 127.0.0.1 用于本地测试，拒绝 0.0.0.0 / 169.254.* / 域名等
        if hostname != "127.0.0.1":
            raise UnsafeUrlError(
                f"plaintext http:// is forbidden for host `{hostname}` "
                "(only http://127.0.0.1 is allowed for local testing)"
            )
    else:
        if (
            hostname in _BLOCKED_HOSTNAMES
            or hostname.endswith(".local")
            or hostname.endswith(".internal")
        ):
            raise UnsafeUrlError(f"forbidden internal hostname `{hostname}`")
        _reject_non_global_ip(hostname)

    path = parsed.path.rstrip("/")
    if "/.." in path or path == "/..":
        raise UnsafeUrlError("API base URL path must not contain parent traversal")

    host_part = f"[{hostname}]" if ":" in hostname else hostname
    port_part = f":{port}" if port is not None else ""
    return f"{scheme}://{host_part}{port_part}{path}"


def _reject_non_global_ip(hostname: str) -> None:
    try:
        addr = ipaddress.ip_address(hostname)
    except ValueError:
        return
    # 拒绝环回、私网、链路本地（含 169.254.169.254）、未指定、保留、多播等所有非公网 IP
    if not addr.is_global:
        raise UnsafeUrlError(f"non-public IP address `{hostname}` is forbidden")


@contextlib.asynccontextmanager
async def _open_get_stream(
    url: str,
    *,
    http_client: httpx.AsyncClient | None,
    timeout: float,
) -> AsyncIterator[httpx.Response]:
    """统一以流式 GET 打开上游响应，退出上下文时自动关闭连接避免泄漏。"""
    headers = {"Accept": "application/json, text/plain"}
    if http_client is not None:
        async with http_client.stream(
            "GET",
            url,
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
        ) as resp:
            yield resp
        return
    async with (
        httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client,
        client.stream("GET", url, headers=headers) as resp,
    ):
        yield resp


async def _read_bounded_stream(
    resp: httpx.Response, *, max_bytes: int = MAX_RESPONSE_BYTES
) -> bytes:
    """流式读取响应体并实时累计字节数，超过上限立即中止并关闭响应。"""
    raw_cl = resp.headers.get("content-length")
    if raw_cl is not None:
        try:
            declared_len = int(raw_cl)
        except ValueError:
            declared_len = None
        if declared_len is not None and declared_len > max_bytes:
            await resp.aclose()
            raise ValueError(f"upstream response exceeds {max_bytes} bytes limit")

    buf = bytearray()
    async for chunk in resp.aiter_bytes():
        if len(buf) + len(chunk) > max_bytes:
            await resp.aclose()
            raise ValueError(f"upstream response exceeds {max_bytes} bytes limit")
        buf.extend(chunk)
    return bytes(buf)


async def fetch_hitokoto(
    base_url: str = DEFAULT_API_BASE_URL,
    *,
    http_client: httpx.AsyncClient | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> HitokotoResult:
    """请求 `<base_url>/hitokoto` 获取一条随机一言（流式限长 64 KiB）。"""
    safe_base = validate_api_base_url(base_url)
    url = f"{safe_base}/hitokoto"
    started = time.perf_counter()

    async with _open_get_stream(url, http_client=http_client, timeout=timeout) as resp:
        latency_ms = max(1, round((time.perf_counter() - started) * 1000))
        if 300 <= resp.status_code < 400:
            raise UnsafeUrlError(f"upstream redirect (HTTP {resp.status_code}) blocked for safety")
        resp.raise_for_status()
        content_type = resp.headers.get("content-type", "").lower()
        raw_bytes = await _read_bounded_stream(resp)

    if "application/json" in content_type or raw_bytes.lstrip().startswith(b"{"):
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("unexpected hitokoto JSON payload (expected object)")
        return _parse_hitokoto_dict(data, latency_ms)

    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        raise ValueError("empty hitokoto response")
    return HitokotoResult(
        content=text,
        source="api.example.com",
        author=None,
        category=None,
        item_id=None,
        latency_ms=latency_ms,
    )


def _parse_hitokoto_dict(data: dict[str, Any], latency_ms: int) -> HitokotoResult:
    # 兼容直接对象与 `{"data": {...}}` 包裹格式
    inner = data.get("data") if isinstance(data.get("data"), dict) else data
    content = str(inner.get("hitokoto") or inner.get("content") or inner.get("text") or "").strip()
    if not content:
        raise ValueError("hitokoto payload missing `hitokoto` text field")
    source = str(inner.get("from") or inner.get("source") or "佚名").strip() or "佚名"
    raw_author = inner.get("from_who") or inner.get("author")
    author = str(raw_author).strip() if raw_author else None
    raw_category = inner.get("type") or inner.get("category")
    category = str(raw_category).strip() if raw_category else None
    raw_id = inner.get("id") or inner.get("uuid")
    item_id = str(raw_id).strip() if raw_id is not None else None
    return HitokotoResult(
        content=content,
        source=source,
        author=author,
        category=category,
        item_id=item_id,
        latency_ms=latency_ms,
    )


async def check_api_health(
    base_url: str = DEFAULT_API_BASE_URL,
    *,
    http_client: httpx.AsyncClient | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> HealthProbeResult:
    """探测 `<base_url>/health` 健康状态与往返延迟（毫秒）。"""
    safe_base = validate_api_base_url(base_url)
    url = f"{safe_base}/health"
    checked_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    started = time.perf_counter()

    try:
        async with _open_get_stream(url, http_client=http_client, timeout=timeout) as resp:
            latency_ms = max(1, round((time.perf_counter() - started) * 1000))
            if 300 <= resp.status_code < 400:
                return HealthProbeResult(
                    ok=False,
                    status_code=resp.status_code,
                    latency_ms=latency_ms,
                    checked_at=checked_at,
                    detail=f"redirect blocked (HTTP {resp.status_code})",
                )

            service: str | None = None
            version: str | None = None
            detail: str | None = None
            status_code = resp.status_code
            ok = 200 <= status_code < 300

            try:
                raw_bytes = await _read_bounded_stream(resp)
            except ValueError as exc:
                return HealthProbeResult(
                    ok=False,
                    status_code=status_code,
                    latency_ms=latency_ms,
                    checked_at=checked_at,
                    detail=str(exc),
                )
    except httpx.HTTPError as exc:
        latency_ms = max(1, round((time.perf_counter() - started) * 1000))
        return HealthProbeResult(
            ok=False,
            status_code=None,
            latency_ms=latency_ms,
            checked_at=checked_at,
            detail=f"{type(exc).__name__}: {exc}",
        )

    try:
        if raw_bytes.lstrip().startswith(b"{"):
            body = json.loads(raw_bytes.decode("utf-8"))
            if isinstance(body, dict):
                status_text = str(body.get("status") or "").lower()
                if status_text in ("down", "error", "unhealthy", "fail"):
                    ok = False
                if body.get("service"):
                    service = str(body["service"])
                if body.get("version"):
                    version = str(body["version"])
                if body.get("message") or body.get("status"):
                    detail = str(body.get("message") or body.get("status"))
        else:
            snippet = raw_bytes.decode("utf-8", errors="replace").strip()[:80]
            if snippet:
                detail = snippet
    except Exception as exc:
        detail = f"parse warning: {exc}"

    return HealthProbeResult(
        ok=ok,
        status_code=status_code,
        latency_ms=latency_ms,
        checked_at=checked_at,
        service=service,
        version=version,
        detail=detail,
    )
