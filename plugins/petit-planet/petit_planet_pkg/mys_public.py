"""《星布谷地》免登公共接口与流式限长 HTTP 底座。

包含：
- 流式 1 MiB 限长、禁用重定向的通用 JSON 请求底座 `_MysHttpBase`
- 免登繁星档案馆（`hyg_wiki`）10 大分类 5 分钟缓存、搜索与详情（`-2010` 降级）
- 免登米游社官方公告 / 活动 / 资讯与帖子详情
- 免登公开兑换码聚合接口（5 分钟缓存）
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import time
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from typing import Any

import httpx

from .crypto_box import format_cookie_map, parse_cookie_map
from .mys_models import (
    CODES_CACHE_TTL_SECONDS,
    DEFAULT_APP_VERSION,
    DEFAULT_TIMEOUT,
    FORUM_GIDS,
    MAX_RESPONSE_BYTES,
    REDEEM_CODES_URL,
    RETCODE_WIKI_DETAIL_UNAVAILABLE,
    WIKI_CACHE_TTL_SECONDS,
    MysApiError,
    NewsItem,
    PostDetail,
    RedeemCode,
    WikiDetail,
    WikiEntry,
    extract_wiki_tags,
    format_unix_ts,
    safe_int,
    strip_html_text,
)

_ALLOWED_MYS_DOMAINS = ("mihoyo.com", "miyoushe.com")
ALLOWED_LOGIN_COOKIE_KEYS = frozenset(
    {
        "ltoken_v2",
        "ltmid_v2",
        "ltuid_v2",
        "cookie_token_v2",
        "account_id_v2",
        "account_mid_v2",
        "stoken",
        "stoken_v2",
        "stuid",
        "mid",
        "ltoken",
        "ltuid",
        "cookie_token",
        "account_id",
        "e_hyg_token",
    }
)
AUTH_TOKEN_COOKIE_KEYS = frozenset(
    {"ltoken_v2", "ltoken", "cookie_token_v2", "cookie_token", "stoken", "stoken_v2"}
)
# RFC 6265 §5.2.2：Max-Age 首字符仅允许 ASCII 数字或 `-`，其余字符仅允许 ASCII 数字
_RFC6265_MAX_AGE_RE = re.compile(r"^-?[0-9]+$")


def has_valid_auth_token(cookie: str) -> bool:
    """校验规范化后的 Cookie 至少包含一个非空认证令牌，杜绝空凭据落盘。"""
    cmap = parse_cookie_map(cookie)
    return any(bool(cmap.get(k, "").strip()) for k in AUTH_TOKEN_COOKIE_KEYS)


def is_allowed_mys_host(host: str | None) -> bool:
    """校验主机名或 Cookie Domain 是否属于米哈游/米游社官方域名。"""
    if not host:
        return False
    clean = host.strip().lower().lstrip(".")
    if not clean or ".." in clean or clean.endswith("."):
        return False
    return any(clean == dom or clean.endswith(f".{dom}") for dom in _ALLOWED_MYS_DOMAINS)


def _is_cookie_domain_allowed(cookie_domain: str | None, resp_host: str) -> bool:
    """按 RFC 6265 校验 Cookie Domain 与实际响应主机的父域归属关系（禁止跨主域签发）。"""
    if resp_host and not is_allowed_mys_host(resp_host):
        return False
    if not cookie_domain or not cookie_domain.strip():
        return True
    if not is_allowed_mys_host(cookie_domain):
        return False
    dom = cookie_domain.strip().lower().lstrip(".")
    if not resp_host:
        return True
    return resp_host == dom or resp_host.endswith(f".{dom}")


def _default_cookie_path(req_path: str) -> str:
    """按 RFC 6265 Section 5.1.4 计算省略 Path 时的默认路径。"""
    if not req_path or not req_path.startswith("/") or req_path.count("/") == 1:
        return "/"
    return req_path[: req_path.rfind("/")] or "/"


def _is_cookie_path_match(req_path: str, cookie_path: str) -> bool:
    """按 RFC 6265 Section 5.1.4 校验请求路径是否匹配 Cookie Path。"""
    target = req_path or "/"
    cpath = cookie_path or "/"
    if target == cpath:
        return True
    if target.startswith(cpath):
        return cpath.endswith("/") or (len(target) > len(cpath) and target[len(cpath)] == "/")
    return False


def _extract_response_cookies(resp: httpx.Response) -> dict[str, str]:
    """按 RFC 6265 校验 Domain/Path 并以 `(domain, path, name)` 顺序状态表提取登录白名单 Cookie。"""
    try:
        resp_host = (resp.url.host or "").strip().lower()
        resp_path = resp.url.path or "/"
    except RuntimeError:
        resp_host = ""
        resp_path = "/"
    if resp_host and not is_allowed_mys_host(resp_host):
        return {}

    default_path = _default_cookie_path(resp_path)
    state: dict[tuple[str, str, str], str] = {}
    deleted_keys: set[tuple[str, str, str]] = set()
    now_utc = datetime.now(UTC)

    for raw_hdr in resp.headers.get_list("set-cookie"):
        jar: SimpleCookie[str] = SimpleCookie()
        with contextlib.suppress(Exception):
            jar.load(raw_hdr)
        for name, morsel in jar.items():
            key = name.strip()
            if key not in ALLOWED_LOGIN_COOKIE_KEYS:
                continue
            raw_domain = str(morsel.get("domain") or "").strip()
            if not _is_cookie_domain_allowed(raw_domain, resp_host):
                continue
            norm_domain = raw_domain.lower().lstrip(".") if raw_domain else resp_host
            raw_path = str(morsel.get("path") or "").strip()
            norm_path = raw_path if raw_path.startswith("/") else default_path
            if not _is_cookie_path_match(resp_path, norm_path):
                continue

            is_expired = False
            has_valid_max_age = False
            raw_max_age = str(morsel.get("max-age") or "").strip()
            if raw_max_age and _RFC6265_MAX_AGE_RE.fullmatch(raw_max_age):
                max_age_val = int(raw_max_age)
                has_valid_max_age = True
                if max_age_val <= 0:
                    is_expired = True
            raw_expires = str(morsel.get("expires") or "").strip()
            if not has_valid_max_age and raw_expires:
                try:
                    exp_dt = parsedate_to_datetime(raw_expires)
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=UTC)
                    if exp_dt <= now_utc:
                        is_expired = True
                except (TypeError, ValueError, IndexError):
                    is_expired = True

            val = (morsel.value or "").strip()
            entry_key = (norm_domain, norm_path, key)
            if is_expired or not val or val.lower() == "deleted":
                state.pop(entry_key, None)
                deleted_keys.add(entry_key)
                continue
            deleted_keys.discard(entry_key)
            state[entry_key] = val

    # 兜底遍历底层 CookieJar（避免 CookieConflict），并遵守相同 Domain/Path/删除状态约束
    for c in resp.cookies.jar:
        key = c.name.strip()
        if key not in ALLOWED_LOGIN_COOKIE_KEYS:
            continue
        if not _is_cookie_domain_allowed(c.domain, resp_host):
            continue
        norm_domain = (c.domain or "").strip().lower().lstrip(".") or resp_host
        norm_path = c.path if (c.path and c.path.startswith("/")) else default_path
        if not _is_cookie_path_match(resp_path, norm_path):
            continue
        entry_key = (norm_domain, norm_path, key)
        if entry_key in deleted_keys or c.is_expired():
            continue
        clean = (c.value or "").strip()
        if clean and clean.lower() != "deleted":
            state.setdefault(entry_key, clean)

    return {key: val for (_dom, _path, key), val in state.items()}


class MysPublicClient:
    """免登公共数据客户端与安全 HTTP 底座。"""

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        app_version: str | None = None,
    ) -> None:
        self._http = http_client
        self._timeout = float(timeout)
        self._app_version = (
            app_version or os.environ.get("PETIT_MYS_APP_VERSION") or DEFAULT_APP_VERSION
        ).strip()
        self._wiki_cache: dict[int, tuple[float, list[WikiEntry]]] = {}
        self._codes_cache: tuple[float, list[RedeemCode]] | None = None

    def _base_headers(
        self,
        *,
        cookie: str | None = None,
        device_id: str | None = None,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": f"Mozilla/5.0 miHoYoBBS/{self._app_version}",
            "x-rpc-app_version": self._app_version,
            "x-rpc-client_type": "5",
            "Referer": "https://act.mihoyo.com/",
        }
        if device_id:
            headers["x-rpc-device_id"] = device_id
        if cookie:
            # 规范化去除换行，绝不记日志
            headers["Cookie"] = format_cookie_map(parse_cookie_map(cookie))
        if extra:
            headers.update(extra)
        return headers

    async def _request_json_with_cookies(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        """流式限长执行 HTTP 请求并返回 `(JSON 根对象, Set-Cookie 字典)`（不打印 Cookie）。"""
        req_headers = headers if headers is not None else self._base_headers()

        async def _run(client: httpx.AsyncClient) -> tuple[dict[str, Any], dict[str, str]]:
            async with client.stream(
                method,
                url,
                params=params,
                json=json_body,
                headers=req_headers,
                timeout=self._timeout,
                follow_redirects=False,
            ) as resp:
                if 300 <= resp.status_code < 400:
                    raise MysApiError(resp.status_code, "上游返回异常跳转，已拒绝跟随")
                resp.raise_for_status()
                resp_cookies = _extract_response_cookies(resp)
                buf = bytearray()
                async for chunk in resp.aiter_bytes():
                    if len(buf) + len(chunk) > MAX_RESPONSE_BYTES:
                        await resp.aclose()
                        raise ValueError("上游响应体超出 1 MiB 安全上限")
                    buf.extend(chunk)
            payload = json.loads(buf.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("上游响应格式异常（非 JSON 对象）")
            return payload, resp_cookies

        if self._http is not None:
            return await _run(self._http)
        async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
            return await _run(client)

    async def _request_json(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """流式限长执行 HTTP 请求并返回 JSON 根对象（不打印 Cookie）。"""
        payload, _ = await self._request_json_with_cookies(
            method, url, params=params, json_body=json_body, headers=headers
        )
        return payload

    def _unwrap_data(self, payload: dict[str, Any]) -> dict[str, Any]:
        retcode = safe_int(payload.get("retcode"), -1)
        if retcode != 0:
            msg = str(payload.get("message") or "请求失败")
            raise MysApiError(retcode, msg)
        data = payload.get("data")
        return data if isinstance(data, dict) else {}

    # ---- 1. 免登繁星档案馆（图鉴） ----

    async def search_wiki(self, keyword: str, *, limit: int = 8) -> list[WikiEntry]:
        payload = await self._request_json(
            "GET",
            "https://act-api-takumi.mihoyo.com/common/blackboard/hyg_wiki/v1/search/content",
            params={"app_sn": "hyg_wiki", "keyword": keyword.strip()},
        )
        data = self._unwrap_data(payload)
        raw_list = data.get("list") or data.get("contents") or []
        entries: list[WikiEntry] = []
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("content_id") or item.get("id") or "").strip()
            title = str(item.get("title") or item.get("name") or "").strip()
            if not title:
                continue
            entries.append(
                WikiEntry(
                    content_id=cid,
                    title=title,
                    channel_name=str(item.get("channel_name") or item.get("ch_name") or "").strip(),
                    summary=strip_html_text(str(item.get("summary") or ""))[:140],
                    icon_url=item.get("icon") or None,
                    tags=extract_wiki_tags(item.get("ext")),
                )
            )
            if len(entries) >= limit:
                break
        return entries

    async def list_wiki_channel(
        self, channel_id: int, *, channel_name: str = ""
    ) -> list[WikiEntry]:
        now = time.monotonic()
        cached = self._wiki_cache.get(channel_id)
        if cached is not None and cached[0] > now:
            return list(cached[1])

        payload = await self._request_json(
            "GET",
            "https://act-api-takumi-static.mihoyo.com/common/blackboard/hyg_wiki/v1/home/content/list",
            params={"app_sn": "hyg_wiki", "channel_id": channel_id},
        )
        data = self._unwrap_data(payload)
        entries: list[WikiEntry] = []
        for group in data.get("list") or []:
            if not isinstance(group, dict):
                continue
            gname = channel_name or str(group.get("name") or "")
            sub_items = group.get("list") if isinstance(group.get("list"), list) else [group]
            for item in sub_items:
                if not isinstance(item, dict):
                    continue
                cid = str(item.get("content_id") or item.get("id") or "").strip()
                title = str(item.get("title") or item.get("name") or "").strip()
                if not title:
                    continue
                entries.append(
                    WikiEntry(
                        content_id=cid,
                        title=title,
                        channel_name=gname,
                        summary=strip_html_text(str(item.get("summary") or ""))[:140],
                        icon_url=item.get("icon") or None,
                        tags=extract_wiki_tags(item.get("ext")),
                    )
                )

        self._wiki_cache[channel_id] = (now + WIKI_CACHE_TTL_SECONDS, entries)
        return list(entries)

    async def get_wiki_detail(self, content_id: str) -> WikiDetail:
        payload = await self._request_json(
            "GET",
            "https://act-api-takumi-static.mihoyo.com/common/blackboard/hyg_wiki/v1/content/info",
            params={"app_sn": "hyg_wiki", "content_id": content_id},
        )
        retcode = safe_int(payload.get("retcode"), -1)
        if retcode == RETCODE_WIKI_DETAIL_UNAVAILABLE or retcode != 0:
            return WikiDetail(content_id=content_id, title="", available=False, retcode=retcode)
        content = (payload.get("data") or {}).get("content") or payload.get("data") or {}
        if not isinstance(content, dict):
            return WikiDetail(content_id=content_id, title="", available=False, retcode=-1)
        summary = strip_html_text(str(content.get("summary") or content.get("content") or ""))[:220]
        attrs: list[tuple[str, str]] = []
        for mod in content.get("contents") or []:
            if isinstance(mod, dict) and mod.get("name") and mod.get("text"):
                val = strip_html_text(str(mod["text"]))[:80]
                if val:
                    attrs.append((str(mod["name"]).strip(), val))
            if len(attrs) >= 4:
                break
        return WikiDetail(
            content_id=str(content.get("id") or content_id),
            title=str(content.get("title") or "").strip(),
            available=True,
            summary=summary,
            tags=extract_wiki_tags(content.get("ext")),
            attributes=tuple(attrs),
            retcode=0,
        )

    # ---- 2. 免登公告 / 活动 / 资讯与兑换码 ----

    async def get_news(self, news_type: int = 1, *, page_size: int = 5) -> list[NewsItem]:
        payload = await self._request_json(
            "GET",
            "https://bbs-api.miyoushe.com/painter/wapi/getNewsList",
            params={"gids": FORUM_GIDS, "type": int(news_type), "page_size": int(page_size)},
        )
        data = self._unwrap_data(payload)
        out: list[NewsItem] = []
        for item in data.get("list") or []:
            if not isinstance(item, dict):
                continue
            post = item.get("post") if isinstance(item.get("post"), dict) else item
            pid = str(post.get("post_id") or "").strip()
            subj = str(post.get("subject") or "").strip()
            if not pid or not subj:
                continue
            out.append(
                NewsItem(
                    post_id=pid,
                    subject=subj,
                    news_type=int(news_type),
                    created_at=format_unix_ts(post.get("created_at")),
                    summary=strip_html_text(str(post.get("content") or ""))[:100],
                    cover_url=post.get("cover") or None,
                )
            )
        return out

    async def get_post_detail(self, post_id: str) -> PostDetail:
        payload = await self._request_json(
            "GET",
            "https://bbs-api.miyoushe.com/post/wapi/getPostFull",
            params={"post_id": post_id.strip()},
        )
        data = self._unwrap_data(payload)
        wrapper = data.get("post") if isinstance(data.get("post"), dict) else data
        post = wrapper.get("post") if isinstance(wrapper.get("post"), dict) else wrapper
        user = wrapper.get("user") if isinstance(wrapper.get("user"), dict) else {}
        raw_content = str(post.get("content") or post.get("structured_content") or "")
        return PostDetail(
            post_id=str(post.get("post_id") or post_id),
            subject=str(post.get("subject") or "官方帖子").strip(),
            created_at=format_unix_ts(post.get("created_at")),
            author=str(user.get("nickname") or "星布谷地官方").strip(),
            content_text=strip_html_text(raw_content)[:700],
        )

    async def get_redeem_codes(self, *, force_refresh: bool = False) -> list[RedeemCode]:
        """拉取公开兑换码聚合列表（5 分钟内存缓存，绝不附带任何 Cookie）。"""
        now = time.monotonic()
        if not force_refresh and self._codes_cache is not None and self._codes_cache[0] > now:
            return list(self._codes_cache[1])

        payload = await self._request_json(
            "GET",
            REDEEM_CODES_URL,
            headers={"Accept": "application/json", "User-Agent": "hx-qqbot-petit-planet/0.1"},
        )
        raw_codes = payload.get("codes") if isinstance(payload.get("codes"), list) else []
        out: list[RedeemCode] = []
        for item in raw_codes:
            if not isinstance(item, dict):
                continue
            code = str(item.get("code") or "").strip()
            if not code:
                continue
            reward = str(item.get("reward") or "").strip()
            raw_all = item.get("all_rewards")
            if isinstance(raw_all, list):
                all_rewards = tuple(str(x).strip() for x in raw_all if str(x).strip())
            elif isinstance(raw_all, str) and raw_all.strip():
                all_rewards = (raw_all.strip(),)
            else:
                all_rewards = ()
            expires_raw = item.get("expires_at")
            expires_at = (
                format_unix_ts(expires_raw)
                if isinstance(expires_raw, int)
                else str(expires_raw or "").strip()
            )
            out.append(
                RedeemCode(
                    code=code, reward=reward, all_rewards=all_rewards, expires_at=expires_at
                )
            )

        self._codes_cache = (now + CODES_CACHE_TTL_SECONDS, out)
        return list(out)
