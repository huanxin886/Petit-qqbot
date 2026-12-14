"""本地精修粗蜡笔贴纸加载器与 SSRF 安全的米游社官方头像/图标缓存拉取器。"""

from __future__ import annotations

import asyncio
import contextlib
import io
import random
import time
from collections import OrderedDict
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx

from .glass_canvas import HAS_PILLOW
from .mys_public import is_allowed_mys_host

if HAS_PILLOW:
    from PIL import Image

STICKERS_DIR = Path(__file__).resolve().parent / "assets" / "stickers"
_MAX_IMAGE_BYTES = 512 * 1024  # 单张远端头像/图标上限 512 KiB
_MAX_IMAGE_SIDE = 2048
_CACHED_THUMB_SIDE = 256  # 缓存解码图统一缩至 <=256px（单张 <=256 KiB）
_FETCH_TIMEOUT = 4.0
_CACHE_TTL_SECONDS = 1800.0
_CACHE_MAX_ENTRIES = 128
_CACHE_MAX_BYTES = 16 * 1024 * 1024  # 远程图片内存缓存硬上限 16 MiB

# 常驻与 1.0 友邻名称（含常见简写/异体字别名） -> 本地精修粗蜡笔主贴纸文件名
NPC_STICKER_MAP: dict[str, str] = {
    "蛮蛮": "npc_manman.png",
    "多杰朗": "npc_duojielang.png",
    "鹤玉": "npc_heyu.png",
    "热贝尔": "npc_rebeier.png",
    "热贝儿": "npc_rebeier.png",
    "云果": "npc_yunguo.png",
    "哈佩诺": "npc_hapeinuo.png",
    "萨飞里": "npc_safeili.png",
    "萨菲里": "npc_safeili.png",
    "伊佐奇": "npc_yizuoki.png",
    "莫白": "npc_mobai.png",
    "幻雪": "npc_huanxue.png",
    "绵朵莉": "npc_mianduoli.png",
    "棉朵莉": "npc_mianduoli.png",
    "棉朵": "npc_mianduoli.png",
    "格连": "npc_gelian.png",
    "缇卡": "npc_tika.png",
    "媞卡": "npc_tika.png",
}
_NPC_VARIANT_SUFFIXES: tuple[str, ...] = ("_02", "_03", "_04")

_remote_cache: OrderedDict[str, tuple[float, int, Any]] = OrderedDict()
_remote_cache_bytes: int = 0


@lru_cache(maxsize=96)
def _load_sticker_file(filename: str) -> Any | None:
    if not HAS_PILLOW:
        return None
    path = STICKERS_DIR / filename
    if not path.is_file():
        return None
    with contextlib.suppress(Exception), Image.open(path) as im:
        return im.convert("RGBA").copy()
    return None


@lru_cache(maxsize=32)
def _resolve_npc_sticker_variants(primary_filename: str) -> tuple[str, ...]:
    """发现同一友邻的全部本地多姿态贴纸文件名（主图 + `_02`~`_04`）。"""
    stem = Path(primary_filename).stem
    suffix = Path(primary_filename).suffix or ".png"
    candidates = [primary_filename, *(f"{stem}{ext}{suffix}" for ext in _NPC_VARIANT_SUFFIXES)]
    existing = tuple(name for name in candidates if (STICKERS_DIR / name).is_file())
    return existing or (primary_filename,)


def is_hexia_galaxy(galaxy_name: str, galaxy_type: int | None, planet_name: str = "") -> bool:
    """判断玩家星球是否归属「禾夏星系」（默认其余归属塔法暖金风）。"""
    if galaxy_type == 1:
        return True
    if galaxy_type == 2:
        return False
    combined = f"{galaxy_name} {planet_name}"
    return "禾夏" in combined


def load_planet_sticker(
    galaxy_name: str, galaxy_type: int | None, planet_name: str = ""
) -> Any | None:
    """按星系加载对应的精修粗蜡笔手绘小星球贴纸。"""
    fname = (
        "planet_hexia.png"
        if is_hexia_galaxy(galaxy_name, galaxy_type, planet_name)
        else "planet_tafa.png"
    )
    return _load_sticker_file(fname)


def _match_npc_primary_filename(npc_name: str) -> str | None:
    clean = npc_name.strip()
    if not clean:
        return None
    fname = NPC_STICKER_MAP.get(clean)
    if fname is not None:
        return fname
    for key, candidate in NPC_STICKER_MAP.items():
        if key in clean or clean in key:
            return candidate
    return None


def list_npc_sticker_variants(npc_name: str) -> tuple[str, ...]:
    """返回指定友邻在本地可用的全部粗蜡笔姿态贴纸文件名。"""
    fname = _match_npc_primary_filename(npc_name)
    if not fname:
        return ()
    return tuple(
        name for name in _resolve_npc_sticker_variants(fname) if (STICKERS_DIR / name).is_file()
    )


def load_npc_sticker(npc_name: str, *, randomize: bool = True) -> Any | None:
    """按友邻中文名加载精修粗蜡笔小 Q 立绘（多姿态默认随机选取）；未收录返回 `None`。"""
    fname = _match_npc_primary_filename(npc_name)
    if not fname:
        return None
    variants = _resolve_npc_sticker_variants(fname)
    chosen = random.choice(variants) if (randomize and len(variants) > 1) else variants[0]
    return _load_sticker_file(chosen)


def load_mascot_sticker(kind: Literal["profile", "market"]) -> Any | None:
    """加载精修粗蜡笔「缇卡」伴游角标贴纸。"""
    fname = "mascot_tika_profile.png" if kind == "profile" else "mascot_tika_market.png"
    return _load_sticker_file(fname)


def has_npc_sticker(npc_name: str) -> bool:
    return load_npc_sticker(npc_name) is not None


def _is_safe_remote_image_url(url: str) -> bool:
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return False
    return parsed.scheme.lower() == "https" and is_allowed_mys_host(parsed.hostname)


def _decode_safe_image(raw: bytes) -> Any | None:
    if not HAS_PILLOW or not raw:
        return None
    try:
        with Image.open(io.BytesIO(raw)) as im:
            w, h = im.size
            if w <= 0 or h <= 0 or w > _MAX_IMAGE_SIDE or h > _MAX_IMAGE_SIDE:
                return None
            rgba = im.convert("RGBA")
            if rgba.width > _CACHED_THUMB_SIDE or rgba.height > _CACHED_THUMB_SIDE:
                rgba.thumbnail((_CACHED_THUMB_SIDE, _CACHED_THUMB_SIDE), Image.Resampling.LANCZOS)
            return rgba.copy()
    except Exception:
        return None


def _img_byte_estimate(img: Any) -> int:
    return int(img.width) * int(img.height) * 4


def _evict_expired(now: float) -> None:
    global _remote_cache_bytes
    expired = [k for k, (exp, _sz, _img) in _remote_cache.items() if exp <= now]
    for k in expired:
        _, sz, _ = _remote_cache.pop(k)
        _remote_cache_bytes = max(0, _remote_cache_bytes - sz)


def _cache_get(url: str, now: float) -> Any | None:
    global _remote_cache_bytes
    hit = _remote_cache.get(url)
    if hit is None:
        return None
    exp, sz, img = hit
    if exp <= now:
        _remote_cache.pop(url, None)
        _remote_cache_bytes = max(0, _remote_cache_bytes - sz)
        return None
    _remote_cache.move_to_end(url)
    return img


def _cache_put(url: str, img: Any, now: float) -> None:
    global _remote_cache_bytes
    _evict_expired(now)
    sz = _img_byte_estimate(img)
    old = _remote_cache.pop(url, None)
    if old is not None:
        _remote_cache_bytes = max(0, _remote_cache_bytes - old[1])
    _remote_cache[url] = (now + _CACHE_TTL_SECONDS, sz, img)
    _remote_cache_bytes += sz
    _remote_cache.move_to_end(url)
    while len(_remote_cache) > _CACHE_MAX_ENTRIES or _remote_cache_bytes > _CACHE_MAX_BYTES:
        _, (_exp, evicted_sz, _img) = _remote_cache.popitem(last=False)
        _remote_cache_bytes = max(0, _remote_cache_bytes - evicted_sz)


async def fetch_safe_images(
    urls: Iterable[str | None],
    *,
    max_urls: int = 12,
    timeout: float = _FETCH_TIMEOUT,
) -> dict[str, Any]:
    """并发安全拉取米游社官方 CDN 头像/作物图标（严格域名白名单、禁跳转、限流缓存）。"""
    if not HAS_PILLOW:
        return {}
    now = time.monotonic()
    result: dict[str, Any] = {}
    to_fetch: list[str] = []
    seen: set[str] = set()

    for raw in urls:
        if not raw:
            continue
        url = raw.strip()
        if not url or url in seen or not _is_safe_remote_image_url(url):
            continue
        seen.add(url)
        cached = _cache_get(url, now)
        if cached is not None:
            result[url] = cached
        else:
            to_fetch.append(url)
        if len(seen) >= max_urls:
            break

    if not to_fetch:
        return result

    async def _download(client: httpx.AsyncClient, url: str) -> tuple[str, Any | None]:
        try:
            async with client.stream(
                "GET",
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 miHoYoBBS/2.75.2",
                    "Accept-Encoding": "identity",
                },
                timeout=timeout,
                follow_redirects=False,
            ) as resp:
                if resp.status_code != 200:
                    return url, None
                raw_cl = resp.headers.get("content-length")
                if raw_cl and raw_cl.strip().isdigit() and int(raw_cl.strip()) > _MAX_IMAGE_BYTES:
                    await resp.aclose()
                    return url, None
                buf = bytearray()
                async for chunk in resp.aiter_bytes(chunk_size=16384):
                    if len(buf) + len(chunk) > _MAX_IMAGE_BYTES:
                        await resp.aclose()
                        return url, None
                    buf.extend(chunk)
            return url, _decode_safe_image(bytes(buf))
        except Exception:
            return url, None

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        pairs = await asyncio.gather(*(_download(client, u) for u in to_fetch))

    done_now = time.monotonic()
    for url, img in pairs:
        if img is not None:
            _cache_put(url, img, done_now)
            result[url] = img
    return result
