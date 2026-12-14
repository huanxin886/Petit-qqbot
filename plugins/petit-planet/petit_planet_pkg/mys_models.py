"""《星布谷地》（gids=10, game_biz=hyg_cn）接口常量、数据模型与安全文本清洗。"""

from __future__ import annotations

import contextlib
import html
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

GAME_BIZ = "hyg_cn"
FORUM_GIDS = 10
SIGN_ACT_ID = "e202611241658231"
SIGN_GAME_HEADER = "hyg"
DEFAULT_APP_VERSION = "2.75.2"
DEFAULT_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB 响应体上限
WIKI_CACHE_TTL_SECONDS = 300.0
CODES_CACHE_TTL_SECONDS = 300.0
REDEEM_CODES_URL = "https://petiti-planet.holyfox.net/api/codes"

# 繁星档案馆实测 10 大分类 ID
WIKI_CHANNELS: dict[str, int] = {
    "友邻": 12,
    "水生生物": 32,
    "海岸生物": 33,
    "陆地生物": 34,
    "作物": 35,
    "花卉": 39,
    "环境植物": 40,
    "采摘材料": 41,
    "菜肴": 37,
    "杂物": 42,
}

NEWS_TYPES: dict[str, int] = {"公告": 1, "活动": 2, "资讯": 3}

_TAG_RE = re.compile(r"<[^>]+>")
_MULTI_NL_RE = re.compile(r"\n{3,}")
_MULTI_WS_RE = re.compile(r"[ \t]{2,}")

# 已知业务错误码：未登录、数据未公开、风控验证码、已签到、图鉴详情暂不可用
RETCODE_NOT_LOGGED_IN = frozenset({-100, 10001, -10001})
RETCODE_PERMISSION_DENIED = frozenset({10102, 10104, -10002})
RETCODE_CAPTCHA_REQUIRED = frozenset({1034, 5003, 10035})
RETCODE_ALREADY_SIGNED = -5003
RETCODE_WIKI_DETAIL_UNAVAILABLE = -2010


class MysApiError(RuntimeError):
    """米游社接口业务错误（绝不附带 Cookie 等敏感字段）。"""

    def __init__(self, retcode: int, message: str) -> None:
        self.retcode = int(retcode)
        self.message = str(message)
        super().__init__(f"米游社接口返回错误（{self.retcode}）：{self.message}")

    @property
    def is_auth_expired(self) -> bool:
        return self.retcode in RETCODE_NOT_LOGGED_IN

    @property
    def is_permission_denied(self) -> bool:
        return self.retcode in RETCODE_PERMISSION_DENIED

    @property
    def is_captcha_required(self) -> bool:
        return self.retcode in RETCODE_CAPTCHA_REQUIRED


@dataclass(frozen=True, slots=True)
class WikiEntry:
    content_id: str
    title: str
    channel_name: str = ""
    summary: str = ""
    icon_url: str | None = None
    tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class WikiDetail:
    content_id: str
    title: str
    available: bool
    summary: str = ""
    tags: tuple[str, ...] = ()
    attributes: tuple[tuple[str, str], ...] = ()
    retcode: int = 0


@dataclass(frozen=True, slots=True)
class NewsItem:
    post_id: str
    subject: str
    news_type: int
    created_at: str = ""
    summary: str = ""
    cover_url: str | None = None


@dataclass(frozen=True, slots=True)
class PostDetail:
    post_id: str
    subject: str
    created_at: str
    author: str
    content_text: str


@dataclass(frozen=True, slots=True)
class RedeemCode:
    code: str
    reward: str = ""
    all_rewards: tuple[str, ...] = ()
    expires_at: str = ""


@dataclass(frozen=True, slots=True)
class QrLoginSession:
    ticket: str = field(repr=False)
    url: str = field(repr=False)
    device_id: str


@dataclass(frozen=True, slots=True)
class QrPollResult:
    status: str  # Created | Scanned | Confirmed | Expired
    stoken: str | None = field(default=None, repr=False)
    mid: str | None = None
    aid: str | None = None
    cookie: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class GameRole:
    role_id: str
    region: str
    nickname: str
    region_name: str = ""
    level: int = 0


@dataclass(frozen=True, slots=True)
class ExchangedCredentials:
    cookie: str = field(repr=False)
    uid: str
    role: GameRole | None = None


@dataclass(frozen=True, slots=True)
class NpcEntry:
    """《星布谷地》入住友邻详情（含真实官方头像 URL 与好感等级）。"""

    name: str
    favor_level: int | None = None
    tag: str = ""
    icon_url: str | None = None
    npc_id: int | None = None


@dataclass(frozen=True, slots=True)
class CodexCategoryProgress:
    """《星布谷地》万象收藏单分类进度。"""

    name: str
    cur: int
    total: int
    codex_type: int = 0


@dataclass(frozen=True, slots=True)
class PlanetProfile:
    role_id: str
    server: str
    nickname: str
    planet_name: str
    level: int | None = None
    active_days: int | None = None
    stats: tuple[tuple[str, str], ...] = ()
    npcs: tuple[tuple[str, str], ...] = ()
    avatar_url: str | None = None
    galaxy_name: str = ""
    galaxy_type: int | None = None
    main_land_name: str = ""
    is_online: bool | None = None
    house_score: int | None = None
    codex_cur: int | None = None
    codex_total: int | None = None
    codex_percent: float | None = None
    codex_score: int | None = None
    codex_categories: tuple[CodexCategoryProgress, ...] = ()
    npc_entries: tuple[NpcEntry, ...] = ()


@dataclass(frozen=True, slots=True)
class PlanetNote:
    role_id: str = ""
    server: str = ""
    nickname: str = ""
    items: tuple[tuple[str, str], ...] = ()
    highlights: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ShopCropPrice:
    name: str
    price: int
    unit: str = "碎星"
    multiplier: int = 0
    icon_url: str | None = None


@dataclass(frozen=True, slots=True)
class MarketListing:
    crop_name: str
    price: int
    planet_code: str
    seller: str = ""
    expires_hint: str = ""
    crop_icon_url: str | None = None
    seller_avatar_url: str | None = None
    stale_period: bool = False


@dataclass(frozen=True, slots=True)
class MarketSnapshot:
    own_shop_prices: tuple[ShopCropPrice, ...] = ()
    refresh_hint: str = ""
    listings: tuple[MarketListing, ...] = ()
    filter_crops: tuple[tuple[str, str], ...] = ()
    seed_prices: tuple[ShopCropPrice, ...] = ()
    seed_refresh_hint: str = ""
    weekly_refresh_hint: str = ""
    player_nickname: str = ""
    player_avatar_url: str | None = None
    visit_code: str = ""
    visit_code_available: bool = False


@dataclass(frozen=True, slots=True)
class SigninInfo:
    total_sign_day: int = 0
    is_sign: bool = False
    today: str = ""
    first_bind: bool = False
    sign_cnt_missed: int = 0


@dataclass(frozen=True, slots=True)
class SigninResult:
    ok: bool
    already_signed: bool = False
    captcha_required: bool = False
    message: str = ""
    retcode: int = 0
    total_sign_day: int | None = None


def strip_html_text(raw_html: str) -> str:
    """清洗米游社帖子 HTML / 富文本为干净中文纯文本。"""
    if not raw_html:
        return ""
    text = raw_html
    if text.lstrip().startswith("["):
        with contextlib.suppress(json.JSONDecodeError):
            blocks = json.loads(text)
            if isinstance(blocks, list):
                pieces = [
                    str(item.get("insert", ""))
                    for item in blocks
                    if isinstance(item, dict) and isinstance(item.get("insert"), str)
                ]
                if pieces:
                    text = "".join(pieces)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</li>", "\n", text)
    text = _TAG_RE.sub("", text)
    text = html.unescape(text).replace("\r\n", "\n").replace("\r", "\n")
    lines = [_MULTI_WS_RE.sub(" ", ln).strip() for ln in text.split("\n")]
    return _MULTI_NL_RE.sub("\n\n", "\n".join(lines)).strip()


def extract_wiki_tags(raw_ext: Any) -> tuple[str, ...]:
    """从繁星档案馆条目 `ext` 中抽取筛选标签如 `品质/普通`。"""
    obj: Any = raw_ext
    if isinstance(raw_ext, str) and raw_ext.strip():
        with contextlib.suppress(json.JSONDecodeError):
            obj = json.loads(raw_ext)
    tags: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, str):
            val = node.strip()
            if "/" in val and len(val) <= 28 and val not in tags:
                tags.append(val)
        elif isinstance(node, list):
            for child in node:
                _walk(child)
        elif isinstance(node, dict):
            for k, v in node.items():
                if (
                    k in ("filter_values", "tags", "c_32", "c_35", "c_12")
                    or isinstance(v, (dict, list))
                    or (isinstance(v, str) and "/" in v)
                ):
                    _walk(v)

    _walk(obj)
    return tuple(tags[:6])


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def format_unix_ts(raw_ts: Any) -> str:
    ts = safe_int(raw_ts, 0)
    if ts <= 0:
        return str(raw_ts or "").strip()
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def format_duration_cn(seconds: int) -> str:
    """将秒数格式化为自然简体中文倒计时（如 `3 小时 15 分钟`）。"""
    sec = max(0, int(seconds))
    if sec == 0:
        return "已恢复满"
    hours, rem = divmod(sec, 3600)
    minutes = rem // 60
    if hours > 0 and minutes > 0:
        return f"{hours} 小时 {minutes} 分钟"
    if hours > 0:
        return f"{hours} 小时"
    return f"{max(1, minutes)} 分钟"


def parse_planet_note(
    data: dict[str, Any], *, role_id: str = "", server: str = "", nickname: str = ""
) -> PlanetNote:
    """用安全 `.get()` 解析实时便笺，兼容官方后续新增或更名字段。"""
    items: list[tuple[str, str]] = []
    highlights: list[str] = []

    for cur_k, max_k, rec_k, label in (
        ("current_stamina", "max_stamina", "stamina_recovery_time", "当前体力"),
        ("current_energy", "max_energy", "energy_recovery_time", "当前活力"),
        ("current_vitality", "max_vitality", "vitality_recovery_time", "当前活力"),
        ("current_resin", "max_resin", "resin_recovery_time", "当前体力"),
    ):
        if cur_k in data or max_k in data:
            cur_v, max_v = data.get(cur_k), data.get(max_k)
            if cur_v is not None and max_v is not None:
                items.append((label, f"{cur_v} / {max_v}"))
            elif cur_v is not None:
                items.append((label, str(cur_v)))
            rec_v = data.get(rec_k)
            if rec_v is not None and str(rec_v).strip() != "":
                rec_sec = safe_int(rec_v, -1)
                rec_text = format_duration_cn(rec_sec) if rec_sec >= 0 else str(rec_v)
                items.append(("回满预计", rec_text))
            break

    for cur_k, max_k, label in (
        ("finished_task_num", "total_task_num", "每日任务"),
        ("daily_task_finished", "daily_task_total", "每日任务"),
        ("current_train_score", "max_train_score", "活跃度"),
        ("current_activity", "max_activity", "活跃度"),
        ("current_expedition_num", "max_expedition_num", "外出探索"),
    ):
        if cur_k in data and max_k in data:
            items.append((label, f"{data.get(cur_k)} / {data.get(max_k)}"))

    for key, label in (
        ("shop_refresh_time", "商店刷新"),
        ("next_refresh_time", "下次刷新"),
        ("crop_ready_count", "可收获作物"),
        ("mature_crop_num", "成熟作物"),
        ("mail_unread_count", "未读邮件"),
        ("star_coin", "碎星数量"),
    ):
        val = data.get(key)
        if val is not None and str(val).strip() != "":
            if key.endswith("_time") and str(val).isdigit():
                items.append((label, format_duration_cn(safe_int(val))))
            else:
                items.append((label, str(val)))

    for list_key in ("expeditions", "crops", "tasks", "reminders", "list"):
        raw_list = data.get(list_key)
        if isinstance(raw_list, list):
            for entry in raw_list[:4]:
                if isinstance(entry, dict):
                    name = str(entry.get("name") or entry.get("title") or "").strip()
                    status = str(
                        entry.get("status") or entry.get("state") or entry.get("desc") or ""
                    ).strip()
                    if name and status:
                        highlights.append(f"{name}：{status}")
                    elif name:
                        highlights.append(name)

    if not items and not highlights:
        ignored = {"role_id", "uid", "server", "region", "nickname", "avatar", "icon"}
        for k, v in data.items():
            if k in ignored or isinstance(v, (dict, list)) or v is None:
                continue
            sv = str(v).strip()
            if sv:
                items.append((str(k)[:18], sv[:48]))
            if len(items) >= 6:
                break

    return PlanetNote(
        role_id=role_id or str(data.get("role_id") or ""),
        server=server or str(data.get("server") or ""),
        nickname=nickname or str(data.get("nickname") or ""),
        items=tuple(items[:8]),
        highlights=tuple(highlights[:4]),
    )
