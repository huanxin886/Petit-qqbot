#!/usr/bin/env python3
"""GitHub 通知卡片 2x PNG 渲染器（stdin JSON -> stdout PNG）。

支持 8 种事件：pr / issue / comment / reply / push / release / tag / workflow。
支持 3 套排版（payload `style` 字段，默认 `auto` 按北京时间 20:00-07:00 轮转 `b` 深色、其余时间 `a` 浅色）：
  auto  按北京时间自动昼夜轮转（默认：20:00-07:00 深色，07:00-20:00 浅色）
  a     GitHub 原生浅色卡片
  b     GitHub 暗色卡片（Dark Dimmed）
  c     紧凑通知条（左侧色条，信息密度高）
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timedelta, timezone
from typing import Any

from PIL import Image, ImageDraw, ImageFont

S = 2  # Retina 倍率
MAX_H = 3000  # 逻辑像素上限


def u(v: float) -> int:
    return int(round(v * S))


# ---------------------------------------------------------------------------
# 主题
# ---------------------------------------------------------------------------

LIGHT = {
    "canvas": (246, 248, 250),
    "card": (255, 255, 255),
    "border": (208, 215, 222),
    "divider": (216, 222, 228),
    "subtle_bg": (246, 248, 250),
    "code_bg": (246, 248, 250),
    "inline_bg": (175, 184, 193, 60),
    "fg": (31, 35, 40),
    "muted": (89, 99, 110),
    "faint": (130, 139, 149),
    "link": (9, 105, 218),
    "chip_bg": (221, 244, 255),
    "chip_fg": (9, 105, 218),
    "add": (26, 127, 55),
    "del": (209, 36, 47),
    "quote_bar": (208, 215, 222),
    "green": (31, 136, 61),
    "purple": (130, 80, 223),
    "red": (207, 34, 46),
    "amber": (154, 103, 0),
    "gray": (101, 109, 118),
    "blue": (9, 105, 218),
    "pill_fg": (255, 255, 255),
}

DARK = {
    "canvas": (31, 31, 31),
    "card": (38, 41, 46),
    "border": (62, 67, 75),
    "divider": (54, 59, 67),
    "subtle_bg": (46, 50, 56),
    "code_bg": (28, 30, 35),
    "inline_bg": (99, 110, 123, 90),
    "fg": (205, 217, 229),
    "muted": (150, 163, 176),
    "faint": (139, 152, 165),
    "link": (83, 155, 245),
    "chip_bg": (37, 55, 79),
    "chip_fg": (108, 182, 255),
    "add": (87, 171, 90),
    "del": (248, 81, 73),
    "quote_bar": (68, 76, 86),
    "green": (52, 125, 57),
    "purple": (130, 86, 208),
    "red": (201, 60, 55),
    "amber": (150, 108, 30),
    "gray": (84, 93, 104),
    "blue": (49, 109, 202),
    "pill_fg": (255, 255, 255),
    "pre_bg": (59, 46, 0),
    "pre_fg": (227, 179, 65),
    "pre_border": (187, 128, 9),
}

LIGHT["pre_bg"] = (255, 248, 197)
LIGHT["pre_fg"] = (154, 103, 0)
LIGHT["pre_border"] = (212, 167, 44)

LIGHT["cat_styles"] = {
    "feat": {"bg": (218, 251, 225), "fg": (26, 127, 55), "dot": (31, 136, 61), "border": (172, 238, 187)},
    "fix": {"bg": (255, 235, 233), "fg": (207, 34, 46), "dot": (207, 34, 46), "border": (255, 206, 203)},
    "opt": {"bg": (221, 244, 255), "fg": (9, 105, 218), "dot": (9, 105, 218), "border": (182, 227, 255)},
    "breaking": {"bg": (255, 248, 197), "fg": (154, 103, 0), "dot": (191, 135, 0), "border": (238, 216, 136)},
}
DARK["cat_styles"] = {
    "feat": {"bg": (28, 59, 38), "fg": (87, 171, 90), "dot": (87, 171, 90), "border": (46, 107, 60)},
    "fix": {"bg": (66, 31, 35), "fg": (244, 112, 103), "dot": (248, 81, 73), "border": (120, 48, 52)},
    "opt": {"bg": (32, 53, 82), "fg": (108, 182, 255), "dot": (83, 155, 245), "border": (52, 86, 130)},
    "breaking": {"bg": (61, 47, 12), "fg": (227, 179, 65), "dot": (210, 153, 34), "border": (118, 88, 22)},
}

# GitHub 常见标签色（底色, 文字色），其余按名称哈希取柔和色。
LABEL_KNOWN = {
    "bug": ((215, 58, 74), (255, 255, 255)),
    "enhancement": ((162, 238, 239), (8, 61, 64)),
    "feature": ((162, 238, 239), (8, 61, 64)),
    "documentation": ((0, 117, 202), (255, 255, 255)),
    "docs": ((0, 117, 202), (255, 255, 255)),
    "question": ((216, 118, 227), (255, 255, 255)),
    "help wanted": ((0, 134, 114), (255, 255, 255)),
    "good first issue": ((112, 87, 255), (255, 255, 255)),
    "duplicate": ((207, 211, 215), (36, 41, 47)),
    "wontfix": ((255, 255, 255), (36, 41, 47)),
}
LABEL_PALETTE = [
    ((251, 202, 4), (59, 45, 0)), ((14, 138, 22), (255, 255, 255)), ((29, 118, 219), (255, 255, 255)),
    ((233, 96, 151), (255, 255, 255)), ((194, 224, 198), (22, 61, 30)), ((254, 215, 175), (92, 45, 0)),
    ((191, 212, 242), (17, 52, 99)), ((212, 197, 249), (54, 31, 117)),
]


def label_colors(name: str) -> tuple[Any, Any]:
    key = name.strip().lower()
    if key in LABEL_KNOWN:
        return LABEL_KNOWN[key]
    return LABEL_PALETTE[sum(map(ord, key)) % len(LABEL_PALETTE)]

AVATAR_COLORS = [
    (9, 105, 218), (130, 80, 223), (31, 136, 61), (191, 57, 137),
    (188, 76, 0), (5, 117, 132), (154, 103, 0), (207, 34, 46),
]

# ---------------------------------------------------------------------------
# 字体（容器内 Noto CJK：index 2 = SC，index 7 = Mono SC）
# ---------------------------------------------------------------------------

FONT_SANS = [
    ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 2),
    ("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", 2),
    (r"C:\Windows\Fonts\msyh.ttc", 0),
]
FONT_BOLD = [
    ("/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc", 2),
    ("/usr/share/fonts/noto-cjk/NotoSansCJK-Bold.ttc", 2),
    (r"C:\Windows\Fonts\msyhbd.ttc", 0),
]
FONT_MONO = [
    ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 0),
    ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 7),
    ("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", 7),
    (r"C:\Windows\Fonts\consola.ttf", 0),
    (r"C:\Windows\Fonts\msyh.ttc", 0),
]

_FONT_CACHE: dict[tuple[str, int], Any] = {}


def font(kind: str, px: float) -> Any:
    size = u(px)
    key = (kind, size)
    if key in _FONT_CACHE:
        return _FONT_CACHE[key]
    cands = {"sans": FONT_SANS, "bold": FONT_BOLD, "mono": FONT_MONO}[kind]
    f = None
    for path, idx in cands:
        if os.path.exists(path):
            try:
                f = ImageFont.truetype(path, size, index=idx)
                break
            except OSError:
                continue
    if f is None:
        f = ImageFont.load_default(size=size)
    _FONT_CACHE[key] = f
    return f


# ---------------------------------------------------------------------------
# 基础绘制工具
# ---------------------------------------------------------------------------


def has_cjk(text: str) -> bool:
    return any(ord(ch) > 0x2E7F for ch in text)


def code_font(px: float, text: str) -> Any:
    """等宽字体缺中文字形时自动改用无衬线字体，避免豆腐块。"""
    return font("sans", px) if has_cjk(text) else font("mono", px)


class Layer:
    """三图层画布：box 画容器底色，under 画代码/引用等行内底色，over 画内容。"""

    def __init__(self, width: int) -> None:
        self.w = u(width)
        self.h = u(MAX_H)
        self.box = Image.new("RGBA", (self.w, self.h), (0, 0, 0, 0))
        self.under = Image.new("RGBA", (self.w, self.h), (0, 0, 0, 0))
        self.over = Image.new("RGBA", (self.w, self.h), (0, 0, 0, 0))
        self.db = ImageDraw.Draw(self.box)
        self.du = ImageDraw.Draw(self.under)
        self.do = ImageDraw.Draw(self.over)


def tw(d: ImageDraw.ImageDraw, text: str, f: Any) -> float:
    return d.textlength(text, font=f) if text else 0.0


def fit(d: ImageDraw.ImageDraw, text: str, f: Any, max_w: float) -> str:
    if tw(d, text, f) <= max_w:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if tw(d, text[:mid] + "…", f) <= max_w:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo] + "…"


def put(d: ImageDraw.ImageDraw, x: float, cy: float, text: str, f: Any, fill: Any) -> float:
    """以垂直中线 `cy` 绘制单行文本，返回文本宽度。"""
    if not text:
        return 0.0
    d.text((x, cy), text, font=f, fill=fill, anchor="lm")
    return tw(d, text, f)


def wrap_chars(d: ImageDraw.ImageDraw, text: str, f: Any, max_w: float, max_lines: int) -> list[str]:
    out: list[str] = []
    for para in text.split("\n"):
        cur = ""
        for ch in para:
            if cur and tw(d, cur + ch, f) > max_w:
                out.append(cur)
                cur = ch.lstrip() if ch == " " else ch
                if len(out) >= max_lines:
                    out[-1] = fit(d, out[-1] + "…", f, max_w)
                    return out
            else:
                cur += ch
        out.append(cur)
        if len(out) >= max_lines:
            return out[:max_lines]
    return out


def pill(
    d: ImageDraw.ImageDraw, x: float, cy: float, text: str, f: Any, bg: Any, fg: Any,
    pad_x: float = 10, h: float = 24, outline: Any = None,
) -> float:
    w = tw(d, text, f) + u(pad_x) * 2
    hh = u(h)
    d.rounded_rectangle((x, cy - hh / 2, x + w, cy + hh / 2), radius=hh / 2, fill=bg,
                        outline=outline, width=u(1) if outline else 0)
    d.text((x + u(pad_x), cy), text, font=f, fill=fg, anchor="lm")
    return w


def chip(d: ImageDraw.ImageDraw, x: float, cy: float, text: str, f: Any, bg: Any, fg: Any,
         h: float = 22, radius: float = 6, dy: float = 0) -> float:
    w = tw(d, text, f) + u(8) * 2
    hh = u(h)
    d.rounded_rectangle((x, cy - hh / 2, x + w, cy + hh / 2), radius=u(radius), fill=bg)
    d.text((x + u(8), cy + u(dy)), text, font=f, fill=fg, anchor="lm")
    return w


def avatar(L: "Layer", x: float, cy: float, name: str, size: float, f: Any) -> float:
    """优先绘制真实 GitHub 头像（圆形裁剪 + 细描边），取不到时回退为首字母色块。"""
    s = u(size)
    top = int(cy - s / 2)
    img = AVATARS.get((name or "").lower())
    if img is not None:
        face = img.resize((s, s), Image.LANCZOS)
        mask = Image.new("L", (s * 4, s * 4), 0)
        ImageDraw.Draw(mask).ellipse((0, 0, s * 4 - 1, s * 4 - 1), fill=255)
        mask = mask.resize((s, s), Image.LANCZOS)
        layer = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        layer.paste(face, (0, 0), mask)
        L.over.alpha_composite(layer, (int(x), top))
        L.do.ellipse((x, top, x + s - 1, top + s - 1), outline=(31, 35, 40, 40), width=max(1, u(0.75)))
        return s
    d = L.do
    color = AVATAR_COLORS[sum(map(ord, name or "?")) % len(AVATAR_COLORS)]
    d.ellipse((x, cy - s / 2, x + s, cy + s / 2), fill=color)
    initial = (name or "?")[:1].upper()
    d.text((x + s / 2, cy), initial, font=f, fill=(255, 255, 255), anchor="mm")
    return s


# ---------------------------------------------------------------------------
# GitHub 头像抓取（磁盘缓存 1 天，并发拉取，总时限 4 秒）
# ---------------------------------------------------------------------------

AVATARS: dict[str, Image.Image] = {}
LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
AVATAR_CACHE_DIR = os.path.join(os.environ.get("BOT_PLUGIN_TMP_DIR") or tempfile.gettempdir(), "gh_avatars")


def _fetch_avatar(login: str, url: str) -> tuple[str, Image.Image | None]:
    try:
        os.makedirs(AVATAR_CACHE_DIR, exist_ok=True)
        path = os.path.join(AVATAR_CACHE_DIR, hashlib.sha1(url.encode()).hexdigest() + ".img")
        if os.path.exists(path) and time.time() - os.path.getmtime(path) < 86400:
            with open(path, "rb") as fh:
                raw = fh.read()
        else:
            req = urllib.request.Request(url, headers={"User-Agent": "Hx-qqbot-card/1.0"})
            with urllib.request.urlopen(req, timeout=3.5) as resp:
                raw = resp.read(2 * 1024 * 1024)
            with open(path, "wb") as fh:
                fh.write(raw)
        return login, Image.open(io.BytesIO(raw)).convert("RGBA")
    except Exception:  # noqa: BLE001 - 头像失败不影响出图
        return login, None


def prefetch_avatars(logins: list[str], explicit: dict[str, str]) -> None:
    if os.environ.get("GH_CARD_AVATARS", "on").lower() in ("off", "0", "false"):
        return
    jobs: dict[str, str] = {}
    for login in logins:
        key = (login or "").strip()
        if not key or key.lower() in jobs:
            continue
        url = explicit.get(key.lower())
        if not url:
            if not LOGIN_RE.match(key):
                continue
            url = f"https://avatars.githubusercontent.com/{urllib.parse.quote(key)}?s=128"
        if not url.startswith("https://avatars.githubusercontent.com/"):
            continue
        jobs[key.lower()] = url
    if not jobs:
        return
    pool = ThreadPoolExecutor(max_workers=min(6, len(jobs)))
    futures = [pool.submit(_fetch_avatar, k, v) for k, v in jobs.items()]
    done, _ = wait(futures, timeout=4.0)
    for fut in done:
        login, img = fut.result()
        if img is not None:
            AVATARS[login] = img
    pool.shutdown(wait=False, cancel_futures=True)


def octicon(d: ImageDraw.ImageDraw, kind: str, x: float, cy: float, size: float, color: Any) -> None:
    """矢量绘制简化版 Octicon 图标。"""
    s = u(size)
    w = max(2, u(1.5))
    y = cy - s / 2
    if kind == "pr":
        r = s * 0.16
        lx, rx = x + s * 0.26, x + s * 0.74
        ty, by = y + s * 0.2, y + s * 0.8
        d.line([(lx, ty + r), (lx, by - r)], fill=color, width=w)
        d.ellipse((lx - r, ty - r, lx + r, ty + r), outline=color, width=w)
        d.ellipse((lx - r, by - r, lx + r, by + r), outline=color, width=w)
        d.ellipse((rx - r, by - r, rx + r, by + r), outline=color, width=w)
        d.line([(rx, by - r), (rx, ty + s * 0.12)], fill=color, width=w)
        d.line([(rx, ty + s * 0.12), (rx - s * 0.18, ty + s * 0.12)], fill=color, width=w)
    elif kind in ("issue", "workflow", "fail"):
        rr = s * 0.42
        cx = x + s / 2
        d.ellipse((cx - rr, cy - rr, cx + rr, cy + rr), outline=color, width=w)
        if kind == "issue":
            dot = s * 0.11
            d.ellipse((cx - dot, cy - dot, cx + dot, cy + dot), fill=color)
        elif kind == "fail":
            k = rr * 0.42
            d.line([(cx - k, cy - k), (cx + k, cy + k)], fill=color, width=w)
            d.line([(cx - k, cy + k), (cx + k, cy - k)], fill=color, width=w)
        else:
            d.line([(cx - rr * 0.45, cy), (cx - rr * 0.1, cy + rr * 0.35), (cx + rr * 0.5, cy - rr * 0.35)],
                   fill=color, width=w)
    elif kind == "push":
        r = s * 0.17
        cx = x + s / 2
        d.line([(cx, y + s * 0.05), (cx, y + s * 0.95)], fill=color, width=w)
        d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=color)
    elif kind in ("release", "tag"):
        pts = [(x + s * 0.1, y + s * 0.15), (x + s * 0.55, y + s * 0.15), (x + s * 0.92, cy),
               (x + s * 0.55, y + s * 0.85), (x + s * 0.1, y + s * 0.85)]
        d.polygon(pts, outline=color, width=w)
        dot = s * 0.09
        d.ellipse((x + s * 0.3 - dot, cy - dot, x + s * 0.3 + dot, cy + dot), fill=color)
    elif kind == "package":
        d.rounded_rectangle((x + s * 0.12, y + s * 0.22, x + s * 0.88, y + s * 0.88), radius=s * 0.08,
                            outline=color, width=w)
        d.line([(x + s * 0.12, y + s * 0.42), (x + s * 0.88, y + s * 0.42)], fill=color, width=w)
        d.line([(x + s * 0.5, y + s * 0.22), (x + s * 0.5, y + s * 0.42)], fill=color, width=w)
    elif kind == "repo":
        d.rounded_rectangle((x + s * 0.18, y + s * 0.1, x + s * 0.82, y + s * 0.9), radius=s * 0.1,
                            outline=color, width=w)
        d.line([(x + s * 0.34, y + s * 0.1), (x + s * 0.34, y + s * 0.9)], fill=color, width=w)
    else:  # comment / reply
        d.rounded_rectangle((x + s * 0.05, y + s * 0.12, x + s * 0.95, y + s * 0.72),
                            radius=s * 0.15, outline=color, width=w)
        d.polygon([(x + s * 0.25, y + s * 0.7), (x + s * 0.22, y + s * 0.92), (x + s * 0.45, y + s * 0.7)],
                  fill=color)


# ---------------------------------------------------------------------------
# 语义映射
# ---------------------------------------------------------------------------


def icon_kind(kind: str, tone: str) -> str:
    if kind == "workflow" and tone.lower() == "danger":
        return "fail"
    if kind == "profile":
        return "workflow" if tone.lower() == "success" else "fail"
    return kind


def status_style(t: dict, kind: str, label: str, tone: str) -> tuple[Any, Any, Any, str]:
    """返回 (胶囊底色, 文字色, 描边色或 None, 文案)。"""
    color, text = status_color(t, kind, label, tone)
    if kind == "release" and tone.lower() == "warning":
        return t["pre_bg"], t["pre_fg"], t["pre_border"], text
    return color, t["pill_fg"], None, text


def status_color(t: dict, kind: str, label: str, tone: str) -> tuple[Any, str]:
    lbl = label.strip()
    tone = tone.lower()
    if kind == "pr":
        if tone == "merged" or "合并" in lbl:
            return t["purple"], lbl or "已合并"
        if "关闭" in lbl:
            return t["red"], lbl
        if "草稿" in lbl:
            return t["gray"], lbl
        return t["green"], lbl or "开启"
    if kind == "issue":
        if "关闭" in lbl:
            return t["purple"], lbl
        return t["green"], lbl or "开启"
    if kind == "push":
        return (t["red"], lbl or "强制推送") if tone == "danger" else (t["blue"], lbl or "推送")
    if kind == "release":
        return (t["amber"], lbl or "预发布") if tone == "warning" else (t["green"], lbl or "正式发布")
    if kind == "tag":
        return t["gray"], lbl or "新标签"
    if kind == "workflow":
        return (t["green"], lbl or "构建成功") if tone == "success" else (t["red"], lbl or "构建失败")
    if kind == "reply":
        return t["green"], lbl or "已回复"
    if kind == "profile":
        return (t["green"], lbl or "校验通过") if tone == "success" else (t["amber"], lbl or "暂未通过")
    if tone == "success":
        return t["green"], lbl or "审查通过"
    if tone == "warning":
        return t["amber"], lbl or "请求修改"
    return t["gray"], lbl or "评论"


def action_text(kind: str, data: dict) -> str:
    n = data.get("commit_count") or len(data.get("commits") or [])
    if kind == "push":
        # 轮询通道的 PushEvent 不带 commits，compare 也拿不到时不能显示「推送了 0 个提交」。
        return f"推送了 {n} 个提交" if n else "推送了新提交"
    return {
        "pr": "发起了合并请求",
        "issue": "创建了 Issue",
        "comment": "发表了评论",
        "reply": "通过 QQ 回复",
        "release": f"发布了 {data.get('tag_name') or ''}".strip(),
        "tag": "创建了标签",
        "workflow": "触发了工作流",
        "profile": "完成了只读开发者校验",
    }.get(kind, "更新了")


BJT = timezone(timedelta(hours=8))


def fmt_time(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""
    for parser in (
        lambda s: datetime.fromisoformat(s.replace("Z", "+00:00")),
        lambda s: datetime.strptime(s, "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc),
    ):
        try:
            dt = parser(raw)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(BJT).strftime("%m-%d %H:%M")
        except (ValueError, TypeError):
            continue
    return raw[:16]


# ---------------------------------------------------------------------------
# Markdown 解析
# ---------------------------------------------------------------------------

INLINE_RE = re.compile(
    r"(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(__[^_\n]+__)|(~~[^~\n]+~~)"
    r"|(\[[^\]\n]+\]\([^)\n]+\))|(?<![\w/])(@[A-Za-z0-9][A-Za-z0-9-]{0,38})|(?<![\w&])(#\d{1,7})\b"
)


def clean_md(md: str) -> str:
    md = md.replace("\r\n", "\n")
    md = re.sub(r"<!--.*?-->", "", md, flags=re.S)
    md = re.sub(r"!\[[^\]]*\]\([^)]*\)", "[图片]", md)
    md = re.sub(r"<img[^>]*>", "[图片]", md, flags=re.I)
    md = re.sub(r"<br\s*/?>", "\n", md, flags=re.I)
    md = re.sub(r"</?(details|summary|p|div|span|sub|sup|kbd|b|i|em|strong|a)[^>]*>", "", md, flags=re.I)
    md = re.sub(r"\n{3,}", "\n\n", md)
    return md.strip()


def inline_spans(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    pos = 0
    for m in INLINE_RE.finditer(text):
        if m.start() > pos:
            out.append((text[pos:m.start()], "n"))
        g = m.group(0)
        if m.group(1):
            out.append((g[1:-1], "code"))
        elif m.group(2) or m.group(3):
            out.append((g[2:-2], "b"))
        elif m.group(4):
            out.append((g[2:-2], "s"))
        elif m.group(5):
            out.append((g[1:g.index("]")], "link"))
        else:
            out.append((g, "link"))
        pos = m.end()
    if pos < len(text):
        out.append((text[pos:], "n"))
    return out or [("", "n")]


def parse_blocks(md: str) -> list[dict]:
    lines = clean_md(md).split("\n")
    blocks: list[dict] = []
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        if not s:
            i += 1
            continue
        if s.startswith("```"):
            lang = s[3:].strip()[:20]
            code: list[str] = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i].rstrip())
                i += 1
            i += 1
            blocks.append({"t": "code", "lang": lang, "lines": code})
            continue
        if re.match(r"^([-*_]\s*){3,}$", s):
            blocks.append({"t": "hr"})
            i += 1
            continue
        m = re.match(r"^(#{1,6})\s+(.+)$", s)
        if m:
            blocks.append({"t": "h", "lv": min(3, len(m.group(1))), "text": m.group(2).strip("# ")})
            i += 1
            continue
        if s.startswith(">"):
            q: list[str] = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                q.append(re.sub(r"^>\s?", "", lines[i].strip()))
                i += 1
            blocks.append({"t": "quote", "text": " ".join(x for x in q if x)})
            continue
        if s.startswith("|"):
            while i < len(lines) and lines[i].strip().startswith("|"):
                row = lines[i].strip().strip("|")
                if not re.match(r"^[\s:|-]+$", row):
                    cells = [c.strip() for c in row.split("|")]
                    blocks.append({"t": "li", "mark": "·", "text": "   ".join(cells)})
                i += 1
            continue
        m = re.match(r"^[-*+]\s+\[([ xX])\]\s+(.*)$", s)
        if m:
            blocks.append({"t": "task", "done": m.group(1).lower() == "x", "text": m.group(2)})
            i += 1
            continue
        m = re.match(r"^([-*+]|\d+[.)])\s+(.*)$", s)
        if m:
            mark = "•" if m.group(1) in "-*+" else m.group(1)
            blocks.append({"t": "li", "mark": mark, "text": m.group(2)})
            i += 1
            continue
        para = [s]
        i += 1
        while i < len(lines):
            n = lines[i].strip()
            if not n or re.match(r"^(```|>|#{1,6}\s|[-*+]\s|\d+[.)]\s|\|)", n) or re.match(r"^([-*_]\s*){3,}$", n):
                break
            para.append(n)
            i += 1
        blocks.append({"t": "p", "text": " ".join(para)})
    return blocks


# ---------------------------------------------------------------------------
# Markdown 渲染
# ---------------------------------------------------------------------------


class MdStyle:
    def __init__(self, body_px: float, line_h: float) -> None:
        self.body_px = body_px
        self.line_h = line_h
        self.f = font("sans", body_px)
        self.fb = font("bold", body_px)
        self.fc = font("mono", body_px - 1.5)


def span_font(st: MdStyle, kind: str, text: str = "") -> Any:
    if kind in ("code", "scope"):
        return code_font(st.body_px - 1.5, text)
    return {"b": st.fb, "link": st.f}.get(kind, st.f)


def wrap_spans(d: ImageDraw.ImageDraw, spans: list[tuple[str, str]], st: MdStyle, max_w: float) -> list[list[tuple[str, str]]]:
    lines: list[list[tuple[str, str]]] = []
    cur: list[tuple[str, str]] = []
    cur_w = 0.0
    for text, kind in spans:
        f = span_font(st, kind, text)
        pad = u(12) if kind == "scope" else (u(10) if kind == "code" else 0)
        buf = ""
        for ch in text:
            if cur_w + tw(d, buf + ch, f) + pad > max_w and (buf or cur):
                if buf:
                    cur.append((buf, kind))
                lines.append(cur)
                cur, cur_w, buf = [], 0.0, ch.lstrip()
            else:
                buf += ch
        if buf:
            cur.append((buf, kind))
            cur_w += tw(d, buf, f) + pad
    if cur or not lines:
        lines.append(cur)
    return lines


def draw_spans(L: Layer, x: float, cy: float, spans: list[tuple[str, str]], st: MdStyle, t: dict, color: Any) -> None:
    d = L.do
    for text, kind in spans:
        if not text:
            continue
        f = span_font(st, kind, text)
        if kind == "scope":
            w = tw(d, text, f)
            hh = u(st.body_px + 5)
            L.du.rounded_rectangle(
                (x, cy - hh / 2, x + w + u(10), cy + hh / 2),
                radius=u(4),
                fill=t["subtle_bg"],
                outline=t["border"],
                width=u(1),
            )
            d.text((x + u(5), cy), text, font=f, fill=t["muted"], anchor="lm")
            x += w + u(15)
        elif kind == "code":
            w = tw(d, text, f)
            hh = u(st.body_px + 6)
            L.du.rounded_rectangle((x, cy - hh / 2, x + w + u(10), cy + hh / 2), radius=u(5), fill=t["inline_bg"])
            d.text((x + u(5), cy), text, font=f, fill=t["fg"], anchor="lm")
            x += w + u(10)
        elif kind == "link":
            x += put(d, x, cy, text, f, t["link"])
        elif kind == "s":
            w = put(d, x, cy, text, f, t["muted"])
            d.line([(x, cy), (x + w, cy)], fill=t["muted"], width=u(1))
            x += w
        else:
            x += put(d, x, cy, text, f, color)


def render_md(L: Layer, blocks: list[dict], x: float, y: float, w: float, st: MdStyle, t: dict,
              max_lines: int = 40) -> float:
    d = L.do
    lh = u(st.line_h)
    used = 0
    truncated = False
    last_gap = 0
    for bi, b in enumerate(blocks):
        if used >= max_lines:
            truncated = True
            break
        bt = b["t"]
        if bt == "hr":
            y += u(6)
            d.line([(x, y), (x + w, y)], fill=t["divider"], width=u(1))
            y += u(10)
            last_gap = u(10)
            continue
        if bt == "h":
            size = {1: st.body_px + 4, 2: st.body_px + 2, 3: st.body_px + 0.5}[b["lv"]]
            hs = MdStyle(size, size * 1.6)
            hs.f = hs.fb
            if bi:
                y += u(8)
            for line in wrap_spans(d, inline_spans(b["text"]), hs, w)[:2]:
                draw_spans(L, x, y + u(hs.line_h) / 2, line, hs, t, t["fg"])
                y += u(hs.line_h)
                used += 1
            if b["lv"] <= 2:
                d.line([(x, y + u(2)), (x + w, y + u(2))], fill=t["divider"], width=u(1))
                y += u(10)
            else:
                y += u(2)
            last_gap = 0
            continue
        if bt == "code":
            fs = st.body_px - 1.5
            rows: list[str] = []
            for cl in b["lines"] or [""]:
                cl = cl.replace("\t", "    ")
                rows.extend(wrap_chars(d, cl, code_font(fs, cl), w - u(28), 2) or [""])
            rows = rows[: max(1, min(12, max_lines - used))]
            clh = u(st.body_px + 8)
            box_h = len(rows) * clh + u(24)
            L.du.rounded_rectangle((x, y, x + w, y + box_h), radius=u(6), fill=t["code_bg"],
                                   outline=t["border"], width=u(1))
            cy = y + u(12) + clh / 2
            if b["lang"]:
                d.text((x + w - u(12), cy), b["lang"], font=font("mono", 11), fill=t["faint"], anchor="rm")
            for row in rows:
                d.text((x + u(14), cy), row, font=code_font(fs, row), fill=t["fg"], anchor="lm")
                cy += clh
            y += box_h + u(12)
            last_gap = u(12)
            used += len(rows)
            continue
        if bt == "quote":
            lines = wrap_spans(d, inline_spans(b["text"]), st, w - u(16))[: max(1, max_lines - used)]
            top = y
            for line in lines:
                draw_spans(L, x + u(16), y + lh / 2, line, st, t, t["muted"])
                y += lh
            L.du.rounded_rectangle((x, top + u(3), x + u(4), y - u(3)), radius=u(2), fill=t["quote_bar"])
            y += u(8)
            last_gap = u(8)
            used += len(lines)
            continue
        if bt == "task":
            ind = u(24)
            lines = wrap_spans(d, inline_spans(b["text"]), st, w - ind)[:3]
            bx, bs = x + u(2), u(14)
            by = y + lh / 2 - bs / 2
            if b["done"]:
                d.rounded_rectangle((bx, by, bx + bs, by + bs), radius=u(3), fill=t["blue"])
                d.line([(bx + u(3), by + u(7)), (bx + u(6), by + u(10)), (bx + u(11), by + u(4))],
                       fill=(255, 255, 255), width=u(1.8))
            else:
                d.rounded_rectangle((bx, by, bx + bs, by + bs), radius=u(3), outline=t["faint"], width=u(1.2))
            for line in lines:
                draw_spans(L, x + ind, y + lh / 2, line, st, t, t["fg"])
                y += lh
            y += u(2)
            last_gap = u(2)
            used += len(lines)
            continue
        if bt == "li":
            mark = b["mark"]
            ind = u(18) if mark in "•·" else u(24)
            lines = wrap_spans(d, inline_spans(b["text"]), st, w - ind)[:3]
            put(d, x + u(3), y + lh / 2, mark, st.fb if mark not in "•·" else st.f, t["muted"])
            for line in lines:
                draw_spans(L, x + ind, y + lh / 2, line, st, t, t["fg"])
                y += lh
            y += u(2)
            last_gap = u(2)
            used += len(lines)
            continue
        lines = wrap_spans(d, inline_spans(b["text"]), st, w)
        room = max_lines - used
        if len(lines) > room:
            lines = lines[:room]
            truncated = True
        for line in lines:
            draw_spans(L, x, y + lh / 2, line, st, t, t["fg"])
            y += lh
        used += len(lines)
        y += u(8)
        last_gap = u(8)
    if truncated:
        put(d, x, y + u(10), "… 内容较长，已折叠", font("sans", st.body_px - 2), t["faint"])
        return y + u(22)
    return y - last_gap


def render_commits(L: Layer, commits: list[dict], total: int, x: float, y: float, w: float, t: dict,
                   max_rows: int, row_h: float = 34, body_px: float = 14) -> float:
    d = L.do
    sha_f = font("mono", body_px - 2)
    msg_f = font("sans", body_px)
    au_f = font("sans", body_px - 2)
    rows = commits[:max_rows]
    rh = u(row_h)
    for idx, c in enumerate(rows):
        cy = y + rh / 2
        sha = (c.get("sha") or "")[:7]
        cw = chip(d, x, cy, sha, sha_f, t["chip_bg"], t["chip_fg"], h=20, radius=5, dy=1)
        author = (c.get("author") or "").strip()
        aw = tw(d, author, au_f) if author else 0
        msg_x = x + cw + u(10)
        if author and author.lower() in AVATARS:
            msg_x += avatar(L, msg_x, cy, author, 18, font("bold", 9)) + u(8)
        msg_max = x + w - msg_x - (aw + u(12) if author else 0)
        put(d, msg_x, cy, fit(d, c.get("message") or "(无提交信息)", msg_f, msg_max), msg_f, t["fg"])
        if author:
            put(d, x + w - aw, cy, author, au_f, t["muted"])
        y += rh
        if idx < len(rows) - 1:
            d.line([(x, y), (x + w, y)], fill=t["divider"], width=u(1))
    rest = total - len(rows)
    if rest > 0:
        put(d, x, y + u(14), f"还有 {rest} 个提交未展示", au_f, t["faint"])
        y += u(28)
    return y


STAT_TONES = {"success": "add", "danger": "del", "warning": "amber"}


def fmt_num(n: int) -> str:
    """行数按 GitHub 习惯加千位分隔符。"""
    return f"{n:,}"


def diffstat_squares(d: ImageDraw.ImageDraw, x: float, cy: float, additions: int, deletions: int,
                     t: dict, blocks: int = 5, size: float = 9.0) -> float:
    """GitHub 提交页的 5 格 diffstat 方条，返回右边界。

    分配规则对齐 GitHub：增/删各取 floor(占比 × 5)，余量留中性灰，
    所以 134/10 这类悬殊比例是 4 绿 1 灰，而不是整条全绿。
    """
    total = additions + deletions
    add_blocks = int(additions / total * blocks) if total else 0
    del_blocks = int(deletions / total * blocks) if total else 0
    if add_blocks + del_blocks > blocks:  # 浮点误差兜底
        del_blocks = max(0, blocks - add_blocks)
    s, gap = u(size), u(2)
    for i in range(blocks):
        if i < add_blocks:
            color = t["add"]
        elif i < add_blocks + del_blocks:
            color = t["del"]
        else:
            color = t["border"]
        left = x + i * (s + gap)
        d.rounded_rectangle((left, cy - s / 2, left + s, cy + s / 2), radius=u(2), fill=color)
    return x + blocks * (s + gap) - gap


def render_diffstat(L: Layer, ds: dict, x: float, cy: float, t: dict, px: float = 13) -> float:
    """推送变更概览：`+N -M` + 方条 + 文件数；只有文件清单时退化为「N 个文件」。

    与 GitHub 提交页一致：某一侧为 0 时不画 `+0`/`-0`，只留非零那侧。
    """
    d = L.do
    end = x
    add, dele = ds.get("additions"), ds.get("deletions")
    if add is not None and dele is not None:
        add, dele = int(add), int(dele)
        if add or dele:
            f = font("bold", px)
            if add or not dele:
                end += put(d, end, cy, f"+{fmt_num(add)}", f, t["add"]) + u(8)
            if dele or not add:
                end += put(d, end, cy, f"-{fmt_num(dele)}", f, t["del"]) + u(8)
            end = diffstat_squares(d, end + u(2), cy, add, dele, t) + u(10)
    files = ds.get("files")
    if files:
        label = f"{fmt_num(int(files))}{'+' if ds.get('truncated') else ''} 个文件"
        put(d, end, cy, label, font("sans", px - 0.5), t["muted"])
    return end


def diffstat_for(kind: str, d: dict) -> dict | None:
    """仅推送卡展示行级变更：GitHub 的 PR 卡仍在元信息条里用 `+N -M` 呈现。"""
    if kind != "push":
        return None
    add, dele = d.get("additions"), d.get("deletions")
    files = d.get("changed_files")
    # 零变更（空提交）在 GitHub 上也不画 diffstat，避免出现 `+0 -0` 空方条。
    if not files and not add and not dele:
        return None
    return {"additions": add, "deletions": dele, "files": files,
            "truncated": bool(d.get("files_truncated"))}


def render_stats(L: Layer, stats: list[dict], x: float, y: float, w: float, t: dict,
                 compact: bool = False) -> float:
    """GitHub 风格指标格：等宽分栏，大号数值 + 小号标签。"""
    d = L.do
    items = stats[:4]
    if not items:
        return y
    gap = u(10)
    n = len(items)
    cell_w = (w - gap * (n - 1)) / n
    h = u(54 if compact else 62)
    vf = font("bold", 16 if compact else 18)
    lf = font("sans", 11.5 if compact else 12)
    for i, it in enumerate(items):
        cx0 = x + i * (cell_w + gap)
        L.du.rounded_rectangle((cx0, y, cx0 + cell_w, y + h), radius=u(8), fill=t["subtle_bg"],
                               outline=t["border"], width=u(1))
        tone_key = STAT_TONES.get(str(it.get("tone") or ""), "fg")
        val = fit(d, str(it.get("value") or "-"), vf, cell_w - u(20))
        put(d, cx0 + u(12), y + h * 0.40, val, vf, t[tone_key])
        put(d, cx0 + u(12), y + h * 0.76, fit(d, str(it.get("label") or ""), lf, cell_w - u(20)), lf, t["muted"])
    return y + h


def render_rows(L: Layer, rows: list[dict], title: str, x: float, y: float, w: float, t: dict,
                max_rows: int = 6, row_h: float = 34) -> float:
    """带标题栏的明细列表框（Release 附件 / 命中仓库 / 工作流汇总）。"""
    d = L.do
    hh = u(38)
    top = y
    put(d, x + u(16), top + hh / 2, title, font("bold", 13), t["muted"])
    y = top + hh
    name_f = font("sans", 14)
    meta_f = font("sans", 12.5)
    shown = rows[:max_rows]
    rh = u(row_h)
    for i, r in enumerate(shown):
        cy = y + rh / 2
        ic = str(r.get("icon") or "repo")
        # 工作流汇总行按结论着色（workflow=成功 / fail=失败），其余图标保持中性灰。
        ic_color = {"workflow": t["add"], "fail": t["del"]}.get(ic, t["muted"])
        octicon(d, ic, x + u(16), cy, 14, ic_color)
        meta = str(r.get("meta") or "")
        mw = tw(d, meta, meta_f)
        name = fit(d, str(r.get("name") or ""), name_f, w - u(56) - mw)
        put(d, x + u(40), cy, name, name_f, t["link"])
        if meta:
            d.text((x + w - u(16), cy), meta, font=meta_f, fill=t["muted"], anchor="rm")
        y += rh
        if i < len(shown) - 1:
            d.line([(x + u(16), y), (x + w - u(16), y)], fill=t["divider"], width=u(1))
    if len(rows) > len(shown):
        put(d, x + u(16), y + u(13), f"还有 {len(rows) - len(shown)} 项未展示", meta_f, t["faint"])
        y += u(26)
    y += u(6)
    L.db.rounded_rectangle((x, top, x + w, y), radius=u(8), fill=t["card"], outline=t["border"], width=u(1))
    L.db.rounded_rectangle((x, top, x + w, top + hh), radius=u(8), fill=t["subtle_bg"])
    L.db.rectangle((x + u(1), top + hh - u(8), x + w - u(1), top + hh), fill=t["subtle_bg"])
    L.db.line([(x, top + hh), (x + w, top + hh)], fill=t["border"], width=u(1))
    L.db.rounded_rectangle((x, top, x + w, y), radius=u(8), outline=t["border"], width=u(1))
    return y


# ---------------------------------------------------------------------------
# 公共数据准备
# ---------------------------------------------------------------------------


_EMPTY_ISSUE_VALS = {"", "_no response_", "no response", "无", "n/a", "none", "-", "暂无"}
_CHECKLIST_HEADING_RE = re.compile(
    r"(提交前核对|pre-submission\s+checklist|核对清单|自查清单|\bchecklist\b)",
    re.I,
)


def clean_issue_body(md: str) -> str:
    """过滤 GitHub Issue 表单模板里的空字段（_No response_）与固定核对清单，保留有效排错信息。"""
    text = re.sub(r"<!--.*?-->", "", md.replace("\r\n", "\n"), flags=re.S)
    lines = text.split("\n")
    sections: list[tuple[str | None, list[str]]] = []
    cur_heading: str | None = None
    cur_lines: list[str] = []
    for line in lines:
        if re.match(r"^#{1,6}\s+\S", line.strip()):
            if cur_heading is not None or cur_lines:
                sections.append((cur_heading, cur_lines))
            cur_heading = line
            cur_lines = []
        else:
            cur_lines.append(line)
    if cur_heading is not None or cur_lines:
        sections.append((cur_heading, cur_lines))

    kept: list[str] = []
    for heading, body_lines in sections:
        if heading is not None and _CHECKLIST_HEADING_RE.search(heading):
            continue
        cleaned_lines = [
            ln for ln in body_lines if ln.strip().lower() not in ("_no response_", "no response")
        ]
        meaningful = "\n".join(ln.strip() for ln in cleaned_lines if ln.strip()).strip().lower()
        if heading is not None and meaningful in _EMPTY_ISSUE_VALS:
            continue
        if heading is not None:
            kept.append(heading)
        if cleaned_lines:
            kept.extend(cleaned_lines)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(kept)).strip()


_RELEASE_DOWNLOADS_RE = re.compile(
    r"<!--\s*downloads:start\s*-->.*?<!--\s*downloads:end\s*-->",
    re.I | re.S,
)
_RELEASE_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*#*$")
_RELEASE_LIST_RE = re.compile(r"^(?:[-*+•]|\d+[.)])\s+(.+)$")
_RELEASE_MISC_RE = re.compile(r"(?:另有|共)\s*(\d+)\s*项杂项")
_RELEASE_SCOPE_ITEM_RE = re.compile(r"^\[([^\]]{1,24})\]\s*(.+)$")

_RELEASE_CAT_ORDER = (
    ("feat", "新功能"),
    ("fix", "Bug 修复"),
    ("opt", "优化调整"),
    ("breaking", "移除与变更"),
)


def _classify_release_heading(heading: str) -> str | None:
    low = heading.lower()
    if any(k in low for k in ("移除", "删除", "下线", "破坏性", "重大变更", "breaking", "removed", "deprecated")):
        return "breaking"
    if any(k in low for k in ("新功能", "新增功能", "features", "what's new", "added")):
        return "feat"
    if any(k in low for k in ("bug", "修复", "fixes", "fixed")):
        return "fix"
    if any(k in low for k in ("优化", "改进", "调整", "性能", "improvements", "enhancements", "performance")):
        return "opt"
    return None


def parse_release_sections(md: str) -> tuple[list[dict[str, Any]], int]:
    """从 Release Markdown 解析分类更新说明（忽略 downloads 产物区）；非标准格式返回 ([], 0)。"""
    text = _RELEASE_DOWNLOADS_RE.sub("", md.replace("\r\n", "\n"))
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    buckets: dict[str, list[str]] = {k: [] for k, _ in _RELEASE_CAT_ORDER}
    seen: dict[str, set[str]] = {k: set() for k, _ in _RELEASE_CAT_ORDER}
    cur: str | None = None
    in_fence = False
    misc_count = 0

    for raw in text.split("\n"):
        line = raw.strip()
        if line.startswith("```") or line.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence or not line:
            continue
        hm = _RELEASE_HEADING_RE.match(line)
        if hm:
            cur = _classify_release_heading(hm.group(1))
            continue
        mm = _RELEASE_MISC_RE.search(line)
        if mm:
            misc_count = max(misc_count, int(mm.group(1)))
            continue
        if cur is not None:
            lm = _RELEASE_LIST_RE.match(line)
            if lm:
                item = lm.group(1).strip()
                if item and item.casefold() not in seen[cur]:
                    seen[cur].add(item.casefold())
                    buckets[cur].append(item)

    sections = [
        {"kind": k, "label": lbl, "items": buckets[k]}
        for k, lbl in _RELEASE_CAT_ORDER
        if buckets[k]
    ]
    return (sections, misc_count) if sections else ([], 0)


def _normalize_release_sections(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    label_map = dict(_RELEASE_CAT_ORDER)
    out: list[dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        kind = str(entry.get("kind") or "").strip().lower()
        if kind not in label_map:
            continue
        items = [str(it).strip() for it in (entry.get("items") or []) if str(it).strip()]
        if not items:
            continue
        out.append({
            "kind": kind,
            "label": str(entry.get("label") or label_map[kind]).strip() or label_map[kind],
            "items": items,
        })
    return out


def budget_release_sections(sections: list[dict[str, Any]], max_items: int) -> tuple[list[dict[str, Any]], int, int]:
    """均衡分配各分类可展示条目数，避免单一超长分类挤掉其他分类并严格控制卡片总高。"""
    total = sum(len(s["items"]) for s in sections)
    if total <= max_items:
        shown = [
            {"kind": s["kind"], "label": s["label"], "items": list(s["items"]), "total": len(s["items"])}
            for s in sections
        ]
        return shown, total, 0

    n = len(sections)
    min_share = max(1, min(3, max_items // max(1, n)))
    alloc = [min(len(s["items"]), min_share) for s in sections]
    remaining = max(0, max_items - sum(alloc))

    while remaining > 0:
        progressed = False
        for i, s in enumerate(sections):
            if remaining <= 0:
                break
            if alloc[i] < len(s["items"]):
                alloc[i] += 1
                remaining -= 1
                progressed = True
        if not progressed:
            break

    shown = [
        {
            "kind": s["kind"],
            "label": s["label"],
            "items": s["items"][: alloc[i]],
            "total": len(s["items"]),
        }
        for i, s in enumerate(sections)
        if alloc[i] > 0
    ]
    hidden = max(0, total - sum(len(s["items"]) for s in shown))
    return shown, total, hidden


def _release_item_spans(item: str) -> list[tuple[str, str]]:
    m = _RELEASE_SCOPE_ITEM_RE.match(item)
    if m:
        scope, rest = m.group(1).strip(), m.group(2).strip()
        if scope and rest:
            return [(scope, "scope"), *inline_spans(rest)]
    return inline_spans(item)


def _spans_width(d: ImageDraw.ImageDraw, spans: list[tuple[str, str]], st: MdStyle) -> float:
    total = 0.0
    for text, kind in spans:
        if not text:
            continue
        f = span_font(st, kind, text)
        pad = u(15) if kind == "scope" else (u(10) if kind == "code" else 0)
        total += tw(d, text, f) + pad
    return total


def _ellipsis_spans(
    d: ImageDraw.ImageDraw,
    spans: list[tuple[str, str]],
    st: MdStyle,
    max_w: float,
) -> list[tuple[str, str]]:
    ell_w = tw(d, "…", st.f)
    out = list(spans)
    while out and _spans_width(d, out, st) + ell_w > max_w:
        text, kind = out[-1]
        if kind in ("scope", "code") or len(text) <= 1:
            out.pop()
        else:
            out[-1] = (text[:-1], kind)
    out.append(("…", "n"))
    return out


def render_release_sections(
    L: Layer,
    sections: list[dict[str, Any]],
    misc_count: int,
    x: float,
    y: float,
    w: float,
    t: dict,
    *,
    max_items: int = 14,
    compact: bool = False,
) -> float:
    """在 GitHub 风格正文框内绘制带分组徽标/色点的分类更新说明，超出条目在底部自动折叠。"""
    d = L.do
    shown, _total, hidden = budget_release_sections(sections, max_items)
    st = MdStyle(13.0 if compact else 14.0, 20.5 if compact else 22.5)
    lh = u(st.line_h)
    badge_f = font("bold", 11.5 if compact else 12.5)
    count_f = font("sans", 11.0 if compact else 12.0)
    pill_h = u(20 if compact else 22)
    dot_r = u(3.2 if compact else 3.5)
    item_dot_r = u(2.3 if compact else 2.6)
    item_ind = u(16 if compact else 18)
    cat_styles = t["cat_styles"]

    for idx, sec in enumerate(shown):
        if idx > 0:
            y += u(6 if compact else 8)
            d.line([(x, y), (x + w, y)], fill=t["divider"], width=u(1))
            y += u(8 if compact else 10)

        cs = cat_styles.get(sec["kind"], cat_styles["opt"])
        cy = y + pill_h / 2
        lbl = sec["label"]
        lbl_w = tw(d, lbl, badge_f)
        pill_w = u(24) + lbl_w + u(10)
        L.du.rounded_rectangle(
            (x, y, x + pill_w, y + pill_h),
            radius=pill_h / 2,
            fill=cs["bg"],
            outline=cs["border"],
            width=u(1),
        )
        dot_cx = x + u(12)
        d.ellipse((dot_cx - dot_r, cy - dot_r, dot_cx + dot_r, cy + dot_r), fill=cs["dot"])
        put(d, x + u(21), cy, lbl, badge_f, cs["fg"])

        sec_total = sec["total"]
        sec_shown = len(sec["items"])
        cnt_txt = f"{sec_total} 项" if sec_shown == sec_total else f"展示 {sec_shown}/{sec_total} 项"
        put(d, x + pill_w + u(8), cy, cnt_txt, count_f, t["faint"])
        y += pill_h + u(7 if compact else 9)

        for item in sec["items"]:
            spans = _release_item_spans(item)
            wrapped = wrap_spans(d, spans, st, w - item_ind)
            if len(wrapped) > 2:
                wrapped = [wrapped[0], _ellipsis_spans(d, wrapped[1], st, w - item_ind)]
            item_cy = y + lh / 2
            d.ellipse(
                (x + u(6) - item_dot_r, item_cy - item_dot_r, x + u(6) + item_dot_r, item_cy + item_dot_r),
                fill=cs["dot"],
            )
            for line in wrapped:
                draw_spans(L, x + item_ind, y + lh / 2, line, st, t, t["fg"])
                y += lh
            y += u(3 if compact else 4)

    if hidden > 0 or misc_count > 0:
        y += u(5 if compact else 7)
        d.line([(x, y), (x + w, y)], fill=t["divider"], width=u(1))
        y += u(8 if compact else 10)
        if hidden > 0:
            fold_text = f"另有 {hidden} 项更新，完整日志请查看 GitHub Release"
        else:
            fold_text = f"另有 {misc_count} 项杂项/细节改动，完整日志请查看 GitHub Release"
        fold_f = font("sans", 11.5 if compact else 12.5)
        put(d, x, y + u(9), fit(d, fold_text, fold_f, w), fold_f, t["muted"])
        y += u(18 if compact else 20)
    else:
        y -= u(3 if compact else 4)

    return y


def prepare(data: dict, compact: bool = False) -> dict:
    kind = str(data.get("kind") or "issue").lower()
    repo = str(data.get("repo") or "owner/repo")
    number = int(data.get("number") or 0)
    title = str(data.get("title") or "（无标题）").strip()
    if kind == "comment" and number and not compact:
        title = f"评论 · {title}"
    if kind == "tag" and compact and data.get("tag_name"):
        title = str(data["tag_name"])
    body = str(data.get("body") or "").strip()
    if kind == "issue" and body:
        body = clean_issue_body(body)
    if kind == "workflow" and not body:
        body = str(data.get("summary") or "").strip()
    release_sections: list[dict[str, Any]] = []
    release_misc_count = int(data.get("release_misc_count") or 0)
    if kind == "release":
        release_sections = _normalize_release_sections(data.get("release_sections"))
        if not release_sections and body:
            release_sections, parsed_misc = parse_release_sections(body)
            if not release_misc_count:
                release_misc_count = parsed_misc
    explicit = {}
    author = str(data.get("author") or "unknown")
    if data.get("avatar_url"):
        explicit[author.lower()] = str(data["avatar_url"])
    logins = [author] + [str(c.get("author") or "") for c in (data.get("commits") or [])[:10]]
    prefetch_avatars(logins, explicit)
    return {
        "kind": kind,
        "repo": repo,
        "number": number,
        "short_id": int(data.get("short_id") or 0),
        "title": title,
        "label": str(data.get("state_label") or ""),
        "tone": str(data.get("tone") or "info"),
        "author": str(data.get("author") or "unknown"),
        "time": fmt_time(str(data.get("timestamp") or "")),
        "body": body,
        "release_sections": release_sections,
        "release_misc_count": release_misc_count,
        "stats": data.get("stats") or [],
        "rows": data.get("rows") or [],
        "rows_title": str(data.get("rows_title") or "明细"),
        "commits": data.get("commits") or [],
        "commit_count": int(data.get("commit_count") or len(data.get("commits") or [])),
        "diffstat": diffstat_for(kind, data),
        "data": data,
    }


def chips_for(p: dict) -> list[tuple[str, str]]:
    """返回 (文本, 类型) 列表；类型：ref / plain / add / del / label。"""
    d = p["data"]
    k = p["kind"]
    out: list[tuple[str, str]] = []
    if k == "pr":
        if d.get("base_ref") and d.get("head_ref"):
            out += [(d["base_ref"], "ref"), ("←", "plain"), (d["head_ref"], "ref")]
        if d.get("additions") is not None and d.get("deletions") is not None:
            out += [(f"+{fmt_num(d['additions'])}", "add"), (f"-{fmt_num(d['deletions'])}", "del")]
            if d.get("changed_files") is not None:
                out.append((f"{fmt_num(d['changed_files'])} 个文件", "plain"))
    elif k == "issue":
        out += [(lb, "label") for lb in (d.get("labels") or [])[:5]]
    elif k == "comment" and d.get("file_path"):
        out.append((d["file_path"], "ref"))
    elif k == "push":
        if d.get("head_ref"):
            out.append((d["head_ref"], "ref"))
        if d.get("head_sha"):
            out.append((d["head_sha"], "plain"))
    elif k == "release":
        if d.get("tag_name"):
            out.append((d["tag_name"], "ref"))
        if d.get("target"):
            out.append((f"基于 {d['target']}", "plain"))
        if d.get("assets_count"):
            out.append((f"{d['assets_count']} 个附件", "plain"))
    elif k == "tag":
        if d.get("tag_name"):
            out.append((d["tag_name"], "ref"))
        if d.get("target"):
            out.append((f"默认分支 {d['target']}", "plain"))
    elif k == "workflow":
        if d.get("head_ref"):
            out.append((d["head_ref"], "ref"))
        if d.get("head_sha"):
            out.append((d["head_sha"], "plain"))
    return out


def draw_chips(L: Layer, x: float, cy: float, max_x: float, items: list[tuple[str, str]], t: dict, px: float = 12.5) -> None:
    d = L.do
    mono = font("mono", px)
    sans = font("sans", px)
    bold = font("bold", px)
    for text, typ in items:
        if x >= max_x - u(30):
            break
        if typ == "ref":
            x += chip(d, x, cy, fit(d, text, mono, max_x - x - u(20)), code_font(px, text), t["chip_bg"], t["chip_fg"],
                      dy=0 if has_cjk(text) else 1) + u(6)
        elif typ == "label":
            lbg, lfg = label_colors(text)
            x += pill(d, x, cy, text, sans if has_cjk(text) else bold, lbg, lfg, pad_x=9, h=22) + u(6)
        elif typ == "add":
            x += put(d, x, cy, text, bold, t["add"]) + u(6)
        elif typ == "del":
            x += put(d, x, cy, text, bold, t["del"]) + u(10)
        else:
            x += put(d, x, cy, text, sans, t["muted"]) + u(8)


def body_kind(p: dict) -> str:
    if p["kind"] == "push" and p["commits"]:
        return "commits"
    if p["kind"] == "release" and p["release_sections"]:
        return "release_sections"
    if p["body"] and p["kind"] in ("pr", "issue", "comment", "reply", "release", "workflow", "profile"):
        return "md"
    return ""


def box_header(p: dict) -> str:
    return {
        "commits": f"提交记录 · {p['commit_count']}",
        "release_sections": "发布说明",
        "md": {"release": "发布说明", "pr": "描述", "issue": "描述", "workflow": "触发提交",
               "profile": "校验详情"}.get(p["kind"], "评论内容"),
    }.get(body_kind(p), "")


def footer_hint(p: dict) -> str:
    if p["kind"] == "profile":
        return "发送 /gh verify 可重新校验 · 仅读取公开资料"
    if p["short_id"]:
        return f"#r{p['short_id']} · 发送 /gh r {p['short_id']} 内容 即可回复"
    return f"github.com/{p['repo']}"


def finish(L: Layer, height_px: float, bg_fn) -> bytes:
    h = int(min(height_px, L.h))
    base = Image.new("RGBA", (L.w, h), (0, 0, 0, 255))
    bg_fn(base)
    base.alpha_composite(L.box.crop((0, 0, L.w, h)))
    base.alpha_composite(L.under.crop((0, 0, L.w, h)))
    base.alpha_composite(L.over.crop((0, 0, L.w, h)))
    buf = io.BytesIO()
    base.convert("RGB").save(buf, format="PNG", optimize=True)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 排版 A / B：GitHub 原生卡片（浅色 / 暗色）
# ---------------------------------------------------------------------------


def render_card(data: dict, t: dict) -> bytes:
    W = 720
    p = prepare(data)
    L = Layer(W)
    d = L.do
    outer, pad = 14, 24
    x0, x1 = u(outer + pad), u(W - outer - pad)
    cw = x1 - x0
    y = u(outer + 20)

    # 1. 仓库面包屑 + 右侧时间
    owner, _, name = p["repo"].partition("/")
    octicon(d, icon_kind(p["kind"], p["tone"]), x0, y + u(10), 16, t["muted"])
    bx = x0 + u(24)
    bx += put(d, bx, y + u(10), owner, font("sans", 14), t["muted"])
    bx += put(d, bx, y + u(10), " / ", font("sans", 14), t["faint"])
    put(d, bx, y + u(10), fit(d, name, font("bold", 14), x1 - bx - u(120)), font("bold", 14), t["fg"])
    if p["time"]:
        tf = font("sans", 12.5)
        d.text((x1, y + u(10)), p["time"], font=tf, fill=t["faint"], anchor="rm")
    y += u(34)

    # 2. 标题（末尾灰色 #编号；资料卡右侧放大头像）
    tf = font("bold", 21)
    big_av = u(60) if p["kind"] == "profile" else 0
    if big_av:
        avatar(L, x1 - big_av, y + big_av / 2 + u(4), p["author"], 60, font("bold", 24))
    suffix = f"  #{p['number']}" if p["number"] and p["kind"] in ("pr", "issue") else ""
    lines = wrap_chars(d, p["title"] + suffix, tf, cw - (big_av + u(16) if big_av else 0), 3)
    for i, line in enumerate(lines):
        cy = y + u(15)
        if i == len(lines) - 1 and suffix and line.endswith(suffix):
            w0 = put(d, x0, cy, line[: -len(suffix)], tf, t["fg"])
            put(d, x0 + w0, cy, suffix, font("sans", 21), t["faint"])
        else:
            put(d, x0, cy, line, tf, t["fg"])
        y += u(31)
    y += u(10)

    # 3. 状态胶囊 + 作者
    pbg, pfg, pline, label = status_style(t, p["kind"], p["label"], p["tone"])
    cy = y + u(14)
    pf = font("bold", 13)
    pw = tw(d, label, pf) + u(38)
    d.rounded_rectangle((x0, cy - u(14), x0 + pw, cy + u(14)), radius=u(14), fill=pbg,
                        outline=pline, width=u(1) if pline else 0)
    octicon(d, icon_kind(p["kind"], p["tone"]), x0 + u(11), cy, 13, pfg)
    put(d, x0 + u(29), cy, label, pf, pfg)
    ax = x0 + pw + u(12)
    ax += avatar(L, ax, cy, p["author"], 22, font("bold", 11)) + u(8)
    ax += put(d, ax, cy, p["author"], font("bold", 14), t["fg"]) + u(6)
    put(d, ax, cy, fit(d, action_text(p["kind"], p["data"]), font("sans", 14), x1 - ax - big_av), font("sans", 14), t["muted"])
    y += u(28)
    if big_av:
        y = max(y, u(outer + 20) + u(34) + big_av + u(8))

    # 4. 元信息条
    chips = chips_for(p)
    if chips:
        y += u(12)
        draw_chips(L, x0, y + u(12), x1, chips, t)
        y += u(24)

    # 4.2 变更概览（GitHub 提交页的 +N -M 与 5 格方条）
    if p["diffstat"]:
        y += u(10) if chips else u(14)
        render_diffstat(L, p["diffstat"], x0, y + u(12), t)
        y += u(26)

    # 4.5 指标格
    if p["stats"]:
        y += u(16)
        y = render_stats(L, p["stats"], x0, y, cw, t)

    # 5. 正文框
    bk = body_kind(p)
    if bk:
        y += u(16)
        top = y
        hh = u(38)
        put(d, x0 + u(16), top + hh / 2, box_header(p), font("bold", 13), t["muted"])
        if bk == "release_sections":
            total_items = sum(len(s["items"]) for s in p["release_sections"])
            meta_txt = f"共 {total_items} 项更新"
            if p["release_misc_count"]:
                meta_txt += f" · +{p['release_misc_count']} 杂项"
            d.text((x1 - u(16), top + hh / 2), meta_txt, font=font("sans", 12), fill=t["faint"], anchor="rm")
        y = top + hh + u(14)
        inner_x, inner_w = x0 + u(16), cw - u(32)
        if bk == "commits":
            y = render_commits(L, p["commits"], p["commit_count"], inner_x, y - u(6), inner_w, t, 10)
        elif bk == "release_sections":
            y = render_release_sections(
                L,
                p["release_sections"],
                p["release_misc_count"],
                inner_x,
                y,
                inner_w,
                t,
                max_items=14,
            )
        else:
            md_max_lines = 20 if p["kind"] == "issue" else 26
            y = render_md(L, parse_blocks(p["body"]), inner_x, y, inner_w, MdStyle(14.5, 24), t, max_lines=md_max_lines)
        y = max(y, top + hh + u(36))
        y += u(14)
        L.db.rounded_rectangle((x0, top, x1, y), radius=u(8), fill=t["card"], outline=t["border"], width=u(1))
        L.db.rounded_rectangle((x0, top, x1, top + hh), radius=u(8), fill=t["subtle_bg"])
        L.db.rectangle((x0 + u(1), top + hh - u(8), x1 - u(1), top + hh), fill=t["subtle_bg"])
        L.db.line([(x0, top + hh), (x1, top + hh)], fill=t["border"], width=u(1))
        L.db.rounded_rectangle((x0, top, x1, y), radius=u(8), outline=t["border"], width=u(1))

    # 5.5 明细列表（附件 / 命中仓库）
    if p["rows"]:
        y += u(14)
        y = render_rows(L, p["rows"], p["rows_title"], x0, y, cw, t)

    # 6. 页脚
    y += u(16)
    put(d, x0, y + u(10), fit(d, footer_hint(p), font("sans", 12), cw - u(80)), font("sans", 12), t["faint"])
    d.text((x1, y + u(10)), "GitHub", font=font("bold", 12), fill=t["faint"], anchor="rm")
    y += u(20) + u(18)

    card_bottom = y
    total_h = card_bottom + u(outer)

    def bg(img: Image.Image) -> None:
        g = ImageDraw.Draw(img)
        g.rectangle((0, 0, img.width, img.height), fill=t["canvas"])
        g.rounded_rectangle((u(outer), u(outer), L.w - u(outer), card_bottom), radius=u(12),
                            fill=t["card"], outline=t["border"], width=u(1))

    return finish(L, total_h, bg)


# ---------------------------------------------------------------------------
# 排版 C：紧凑通知条
# ---------------------------------------------------------------------------


def render_compact(data: dict, t: dict) -> bytes:
    W = 600
    p = prepare(data, compact=True)
    L = Layer(W)
    d = L.do
    outer, bar, pad = 10, 5, 18
    x0 = u(outer + bar + pad)
    x1 = u(W - outer - pad)
    cw = x1 - x0
    color, label = status_color(t, p["kind"], p["label"], p["tone"])
    y = u(outer + 14)

    # 1. 顶行：图标 + 状态 + 仓库 + 时间
    cy = y + u(10)
    octicon(d, icon_kind(p["kind"], p["tone"]), x0, cy, 15, color)
    lx = x0 + u(22)
    lx += put(d, lx, cy, label, font("bold", 13), color) + u(10)
    rt = p["time"]
    rw = tw(d, rt, font("sans", 12)) if rt else 0
    repo_txt = p["repo"] + (f"  #{p['number']}" if p["number"] else "")
    put(d, lx, cy, fit(d, repo_txt, font("sans", 13), x1 - lx - rw - u(12)), font("sans", 13), t["muted"])
    if rt:
        d.text((x1, cy), rt, font=font("sans", 12), fill=t["faint"], anchor="rm")
    y += u(28)

    # 2. 标题
    for line in wrap_chars(d, p["title"], font("bold", 17), cw, 2):
        put(d, x0, y + u(12), line, font("bold", 17), t["fg"])
        y += u(25)
    y += u(4)

    # 3. 作者 + 元信息
    cy = y + u(11)
    ax = x0 + avatar(L, x0, cy, p["author"], 18, font("bold", 10)) + u(7)
    ax += put(d, ax, cy, p["author"], font("bold", 13), t["fg"]) + u(5)
    ax += put(d, ax, cy, action_text(p["kind"], p["data"]), font("sans", 13), t["muted"]) + u(12)
    chips = chips_for(p)
    y += u(22)
    if chips:
        y += u(8)
        draw_chips(L, x0, y + u(11), x1, chips, t, px=12)
        y += u(22)
    if p["diffstat"]:
        y += u(6)
        render_diffstat(L, p["diffstat"], x0, y + u(10), t, px=12)
        y += u(20)
    if p["stats"]:
        y += u(10)
        y = render_stats(L, p["stats"], x0, y, cw, t, compact=True)

    # 4. 正文摘要
    bk = body_kind(p)
    if bk:
        y += u(10)
        top = y
        y += u(10)
        if bk == "commits":
            y = render_commits(L, p["commits"], p["commit_count"], x0 + u(12), y - u(4), cw - u(24), t, 6,
                               row_h=30, body_px=13)
        elif bk == "release_sections":
            y = render_release_sections(
                L,
                p["release_sections"],
                p["release_misc_count"],
                x0 + u(12),
                y,
                cw - u(24),
                t,
                max_items=6,
                compact=True,
            )
        else:
            y = render_md(L, parse_blocks(p["body"]), x0 + u(12), y, cw - u(24), MdStyle(13.5, 22), t,
                          max_lines=8)
        y += u(10)
        L.db.rounded_rectangle((x0, top, x1, y), radius=u(8), fill=t["subtle_bg"])

    if p["rows"]:
        y += u(10)
        y = render_rows(L, p["rows"], p["rows_title"], x0, y, cw, t, max_rows=4, row_h=30)

    # 5. 页脚（统一展示：短编号回复提示或仓库地址）
    y += u(10)
    put(d, x0, y + u(9), footer_hint(p), font("sans", 11.5), t["faint"])
    y += u(18)
    y += u(14)
    bottom = y
    total_h = bottom + u(outer)
    radius = u(10)

    def bg(img: Image.Image) -> None:
        g = ImageDraw.Draw(img)
        g.rectangle((0, 0, img.width, img.height), fill=t["canvas"])
        left, top_y, right = u(outer), u(outer), L.w - u(outer)
        g.rounded_rectangle((left, top_y, right, bottom), radius=radius, fill=color)
        g.rounded_rectangle((left + u(bar), top_y, right, bottom), radius=radius, fill=t["card"])
        g.rectangle((left + u(bar), top_y, left + u(bar) + radius, bottom), fill=t["card"])
        g.rounded_rectangle((left, top_y, right, bottom), radius=radius, outline=t["border"], width=u(1))
        g.rounded_rectangle((left, top_y, left + u(bar) + radius, bottom), radius=radius, fill=color)
        g.rectangle((left + u(bar), top_y + u(1), left + u(bar) + radius, bottom - u(1)), fill=t["card"])

    return finish(L, total_h, bg)


def scheduled_style(now: datetime | None = None) -> str:
    """按北京时间（UTC+8）轮转主题：20:00-07:00 深色（b），其余时间浅色（a）。"""
    dt = (now or datetime.now(BJT)).astimezone(BJT)
    return "b" if (dt.hour >= 20 or dt.hour < 7) else "a"


def render(data: dict, *, now: datetime | None = None) -> bytes:
    raw_style = str(data.get("style") or os.environ.get("GH_CARD_STYLE") or "auto").strip().lower()
    style = scheduled_style(now) if raw_style in ("", "auto") else raw_style
    if style == "b":
        return render_card(data, DARK)
    if style == "c":
        return render_compact(data, LIGHT)
    return render_card(data, LIGHT)


def main() -> int:
    raw = sys.stdin.buffer.read()
    if not raw.strip():
        sys.stderr.write("empty JSON input\n")
        return 2
    sys.stdout.buffer.write(render(json.loads(raw.decode("utf-8"))))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
