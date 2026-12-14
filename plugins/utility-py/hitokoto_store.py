"""本地离线一言 `.txt` 语料库加载器与按分类随机抽取器。

目录结构：
- 默认加载 `plugins/utility-py/data/hitokoto/*.txt`（可通过环境变量 `HITOKOTO_DATA_DIR`
  或构造参数 `data_dir` 覆盖）。
- 支持两种文本行格式（自动跳过空行与 `#` 开头注释行）：
  1. 制表符分隔：`句子\\t出处\\t作者\\t编号`（允许缺省后几列）
  2. 普通纯文本单行：整行作为 `content`，`source="本地一言库"`、`author=None`、`item_id=None`
- 文件名支持 `<短码>_<中文分类>.txt`（如 `a_动画.txt` -> 分类码 `a`、分类名 `动画`），
  普通自定义文件名则直接以去后缀文件名作为分类名。
"""

from __future__ import annotations

import os
import random
from pathlib import Path

from api_client import HitokotoResult

DEFAULT_HITOKOTO_DIR = Path(__file__).resolve().parent / "data" / "hitokoto"
ENV_HITOKOTO_DATA_DIR = "HITOKOTO_DATA_DIR"

_FALLBACK_ENTRY = HitokotoResult(
    content="保持热爱，奔赴山海。",
    source="本地一言库",
    author=None,
    category="默认",
    item_id=None,
    latency_ms=0,
)

# 常见中英文分类别名 -> 标准分类名
_CATEGORY_ALIASES: dict[str, str] = {
    "动漫": "动画",
    "番剧": "动画",
    "二次元": "动画",
    "anime": "动画",
    "manga": "漫画",
    "comic": "漫画",
    "game": "游戏",
    "书籍": "文学",
    "名著": "文学",
    "小说": "文学",
    "literature": "文学",
    "original": "原创",
    "互联网": "网络",
    "杂项": "其他",
    "other": "其他",
    "电影": "影视",
    "电视剧": "影视",
    "剧集": "影视",
    "movie": "影视",
    "古诗": "诗词",
    "古诗词": "诗词",
    "诗": "诗词",
    "poetry": "诗词",
    "音乐": "网易云",
    "热评": "网易云",
    "云村": "网易云",
    "哲理": "哲学",
    "思考": "哲学",
    "philosophy": "哲学",
    "段子": "抖机灵",
    "搞笑": "抖机灵",
    "幽默": "抖机灵",
}


def _parse_filename_category(stem: str) -> tuple[str | None, str]:
    """解析 `a_动画` -> `("a", "动画")`；自定义文件名 `我的语录` -> `(None, "我的语录")`."""
    cleaned = stem.strip()
    if "_" in cleaned:
        code, label = cleaned.split("_", 1)
        code_s = code.strip()
        label_s = label.strip()
        if 1 <= len(code_s) <= 3 and code_s.isascii() and code_s.isalnum() and label_s:
            return code_s.lower(), label_s
    return None, cleaned or "本地一言库"


def _parse_line(raw_line: str, category_name: str) -> HitokotoResult | None:
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    if "\t" in raw_line:
        parts = raw_line.rstrip("\r\n").split("\t")
        content = parts[0].strip()
        if not content:
            return None
        source = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "本地一言库"
        author = parts[2].strip() if len(parts) > 2 and parts[2].strip() else None
        item_id = parts[3].strip() if len(parts) > 3 and parts[3].strip() else None
        return HitokotoResult(
            content=content,
            source=source,
            author=author,
            category=category_name,
            item_id=item_id,
            latency_ms=0,
        )
    return HitokotoResult(
        content=stripped,
        source="本地一言库",
        author=None,
        category=category_name,
        item_id=None,
        latency_ms=0,
    )


class HitokotoCorpus:
    """进程内只读本地一言语料库（零外网依赖，O(1) 随机抽取与防连续重复）。"""

    def __init__(
        self,
        data_dir: Path | str | None = None,
        *,
        rng: random.Random | None = None,
    ) -> None:
        if data_dir is not None:
            resolved = Path(data_dir)
        else:
            env_val = os.environ.get(ENV_HITOKOTO_DATA_DIR, "").strip()
            resolved = Path(env_val) if env_val else DEFAULT_HITOKOTO_DIR

        self._data_dir = resolved
        self._rng = rng or random.Random()
        self._all: list[HitokotoResult] = []
        self._by_code: dict[str, list[HitokotoResult]] = {}
        self._by_name: dict[str, list[HitokotoResult]] = {}
        self._name_order: list[str] = []
        self._last_key: tuple[str, str | None] | None = None
        self._load()

    def _load(self) -> None:
        if not self._data_dir.is_dir():
            return
        for txt_path in sorted(self._data_dir.glob("*.txt")):
            if not txt_path.is_file():
                continue
            code, cat_name = _parse_filename_category(txt_path.stem)
            # 兼容用户自行放入带 UTF-8 BOM 的 Windows 文本文件
            text = txt_path.read_text(encoding="utf-8-sig", errors="replace")
            bucket: list[HitokotoResult] = []
            for raw_line in text.splitlines():
                entry = _parse_line(raw_line, cat_name)
                if entry is not None:
                    bucket.append(entry)
            if not bucket:
                continue
            self._all.extend(bucket)
            if cat_name not in self._by_name:
                self._by_name[cat_name] = []
                self._name_order.append(cat_name)
            self._by_name[cat_name].extend(bucket)
            if code is not None:
                self._by_code.setdefault(code, []).extend(bucket)

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    @property
    def total_count(self) -> int:
        return len(self._all)

    @property
    def categories(self) -> tuple[str, ...]:
        return tuple(self._name_order)

    def _resolve_pool(self, category_query: str | None) -> list[HitokotoResult]:
        if not category_query or not category_query.strip():
            return self._all
        token = category_query.strip()
        low = token.lower()

        if low in self._by_code:
            return self._by_code[low]
        if token in self._by_name:
            return self._by_name[token]

        mapped = _CATEGORY_ALIASES.get(token) or _CATEGORY_ALIASES.get(low)
        if mapped and mapped in self._by_name:
            return self._by_name[mapped]

        # 轻度容错：支持前缀或子串匹配（如“诗”命中“诗词”）
        for name in self._name_order:
            if low in name.lower():
                return self._by_name[name]
        return self._all

    def pick(self, category_query: str | None = None) -> HitokotoResult:
        """按可选分类随机抽取一条一言（保证多条语料时不会连续两次重复同一句）。"""
        if not self._all:
            return _FALLBACK_ENTRY

        pool = self._resolve_pool(category_query)
        if not pool:
            return _FALLBACK_ENTRY
        if len(pool) == 1:
            chosen = pool[0]
            self._last_key = (chosen.content, chosen.item_id)
            return chosen

        idx = self._rng.randrange(len(pool))
        chosen = pool[idx]
        if (chosen.content, chosen.item_id) == self._last_key:
            # 避开上一条，等权偏移到其他索引
            alt = (idx + 1 + self._rng.randrange(len(pool) - 1)) % len(pool)
            chosen = pool[alt]
        self._last_key = (chosen.content, chosen.item_id)
        return chosen
