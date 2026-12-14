"""质量护栏驱动的高效 PNG 压缩器（纯 Pillow 实现，零外部二进制依赖）。

策略（确保画质肉眼无损的同时最大化压缩体积）：
1. 去除冗余 Alpha 通道：不透明 `RGBA`/`LA` 无损降为 `RGB`/`L`。
2. 剥离冗余元数据块（`tEXt`/`iCCP`/`eXIf` 等）并以 `optimize=True, compress_level=9` 重编码。
3. 精确色数 `<= 256` 的图像直接无损转为索引色 `P` 模式 PNG（二维码/图标体积骤降且 100% 无损）。
4. 丰富色彩大图在 `allow_quantize=True` 下尝试 256 色自适应调色板（对比无抖动与误差扩散），
   通过 `ImageChops.difference` + `ImageStat.rms` 计算精确 PSNR，仅在 `PSNR >= min_psnr_db`
   （默认 `38.0 dB`，视觉无损门槛）且体积显著缩小时才采用；否则回退 100% 无损真彩 PNG。
5. 严格不膨胀保证：若压缩结果不小于原始字节，原样返回输入；非 PNG 或缺失 Pillow 安全透传。
"""

from __future__ import annotations

import io
import math
from typing import Any

try:
    from PIL import Image, ImageChops, ImageStat

    _HAS_PILLOW = True
except ImportError:  # pragma: no cover
    _HAS_PILLOW = False

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_MAX_PIXELS_SIDE = 4096
_DEFAULT_MIN_PSNR_DB = 38.0


def _compute_psnr_db(orig: Any, cand: Any) -> float:
    """计算两张同尺寸同模式图像之间的精确峰值信噪比（dB）。"""
    diff = ImageChops.difference(orig, cand)
    rms_list = ImageStat.Stat(diff).rms
    if not rms_list:
        return 99.0
    mse = sum(r * r for r in rms_list) / len(rms_list)
    if mse <= 1e-9:
        return 99.0
    return 10.0 * math.log10((255.0 * 255.0) / mse)


def _encode_png(im: Any) -> bytes:
    buf = io.BytesIO()
    im.save(buf, format="PNG", optimize=True, compress_level=9)
    return buf.getvalue()


def _is_fully_opaque(im: Any) -> bool:
    if im.mode not in ("RGBA", "LA"):
        return True
    alpha = im.getchannel("A")
    lo, _hi = alpha.getextrema()
    return lo == 255


def optimize_png_bytes(
    data: bytes,
    *,
    min_psnr_db: float = _DEFAULT_MIN_PSNR_DB,
    allow_quantize: bool = True,
    min_savings_ratio: float = 0.15,
) -> bytes:
    """对 PNG 字节流执行质量护栏驱动的高效压缩，在视觉无损前提下尽量缩小体积。

    - 若运行环境未安装 Pillow、输入非 PNG 或压缩未能减小体积，均安全原样返回 `data`。
    - 已是 `P` 索引色的 PNG 不重复量化，仅尝试无损重压，避免二次量化导致画质劣化。
    """
    if not _HAS_PILLOW or not data or not data.startswith(_PNG_MAGIC):
        return data

    try:
        with Image.open(io.BytesIO(data)) as raw_im:
            w, h = raw_im.size
            if w <= 0 or h <= 0 or w > _MAX_PIXELS_SIDE or h > _MAX_PIXELS_SIDE:
                return data
            # 保留 APNG 多帧动图与 16 位高精度灰度/浮点图，不做有损帧剥离或位深降级
            if getattr(raw_im, "is_animated", False) or getattr(raw_im, "n_frames", 1) > 1:
                return data
            if raw_im.mode.startswith("I") or raw_im.mode == "F":
                return data
            raw_im.load()
            im = raw_im.copy()
    except Exception:
        return data

    best = data

    # 已索引图仅做无损优化重编码，杜绝二次量化
    if im.mode == "P":
        cand = _encode_png(im)
        return cand if len(cand) < len(best) else best

    # 1. 不透明 RGBA/LA 无损剥离 Alpha 通道
    if im.mode == "RGBA" and _is_fully_opaque(im):
        im = im.convert("RGB")
    elif im.mode == "LA" and _is_fully_opaque(im):
        im = im.convert("L")
    elif im.mode not in ("RGB", "RGBA", "L", "1"):
        im = im.convert("RGBA" if "A" in im.getbands() else "RGB")

    # 2. 先产出 100% 无损优化基线（剥离冗余元数据 + level 9）
    lossless = _encode_png(im)
    if len(lossless) < len(best):
        best = lossless

    # 3. 精确色数 <= 256 的 RGB 图可直接 100% 无损转为索引色 P 模式
    if im.mode == "RGB":
        exact = im.getcolors(maxcolors=256)
        if exact is not None:
            pal_exact = im.convert("P", palette=Image.Palette.ADAPTIVE, colors=max(2, len(exact)))
            cand_exact = _encode_png(pal_exact)
            if len(cand_exact) < len(best):
                return cand_exact
            return best

    if not allow_quantize or im.mode not in ("RGB", "RGBA"):
        return best

    # 4. 质量护栏自适应 256 色量化（仅在 PSNR >= min_psnr_db 且显著省体积时采用）
    quant_candidates: list[Any] = []
    if im.mode == "RGB":
        quant_candidates.append(
            im.quantize(colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        )
        quant_candidates.append(
            im.quantize(
                colors=256,
                method=Image.Quantize.MEDIANCUT,
                dither=Image.Dither.FLOYDSTEINBERG,
            )
        )
    else:
        quant_candidates.append(
            im.quantize(colors=256, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
        )

    threshold_bytes = int(len(best) * (1.0 - max(0.0, min_savings_ratio)))
    chosen = best
    for q_im in quant_candidates:
        try:
            psnr = _compute_psnr_db(im, q_im.convert(im.mode))
        except Exception:
            continue
        if psnr < min_psnr_db:
            continue
        q_bytes = _encode_png(q_im)
        if len(q_bytes) < len(chosen) and len(q_bytes) <= threshold_bytes:
            chosen = q_bytes

    return chosen
