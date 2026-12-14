"""质量护栏 PNG 压缩器与 `HostClient.upload_media_bytes` 自动压缩单测。"""

from __future__ import annotations

import io
import math

import httpx
import pytest

from hx_qqbot_sdk import FileType, HostClient, PluginEnvConfig, optimize_png_bytes

PIL_Image = pytest.importorskip("PIL.Image")
PIL_ImageChops = pytest.importorskip("PIL.ImageChops")
PIL_ImageDraw = pytest.importorskip("PIL.ImageDraw")
PIL_ImageStat = pytest.importorskip("PIL.ImageStat")


def _make_sample_card_png(*, mode: str = "RGBA", compress_level: int = 1) -> bytes:
    im = PIL_Image.new(
        mode, (480, 320), (248, 242, 224, 255) if mode == "RGBA" else (248, 242, 224)
    )
    d = PIL_ImageDraw.Draw(im)
    for y in range(0, 320, 4):
        shade = 242 - (y * 12) // 320
        d.rectangle((0, y, 480, y + 3), fill=(248, shade, 212))
    d.rounded_rectangle(
        (24, 24, 456, 296), radius=24, fill=(253, 250, 241), outline=(220, 195, 146), width=3
    )
    d.ellipse((48, 56, 132, 140), fill=(228, 168, 52))
    d.rounded_rectangle((156, 68, 420, 100), radius=12, fill=(92, 68, 46))
    d.rounded_rectangle((156, 120, 360, 144), radius=10, fill=(76, 176, 146))
    buf = io.BytesIO()
    im.save(buf, format="PNG", compress_level=compress_level)
    return buf.getvalue()


def test_optimize_png_strips_opaque_alpha_and_preserves_high_psnr() -> None:
    raw = _make_sample_card_png(mode="RGBA", compress_level=1)
    opt = optimize_png_bytes(raw)
    assert opt.startswith(b"\x89PNG\r\n\x1a\n")
    assert len(opt) < len(raw)

    orig_im = PIL_Image.open(io.BytesIO(raw)).convert("RGB")
    opt_im = PIL_Image.open(io.BytesIO(opt))
    assert opt_im.size == orig_im.size
    assert opt_im.mode in ("RGB", "P")

    diff = PIL_ImageChops.difference(orig_im, opt_im.convert("RGB"))
    rms = PIL_ImageStat.Stat(diff).rms
    mse = sum(r * r for r in rms) / len(rms)
    psnr = 99.0 if mse <= 1e-9 else 10.0 * math.log10((255.0 * 255.0) / mse)
    assert psnr >= 38.0


def test_optimize_png_passthrough_non_png_and_never_inflates() -> None:
    non_png = b"not-a-png-payload"
    assert optimize_png_bytes(non_png) == non_png

    # 极小已压缩 1x1 索引图不可膨胀
    tiny = PIL_Image.new("P", (2, 2), 0)
    buf = io.BytesIO()
    tiny.save(buf, format="PNG", optimize=True, compress_level=9)
    raw_tiny = buf.getvalue()
    assert len(optimize_png_bytes(raw_tiny)) <= len(raw_tiny)

    # 16 位高精度灰度 PNG 与 APNG 动图必须原样保留（不降位深、不丢帧）
    im16 = PIL_Image.new("I;16", (32, 32), 40000)
    b16 = io.BytesIO()
    im16.save(b16, format="PNG")
    raw16 = b16.getvalue()
    assert optimize_png_bytes(raw16) == raw16

    f1 = PIL_Image.new("RGBA", (16, 16), (255, 0, 0, 255))
    f2 = PIL_Image.new("RGBA", (16, 16), (0, 255, 0, 255))
    b_apng = io.BytesIO()
    f1.save(b_apng, format="PNG", save_all=True, append_images=[f2], duration=100)
    raw_apng = b_apng.getvalue()
    assert optimize_png_bytes(raw_apng) == raw_apng


@pytest.mark.asyncio
async def test_upload_media_bytes_auto_optimizes_png_and_respects_opt_out() -> None:
    uploaded_payloads: list[bytes] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        uploaded_payloads.append(req.content)
        return httpx.Response(
            200,
            json={
                "media_id": f"med_{len(uploaded_payloads)}",
                "size_bytes": len(req.content),
                "sha256": "deadbeef",
            },
        )

    env = PluginEnvConfig(
        plugin_id="petit-planet",
        plugin_token="tok_test",
        rpc_ws_url="ws://127.0.0.1:1/internal/rpc",
        media_http_url="http://127.0.0.1:1/internal/media",
        data_dir=".",
        tmp_dir=".",
    )
    import asyncio

    http_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    client = HostClient(env, asyncio.Queue(), {}, http_client)

    raw = _make_sample_card_png(mode="RGBA", compress_level=1)
    try:
        await client.upload_media_bytes(FileType.IMAGE, "card.png", "image/png", raw)
        await client.upload_media_bytes(
            FileType.IMAGE, "raw.png", "image/png", raw, optimize_png=False
        )
    finally:
        await http_client.aclose()

    assert len(uploaded_payloads) == 2
    assert len(uploaded_payloads[0]) < len(raw)
    assert uploaded_payloads[1] == raw
