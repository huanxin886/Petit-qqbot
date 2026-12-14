"""《星布谷地》米游社扫码与绑定流程轻量提示卡片构造器。"""

from __future__ import annotations

from hx_qqbot_sdk import CardSpec, info_card, warning_card


def build_missing_openid_card() -> CardSpec:
    return warning_card(
        "无法识别当前用户身份", eyebrow="星布谷地 · 米游社账号", badge="缺少身份"
    ).build()


def build_qr_busy_card() -> CardSpec:
    return (
        info_card("您已有进行中的扫码会话", eyebrow="星布谷地 · 扫码登录", badge="等待确认")
        .summary_quote("请直接扫描刚才生成的二维码，或稍候超时后重新发起。")
        .build()
    )


def build_qr_cap_card() -> CardSpec:
    return (
        warning_card("当前扫码人数较多，请稍后再试", eyebrow="星布谷地 · 扫码登录", badge="请稍候")
        .summary_quote("为保障米游社接口稳定，同时进行的扫码登录会话数已达上限。")
        .build()
    )


def build_qr_waiting_card() -> CardSpec:
    return (
        info_card("正在等待扫码确认", eyebrow="星布谷地 · 扫码登录", badge="进行中")
        .summary_quote("请勿重复发起，直接完成当前扫码即可。")
        .build()
    )


def build_bind_invalid_cookie_card() -> CardSpec:
    return (
        warning_card("Cookie 缺少必要登录字段", eyebrow="星布谷地 · 校验失败", badge="格式无效")
        .summary_quote(
            "未识别到有效令牌字段（需包含非空 stoken、ltoken_v2 或 cookie_token_v2），"
            "请检查是否复制完整，或直接使用 /米游社 扫码。"
        )
        .build()
    )


def build_bind_cancelled_card() -> CardSpec:
    return (
        info_card("账号状态已变更", eyebrow="星布谷地 · 米游社账号", badge="已取消")
        .summary_quote("校验期间检测到新的解绑或绑定操作，已中止本次保存避免覆盖最新状态。")
        .build()
    )
