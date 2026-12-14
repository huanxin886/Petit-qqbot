"""V8 统一异常脱敏、有界环形收集器与按权限分级排障处理器。"""

from __future__ import annotations

import contextlib
import logging
import traceback
from collections import Counter, deque
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ._redact import _truncate_chars, redact_error_text
from .card import CardButton, CardSpec, danger_card, warning_card
from .protocol import (
    ErrorReportResult,
    EventEnvelope,
    PermissionLevel,
    normalize_permission_level,
)

logger = logging.getLogger("hx_qqbot_sdk")

_UNSAFE_RETRY_KEYWORDS = (
    "绑定",
    "cookie",
    "token",
    "stoken",
    "ltoken",
    "secret",
    "password",
    "passwd",
    "key",
)

_ADMIN_DETAIL_MAX_CHARS = 260
_SUPER_ADMIN_DETAIL_MAX_CHARS = 900


def _flatten_line(text: str, *, max_len: int) -> str:
    flat = " ".join(part.strip() for part in text.splitlines() if part.strip())
    return _truncate_chars(flat, max_len)


def _sanitize_incident_id(incident_id: str | None) -> str | None:
    if not incident_id:
        return None
    cleaned = incident_id.strip()
    if not cleaned or len(cleaned) > 64:
        return None
    if any(ch in cleaned for ch in (" ", "\t", "\r", "\n", "`", '"', "'")):
        return None
    return cleaned


def _safe_retry_command(command: str) -> str | None:
    """仅当指令格式短小且不含敏感参数时允许生成一键重试按钮。"""
    cleaned = command.strip()
    if not cleaned or len(cleaned) > 40 or not cleaned.startswith("/"):
        return None
    if any(ch in cleaned for ch in ("\r", "\n", "\t", ";", "=", '"', "'", "`")):
        return None
    parts = cleaned.split()
    if len(parts) > 2:
        return None
    lower = cleaned.lower()
    if any(word in lower for word in _UNSAFE_RETRY_KEYWORDS):
        return None
    return " ".join(parts)


def _normalize_level_safe(level: PermissionLevel | str) -> PermissionLevel:
    try:
        return normalize_permission_level(level)
    except ValueError:
        return PermissionLevel.USER


def _format_exception_detail(exc: BaseException, *, stage: str = "") -> str:
    parts: list[str] = []
    if stage.strip():
        parts.append(f"阶段：{stage.strip()}")
    tb_lines = traceback.format_exception(type(exc), exc, exc.__traceback__, limit=4)
    tb_text = "".join(tb_lines).strip()
    if tb_text:
        parts.append(tb_text)
    return redact_error_text("\n".join(parts), max_len=1000)


@dataclass(frozen=True, slots=True)
class ErrorRecord:
    """本地脱敏错误记录（绝不保存原始凭据明文）。"""

    timestamp: str
    bot_id: str
    command: str
    error_code: str
    error_summary: str
    error_detail: str = ""
    stage: str = ""
    actor_openid: str = ""
    actor_level: str = PermissionLevel.USER.value
    incident_id: str | None = None


class ErrorCollector:
    """有界环形缓冲错误收集器（默认 256 条），写入即强制脱敏。"""

    def __init__(self, *, max_records: int = 256) -> None:
        self._max_records = max(1, int(max_records))
        self._records: deque[ErrorRecord] = deque(maxlen=self._max_records)

    @property
    def max_records(self) -> int:
        return self._max_records

    def __len__(self) -> int:
        return len(self._records)

    def record(
        self,
        *,
        command: str,
        error_code: str = "PLUGIN_ERROR",
        error_summary: str,
        error_detail: str = "",
        stage: str = "",
        bot_id: str = "",
        actor_openid: str = "",
        actor_level: PermissionLevel | str = PermissionLevel.USER,
        incident_id: str | None = None,
        timestamp: str | None = None,
    ) -> ErrorRecord:
        """脱敏并追加一条错误记录，超出上限时自动淘汰最旧记录。"""
        ts = timestamp or datetime.now(UTC).isoformat().replace("+00:00", "Z")
        norm_level = _normalize_level_safe(actor_level)
        entry = ErrorRecord(
            timestamp=ts,
            bot_id=str(bot_id),
            command=_flatten_line(redact_error_text(command, max_len=80), max_len=80),
            error_code=_flatten_line(
                redact_error_text(error_code or "PLUGIN_ERROR", max_len=64), max_len=64
            )
            or "PLUGIN_ERROR",
            error_summary=_flatten_line(redact_error_text(error_summary, max_len=240), max_len=240),
            error_detail=redact_error_text(error_detail, max_len=1000),
            stage=_flatten_line(redact_error_text(stage, max_len=80), max_len=80),
            actor_openid=str(actor_openid),
            actor_level=str(norm_level),
            incident_id=incident_id,
        )
        self._records.append(entry)
        return entry

    def recent(self, limit: int = 20) -> list[ErrorRecord]:
        """按最新优先返回最近 `limit` 条脱敏错误记录。"""
        if limit <= 0:
            return []
        return list(reversed(self._records))[: int(limit)]

    def counts_by_command(self) -> dict[str, int]:
        """按指令名聚合统计当前缓冲内的错误次数。"""
        return dict(Counter(item.command for item in self._records))

    def clear(self) -> None:
        self._records.clear()


class ErrorHandler:
    """封装本地收集器、宿主 `error.report` 上报与按权限分级卡片回退。"""

    def __init__(self, collector: ErrorCollector | None = None) -> None:
        self.collector = collector if collector is not None else ErrorCollector()

    def build_fallback_card(
        self,
        actor_level: PermissionLevel | str = PermissionLevel.USER,
        *,
        command: str,
        error_code: str,
        error_summary: str,
        error_detail: str = "",
        is_private: bool = False,
        host_result: ErrorReportResult | None = None,
        incident_id: str | None = None,
        consent_status: str | None = None,
        consent_allowed: bool | None = None,
        diagnostic_level: PermissionLevel | str | None = None,
    ) -> CardSpec:
        """仅依据宿主实时返回的授权档位（`diagnostic_level`）与私聊场景渲染降级卡片。"""
        # 安全红线：严禁依据旧事件信封中的 actor_level 决定管理员/超管诊断档位
        _ = actor_level
        eff_incident_id = (
            incident_id
            if incident_id is not None
            else (host_result.incident_id if host_result is not None else None)
        )
        eff_consent_status = (
            consent_status
            if consent_status is not None
            else (host_result.consent_status if host_result is not None else None)
        )
        eff_consent_allowed = (
            consent_allowed
            if consent_allowed is not None
            else (host_result.consent_allowed if host_result is not None else False)
        )
        raw_diag_level = (
            diagnostic_level
            if diagnostic_level is not None
            else (host_result.diagnostic_level if host_result is not None else PermissionLevel.USER)
        )
        diag_level = _normalize_level_safe(raw_diag_level)
        retry_cmd = _safe_retry_command(command)
        clean_id = _sanitize_incident_id(eff_incident_id)

        # 仅当宿主明确返回 reported、diagnostic_level>=admin 且为私聊时才渲染诊断卡；
        # 其余场景（宿主不可达 / pending / 公开群聊或频道）一律降级普通用户安全卡（零详情）
        if not (eff_consent_status == "reported" and diag_level.is_admin() and is_private):
            if clean_id is not None and eff_consent_allowed:
                builder = warning_card(
                    "出了点小问题",
                    eyebrow="系统提示",
                    badge="暂不可用",
                ).summary_quote(
                    "处理当前请求时遇到了一点小问题。是否同意将脱敏后的异常摘要上报管理员排查？"
                )
                row: list[CardButton] = [
                    CardButton.callback("err_consent", "同意上报", f"host:err:consent:{clean_id}")
                    .primary()
                    .with_plain_hint(f"/上报 同意 {clean_id}"),
                    CardButton.callback("err_decline", "暂不上报", f"host:err:decline:{clean_id}")
                    .outline()
                    .with_plain_hint(f"/上报 拒绝 {clean_id}"),
                ]
                if retry_cmd is not None:
                    row.append(
                        CardButton.command("err_retry", "重试指令", retry_cmd)
                        .with_enter(True)
                        .secondary()
                    )
                builder.action_row(row)
                return builder.footnote(
                    f"可发送 /上报 同意 {clean_id} 或 /上报 拒绝 {clean_id}"
                ).build()

            builder = warning_card(
                "出了点小问题",
                eyebrow="系统提示",
                badge="暂不可用",
            ).summary_quote("处理当前请求时遇到了一点小问题，请稍后重试或联系管理员查看。")
            if clean_id is not None:
                builder.code_field("工单编号", clean_id)
            if retry_cmd is not None:
                retry_btn = (
                    CardButton.command("err_retry", "重试指令", retry_cmd)
                    .with_enter(True)
                    .primary()
                )
                builder.action_row([retry_btn])
            return builder.footnote("详细信息仅对管理员可见 · 感谢理解").build()

        is_super = diag_level == PermissionLevel.SUPER_ADMIN
        safe_cmd = _flatten_line(redact_error_text(command, max_len=64), max_len=64) or "未知指令"
        safe_code = (
            _flatten_line(redact_error_text(error_code or "PLUGIN_ERROR", max_len=64), max_len=64)
            or "PLUGIN_ERROR"
        )
        summary_cap = 240 if is_super else 180
        redacted_summary = redact_error_text(error_summary, max_len=summary_cap)
        safe_summary = (
            _flatten_line(redacted_summary, max_len=summary_cap)
            or "插件执行过程中发生未预期异常"
        )
        detail_cap = _SUPER_ADMIN_DETAIL_MAX_CHARS if is_super else _ADMIN_DETAIL_MAX_CHARS
        safe_detail = redact_error_text(error_detail, max_len=detail_cap) if error_detail else ""

        builder = (
            danger_card(
                "指令执行异常",
                eyebrow="超管排障诊断" if is_super else "管理员排障诊断",
                badge="详细诊断" if is_super else "执行异常",
            )
            .code_field("触发指令", safe_cmd)
            .code_field("错误码", safe_code)
            .field("异常摘要", safe_summary)
        )
        if safe_detail:
            builder.body(safe_detail)
        if retry_cmd is not None:
            builder.action_row(
                [CardButton.command("err_retry", "重试指令", retry_cmd).with_enter(True).primary()]
            )
        footnote = (
            "已自动脱敏敏感凭据 · 超级管理员完整诊断视图"
            if is_super
            else "已自动脱敏敏感凭据 · 如需更长诊断片段请联系超级管理员"
        )
        return builder.footnote(footnote).build()

    async def handle_exception(
        self,
        client: Any,
        envelope: EventEnvelope,
        *,
        command: str,
        exc: BaseException,
        error_code: str | None = None,
        stage: str = "",
        send_card: bool = True,
    ) -> ErrorReportResult | None:
        """收集脱敏错误记录，优先上报宿主 `error.report`，不可用时静默回退分级卡片。"""
        resolved_code = (error_code or f"PLUGIN_{type(exc).__name__.upper()}").strip()[:64]
        raw_msg = str(exc).strip()
        raw_summary = f"{type(exc).__name__}: {raw_msg}" if raw_msg else type(exc).__name__
        safe_summary = _flatten_line(redact_error_text(raw_summary, max_len=240), max_len=240)
        safe_detail = _format_exception_detail(exc, stage=stage)
        level = envelope.effective_actor_level()

        self.collector.record(
            command=command,
            error_code=resolved_code,
            error_summary=safe_summary,
            error_detail=safe_detail,
            stage=stage,
            bot_id=envelope.bot_id,
            actor_openid=envelope.actor_openid or "",
            actor_level=level,
        )

        report_result: ErrorReportResult | None = None
        report_fn = getattr(client, "report_error", None)
        if callable(report_fn):
            try:
                raw_res = await report_fn(
                    envelope,
                    command=command,
                    error_code=resolved_code,
                    error_summary=safe_summary,
                    error_detail=safe_detail,
                    send_card=send_card,
                )
                if isinstance(raw_res, ErrorReportResult):
                    report_result = raw_res
                elif isinstance(raw_res, dict):
                    report_result = ErrorReportResult.from_dict(raw_res)
            except Exception as report_exc:
                logger.warning(
                    "调用宿主 error.report 失败，回退本地分级卡片: %s",
                    type(report_exc).__name__,
                )

        if report_result is not None and (not send_card or report_result.card_sent):
            return report_result

        if send_card:
            reply_fn = getattr(client, "reply_card", None)
            if callable(reply_fn) and envelope.source_target is not None:
                is_private = envelope.source_target.kind in ("c2c", "direct_message")
                card = self.build_fallback_card(
                    command=command,
                    error_code=resolved_code,
                    error_summary=safe_summary,
                    error_detail=safe_detail,
                    is_private=is_private,
                    host_result=report_result,
                )
                with contextlib.suppress(Exception):
                    await reply_fn(envelope, card)
        return report_result
