"""《星布谷地》米游社账号管理处理器：扫码登录状态机、私聊加密绑定、状态、解绑与签到。"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass

import httpx
from hx_qqbot_sdk import (
    CardSpec,
    DispatchOutcome,
    ErrorHandler,
    ErrorReportResult,
    EventDispatchParams,
    EventEnvelope,
    FileType,
    HostClient,
    MediaUploadError,
    RpcError,
    redact_error_text,
)

from . import account_cards as ac
from . import store_helpers as sh
from .card_painter import render_qr_card_png
from .crypto_box import (
    CookieCryptoBox,
    extract_cookie_uid,
    format_cookie_map,
    parse_cookie_map,
)
from .mys_client import MysClient
from .mys_models import MysApiError
from .mys_public import has_valid_auth_token
from .store_helpers import delete_user_cookie, handle_mys_command_error, load_user_cookie

logger = logging.getLogger("petit_planet")

_MAX_QR_POLL_ERRORS = 5
_QR_SINGLE_POLL_TIMEOUT = 15.0


@dataclass(slots=True)
class _QrSessionRecord:
    """在途扫码会话占位与会话锁托管对象（区分失效标记与释放状态，防迟到令牌泄漏）。"""

    session_key: str
    qr_token: str
    client: HostClient
    lease_token: str | None = None
    task: asyncio.Task[None] | None = None
    invalidated: bool = False
    released: bool = False


class MysAccountHandler:
    """封装 `/米游社` 全部子命令与后台扫码轮询协程（按账号加锁、提交令牌与代际防竞态）。"""

    def __init__(
        self,
        mys: MysClient,
        get_box: Callable[[HostClient], CookieCryptoBox],
        *,
        error_handler: ErrorHandler | None = None,
        qr_poll_interval: float = 3.0,
        qr_timeout_seconds: float = 150.0,
        max_concurrent_qr: int = 32,
    ) -> None:
        self._mys = mys
        self._get_box = get_box
        self._error_handler = error_handler if error_handler is not None else ErrorHandler()
        self._qr_poll_interval = float(qr_poll_interval)
        self._qr_timeout_seconds = float(qr_timeout_seconds)
        self._max_concurrent_qr = max(1, int(max_concurrent_qr))
        self._active_qr_sessions: dict[tuple[str, str], _QrSessionRecord] = {}
        self._active_qr_token: dict[tuple[str, str], str] = {}
        self._account_gen: dict[tuple[str, str], int] = {}
        self._account_locks: dict[tuple[str, str], asyncio.Lock] = {}

    @staticmethod
    def _qr_session_key(bot_id: str, openid: str) -> str:
        """构造符合宿主三段式 `<bot_id>:<scope>:<actor>` 校验契约的扫码会话锁键。"""
        return f"{bot_id}:petit_qr:{openid}"

    def _account_lock(self, acct_key: tuple[str, str]) -> asyncio.Lock:
        lock = self._account_locks.get(acct_key)
        if lock is None:
            lock = asyncio.Lock()
            self._account_locks[acct_key] = lock
        return lock

    def _prune_finished_qr_sessions(self) -> None:
        done_keys = [
            key
            for key, rec in self._active_qr_sessions.items()
            if rec.task is not None and rec.task.done()
        ]
        for key in done_keys:
            rec = self._active_qr_sessions.pop(key, None)
            if rec is not None and self._active_qr_token.get(key) == rec.qr_token:
                self._active_qr_token.pop(key, None)

    async def _release_qr_lease(self, rec: _QrSessionRecord) -> None:
        """幂等释放宿主扫码会话锁；令牌尚未返回时仅标记 invalidated，绝不提前置 released。"""
        if rec.lease_token is None:
            rec.invalidated = True
            return
        if rec.released:
            return
        rec.released = True
        with contextlib.suppress(RpcError, Exception):
            await rec.client.release_session(rec.session_key, lease_token=rec.lease_token)

    def _is_qr_current(self, acct_key: tuple[str, str], start_gen: int, qr_token: str) -> bool:
        return (
            self._account_gen.get(acct_key, 0) == start_gen
            and self._active_qr_token.get(acct_key) == qr_token
        )

    def _clear_qr_record(self, acct_key: tuple[str, str], rec: _QrSessionRecord) -> None:
        if self._active_qr_sessions.get(acct_key) is rec:
            self._active_qr_sessions.pop(acct_key, None)
        if self._active_qr_token.get(acct_key) == rec.qr_token:
            self._active_qr_token.pop(acct_key, None)

    def _invalidate_active_qr(self, acct_key: tuple[str, str]) -> _QrSessionRecord | None:
        """递增代际、清空提交令牌并标记/取消在途扫码会话，返回被取消记录供调用方立即释锁。"""
        next_gen = self._account_gen.get(acct_key, 0) + 1
        self._account_gen[acct_key] = next_gen
        self._active_qr_token.pop(acct_key, None)
        rec = self._active_qr_sessions.pop(acct_key, None)
        if rec is not None:
            rec.invalidated = True
            if rec.task is not None and not rec.task.done():
                rec.task.cancel()
        return rec

    async def _build_menu_card(
        self, client: HostClient, envelope: EventEnvelope, openid: str
    ) -> CardSpec:
        is_c2c = envelope.source_target is not None and envelope.source_target.kind == "c2c"
        cookie: str | None = None
        meta: dict[str, object] = {}
        status_error = False
        try:
            cookie, meta = await load_user_cookie(client, self._get_box(client), openid)
        except Exception as exc:
            status_error = True
            logger.warning("读取用户米游社绑定状态异常: %s", type(exc).__name__)
        return sh.build_mys_menu_card(
            is_c2c=is_c2c,
            is_bound=bool(cookie),
            is_corrupted=bool(meta.get("corrupted")),
            status_error=status_error,
            meta=meta,
        )

    async def handle(self, client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        # 群聊内完全静默忽略 `/米游社`（含别名及全部子命令），禁止群内登录且不发送任何回复
        if (
            params.envelope.source_target is not None
            and params.envelope.source_target.kind == "group"
        ):
            return DispatchOutcome.ignored()

        openid = params.envelope.actor_openid or ""
        if not openid:
            await client.reply_card(params.envelope, ac.build_missing_openid_card())
            return DispatchOutcome.handled()

        raw = (params.command_args or "").strip()
        parts = raw.split(maxsplit=1) if raw else []
        sub = parts[0] if parts else ""
        rest = parts[1].strip() if len(parts) > 1 else ""

        if sub == "扫码":
            await self._handle_qr(client, params.envelope, openid)
        elif sub == "绑定":
            await self._handle_bind(client, params.envelope, openid, rest)
        elif sub == "状态":
            await self._handle_status(client, params.envelope, openid)
        elif sub == "解绑":
            acct_key = (params.envelope.bot_id, openid)
            async with self._account_lock(acct_key):
                cancelled = self._invalidate_active_qr(acct_key)
                if cancelled is not None:
                    await self._release_qr_lease(cancelled)
                deleted = await delete_user_cookie(client, openid)
            await client.reply_card(params.envelope, sh.build_unbind_card(deleted))
        elif sub == "签到":
            await self._handle_signin(client, params.envelope, openid)
        else:
            card = await self._build_menu_card(client, params.envelope, openid)
            await client.reply_card(params.envelope, card)
        return DispatchOutcome.handled()

    async def _deliver_qr_card(
        self, client: HostClient, envelope: EventEnvelope, card: CardSpec
    ) -> None:
        """优先复用 5 分钟被动回复窗口（自动递增 msg_seq，零耗主动配额），失败回退主动推送。"""
        try:
            await client.reply_card(envelope, card)
            return
        except (RpcError, Exception) as exc:
            logger.warning("扫码结果被动回复失败，回退主动推送: %s", type(exc).__name__)
        if envelope.source_target is not None:
            with contextlib.suppress(RpcError, Exception):
                await client.send_proactive_card(
                    envelope.bot_id,
                    envelope.source_target,
                    card,
                    enqueue_on_quota_exceeded=True,
                )

    async def _report_qr_bg_failure(
        self,
        client: HostClient,
        envelope: EventEnvelope,
        exc: Exception,
        *,
        retcode: int | None,
        stage: str = "qr_exchange_or_save",
    ) -> None:
        """后台扫码异常：优先上报宿主 `error.report`，未发卡或失败时按权限回退卡片。"""
        code = f"MYS_{retcode}" if retcode is not None else f"QR_{type(exc).__name__}"
        summary = redact_error_text(
            f"扫码登录后台处理失败（{stage}）：{type(exc).__name__}", max_len=200
        )
        detail = redact_error_text(
            f"阶段：{stage}\n类型：{type(exc).__name__}\n"
            f"retcode={retcode if retcode is not None else '-'}\n信息：{exc}",
            max_len=900,
        )
        self._error_handler.collector.record(
            command="/米游社",
            error_code=code,
            error_summary=summary,
            error_detail=detail,
            stage=stage,
            bot_id=envelope.bot_id,
            actor_openid=envelope.actor_openid or "",
            actor_level=envelope.effective_actor_level(),
        )
        report_result: ErrorReportResult | None = None
        report_fn = getattr(client, "report_error", None)
        if callable(report_fn):
            try:
                raw_res = await report_fn(
                    envelope,
                    command="/米游社",
                    error_code=code,
                    error_summary=summary,
                    error_detail=detail,
                    send_card=True,
                )
                if isinstance(raw_res, ErrorReportResult):
                    report_result = raw_res
                elif isinstance(raw_res, dict):
                    report_result = ErrorReportResult.from_dict(raw_res)
                if report_result is not None and report_result.card_sent:
                    return
            except Exception as report_exc:
                logger.warning("扫码异常上报宿主失败，回退本地卡片: %s", type(report_exc).__name__)
        is_private = sh.is_private_envelope(envelope)
        fallback_card = self._error_handler.build_fallback_card(
            command="/米游社",
            error_code=code,
            error_summary=summary,
            error_detail=detail,
            is_private=is_private,
            host_result=report_result,
        )
        await self._deliver_qr_card(client, envelope, fallback_card)

    async def _poll_qr_background(
        self,
        client: HostClient,
        envelope: EventEnvelope,
        openid: str,
        ticket: str,
        device_id: str,
        rec: _QrSessionRecord,
        *,
        acct_key: tuple[str, str],
        start_gen: int = 0,
    ) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._qr_timeout_seconds
        consecutive_errors = 0
        try:
            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                await asyncio.sleep(min(self._qr_poll_interval, remaining))
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                if not self._is_qr_current(acct_key, start_gen, rec.qr_token):
                    return
                try:
                    polled = await asyncio.wait_for(
                        self._mys.query_qr_login(ticket, device_id),
                        timeout=min(_QR_SINGLE_POLL_TIMEOUT, remaining),
                    )
                except TimeoutError as exc:
                    if loop.time() >= deadline:
                        break
                    consecutive_errors += 1
                    if consecutive_errors >= _MAX_QR_POLL_ERRORS:
                        await self._report_qr_bg_failure(
                            client, envelope, exc, retcode=None, stage="qr_poll"
                        )
                        return
                    continue
                except Exception as exc:
                    consecutive_errors += 1
                    if consecutive_errors >= _MAX_QR_POLL_ERRORS:
                        retcode = exc.retcode if isinstance(exc, MysApiError) else None
                        await self._report_qr_bg_failure(
                            client, envelope, exc, retcode=retcode, stage="qr_poll"
                        )
                        return
                    continue
                consecutive_errors = 0
                if loop.time() >= deadline:
                    break

                if polled.status == "Expired":
                    await self._deliver_qr_card(client, envelope, sh.build_qr_expired_card())
                    return
                if polled.status != "Confirmed":
                    continue

                try:
                    if polled.cookie:
                        creds = await self._mys.build_credentials_from_cookie(
                            polled.cookie, uid=polled.aid or ""
                        )
                    elif polled.stoken and polled.mid and polled.aid:
                        creds = await self._mys.exchange_stoken(
                            polled.stoken, polled.mid, polled.aid, device_id=device_id
                        )
                    else:
                        logger.warning("扫码确认但未返回有效 Cookie 或换票字段，已中止保存")
                        missing_exc = MysApiError(-1, "扫码确认但未返回有效凭据字段")
                        await self._report_qr_bg_failure(
                            client,
                            envelope,
                            missing_exc,
                            retcode=None,
                            stage="qr_missing_credentials",
                        )
                        return

                    if loop.time() >= deadline:
                        await self._deliver_qr_card(client, envelope, sh.build_qr_expired_card())
                        return

                    async with self._account_lock(acct_key):
                        if not self._is_qr_current(acct_key, start_gen, rec.qr_token):
                            return
                        if loop.time() >= deadline:
                            await self._deliver_qr_card(
                                client, envelope, sh.build_qr_expired_card()
                            )
                            return
                        role = creds.role
                        await sh.save_user_cookie(
                            client,
                            self._get_box(client),
                            openid,
                            creds.cookie,
                            uid=creds.uid,
                            role_id=role.role_id if role else "",
                            region=role.region if role else "",
                            nickname=role.nickname if role else "",
                        )
                except Exception as exc:
                    # 绝不向外抛出含凭据的异常堆栈；优先上报宿主按权限分发，失败按权限回退
                    retcode = exc.retcode if isinstance(exc, MysApiError) else None
                    logger.warning(
                        "扫码换票或保存凭据失败: %s retcode=%s",
                        type(exc).__name__,
                        retcode if retcode is not None else "-",
                    )
                    await self._report_qr_bg_failure(client, envelope, exc, retcode=retcode)
                    return

                await self._deliver_qr_card(
                    client,
                    envelope,
                    sh.build_qr_success_card(creds.uid, role.nickname if role else ""),
                )
                return

            await self._deliver_qr_card(client, envelope, sh.build_qr_expired_card())
        finally:
            self._clear_qr_record(acct_key, rec)
            await self._release_qr_lease(rec)

    async def _handle_qr(self, client: HostClient, envelope: EventEnvelope, openid: str) -> None:
        if envelope.source_target is None:
            await client.reply_card(envelope, ac.build_missing_openid_card())
            return
        is_c2c = envelope.source_target.kind == "c2c"

        acct_key = (envelope.bot_id, openid)
        self._prune_finished_qr_sessions()
        if acct_key in self._active_qr_sessions:
            await client.reply_card(envelope, ac.build_qr_busy_card())
            return

        if len(self._active_qr_sessions) >= self._max_concurrent_qr:
            await client.reply_card(envelope, ac.build_qr_cap_card())
            return

        # 首次 await 前同步登记占位、捕获代际并生成唯一提交令牌，彻底防并发双建单与绕过上限
        start_gen = self._account_gen.get(acct_key, 0)
        qr_token = uuid.uuid4().hex
        session_key = self._qr_session_key(envelope.bot_id, openid)
        rec = _QrSessionRecord(session_key=session_key, qr_token=qr_token, client=client)
        self._active_qr_sessions[acct_key] = rec
        self._active_qr_token[acct_key] = qr_token

        task_started = False
        try:
            with contextlib.suppress(RpcError, Exception):
                acq = await client.acquire_session(
                    session_key, max(30, int(self._qr_timeout_seconds) + 15)
                )
                if not acq.acquired:
                    await client.reply_card(envelope, ac.build_qr_waiting_card())
                    return
                rec.lease_token = acq.lease_token

            if rec.invalidated or not self._is_qr_current(acct_key, start_gen, qr_token):
                await self._release_qr_lease(rec)
                return

            qr_sess = await self._mys.create_qr_login()
            if rec.invalidated or not self._is_qr_current(acct_key, start_gen, qr_token):
                await self._release_qr_lease(rec)
                return

            secs = int(self._qr_timeout_seconds)
            png = render_qr_card_png(qr_sess.url, expires_secs=secs)
            sent_png = False
            if png:
                try:
                    reg = await client.upload_media_bytes(
                        FileType.IMAGE, "mys-qr-login.png", "image/png", png
                    )
                    qr_caption = (
                        f"请使用米游社 App 扫码登录（约 {secs} 秒内有效，请勿转发他人）。"
                        if is_c2c
                        else (
                            f"请发起者本人使用米游社 App 扫码登录"
                            f"（约 {secs} 秒内有效，请勿让群内他人代扫）。"
                        )
                    )
                    await client.reply_media(
                        envelope,
                        reg.media_id,
                        caption=qr_caption,
                    )
                    sent_png = True
                except (RpcError, MediaUploadError, httpx.HTTPError):
                    sent_png = False

            if not sent_png:
                await client.reply_card(envelope, sh.build_qr_text_guide_card(qr_sess.url, secs))

            if rec.invalidated or not self._is_qr_current(acct_key, start_gen, qr_token):
                await self._release_qr_lease(rec)
                return

            task = asyncio.create_task(
                self._poll_qr_background(
                    client,
                    envelope,
                    openid,
                    qr_sess.ticket,
                    qr_sess.device_id,
                    rec,
                    acct_key=acct_key,
                    start_gen=start_gen,
                )
            )
            rec.task = task

            def _on_qr_done(_done: asyncio.Task[None], r: _QrSessionRecord = rec) -> None:
                # 兜底处理“create_task 后尚未进入 try/finally 即被 cancel()”场景的会话锁释放
                self._clear_qr_record(acct_key, r)
                if not r.released and r.lease_token is not None:
                    with contextlib.suppress(RuntimeError):
                        asyncio.get_running_loop().create_task(self._release_qr_lease(r))

            task.add_done_callback(_on_qr_done)
            task_started = True
        except Exception as exc:
            retcode = exc.retcode if isinstance(exc, MysApiError) else None
            code = f"MYS_{retcode}" if retcode is not None else f"QR_{type(exc).__name__}"
            await self._error_handler.handle_exception(
                client,
                envelope,
                command="/米游社 扫码",
                exc=exc,
                error_code=code,
                stage="qr_create",
                send_card=True,
            )
        finally:
            if not task_started:
                self._clear_qr_record(acct_key, rec)
                if rec.lease_token is not None and not rec.released:
                    await self._release_qr_lease(rec)

    async def _handle_bind(
        self, client: HostClient, envelope: EventEnvelope, openid: str, raw_cookie: str
    ) -> None:
        # 入口最前端捕获账号代际，杜绝异步校验期间解绑后仍将旧 Cookie 写回 KV
        acct_key = (envelope.bot_id, openid)
        start_gen = self._account_gen.get(acct_key, 0)
        # 安全红线：禁止群聊/频道发 Cookie，立即警告提醒撤回且绝不存储与回显
        if envelope.source_target is None or envelope.source_target.kind != "c2c":
            await client.reply_card(envelope, sh.build_bind_blocked_card())
            return

        if not raw_cookie.strip():
            await client.reply_card(envelope, sh.build_bind_usage_card())
            return

        cmap = parse_cookie_map(raw_cookie)
        normalized_cookie = format_cookie_map(cmap)
        if not has_valid_auth_token(normalized_cookie):
            await client.reply_card(envelope, ac.build_bind_invalid_cookie_card())
            return

        uid = extract_cookie_uid(normalized_cookie) or ""
        role_id, region, nickname = "", "", ""
        is_admin = envelope.effective_actor_level().is_admin()
        is_private = sh.is_private_envelope(envelope)
        try:
            roles = await self._mys.get_user_game_roles(normalized_cookie)
            if roles:
                role_id, region, nickname = roles[0].role_id, roles[0].region, roles[0].nickname
        except MysApiError as exc:
            if exc.is_auth_expired:
                await client.reply_card(
                    envelope,
                    sh.build_mys_error_card(
                        "校验米游社凭据", exc, is_admin=is_admin, is_private=is_private
                    ),
                )
                return
        except httpx.HTTPStatusError as exc:
            if exc.response is not None and exc.response.status_code in (401, 403):
                auth_err = MysApiError(-100, "凭据鉴权被拒绝")
                await client.reply_card(
                    envelope,
                    sh.build_mys_error_card(
                        "校验米游社凭据", auth_err, is_admin=is_admin, is_private=is_private
                    ),
                )
                return
        except (httpx.HTTPError, ValueError):
            pass

        async with self._account_lock(acct_key):
            if self._account_gen.get(acct_key, 0) != start_gen:
                await client.reply_card(envelope, ac.build_bind_cancelled_card())
                return
            cancelled = self._invalidate_active_qr(acct_key)
            if cancelled is not None:
                await self._release_qr_lease(cancelled)
            meta = await sh.save_user_cookie(
                client,
                self._get_box(client),
                openid,
                normalized_cookie,
                uid=uid,
                role_id=role_id,
                region=region,
                nickname=nickname,
            )
        await client.reply_card(envelope, sh.build_bind_success_card(meta, nickname))

    async def _handle_status(
        self, client: HostClient, envelope: EventEnvelope, openid: str
    ) -> None:
        cookie, meta = await load_user_cookie(client, self._get_box(client), openid)
        if meta.get("corrupted"):
            await client.reply_card(envelope, sh.build_corrupted_cookie_card())
            return
        if not cookie:
            await client.reply_card(
                envelope, sh.build_bind_guide_card("账号状态", personal_only=True)
            )
            return

        role_text = str(meta.get("nickname") or "未获取到角色")
        sign_text = "未知"
        with contextlib.suppress(MysApiError, httpx.HTTPError, ValueError):
            roles = await self._mys.get_user_game_roles(cookie)
            if roles:
                role_text = f"{roles[0].nickname}（{roles[0].role_id}）"
        with contextlib.suppress(MysApiError, httpx.HTTPError, ValueError):
            info = await self._mys.get_signin_info(
                cookie,
                role_id=str(meta.get("role_id") or "") or None,
                server=str(meta.get("region") or "") or None,
            )
            sign_text = (
                f"今日已签（本月累计 {info.total_sign_day} 天）"
                if info.is_sign
                else f"今日未签（本月累计 {info.total_sign_day} 天）"
            )

        await client.reply_card(envelope, sh.build_account_status_card(meta, role_text, sign_text))

    async def _handle_signin(
        self, client: HostClient, envelope: EventEnvelope, openid: str
    ) -> None:
        cookie, meta = await load_user_cookie(client, self._get_box(client), openid)
        if not cookie:
            await client.reply_card(
                envelope, sh.build_bind_guide_card("每日签到", personal_only=True)
            )
            return
        try:
            res = await self._mys.daily_signin(
                cookie,
                role_id=str(meta.get("role_id") or "") or None,
                server=str(meta.get("region") or "") or None,
            )
        except Exception as exc:
            await handle_mys_command_error(
                client,
                envelope,
                exc,
                command="/米游社 签到",
                action_name="每日签到",
                stage="daily_signin",
                error_handler=self._error_handler,
            )
            return

        card = sh.build_signin_result_card(
            res,
            is_admin=envelope.effective_actor_level().is_admin(),
            is_private=sh.is_private_envelope(envelope),
        )
        await client.reply_card(envelope, card)
