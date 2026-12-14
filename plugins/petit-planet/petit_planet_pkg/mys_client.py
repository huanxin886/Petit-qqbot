"""《星布谷地》米游社鉴权接口异步客户端（扫码换票、名片、便笺、市集、签到）。"""

from __future__ import annotations

import contextlib
import uuid
from typing import Any
from urllib.parse import urlsplit

import httpx

from .crypto_box import format_cookie_map, parse_cookie_map
from .mys_models import (
    GAME_BIZ,
    RETCODE_ALREADY_SIGNED,
    RETCODE_CAPTCHA_REQUIRED,
    SIGN_ACT_ID,
    SIGN_GAME_HEADER,
    CodexCategoryProgress,
    ExchangedCredentials,
    GameRole,
    MarketListing,
    MarketSnapshot,
    MysApiError,
    NpcEntry,
    PlanetNote,
    PlanetProfile,
    QrLoginSession,
    QrPollResult,
    ShopCropPrice,
    SigninInfo,
    SigninResult,
    safe_int,
)
from .mys_public import MysPublicClient, has_valid_auth_token, is_allowed_mys_host


class MysClient(MysPublicClient):
    """《星布谷地》完整异步客户端（免登公共接口 + 米游社鉴权接口）。"""

    def _signin_headers(self, cookie: str) -> dict[str, str]:
        return self._base_headers(
            cookie=cookie,
            extra={"x-rpc-signgame": SIGN_GAME_HEADER, "Origin": "https://act.mihoyo.com"},
        )

    def _passport_headers(self, device_id: str, *, web: bool = True) -> dict[str, str]:
        if web:
            return {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "x-rpc-app_id": "bll8iq97cem8",
                "x-rpc-client_type": "4",
                "x-rpc-device_id": device_id,
                "Origin": "https://www.miyoushe.com",
                "Referer": "https://www.miyoushe.com/",
            }
        return {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "x-rpc-app_id": "bll8iq97cem8",
            "x-rpc-client_type": "2",
            "x-rpc-device_id": device_id,
            "x-rpc-app_version": self._app_version,
        }

    # ---- 1. 官方扫码登录与换票 ----

    async def create_qr_login(self, device_id: str | None = None) -> QrLoginSession:
        dev = device_id or str(uuid.uuid4())
        payload = await self._request_json(
            "POST",
            "https://passport-api.miyoushe.com/account/ma-cn-passport/web/createQRLogin",
            json_body={},
            headers=self._passport_headers(dev, web=True),
        )
        data = self._unwrap_data(payload)
        ticket = str(data.get("ticket") or "").strip()
        url = str(data.get("url") or "").strip()
        if not ticket or not url:
            raise MysApiError(-1, "未能获取有效的扫码票据")
        parsed_url = urlsplit(url)
        if parsed_url.scheme.lower() != "https" or not is_allowed_mys_host(parsed_url.hostname):
            raise MysApiError(-1, "扫码地址来源异常")
        return QrLoginSession(ticket=ticket, url=url, device_id=dev)

    async def query_qr_login(self, ticket: str, device_id: str) -> QrPollResult:
        payload, resp_cookies = await self._request_json_with_cookies(
            "POST",
            "https://passport-api.miyoushe.com/account/ma-cn-passport/web/queryQRLoginStatus",
            json_body={"ticket": ticket},
            headers=self._passport_headers(device_id, web=True),
        )
        retcode = safe_int(payload.get("retcode"), -1)
        if retcode in (-106, -3501):
            return QrPollResult(status="Expired")
        data = self._unwrap_data(payload)
        status = str(data.get("status") or "Created").strip()
        if status != "Confirmed":
            return QrPollResult(status=status)

        raw_tokens = data.get("tokens")
        if raw_tokens is not None and (
            not isinstance(raw_tokens, list) or not all(isinstance(t, dict) for t in raw_tokens)
        ):
            raise MysApiError(-1, "扫码响应格式异常")

        stoken: str | None = None
        for tok in raw_tokens or []:
            if tok.get("token") and (tok.get("token_type") in (1, "1", "stoken") or stoken is None):
                stoken = str(tok["token"]).strip()
        user_info = data.get("user_info") if isinstance(data.get("user_info"), dict) else {}
        mid = (
            str(
                user_info.get("mid")
                or data.get("mid")
                or resp_cookies.get("account_mid_v2")
                or resp_cookies.get("ltmid_v2")
                or ""
            ).strip()
            or None
        )
        aid = (
            str(
                user_info.get("aid")
                or data.get("aid")
                or resp_cookies.get("account_id_v2")
                or resp_cookies.get("ltuid_v2")
                or resp_cookies.get("account_id")
                or ""
            ).strip()
            or None
        )

        cookie_str: str | None = None
        if any(
            resp_cookies.get(k) for k in ("ltoken_v2", "ltoken", "cookie_token_v2", "cookie_token")
        ):
            merged = dict(resp_cookies)
            if aid:
                for key in ("account_id", "account_id_v2", "ltuid", "ltuid_v2"):
                    merged.setdefault(key, aid)
            if mid:
                for key in ("account_mid_v2", "ltmid_v2", "mid"):
                    merged.setdefault(key, mid)
            cookie_str = format_cookie_map(merged)

        return QrPollResult(status="Confirmed", stoken=stoken, mid=mid, aid=aid, cookie=cookie_str)

    async def build_credentials_from_cookie(
        self, cookie: str, *, uid: str = ""
    ) -> ExchangedCredentials:
        """从扫码直接签发的 V2 Cookie 补全《星布谷地》默认角色信息（无效/401/403 凭据直接拒存）。"""
        if not has_valid_auth_token(cookie):
            raise MysApiError(-100, "凭据缺少有效认证令牌")
        role: GameRole | None = None
        try:
            roles = await self.get_user_game_roles(cookie)
            if roles:
                role = roles[0]
        except MysApiError as exc:
            if exc.is_auth_expired:
                raise
        except httpx.HTTPStatusError as exc:
            if exc.response is not None and exc.response.status_code in (401, 403):
                raise MysApiError(-100, "凭据鉴权被拒绝") from exc
        except (httpx.HTTPError, ValueError):
            pass
        return ExchangedCredentials(cookie=cookie, uid=uid, role=role)

    async def exchange_stoken(
        self, stoken: str, mid: str, aid: str, *, device_id: str | None = None
    ) -> ExchangedCredentials:
        """兼容兜底：通过 SToken（Cookie 头传递，不走查询参数）换取 CookieToken + LToken。"""
        stoken_cookie = format_cookie_map({"stoken": stoken, "mid": mid, "stuid": aid})
        headers = self._passport_headers(device_id or str(uuid.uuid4()), web=False)
        headers["Cookie"] = stoken_cookie

        ct_data = self._unwrap_data(
            await self._request_json(
                "GET",
                "https://passport-api.mihoyo.com/account/auth/api/getCookieAccountInfoBySToken",
                headers=headers,
            )
        )
        cookie_token = str(ct_data.get("cookie_token") or "").strip()
        uid = str(ct_data.get("uid") or aid).strip()

        lt_data = self._unwrap_data(
            await self._request_json(
                "GET",
                "https://passport-api.mihoyo.com/account/auth/api/getLTokenBySToken",
                headers=headers,
            )
        )
        ltoken = str(lt_data.get("ltoken") or "").strip()
        if not cookie_token and not ltoken:
            raise MysApiError(-1, "换票未返回有效令牌")

        cookie_parts = {
            "account_id": uid,
            "account_id_v2": uid,
            "ltuid": uid,
            "ltuid_v2": uid,
            "account_mid_v2": mid,
            "ltmid_v2": mid,
            "mid": mid,
            "stuid": uid,
            "stoken": stoken,
        }
        if cookie_token:
            cookie_parts["cookie_token"] = cookie_token
            cookie_parts["cookie_token_v2"] = cookie_token
        if ltoken:
            cookie_parts["ltoken"] = ltoken
            cookie_parts["ltoken_v2"] = ltoken

        full_cookie = format_cookie_map(cookie_parts)
        return await self.build_credentials_from_cookie(full_cookie, uid=uid)

    async def get_user_game_roles(self, cookie: str) -> list[GameRole]:
        payload = await self._request_json(
            "GET",
            "https://api-takumi.mihoyo.com/binding/api/getUserGameRolesByCookie",
            params={"game_biz": GAME_BIZ},
            headers=self._base_headers(cookie=cookie),
        )
        data = self._unwrap_data(payload)
        roles: list[GameRole] = []
        for item in data.get("list") or []:
            if not isinstance(item, dict):
                continue
            rid = str(item.get("game_uid") or item.get("game_role_id") or "").strip()
            if not rid:
                continue
            roles.append(
                GameRole(
                    role_id=rid,
                    region=str(item.get("region") or "cn_gf01").strip(),
                    nickname=str(item.get("nickname") or "种星人").strip(),
                    region_name=str(item.get("region_name") or "").strip(),
                    level=safe_int(item.get("level"), 0),
                )
            )
        return roles

    # ---- 2. 星球名片与实时便笺 ----

    async def get_planet_index(self, cookie: str, role_id: str, server: str) -> dict[str, Any]:
        payload = await self._request_json(
            "GET",
            "https://api-takumi.mihoyo.com/event/game_record_hyg/api/hyg/index",
            params={"uid": role_id, "region": server},
            headers=self._base_headers(cookie=cookie),
        )
        return self._unwrap_data(payload)

    async def get_role_basic(self, cookie: str, role_id: str, server: str) -> dict[str, Any]:
        payload = await self._request_json(
            "GET",
            "https://api-takumi.mihoyo.com/event/game_record_hyg/api/hyg/role/basicInfo",
            params={"uid": role_id, "region": server},
            headers=self._base_headers(cookie=cookie),
        )
        return self._unwrap_data(payload)

    _CODEX_DISPLAY_NAMES = {
        "动物": "生物",
        "食物": "菜肴",
        "材料": "杂物",
    }

    @staticmethod
    def _clean_mys_image_url(raw: Any) -> str | None:
        url = str(raw or "").strip()
        if not url:
            return None
        try:
            parsed = urlsplit(url)
        except ValueError:
            return None
        if parsed.scheme.lower() != "https" or not is_allowed_mys_host(parsed.hostname):
            return None
        return url

    @classmethod
    def _parse_npc_rich(cls, raw_items: Any) -> list[NpcEntry]:
        out: list[NpcEntry] = []
        for item in raw_items or []:
            if not isinstance(item, dict):
                continue
            name = str(
                item.get("name_mi18n") or item.get("name") or item.get("npc_name") or ""
            ).strip()
            if not name:
                continue
            raw_lv = item.get("favor_level")
            if raw_lv is None:
                raw_lv = item.get("friendship_level")
            if raw_lv is None:
                raw_lv = item.get("level")
            favor_lv = safe_int(raw_lv) if raw_lv is not None else None
            tag = (
                f"好感 Lv.{favor_lv}"
                if favor_lv is not None
                else str(item.get("status") or "已结识")
            )
            icon_url = cls._clean_mys_image_url(item.get("icon") or item.get("avatar_url"))
            raw_id = item.get("id")
            npc_id = safe_int(raw_id) if raw_id is not None else None
            out.append(
                NpcEntry(
                    name=name,
                    favor_level=favor_lv,
                    tag=tag,
                    icon_url=icon_url,
                    npc_id=npc_id,
                )
            )
        return out

    @classmethod
    def _parse_npc_entries(cls, raw_items: Any) -> list[tuple[str, str]]:
        return [(e.name, e.tag) for e in cls._parse_npc_rich(raw_items)]

    async def get_npc_entries(self, cookie: str, role_id: str, server: str) -> list[NpcEntry]:
        payload = await self._request_json(
            "GET",
            "https://api-takumi.mihoyo.com/event/game_record_hyg/api/hyg/npc/basic",
            params={"uid": role_id, "region": server},
            headers=self._base_headers(cookie=cookie),
        )
        data = self._unwrap_data(payload)
        raw_items = (
            data.get("nap_list")
            or data.get("npc_list")
            or data.get("list")
            or data.get("npcs")
            or []
        )
        return self._parse_npc_rich(raw_items)

    async def get_npc_list(self, cookie: str, role_id: str, server: str) -> list[tuple[str, str]]:
        return [(e.name, e.tag) for e in await self.get_npc_entries(cookie, role_id, server)]

    async def fetch_planet_profile(
        self, cookie: str, role_id: str, server: str = "prod_gf_cn"
    ) -> PlanetProfile:
        """聚合名片主页、基础角色信息与友邻列表（保留真实头像、友邻图标与全部 6 类万象收藏）。"""
        index_data = await self.get_planet_index(cookie, role_id, server)
        basic_data: dict[str, Any] = {}
        with contextlib.suppress(MysApiError, httpx.HTTPError, ValueError):
            basic_data = await self.get_role_basic(cookie, role_id, server)

        # index.npc_list 通常已带 icon URL；与 npc/basic 合并确保不丢图标与最新好感
        index_npcs = self._parse_npc_rich(index_data.get("npc_list"))
        basic_npcs: list[NpcEntry] = []
        with contextlib.suppress(MysApiError, httpx.HTTPError, ValueError):
            basic_npcs = await self.get_npc_entries(cookie, role_id, server)

        merged_npcs: list[NpcEntry] = []
        icon_by_name = {n.name: n.icon_url for n in index_npcs if n.icon_url}
        seen_names: set[str] = set()
        for src in (basic_npcs, index_npcs):
            for entry in src:
                if entry.name in seen_names:
                    continue
                seen_names.add(entry.name)
                merged_npcs.append(
                    NpcEntry(
                        name=entry.name,
                        favor_level=entry.favor_level,
                        tag=entry.tag,
                        icon_url=entry.icon_url or icon_by_name.get(entry.name),
                        npc_id=entry.npc_id,
                    )
                )
        npcs = [(n.name, n.tag) for n in merged_npcs]

        role_obj = index_data.get("role") if isinstance(index_data.get("role"), dict) else {}
        stats_obj = index_data.get("stats") if isinstance(index_data.get("stats"), dict) else {}
        codex_obj = index_data.get("codex") if isinstance(index_data.get("codex"), dict) else {}
        ach_obj = (
            index_data.get("achievement") if isinstance(index_data.get("achievement"), dict) else {}
        )

        nickname = str(
            basic_data.get("nickname")
            or role_obj.get("nickname")
            or index_data.get("nickname")
            or "种星人"
        ).strip()
        raw_planet = str(
            basic_data.get("main_land_name")
            or basic_data.get("planet_name")
            or role_obj.get("planet_name")
            or index_data.get("planet_name")
            or index_data.get("world_name")
            or f"{nickname}的星球"
        ).strip()
        galaxy = str(basic_data.get("galaxy_name") or "").strip()
        galaxy_type = (
            safe_int(basic_data.get("galaxy_type"))
            if basic_data.get("galaxy_type") is not None
            else None
        )
        planet_name = (
            f"{raw_planet} · {galaxy}星系" if galaxy and galaxy not in raw_planet else raw_planet
        )
        avatar_url = self._clean_mys_image_url(
            basic_data.get("avatar")
            or basic_data.get("avatar_url")
            or role_obj.get("avatar")
            or index_data.get("avatar")
        )
        raw_online = basic_data.get("is_online")
        is_online = bool(raw_online) if isinstance(raw_online, bool) else None

        raw_lv = (
            basic_data.get("planet_tree_level")
            or (basic_data.get("level") if safe_int(basic_data.get("level"), 0) > 0 else None)
            or role_obj.get("level")
            or index_data.get("level")
        )
        raw_days = (
            basic_data.get("cumulative_login_days")
            or stats_obj.get("active_day_number")
            or stats_obj.get("active_days")
            or index_data.get("active_days")
        )

        stats_pairs: list[tuple[str, str]] = []
        codex_cur: int | None = None
        codex_total: int | None = None
        codex_percent: float | None = None
        codex_score: int | None = None
        house_score: int | None = None
        codex_categories: list[CodexCategoryProgress] = []

        total_prog = codex_obj.get("total_progress")
        if isinstance(total_prog, dict) and total_prog.get("cur") is not None:
            codex_cur = safe_int(total_prog.get("cur"), 0)
            codex_total = safe_int(total_prog.get("total"), 0)
            pct = total_prog.get("percent")
            if pct is not None:
                with contextlib.suppress(TypeError, ValueError):
                    codex_percent = float(pct)
            elif codex_total > 0:
                codex_percent = round(codex_cur * 100.0 / codex_total, 1)
            pct_txt = f" ({pct}%)" if pct is not None else ""
            stats_pairs.append(("万象收藏", f"{codex_cur}/{codex_total or '?'}{pct_txt}"))
        if codex_obj.get("codex_score") is not None:
            codex_score = safe_int(codex_obj["codex_score"], 0)
            stats_pairs.append(("图鉴评分", str(codex_obj["codex_score"])))
        raw_house = ach_obj.get("most_recent_score") or codex_obj.get("most_recent_score")
        if raw_house is not None:
            house_score = safe_int(raw_house, 0)
            stats_pairs.append(("房屋评分", str(raw_house)))
        for cat in codex_obj.get("list") or []:
            if isinstance(cat, dict) and cat.get("name") and cat.get("cur") is not None:
                raw_cname = str(cat["name"]).strip()
                disp_name = self._CODEX_DISPLAY_NAMES.get(raw_cname, raw_cname)
                c_cur = safe_int(cat.get("cur"), 0)
                c_tot = safe_int(cat.get("total"), 0)
                c_type = safe_int(cat.get("codex_type") or cat.get("id"), 0)
                codex_categories.append(
                    CodexCategoryProgress(name=disp_name, cur=c_cur, total=c_tot, codex_type=c_type)
                )
                stats_pairs.append((disp_name, f"{c_cur}/{c_tot or '?'}"))
        if not stats_pairs:
            for key, label in (
                ("fish_count", "水生图鉴"),
                ("crop_count", "作物收集"),
                ("flower_count", "花卉图鉴"),
                ("dish_count", "菜肴图鉴"),
                ("npc_count", "结识友邻"),
                ("achievement_count", "成就进度"),
            ):
                val = stats_obj.get(key) if key in stats_obj else index_data.get(key)
                if val is not None:
                    stats_pairs.append((label, str(val)))

        return PlanetProfile(
            role_id=role_id,
            server=server,
            nickname=nickname,
            planet_name=planet_name,
            level=safe_int(raw_lv) if raw_lv is not None else None,
            active_days=safe_int(raw_days) if raw_days is not None else None,
            stats=tuple(stats_pairs),
            npcs=tuple(npcs),
            avatar_url=avatar_url,
            galaxy_name=galaxy,
            galaxy_type=galaxy_type,
            main_land_name=raw_planet,
            is_online=is_online,
            house_score=house_score,
            codex_cur=codex_cur,
            codex_total=codex_total,
            codex_percent=codex_percent,
            codex_score=codex_score,
            codex_categories=tuple(codex_categories),
            npc_entries=tuple(merged_npcs),
        )

    @staticmethod
    def _format_remain_seconds(raw_secs: Any) -> str:
        secs = safe_int(raw_secs, -1)
        if secs < 0:
            return ""
        if secs == 0:
            return "即将刷新"
        days, rem = divmod(secs, 86400)
        hours, rem = divmod(rem, 3600)
        mins = rem // 60
        if days > 0:
            return f"{days}天{hours}小时后刷新"
        if hours > 0:
            return f"{hours}小时{mins}分后刷新"
        if mins > 0:
            return f"{mins}分钟后刷新"
        return f"{secs}秒后刷新"

    async def login_event_session(
        self, cookie: str, *, role_id: str | None = None, server: str | None = None
    ) -> str:
        """换取活动态会话 Cookie（`e_hyg_token`），用于格连商店与好星友市集鉴权。"""
        cmap = parse_cookie_map(cookie)
        if cmap.get("e_hyg_token"):
            return format_cookie_map(cmap)
        rid = (role_id or "").strip()
        srv = (server or "").strip()
        if not rid or not srv:
            roles = await self.get_user_game_roles(cookie)
            if not roles:
                raise MysApiError(-1, "未检索到星布谷地角色，无法建立活动会话")
            rid = rid or roles[0].role_id
            srv = srv or roles[0].region
        payload, resp_cookies = await self._request_json_with_cookies(
            "POST",
            "https://api-takumi.mihoyo.com/common/badge/v1/login/account",
            json_body={"game_biz": GAME_BIZ, "lang": "zh-cn", "region": srv, "uid": rid},
            headers=self._base_headers(cookie=cookie, extra={"Origin": "https://act.mihoyo.com"}),
        )
        self._unwrap_data(payload)
        if resp_cookies:
            cmap.update(resp_cookies)
        return format_cookie_map(cmap)

    async def get_daily_note(
        self,
        cookie: str,
        *,
        role_id: str | None = None,
        server: str | None = None,
        nickname: str = "",
    ) -> PlanetNote:
        """聚合《星布谷地》实时实况、格连商店刷新倒计时与每日签到状态。"""
        rid = (role_id or "").strip()
        srv = (server or "").strip()
        resolved_nick = nickname.strip()
        if not rid or not srv:
            roles = await self.get_user_game_roles(cookie)
            if roles:
                rid = rid or roles[0].role_id
                srv = srv or roles[0].region
                resolved_nick = resolved_nick or roles[0].nickname

        items: list[tuple[str, str]] = []
        highlights: list[str] = []
        first_err: Exception | None = None

        basic_data: dict[str, Any] = {}
        if rid and srv:
            try:
                basic_data = await self.get_role_basic(cookie, rid, srv)
            except (MysApiError, httpx.HTTPError, ValueError) as exc:
                first_err = first_err or exc

        if basic_data:
            resolved_nick = str(basic_data.get("nickname") or resolved_nick).strip()
            online_txt = "当前在线" if basic_data.get("is_online") else "当前离线"
            tree_lv = basic_data.get("planet_tree_level")
            days = basic_data.get("cumulative_login_days")
            status_parts = [online_txt]
            if tree_lv is not None:
                status_parts.append(f"露卡树 Lv.{tree_lv}")
            if days is not None:
                status_parts.append(f"入住 {days} 天")
            items.append(("星球实况", " · ".join(status_parts)))
            land = str(basic_data.get("main_land_name") or "").strip()
            galaxy = str(basic_data.get("galaxy_name") or "").strip()
            if land:
                items.append(("所属星屿", f"{land}（{galaxy}星系）" if galaxy else land))

        signin_info: SigninInfo | None = None
        if rid and srv:
            try:
                signin_info = await self.get_signin_info(cookie, role_id=rid, server=srv)
            except (MysApiError, httpx.HTTPError, ValueError) as exc:
                first_err = first_err or exc
        if signin_info is not None:
            sign_state = "今日已签到" if signin_info.is_sign else "今日未签到（可发 /米游社 签到）"
            items.append(("每日签到", f"{sign_state} · 本月累计 {signin_info.total_sign_day} 天"))

        shop_data: dict[str, Any] = {}
        try:
            event_cookie = await self.login_event_session(cookie, role_id=rid, server=srv)
            shop_data = await self.get_glenn_shop(event_cookie)
        except (MysApiError, httpx.HTTPError, ValueError) as exc:
            first_err = first_err or exc

        if shop_data:
            crop_cd = shop_data.get("crop_countdown")
            if isinstance(crop_cd, dict):
                txt = self._format_remain_seconds(crop_cd.get("remain_seconds"))
                if txt:
                    items.append(("格连菜价", txt))
            seed_cd = shop_data.get("seed_countdown")
            if isinstance(seed_cd, dict):
                txt = self._format_remain_seconds(seed_cd.get("remain_seconds"))
                if txt:
                    items.append(("种子/杂货", txt))
            wk_cd = shop_data.get("weekly_countdown")
            if isinstance(wk_cd, dict):
                txt = self._format_remain_seconds(wk_cd.get("remain_seconds"))
                if txt:
                    items.append(("每周刷新", txt))
            vc = shop_data.get("visit_code")
            if isinstance(vc, dict) and vc.get("code"):
                vc_state = "开放拜访" if vc.get("available") else "未开启拜访"
                highlights.append(f"星空码：{vc['code']}（{vc_state}）")
            crop_parts: list[str] = []
            for entry in (shop_data.get("crops") or [])[:4]:
                if isinstance(entry, dict) and entry.get("name"):
                    price = safe_int(entry.get("price"), 0)
                    mult = safe_int(entry.get("price_multiplier"), 0)
                    mult_txt = f"({mult}%)" if mult > 0 else ""
                    crop_parts.append(f"{entry['name']} {price}{mult_txt}")
            if crop_parts:
                highlights.append("本时段收购价：" + " / ".join(crop_parts))

        if rid and srv:
            with contextlib.suppress(MysApiError, httpx.HTTPError, ValueError):
                idx_data = await self.get_planet_index(cookie, rid, srv)
                codex = idx_data.get("codex") if isinstance(idx_data.get("codex"), dict) else {}
                prog = codex.get("total_progress")
                if isinstance(prog, dict) and prog.get("cur") is not None:
                    pct = prog.get("percent")
                    pct_s = f" ({pct}%)" if pct is not None else ""
                    highlights.append(
                        f"万象收藏：{prog['cur']}/{prog.get('total', '?')}{pct_s}"
                        + (f" · 图鉴分 {codex['codex_score']}" if codex.get("codex_score") else "")
                    )

        if not items and not highlights and first_err is not None:
            raise first_err

        return PlanetNote(
            role_id=rid,
            server=srv,
            nickname=resolved_nick,
            items=tuple(items),
            highlights=tuple(highlights),
        )

    # ---- 3. 好星友市集 & 格连商店 ----

    async def get_glenn_shop(self, cookie: str) -> dict[str, Any]:
        payload = await self._request_json(
            "GET",
            "https://api-takumi.mihoyo.com/event/hyg_wet_market/shop/home",
            params={"game_biz": GAME_BIZ},
            headers=self._base_headers(cookie=cookie, extra={"Origin": "https://act.mihoyo.com"}),
        )
        return self._unwrap_data(payload)

    async def get_market_filter_options(
        self, cookie: str, *, dict_type: str = "crop", keyword: str = ""
    ) -> list[tuple[str, str]]:
        params: dict[str, Any] = {
            "game_biz": GAME_BIZ,
            "dict_type": dict_type,
            "offset": 0,
            "limit": 50,
        }
        if keyword.strip():
            params["value"] = keyword.strip()
        payload = await self._request_json(
            "GET",
            "https://api-takumi.mihoyo.com/event/hyg_wet_market/market/filter_options",
            params=params,
            headers=self._base_headers(cookie=cookie, extra={"Origin": "https://act.mihoyo.com"}),
        )
        data = self._unwrap_data(payload)
        out: list[tuple[str, str]] = []
        raw_items = (
            data.get("items")
            or data.get("crops")
            or data.get("crop_list")
            or data.get("list")
            or []
        )
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("id") or item.get("crop_id") or "").strip()
            name = str(item.get("value") or item.get("crop_name") or item.get("name") or "").strip()
            if cid and name:
                out.append((cid, name))
        return out

    async def get_market_list(
        self,
        cookie: str,
        *,
        crop_id: str | None = None,
        market_type: str = "Crop",
        page: int = 1,
        page_size: int = 8,
    ) -> list[MarketListing]:
        filter_id = int(crop_id) if crop_id and str(crop_id).isdigit() else 0
        params: dict[str, Any] = {
            "game_biz": GAME_BIZ,
            "type": market_type,
            "filter_item_id": filter_id,
        }
        payload = await self._request_json(
            "GET",
            "https://api-takumi.mihoyo.com/event/hyg_wet_market/market/list",
            params=params,
            headers=self._base_headers(cookie=cookie, extra={"Origin": "https://act.mihoyo.com"}),
        )
        data = self._unwrap_data(payload)
        out: list[MarketListing] = []
        raw_entries = data.get("entries") or data.get("list") or data.get("items") or []
        for entry in raw_entries:
            if not isinstance(entry, dict):
                continue
            item_obj = entry.get("item") if isinstance(entry.get("item"), dict) else entry
            pub_obj = entry.get("publisher") if isinstance(entry.get("publisher"), dict) else {}
            crop_name = str(item_obj.get("name") or item_obj.get("crop_name") or "作物").strip()
            price = safe_int(item_obj.get("price") or item_obj.get("buy_price"), 0)
            visit_code = (
                str(
                    entry.get("visit_code")
                    or entry.get("star_code")
                    or entry.get("planet_code")
                    or ""
                ).strip()
                or "未公开"
            )
            seller = str(
                pub_obj.get("nickname") or entry.get("nickname") or entry.get("owner_name") or ""
            ).strip()
            stale = bool(entry.get("stale_period"))
            expires_hint = (
                "已过期时段"
                if stale
                else str(entry.get("remain_time") or entry.get("expire_hint") or "").strip()
            )
            out.append(
                MarketListing(
                    crop_name=crop_name,
                    price=price,
                    planet_code=visit_code,
                    seller=seller,
                    expires_hint=expires_hint,
                    crop_icon_url=self._clean_mys_image_url(item_obj.get("icon_url")),
                    seller_avatar_url=self._clean_mys_image_url(pub_obj.get("avatar_url")),
                    stale_period=stale,
                )
            )
        # 优先展示有效时段、已公开星空码且价格更高的挂单
        out.sort(
            key=lambda x: (
                not x.stale_period,
                bool(x.planet_code and x.planet_code != "未公开"),
                x.price,
            ),
            reverse=True,
        )
        return out[: max(1, int(page_size))]

    async def fetch_market_snapshot(
        self,
        cookie: str,
        *,
        crop_keyword: str | None = None,
        include_own_shop: bool = True,
        role_id: str | None = None,
        server: str | None = None,
    ) -> MarketSnapshot:
        """聚合自家格连商店收购价、种子货架与全服市集高价行情（自动换取 `e_hyg_token`）。"""
        event_cookie = await self.login_event_session(cookie, role_id=role_id, server=server)
        own_prices: list[ShopCropPrice] = []
        seed_prices: list[ShopCropPrice] = []
        refresh_hint = ""
        seed_refresh_hint = ""
        weekly_refresh_hint = ""
        player_nickname = ""
        player_avatar_url: str | None = None
        visit_code = ""
        visit_code_available = False

        if include_own_shop:
            with contextlib.suppress(MysApiError, httpx.HTTPError, ValueError):
                shop = await self.get_glenn_shop(event_cookie)
                player_obj = shop.get("player") if isinstance(shop.get("player"), dict) else {}
                player_nickname = str(player_obj.get("nickname") or "").strip()
                player_avatar_url = self._clean_mys_image_url(player_obj.get("avatar_url"))
                vc_obj = shop.get("visit_code") if isinstance(shop.get("visit_code"), dict) else {}
                visit_code = str(vc_obj.get("code") or "").strip()
                visit_code_available = bool(vc_obj.get("available"))

                crop_cd = shop.get("crop_countdown")
                if isinstance(crop_cd, dict):
                    refresh_hint = self._format_remain_seconds(crop_cd.get("remain_seconds"))
                if not refresh_hint:
                    refresh_hint = str(
                        shop.get("refresh_hint") or shop.get("next_refresh_time") or ""
                    ).strip()
                seed_cd = shop.get("seed_countdown")
                if isinstance(seed_cd, dict):
                    seed_refresh_hint = self._format_remain_seconds(seed_cd.get("remain_seconds"))
                wk_cd = shop.get("weekly_countdown")
                if isinstance(wk_cd, dict):
                    weekly_refresh_hint = self._format_remain_seconds(wk_cd.get("remain_seconds"))

                for entry in shop.get("crops") or shop.get("price_list") or shop.get("list") or []:
                    if isinstance(entry, dict):
                        name = str(entry.get("name") or entry.get("crop_name") or "").strip()
                        price = safe_int(entry.get("price") or entry.get("buy_price"), 0)
                        mult = safe_int(entry.get("price_multiplier"), 0)
                        unit = f"碎星({mult}%)" if mult > 0 else "碎星"
                        icon_url = self._clean_mys_image_url(entry.get("icon_url"))
                        if name and price > 0:
                            own_prices.append(
                                ShopCropPrice(
                                    name=name,
                                    price=price,
                                    unit=unit,
                                    multiplier=mult,
                                    icon_url=icon_url,
                                )
                            )
                for entry in shop.get("seeds") or []:
                    if isinstance(entry, dict):
                        name = str(entry.get("name") or "").strip()
                        price = safe_int(entry.get("price"), 0)
                        icon_url = self._clean_mys_image_url(entry.get("icon_url"))
                        if name and price > 0:
                            seed_prices.append(
                                ShopCropPrice(
                                    name=name, price=price, unit="碎星", icon_url=icon_url
                                )
                            )

        filters: list[tuple[str, str]] = []
        with contextlib.suppress(MysApiError, httpx.HTTPError, ValueError):
            filters = await self.get_market_filter_options(
                event_cookie, keyword=(crop_keyword or "").strip()
            )

        matched_crop_id: str | None = None
        if crop_keyword:
            kw = crop_keyword.strip()
            for cid, cname in filters:
                if kw == cname or kw in cname:
                    matched_crop_id = cid
                    break

        listings = await self.get_market_list(
            event_cookie, crop_id=matched_crop_id, page=1, page_size=8
        )
        if crop_keyword and matched_crop_id is None:
            kw = crop_keyword.strip()
            listings = [x for x in listings if kw in x.crop_name]

        return MarketSnapshot(
            own_shop_prices=tuple(own_prices[:6]),
            refresh_hint=refresh_hint,
            listings=tuple(listings),
            filter_crops=tuple(filters),
            seed_prices=tuple(seed_prices[:4]),
            seed_refresh_hint=seed_refresh_hint,
            weekly_refresh_hint=weekly_refresh_hint,
            player_nickname=player_nickname,
            player_avatar_url=player_avatar_url,
            visit_code=visit_code,
            visit_code_available=visit_code_available,
        )

    # ---- 4. 每日签到信息与签到（绝不绕过验证码） ----

    async def get_signin_info(
        self, cookie: str, *, role_id: str | None = None, server: str | None = None
    ) -> SigninInfo:
        params: dict[str, Any] = {"act_id": SIGN_ACT_ID, "lang": "zh-cn"}
        if role_id:
            params["uid"] = role_id
        if server:
            params["region"] = server
        payload = await self._request_json(
            "GET",
            "https://api-takumi.mihoyo.com/event/luna/hyg/info",
            params=params,
            headers=self._signin_headers(cookie),
        )
        data = self._unwrap_data(payload)
        return SigninInfo(
            total_sign_day=safe_int(data.get("total_sign_day"), 0),
            is_sign=bool(data.get("is_sign", False)),
            today=str(data.get("today") or "").strip(),
            first_bind=bool(data.get("first_bind", False)),
            sign_cnt_missed=safe_int(data.get("sign_cnt_missed"), 0),
        )

    async def daily_signin(
        self, cookie: str, *, role_id: str | None = None, server: str | None = None
    ) -> SigninResult:
        body: dict[str, Any] = {"act_id": SIGN_ACT_ID, "lang": "zh-cn"}
        if role_id:
            body["uid"] = role_id
        if server:
            body["region"] = server
        payload = await self._request_json(
            "POST",
            "https://api-takumi.mihoyo.com/event/luna/hyg/sign",
            json_body=body,
            headers=self._signin_headers(cookie),
        )
        retcode = safe_int(payload.get("retcode"), -1)
        message = str(payload.get("message") or "").strip()
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}

        if retcode == RETCODE_ALREADY_SIGNED or "已签到" in message:
            return SigninResult(
                ok=True,
                already_signed=True,
                message="今日已经签到过了，明天再来吧。",
                retcode=retcode,
            )
        if retcode in RETCODE_CAPTCHA_REQUIRED or data.get("is_risk") or data.get("gt"):
            return SigninResult(
                ok=False,
                captcha_required=True,
                message="米游社触发安全验证，请打开米游社 App 手动完成本次签到。",
                retcode=retcode,
            )
        if retcode == 0:
            total_day: int | None = None
            with contextlib.suppress(MysApiError, httpx.HTTPError, ValueError):
                info = await self.get_signin_info(cookie, role_id=role_id, server=server)
                total_day = info.total_sign_day
            return SigninResult(
                ok=True,
                message="星布谷地每日签到成功。",
                retcode=0,
                total_sign_day=total_day,
            )
        raise MysApiError(retcode, message or "签到失败")
