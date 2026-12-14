"""Sidecar `HostClient` 全 RPC 方法与 HTTP 富媒体上传单测。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from hx_qqbot_sdk import (
    FileType,
    GithubUserAction,
    HostClient,
    JoinRequestDecision,
    MediaUploadError,
    MergeMethod,
    MessageTarget,
    ModerateAction,
    PluginEnvConfig,
    PrReviewEvent,
    info_card,
)


def _make_env(
    ws_url: str, tmp_path: Path, media_url: str = "http://127.0.0.1:19999/media"
) -> PluginEnvConfig:
    return PluginEnvConfig(
        plugin_id="demo-py",
        rpc_ws_url=ws_url,
        media_http_url=media_url,
        plugin_token="hxpt_secret_token_never_log",
        data_dir=tmp_path / "data",
        tmp_dir=tmp_path / "tmp",
    )


async def test_host_client_all_methods_and_media_upload(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    captured_http: dict[str, Any] = {}

    def _mock_http_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/fail":
            return httpx.Response(413, text="payload too large")
        captured_http["headers"] = dict(request.headers)
        captured_http["body"] = request.content
        return httpx.Response(
            200,
            json={
                "media_id": "med_01",
                "size_bytes": len(request.content),
                "sha256": "deadbeef",
                "expires_at": "2026-12-07T11:00:00Z",
            },
        )

    transport = httpx.MockTransport(_mock_http_handler)
    queue: asyncio.Queue[str | object] = asyncio.Queue()
    pending: dict[str | int, asyncio.Future[dict[str, Any]]] = {}

    async def _responder() -> None:
        while True:
            item = await queue.get()
            if not isinstance(item, str):
                break
            req = json.loads(item)
            method = req["method"]
            params = req["params"]
            calls.append((method, params))
            canned: dict[str, Any] = {
                "qq.send": {"message_id": "m1", "rendered_mode": "auto", "queued_to_inbox": False},
                "qq.recall": {"recalled": True},
                "qq.moderate": {"ok": True},
                "media.register_file": {
                    "media_id": "med_02",
                    "size_bytes": 12,
                    "sha256": "abcd",
                },
                "media.public_url": {
                    "url": "https://bot.example.com/media/med_01?sig=x",
                    "expires_at": "2026-12-07T10:10:00Z",
                },
                "kv.delete": {"deleted": True},
                "kv.list": {"entries": [{"key": "a", "value": 1}], "next_cursor": None},
                "session.acquire": {"acquired": True, "lease_token": "lt_1"},
                "session.release": {"released": True},
                "inbox.list": {"items": [], "total": 0},
                "inbox.drain": {"items": [], "remaining": 0},
                "github.binding_status": {
                    "bound": True,
                    "github_login": "octo",
                    "github_user_id": 7,
                },
                "github.start_bind": {
                    "authorize_url": "https://bot.example.com/oauth",
                    "expires_at": "2026-12-07T10:10:00Z",
                    "requires_confirm_code": True,
                },
                "github.confirm_code": {"bound": True, "github_login": "octo", "github_user_id": 7},
                "github.unbind": {"unbound": True},
                "github.as_user_action": {
                    "status": 200,
                    "data": {"ok": True},
                    "actor_login": "octo",
                },
                "github.installation_request": {"status": 200, "data": []},
            }[method]
            fut = pending.pop(req["id"])
            fut.set_result({"jsonrpc": "2.0", "id": req["id"], "result": canned})

    resp_task = asyncio.create_task(_responder())
    try:
        async with httpx.AsyncClient(transport=transport) as http_client:
            cfg = _make_env("ws://127.0.0.1:1/rpc", tmp_path, media_url="http://127.0.0.1:1/media")
            client = HostClient(cfg, queue, pending, http_client)
            target = MessageTarget.group("G1")

            await client.send_text("main", target, "hi", reply_to_msg_id="M1")
            await client.send_proactive_card(
                "main", target, info_card("T"), enqueue_on_quota_exceeded=True
            )
            await client.send_media("main", target, "med_01", caption="cap", reply_to_msg_id="M1")
            assert await client.recall("main", target, "M1", hide_tip=True) is True
            assert (
                await client.moderate(
                    "main",
                    ModerateAction.handle_group_join_request(
                        "G1", "R1", JoinRequestDecision.APPROVE
                    ),
                )
                is True
            )

            uploaded = await client.upload_media_bytes(
                FileType.IMAGE, "chart\r\n.png", "image/png", b"\x89PNGdata"
            )
            assert uploaded.media_id == "med_01"
            assert captured_http["headers"]["authorization"] == "Bearer hxpt_secret_token_never_log"
            assert captured_http["headers"]["x-plugin-id"] == "demo-py"
            assert captured_http["headers"]["x-media-file-type"] == "1"
            assert captured_http["headers"]["x-media-filename"] == "chart.png"
            assert captured_http["body"] == b"\x89PNGdata"

            await client.register_media_file("chart.png", FileType.IMAGE, ttl_seconds=60)
            pub = await client.media_public_url("med_01", ttl_seconds=300)
            assert pub.url.startswith("https://")

            assert await client.kv_delete("a") is True
            listed = await client.kv_list(prefix="a", limit=10)
            assert listed.entries[0].key == "a"
            lease = await client.acquire_session("group:G1:U1", 120, metadata={"step": 1})
            assert lease.lease_token == "lt_1"
            assert await client.release_session("group:G1:U1", lease_token="lt_1") is True
            assert (await client.inbox_list("main", target, limit=5)).total == 0
            assert (await client.inbox_drain("main", target, limit=5)).remaining == 0

            assert (await client.github_binding_status("main", "U1")).github_login == "octo"
            assert (
                await client.github_start_bind("main", "U1", display_hint="群聊")
            ).requires_confirm_code
            assert (await client.github_confirm_code("main", "U1", "123456")).bound is True
            assert await client.github_unbind("main", "U1") is True
            act_res = await client.github_as_user_action(
                "main",
                "U1",
                GithubUserAction.merge_pull_request("o", "r", 12, merge_method=MergeMethod.SQUASH),
                confirmation_id="cfm_1",
            )
            assert act_res.status == 200
            review_action = GithubUserAction.submit_pr_review("o", "r", 12, PrReviewEvent.APPROVE)
            assert review_action == {
                "action": "submit_pr_review",
                "owner": "o",
                "repo": "r",
                "number": 12,
                "event": "APPROVE",
            }
            inst = await client.github_installation_request(
                "o", "GET", "/repos/o/r/pulls", repo="r", query=[("state", "open")]
            )
            assert inst.status == 200

            fail_cfg = _make_env(
                "ws://127.0.0.1:1/rpc", tmp_path, media_url="http://127.0.0.1:1/fail"
            )
            fail_client = HostClient(fail_cfg, queue, pending, http_client)
            with pytest.raises(MediaUploadError) as up_err:
                await fail_client.upload_media_bytes(FileType.IMAGE, "a.png", "image/png", b"x")
            assert up_err.value.status == 413
    finally:
        await queue.put(None)
        await resp_task

    method_names = [m for m, _ in calls]
    assert "github.as_user_action" in method_names
    assert "github.installation_request" in method_names
    proactive_call = next(p for m, p in calls if m == "qq.send" and p["proactive"])
    assert proactive_call["enqueue_on_quota_exceeded"] is True
