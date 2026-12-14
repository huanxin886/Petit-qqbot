"""只读 GitHub 身份与活跃度校验契约（`github:verify`）与 `HostClient` 薄封装测试。"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx

from hx_qqbot_sdk import (
    Capability,
    GithubVerifyRepoMutateParams,
    HostClient,
    Methods,
    PluginEnvConfig,
    VerifyPassReason,
)


def _sample_record() -> dict[str, Any]:
    return {
        "bot_id": "main",
        "qq_openid": "MEM_1",
        "github_id": 42,
        "github_login": "octocat",
        "avatar_url": "https://avatars.githubusercontent.com/u/42",
        "public_repos": 5,
        "recent_days": 14,
        "recent_pr_count": 2,
        "recent_issue_count": 1,
        "path_a_passed": True,
        "path_b_passed": True,
        "passed": True,
        "pass_reason": "both",
        "checked_repos": ["example-org/petit-qqbot"],
        "matched_repos": [
            {
                "repo": "example-org/petit-qqbot",
                "starred": True,
                "pr_count": 1,
                "issue_count": 0,
            }
        ],
        "verified_at": "2026-12-07T13:00:00Z",
    }


def test_github_verify_constants_and_enum() -> None:
    assert Capability.GITHUB_VERIFY == "github:verify"
    assert Methods.GITHUB_VERIFY_START == "github.verify_start"
    assert Methods.GITHUB_VERIFY_CONFIRM == "github.verify_confirm"
    assert Methods.GITHUB_VERIFY_STATUS == "github.verify_status"
    assert Methods.GITHUB_VERIFY_REPOS_LIST == "github.verify_repos_list"
    assert Methods.GITHUB_VERIFY_REPOS_ADD == "github.verify_repos_add"
    assert Methods.GITHUB_VERIFY_REPOS_REMOVE == "github.verify_repos_remove"
    assert [str(r) for r in VerifyPassReason] == [
        "active_developer",
        "bound_repo_contributor",
        "both",
        "none",
    ]


async def test_host_client_github_verify_methods_wire_format(tmp_path: Path) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []
    queue: asyncio.Queue[str | object] = asyncio.Queue()
    pending: dict[str | int, asyncio.Future[dict[str, Any]]] = {}
    record_wire = _sample_record()

    canned_map: dict[str, Any] = {
        "github.verify_start": {
            "mode": "readonly_verify",
            "authorize_url": "https://bot.example.com/oauth/verify/start?state=s1",
            "expires_at": "2026-12-07T13:10:00Z",
            "require_short_code": True,
            "target_repos_count": 2,
        },
        "github.verify_confirm": record_wire,
        "github.verify_status": {"verified": True, "record": record_wire},
        "github.verify_repos_list": {
            "static_repos": ["org/static"],
            "dynamic_repos": ["org/dyn"],
            "effective_repos": ["org/static", "org/dyn"],
        },
        "github.verify_repos_add": {
            "changed": True,
            "effective_repos": ["org/static", "org/dyn", "org/new"],
        },
        "github.verify_repos_remove": {
            "changed": True,
            "effective_repos": ["org/static"],
        },
    }

    async def _responder() -> None:
        while True:
            item = await queue.get()
            if not isinstance(item, str):
                break
            req = json.loads(item)
            calls.append((req["method"], req["params"]))
            fut = pending.pop(req["id"])
            fut.set_result({"jsonrpc": "2.0", "id": req["id"], "result": canned_map[req["method"]]})

    resp_task = asyncio.create_task(_responder())
    try:
        cfg = PluginEnvConfig(
            plugin_id="verify-py",
            rpc_ws_url="ws://127.0.0.1:1/rpc",
            media_http_url="http://127.0.0.1:1/media",
            plugin_token="hxpt_tok",
            data_dir=tmp_path,
            tmp_dir=tmp_path,
        )
        async with httpx.AsyncClient() as http_client:
            client = HostClient(cfg, queue, pending, http_client)

            started = await client.github_verify_start(
                "main",
                "MEM_1",
                display_hint="group",
                scope_id="user:MEM_1",
                target_repos=["example-org/petit-qqbot"],
            )
            assert started.mode == "readonly_verify"
            assert started.require_short_code is True
            assert started.target_repos_count == 2

            confirmed = await client.github_verify_confirm("main", "MEM_1", "482913")
            assert confirmed.passed is True
            assert confirmed.pass_reason == VerifyPassReason.BOTH
            assert confirmed.matched_repos[0].starred is True
            assert confirmed.github_id == 42

            status = await client.github_verify_status("main", "MEM_1")
            assert status.verified is True
            assert status.record is not None and status.record.github_login == "octocat"

            listed = await client.github_verify_repos_list()
            assert listed.effective_repos == ["org/static", "org/dyn"]

            added = await client.github_verify_repos_add(
                "org/new", source="manual", bot_id="main", added_by="MEM_1"
            )
            assert added.changed is True and "org/new" in added.effective_repos

            # 缺省 bot_id / added_by 保持向后兼容，不序列化为 null
            removed_compat = await client.github_verify_repos_remove(
                "org/dyn", source="subscription"
            )
            assert removed_compat.changed is True

            removed_rbac = await client.github_verify_repos_remove(
                "org/new", source="manual", bot_id="main", added_by="MEM_1"
            )
            assert removed_rbac.changed is True
    finally:
        await queue.put(None)
        await resp_task

    assert calls == [
        (
            "github.verify_start",
            {
                "bot_id": "main",
                "qq_openid": "MEM_1",
                "display_hint": "group",
                "scope_id": "user:MEM_1",
                "target_repos": ["example-org/petit-qqbot"],
            },
        ),
        ("github.verify_confirm", {"bot_id": "main", "qq_openid": "MEM_1", "code": "482913"}),
        ("github.verify_status", {"bot_id": "main", "qq_openid": "MEM_1"}),
        ("github.verify_repos_list", {}),
        (
            "github.verify_repos_add",
            {"repo": "org/new", "source": "manual", "bot_id": "main", "added_by": "MEM_1"},
        ),
        ("github.verify_repos_remove", {"repo": "org/dyn", "source": "subscription"}),
        (
            "github.verify_repos_remove",
            {"repo": "org/new", "source": "manual", "bot_id": "main", "added_by": "MEM_1"},
        ),
    ]


def test_github_verify_repo_mutate_params_roundtrip_and_defaults() -> None:
    minimal = GithubVerifyRepoMutateParams.from_dict({"repo": "org/demo"})
    assert minimal == GithubVerifyRepoMutateParams(
        repo="org/demo", source=None, bot_id=None, added_by=None
    )
    assert minimal.to_dict() == {"repo": "org/demo"}

    full = GithubVerifyRepoMutateParams(
        repo="org/demo", source="manual", bot_id="bot-1", added_by="ADMIN_1"
    )
    wire = full.to_dict()
    assert wire == {
        "repo": "org/demo",
        "source": "manual",
        "bot_id": "bot-1",
        "added_by": "ADMIN_1",
    }
    assert GithubVerifyRepoMutateParams.from_dict(wire) == full
