"""JSON-RPC 2.0 帧编解码与 HTTP/Webhook/Shutdown 线格式模型（由 protocol.py 统一导出）。"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any

from .errors import RpcError

JSONRPC_VERSION = "2.0"
RpcId = str | int


@dataclass(slots=True)
class HttpForwardParams:
    method: str
    path: str
    query: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body_base64: str = ""
    remote_addr: str | None = None

    @property
    def body_bytes(self) -> bytes:
        return base64.b64decode(self.body_base64) if self.body_base64 else b""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HttpForwardParams:
        headers_raw = raw.get("headers") or {}
        return cls(
            method=str(raw["method"]),
            path=str(raw["path"]),
            query=str(raw.get("query", "")),
            headers={str(k): str(v) for k, v in headers_raw.items()},
            body_base64=str(raw.get("body_base64", "")),
            remote_addr=raw.get("remote_addr"),
        )


@dataclass(slots=True)
class HttpForwardResult:
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    body_base64: str = ""

    @classmethod
    def from_bytes(
        cls,
        body: bytes,
        *,
        status: int = 200,
        content_type: str = "application/octet-stream",
        headers: dict[str, str] | None = None,
    ) -> HttpForwardResult:
        merged = dict(headers or {})
        merged.setdefault("content-type", content_type)
        return cls(
            status=int(status),
            headers=merged,
            body_base64=base64.b64encode(body).decode("ascii"),
        )

    @classmethod
    def text(
        cls,
        text: str,
        *,
        status: int = 200,
        content_type: str = "text/plain; charset=utf-8",
        headers: dict[str, str] | None = None,
    ) -> HttpForwardResult:
        return cls.from_bytes(
            text.encode("utf-8"),
            status=status,
            content_type=content_type,
            headers=headers,
        )

    @classmethod
    def json(
        cls,
        payload: Any,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> HttpForwardResult:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        return cls.from_bytes(
            raw,
            status=status,
            content_type="application/json; charset=utf-8",
            headers=headers,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": int(self.status),
            "headers": dict(self.headers),
            "body_base64": self.body_base64,
        }


@dataclass(slots=True)
class WebhookGithubParams:
    delivery_id: str
    event: str
    received_at: str
    payload: Any
    installation_id: int | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WebhookGithubParams:
        return cls(
            delivery_id=str(raw["delivery_id"]),
            event=str(raw["event"]),
            installation_id=raw.get("installation_id"),
            received_at=str(raw["received_at"]),
            payload=raw.get("payload"),
        )


@dataclass(frozen=True, slots=True)
class HostShutdownParams:
    reason: str = ""
    grace_period_ms: int = 5000

    @classmethod
    def from_dict(cls, raw: Any) -> HostShutdownParams:
        if not isinstance(raw, dict):
            return cls()
        # Rust schema 使用 `grace_period_ms`，同时兼容文档草图中的 `grace_ms`
        grace = raw.get("grace_period_ms", raw.get("grace_ms", 5000))
        try:
            grace_int = max(0, int(grace))
        except (TypeError, ValueError):
            grace_int = 5000
        return cls(reason=str(raw.get("reason", "")), grace_period_ms=grace_int)


def _is_valid_rpc_id(value: Any) -> bool:
    # Python 中 bool 是 int 子类，必须显式排除
    return isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))


def encode_request(req_id: RpcId, method: str, params: Any) -> str:
    return json.dumps(
        {"jsonrpc": JSONRPC_VERSION, "id": req_id, "method": method, "params": params},
        ensure_ascii=False,
        separators=(",", ":"),
    )


def encode_response_ok(req_id: RpcId, result: Any) -> str:
    # 即使 result 为 None 也必须显式输出 `"result":null` 以符合 JSON-RPC 2.0
    return json.dumps(
        {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result},
        ensure_ascii=False,
        separators=(",", ":"),
    )


def encode_response_err(req_id: RpcId, error: RpcError) -> str:
    return json.dumps(
        {"jsonrpc": JSONRPC_VERSION, "id": req_id, "error": error.to_dict()},
        ensure_ascii=False,
        separators=(",", ":"),
    )


def parse_rpc_frame(text: str) -> tuple[str, dict[str, Any]]:
    """解析并校验单条 JSON-RPC 2.0 文本帧。

    返回 `("request" | "notification" | "response", frame_dict)`。
    """
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RpcError.parse_error(f"invalid JSON frame: {exc}") from exc

    if not isinstance(obj, dict):
        raise RpcError.invalid_request("JSON-RPC frame must be a JSON object")
    if obj.get("jsonrpc") != JSONRPC_VERSION:
        raise RpcError.invalid_request('`jsonrpc` field must be "2.0"')

    if "method" in obj:
        if not isinstance(obj["method"], str) or not obj["method"]:
            raise RpcError.invalid_request("`method` must be a non-empty string")
        if "id" in obj and obj["id"] is not None:
            if not _is_valid_rpc_id(obj["id"]):
                raise RpcError.invalid_request("`id` must be a string or integer")
            return "request", obj
        return "notification", obj

    has_result = "result" in obj
    has_error = "error" in obj
    if has_result == has_error:
        raise RpcError.invalid_request(
            "RPC response must contain exactly one of `result` or `error`"
        )
    if not _is_valid_rpc_id(obj.get("id")):
        raise RpcError.invalid_request("RPC response requires valid string or integer `id`")
    return "response", obj
