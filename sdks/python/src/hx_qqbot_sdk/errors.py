"""SDK 类型化异常与 JSON-RPC 2.0 错误模型。

错误码常量严格对齐 `crates/bot-rpc-schema/src/frame.rs::error_codes`。
"""

from __future__ import annotations

from enum import IntEnum
from typing import Any


class ErrorCode(IntEnum):
    """JSON-RPC 2.0 标准错误码与 Hx-qqbot 扩展业务错误码。"""

    PARSE_ERROR = -32700
    INVALID_REQUEST = -32600
    METHOD_NOT_FOUND = -32601
    INVALID_PARAMS = -32602
    INTERNAL_ERROR = -32603

    # 插件未声明或未被授予所需 Capability
    CAPABILITY_DENIED = -32010
    # 握手令牌缺失、过期或 plugin_id 不匹配
    UNAUTHORIZED = -32011
    # 触发宿主本地或上游频控限制
    RATE_LIMITED = -32012
    # QQ 主动/被动消息配额已耗尽
    QUOTA_EXCEEDED = -32013
    # 高危写操作缺少二次确认 confirmation_id
    CONFIRMATION_REQUIRED = -32014
    # QQ 用户尚未绑定外部账号（如 GitHub）
    NOT_BOUND = -32015
    # 指令名、互动前缀或 HTTP 挂载前缀与其他插件冲突
    ROUTE_CONFLICT = -32016


# 顶层模块常量别名，便于与 Rust `error_codes::*` 保持一致的引用风格
PARSE_ERROR = ErrorCode.PARSE_ERROR
INVALID_REQUEST = ErrorCode.INVALID_REQUEST
METHOD_NOT_FOUND = ErrorCode.METHOD_NOT_FOUND
INVALID_PARAMS = ErrorCode.INVALID_PARAMS
INTERNAL_ERROR = ErrorCode.INTERNAL_ERROR
CAPABILITY_DENIED = ErrorCode.CAPABILITY_DENIED
UNAUTHORIZED = ErrorCode.UNAUTHORIZED
RATE_LIMITED = ErrorCode.RATE_LIMITED
QUOTA_EXCEEDED = ErrorCode.QUOTA_EXCEEDED
CONFIRMATION_REQUIRED = ErrorCode.CONFIRMATION_REQUIRED
NOT_BOUND = ErrorCode.NOT_BOUND
ROUTE_CONFLICT = ErrorCode.ROUTE_CONFLICT


class SdkError(Exception):
    """Python Sidecar SDK 基础异常。"""


class ConfigError(SdkError):
    """环境变量缺失或运行时配置非法。"""


class ValidationError(SdkError):
    """卡片或协议载荷未通过硬性约束校验。"""


class ConnectionClosedError(SdkError):
    """宿主 WebSocket 控制通道已关闭。"""


class RpcTimeoutError(SdkError):
    """单次 JSON-RPC 请求在限定时间内未收到宿主响应。"""

    def __init__(self, method: str, timeout_seconds: float) -> None:
        self.method = method
        self.timeout_seconds = timeout_seconds
        super().__init__(f"RPC request `{method}` timed out after {timeout_seconds:.2f}s")


class MediaUploadError(SdkError):
    """通过 HTTP `POST BOT_MEDIA_HTTP_URL` 上传二进制富媒体失败。"""

    def __init__(self, status: int, message: str) -> None:
        self.status = status
        self.message = message
        super().__init__(f"Media upload failed with HTTP {status}: {message}")


class RpcError(SdkError):
    """JSON-RPC 2.0 协议/业务错误对象。"""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        self.code = int(code)
        self.message = str(message)
        self.data = data
        super().__init__(f"JSON-RPC error {self.code}: {self.message}")

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            payload["data"] = self.data
        return payload

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RpcError:
        if not isinstance(raw, dict) or "code" not in raw or "message" not in raw:
            raise ValueError(f"invalid JSON-RPC error object: {raw!r}")
        return cls(code=int(raw["code"]), message=str(raw["message"]), data=raw.get("data"))

    @classmethod
    def parse_error(cls, reason: str) -> RpcError:
        return cls(ErrorCode.PARSE_ERROR, reason)

    @classmethod
    def invalid_request(cls, reason: str) -> RpcError:
        return cls(ErrorCode.INVALID_REQUEST, reason)

    @classmethod
    def method_not_found(cls, method: str) -> RpcError:
        return cls(ErrorCode.METHOD_NOT_FOUND, f"method not found: {method}")

    @classmethod
    def invalid_params(cls, reason: str) -> RpcError:
        return cls(ErrorCode.INVALID_PARAMS, reason)

    @classmethod
    def internal(cls, reason: str) -> RpcError:
        return cls(ErrorCode.INTERNAL_ERROR, reason)

    @classmethod
    def capability_denied(cls, capability: str) -> RpcError:
        return cls(ErrorCode.CAPABILITY_DENIED, f"missing required capability: {capability}")
