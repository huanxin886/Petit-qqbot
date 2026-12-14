"""纯标准库认证加密与米游社凭据脱敏封装。

安全红线：
- 用户米游社 Cookie / SToken 在写入宿主 KV 前必须经本模块加密（Encrypt-then-MAC：
  SHA-256 CTR 流密码 + 随机 16 字节 nonce + HMAC-SHA256 常量时间验签）。
- 密钥优先取自 `PETIT_COOKIE_ENC_KEY`，未配置时于 `BOT_PLUGIN_DATA_DIR/.cookie.key`
  自动生成 32 字节随机密钥并尝试设为 `0600` 权限。
- 严禁在日志、异常消息或返回值中回显明文 Cookie、SToken 或主密钥。
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import os
import secrets
import struct
from pathlib import Path

_VERSION_PREFIX = "enc:v1:"
_NONCE_LEN = 16
_MAC_LEN = 32
_KEY_LEN = 32
_KEY_FILE_NAME = ".cookie.key"
_UID_KEYS = ("ltuid_v2", "ltuid", "account_id_v2", "account_id", "stuid")
_TOKEN_FLAG_NAMES = (
    ("stoken", "SToken"),
    ("ltoken_v2", "LToken"),
    ("ltoken", "LToken"),
    ("cookie_token_v2", "CookieToken"),
    ("cookie_token", "CookieToken"),
)


class CryptoError(ValueError):
    """认证加密或密文验签失败（绝不包含明文或密钥内容）。"""


def _derive_key_bytes(raw_spec: str) -> bytes:
    cleaned = raw_spec.strip()
    if not cleaned:
        raise CryptoError("encryption key must not be empty")
    if len(cleaned) == 64:
        with contextlib.suppress(ValueError):
            return bytes.fromhex(cleaned)
    with contextlib.suppress(Exception):
        decoded = base64.b64decode(cleaned, validate=True)
        if len(decoded) == _KEY_LEN:
            return decoded
    # 任意口令经域分离 SHA-256 归一为 32 字节密钥
    return hashlib.sha256(b"petit-planet:key-kdf:v1:" + cleaned.encode("utf-8")).digest()


def _ctr_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """基于 SHA-256 计数器模式生成与明文等长的伪随机密钥流。"""
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        block = hashlib.sha256(enc_key + nonce + struct.pack(">I", counter)).digest()
        blocks.extend(block)
        counter += 1
    return bytes(blocks[:length])


class CookieCryptoBox:
    """米游社 Cookie 认证加密盒（不暴露主密钥，repr 严格脱敏）。"""

    def __init__(self, master_key: bytes) -> None:
        if len(master_key) != _KEY_LEN:
            raise CryptoError("master key must be exactly 32 bytes")
        # 域分离派生独立加密子密钥与 MAC 子密钥
        self._enc_key = hmac.new(master_key, b"petit-planet:cookie-enc:v1", hashlib.sha256).digest()
        self._mac_key = hmac.new(master_key, b"petit-planet:cookie-mac:v1", hashlib.sha256).digest()

    def __repr__(self) -> str:
        return "CookieCryptoBox(key='[REDACTED]')"

    @classmethod
    def from_env_or_dir(
        cls,
        data_dir: Path,
        *,
        env_key: str | None = None,
    ) -> CookieCryptoBox:
        """优先读取 `PETIT_COOKIE_ENC_KEY`，未配置则在插件数据目录加载/生成 `0600` 密钥文件。"""
        raw = env_key if env_key is not None else os.environ.get("PETIT_COOKIE_ENC_KEY")
        if raw and raw.strip():
            return cls(_derive_key_bytes(raw))

        data_dir.mkdir(parents=True, exist_ok=True)
        key_path = data_dir / _KEY_FILE_NAME
        if key_path.is_file():
            stored = key_path.read_text(encoding="utf-8").strip()
            return cls(_derive_key_bytes(stored))

        fresh = secrets.token_bytes(_KEY_LEN)
        key_hex = fresh.hex()
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, key_hex.encode("ascii"))
        finally:
            os.close(fd)
        with contextlib.suppress(OSError):
            os.chmod(key_path, 0o600)
        return cls(fresh)

    def _compute_mac(self, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        header = b"v1" + struct.pack(">I", len(aad)) + aad + nonce
        return hmac.new(self._mac_key, header + ciphertext, hashlib.sha256).digest()

    def encrypt(self, plaintext: str, *, aad: str = "") -> str:
        """加密明文字符串，输出 `enc:v1:<nonce_hex>:<ct_hex>:<mac_hex>`。"""
        data = plaintext.encode("utf-8")
        nonce = secrets.token_bytes(_NONCE_LEN)
        stream = _ctr_keystream(self._enc_key, nonce, len(data))
        ciphertext = bytes(a ^ b for a, b in zip(data, stream, strict=True))
        mac = self._compute_mac(nonce, ciphertext, aad.encode("utf-8"))
        return f"{_VERSION_PREFIX}{nonce.hex()}:{ciphertext.hex()}:{mac.hex()}"

    def decrypt(self, sealed: str, *, aad: str = "") -> str:
        """常量时间验签后解密密文；密文损坏、被篡改或 AAD 不匹配立即抛 `CryptoError`。"""
        if not isinstance(sealed, str) or not sealed.startswith(_VERSION_PREFIX):
            raise CryptoError("unsupported ciphertext format")
        parts = sealed[len(_VERSION_PREFIX) :].split(":")
        if len(parts) != 3:
            raise CryptoError("malformed ciphertext segments")
        try:
            nonce = bytes.fromhex(parts[0])
            ciphertext = bytes.fromhex(parts[1])
            mac = bytes.fromhex(parts[2])
        except ValueError as exc:
            raise CryptoError("invalid hex encoding in ciphertext") from exc

        if len(nonce) != _NONCE_LEN or len(mac) != _MAC_LEN:
            raise CryptoError("invalid nonce or mac length")

        expected = self._compute_mac(nonce, ciphertext, aad.encode("utf-8"))
        if not hmac.compare_digest(expected, mac):
            raise CryptoError("ciphertext authentication failed")

        stream = _ctr_keystream(self._enc_key, nonce, len(ciphertext))
        plain = bytes(a ^ b for a, b in zip(ciphertext, stream, strict=True))
        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CryptoError("decrypted payload is not valid UTF-8") from exc


def parse_cookie_map(raw_cookie: str) -> dict[str, str]:
    """解析并清洗 Cookie 字符串（剥离 CR/LF 防 HTTP 头注入）。"""
    cleaned = raw_cookie.replace("\r", "").replace("\n", "").strip()
    result: dict[str, str] = {}
    for seg in cleaned.split(";"):
        part = seg.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        key, val = k.strip(), v.strip()
        if key and val:
            result[key] = val
    return result


def format_cookie_map(items: dict[str, str]) -> str:
    """将键值对规范化为单行 HTTP Cookie 头值。"""
    pairs = []
    for k, v in items.items():
        ck = k.replace("\r", "").replace("\n", "").replace(";", "").strip()
        cv = v.replace("\r", "").replace("\n", "").replace(";", "").strip()
        if ck and cv:
            pairs.append(f"{ck}={cv}")
    return "; ".join(pairs)


def extract_cookie_uid(raw_cookie: str) -> str | None:
    """提取米游社通行证数字 UID（供绑定展示，不暴露任何令牌）。"""
    cmap = parse_cookie_map(raw_cookie)
    for key in _UID_KEYS:
        val = cmap.get(key)
        if val and val.isdigit():
            return val
    return None


def mask_id(raw_id: str) -> str:
    """对 UID / 通行证号做中段打码。"""
    s = raw_id.strip()
    if len(s) <= 4:
        return "***"
    return f"{s[:2]}***{s[-2:]}"


def mask_cookie_summary(raw_cookie: str) -> str:
    """生成只含脱敏通行证号与令牌类型标签的展示摘要，绝不泄露令牌值。"""
    cmap = parse_cookie_map(raw_cookie)
    uid = extract_cookie_uid(raw_cookie)
    uid_part = f"通行证 {mask_id(uid)}" if uid else "未知通行证"
    flags: list[str] = []
    for key, label in _TOKEN_FLAG_NAMES:
        if key in cmap and label not in flags:
            flags.append(label)
    token_part = " / ".join(flags) if flags else "无有效令牌"
    return f"{uid_part}（{token_part}）"
