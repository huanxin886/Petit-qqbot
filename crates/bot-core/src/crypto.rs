//! AEAD 凭据加密（`ChaCha20Poly1305`）、HMAC-SHA256 短期签名与常量时间比对工具。
//!
//! 密文统一格式为 `enc:v1:<nonce_hex>:<ct_hex>`，其中 nonce 固定为 12 字节随机值（由
//! `getrandom` 提供 CSPRNG），密钥通过 `Zeroizing` 在 `Drop` 时自动清零。

use std::fmt;

use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::CoreError;

const ENC_PREFIX: &str = "enc:v1:";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

type HmacSha256 = Hmac<Sha256>;

/// 基于 `ChaCha20Poly1305` 的对称 AEAD 加密器（`Debug` 脱敏，`Drop` 清零密钥）。
#[derive(Clone)]
pub struct SecretCipher {
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl SecretCipher {
    /// 使用 32 字节原始密钥构造加密器。
    #[must_use]
    pub fn new(key: [u8; KEY_LEN]) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    /// 从 64 位 hex 或标准/URL-safe Base64 文本解码 32 字节主密钥。
    pub fn from_encoded_key(raw: &str) -> Result<Self, CoreError> {
        let key = decode_32byte_key(raw)?;
        Ok(Self { key })
    }

    /// 使用操作系统 CSPRNG 生成新的 32 字节主密钥。
    pub fn generate_key() -> Result<Zeroizing<[u8; KEY_LEN]>, CoreError> {
        let mut buf = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::getrandom(buf.as_mut())
            .map_err(|err| CoreError::Crypto(format!("failed to gather OS randomness: {err}")))?;
        Ok(buf)
    }

    /// 生成可用于 `HX_QQBOT_MASTER_KEY` 的 64 字符小写 hex 密钥。
    pub fn generate_key_hex() -> Result<Zeroizing<String>, CoreError> {
        let key = Self::generate_key()?;
        Ok(Zeroizing::new(hex::encode(key.as_ref())))
    }

    /// 加密任意字节切片，返回 `enc:v1:<nonce_hex>:<ct_hex>`。
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, CoreError> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|err| CoreError::Crypto(format!("failed to generate AEAD nonce: {err}")))?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.key.as_ref()));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| CoreError::Crypto("AEAD encryption failed".to_owned()))?;

        Ok(format!(
            "{ENC_PREFIX}{}:{}",
            hex::encode(nonce_bytes),
            hex::encode(ciphertext)
        ))
    }

    /// 加密 UTF-8 字符串。
    pub fn encrypt_str(&self, plaintext: &str) -> Result<String, CoreError> {
        self.encrypt(plaintext.as_bytes())
    }

    /// 解密 `enc:v1:<nonce_hex>:<ct_hex>`；任何篡改、截断或密钥不匹配均返回错误。
    pub fn decrypt(&self, encoded: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let rest = encoded.strip_prefix(ENC_PREFIX).ok_or_else(|| {
            CoreError::Crypto("ciphertext missing required `enc:v1:` prefix".to_owned())
        })?;
        let (nonce_hex, ct_hex) = rest
            .split_once(':')
            .ok_or_else(|| CoreError::Crypto("malformed ciphertext format".to_owned()))?;
        if ct_hex.contains(':') {
            return Err(CoreError::Crypto("malformed ciphertext format".to_owned()));
        }

        let nonce_vec = hex::decode(nonce_hex)
            .map_err(|_| CoreError::Crypto("invalid nonce hex encoding".to_owned()))?;
        if nonce_vec.len() != NONCE_LEN {
            return Err(CoreError::Crypto(format!(
                "invalid nonce length: expected {NONCE_LEN}, got {}",
                nonce_vec.len()
            )));
        }

        let ct = hex::decode(ct_hex)
            .map_err(|_| CoreError::Crypto("invalid ciphertext hex encoding".to_owned()))?;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.key.as_ref()));
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_vec), ct.as_slice())
            .map_err(|_| {
                CoreError::Crypto(
                    "AEAD decryption failed: authentication tag mismatch or wrong key".to_owned(),
                )
            })?;

        Ok(Zeroizing::new(plaintext))
    }

    /// 解密并校验为 UTF-8 字符串，返回自动清零的 `Zeroizing<String>`。
    pub fn decrypt_str(&self, encoded: &str) -> Result<Zeroizing<String>, CoreError> {
        let bytes = self.decrypt(encoded)?;
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| CoreError::Crypto("decrypted plaintext is not valid UTF-8".to_owned()))?;
        Ok(Zeroizing::new(text))
    }
}

impl fmt::Debug for SecretCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretCipher")
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// 解码 32 字节主密钥（支持 64 字符 hex、标准 Base64 与 URL-safe Base64）。
pub fn decode_32byte_key(raw: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Crypto("master key must not be empty".to_owned()));
    }

    let decoded = if trimmed.len() == KEY_LEN * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        Zeroizing::new(
            hex::decode(trimmed)
                .map_err(|_| CoreError::Crypto("invalid hex master key".to_owned()))?,
        )
    } else if let Ok(v) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        Zeroizing::new(v)
    } else if let Ok(v) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed) {
        Zeroizing::new(v)
    } else if let Ok(v) = base64::engine::general_purpose::URL_SAFE.decode(trimmed) {
        Zeroizing::new(v)
    } else if let Ok(v) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed) {
        Zeroizing::new(v)
    } else {
        return Err(CoreError::Crypto(
            "master key must be 32-byte hex (64 chars) or base64 encoded".to_owned(),
        ));
    };

    if decoded.len() != KEY_LEN {
        return Err(CoreError::Crypto(format!(
            "master key must decode to exactly {KEY_LEN} bytes, got {}",
            decoded.len()
        )));
    }

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(decoded.as_slice());
    Ok(out)
}

/// 基于 HMAC-SHA256 的短期签名与常量时间验签器（用于 `/media/{id}?exp=...&sig=...`）。
#[derive(Clone)]
pub struct HmacSigner {
    secret: Zeroizing<Vec<u8>>,
}

impl HmacSigner {
    /// 使用非空密钥构造签名器。
    pub fn new(secret: impl Into<Vec<u8>>) -> Result<Self, CoreError> {
        let secret = Zeroizing::new(secret.into());
        if secret.is_empty() {
            return Err(CoreError::Crypto(
                "HMAC signing secret must not be empty".to_owned(),
            ));
        }
        Ok(Self { secret })
    }

    /// 计算原始负载的 HMAC-SHA256 小写 hex 签名。
    #[must_use]
    pub fn sign_hex(&self, payload: &[u8]) -> String {
        hex::encode(self.compute_tag(payload))
    }

    /// 使用常量时间比对校验 hex 签名。
    #[must_use]
    pub fn verify_hex(&self, payload: &[u8], sig_hex: &str) -> bool {
        let Ok(candidate) = hex::decode(sig_hex.trim()) else {
            return false;
        };
        if candidate.len() != 32 {
            return false;
        }
        let expected = self.compute_tag(payload);
        bool::from(expected.as_slice().ct_eq(candidate.as_slice()))
    }

    /// 为富媒体公网访问路径生成签名（规范化拼接 `media_id\nexp_unix` 防止字段边界混淆）。
    #[must_use]
    pub fn sign_media_url(&self, media_id: &str, exp_unix: i64) -> String {
        let payload = format!("{media_id}\n{exp_unix}");
        self.sign_hex(payload.as_bytes())
    }

    /// 校验富媒体公网访问 URL 的过期时间与 HMAC 签名。
    #[must_use]
    pub fn verify_media_url(
        &self,
        media_id: &str,
        exp_unix: i64,
        sig_hex: &str,
        now_unix: i64,
    ) -> bool {
        if exp_unix < now_unix {
            return false;
        }
        let payload = format!("{media_id}\n{exp_unix}");
        self.verify_hex(payload.as_bytes(), sig_hex)
    }

    fn compute_tag(&self, payload: &[u8]) -> [u8; 32] {
        // HMAC-SHA256 接受任意长度密钥，new_from_slice 不会失败。
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.secret.as_slice())
            .expect("HMAC accepts any key size");
        mac.update(payload);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(result.as_slice());
        out
    }
}

impl fmt::Debug for HmacSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSigner")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// 计算字节切片的 SHA-256 小写 hex 摘要。
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// 生成 `byte_len` 字节的 CSPRNG 小写 hex 字符串。
pub fn random_hex(byte_len: usize) -> Result<String, CoreError> {
    let mut buf = Zeroizing::new(vec![0u8; byte_len]);
    getrandom::getrandom(buf.as_mut())
        .map_err(|err| CoreError::Crypto(format!("failed to generate random bytes: {err}")))?;
    Ok(hex::encode(buf.as_slice()))
}

/// 对两个可能不等长的敏感字符串执行常量时间相等比对（先 SHA-256 归一长度避免长度时序侧信道）。
#[must_use]
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    bool::from(da.as_slice().ct_eq(db.as_slice())) && a.len() == b.len()
}
