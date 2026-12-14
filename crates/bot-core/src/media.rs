//! 富媒体安全存储服务（`MediaService`）、可插拔 `MediaBackend` 与短期 HMAC URL 签发。
//!
//! 安全不变量：
//! - `register_local_file` 对插件专属 `data` / `tmp` 目录与目标文件同时执行 `canonicalize`，
//!   拦截 `..` 路径穿越与指向目录外的 symlink / junction。
//! - 严格 `Content-Type` 白名单（`png`/`jpg`/`webp`/`gif`/`mp4`/`silk`/`pdf`/`txt`）。
//! - `resolve_file_info` 命中 `(bot_id, target_key, sha256, file_type)` 缓存直接复用；未命中通过
//!   `QqClient` 以 `srv_send_msg = false` 上传并回写 `ttl - 30s` 缓存，避免重复上传与误扣主动配额。

use std::fmt;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use bot_rpc_schema::{MediaPublicUrlResult, MediaRegisterFileParams, MediaRegisterFileResult};
use chrono::Utc;
use qq_official_client::QqClient;
use qq_official_types::{FileType, MessageTarget};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use crate::config::{MediaConfig, S3MediaConfig};
use crate::crypto::{HmacSigner, sha256_hex};
use crate::error::CoreError;
use crate::store::HostStore;
use crate::store::models::{MediaObjectRecord, unix_to_rfc3339};

/// `MediaBackend` 异步返回类型别名（避免引入额外宏依赖）。
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 可插拔富媒体二进制对象存储后端接口（本地文件系统 / 未来 S3 兼容存储）。
pub trait MediaBackend: Send + Sync + fmt::Debug {
    /// 后端名称标识（用于日志与健康检查）。
    fn backend_name(&self) -> &'static str;

    /// 按内容哈希写入字节，返回后端持久化对象键/路径。
    fn put<'a>(
        &'a self,
        sha256: &'a str,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<String, CoreError>>;

    /// 读取指定对象键/路径的完整字节。
    fn get<'a>(&'a self, object_key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, CoreError>>;

    /// 判断对象是否存在。
    fn exists<'a>(&'a self, object_key: &'a str) -> BoxFuture<'a, Result<bool, CoreError>>;

    /// 删除指定对象（不存在时幂等返回 `Ok(())`）。
    fn delete<'a>(&'a self, object_key: &'a str) -> BoxFuture<'a, Result<(), CoreError>>;
}

/// 基于本地文件系统的内容寻址存储后端（`<root>/<sha256[0..2]>/<sha256>`）。
#[derive(Debug, Clone)]
pub struct LocalMediaBackend {
    root_dir: PathBuf,
}

impl LocalMediaBackend {
    /// 创建本地媒体存储后端并在必要时初始化根目录。
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self, CoreError> {
        let root_dir = root_dir.into();
        std::fs::create_dir_all(&root_dir)?;
        Ok(Self { root_dir })
    }

    fn resolve_object_path(&self, sha256: &str) -> Result<(String, PathBuf), CoreError> {
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CoreError::Media("invalid sha256 object key".to_owned()));
        }
        let shard = &sha256[..2];
        let rel = format!("{shard}/{sha256}");
        Ok((rel, self.root_dir.join(shard).join(sha256)))
    }
}

impl MediaBackend for LocalMediaBackend {
    fn backend_name(&self) -> &'static str {
        "local"
    }

    fn put<'a>(
        &'a self,
        sha256: &'a str,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<String, CoreError>> {
        Box::pin(async move {
            let (rel, dest) = self.resolve_object_path(sha256)?;
            if let Some(parent) = dest.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }

            // 内容按 SHA-256 寻址：若目标已存在则跳过覆盖，同时规避 Windows 上 rename 覆盖既有文件失败的坑。
            if let Ok(meta) = tokio::fs::metadata(&dest).await {
                if meta.is_file() && meta.len() == u64::try_from(bytes.len()).unwrap_or(u64::MAX) {
                    return Ok(rel);
                }
            }

            let tmp_path = dest.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
            tokio::fs::write(&tmp_path, bytes).await?;
            if let Err(err) = tokio::fs::rename(&tmp_path, &dest).await {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                if let Ok(meta) = tokio::fs::metadata(&dest).await {
                    if meta.is_file() {
                        return Ok(rel);
                    }
                }
                return Err(CoreError::Io(err));
            }
            Ok(rel)
        })
    }

    fn get<'a>(&'a self, object_key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        Box::pin(async move {
            let path = self.safe_join_key(object_key)?;
            tokio::fs::read(&path).await.map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    CoreError::NotFound(format!("media object blob `{object_key}` missing"))
                } else {
                    CoreError::Io(err)
                }
            })
        })
    }

    fn exists<'a>(&'a self, object_key: &'a str) -> BoxFuture<'a, Result<bool, CoreError>> {
        Box::pin(async move {
            let path = self.safe_join_key(object_key)?;
            Ok(tokio::fs::metadata(&path).await.is_ok_and(|m| m.is_file()))
        })
    }

    fn delete<'a>(&'a self, object_key: &'a str) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move {
            let path = self.safe_join_key(object_key)?;
            match tokio::fs::remove_file(&path).await {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(CoreError::Io(err)),
            }
        })
    }
}

impl LocalMediaBackend {
    fn safe_join_key(&self, object_key: &str) -> Result<PathBuf, CoreError> {
        let Some((shard, hash)) = object_key.split_once('/') else {
            return Err(CoreError::Media(format!(
                "invalid local media key `{object_key}`"
            )));
        };
        if shard.len() != 2
            || hash.len() != 64
            || !shard.bytes().all(|b| b.is_ascii_hexdigit())
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
            || !hash.starts_with(shard)
        {
            return Err(CoreError::Media(format!(
                "invalid local media key `{object_key}`"
            )));
        }
        Ok(self.root_dir.join(shard).join(hash))
    }
}

/// `[media.s3]` 可插拔对象存储后端占位实现（预留配置与接口契约，暂不引入重型云 SDK）。
#[derive(Debug, Clone)]
pub struct S3MediaBackendPlaceholder {
    config: S3MediaConfig,
}

impl S3MediaBackendPlaceholder {
    #[must_use]
    pub fn new(config: S3MediaConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &S3MediaConfig {
        &self.config
    }
}

impl MediaBackend for S3MediaBackendPlaceholder {
    fn backend_name(&self) -> &'static str {
        "s3-placeholder"
    }

    fn put<'a>(
        &'a self,
        _sha256: &'a str,
        _bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<String, CoreError>> {
        Box::pin(async move {
            Err(CoreError::Media(format!(
                "S3 media backend (bucket=`{}`) is a placeholder and not enabled in this build",
                self.config.bucket
            )))
        })
    }

    fn get<'a>(&'a self, _object_key: &'a str) -> BoxFuture<'a, Result<Vec<u8>, CoreError>> {
        Box::pin(async move {
            Err(CoreError::Media(
                "S3 media backend is not enabled in this build".to_owned(),
            ))
        })
    }

    fn exists<'a>(&'a self, _object_key: &'a str) -> BoxFuture<'a, Result<bool, CoreError>> {
        Box::pin(async move { Ok(false) })
    }

    fn delete<'a>(&'a self, _object_key: &'a str) -> BoxFuture<'a, Result<(), CoreError>> {
        Box::pin(async move { Ok(()) })
    }
}

/// 宿主富媒体核心服务。
#[derive(Clone)]
pub struct MediaService {
    store: HostStore,
    backend: Arc<dyn MediaBackend>,
    signer: HmacSigner,
    config: MediaConfig,
    public_base_url: Option<String>,
}

impl fmt::Debug for MediaService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaService")
            .field("backend", &self.backend.backend_name())
            .field("config", &self.config)
            .field("public_base_url", &self.public_base_url)
            .finish()
    }
}

impl MediaService {
    /// 构造富媒体服务实例。
    #[must_use]
    pub fn new(
        store: HostStore,
        backend: Arc<dyn MediaBackend>,
        signer: HmacSigner,
        config: MediaConfig,
        public_base_url: Option<String>,
    ) -> Self {
        let normalized_base = public_base_url
            .map(|u| u.trim().trim_end_matches('/').to_owned())
            .filter(|u| !u.is_empty());
        Self {
            store,
            backend,
            signer,
            config,
            public_base_url: normalized_base,
        }
    }

    /// 校验并存储原始字节，支持同一插件内按 `sha256 + file_type` 自动去重。
    pub async fn store_bytes(
        &self,
        plugin_id: &str,
        bytes: &[u8],
        file_type: FileType,
        filename: Option<&str>,
        content_type: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<MediaRegisterFileResult, CoreError> {
        if bytes.is_empty() {
            return Err(CoreError::Media(
                "media payload must not be empty".to_owned(),
            ));
        }
        let size_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size_bytes > self.config.max_upload_bytes {
            return Err(CoreError::Media(format!(
                "media size {size_bytes} bytes exceeds limit {} bytes",
                self.config.max_upload_bytes
            )));
        }

        let normalized_ct = normalize_allowed_content_type(content_type)?;
        let safe_name = sanitize_filename(filename, normalized_ct);
        let digest = sha256_hex(bytes);
        let now = Utc::now().timestamp();

        if let Some(existing) = self
            .store
            .find_media_by_plugin_sha256(plugin_id, &digest, file_type.as_u8(), now)
            .await?
        {
            let ttl_compatible = ttl_seconds != Some(0) || existing.expires_at.is_none();
            if ttl_compatible && self.backend.exists(&existing.local_path).await? {
                return Ok(MediaRegisterFileResult {
                    media_id: existing.media_id,
                    size_bytes: existing.size_bytes,
                    sha256: existing.sha256,
                    expires_at: existing.expires_at.map(unix_to_rfc3339),
                });
            }
        }

        let local_path = self.backend.put(&digest, bytes).await?;
        let ttl = ttl_seconds.unwrap_or(self.config.default_object_ttl_secs);
        let expires_at = if ttl > 0 {
            Some(now.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX)))
        } else {
            None
        };
        let media_id = format!("med_{}", Uuid::new_v4().simple());

        let record = MediaObjectRecord {
            media_id: media_id.clone(),
            plugin_id: plugin_id.to_owned(),
            sha256: digest.clone(),
            filename: safe_name,
            content_type: normalized_ct.to_owned(),
            file_type: file_type.as_u8(),
            size_bytes,
            local_path,
            created_at: now,
            expires_at,
        };
        self.store.insert_media_object(record).await?;

        Ok(MediaRegisterFileResult {
            media_id,
            size_bytes,
            sha256: digest,
            expires_at: expires_at.map(unix_to_rfc3339),
        })
    }

    /// 登记插件本地文件，严格拒绝符号链接并校验其真实路径位于插件专属 `data` 或 `tmp` 目录内，
    /// 对已打开文件句柄执行有界读取（`take(max_bytes + 1)`）。
    pub async fn register_local_file(
        &self,
        plugin_id: &str,
        allowed_data_dir: &Path,
        allowed_tmp_dir: &Path,
        params: &MediaRegisterFileParams,
    ) -> Result<MediaRegisterFileResult, CoreError> {
        self.register_local_file_with_limit(
            plugin_id,
            allowed_data_dir,
            allowed_tmp_dir,
            params,
            None,
        )
        .await
    }

    /// 登记插件本地文件并叠加单插件上限（取宿主 `max_upload_bytes` 与 `max_bytes_override` 最小值）。
    pub async fn register_local_file_with_limit(
        &self,
        plugin_id: &str,
        allowed_data_dir: &Path,
        allowed_tmp_dir: &Path,
        params: &MediaRegisterFileParams,
        max_bytes_override: Option<u64>,
    ) -> Result<MediaRegisterFileResult, CoreError> {
        let raw_path = params.path.trim();
        if raw_path.is_empty() || raw_path.contains('\0') {
            return Err(CoreError::Media(
                "media file path must not be empty or contain NUL".to_owned(),
            ));
        }

        let effective_max = max_bytes_override.map_or(self.config.max_upload_bytes, |m| {
            self.config.max_upload_bytes.min(m)
        });
        let canonical_file = resolve_sandboxed_file(raw_path, allowed_data_dir, allowed_tmp_dir)?;

        let link_meta = tokio::fs::symlink_metadata(&canonical_file).await?;
        if link_meta.file_type().is_symlink() {
            return Err(CoreError::Media(
                "symbolic links are forbidden for media registration".to_owned(),
            ));
        }

        let file = tokio::fs::File::open(&canonical_file).await?;
        let meta = file.metadata().await?;
        if !meta.is_file() {
            return Err(CoreError::Media(
                "registered media path must be a regular file".to_owned(),
            ));
        }
        if meta.len() > effective_max {
            return Err(CoreError::Media(format!(
                "media file size {} bytes exceeds limit {} bytes",
                meta.len(),
                effective_max
            )));
        }

        let inferred_name = params
            .filename
            .as_deref()
            .or_else(|| canonical_file.file_name().and_then(|n| n.to_str()));
        let content_type = match params.content_type.as_deref().map(str::trim) {
            Some(ct) if !ct.is_empty() => ct,
            _ => infer_content_type_from_path(&canonical_file).ok_or_else(|| {
                CoreError::Media(
                    "missing content_type and unable to infer allowed MIME type from file extension"
                        .to_owned(),
                )
            })?,
        };

        // 对已打开句柄执行有界读取 `take(effective_max + 1)`，防范 TOCTOU 并发追加导致内存耗尽。
        let cap_hint = usize::try_from(meta.len().min(effective_max).min(1024 * 1024)).unwrap_or(0);
        let mut bytes = Vec::with_capacity(cap_hint);
        file.take(effective_max.saturating_add(1))
            .read_to_end(&mut bytes)
            .await?;
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if actual_len > effective_max {
            return Err(CoreError::Media(format!(
                "media file size exceeds limit {effective_max} bytes while reading"
            )));
        }

        self.store_bytes(
            plugin_id,
            &bytes,
            params.file_type,
            inferred_name,
            content_type,
            params.ttl_seconds,
        )
        .await
    }

    /// 为指定 `media_id` 签发带 HMAC-SHA256 签名的短期公网访问 URL（校验归属 `plugin_id`）。
    pub async fn create_signed_url_for_plugin(
        &self,
        plugin_id: &str,
        media_id: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<MediaPublicUrlResult, CoreError> {
        let now = Utc::now().timestamp();
        let rec = self.get_active_media(media_id, now).await?;
        if rec.plugin_id != plugin_id {
            return Err(CoreError::Forbidden(format!(
                "media `{media_id}` does not belong to plugin `{plugin_id}`"
            )));
        }
        self.sign_media_record(&rec, ttl_seconds, now)
    }

    /// 为指定 `media_id` 签发带 HMAC-SHA256 签名的短期公网访问 URL（宿主内部调用）。
    pub async fn create_signed_url(
        &self,
        media_id: &str,
        ttl_seconds: Option<u64>,
    ) -> Result<MediaPublicUrlResult, CoreError> {
        let now = Utc::now().timestamp();
        let rec = self.get_active_media(media_id, now).await?;
        self.sign_media_record(&rec, ttl_seconds, now)
    }

    fn sign_media_record(
        &self,
        rec: &MediaObjectRecord,
        ttl_seconds: Option<u64>,
        now: i64,
    ) -> Result<MediaPublicUrlResult, CoreError> {
        let base = self.public_base_url.as_deref().ok_or_else(|| {
            CoreError::Media(
                "server.public_base_url must be configured to issue signed public media URLs"
                    .to_owned(),
            )
        })?;

        const MAX_PERMANENT_SIGNED_TTL_SECS: u64 = 315_360_000; // 10 年（用于 GitHub 评论等永久图床引用）
        let requested = ttl_seconds
            .unwrap_or(self.config.signed_url_ttl_secs)
            .max(1);
        let max_ttl = if rec.expires_at.is_none() && ttl_seconds.is_some() {
            self.config
                .signed_url_ttl_secs
                .max(MAX_PERMANENT_SIGNED_TTL_SECS)
        } else {
            self.config.signed_url_ttl_secs
        };
        let ttl = requested.min(max_ttl);
        let mut exp = now.saturating_add(i64::try_from(ttl).unwrap_or(600));
        if let Some(obj_exp) = rec.expires_at {
            exp = exp.min(obj_exp);
        }

        let sig = self.signer.sign_media_url(&rec.media_id, exp);
        let url = format!("{base}/media/{}?exp={exp}&sig={sig}", rec.media_id);
        Ok(MediaPublicUrlResult {
            url,
            expires_at: unix_to_rfc3339(exp),
        })
    }

    /// 常量时间校验签名 URL 参数并读取对应的媒体元数据与字节。
    pub async fn verify_and_load_signed_media(
        &self,
        media_id: &str,
        exp_unix: i64,
        sig_hex: &str,
    ) -> Result<(MediaObjectRecord, Vec<u8>), CoreError> {
        self.verify_and_load_signed_media_at(media_id, exp_unix, sig_hex, Utc::now().timestamp())
            .await
    }

    /// 使用显式时间戳校验签名 URL（便于单测确定性验证过期场景）。
    pub async fn verify_and_load_signed_media_at(
        &self,
        media_id: &str,
        exp_unix: i64,
        sig_hex: &str,
        now_unix: i64,
    ) -> Result<(MediaObjectRecord, Vec<u8>), CoreError> {
        if !self
            .signer
            .verify_media_url(media_id, exp_unix, sig_hex, now_unix)
        {
            return Err(CoreError::Media(
                "invalid or expired media URL signature".to_owned(),
            ));
        }
        let rec = self.get_active_media(media_id, now_unix).await?;
        let bytes = self.backend.get(&rec.local_path).await?;
        Ok((rec, bytes))
    }

    /// 查缓存换取 QQ OpenAPI v2 `file_info`；未命中时以 `srv_send_msg = false` 上传并回写 `ttl - 30s` 缓存。
    pub async fn resolve_file_info(
        &self,
        bot_id: &str,
        target: &MessageTarget,
        media_id: &str,
        qq_client: &QqClient,
    ) -> Result<String, CoreError> {
        let now = Utc::now().timestamp();
        let rec = self.get_active_media(media_id, now).await?;
        let target_key = target.target_key();

        if let Some(cached) = self
            .store
            .get_cached_file_info(bot_id, &target_key, &rec.sha256, rec.file_type, now)
            .await?
        {
            return Ok(cached);
        }

        let file_type = FileType::try_from(rec.file_type)
            .map_err(|v| CoreError::Media(format!("invalid stored file_type `{v}`")))?;
        let bytes = self.backend.get(&rec.local_path).await?;

        let uploaded = match target {
            MessageTarget::Group { group_openid } => {
                qq_client
                    .upload_group_bytes(group_openid, file_type, &bytes)
                    .await?
            }
            MessageTarget::C2c { openid } => {
                qq_client
                    .upload_c2c_bytes(openid, file_type, &bytes)
                    .await?
            }
            MessageTarget::Channel { .. } | MessageTarget::DirectMessage { .. } => {
                return Err(CoreError::Media(
                    "channel/DM targets do not support v2 file_info upload; use signed public URL instead"
                        .to_owned(),
                ));
            }
        };

        if uploaded.file_info.is_empty() {
            return Err(CoreError::Media(
                "QQ upload API returned empty file_info".to_owned(),
            ));
        }

        // 提前 30 秒过期，避免临界时刻发信携带腾讯侧刚失效的 file_info。
        let effective_ttl = uploaded.ttl.saturating_sub(30);
        if effective_ttl > 0 {
            let expires_at = now.saturating_add(i64::try_from(effective_ttl).unwrap_or(0));
            self.store
                .upsert_cached_file_info(
                    bot_id,
                    &target_key,
                    &rec.sha256,
                    rec.file_type,
                    &uploaded.file_info,
                    expires_at,
                )
                .await?;
        }

        Ok(uploaded.file_info)
    }

    /// 清理已过期的媒体元数据、孤儿磁盘文件与 `file_info` 缓存，返回删除的媒体条数。
    pub async fn cleanup_expired(&self, now_unix: i64) -> Result<usize, CoreError> {
        let expired = self.store.list_expired_media_objects(now_unix, 500).await?;
        let mut removed = 0usize;
        for rec in expired {
            let is_orphan = self
                .store
                .delete_media_object_check_orphan(&rec.media_id, &rec.local_path)
                .await?;
            if is_orphan {
                self.backend.delete(&rec.local_path).await?;
            }
            removed += 1;
        }
        let _ = self.store.cleanup_expired_file_info(now_unix).await?;
        Ok(removed)
    }

    async fn get_active_media(
        &self,
        media_id: &str,
        now_unix: i64,
    ) -> Result<MediaObjectRecord, CoreError> {
        let rec = self
            .store
            .get_media_object(media_id)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("media `{media_id}` not found")))?;
        if rec.expires_at.is_some_and(|exp| exp <= now_unix) {
            return Err(CoreError::NotFound(format!(
                "media `{media_id}` has expired"
            )));
        }
        Ok(rec)
    }
}

/// 严格校验并规范化白名单 `Content-Type`。
pub fn normalize_allowed_content_type(raw: &str) -> Result<&'static str, CoreError> {
    let base = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "image/png" => Ok("image/png"),
        "image/jpeg" | "image/jpg" => Ok("image/jpeg"),
        "image/webp" => Ok("image/webp"),
        "image/gif" => Ok("image/gif"),
        "video/mp4" => Ok("video/mp4"),
        "audio/silk" => Ok("audio/silk"),
        "application/pdf" => Ok("application/pdf"),
        "text/plain" => Ok("text/plain"),
        other => Err(CoreError::Media(format!(
            "unsupported media content_type `{other}`; allowed: png/jpg/webp/gif/mp4/silk/pdf/txt"
        ))),
    }
}

fn infer_content_type_from_path(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "mp4" => Some("video/mp4"),
        "silk" => Some("audio/silk"),
        "pdf" => Some("application/pdf"),
        "txt" => Some("text/plain"),
        _ => None,
    }
}

fn sanitize_filename(raw: Option<&str>, content_type: &str) -> String {
    let candidate = raw
        .and_then(|s| Path::new(s).file_name())
        .and_then(|n| n.to_str())
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | '"' | '\''))
                .take(120)
                .collect::<String>()
        })
        .filter(|s| !s.trim().is_empty());

    if let Some(name) = candidate {
        return name;
    }
    let ext = match content_type {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "video/mp4" => "mp4",
        "audio/silk" => "silk",
        "application/pdf" => "pdf",
        _ => "txt",
    };
    format!("media.{ext}")
}

fn resolve_sandboxed_file(
    raw_path: &str,
    allowed_data_dir: &Path,
    allowed_tmp_dir: &Path,
) -> Result<PathBuf, CoreError> {
    let canon_roots: Vec<PathBuf> = [allowed_tmp_dir, allowed_data_dir]
        .into_iter()
        .filter_map(|dir| std::fs::canonicalize(dir).ok())
        .collect();

    if canon_roots.is_empty() {
        return Err(CoreError::Media(
            "plugin data/tmp directories do not exist on host".to_owned(),
        ));
    }

    let input = Path::new(raw_path);
    // 相对路径优先按插件 `tmp` 目录解析，其次 `data` 目录；使用 `symlink_metadata` 识别悬空或指向目标的符号链接。
    let (candidate, rel_check) = if input.is_absolute() {
        let base_match = [allowed_tmp_dir, allowed_data_dir]
            .into_iter()
            .find_map(|root| {
                input
                    .strip_prefix(root)
                    .ok()
                    .map(|rel| (root, rel.to_path_buf()))
            })
            .or_else(|| {
                canon_roots.iter().find_map(|root| {
                    input
                        .strip_prefix(root)
                        .ok()
                        .map(|rel| (root.as_path(), rel.to_path_buf()))
                })
            });
        (input.to_path_buf(), base_match)
    } else {
        let in_tmp = allowed_tmp_dir.join(input);
        if std::fs::symlink_metadata(&in_tmp).is_ok() {
            (in_tmp, Some((allowed_tmp_dir, input.to_path_buf())))
        } else {
            (
                allowed_data_dir.join(input),
                Some((allowed_data_dir, input.to_path_buf())),
            )
        }
    };

    // 显式拒绝目标文件本身及沙箱内任意中间目录组件为符号链接（即便链接目标仍在沙箱内也不放行）。
    let target_lmeta = std::fs::symlink_metadata(&candidate).map_err(|err| {
        CoreError::Media(format!("cannot inspect media file `{raw_path}`: {err}"))
    })?;
    if target_lmeta.file_type().is_symlink() {
        return Err(CoreError::Media(format!(
            "media file `{raw_path}` is a symbolic link and is forbidden"
        )));
    }
    if let Some((root, rel)) = rel_check {
        let mut cursor = root.to_path_buf();
        for comp in rel.components() {
            if let Component::Normal(seg) = comp {
                cursor.push(seg);
                let lmeta = std::fs::symlink_metadata(&cursor).map_err(|err| {
                    CoreError::Media(format!("cannot inspect media path `{raw_path}`: {err}"))
                })?;
                if lmeta.file_type().is_symlink() {
                    return Err(CoreError::Media(format!(
                        "media path `{raw_path}` traverses a symbolic link and is forbidden"
                    )));
                }
            }
        }
    }

    // 同时对根目录与目标文件 canonicalize，彻底穿透 `..`、符号链接与 Windows junction。
    let canonical_target = std::fs::canonicalize(&candidate).map_err(|err| {
        CoreError::Media(format!("cannot resolve media file `{raw_path}`: {err}"))
    })?;

    if !canon_roots
        .iter()
        .any(|root| canonical_target.starts_with(root))
    {
        return Err(CoreError::Media(format!(
            "media file `{raw_path}` escapes allowed plugin data/tmp directories"
        )));
    }

    Ok(canonical_target)
}
