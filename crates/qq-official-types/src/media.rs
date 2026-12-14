//! 富媒体上传请求与响应模型。

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ValidationError;

/// QQ OpenAPI v2 富媒体文件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FileType {
    /// 图片（png/jpg）。
    Image = 1,
    /// 视频（mp4）。
    Video = 2,
    /// 语音（silk）。
    Voice = 3,
    /// 文件（暂部分场景开放）。
    File = 4,
}

impl FileType {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for FileType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Image),
            2 => Ok(Self::Video),
            3 => Ok(Self::Voice),
            4 => Ok(Self::File),
            other => Err(other),
        }
    }
}

impl Serialize for FileType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for FileType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u8::deserialize(deserializer)?;
        Self::try_from(raw)
            .map_err(|v| serde::de::Error::custom(format!("unsupported QQ FileType: {v}")))
    }
}

/// 上传富媒体请求（`POST /v2/groups/{id}/files` 与 `/v2/users/{id}/files`）。
///
/// `srv_send_msg` 默认为 `false`：先换取 `file_info`，再由调用方通过被动/主动发信接口显式发出，
/// 避免直接占用主动消息配额。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadMediaRequest {
    pub file_type: FileType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Base64 编码的原始文件字节（与 `url` 二选一）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_data: Option<String>,
    /// 是否由腾讯服务端直接发送（默认 `false`）。
    #[serde(default)]
    pub srv_send_msg: bool,
}

impl UploadMediaRequest {
    /// 通过公网 URL 上传富媒体（`srv_send_msg = false`）。
    #[must_use]
    pub fn from_url(file_type: FileType, url: impl Into<String>) -> Self {
        Self {
            file_type,
            url: Some(url.into()),
            file_data: None,
            srv_send_msg: false,
        }
    }

    /// 通过 Base64 内容上传富媒体（`srv_send_msg = false`）。
    #[must_use]
    pub fn from_base64(file_type: FileType, file_data: impl Into<String>) -> Self {
        Self {
            file_type,
            url: None,
            file_data: Some(file_data.into()),
            srv_send_msg: false,
        }
    }

    /// 校验至少提供 `url` 或 `file_data` 之一。
    pub fn validate(&self) -> Result<(), ValidationError> {
        let has_url = self.url.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_data = self
            .file_data
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_url && !has_data {
            return Err(ValidationError::MissingMediaSource);
        }
        Ok(())
    }
}

/// 富媒体上传响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadMediaResponse {
    #[serde(default)]
    pub file_uuid: String,
    /// 发信时放入 `media.file_info` 的不透明凭证。
    #[serde(default)]
    pub file_info: String,
    /// `file_info` 有效期（秒）。
    #[serde(default)]
    pub ttl: u64,
    /// 当 `srv_send_msg = true` 时返回的消息 ID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}
