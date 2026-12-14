//! 群聊 / 单聊大文件分片上传（`upload_prepare` → 预签名 PUT → `upload_part_finish` → `files` 合并）模型。
//!
//! 协议出处：QQ 机器人官方文档「富媒体分片上传」（bot.q.qq.com，2026-08/10 版）。
//! 官方响应里的数值字段（`block_size`、`index`、`concurrency` 等）在不同网关版本里时而是字符串、
//! 时而是整数，因此全部走宽松反序列化，避免一次灰度变更就让整条上传链路失败。

use serde::{Deserialize, Deserializer, Serialize};

use crate::media::FileType;
use crate::serde_helpers::{deserialize_flexible_string, deserialize_u64_flexible};

/// `md5_10m` 字段的取样长度：文件前 10002432 字节（官方定义，不是 10 MiB = 10485760）。
pub const MD5_10M_PREFIX_BYTES: u64 = 10_002_432;

/// `POST /v2/groups/{group_openid}/upload_prepare` 请求体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadPrepareRequest {
    pub file_type: FileType,
    /// 文件总字节数（官方要求字符串）。
    pub file_size: String,
    pub file_name: String,
    /// 全文件 MD5（小写 hex）。
    pub md5: String,
    /// 全文件 SHA1（小写 hex）。
    pub sha1: String,
    /// 前 [`MD5_10M_PREFIX_BYTES`] 字节的 MD5；文件更小时等于全文件 MD5。
    pub md5_10m: String,
}

/// 单个分片的预签名上传目标。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadPart {
    /// 分片序号（从 0 开始）。
    #[serde(deserialize_with = "deserialize_u64_flexible")]
    pub index: u64,
    /// COS 预签名地址（查询串含签名，日志中禁止原样输出）。
    pub presigned_url: String,
    /// 本分片字节数；缺省时由调用方回退到顶层 `block_size`。
    #[serde(default, deserialize_with = "deserialize_opt_u64_flexible")]
    pub block_size: Option<u64>,
}

/// 服务端建议的上传并发与重试参数。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadConfig {
    #[serde(default, deserialize_with = "deserialize_opt_u64_flexible")]
    pub concurrency: Option<u64>,
    /// 单片重试总时长（秒）。
    #[serde(default, deserialize_with = "deserialize_opt_u64_flexible")]
    pub retry_timeout: Option<u64>,
    /// 单片重试间隔（秒）。
    #[serde(default, deserialize_with = "deserialize_opt_u64_flexible")]
    pub retry_delay: Option<u64>,
}

/// `upload_prepare` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadPrepareResponse {
    #[serde(deserialize_with = "deserialize_flexible_string")]
    pub upload_id: String,
    /// 默认分片大小。
    #[serde(default, deserialize_with = "deserialize_opt_u64_flexible")]
    pub block_size: Option<u64>,
    #[serde(default)]
    pub parts: Vec<UploadPart>,
    #[serde(
        default,
        deserialize_with = "crate::serde_helpers::deserialize_lenient_option"
    )]
    pub upload_config: Option<UploadConfig>,
}

/// `POST /v2/groups/{group_openid}/upload_part_finish` 请求体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadPartFinishRequest {
    pub upload_id: String,
    pub part_index: u64,
    /// 本分片实际上传字节数（官方要求字符串）。
    pub block_size: String,
    /// 本分片 MD5（小写 hex）。
    pub md5: String,
}

/// 分片全部完成后的合并请求（复用 `POST /v2/groups/{group_openid}/files`）。
///
/// 与 [`crate::UploadMediaRequest`] 分开定义：合并请求以 `upload_id` 代替 `url`/`file_data`，
/// 合在一个结构里会让旧调用方的「二选一」校验语义变得含糊。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadCompleteRequest {
    pub file_type: FileType,
    pub file_name: String,
    pub upload_id: String,
    /// 固定 `false`：先拿 `file_info`，再由宿主显式发 `msg_type = 7`。
    #[serde(default)]
    pub srv_send_msg: bool,
}

impl UploadCompleteRequest {
    #[must_use]
    pub fn file(file_name: impl Into<String>, upload_id: impl Into<String>) -> Self {
        Self {
            file_type: FileType::File,
            file_name: file_name.into(),
            upload_id: upload_id.into(),
            srv_send_msg: false,
        }
    }
}

fn deserialize_opt_u64_flexible<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid unsigned integer: {n}"))),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(serde_json::Value::String(s)) => {
            s.trim().parse::<u64>().map(Some).map_err(|_| {
                serde::de::Error::custom(format!("invalid unsigned integer string: {s}"))
            })
        }
        Some(other) => Err(serde::de::Error::custom(format!(
            "expected integer or string, got {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_response_accepts_mixed_string_and_int_fields() {
        let raw = r#"{
            "upload_id": "up_1",
            "block_size": "4194304",
            "parts": [
                {"index": 0, "presigned_url": "https://cos.example/a?sig=1", "block_size": "4194304"},
                {"index": "1", "presigned_url": "https://cos.example/b?sig=2", "block_size": 1000}
            ],
            "upload_config": {"concurrency": "2", "retry_timeout": 60, "retry_delay": "1"}
        }"#;
        let resp: UploadPrepareResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(resp.upload_id, "up_1");
        assert_eq!(resp.block_size, Some(4_194_304));
        assert_eq!(resp.parts.len(), 2);
        assert_eq!(resp.parts[1].index, 1);
        assert_eq!(resp.parts[1].block_size, Some(1000));
        let cfg = resp.upload_config.unwrap();
        assert_eq!(cfg.concurrency, Some(2));
        assert_eq!(cfg.retry_timeout, Some(60));
        assert_eq!(cfg.retry_delay, Some(1));
    }

    #[test]
    fn prepare_response_tolerates_missing_optional_fields() {
        let raw =
            r#"{"upload_id": 12345, "parts": [{"index": "0", "presigned_url": "https://x/y"}]}"#;
        let resp: UploadPrepareResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(resp.upload_id, "12345");
        assert_eq!(resp.block_size, None);
        assert_eq!(resp.parts[0].block_size, None);
        assert!(resp.upload_config.is_none());
    }

    #[test]
    fn requests_serialize_with_string_sizes() {
        let finish = UploadPartFinishRequest {
            upload_id: "u".to_owned(),
            part_index: 3,
            block_size: "10".to_owned(),
            md5: "abc".to_owned(),
        };
        let v = serde_json::to_value(&finish).unwrap();
        assert_eq!(v["part_index"], 3);
        assert_eq!(v["block_size"], "10");

        let complete = UploadCompleteRequest::file("a.apk", "u");
        let v = serde_json::to_value(&complete).unwrap();
        assert_eq!(v["file_type"], 4);
        assert_eq!(v["srv_send_msg"], false);
        assert_eq!(v["upload_id"], "u");
    }
}
