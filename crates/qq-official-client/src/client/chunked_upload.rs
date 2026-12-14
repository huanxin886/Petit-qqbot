//! 群聊大文件分片上传：`upload_prepare` → 预签名 PUT → `upload_part_finish` → `files` 合并。
//!
//! 安全约束：预签名地址指向腾讯 COS，签名已在查询串内，**绝不能**附带 QQ `Authorization` /
//! `X-Union-Appid` 头（否则既泄露 access_token，也可能被 COS 以签名不匹配拒绝）；因此 PUT 走
//! 独立的无鉴权请求，错误信息里也只保留主机名，不回显查询串。

use std::sync::OnceLock;
use std::time::Duration;

use qq_official_types::{
    UploadCompleteRequest, UploadMediaResponse, UploadPartFinishRequest, UploadPrepareRequest,
    UploadPrepareResponse,
};
use reqwest::Method;

use super::{QqClient, validate_path_segment};
use crate::error::QqApiError;

/// 预签名 PUT 失败时最多保留的响应体字符数（COS 错误是 XML，截断足以定位）。
const PRESIGNED_ERROR_BODY_MAX_CHARS: usize = 512;

impl QqClient {
    /// `POST /v2/groups/{group_openid}/upload_prepare`：申请分片上传，返回 `upload_id` 与各分片预签名地址。
    pub async fn group_upload_prepare(
        &self,
        group_openid: &str,
        req: &UploadPrepareRequest,
    ) -> Result<UploadPrepareResponse, QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        let path = format!("/v2/groups/{group_openid}/upload_prepare");
        self.request_json(Method::POST, &path, Some(req)).await
    }

    /// `POST /v2/groups/{group_openid}/upload_part_finish`：登记单个分片已上传完成（响应 `{}`）。
    pub async fn group_upload_part_finish(
        &self,
        group_openid: &str,
        req: &UploadPartFinishRequest,
    ) -> Result<(), QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        let path = format!("/v2/groups/{group_openid}/upload_part_finish");
        self.request_empty(Method::POST, &path, Some(req)).await
    }

    /// `POST /v2/groups/{group_openid}/files`（携带 `upload_id`）：合并分片并换取 `file_info`。
    pub async fn complete_group_chunked_upload(
        &self,
        group_openid: &str,
        req: &UploadCompleteRequest,
    ) -> Result<UploadMediaResponse, QqApiError> {
        validate_path_segment("group_openid", group_openid)?;
        if req.upload_id.trim().is_empty() || req.file_name.trim().is_empty() {
            return Err(QqApiError::InvalidConfig(
                "upload_id and file_name must not be empty".to_owned(),
            ));
        }
        let path = format!("/v2/groups/{group_openid}/files");
        self.request_json(Method::POST, &path, Some(req)).await
    }

    /// 把单个分片原始字节 `PUT` 到 COS 预签名地址（不带任何 QQ 鉴权头）。
    ///
    /// 只接受 `https://`；明文 `http://` 仅放行回环地址，便于本地 mock 测试。
    /// 使用禁用重定向与禁止 `Referer` 的专用客户端，防止 3xx 跳转将签名查询串泄露给第三方。
    pub async fn put_presigned_part(
        &self,
        presigned_url: &str,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<(), QqApiError> {
        let host = validate_presigned_url(presigned_url)?;
        let put_client = presigned_http_client()?;
        let resp = put_client
            .request(Method::PUT, presigned_url)
            .timeout(timeout)
            .body(body)
            .send()
            .await
            // reqwest 错误的 Display 会带完整 URL（含签名查询串），必须剥离。
            .map_err(|err| QqApiError::Http(err.without_url()))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        let raw_body: String = text.chars().take(PRESIGNED_ERROR_BODY_MAX_CHARS).collect();
        Err(QqApiError::Api {
            status: status.as_u16(),
            code: None,
            err_code: None,
            message: format!("presigned part PUT to `{host}` failed"),
            trace_id: None,
            raw_body: (!raw_body.is_empty()).then_some(raw_body),
        })
    }
}

fn presigned_http_client() -> Result<&'static reqwest::Client, QqApiError> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    let res = CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .build()
            .map_err(|e| e.to_string())
    });
    res.as_ref()
        .map_err(|e| QqApiError::InvalidConfig(format!("failed to build presigned client: {e}")))
}

/// 校验预签名地址协议并返回主机名（供日志/错误使用）。
fn validate_presigned_url(raw: &str) -> Result<String, QqApiError> {
    let parsed = reqwest::Url::parse(raw)
        .map_err(|_| QqApiError::InvalidConfig("invalid presigned_url".to_owned()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| QqApiError::InvalidConfig("presigned_url is missing host".to_owned()))?
        .to_owned();
    let loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    match parsed.scheme() {
        "https" => Ok(host),
        "http" if loopback => Ok(host),
        other => Err(QqApiError::InvalidConfig(format!(
            "presigned_url scheme `{other}` is not allowed for host `{host}`"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::validate_presigned_url;

    #[test]
    fn presigned_url_requires_https_except_loopback() {
        assert_eq!(
            validate_presigned_url("https://cos.example.com/a?sig=1").unwrap(),
            "cos.example.com"
        );
        assert!(validate_presigned_url("http://127.0.0.1:9/p").is_ok());
        assert!(validate_presigned_url("http://cos.example.com/a").is_err());
        assert!(validate_presigned_url("ftp://cos.example.com/a").is_err());
        assert!(validate_presigned_url("not a url").is_err());
    }
}
