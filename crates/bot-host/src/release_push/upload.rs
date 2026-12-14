//! 单群分片上传：`upload_prepare` → 逐片预签名 PUT + `upload_part_finish` → 合并拿 `file_info`。
//!
//! 群文件 `file_info` 不跨群复用（官方约束），所以每个目标群都要完整走一遍。

use std::path::Path;
use std::time::{Duration, Instant};

use futures_util::TryStreamExt as _;
use qq_official_client::{QqApiError, QqClient};
use qq_official_types::{
    FileType, UploadCompleteRequest, UploadPart, UploadPartFinishRequest, UploadPrepareRequest,
};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use super::digest::{FileDigests, md5_hex};
use super::report::ErrorReport;

/// 单片 PUT 最多尝试次数（官方建议）。
const PUT_MAX_ATTEMPTS: u32 = 3;
/// 单次 PUT 超时；分片一般 4~10 MiB，代理慢时也够用。
const PUT_TIMEOUT: Duration = Duration::from_secs(120);
/// `retry_delay` 缺省与上限（秒）。
const DEFAULT_RETRY_DELAY_SECS: u64 = 1;
const MAX_RETRY_DELAY_SECS: u64 = 10;
/// 并发上限：服务端给多少都不超过 4，避免把宿主带宽与内存（每片整片入内存）打满。
const MAX_CONCURRENCY: u64 = 4;
/// BDH 异常（官方说明可重试）。
const QQ_BDH_RETRYABLE: i64 = 40_093_001;
const BDH_MAX_ATTEMPTS: u32 = 3;

/// 上传成功产物。
pub(crate) struct UploadedFile {
    pub file_info: String,
}

/// 计算后的分片读取区间。
#[derive(Debug, Clone, PartialEq, Eq)]
struct PartPlan {
    index: u64,
    offset: u64,
    len: u64,
    url: String,
}

/// 把整份文件按分片上传到群，返回 `file_info`；失败时带出阶段与 QQ 错误码。
pub(crate) async fn upload_file_to_group(
    client: &QqClient,
    group_openid: &str,
    path: &Path,
    file_name: &str,
    digests: &FileDigests,
) -> Result<UploadedFile, ErrorReport> {
    let prepare = UploadPrepareRequest {
        file_type: FileType::File,
        file_size: digests.size.to_string(),
        file_name: file_name.to_owned(),
        md5: digests.md5.clone(),
        sha1: digests.sha1.clone(),
        md5_10m: digests.md5_10m.clone(),
    };
    let prep = retry_bdh(|| client.group_upload_prepare(group_openid, &prepare))
        .await
        .map_err(|e| ErrorReport::from_qq("upload_prepare", &e))?;

    let cfg = prep.upload_config.clone().unwrap_or_default();
    let retry_delay = Duration::from_secs(
        cfg.retry_delay
            .unwrap_or(DEFAULT_RETRY_DELAY_SECS)
            .min(MAX_RETRY_DELAY_SECS),
    );
    let retry_window = cfg
        .retry_timeout
        .filter(|s| *s > 0)
        .map(Duration::from_secs);
    let concurrency =
        usize::try_from(cfg.concurrency.unwrap_or(1).clamp(1, MAX_CONCURRENCY)).unwrap_or(1);

    // 服务端已有同 md5 文件时可能直接返回空 parts（秒传），直接合并即可。
    let plans = plan_parts(&prep.parts, prep.block_size, digests.size)
        .map_err(|msg| ErrorReport::local("upload_plan", msg))?;
    let upload_id = prep.upload_id.as_str();
    futures_util::stream::iter(plans.into_iter().map(Ok::<_, ErrorReport>))
        .try_for_each_concurrent(concurrency, |plan| async move {
            upload_one_part(
                client,
                group_openid,
                upload_id,
                path,
                &plan,
                retry_delay,
                retry_window,
            )
            .await
        })
        .await?;

    let complete = UploadCompleteRequest::file(file_name, upload_id);
    let resp = retry_bdh(|| client.complete_group_chunked_upload(group_openid, &complete))
        .await
        .map_err(|e| ErrorReport::from_qq("upload_complete", &e))?;
    if resp.file_info.trim().is_empty() {
        return Err(ErrorReport::local(
            "upload_complete",
            "QQ returned empty file_info",
        ));
    }
    Ok(UploadedFile {
        file_info: resp.file_info,
    })
}

async fn upload_one_part(
    client: &QqClient,
    group_openid: &str,
    upload_id: &str,
    path: &Path,
    plan: &PartPlan,
    retry_delay: Duration,
    retry_window: Option<Duration>,
) -> Result<(), ErrorReport> {
    let stage = format!("upload_part[{}]", plan.index);
    let bytes = read_range(path, plan.offset, plan.len)
        .await
        .map_err(|e| ErrorReport::local(&stage, format!("read part failed: {e}")))?;
    let md5 = md5_hex(&bytes);
    let started = Instant::now();
    let mut attempt = 0;
    loop {
        attempt += 1;
        match client
            .put_presigned_part(&plan.url, bytes.clone(), PUT_TIMEOUT)
            .await
        {
            Ok(()) => break,
            Err(err) => {
                let out_of_window = retry_window.is_some_and(|w| started.elapsed() >= w);
                // 只记主机与片号：presigned_url 的查询串是临时签名。
                tracing::warn!(
                    group_openid,
                    part = plan.index,
                    attempt,
                    host = %url_host(&plan.url),
                    error = %err,
                    "release_push: presigned part PUT failed"
                );
                if attempt >= PUT_MAX_ATTEMPTS || out_of_window {
                    return Err(ErrorReport::from_qq(stage, &err));
                }
                tokio::time::sleep(retry_delay).await;
            }
        }
    }
    let finish = UploadPartFinishRequest {
        upload_id: upload_id.to_owned(),
        part_index: plan.index,
        block_size: plan.len.to_string(),
        md5,
    };
    retry_bdh(|| client.group_upload_part_finish(group_openid, &finish))
        .await
        .map_err(|e| ErrorReport::from_qq(format!("upload_part_finish[{}]", plan.index), &e))
}

/// 对 QQ 明确标注「可重试」的 BDH 异常做有限重试，其他错误立即返回。
async fn retry_bdh<T, F, Fut>(mut op: F) -> Result<T, QqApiError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, QqApiError>>,
{
    let mut attempt = 0;
    loop {
        attempt += 1;
        match op().await {
            Err(err) if attempt < BDH_MAX_ATTEMPTS && is_bdh_retryable(&err) => {
                tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt))).await;
            }
            other => return other,
        }
    }
}

fn is_bdh_retryable(err: &QqApiError) -> bool {
    matches!(
        err,
        QqApiError::Api {
            code: Some(QQ_BDH_RETRYABLE),
            ..
        } | QqApiError::Api {
            err_code: Some(QQ_BDH_RETRYABLE),
            ..
        }
    )
}

/// 按 index 排序后累加各片 `block_size` 得到偏移；兼容 QQ 实际的 1-based 或文档中的 0-based 连续序号。
fn plan_parts(
    parts: &[UploadPart],
    default_block: Option<u64>,
    file_size: u64,
) -> Result<Vec<PartPlan>, String> {
    let mut sorted: Vec<&UploadPart> = parts.iter().collect();
    sorted.sort_by_key(|p| p.index);
    let base = sorted.first().map_or(0, |p| p.index);
    if base > 1 {
        return Err(format!("non-contiguous part index {base}"));
    }
    let mut offset = 0u64;
    let mut plans = Vec::with_capacity(sorted.len());
    for (pos, part) in sorted.into_iter().enumerate() {
        if part.index != base + pos as u64 {
            return Err(format!("non-contiguous part index {}", part.index));
        }
        let block = part
            .block_size
            .or(default_block)
            .filter(|b| *b > 0)
            .ok_or_else(|| format!("part {} has no block_size", part.index))?;
        if offset >= file_size {
            return Err(format!("part {} starts beyond end of file", part.index));
        }
        let len = block.min(file_size - offset);
        plans.push(PartPlan {
            index: part.index,
            offset,
            len,
            url: part.presigned_url.clone(),
        });
        offset += len;
    }
    if !plans.is_empty() && offset != file_size {
        return Err(format!(
            "parts cover {offset} bytes but file has {file_size} bytes"
        ));
    }
    Ok(plans)
}

async fn read_range(path: &Path, offset: u64, len: u64) -> std::io::Result<Vec<u8>> {
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let len = usize::try_from(len).map_err(|_| std::io::Error::other("part too large"))?;
    let mut buf = vec![0u8; len];
    file.read_exact(&mut buf).await?;
    Ok(buf)
}

pub(crate) fn url_host(raw: &str) -> String {
    reqwest::Url::parse(raw)
        .ok()
        .and_then(|u| u.host_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "<invalid>".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(index: u64, block: Option<u64>) -> UploadPart {
        UploadPart {
            index,
            presigned_url: format!("https://cos.example/{index}?sig=x"),
            block_size: block,
        }
    }

    #[test]
    fn plans_offsets_and_truncates_last_part_for_0_or_1_based() {
        let parts = vec![part(1, Some(4)), part(0, Some(4)), part(2, None)];
        let plans = plan_parts(&parts, Some(4), 10).unwrap();
        let ranges: Vec<(u64, u64)> = plans.iter().map(|p| (p.offset, p.len)).collect();
        assert_eq!(ranges, vec![(0, 4), (4, 4), (8, 2)]);
        assert!(plan_parts(&[], Some(4), 10).unwrap().is_empty());

        let one_based = vec![part(2, Some(4)), part(1, Some(4)), part(3, Some(4))];
        let plans1 = plan_parts(&one_based, None, 10).unwrap();
        let meta: Vec<(u64, u64, u64)> = plans1.iter().map(|p| (p.index, p.offset, p.len)).collect();
        assert_eq!(meta, vec![(1, 0, 4), (2, 4, 4), (3, 8, 2)]);
    }

    #[test]
    fn rejects_inconsistent_parts() {
        assert!(plan_parts(&[part(0, Some(4))], None, 10).is_err());
        assert!(plan_parts(&[part(5, Some(4))], None, 4).is_err());
        assert!(plan_parts(&[part(0, Some(4)), part(2, Some(4))], None, 8).is_err());
        assert!(plan_parts(&[part(0, None)], None, 4).is_err());
        assert!(plan_parts(&[part(0, Some(4)), part(1, Some(4))], None, 4).is_err());
    }

    #[test]
    fn url_host_drops_query() {
        assert_eq!(
            url_host("https://cos.ap-gz.myqcloud.com/a?sig=secret"),
            "cos.ap-gz.myqcloud.com"
        );
    }
}
