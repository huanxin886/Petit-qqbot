//! 发版推送结构化报告（Admin API / 指令 / 脚本直接输出 JSON）。

use qq_official_client::QqApiError;
use serde::Serialize;

use super::state::DeliveryStatus;

/// 失败诊断：保留 HTTP 状态码与 QQ 业务码，排查文件权限/风控问题时最关键的就是这几个字段。
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ErrorReport {
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub err_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub message: String,
}

/// 诊断文本里最多保留的字符数（QQ 原始响应体可能很长）。
const MAX_DIAG_CHARS: usize = 400;

impl ErrorReport {
    pub(crate) fn from_qq(stage: impl Into<String>, err: &QqApiError) -> Self {
        let mut rep = Self::local(stage, err.to_string());
        if let QqApiError::Api {
            status,
            code,
            err_code,
            trace_id,
            ..
        } = err
        {
            rep.http_status = Some(*status);
            rep.code = *code;
            rep.err_code = *err_code;
            rep.trace_id.clone_from(trace_id);
        }
        rep
    }

    pub(crate) fn local(stage: impl Into<String>, message: impl Into<String>) -> Self {
        let message: String = message.into();
        Self {
            stage: stage.into(),
            http_status: None,
            code: None,
            err_code: None,
            trace_id: None,
            message: bot_core::redact_diagnostic_text(&message, MAX_DIAG_CHARS),
        }
    }

    /// QQ 明确表示「文件格式不支持 / 被安全策略拦截」，此时值得换成 ZIP 再试一次。
    #[must_use]
    pub fn is_format_rejection(&self) -> bool {
        const FORMAT_CODE: i64 = 850_019;
        if self.code == Some(FORMAT_CODE) || self.err_code == Some(FORMAT_CODE) {
            return true;
        }
        if self.http_status.is_none() {
            return false;
        }
        let lower = self.message.to_ascii_lowercase();
        lower.contains("file format")
            || lower.contains("file type")
            || self.message.contains("文件格式")
            || self.message.contains("不支持的文件")
            || self.message.contains("风控")
            || self.message.contains("安全策略")
    }

    /// QQ 错误码 `40093002`：当日发送文件容量上限，可延后至次日再试。
    #[must_use]
    pub fn is_daily_capacity_limit(&self) -> bool {
        const DAILY_CAP_CODE: i64 = 40_093_002;
        self.code == Some(DAILY_CAP_CODE) || self.err_code == Some(DAILY_CAP_CODE)
    }
}

/// 资产下载与校验结果。
#[derive(Debug, Clone, Serialize, Default)]
pub struct AssetReport {
    pub name: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// `verified` / `unavailable` / `mismatch` / `not_downloaded`。
    pub checksum: String,
}

/// 单群上传阶段结果。
#[derive(Debug, Clone, Serialize, Default)]
pub struct UploadReport {
    pub file_name: String,
    pub zipped: bool,
    pub file_info_obtained: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorReport>,
}

/// 单个目标群的推送结果。
#[derive(Debug, Clone, Serialize, Default)]
pub struct GroupReport {
    pub group_openid: String,
    /// 幂等跳过原因（`already_delivered` / `already_text_only`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    pub text_sent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_msg_id: Option<String>,
    /// 文字因此前已发送或送达不确定而跳过重发。
    pub text_skipped_already_sent: bool,
    /// 本次文字发送处于「送达不确定」状态（超时/断连/5xx），后续轮询不再重发。
    pub text_uncertain: bool,
    /// 首次发送被拒后改发链接去活化版本。
    pub text_defanged: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub text_errors: Vec<ErrorReport>,
    /// 每次上传尝试（原 APK、ZIP 降级）。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub uploads: Vec<UploadReport>,
    pub file_info_obtained: bool,
    pub zip_fallback_used: bool,
    pub file_sent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_msg_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_error: Option<ErrorReport>,
    /// 最终写入幂等记录的状态；`None` 表示未记账（全部失败或 dry-run）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<DeliveryStatus>,
}

/// 一次推送的完整报告。
#[derive(Debug, Clone, Serialize, Default)]
pub struct ReleasePushReport {
    pub bot_id: String,
    pub repo: String,
    pub trigger: String,
    pub force: bool,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_name: Option<String>,
    /// 版本级跳过原因（`module_disabled` / `draft` / `preview_tag` / `all_groups_done` / `no_release`）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    /// 版本级致命错误（如 `checksum_mismatch`、GitHub 不可达）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<AssetReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub groups: Vec<GroupReport>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api(code: Option<i64>, msg: &str) -> ErrorReport {
        ErrorReport::from_qq(
            "complete",
            &QqApiError::Api {
                status: 400,
                code,
                err_code: None,
                message: msg.to_owned(),
                trace_id: Some("t1".to_owned()),
                raw_body: None,
            },
        )
    }

    #[test]
    fn format_rejection_classification() {
        assert!(api(Some(850_019), "x").is_format_rejection());
        assert!(api(None, "不支持的文件格式").is_format_rejection());
        assert!(!api(Some(850_031), "too large").is_format_rejection());
        assert!(!api(Some(40_093_002), "daily cap").is_format_rejection());
        let rep = api(Some(850_019), "x");
        assert_eq!(rep.http_status, Some(400));
        assert_eq!(rep.trace_id.as_deref(), Some("t1"));
        assert!(!ErrorReport::local("download", "文件格式").is_format_rejection());
    }
}
