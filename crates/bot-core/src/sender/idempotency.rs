//! 直发路径幂等辅助：不确定送达故障分类与 `RenderMode` 持久化编解码。

use qq_official_client::QqApiError;
use qq_official_types::RenderMode;

use crate::error::CoreError;

/// 判断一次发信错误是否属于「无法确认上游是否已送达」的模糊状态。
///
/// - 明确未送达（本地校验失败、配额耗尽、鉴权阶段 `TokenFetch` 超时/失败、TCP 建连失败、`4xx` 业务拒收）返回 `false`，可安全回滚重试；
/// - 消息提交阶段传输超时/中途断连、响应 JSON 解码失败、任何 `5xx` 服务端/网关错误或已有幂等占位冲突返回 `true`，必须阻断自动重发。
#[must_use]
pub fn is_qq_api_uncertain(err: &QqApiError) -> bool {
    match err {
        QqApiError::Deserialize { .. } => true,
        QqApiError::Http(req_err) => !req_err.is_connect(),
        QqApiError::Api { status, .. } => *status >= 500,
        _ => false,
    }
}

#[must_use]
pub fn is_delivery_uncertain(err: &CoreError) -> bool {
    match err {
        CoreError::DeliveryUncertain { .. } => true,
        CoreError::QqApi(api) => is_qq_api_uncertain(api),
        _ => false,
    }
}

pub(crate) fn render_mode_to_str(mode: RenderMode) -> &'static str {
    match mode {
        RenderMode::Auto => "auto",
        RenderMode::NativeMarkdown => "native_markdown",
        RenderMode::TemplateMarkdown => "template_markdown",
        RenderMode::PlainText => "plain_text",
    }
}

pub(crate) fn parse_render_mode(raw: &str) -> RenderMode {
    match raw {
        "native_markdown" => RenderMode::NativeMarkdown,
        "template_markdown" => RenderMode::TemplateMarkdown,
        "auto" => RenderMode::Auto,
        _ => RenderMode::PlainText,
    }
}
