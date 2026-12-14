//! `Hx-qqbot` 内置 GitHub App OAuth 身份绑定、群聊防抢绑 6 位短码、AEAD 令牌代理、
//! 双密钥 Webhook 验签与 Linear / Vercel / GitHub 风格 HTML 页面渲染器。

#![forbid(unsafe_code)]

pub mod error;
pub mod pages;
pub mod service;
pub mod verify;
pub mod webhook;

pub use error::GithubIdentityError;
pub use pages::{
    BindGuidePageData, BindSuccessPageData, ErrorPageData, ErrorPageKind, GalleryCardItem,
    ShortCodePageData, VerifyGuidePageData, VerifyResultPageData, escape_html, mask_openid,
    render_bind_guide_page, render_bind_success_page, render_card_gallery_page, render_error_page,
    render_short_code_page, render_verify_disabled_page, render_verify_guide_page,
    render_verify_result_page, sample_gallery_cards, sanitize_url, security_headers,
};
pub use service::{
    GithubIdentityService, InstallationResponse, OauthCallbackOutcome, SHORT_CODE_MAX_ATTEMPTS,
    StartBindOutcome, UserActionOutcome, format_action_summary, user_short_code_scope,
    validate_installation_path,
};
pub use verify::{
    GithubVerifyService, JOIN_GATE_SCOPE_PREFIX, VerifyCallbackOutcome, extract_repo_slug_from_url,
    validate_github_login,
};
pub use webhook::{sign_github_webhook_body, verify_github_webhook_signature};
