//! 只读 GitHub 身份与活跃度校验卡片工厂（严格满足 `validate_enterprise()` 0 warning）。

use bot_rpc_schema::{
    GithubVerifyRecord, GithubVerifyRepoMatch, GithubVerifyStartResult, VerifyPassReason,
};
use qq_official_types::{CardButton, CardSpec, CardTone, truncate_chars};

/// 构建 `/gh verify` 发起校验引导卡片。
#[must_use]
pub fn build_verify_start_card(
    res: &GithubVerifyStartResult,
    require_short_code: bool,
) -> CardSpec {
    let need_code = require_short_code || res.require_short_code;
    let quote = if need_code {
        "此通道仅请求只读公开信息。授权后网页会显示 6 位短码，请回到当前聊天发送 /gh verify-confirm <短码> 完成确认。"
    } else {
        "此通道仅请求只读公开信息，不授予任何仓库写权限；请在有效期内打开下方链接完成校验。"
    };
    let mut b = CardSpec::builder("只读 GitHub 身份校验")
        .tone(CardTone::Info)
        .eyebrow("GitHub 验证")
        .badge(if need_code { "短码确认" } else { "只读" })
        .summary_quote(quote)
        .code_field("有效期", res.expires_at.clone());

    if res.target_repos_count > 0 {
        b = b.code_field(
            "指定仓库",
            format!("{} 个白名单仓库", res.target_repos_count),
        );
    }

    b.action_row(vec![
        CardButton::link("verify_auth", "前往授权校验", res.authorize_url.clone()).outline(),
    ])
    .footnote("校验通道与主读写账号完全隔离 · 切勿转发授权链接或短码")
    .build()
}

/// 构建只读校验结果卡片（用于 `/gh verify-confirm` 与 `/gh check`）。
#[must_use]
pub fn build_verify_record_card(record: &GithubVerifyRecord) -> CardSpec {
    let (tone, badge, title) = if record.passed {
        (
            CardTone::Success,
            "已通过",
            format!("校验通过 · @{}", record.github_login),
        )
    } else {
        (
            CardTone::Warning,
            "未通过",
            format!("暂未通过 · @{}", record.github_login),
        )
    };

    let reason_text = format_pass_reason(record.pass_reason);
    let activity_total = record
        .recent_pr_count
        .saturating_add(record.recent_issue_count);
    let path_a_flag = if record.path_a_passed {
        "通过"
    } else {
        "未达标"
    };
    let path_b_flag = if record.path_b_passed {
        "通过"
    } else {
        "未命中"
    };

    let mut b = CardSpec::builder(title)
        .tone(tone)
        .eyebrow(format!("GitHub 验证 · @{}", record.github_login))
        .badge(badge)
        .summary_quote(format!("判定结果：{reason_text}"))
        .field("通过路径", reason_text)
        .code_field(
            "公开仓库",
            format!("{} 个 ({path_a_flag})", record.public_repos),
        )
        .code_field(
            format!("近 {} 天动态", record.recent_days),
            format!(
                "PR {} / Issue {} (共 {activity_total})",
                record.recent_pr_count, record.recent_issue_count
            ),
        )
        .code_field(
            "绑定仓库",
            format!(
                "命中 {} / 检查 {} ({path_b_flag})",
                record.matched_repos.len(),
                record.checked_repos.len()
            ),
        );

    let matched_lines = format_matched_repos(&record.matched_repos);
    if !matched_lines.is_empty() {
        b = b.body(matched_lines).body_max_chars(480);
    } else if !record.passed {
        b = b.body(format!(
            "满足以下任一条件即可通过：\n1. 拥有公开仓库且近 {} 天 PR + Issue ≥ 2\n2. 对任一绑定仓库点过 Star 或提交过 PR / Issue",
            record.recent_days
        ));
    }

    b.footnote(format!(
        "校验时间 {} · UID {}",
        record.verified_at, record.github_id
    ))
    .build()
}

/// 构建尚未完成只读校验的状态提示卡片。
#[must_use]
pub fn build_verify_unchecked_card(is_self: bool, target_openid: &str) -> CardSpec {
    let title = if is_self {
        "尚未完成 GitHub 校验".to_owned()
    } else {
        format!("用户 {} 暂无校验记录", mask_openid(target_openid))
    };
    let mut b = CardSpec::builder(title)
        .tone(CardTone::Neutral)
        .eyebrow("GitHub 验证")
        .badge("未验证")
        .summary_quote("完成只读 GitHub 校验仅读取公开仓库、近期活跃度与白名单仓库互动记录。");

    if is_self {
        b = b.action_row(vec![
            CardButton::command("start_verify", "开始校验", "/gh verify")
                .primary()
                .enter(true),
        ]);
    }
    b.footnote("发送 /gh verify 发起只读校验").build()
}

/// 构建校验白名单仓库列表 / 变更结果卡片。
#[must_use]
pub fn build_verify_repos_card(
    tone: CardTone,
    badge: &str,
    title: impl Into<String>,
    static_repos: &[String],
    dynamic_repos: &[String],
    effective_repos: &[String],
) -> CardSpec {
    let mut b = CardSpec::builder(title)
        .tone(tone)
        .eyebrow("GitHub 验证白名单")
        .badge(badge)
        .code_field("生效总数", format!("{} 个", effective_repos.len()));

    if !static_repos.is_empty() || !dynamic_repos.is_empty() {
        b = b
            .code_field("静态配置", format!("{} 个", static_repos.len()))
            .code_field("动态白名单", format!("{} 个", dynamic_repos.len()));
    }

    if effective_repos.is_empty() {
        b = b.summary_quote("当前白名单为空，仅按路径 A（活跃开发者）判定。");
    } else {
        let mut lines: Vec<String> = effective_repos
            .iter()
            .take(20)
            .map(|repo| {
                let tag = if static_repos.contains(repo) && dynamic_repos.contains(repo) {
                    "静态+动态"
                } else if static_repos.contains(repo) {
                    "静态"
                } else if dynamic_repos.contains(repo) {
                    "动态"
                } else {
                    "生效"
                };
                format!("• {} · {tag}", truncate_chars(repo, 60))
            })
            .collect();
        if effective_repos.len() > 20 {
            lines.push(format!(
                "… 其余 {} 个仓库已折叠",
                effective_repos.len() - 20
            ));
        }
        b = b.body(lines.join("\n")).body_max_chars(900);
    }

    b.footnote("发送 /gh verify 即可按此列表核验路径 B").build()
}

fn format_pass_reason(reason: VerifyPassReason) -> &'static str {
    match reason {
        VerifyPassReason::ActiveDeveloper => "活跃开发者（路径 A）",
        VerifyPassReason::BoundRepoContributor => "绑定仓库贡献者（路径 B）",
        VerifyPassReason::Both => "双重满足（路径 A + B）",
        VerifyPassReason::None => "未满足任一路径",
    }
}

fn format_matched_repos(matches: &[GithubVerifyRepoMatch]) -> String {
    let mut lines = Vec::new();
    for item in matches.iter().take(10) {
        let mut tags = Vec::new();
        if item.starred {
            tags.push("Star".to_owned());
        }
        if item.pr_count > 0 {
            tags.push(format!("PR ×{}", item.pr_count));
        }
        if item.issue_count > 0 {
            tags.push(format!("Issue ×{}", item.issue_count));
        }
        if tags.is_empty() {
            tags.push("无互动".to_owned());
        }
        lines.push(format!("• {} — {}", item.repo, tags.join(" · ")));
    }
    if matches.len() > 10 {
        lines.push(format!("… 其余 {} 个命中仓库已折叠", matches.len() - 10));
    }
    lines.join("\n")
}

fn mask_openid(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= 8 {
        return raw.to_owned();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}
