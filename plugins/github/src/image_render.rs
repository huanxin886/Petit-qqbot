//! 类原生 GitHub 风格 Markdown PNG 渲染桥接层（调用同目录 `gh_card_renderer.py`）。
//!
//! - 覆盖 Pull Request、Issue、Comment/Review、`/gh r` 回复、Push、Release、Tag、Workflow；
//! - 发送纯图消息（`caption: None`），不夹带多余文本；
//! - 渲染器缺失、超时或宿主未开通 `media:upload` 时，自动降级为原有 `CardSpec` 卡片。
//! - 排版风格由环境变量 `GH_CARD_STYLE`（`auto` 昼夜轮转 / `a` 浅色 / `b` 暗色 / `c` 紧凑）选择，默认 `auto`（北京时间 20:00-07:00 暗色，其余时间浅色）。

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use bot_plugin_sdk::{HostClient, SdkError};
use bot_rpc_schema::{
    EventEnvelope, GithubVerifyRecord, MessageBody, QqSendParams, VerifyPassReason,
};
use qq_official_types::{
    ButtonRow, CardButton, CardImage, CardSpec, CardTone, FileType, KeyboardPayload, MarkdownPayload,
    MessageTarget, RenderMode,
};
use serde::Serialize;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::{debug, warn};

use crate::cards::{
    CommentCardData, IssueCardData, PrCardData, PushCardData, ReleaseCardData, ReleaseSection,
    TagCardData, WorkflowCardData, conclusion_zh, extract_mirrorchyan_url, format_duration,
    parse_release_notes,
};

const RENDER_TIMEOUT: Duration = Duration::from_secs(15);
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Push 卡片中的单条提交。
#[derive(Debug, Clone, Default, Serialize)]
pub struct CommitLine {
    pub sha: String,
    pub message: String,
    pub author: String,
}

/// 指标格（如「公开仓库 12」「耗时 3分4秒」）。
#[derive(Debug, Clone, Default, Serialize)]
pub struct StatItem {
    pub label: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tone: Option<String>,
}

/// 明细列表行（如 Release 附件、命中的绑定仓库）。
#[derive(Debug, Clone, Default, Serialize)]
pub struct RowItem {
    pub icon: String,
    pub name: String,
    pub meta: String,
}

/// 传给 `gh_card_renderer.py` 的结构化 GitHub 卡片载荷。
#[derive(Debug, Clone, Default, Serialize)]
pub struct GithubImageCardPayload {
    pub kind: String,
    pub repo: String,
    pub number: u64,
    pub short_id: i64,
    pub title: String,
    pub state_label: String,
    pub tone: String,
    /// Issue / PR 是否处于开启状态（用于决定是否附带「关闭」等操作按钮）。
    #[serde(skip_serializing_if = "is_false")]
    pub is_open: bool,
    pub author: String,
    /// 原始 GitHub 链接（Markdown 正文与外链按钮使用）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub additions: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletions: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_files: Option<u64>,
    /// compare 触及 GitHub 300 文件上限（文件数为下界）。
    #[serde(skip_serializing_if = "is_false")]
    pub files_truncated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// 结构化分类 Release 更新说明（非标准格式的普通仓库为空，渲染器自动回退到通用 Markdown）。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub release_sections: Vec<ReleaseSection>,
    /// Release 正文中被折叠的杂项改动数量。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_misc_count: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub commits: Vec<CommitLine>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assets_count: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stats: Vec<StatItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<RowItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    pub timestamp: String,
}

impl GithubImageCardPayload {
    #[must_use]
    pub fn from_pr(d: &PrCardData) -> Self {
        Self {
            kind: "pr".to_owned(),
            repo: d.repo.clone(),
            number: d.number,
            short_id: d.short_id,
            title: d.title.clone(),
            state_label: d.state_label.clone(),
            tone: tone_str(d.tone).to_owned(),
            is_open: d.is_open,
            author: d.author.clone(),
            head_ref: non_empty(&d.head_ref),
            base_ref: non_empty(&d.base_ref),
            additions: d.additions,
            deletions: d.deletions,
            changed_files: d.changed_files,
            summary: d.summary.clone(),
            body: d.body.clone(),
            url: non_empty(&d.html_url),
            timestamp: d.timestamp.clone(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn from_issue(d: &IssueCardData) -> Self {
        Self {
            kind: "issue".to_owned(),
            repo: d.repo.clone(),
            number: d.number,
            short_id: d.short_id,
            title: d.title.clone(),
            state_label: d.state_label.clone(),
            tone: tone_str(d.tone).to_owned(),
            is_open: d.is_open,
            author: d.author.clone(),
            labels: d.labels.clone(),
            body: d.body.clone(),
            url: non_empty(&d.html_url),
            timestamp: d.timestamp.clone(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn from_comment(d: &CommentCardData) -> Self {
        Self {
            kind: "comment".to_owned(),
            repo: d.repo.clone(),
            number: d.number,
            short_id: d.short_id,
            title: d.title.clone(),
            state_label: d.badge.clone(),
            tone: tone_str(d.tone).to_owned(),
            author: d.author.clone(),
            file_path: d.file_path.clone(),
            body: Some(d.body.clone()),
            url: non_empty(&d.html_url),
            timestamp: d.timestamp.clone(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn from_reply(
        repo: String,
        number: u64,
        short_id: i64,
        author: String,
        body: String,
        timestamp: String,
    ) -> Self {
        Self {
            kind: "reply".to_owned(),
            repo,
            number,
            short_id,
            title: format!("回复 #{number}"),
            state_label: "回复成功".to_owned(),
            tone: "success".to_owned(),
            author,
            body: Some(body),
            timestamp,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn from_push(d: &PushCardData) -> Self {
        let title = if d.commit_count == 0 {
            // 轮询通道的 PushEvent 不返回提交列表，提交数由 compare 稍后补齐；
            // 拿不到时不能显示「0 个新提交」。
            format!("推送到 {}", d.branch)
        } else {
            format!("{} 个新提交推送到 {}", d.commit_count, d.branch)
        };
        Self {
            kind: "push".to_owned(),
            repo: d.repo.clone(),
            title,
            state_label: if d.forced { "强制推送" } else { "推送" }.to_owned(),
            tone: if d.forced { "danger" } else { "info" }.to_owned(),
            author: d.pusher.clone(),
            head_ref: non_empty(&d.branch),
            additions: d.additions,
            deletions: d.deletions,
            changed_files: d.changed_files,
            files_truncated: d.files_truncated,
            commits: d
                .commits
                .iter()
                .map(|c| CommitLine {
                    sha: c.sha.clone(),
                    message: c.message.clone(),
                    author: c.author.clone(),
                })
                .collect(),
            commit_count: Some(d.commit_count),
            head_sha: non_empty(&d.head_sha_short),
            url: non_empty(&d.compare_url),
            timestamp: d.timestamp.clone(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn from_release(d: &ReleaseCardData) -> Self {
        let title = if d.name.trim().is_empty() {
            d.tag_name.clone()
        } else {
            d.name.clone()
        };
        let parsed_notes = d.body.as_deref().and_then(parse_release_notes);
        let (release_sections, release_misc_count) = match parsed_notes {
            Some(notes) => (
                notes.sections,
                (notes.misc_count > 0).then_some(notes.misc_count),
            ),
            None => (Vec::new(), None),
        };
        Self {
            kind: "release".to_owned(),
            repo: d.repo.clone(),
            title,
            state_label: if d.prerelease {
                "预发布"
            } else {
                "正式发布"
            }
            .to_owned(),
            tone: if d.prerelease { "warning" } else { "success" }.to_owned(),
            author: d.author.clone(),
            body: d.body.clone(),
            release_sections,
            release_misc_count,
            tag_name: Some(d.tag_name.clone()),
            target: non_empty(&d.target),
            assets_count: Some(d.assets_count),
            rows: d
                .assets
                .iter()
                .map(|a| RowItem {
                    icon: "package".to_owned(),
                    name: a.name.clone(),
                    meta: format_bytes(a.size),
                })
                .collect(),
            rows_title: (!d.assets.is_empty()).then(|| format!("附件 · {}", d.assets_count)),
            url: non_empty(&d.html_url),
            timestamp: d.timestamp.clone(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn from_tag(d: &TagCardData) -> Self {
        Self {
            kind: "tag".to_owned(),
            repo: d.repo.clone(),
            title: format!("新标签 {}", d.tag_name),
            state_label: "新标签".to_owned(),
            tone: "neutral".to_owned(),
            author: d.creator.clone(),
            tag_name: Some(d.tag_name.clone()),
            target: non_empty(&d.default_branch),
            url: non_empty(&d.html_url),
            timestamp: d.timestamp.clone(),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn from_workflow(d: &WorkflowCardData) -> Self {
        let mut stats = Vec::new();
        if let Some(n) = d.run_number {
            stats.push(StatItem {
                label: "运行编号".to_owned(),
                value: format!("#{n}"),
                tone: None,
            });
        }
        stats.push(StatItem {
            label: "结论".to_owned(),
            value: conclusion_zh(&d.conclusion).to_owned(),
            tone: Some(if d.passed { "success" } else { "danger" }.to_owned()),
        });
        if !d.event.is_empty() {
            stats.push(StatItem {
                label: "触发事件".to_owned(),
                value: d.event.clone(),
                tone: None,
            });
        }
        if let Some(secs) = d.duration_secs {
            stats.push(StatItem {
                label: "耗时".to_owned(),
                value: format_duration(secs),
                tone: None,
            });
        }
        Self {
            kind: "workflow".to_owned(),
            repo: d.repo.clone(),
            title: d.workflow_name.clone(),
            state_label: if d.passed {
                "构建成功"
            } else {
                "构建失败"
            }
            .to_owned(),
            tone: if d.passed { "success" } else { "danger" }.to_owned(),
            author: d.actor.clone(),
            head_ref: non_empty(&d.branch),
            head_sha: non_empty(&d.head_sha_short),
            summary: non_empty(&d.commit_message),
            stats,
            url: non_empty(&d.html_url),
            timestamp: d.timestamp.clone(),
            ..Self::default()
        }
    }

    /// 同一提交多个工作流的汇总图卡：复用 `workflow` 样式 + 明细行，渲染器无需新增 kind。
    ///
    /// 行图标用 `workflow`（成功）/ `fail`（其余），渲染器据此着绿/红色。
    #[must_use]
    pub fn from_workflow_batch(runs: &[WorkflowCardData]) -> Self {
        let Some(first) = runs.first() else {
            return Self::default();
        };
        let mut ordered: Vec<&WorkflowCardData> = runs.iter().collect();
        ordered.sort_by_key(|r| crate::cards::workflow_sort_rank(r));

        let cancelled = ordered
            .iter()
            .filter(|r| !r.passed && r.conclusion.eq_ignore_ascii_case("cancelled"))
            .count();
        let failed_err = ordered
            .iter()
            .filter(|r| !r.passed && !r.conclusion.eq_ignore_ascii_case("cancelled"))
            .count();
        let total_unpassed = cancelled + failed_err;
        let passed = ordered.len() - total_unpassed;
        let mut stats = vec![
            StatItem {
                label: "工作流".to_owned(),
                value: ordered.len().to_string(),
                tone: None,
            },
            StatItem {
                label: "成功".to_owned(),
                value: passed.to_string(),
                tone: (passed > 0).then(|| "success".to_owned()),
            },
            StatItem {
                label: "失败".to_owned(),
                value: failed_err.to_string(),
                tone: (failed_err > 0).then(|| "danger".to_owned()),
            },
        ];
        if cancelled > 0 {
            stats.push(StatItem {
                label: "取消".to_owned(),
                value: cancelled.to_string(),
                tone: Some("warning".to_owned()),
            });
        } else if let Some(secs) = ordered.iter().filter_map(|r| r.duration_secs).max() {
            stats.push(StatItem {
                label: "最长耗时".to_owned(),
                value: format_duration(secs),
                tone: None,
            });
        }
        let rows = ordered
            .iter()
            .map(|r| {
                let mut meta = vec![conclusion_zh(&r.conclusion).to_owned()];
                if !r.event.is_empty() {
                    meta.push(r.event.clone());
                }
                if let Some(secs) = r.duration_secs {
                    meta.push(format_duration(secs));
                }
                if let Some(n) = r.run_number {
                    meta.push(format!("#{n}"));
                }
                RowItem {
                    icon: if r.passed { "workflow" } else { "fail" }.to_owned(),
                    name: r.workflow_name.clone(),
                    meta: meta.join(" · "),
                }
            })
            .collect();
        let commit = ordered
            .iter()
            .map(|r| r.commit_message.as_str())
            .find(|m| !m.trim().is_empty())
            .unwrap_or("");
        let state_label = match (failed_err, cancelled) {
            (0, 0) => "全部成功".to_owned(),
            (f, 0) => format!("{f} 个失败"),
            (0, c) => format!("{c} 个取消"),
            (f, c) => format!("{f} 失败 · {c} 取消"),
        };
        Self {
            kind: "workflow".to_owned(),
            repo: first.repo.clone(),
            title: format!("工作流汇总 · {} 个", ordered.len()),
            state_label,
            tone: if total_unpassed == 0 {
                "success"
            } else {
                "danger"
            }
            .to_owned(),
            author: first.actor.clone(),
            head_ref: non_empty(&first.branch),
            head_sha: non_empty(&first.head_sha_short),
            summary: non_empty(commit),
            stats,
            rows,
            rows_title: Some(format!("工作流明细 · {}", ordered.len())),
            timestamp: runs
                .last()
                .map_or_else(|| first.timestamp.clone(), |r| r.timestamp.clone()),
            ..Self::default()
        }
    }

    /// `/gh check` 只读校验结果 → GitHub 风格个人资料卡。
    #[must_use]
    pub fn from_verify_record(r: &GithubVerifyRecord) -> Self {
        let activity = r.recent_pr_count.saturating_add(r.recent_issue_count);
        let stats = vec![
            StatItem {
                label: "公开仓库".to_owned(),
                value: r.public_repos.to_string(),
                tone: None,
            },
            StatItem {
                label: format!("近 {} 天 PR", r.recent_days),
                value: r.recent_pr_count.to_string(),
                tone: None,
            },
            StatItem {
                label: format!("近 {} 天 Issue", r.recent_days),
                value: r.recent_issue_count.to_string(),
                tone: None,
            },
            StatItem {
                label: "命中仓库".to_owned(),
                value: format!("{}/{}", r.matched_repos.len(), r.checked_repos.len()),
                tone: None,
            },
        ];
        let rows = r
            .matched_repos
            .iter()
            .map(|m| {
                let mut parts = Vec::new();
                if m.starred {
                    parts.push("已 Star".to_owned());
                }
                if m.pr_count > 0 {
                    parts.push(format!("PR {}", m.pr_count));
                }
                if m.issue_count > 0 {
                    parts.push(format!("Issue {}", m.issue_count));
                }
                RowItem {
                    icon: "repo".to_owned(),
                    name: m.repo.clone(),
                    meta: parts.join(" · "),
                }
            })
            .collect::<Vec<_>>();
        let reason = match r.pass_reason {
            VerifyPassReason::ActiveDeveloper => "活跃开发者（路径 A）",
            VerifyPassReason::BoundRepoContributor => "绑定仓库贡献者（路径 B）",
            VerifyPassReason::Both => "双重满足（路径 A + B）",
            VerifyPassReason::None => "未满足任一路径",
        };
        let body = if r.passed {
            format!(
                "**判定结果**：{reason}\n\n- 近 {} 天公开 PR + Issue 共 {activity} 次",
                r.recent_days
            )
        } else {
            format!(
                "**判定结果**：{reason}\n\n满足任一条件即可通过：\n\n1. 拥有公开仓库且近 {} 天 PR + Issue ≥ 2\n2. 对任一绑定仓库点过 Star 或提交过 PR / Issue",
                r.recent_days
            )
        };
        Self {
            kind: "profile".to_owned(),
            repo: format!("github.com/{}", r.github_login),
            title: format!("@{}", r.github_login),
            state_label: if r.passed {
                "校验通过"
            } else {
                "暂未通过"
            }
            .to_owned(),
            tone: if r.passed { "success" } else { "warning" }.to_owned(),
            author: r.github_login.clone(),
            body: Some(body),
            stats,
            rows,
            rows_title: (!r.matched_repos.is_empty()).then(|| "命中的绑定仓库".to_owned()),
            avatar_url: r.avatar_url.clone(),
            timestamp: r.verified_at.clone(),
            ..Self::default()
        }
    }
}

fn format_bytes(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let f = n as f64;
    if n >= 1 << 30 {
        format!("{:.2} GB", f / f64::from(1u32 << 30))
    } else if n >= 1 << 20 {
        format!("{:.1} MB", f / f64::from(1u32 << 20))
    } else if n >= 1 << 10 {
        format!("{:.1} KB", f / 1024.0)
    } else {
        format!("{n} B")
    }
}

/// 图片下方的一行紧凑索引摘要（避免与图片大标题重复，并清晰露出 `#rN` 快捷编号）。
#[must_use]
pub fn render_caption(p: &GithubImageCardPayload) -> String {
    let repo_full = p.repo.trim();
    let repo_short = repo_full.rsplit('/').next().unwrap_or(repo_full);
    let author = p.author.trim().trim_start_matches('@');
    let mut parts: Vec<String> = Vec::new();

    if !repo_short.is_empty() {
        parts.push(repo_short.to_owned());
    }
    match p.kind.as_str() {
        "pr" => parts.push(format!("PR #{}", p.number)),
        "issue" => parts.push(format!("Issue #{}", p.number)),
        "comment" => parts.push(format!("评论 #{}", p.number)),
        "reply" => parts.push(format!("回复 #{}", p.number)),
        "push" => {
            let branch = p.head_ref.as_deref().unwrap_or("").trim();
            let count = p.commit_count.unwrap_or(0);
            if !branch.is_empty() && count > 0 {
                parts.push(format!("推送 {branch}（{count} 提交）"));
            } else if !branch.is_empty() {
                parts.push(format!("推送 {branch}"));
            } else {
                parts.push("推送".to_owned());
            }
        }
        "release" => {
            let tag = p.tag_name.as_deref().unwrap_or("").trim();
            parts.push(if tag.is_empty() {
                "Release".to_owned()
            } else {
                format!("Release {tag}")
            });
        }
        "tag" => {
            let tag = p.tag_name.as_deref().unwrap_or("").trim();
            parts.push(if tag.is_empty() {
                "Tag".to_owned()
            } else {
                format!("Tag {tag}")
            });
        }
        "workflow" => {
            let state = p.state_label.trim();
            parts.push(if state.is_empty() {
                format!("Actions · {}", truncate_text(&p.title, 32))
            } else {
                format!("Actions · {state}")
            });
        }
        _ => {
            let t = truncate_text(p.title.trim(), 36);
            if !t.is_empty() {
                parts.push(t);
            }
        }
    }

    if p.short_id > 0 && matches!(p.kind.as_str(), "pr" | "issue" | "comment" | "reply") {
        parts.push(format!("#r{}", p.short_id));
    }
    if !author.is_empty() {
        parts.push(format!("@{author}"));
    }
    if p.kind == "reply" && !p.state_label.trim().is_empty() {
        parts.push(p.state_label.trim().to_owned());
    }
    parts.join(" · ")
}

fn truncate_text(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in s.chars().enumerate() {
        if idx >= max {
            out.push('…');
            return out;
        }
        out.push(ch);
    }
    out
}

/// 构建外链 / 快捷回复 / 高频操作按钮键盘（无链接且无短码时返回 `None`）。
#[must_use]
pub fn keyboard_for(p: &GithubImageCardPayload) -> Option<KeyboardPayload> {
    let url = p.url.as_deref().map(str::trim).filter(|u| !u.is_empty());
    let mut buttons: Vec<CardButton> = Vec::new();
    if matches!(p.kind.as_str(), "pr" | "issue" | "comment") && p.short_id > 0 {
        buttons.push(
            CardButton::command("reply", "快捷回复", format!("/gh r {} ", p.short_id)).secondary(),
        );
    }
    if p.kind == "issue" && p.is_open && p.short_id > 0 {
        buttons.push(
            CardButton::callback("close", "关闭 Issue", format!("gh:close:#r{}", p.short_id))
                .danger(),
        );
    }
    if p.kind == "pr"
        && let Some(pr_url) = url
    {
        let diff_url = format!("{}/files", pr_url.trim_end_matches('/'));
        buttons.push(CardButton::link("files", "查看变更", diff_url).secondary());
    }
    if let Some(url) = url {
        let label = match p.kind.as_str() {
            "pr" => "链接 · PR",
            "issue" => "链接 · Issue",
            "comment" | "reply" => "链接 · 评论",
            "push" => "链接 · 对比",
            "release" => "链接 · 发布",
            "tag" => "链接 · 标签",
            "workflow" => "链接 · 运行",
            _ => "在 GitHub 打开",
        };
        buttons.push(CardButton::link("open", label, url).primary());
    }
    if p.kind == "release"
        && let Some(mirror_url) = p.body.as_deref().and_then(extract_mirrorchyan_url)
    {
        buttons.push(CardButton::link("mirror", "Mirror酱高速下载", mirror_url).secondary());
    }
    if buttons.is_empty() {
        return None;
    }
    Some(KeyboardPayload::inline(vec![ButtonRow {
        buttons: buttons.iter().map(CardButton::to_qq_button).collect(),
    }]))
}

/// 消息发送上下文（既可用于主动推送，也可用于被动回复）。
struct SendContext<'a> {
    bot_id: &'a str,
    target: &'a MessageTarget,
    reply_to_msg_id: Option<String>,
    reply_to_event_id: Option<String>,
    proactive: bool,
    enqueue_on_quota_exceeded: bool,
}

/// 已上传图片与拼装好的 Markdown 正文。
struct PreparedImage {
    media_id: String,
    markdown: String,
    keyboard: Option<KeyboardPayload>,
}

/// 解析 PNG IHDR 宽高（bytes 16..24）；Markdown 图片语法需要显式尺寸。
fn png_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    if png.len() < 24 || &png[..8] != b"\x89PNG\r\n\x1a\n" || &png[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes(png[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(png[20..24].try_into().ok()?);
    (w > 0 && h > 0).then_some((w, h))
}

/// 上传 PNG 到宿主媒体库并换取公网签名 URL，正文只放图片，信息全部由图片卡片承载。
async fn prepare_markdown_with_image(
    client: &HostClient,
    payload: &GithubImageCardPayload,
    png: Vec<u8>,
) -> Option<PreparedImage> {
    let dims = png_dimensions(&png);
    let filename = format!("gh_{}_{}.png", payload.kind, payload.number);
    let uploaded = client
        .upload_media_bytes(FileType::Image, &filename, "image/png", png)
        .await
        .ok()?;
    let public = client
        .media_public_url(uploaded.media_id.clone(), None)
        .await
        .ok()?;
    let image = CardImage {
        alt: format!("{} {}", payload.repo, payload.title),
        url: public.url,
        width_px: dims.map(|d| d.0),
        height_px: dims.map(|d| d.1),
    };
    let keyboard = keyboard_for(payload);
    if keyboard.is_none() {
        warn!(kind = %payload.kind, "GitHub markdown card has no link button (missing url)");
    }
    let caption = render_caption(payload);
    let markdown = if caption.is_empty() {
        image.to_qq_markdown()
    } else {
        format!("{}\n\n{caption}", image.to_qq_markdown())
    };
    Some(PreparedImage {
        media_id: uploaded.media_id,
        markdown,
        keyboard,
    })
}

/// 原生 Markdown + 外链按钮；失败（无权限/超配额）时返回 `false` 交给图片与卡片降级。
async fn send_markdown_ctx(
    client: &HostClient,
    ctx: &SendContext<'_>,
    markdown: &str,
    keyboard: Option<KeyboardPayload>,
) -> bool {
    if markdown.trim().is_empty() {
        return false;
    }
    let params = QqSendParams {
        bot_id: ctx.bot_id.to_owned(),
        target: ctx.target.clone(),
        body: MessageBody::RawMarkdown {
            markdown: MarkdownPayload::native(markdown),
            keyboard,
        },
        render_mode: RenderMode::NativeMarkdown,
        reply_to_msg_id: ctx.reply_to_msg_id.clone(),
        reply_to_event_id: ctx.reply_to_event_id.clone(),
        proactive: ctx.proactive,
        enqueue_on_quota_exceeded: ctx.enqueue_on_quota_exceeded,
        idempotency_key: None,
    };
    match client.send(params).await {
        Ok(_) => true,
        Err(err) => {
            debug!(error = %err, "GitHub markdown send failed; falling back to image/card");
            false
        }
    }
}

/// 纯图富媒体消息（复用已上传的 `media_id`）。
async fn send_media_ctx(client: &HostClient, ctx: &SendContext<'_>, media_id: &str) -> bool {
    let params = QqSendParams {
        bot_id: ctx.bot_id.to_owned(),
        target: ctx.target.clone(),
        body: MessageBody::Media {
            media_id: media_id.to_owned(),
            caption: None,
        },
        render_mode: RenderMode::PlainText,
        reply_to_msg_id: ctx.reply_to_msg_id.clone(),
        reply_to_event_id: ctx.reply_to_event_id.clone(),
        proactive: ctx.proactive,
        enqueue_on_quota_exceeded: ctx.enqueue_on_quota_exceeded,
        idempotency_key: None,
    };
    match client.send(params).await {
        Ok(_) => true,
        Err(err) => {
            warn!(error = %err, "GitHub PNG send failed; falling back to CardSpec");
            false
        }
    }
}

/// 主动推送 GitHub 图片卡片：优先发「图片 + 文本 + 按钮」Markdown，失败时退回纯图，再回退 `CardSpec`。
pub async fn send_proactive_github_image_or_card(
    client: &HostClient,
    bot_id: &str,
    target: MessageTarget,
    payload: &GithubImageCardPayload,
    fallback_card: CardSpec,
    enqueue_on_quota_exceeded: bool,
) -> Result<(), SdkError> {
    let ctx = SendContext {
        bot_id,
        target: &target,
        reply_to_msg_id: None,
        reply_to_event_id: None,
        proactive: true,
        enqueue_on_quota_exceeded,
    };
    if send_rendered_card(client, &ctx, payload).await {
        return Ok(());
    }
    client
        .send_proactive_card(bot_id, target, fallback_card, enqueue_on_quota_exceeded)
        .await?;
    Ok(())
}

/// 渲染并发送一次卡片：Markdown（内嵌图片）→ 纯图 → 均失败返回 `false`。
async fn send_rendered_card(
    client: &HostClient,
    ctx: &SendContext<'_>,
    payload: &GithubImageCardPayload,
) -> bool {
    let prepared = match render_github_card_png(payload).await {
        Some(png) => prepare_markdown_with_image(client, payload, png).await,
        None => None,
    };
    if let Some(prepared) = prepared {
        if send_markdown_ctx(client, ctx, &prepared.markdown, prepared.keyboard).await {
            return true;
        }
        return send_media_ctx(client, ctx, &prepared.media_id).await;
    }
    // 无法换取公网签名 URL 时退回纯图消息（重新渲染一次）。
    let Some(png) = render_github_card_png(payload).await else {
        return false;
    };
    let filename = format!("gh_{}_{}.png", payload.kind, payload.number);
    match client
        .upload_media_bytes(FileType::Image, &filename, "image/png", png)
        .await
    {
        Ok(uploaded) => send_media_ctx(client, ctx, &uploaded.media_id).await,
        Err(err) => {
            debug!(error = %err, kind = %payload.kind, "GitHub PNG upload failed; falling back to CardSpec");
            false
        }
    }
}

/// 被动回复 GitHub 图片卡片（Markdown 内嵌图片 + 按钮，失败时退回纯图 / `CardSpec`）。
pub async fn reply_github_image_or_card(
    client: &HostClient,
    env: &EventEnvelope,
    payload: &GithubImageCardPayload,
    fallback_card: CardSpec,
) -> Result<(), SdkError> {
    if let Some(target) = env.source_target.clone() {
        let ctx = SendContext {
            bot_id: &env.bot_id,
            target: &target,
            reply_to_msg_id: env.msg_id.clone(),
            reply_to_event_id: Some(env.event_id.clone()),
            proactive: false,
            enqueue_on_quota_exceeded: false,
        };
        if send_rendered_card(client, &ctx, payload).await {
            return Ok(());
        }
    }
    client.reply_card(env, fallback_card).await?;
    Ok(())
}

/// 调用 `gh_card_renderer.py` 将 GitHub 卡片数据渲染为 2x Retina PNG 字节。
pub async fn render_github_card_png(payload: &GithubImageCardPayload) -> Option<Vec<u8>> {
    let script = resolve_renderer_script()?;
    render_github_card_png_with_script(payload, &script).await
}

async fn render_github_card_png_with_script(
    payload: &GithubImageCardPayload,
    script: &std::path::Path,
) -> Option<Vec<u8>> {
    let mut value = serde_json::to_value(payload).ok()?;
    if let Value::Object(map) = &mut value {
        let style = std::env::var("GH_CARD_STYLE")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "auto" | "a" | "b" | "c"))
            .unwrap_or_else(|| "auto".to_owned());
        map.insert("style".to_owned(), Value::String(style));
    }
    let json_bytes = serde_json::to_vec(&value).ok()?;
    let python = resolve_python_bin();

    let mut child = Command::new(&python)
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .ok()?;

    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(&json_bytes).await.is_err() {
            return None;
        }
        let _ = stdin.shutdown().await;
    }

    let output = match tokio::time::timeout(RENDER_TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(err)) => {
            warn!(error = %err, "gh_card_renderer wait failed");
            return None;
        }
        Err(_) => {
            warn!("gh_card_renderer timed out after {:?}", RENDER_TIMEOUT);
            return None;
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        warn!(
            code = ?output.status.code(),
            stderr = %stderr.trim(),
            "gh_card_renderer exited with non-zero status"
        );
        return None;
    }
    if output.stdout.len() < PNG_MAGIC.len() || &output.stdout[..PNG_MAGIC.len()] != PNG_MAGIC {
        warn!("gh_card_renderer did not return valid PNG bytes");
        return None;
    }
    Some(output.stdout)
}

fn resolve_renderer_script() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("GH_CARD_RENDERER") {
        let trimmed = env_path.trim();
        if trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("disabled") {
            return None;
        }
        let p = PathBuf::from(trimmed);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut candidates = vec![
        PathBuf::from("/app/plugins/github/gh_card_renderer.py"),
        PathBuf::from("plugins/github/gh_card_renderer.py"),
    ];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.insert(0, dir.join("gh_card_renderer.py"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn resolve_python_bin() -> String {
    for candidate in ["/usr/local/bin/python3", "/opt/venv/bin/python3"] {
        if PathBuf::from(candidate).is_file() {
            return candidate.to_owned();
        }
    }
    if cfg!(windows) {
        "python".to_owned()
    } else {
        "python3".to_owned()
    }
}

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// 供 `serde(skip_serializing_if)` 使用的布尔跳过判断。
fn is_false(value: &bool) -> bool {
    !*value
}

fn tone_str(tone: CardTone) -> &'static str {
    match tone {
        CardTone::Info => "info",
        CardTone::Success => "success",
        CardTone::Warning => "warning",
        CardTone::Danger => "danger",
        CardTone::Merged => "merged",
        CardTone::Neutral => "neutral",
    }
}


#[cfg(test)]
mod markdown_render_tests {
    use super::*;

    fn payload(kind: &str) -> GithubImageCardPayload {
        GithubImageCardPayload {
            kind: kind.to_owned(),
            repo: "example-org/example-project".to_owned(),
            number: 167,
            short_id: 167,
            title: "docs(linux): 补充 GNOME Wayland 实机联调记录与双语使用/排错文档（阶段 3）".to_owned(),
            state_label: "新建".to_owned(),
            tone: "info".to_owned(),
            author: "contributor-a".to_owned(),
            additions: Some(215),
            deletions: Some(66),
            changed_files: Some(4),
            url: Some("https://github.com/example-org/example-project/pull/167".to_owned()),
            ..GithubImageCardPayload::default()
        }
    }

    #[test]
    fn caption_matches_requested_layout() {
        let md = render_caption(&payload("issue"));
        assert_eq!(md, "example-project · Issue #167 · #r167 · @contributor-a");
    }

    #[test]
    fn keyboard_builds_reply_and_link_buttons() {
        let kb = keyboard_for(&payload("pr")).expect("keyboard");
        let rows = kb.content.as_ref().expect("inline").rows.clone();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].buttons.len(), 3);
        assert_eq!(rows[0].buttons[0].render_data.label, "快捷回复");
        assert!(matches!(
            rows[0].buttons[0].action.action_type,
            qq_official_types::ActionType::Command
        ));
        assert_eq!(rows[0].buttons[1].render_data.label, "查看变更");
        assert!(matches!(
            rows[0].buttons[1].action.action_type,
            qq_official_types::ActionType::Link
        ));
        assert_eq!(rows[0].buttons[2].render_data.label, "链接 · PR");
        assert!(matches!(
            rows[0].buttons[2].action.action_type,
            qq_official_types::ActionType::Link
        ));

        let mut open_issue = payload("issue");
        open_issue.is_open = true;
        let kb_issue = keyboard_for(&open_issue).expect("issue keyboard");
        let issue_btns = &kb_issue.content.as_ref().expect("inline").rows[0].buttons;
        assert_eq!(issue_btns.len(), 3);
        assert_eq!(issue_btns[1].render_data.label, "关闭 Issue");
    }

    #[test]
    fn push_without_url_has_no_keyboard() {
        let mut p = payload("push");
        p.url = None;
        p.short_id = 0;
        assert!(keyboard_for(&p).is_none());
    }

    #[test]
    fn release_keyboard_includes_mirrorchyan_button_when_body_has_link() {
        let mut p = payload("release");
        p.url = Some("https://github.com/example-org/example-app/releases/tag/v0.3.5-beta.1".to_owned());
        p.body = Some(
            "> **国内高速下载**：可通过 [Mirror酱](https://mirrorchyan.com/zh/projects?rid=ExampleApp) 高速下载。".to_owned(),
        );
        let kb = keyboard_for(&p).expect("release keyboard");
        let btns = &kb.content.as_ref().expect("inline").rows[0].buttons;
        assert_eq!(btns.len(), 2);
        assert_eq!(btns[0].render_data.label, "链接 · 发布");
        assert_eq!(btns[1].render_data.label, "Mirror酱高速下载");
        assert_eq!(
            btns[1].action.data,
            "https://mirrorchyan.com/zh/projects?rid=ExampleApp"
        );
    }

    #[test]
    fn release_keyboard_ignores_lookalike_mirrorchyan_host() {
        let mut p = payload("release");
        p.url = Some("https://github.com/example-org/example-app/releases/tag/v0.3.5-beta.1".to_owned());
        p.body = Some("https://mirrorchyan.com.evil.example/zh/projects?rid=ExampleApp".to_owned());
        let kb = keyboard_for(&p).expect("release keyboard");
        let btns = &kb.content.as_ref().expect("inline").rows[0].buttons;
        assert_eq!(btns.len(), 1);
        assert_eq!(btns[0].render_data.label, "链接 · 发布");
    }

    #[test]
    fn categorized_release_notes_parse_and_preserve_buttons() {
        use crate::cards::{ReleaseAsset, ReleaseCategory, build_release_card};

        let body = r#"## ExampleApp v0.3.5-beta.2

- **构建提交**：`e94c861`（`versionCode=655`）

<!-- downloads:start -->
### 产物清单

- 假条目不应混入更新说明

> 可通过 [Mirror酱](https://mirrorchyan.com/zh/projects?rid=ExampleApp) 高速下载。
<!-- downloads:end -->

[已有 Mirror酱 CDK？前往 Mirror酱 高速下载](https://mirrorchyan.com/zh/projects?rid=ExampleApp)

### ✨ 新功能

- [calibration] overhaul panel and overlays
- [config] add server selector and bilibili

### 🐛 Bug 修复

- [patrol] recover joystick drop on sprint tap
- [patrol] recover joystick drop on sprint tap
- [vision] detect dim red reticle in shadows

### ⚡ 优化调整

- [tasks] remove preset and category bars

### ⚠️ 移除与变更

- [legacy] 下线旧版离线校准入口

> 另有 3 项杂项/细节改动

<!-- exampleapp-commit: e94c861200000000000000000000000000000000 -->"#;

        let parsed = parse_release_notes(body).expect("should parse categorized release notes");
        assert_eq!(parsed.sections.len(), 4);
        assert_eq!(parsed.sections[0].kind, ReleaseCategory::Feat);
        assert_eq!(parsed.sections[0].items.len(), 2);
        assert_eq!(parsed.sections[1].kind, ReleaseCategory::Fix);
        assert_eq!(parsed.sections[1].items.len(), 2); // 去重
        assert_eq!(parsed.sections[2].kind, ReleaseCategory::Opt);
        assert_eq!(parsed.sections[3].kind, ReleaseCategory::Breaking);
        assert_eq!(parsed.misc_count, 3);

        let data = ReleaseCardData {
            repo: "example-org/example-app".to_owned(),
            tag_name: "v0.3.5-beta.2".to_owned(),
            name: "ExampleApp v0.3.5-beta.2".to_owned(),
            prerelease: true,
            author: "example-user".to_owned(),
            target: "main".to_owned(),
            assets_count: 1,
            assets: vec![ReleaseAsset {
                name: "ExampleApp-0.3.5-beta.2-arm64-v8a.apk".to_owned(),
                size: 76_800_000,
                download_count: 0,
            }],
            body: Some(body.to_owned()),
            html_url: "https://github.com/example-org/example-app/releases/tag/v0.3.5-beta.2"
                .to_owned(),
            timestamp: "2026-12-14T06:00:00Z".to_owned(),
        };

        let img_payload = GithubImageCardPayload::from_release(&data);
        assert_eq!(img_payload.release_sections.len(), 4);
        assert_eq!(img_payload.release_misc_count, Some(3));

        // 底部交互按钮必须完整保留「链接 · 发布」和「Mirror酱高速下载」
        let kb = keyboard_for(&img_payload).expect("release keyboard");
        let btns = &kb.content.as_ref().expect("inline").rows[0].buttons;
        assert_eq!(btns.len(), 2);
        assert_eq!(btns[0].render_data.label, "链接 · 发布");
        assert_eq!(btns[1].render_data.label, "Mirror酱高速下载");

        // 降级 CardSpec 同样去除产物清单且保留两个外链按钮
        let card = build_release_card(&data);
        let card_body = card.body_markdown.as_deref().unwrap_or("");
        assert!(card_body.contains("【新功能】"));
        assert!(!card_body.contains("假条目不应混入更新说明"));
        assert_eq!(card.actions[0].len(), 2);
    }

    #[test]
    fn non_standard_release_body_keeps_backward_compatibility() {
        let generic_body = "## What's Changed\n\n* Bump deps by @alice in #12\n* Update README by @bob in #13";
        assert!(parse_release_notes(generic_body).is_none());

        let data = ReleaseCardData {
            repo: "example/demo".to_owned(),
            tag_name: "v1.0.0".to_owned(),
            name: "v1.0.0".to_owned(),
            prerelease: false,
            author: "alice".to_owned(),
            target: "main".to_owned(),
            assets_count: 0,
            assets: Vec::new(),
            body: Some(generic_body.to_owned()),
            html_url: "https://github.com/example/demo/releases/tag/v1.0.0".to_owned(),
            timestamp: "2026-12-14T06:00:00Z".to_owned(),
        };
        let img_payload = GithubImageCardPayload::from_release(&data);
        assert!(img_payload.release_sections.is_empty());
        assert_eq!(img_payload.release_misc_count, None);
        assert_eq!(img_payload.body.as_deref(), Some(generic_body));
    }

    #[tokio::test]
    async fn release_card_png_renderer_handles_categorized_overflow_and_generic() {
        use crate::cards::ReleaseAsset;

        // 构造超过 14 条更新的分类正文，验证溢出折叠后渲染高度保持受控且输出合法 PNG。
        let mut long_body = String::from("### ✨ 新功能\n\n");
        for i in 1..=6 {
            long_body.push_str(&format!("- [patrol] 新增巡海特性 #{i}\n"));
        }
        long_body.push_str("\n### 🐛 Bug 修复\n\n");
        for i in 1..=10 {
            long_body.push_str(&format!("- [agent] 修复已知卡顿问题 #{i}\n"));
        }
        long_body.push_str("\n### ⚡ 优化调整\n\n- [nav] 缩短地图识别耗时\n- [ui] 优化状态栏排版\n");
        long_body.push_str("\n### ⚠️ 移除与变更\n\n- [legacy] 下线旧版兼容配置\n\n> 另有 5 项杂项/细节改动\n");
        long_body.push_str("\n[Mirror酱](https://mirrorchyan.com/zh/projects?rid=ExampleApp)\n");

        let categorized = GithubImageCardPayload::from_release(&ReleaseCardData {
            repo: "example-org/example-app".to_owned(),
            tag_name: "v0.3.5".to_owned(),
            name: "ExampleApp v0.3.5".to_owned(),
            prerelease: false,
            author: "example-user".to_owned(),
            target: "main".to_owned(),
            assets_count: 2,
            assets: vec![ReleaseAsset {
                name: "ExampleApp-0.3.5-arm64-v8a.apk".to_owned(),
                size: 76_800_000,
                download_count: 0,
            }],
            body: Some(long_body),
            html_url: "https://github.com/example-org/example-app/releases/tag/v0.3.5".to_owned(),
            timestamp: "2026-12-14T06:00:00Z".to_owned(),
        });
        let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("gh_card_renderer.py");
        let png = render_github_card_png_with_script(&categorized, &script)
            .await
            .expect("categorized release PNG should render");
        let (w, h) = png_dimensions(&png).expect("valid PNG IHDR");
        assert_eq!(w, 1440);
        // 折叠 14 条上限 + 附件行后，总高应远低于 3600px，避免 QQ 压缩糊图
        assert!(h > 600 && h < 3600, "unexpected categorized release PNG height: {h}");

        // 非标准正文普通仓库应继续正常走原有 Markdown 渲染
        let generic = GithubImageCardPayload::from_release(&ReleaseCardData {
            repo: "example/demo".to_owned(),
            tag_name: "v1.0.0".to_owned(),
            name: "Demo v1.0.0".to_owned(),
            prerelease: false,
            author: "alice".to_owned(),
            target: "main".to_owned(),
            assets_count: 0,
            assets: Vec::new(),
            body: Some("## What's Changed\n\n* Initial release by @alice".to_owned()),
            html_url: "https://github.com/example/demo/releases/tag/v1.0.0".to_owned(),
            timestamp: "2026-12-14T06:00:00Z".to_owned(),
        });
        let png_generic = render_github_card_png_with_script(&generic, &script)
            .await
            .expect("generic release PNG should render");
        let (gw, gh) = png_dimensions(&png_generic).expect("valid generic PNG IHDR");
        assert_eq!(gw, 1440);
        assert!(gh > 300);
    }
}
