//! 只读 GitHub 校验上游 REST / Search API 客户端方法与标识校验辅助函数。

use std::collections::{HashMap, HashSet};

use bot_core::normalize_github_repo;
use bot_rpc_schema::GithubVerifyRepoMatch;
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::GithubVerifyService;
use crate::error::GithubIdentityError;
use crate::service::{OauthTokenResponse, parse_oauth_token_response};

const USER_AGENT: &str = "Hx-qqbot/0.1";
const GITHUB_API_VERSION: &str = "2022-11-28";
/// GitHub Search API 单次查询最多合并的 `repo:` 限定符数量（兼顾防限流与查询长度限制）。
const SEARCH_REPO_BATCH_SIZE: usize = 10;

#[derive(Deserialize)]
pub(super) struct VerifyViewerProfile {
    pub(super) id: u64,
    pub(super) login: String,
    pub(super) avatar_url: Option<String>,
    #[serde(default)]
    pub(super) public_repos: u32,
}

#[derive(Deserialize)]
struct SearchIssuesResponse {
    #[serde(default)]
    total_count: u64,
    #[serde(default)]
    items: Vec<SearchIssueItem>,
}

#[derive(Deserialize)]
struct SearchIssueItem {
    #[serde(default)]
    repository_url: String,
}

impl GithubVerifyService {
    pub(super) async fn exchange_code_for_token(
        &self,
        code: &str,
    ) -> Result<OauthTokenResponse, GithubIdentityError> {
        let client_id = self
            .config
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                GithubIdentityError::Config("missing github_verify.client_id".to_owned())
            })?;
        let client_secret = self.config.resolve_client_secret().ok_or_else(|| {
            GithubIdentityError::Config("missing github_verify.client_secret".to_owned())
        })?;

        let url = format!(
            "{}/login/oauth/access_token",
            self.config.oauth_base_url.trim_end_matches('/')
        );
        let mut body = json!({
            "client_id": client_id,
            "client_secret": client_secret.as_str(),
            "code": code,
        });
        if let Some(redirect) = self.callback_redirect_uri() {
            body["redirect_uri"] = Value::String(redirect);
        }
        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(&body)
            .send()
            .await?;

        parse_oauth_token_response(resp).await
    }

    pub(super) async fn fetch_viewer(
        &self,
        access_token: &str,
    ) -> Result<VerifyViewerProfile, GithubIdentityError> {
        let url = format!("{}/user", self.config.api_base_url.trim_end_matches('/'));
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .bearer_auth(access_token)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(GithubIdentityError::Upstream {
                status: status.as_u16(),
                message: "failed to fetch GitHub viewer profile for verification".to_owned(),
            });
        }
        resp.json::<VerifyViewerProfile>()
            .await
            .map_err(|err| GithubIdentityError::Upstream {
                status: status.as_u16(),
                message: format!("invalid GitHub /user JSON: {err}"),
            })
    }

    pub(super) async fn search_issue_total(
        &self,
        access_token: &str,
        query: &str,
    ) -> Result<u32, GithubIdentityError> {
        let url = format!(
            "{}/search/issues",
            self.config.api_base_url.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(&url)
            .query(&[("q", query), ("per_page", "1")])
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .bearer_auth(access_token)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(GithubIdentityError::Upstream {
                status: status.as_u16(),
                message: "GitHub search/issues returned non-success status".to_owned(),
            });
        }
        let body: SearchIssuesResponse =
            resp.json()
                .await
                .map_err(|err| GithubIdentityError::Upstream {
                    status: status.as_u16(),
                    message: format!("invalid GitHub search/issues JSON: {err}"),
                })?;
        Ok(u32::try_from(body.total_count).unwrap_or(u32::MAX))
    }

    pub(super) async fn evaluate_bound_repos(
        &self,
        access_token: &str,
        login: &str,
        checked_repos: &[String],
    ) -> Result<Vec<GithubVerifyRepoMatch>, GithubIdentityError> {
        if checked_repos.is_empty() {
            return Ok(Vec::new());
        }

        let mut starred_map: HashMap<String, bool> = HashMap::with_capacity(checked_repos.len());
        for repo in checked_repos {
            let starred = self.check_repo_starred(access_token, repo).await?;
            starred_map.insert(repo.clone(), starred);
        }

        let mut pr_counts: HashMap<String, u32> = HashMap::new();
        let mut issue_counts: HashMap<String, u32> = HashMap::new();
        for batch in checked_repos.chunks(SEARCH_REPO_BATCH_SIZE) {
            self.accumulate_batch_repo_counts(access_token, login, "pr", batch, &mut pr_counts)
                .await?;
            self.accumulate_batch_repo_counts(
                access_token,
                login,
                "issue",
                batch,
                &mut issue_counts,
            )
            .await?;
        }

        let mut matched = Vec::new();
        for repo in checked_repos {
            let entry = GithubVerifyRepoMatch {
                repo: repo.clone(),
                starred: starred_map.get(repo).copied().unwrap_or(false),
                pr_count: pr_counts.get(repo).copied().unwrap_or(0),
                issue_count: issue_counts.get(repo).copied().unwrap_or(0),
            };
            if entry.is_matched() {
                matched.push(entry);
            }
        }
        Ok(matched)
    }

    async fn check_repo_starred(
        &self,
        access_token: &str,
        repo: &str,
    ) -> Result<bool, GithubIdentityError> {
        let url = format!(
            "{}/user/starred/{repo}",
            self.config.api_base_url.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .bearer_auth(access_token)
            .send()
            .await?;
        match resp.status() {
            StatusCode::NO_CONTENT | StatusCode::OK => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            StatusCode::FORBIDDEN => {
                // 未授 `Starring: Read-only` 权限时优雅降级为 false，不中断 PR/Issue 核验。
                tracing::warn!(
                    repo = %repo,
                    "GitHub /user/starred returned 403; degrading starred check to false"
                );
                Ok(false)
            }
            other => Err(GithubIdentityError::Upstream {
                status: other.as_u16(),
                message: format!("GitHub /user/starred check failed for `{repo}`"),
            }),
        }
    }

    async fn accumulate_batch_repo_counts(
        &self,
        access_token: &str,
        login: &str,
        kind: &str,
        batch: &[String],
        counts: &mut HashMap<String, u32>,
    ) -> Result<(), GithubIdentityError> {
        let mut q = format!("author:{login} type:{kind}");
        for repo in batch {
            q.push_str(" repo:");
            q.push_str(repo);
        }
        let allowed: HashSet<&str> = batch.iter().map(String::as_str).collect();
        let url = format!(
            "{}/search/issues",
            self.config.api_base_url.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(&url)
            .query(&[("q", q.as_str()), ("per_page", "100")])
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .bearer_auth(access_token)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(GithubIdentityError::Upstream {
                status: status.as_u16(),
                message: format!("GitHub batch repo search ({kind}) failed"),
            });
        }
        let body: SearchIssuesResponse =
            resp.json()
                .await
                .map_err(|err| GithubIdentityError::Upstream {
                    status: status.as_u16(),
                    message: format!("invalid GitHub batch search JSON: {err}"),
                })?;
        for item in body.items {
            if let Some(slug) = extract_repo_slug_from_url(&item.repository_url) {
                if allowed.contains(slug.as_str()) {
                    let slot = counts.entry(slug).or_insert(0);
                    *slot = slot.saturating_add(1);
                }
            }
        }
        Ok(())
    }
}

/// 严格校验 GitHub 用户名（`^[A-Za-z0-9-]{1,39}$`，首尾非 `-`），防止 Search 查询语法注入。
pub fn validate_github_login(login: &str) -> Result<(), GithubIdentityError> {
    let ok = !login.is_empty()
        && login.len() <= 39
        && !login.starts_with('-')
        && !login.ends_with('-')
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(GithubIdentityError::Upstream {
            status: 502,
            message: "GitHub /user returned invalid login identifier".to_owned(),
        })
    }
}

/// 从 GitHub Search 返回的 `repository_url`（如 `https://api.github.com/repos/Owner/Repo`）
/// 提取归一化小写 `owner/repo`。
#[must_use]
pub fn extract_repo_slug_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let mut parts = trimmed.rsplit('/');
    let repo = parts.next()?;
    let owner = parts.next()?;
    normalize_github_repo(&format!("{owner}/{repo}")).ok()
}
