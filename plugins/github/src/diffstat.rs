//! Push 事件的变更统计：借宿主 `github.installation_request` 只读代理取 compare 结果。
//!
//! 为什么必须单独取：GitHub 的 push Webhook 只给每条提交的 `added/removed/modified`
//! 文件路径，Public Events 的 PushEvent 更是只剩 `ref/before/head`；行级
//! `+additions / -deletions` 只能从 `GET /repos/{owner}/{repo}/compare/{base}...{head}`
//! 得到（GitHub 网页的 push 概览也是这么算的）。私有仓库匿名读会 404，鉴权由宿主用
//! GitHub App installation token 完成，插件不持有任何凭据。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use bot_plugin_sdk::HostClient;
use bot_rpc_schema::GithubInstallationRequestParams;
use serde_json::Value;
use tracing::debug;

/// GitHub compare 接口的 `files` 数组上限；命中上限时文件数只能当下界。
pub const COMPARE_FILE_CAP: usize = 300;
/// 卡片最多展示的提交条数（与 webhook 解析保持一致）。
const MAX_COMMITS: usize = 20;
/// 进程内缓存条目上限，超出后整体清空（push 频率低，够用且简单）。
const CACHE_CAPACITY: usize = 128;

/// compare 结果汇总出的变更统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompareStat {
    pub additions: u64,
    pub deletions: u64,
    pub changed_files: u64,
    /// `files` 触及 300 条上限，`changed_files` 为下界。
    pub truncated: bool,
}

/// compare 结果里的单条提交（公共 Events API 不再返回提交列表时用它回填）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompareCommit {
    pub sha: String,
    pub message: String,
    pub author: String,
}

/// 一次 compare 请求的完整结果。
#[derive(Debug, Clone, Default)]
pub struct CompareSummary {
    pub stat: CompareStat,
    pub commits: Vec<CompareCommit>,
    /// 提交总数（`commits` 已按展示上限截断，这里保留真实数量）。
    pub commit_total: usize,
}

/// `repo@base..head` → 结果的内存缓存（key 含两端 SHA，结果不可变，无需 TTL）。
#[derive(Clone, Default)]
pub struct CompareCache {
    entries: Arc<Mutex<HashMap<String, CompareSummary>>>,
}

impl CompareCache {
    fn get(&self, key: &str) -> Option<CompareSummary> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.get(key).cloned()
    }

    fn put(&self, key: String, summary: CompareSummary) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= CACHE_CAPACITY {
            guard.clear();
        }
        guard.insert(key, summary);
    }
}

/// 取一次 push 区间的 compare 汇总；无鉴权、404 或参数不合法时返回 `None`（上层降级）。
pub async fn fetch_compare(
    client: &HostClient,
    cache: &CompareCache,
    repo_full_name: &str,
    base: &str,
    head: &str,
) -> Option<CompareSummary> {
    let (owner, repo) = repo_full_name.split_once('/')?;
    if !is_sha(base) || !is_sha(head) || is_zero_sha(base) || owner.is_empty() || repo.is_empty() {
        return None;
    }
    let key = format!(
        "{}@{base}..{head}",
        repo_full_name.to_ascii_lowercase()
    );
    if let Some(hit) = cache.get(&key) {
        return Some(hit);
    }
    let params = GithubInstallationRequestParams {
        owner: owner.to_owned(),
        repo: Some(repo.to_owned()),
        method: "GET".to_owned(),
        path: format!("/repos/{owner}/{repo}/compare/{base}...{head}"),
        query: None,
        body: None,
    };
    let resp = match client.github_installation_request(params).await {
        Ok(resp) => resp,
        Err(err) => {
            debug!(repo = %repo_full_name, error = %err, "GitHub compare RPC failed");
            return None;
        }
    };
    if resp.status != 200 {
        debug!(
            repo = %repo_full_name,
            status = resp.status,
            "GitHub compare returned non-200; push card will fall back to file counts"
        );
        return None;
    }
    let summary = summarize_compare(&resp.data)?;
    cache.put(key, summary.clone());
    Some(summary)
}

/// 汇总 compare 响应：累加各文件增删行数、按 300 条上限判断截断、提取提交首行。
#[must_use]
pub fn summarize_compare(data: &Value) -> Option<CompareSummary> {
    let files = data.get("files")?.as_array()?;
    let mut additions: u64 = 0;
    let mut deletions: u64 = 0;
    for file in files {
        additions = additions.saturating_add(file.get("additions").and_then(Value::as_u64).unwrap_or(0));
        deletions = deletions.saturating_add(file.get("deletions").and_then(Value::as_u64).unwrap_or(0));
    }
    let all_commits = data.get("commits").and_then(Value::as_array);
    let commits = all_commits
        .map(|items| {
            items
                .iter()
                .take(MAX_COMMITS)
                .filter_map(|item| {
                    let sha = item.get("sha").and_then(Value::as_str)?;
                    let message = item
                        .pointer("/commit/message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_owned();
                    let author = item
                        .pointer("/author/login")
                        .and_then(Value::as_str)
                        .or_else(|| item.pointer("/commit/author/name").and_then(Value::as_str))
                        .unwrap_or("")
                        .to_owned();
                    Some(CompareCommit {
                        sha: sha.chars().take(7).collect(),
                        message,
                        author,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Some(CompareSummary {
        stat: CompareStat {
            additions,
            deletions,
            changed_files: u64::try_from(files.len()).unwrap_or(u64::MAX),
            truncated: files.len() >= COMPARE_FILE_CAP,
        },
        commits,
        commit_total: all_commits.map_or(0, Vec::len),
    })
}

/// 校验 SHA：7~40 位十六进制（短 SHA 也可用于 compare）。
fn is_sha(raw: &str) -> bool {
    let len = raw.len();
    (7..=40).contains(&len) && raw.chars().all(|c| c.is_ascii_hexdigit())
}

/// 全零 SHA 表示分支新建（没有 base），compare 接口不接受。
fn is_zero_sha(raw: &str) -> bool {
    !raw.is_empty() && raw.chars().all(|c| c == '0')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn summarize_sums_files_and_commits() {
        let data = json!({
            "status": "ahead",
            "commits": [
                {"sha": "cadc65a1111", "commit": {"message": "feat: 卡片\n\nbody"}, "author": {"login": "example-user"}},
                {"sha": "a7fb5b2222", "commit": {"message": "fix: 降级", "author": {"name": "Bot User"}}}
            ],
            "files": [
                {"filename": "a.rs", "additions": 1268, "deletions": 140},
                {"filename": "b.rs", "additions": 3, "deletions": 3}
            ]
        });
        let summary = summarize_compare(&data).unwrap();
        assert_eq!(summary.stat.additions, 1271);
        assert_eq!(summary.stat.deletions, 143);
        assert_eq!(summary.stat.changed_files, 2);
        assert!(!summary.stat.truncated);
        assert_eq!(summary.commit_total, 2);
        assert_eq!(summary.commits[0].sha, "cadc65a");
        assert_eq!(summary.commits[0].message, "feat: 卡片");
        assert_eq!(summary.commits[0].author, "example-user");
        assert_eq!(summary.commits[1].author, "Bot User");
    }

    #[test]
    fn summarize_marks_truncation_at_github_cap() {
        let files: Vec<Value> = (0..COMPARE_FILE_CAP)
            .map(|i| json!({"filename": format!("f{i}.rs"), "additions": 1, "deletions": 0}))
            .collect();
        let summary = summarize_compare(&json!({"files": files})).unwrap();
        assert_eq!(summary.stat.changed_files, COMPARE_FILE_CAP as u64);
        assert!(summary.stat.truncated);
        assert!(summary.commits.is_empty());
    }

    #[test]
    fn summarize_requires_files_array() {
        assert!(summarize_compare(&json!({"message": "Not Found"})).is_none());
    }

    #[test]
    fn sha_validation_rejects_zero_and_junk() {
        assert!(is_sha("cadc65a"));
        assert!(is_sha("cadc65a1b2c3d4e5f60718293a4b5c6d7e8f9012"));
        assert!(!is_sha("cadc65"));
        assert!(!is_sha("cadc65g"));
        assert!(is_zero_sha("0000000000000000000000000000000000000000"));
        assert!(is_zero_sha("0000000"));
        assert!(!is_zero_sha(""));
        assert!(!is_zero_sha("0000001"));
    }
}
