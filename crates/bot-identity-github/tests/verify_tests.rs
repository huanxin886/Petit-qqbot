//! 独立「只读 GitHub 身份与活跃度校验」单元测试与 Mock GitHub API 端到端测试。

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bot_core::{
    GithubVerifyConfig, HostConfig, HostStore, SecretString, normalize_github_repo, random_hex,
};
use bot_identity_github::{
    GithubIdentityError, GithubVerifyService, VerifyGuidePageData, VerifyResultPageData,
    extract_repo_slug_from_url, render_verify_disabled_page, render_verify_guide_page,
    render_verify_result_page, validate_github_login,
};
use bot_rpc_schema::{GithubVerifyRecord, GithubVerifyRepoMatch, VerifyPassReason};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let suffix = random_hex(8).expect("rng");
        let path = std::env::temp_dir().join(format!("hx-gh-verify-{prefix}-{suffix}"));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn spawn_mock_github<F>(handler: F) -> String
where
    F: Fn(&str, &str, &str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let header_end;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len: usize = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req_line = head.lines().next().unwrap_or("");
                let body = String::from_utf8_lossy(
                    &buf[header_end..buf.len().min(header_end + content_len)],
                );
                let (status, resp_body) = h(req_line, &head, &body);
                let reason = match status {
                    200 => "OK",
                    204 => "No Content",
                    403 => "Forbidden",
                    404 => "Not Found",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn verify_config_compat_redaction_and_manual_repo_protection() {
    // 1. 未写 [github_verify] 的旧 bot.toml 保持 100% 向后兼容
    let legacy = HostConfig::load_from_toml_with_env("", |_| None).expect("legacy config valid");
    assert!(!legacy.github_verify.enabled);
    assert_eq!(legacy.github_verify.oauth_scopes, vec!["read:user"]);
    assert_eq!(legacy.github_verify.public_repos_min, 1);
    assert_eq!(legacy.github_verify.recent_days, 14);
    assert_eq!(legacy.github_verify.recent_activity_min, 2);
    assert_eq!(legacy.github_verify.max_checked_repos, 20);
    assert!(legacy.github_verify.include_dynamic_repos);

    // 2. 环境变量覆盖 + 仓库小写归一化去重 + Debug 严格脱敏
    let mut env_map: HashMap<&str, &str> = HashMap::new();
    env_map.insert("HX_QQBOT__GITHUB_VERIFY__ENABLED", "true");
    env_map.insert("HX_QQBOT__GITHUB_VERIFY__CLIENT_ID", "Iv_verify_1");
    env_map.insert("HX_QQBOT__GITHUB_VERIFY__CLIENT_SECRET", "SUPER_SECRET_V");
    env_map.insert(
        "HX_QQBOT__GITHUB_VERIFY__TARGET_REPOS",
        "OrgA/Repo1, orga/repo1, OrgB/Repo.2",
    );
    env_map.insert("HX_QQBOT__GITHUB_VERIFY__RECENT_DAYS", "21");
    let cfg = HostConfig::load_from_toml_with_env("", |k| env_map.get(k).map(|s| (*s).to_owned()))
        .expect("env override valid");
    assert!(cfg.github_verify.enabled);
    assert_eq!(cfg.github_verify.recent_days, 21);
    assert_eq!(
        cfg.github_verify.target_repos,
        vec!["orga/repo1", "orgb/repo.2"]
    );
    let dbg = format!("{:?}", cfg.github_verify);
    assert!(!dbg.contains("SUPER_SECRET_V"));
    assert!(dbg.contains("[REDACTED]"));

    // 3. 拒绝非本机回环明文 http:// 与非法 owner/repo
    assert!(
        HostConfig::load_from_toml_with_env(
            "[github_verify]\napi_base_url = \"http://api.github.com\"\n",
            |_| None
        )
        .is_err()
    );
    assert!(normalize_github_repo("bad").is_err());
    assert!(normalize_github_repo("a/b/c").is_err());
    assert!(normalize_github_repo("-bad/repo").is_err());
    assert!(normalize_github_repo("owner/..").is_err());
    assert_eq!(
        extract_repo_slug_from_url("https://api.github.com/repos/Foo/Bar/").as_deref(),
        Some("foo/bar")
    );

    // 4. MIGRATION_V3 动态仓库：manual 绝不被 subscription remove 误删
    let dir = TempDir::new("repos");
    let store = HostStore::open(dir.path().join("host.db")).unwrap();
    let svc = GithubVerifyService::new(store, GithubVerifyConfig::default(), None).unwrap();

    assert!(
        svc.add_repo("Owner/ManualRepo", Some("manual"), Some("admin1"))
            .await
            .unwrap()
            .changed
    );
    assert!(
        svc.add_repo("Owner/SubRepo", Some("subscription"), Some("github"))
            .await
            .unwrap()
            .changed
    );
    // subscription 试图移除 manual 必须返回 false 且保留
    let r_keep = svc
        .remove_repo("owner/manualrepo", Some("subscription"), Some("github"))
        .await
        .unwrap();
    assert!(!r_keep.changed);
    assert!(
        r_keep
            .effective_repos
            .contains(&"owner/manualrepo".to_owned())
    );

    // subscription 移除 subscription 正常生效
    let r_del = svc
        .remove_repo("owner/subrepo", Some("subscription"), Some("github"))
        .await
        .unwrap();
    assert!(r_del.changed);
    assert!(!r_del.effective_repos.contains(&"owner/subrepo".to_owned()));

    // manual 移除 manual 正常生效
    let r_manual_del = svc
        .remove_repo("owner/manualrepo", Some("manual"), Some("admin1"))
        .await
        .unwrap();
    assert!(r_manual_del.changed);
    assert!(r_manual_del.effective_repos.is_empty());
}

#[test]
fn evaluate_paths_boundary_matrix() {
    let empty: Vec<GithubVerifyRepoMatch> = vec![];
    // public_repos = 0, recent = 5 -> 路径 A false
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(0, 3, 2, &empty, 1, 2),
        (false, false, false, VerifyPassReason::None)
    );
    // public_repos = 1, recent = 1 (== 1，未超过 1！) -> 路径 A false
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(1, 1, 0, &empty, 1, 2),
        (false, false, false, VerifyPassReason::None)
    );
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(1, 0, 1, &empty, 1, 2),
        (false, false, false, VerifyPassReason::None)
    );
    // public_repos = 1, recent_pr = 1, recent_issue = 1 (== 2 > 1) -> ActiveDeveloper
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(1, 1, 1, &empty, 1, 2),
        (true, false, true, VerifyPassReason::ActiveDeveloper)
    );
    // public_repos = 0, recent = 0, starred bound repo -> BoundRepoContributor
    let starred = vec![GithubVerifyRepoMatch {
        repo: "org/a".to_owned(),
        starred: true,
        pr_count: 0,
        issue_count: 0,
    }];
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(0, 0, 0, &starred, 1, 2),
        (false, true, true, VerifyPassReason::BoundRepoContributor)
    );
    // public_repos = 0, recent = 0, PR or Issue on bound repo -> BoundRepoContributor
    let with_pr = vec![GithubVerifyRepoMatch {
        repo: "org/a".to_owned(),
        starred: false,
        pr_count: 1,
        issue_count: 0,
    }];
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(0, 0, 0, &with_pr, 1, 2),
        (false, true, true, VerifyPassReason::BoundRepoContributor)
    );
    let with_issue = vec![GithubVerifyRepoMatch {
        repo: "org/b".to_owned(),
        starred: false,
        pr_count: 0,
        issue_count: 1,
    }];
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(0, 0, 0, &with_issue, 1, 2),
        (false, true, true, VerifyPassReason::BoundRepoContributor)
    );
    // 两者同时满足 -> Both
    assert_eq!(
        GithubVerifyRecord::evaluate_paths(2, 2, 0, &starred, 1, 2),
        (true, true, true, VerifyPassReason::Both)
    );

    // login 防 Search 语法注入
    assert!(validate_github_login("alice-dev").is_ok());
    assert!(validate_github_login("alice is:private").is_err());
    assert!(validate_github_login("-alice").is_err());
    assert!(validate_github_login("alice-").is_err());
    assert!(validate_github_login("").is_err());
}

#[tokio::test]
async fn verify_callback_zero_token_star_degrade_batch_search_and_short_code() {
    let dir = TempDir::new("e2e");
    let db_path = dir.path.join("host.db");
    let store = HostStore::open(&db_path).unwrap();

    let search_queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let q_ref = Arc::clone(&search_queries);
    let fail_mode = Arc::new(AtomicUsize::new(0));
    let fm_ref = Arc::clone(&fail_mode);

    let mock_url = spawn_mock_github(move |req_line, headers, body| {
        if req_line.contains("/login/oauth/access_token") {
            assert!(body.contains("oauth/github-verify/callback"));
            return (
                200,
                r#"{"access_token":"ghu_VERIFY_EPHEMERAL_SECRET_999","refresh_token":"ghr_EPHEMERAL_888","scope":"read:user"}"#.to_owned(),
            );
        }
        assert!(headers.contains("Bearer ghu_VERIFY_EPHEMERAL_SECRET_999"));
        let is_fail = fm_ref.load(Ordering::SeqCst) == 1;
        if req_line.starts_with("GET /user ") {
            let repos = if is_fail { 1 } else { 0 };
            return (
                200,
                format!(r#"{{"id":5150,"login":"verify-dev","public_repos":{repos}}}"#),
            );
        }
        if req_line.starts_with("GET /user/starred/") {
            if is_fail {
                return (404, "{}".to_owned());
            }
            if req_line.contains("/org/r01 ") {
                return (204, String::new());
            }
            if req_line.contains("/org/r02 ") {
                // 403 未授 Starring: Read-only 必须优雅降级为 false 不中断
                return (403, r#"{"message":"Resource not accessible"}"#.to_owned());
            }
            return (404, "{}".to_owned());
        }
        if req_line.starts_with("GET /search/issues?") {
            let raw_path = req_line.split_whitespace().nth(1).unwrap_or("");
            q_ref.lock().unwrap().push(raw_path.to_owned());
            if is_fail {
                // recent_pr = 1, recent_issue = 0 -> 合计 1 不超过 1，未达标
                if raw_path.contains("is%3Apublic") && raw_path.contains("type%3Apr") {
                    return (200, r#"{"total_count":1,"items":[]}"#.to_owned());
                }
                return (200, r#"{"total_count":0,"items":[]}"#.to_owned());
            }
            if raw_path.contains("is%3Apublic") {
                return (200, r#"{"total_count":0,"items":[]}"#.to_owned());
            }
            if raw_path.contains("type%3Apr") && raw_path.contains("org%2Fr11") {
                return (
                    200,
                    r#"{"total_count":1,"items":[{"repository_url":"https://api.github.com/repos/Org/R11"}]}"#.to_owned(),
                );
            }
            if raw_path.contains("type%3Aissue") && raw_path.contains("org%2Fr02") {
                return (
                    200,
                    r#"{"total_count":2,"items":[{"repository_url":"https://api.github.com/repos/org/r02"},{"repository_url":"https://api.github.com/repos/org/r02"}]}"#.to_owned(),
                );
            }
            return (200, r#"{"total_count":0,"items":[]}"#.to_owned());
        }
        (404, "{}".to_owned())
    })
    .await;

    // 12 个绑定仓：验证每批最多 10 个 repo:（10 + 2 = 2 批 × 2 类型 = 4 次 + 2 次路径 A = 6 次 Search）
    let repos: Vec<String> = (1..=12).map(|i| format!("org/r{i:02}")).collect();
    let cfg = GithubVerifyConfig {
        enabled: true,
        client_id: Some("cid_v".to_owned()),
        client_secret: Some(SecretString::new("csec_v")),
        api_base_url: mock_url.clone(),
        oauth_base_url: mock_url,
        target_repos: repos,
        max_checked_repos: 20,
        ..Default::default()
    };
    let svc = GithubVerifyService::new(store, cfg, Some("https://bot.test".to_owned())).unwrap();

    // 1. 群聊发起并回调（public_repos = 0 但命中 r01 star、r02 2 issues、r11 1 PR -> BoundRepoContributor）
    let started = svc
        .start_verify("main", "ALICE_QQ", true, Some("group:G1"), &[])
        .await
        .unwrap();
    assert!(started.require_short_code);
    assert_eq!(started.mode, "short_code");
    assert_eq!(started.target_repos_count, 12);
    let state = started
        .authorize_url
        .split("state=")
        .nth(1)
        .unwrap()
        .to_owned();

    let cb = svc.handle_verify_callback("code_v1", &state).await.unwrap();
    assert!(cb.record.passed);
    assert!(!cb.record.path_a_passed);
    assert!(cb.record.path_b_passed);
    assert_eq!(
        cb.record.pass_reason,
        VerifyPassReason::BoundRepoContributor
    );
    assert_eq!(cb.record.matched_repos.len(), 3);
    assert_eq!(cb.record.matched_repos[0].repo, "org/r01");
    assert!(cb.record.matched_repos[0].starred);
    assert_eq!(cb.record.matched_repos[1].repo, "org/r02");
    assert!(!cb.record.matched_repos[1].starred); // 403 优雅降级
    assert_eq!(cb.record.matched_repos[1].issue_count, 2);
    assert_eq!(cb.record.matched_repos[2].repo, "org/r11");
    assert_eq!(cb.record.matched_repos[2].pr_count, 1);
    assert_eq!(search_queries.lock().unwrap().len(), 6);

    let code = cb
        .short_code
        .expect("group pass must issue 6-digit short code");
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));

    // 同一 state 重放必须拒绝
    assert!(matches!(
        svc.handle_verify_callback("code_v1", &state).await,
        Err(GithubIdentityError::InvalidState)
    ));

    // 他人无法抢绑且乱猜 6 次不会锁死 ALICE_QQ
    assert!(
        svc.confirm_verify_code("main", "EVE_QQ", &code)
            .await
            .is_err()
    );
    let wrong = if code == "000000" { "111111" } else { "000000" };
    for _ in 0..6 {
        assert!(
            svc.confirm_verify_code("main", "ATTACKER", wrong)
                .await
                .is_err()
        );
    }
    // 非 6 位格式拒绝且不消耗 ALICE 尝试次数
    assert!(
        svc.confirm_verify_code("main", "ALICE_QQ", "12ab")
            .await
            .is_err()
    );

    // ALICE 本人确认成功并落库
    let confirmed = svc
        .confirm_verify_code("main", "ALICE_QQ", &code)
        .await
        .unwrap();
    assert_eq!(confirmed.github_login, "verify-dev");
    assert!(
        svc.verify_status("main", "ALICE_QQ")
            .await
            .unwrap()
            .verified
    );

    // 2. ALICE 本人连续输错 5 次锁定作废
    let s2 = svc
        .start_verify("main", "ALICE_QQ", true, None, &[])
        .await
        .unwrap();
    let st2 = s2.authorize_url.split("state=").nth(1).unwrap().to_owned();
    let code2 = svc
        .handle_verify_callback("code_v2", &st2)
        .await
        .unwrap()
        .short_code
        .unwrap();
    let wrong2 = if code2 == "000000" {
        "111111"
    } else {
        "000000"
    };
    for i in 1..=4 {
        let e = svc
            .confirm_verify_code("main", "ALICE_QQ", wrong2)
            .await
            .unwrap_err();
        assert!(
            matches!(e, GithubIdentityError::InvalidShortCode { remaining_attempts: Some(r) } if r == 5 - i)
        );
    }
    assert!(matches!(
        svc.confirm_verify_code("main", "ALICE_QQ", wrong2).await,
        Err(GithubIdentityError::ShortCodeLocked)
    ));
    assert!(
        svc.confirm_verify_code("main", "ALICE_QQ", &code2)
            .await
            .is_err()
    );

    // 3. 群聊未达标 -> 绝不签发短码
    fail_mode.store(1, Ordering::SeqCst);
    let s_fail = svc
        .start_verify("main", "NEW_USER", true, None, &[])
        .await
        .unwrap();
    let st_fail = s_fail
        .authorize_url
        .split("state=")
        .nth(1)
        .unwrap()
        .to_owned();
    let cb_fail = svc
        .handle_verify_callback("code_fail", &st_fail)
        .await
        .unwrap();
    assert!(!cb_fail.record.passed);
    assert_eq!(cb_fail.record.pass_reason, VerifyPassReason::None);
    assert!(
        cb_fail.short_code.is_none(),
        "failed group verify must NOT issue short code"
    );
    assert!(
        svc.verify_status("main", "NEW_USER")
            .await
            .unwrap()
            .record
            .is_none()
    );

    // 4. 私聊 C2C -> 直接落库且不签发短码
    fail_mode.store(0, Ordering::SeqCst);
    let s_c2c = svc
        .start_verify("main", "DM_USER", false, None, &[])
        .await
        .unwrap();
    assert!(!s_c2c.require_short_code);
    let st_c2c = s_c2c
        .authorize_url
        .split("state=")
        .nth(1)
        .unwrap()
        .to_owned();
    let cb_c2c = svc
        .handle_verify_callback("code_dm", &st_c2c)
        .await
        .unwrap();
    assert!(cb_c2c.short_code.is_none());
    assert!(svc.verify_status("main", "DM_USER").await.unwrap().verified);

    // 5. 扫描 SQLite 主库与 WAL 文件原始字节：严格零 token 落盘！
    for path in [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
    ] {
        if let Ok(bytes) = std::fs::read(&path) {
            let lossy = String::from_utf8_lossy(&bytes);
            assert!(
                !lossy.contains("ghu_VERIFY_EPHEMERAL_SECRET_999"),
                "access_token leaked in {path:?}"
            );
            assert!(
                !lossy.contains("ghr_EPHEMERAL_888"),
                "refresh_token leaked in {path:?}"
            );
        }
    }
}

#[test]
fn verify_html_pages_escape_xss_and_pass_anti_slop_guards() {
    let xss = r#"<script>alert("xss")</script>"#;
    let guide = render_verify_guide_page(&VerifyGuidePageData {
        bot_name: xss.to_owned(),
        bot_id: "main".to_owned(),
        masked_openid: xss.to_owned(),
        is_group: true,
        scopes: vec!["read:user".to_owned()],
        public_repos_min: 1,
        recent_days: 14,
        recent_activity_min: 2,
        target_repos: vec!["example-org/petit-qqbot".to_owned()],
        authorize_url: "javascript:alert(1)".to_owned(),
        expires_in_secs: 300,
    });
    assert!(!guide.contains(xss));
    assert!(!guide.contains("javascript:alert"));
    assert!(guide.contains("只读核验"));
    assert!(guide.contains("backdrop-filter: blur(28px)"));

    let fail_rec = GithubVerifyRecord {
        bot_id: "main".to_owned(),
        qq_openid: "U1".to_owned(),
        github_id: 99,
        github_login: xss.to_owned(),
        avatar_url: Some("javascript:alert(2)".to_owned()),
        public_repos: 1,
        recent_days: 14,
        recent_pr_count: 1,
        recent_issue_count: 0,
        path_a_passed: false,
        path_b_passed: false,
        passed: false,
        pass_reason: VerifyPassReason::None,
        checked_repos: vec!["example-org/petit-qqbot".to_owned()],
        matched_repos: vec![],
        verified_at: "2026-12-07T12:00:00Z".to_owned(),
    };
    let fail_html = render_verify_result_page(&VerifyResultPageData {
        bot_name: "Hx-qqbot".to_owned(),
        masked_openid: "OPEN…1234".to_owned(),
        is_group: true,
        public_repos_min: 1,
        recent_activity_min: 2,
        record: fail_rec,
        short_code: None,
        command_prefix: "/gh verify-confirm".to_owned(),
        short_code_ttl_secs: 300,
        short_code_expires_at_unix: None,
        max_attempts: 5,
    });
    let disabled_html = render_verify_disabled_page(xss);

    for html in [&guide, &fail_html, &disabled_html] {
        assert!(!html.contains(xss));
        assert!(!html.contains("dot-grid"));
        assert!(!html.contains(".card::before"));
        assert!(!html.contains("border-left: 3px solid"));
        assert!(html.contains("prefers-reduced-motion"));
        assert!(html.contains("data-instant"));
    }
    assert!(fail_html.contains("data-step-3="));
    assert!(fail_html.contains("vstep-list"));
    assert!(fail_html.contains("shake-micro"));
    assert!(fail_html.contains("https://github.com/example-org/petit-qqbot"));
    assert!(fail_html.contains("UID 99"));
    assert!(disabled_html.contains("只读校验暂未启用"));
}
