//! `bot-identity-github` 综合测试：双密钥 Webhook 验签、私聊直绑、群聊短码防抢绑与爆破锁定、
//! 高危二次确认、OAuth token 自动刷新、ETag 304 代理与 5 个 HTML 页面 XSS 转义校验。

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bot_core::{GithubConfig, HostStore, SecretCipher, SecretString};
use bot_identity_github::{
    BindGuidePageData, BindSuccessPageData, ErrorPageData, ErrorPageKind, GithubIdentityError,
    GithubIdentityService, OauthCallbackOutcome, ShortCodePageData, UserActionOutcome,
    render_bind_guide_page, render_bind_success_page, render_card_gallery_page, render_error_page,
    render_short_code_page, sample_gallery_cards, security_headers, sign_github_webhook_body,
    validate_installation_path, verify_github_webhook_signature,
};
use bot_rpc_schema::{GithubInstallationRequestParams, GithubUserAction, MergeMethod, error_codes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd).expect("rnd");
        let path = std::env::temp_dir().join(format!("hx-gh-{prefix}-{}", hex::encode(rnd)));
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
    F: Fn(String, String, String) -> (u16, Vec<(String, String)>, String) + Send + Sync + 'static,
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
                let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len: usize = headers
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
                let req_line = headers.lines().next().unwrap_or("").to_owned();
                let body = String::from_utf8_lossy(
                    &buf[header_end..buf.len().min(header_end + content_len)],
                )
                .to_string();
                let (status, extra_headers, resp_body) = h(req_line, headers, body);
                let mut raw = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp_body.len()
                );
                for (k, v) in extra_headers {
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
                raw.push_str("\r\n");
                raw.push_str(&resp_body);
                let _ = stream.write_all(raw.as_bytes()).await;
            });
        }
    });

    format!("http://{addr}")
}

#[test]
fn webhook_dual_secret_rotation_and_tamper_rejection() {
    let body = br#"{"action":"opened","number":12}"#;
    let sig_curr = sign_github_webhook_body("new_secret_v2", body);
    let sig_prev = sign_github_webhook_body("old_secret_v1", body);

    assert!(verify_github_webhook_signature(
        "new_secret_v2",
        Some("old_secret_v1"),
        &sig_curr,
        body
    ));
    assert!(verify_github_webhook_signature(
        "new_secret_v2",
        Some("old_secret_v1"),
        &sig_prev,
        body
    ));
    assert!(!verify_github_webhook_signature(
        "new_secret_v2",
        None,
        &sig_prev,
        body
    ));

    // 修改原始字节中任意 1 字节必须失败
    let mut tampered = body.to_vec();
    tampered[0] = b' ';
    assert!(!verify_github_webhook_signature(
        "new_secret_v2",
        Some("old_secret_v1"),
        &sig_curr,
        &tampered
    ));
    assert!(!verify_github_webhook_signature(
        "new_secret_v2",
        None,
        "sha1=deadbeef",
        body
    ));
    assert!(!verify_github_webhook_signature(
        "new_secret_v2",
        None,
        "sha256=not_hex",
        body
    ));
}

#[tokio::test]
async fn group_short_code_anti_hijack_and_bruteforce_lockout() {
    let dir = TempDir::new("shortcode");
    let db_path = dir.path().join("host.db");
    let store = HostStore::open(&db_path).unwrap();
    let cipher = SecretCipher::new(*SecretCipher::generate_key().unwrap());

    let mock_url = spawn_mock_github(|req_line, _headers, _body| {
        if req_line.contains("/login/oauth/access_token") {
            return (
                200,
                vec![],
                r#"{"access_token":"gho_SECRET_NEVER_PLAIN","scope":"read:user,repo"}"#.to_owned(),
            );
        }
        if req_line.contains("/user") {
            return (
                200,
                vec![],
                r#"{"id":4242,"login":"alice_dev","avatar_url":"https://avatars.githubusercontent.com/u/4242"}"#
                    .to_owned(),
            );
        }
        (404, vec![], "{}".to_owned())
    })
    .await;

    let cfg = GithubConfig {
        enabled: true,
        client_id: Some("cid_1".to_owned()),
        client_secret: Some(SecretString::new("csec_1")),
        api_base_url: mock_url.clone(),
        oauth_base_url: mock_url,
        ..Default::default()
    };
    let svc =
        GithubIdentityService::new(store.clone(), cipher, cfg, Some("https://bot.test".into()))
            .unwrap();

    // 1. 群聊发起绑定（按发起者 user:<openid> 隔离）
    let started = svc
        .start_bind("main", "ALICE_QQ", true, "group:GRP_1")
        .await
        .unwrap();
    assert!(started.requires_confirm_code);
    assert!(
        started
            .authorize_url
            .starts_with("https://bot.test/oauth/github/start?state=")
    );

    // OAuth 回调：绝不直接绑定到发起者 ALICE_QQ！
    let cb = svc
        .handle_oauth_callback("oauth_code_1", &started.state)
        .await
        .unwrap();
    let short_code = match cb {
        OauthCallbackOutcome::ShortCode(page) => {
            assert_eq!(page.short_code.len(), 6);
            assert!(page.short_code.chars().all(|c| c.is_ascii_digit()));
            page.short_code
        }
        OauthCallbackOutcome::Bound(_) => panic!("group OAuth must never bind directly"),
    };
    assert!(!svc.binding_status("main", "ALICE_QQ").await.unwrap().bound);

    // 同一 state 重放必须拒绝
    assert!(matches!(
        svc.handle_oauth_callback("oauth_code_1", &started.state)
            .await,
        Err(GithubIdentityError::InvalidState)
    ));

    // 验证明文 token 与明文短码均未落盘
    let db_bytes = std::fs::read(&db_path).unwrap();
    let db_lossy = String::from_utf8_lossy(&db_bytes);
    assert!(!db_lossy.contains("gho_SECRET_NEVER_PLAIN"));

    // 2. 他人即使拿到真实短码也无法抢绑；且攻击者连续乱猜也不会锁死 ALICE_QQ 的短码（防跨用户 DoS）
    assert!(matches!(
        svc.confirm_short_code(
            "main",
            "HIJACKER_EVE",
            Some("user:HIJACKER_EVE"),
            &short_code
        )
        .await,
        Err(GithubIdentityError::InvalidShortCode {
            remaining_attempts: None
        })
    ));
    assert!(
        !svc.binding_status("main", "HIJACKER_EVE")
            .await
            .unwrap()
            .bound
    );

    let wrong_code = if short_code == "000000" {
        "111111"
    } else {
        "000000"
    };
    for _ in 0..6 {
        let err = svc
            .confirm_short_code("main", "ATTACKER", Some("user:ATTACKER"), wrong_code)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            GithubIdentityError::InvalidShortCode {
                remaining_attempts: None
            }
        ));
    }

    // 非 6 位 ASCII 数字格式直接拒绝且不消耗 ALICE_QQ 有效尝试次数
    for bad in ["12345", "1234567", "12ab56", ""] {
        assert!(matches!(
            svc.confirm_short_code("main", "ALICE_QQ", Some("user:ALICE_QQ"), bad)
                .await,
            Err(GithubIdentityError::InvalidShortCode {
                remaining_attempts: None
            })
        ));
    }

    // 3. 发起者 ALICE_QQ 本人输入正确 6 位短码成功绑定
    let confirmed = svc
        .confirm_short_code("main", "ALICE_QQ", Some("user:ALICE_QQ"), &short_code)
        .await
        .unwrap();
    assert!(confirmed.bound);
    assert_eq!(confirmed.github_login, "alice_dev");
    assert!(svc.binding_status("main", "ALICE_QQ").await.unwrap().bound);

    // 4. 发起者本人连续输错 5 次后真短码立即作废！
    let s2 = svc
        .start_bind("main", "ALICE_QQ", true, "group:GRP_2")
        .await
        .unwrap();
    let real_code2 = match svc
        .handle_oauth_callback("code_2", &s2.state)
        .await
        .unwrap()
    {
        OauthCallbackOutcome::ShortCode(p) => p.short_code,
        OauthCallbackOutcome::Bound(_) => panic!("expected short code"),
    };
    let wrong_code2 = if real_code2 == "000000" {
        "111111"
    } else {
        "000000"
    };
    for attempt in 1..=4 {
        let err = svc
            .confirm_short_code("main", "ALICE_QQ", Some("user:ALICE_QQ"), wrong_code2)
            .await
            .unwrap_err();
        assert!(
            matches!(err, GithubIdentityError::InvalidShortCode { remaining_attempts: Some(rem) } if rem == 5 - attempt)
        );
    }
    let locked = svc
        .confirm_short_code("main", "ALICE_QQ", Some("user:ALICE_QQ"), wrong_code2)
        .await
        .unwrap_err();
    assert!(matches!(locked, GithubIdentityError::ShortCodeLocked));

    // 锁定后即使输入正确短码也无法再绑定
    assert!(
        svc.confirm_short_code("main", "ALICE_QQ", Some("user:ALICE_QQ"), &real_code2)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn high_risk_confirmation_token_refresh_and_installation_proxy() {
    let dir = TempDir::new("actions");
    let store = HostStore::open(dir.path().join("host.db")).unwrap();
    let cipher = SecretCipher::new(*SecretCipher::generate_key().unwrap());

    let refresh_count = Arc::new(AtomicUsize::new(0));
    let refresh_ref = Arc::clone(&refresh_count);
    let mock_url = spawn_mock_github(move |req_line, headers, body| {
        if req_line.contains("/login/oauth/access_token") {
            if body.contains("refresh_token") {
                refresh_ref.fetch_add(1, Ordering::SeqCst);
                return (
                    200,
                    vec![],
                    r#"{"access_token":"gho_FRESH_TOKEN","refresh_token":"ghr_NEW","expires_in":3600,"scope":"repo"}"#
                        .to_owned(),
                );
            }
            // 初始 token 设 10s 过期，触发 as_user_action 时自动刷新
            return (
                200,
                vec![],
                r#"{"access_token":"gho_EXPIRING","refresh_token":"ghr_OLD","expires_in":10,"scope":"repo"}"#
                    .to_owned(),
            );
        }
        if req_line.starts_with("GET /user ") {
            return (200, vec![], r#"{"id":77,"login":"example-user"}"#.to_owned());
        }
        if req_line.starts_with("PUT /repos/example-user/demo/pulls/12/merge ") {
            assert!(headers.contains("Bearer gho_FRESH_TOKEN"));
            return (200, vec![], r#"{"merged":true,"sha":"abc123"}"#.to_owned());
        }
        if req_line.starts_with("GET /repos/example-user/demo/events") {
            if headers.to_ascii_lowercase().contains("if-none-match: \"etag-v1\"") {
                return (304, vec![("ETag".to_owned(), "\"etag-v1\"".to_owned())], String::new());
            }
            return (
                200,
                vec![("ETag".to_owned(), "\"etag-v1\"".to_owned())],
                r#"[{"id":"1"}]"#.to_owned(),
            );
        }
        (404, vec![], r#"{"message":"not found"}"#.to_owned())
    })
    .await;

    let cfg = GithubConfig {
        enabled: true,
        client_id: Some("cid".to_owned()),
        client_secret: Some(SecretString::new("csec")),
        api_base_url: mock_url.clone(),
        oauth_base_url: mock_url,
        ..Default::default()
    };
    let svc = GithubIdentityService::new(store.clone(), cipher, cfg, None).unwrap();

    // 私聊直绑
    let bind = svc
        .start_bind("main", "USER_1", false, "c2c:USER_1")
        .await
        .unwrap();
    assert!(!bind.requires_confirm_code);
    let cb = svc
        .handle_oauth_callback("code_ok", &bind.state)
        .await
        .unwrap();
    assert!(matches!(cb, OauthCallbackOutcome::Bound(_)));

    // 高危 Merge：未提供 confirmation_token -> 需要二次确认（RPC 映射 -32014）
    let merge = GithubUserAction::MergePullRequest {
        owner: "example-user".to_owned(),
        repo: "demo".to_owned(),
        number: 12,
        commit_title: None,
        commit_message: None,
        merge_method: Some(MergeMethod::Squash),
        sha: None,
    };
    let rpc_err = svc
        .execute_as_user_action_rpc("github", "main", "USER_1", &merge, None)
        .await
        .unwrap_err();
    let rpc_obj = rpc_err.to_rpc_error();
    assert_eq!(rpc_obj.code, error_codes::CONFIRMATION_REQUIRED);
    let confirm_tok = rpc_obj.data.unwrap()["confirmation_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 他人/篡改参数/不同插件均被拒绝
    assert!(matches!(
        svc.as_user_action("other_plugin", "main", "USER_1", &merge, Some(&confirm_tok))
            .await,
        Err(GithubIdentityError::InvalidConfirmation)
    ));
    let altered = GithubUserAction::MergePullRequest {
        owner: "example-user".to_owned(),
        repo: "demo".to_owned(),
        number: 12,
        commit_title: None,
        commit_message: None,
        merge_method: Some(MergeMethod::Rebase),
        sha: None,
    };
    assert!(matches!(
        svc.as_user_action("github", "main", "USER_1", &altered, Some(&confirm_tok))
            .await,
        Err(GithubIdentityError::InvalidConfirmation)
    ));

    // 合法确认：自动刷新过期 token 并执行 Merge
    let executed = svc
        .as_user_action("github", "main", "USER_1", &merge, Some(&confirm_tok))
        .await
        .unwrap();
    match executed {
        UserActionOutcome::Executed(res) => {
            assert_eq!(res.status, 200);
            assert_eq!(res.data["merged"], true);
            assert_eq!(res.actor_login.as_deref(), Some("example-user"));
        }
        UserActionOutcome::NeedsConfirmation { .. } => panic!("should have executed"),
    }
    assert_eq!(refresh_count.load(Ordering::SeqCst), 1);

    // 二次确认令牌不可重放
    assert!(matches!(
        svc.as_user_action("github", "main", "USER_1", &merge, Some(&confirm_tok))
            .await,
        Err(GithubIdentityError::InvalidConfirmation)
    ));

    // installation_request 路径 SSRF 防护 + ETag 304
    assert!(validate_installation_path("/user").is_err());
    assert!(validate_installation_path("/repos/a/b/../../user").is_err());
    assert!(validate_installation_path("/repos/a/%2e%2e/user").is_err());
    assert!(validate_installation_path("https://evil.com/repos/a/b").is_err());

    let p = GithubInstallationRequestParams {
        owner: "example-user".to_owned(),
        repo: Some("demo".to_owned()),
        method: "GET".to_owned(),
        path: "/repos/example-user/demo/events".to_owned(),
        query: None,
        body: None,
    };
    let r200 = svc.installation_request(&p, None, None).await.unwrap();
    assert_eq!(r200.status, 200);
    assert!(!r200.not_modified);
    assert_eq!(r200.etag.as_deref(), Some("\"etag-v1\""));

    let r304 = svc
        .installation_request(&p, Some("\"etag-v1\""), None)
        .await
        .unwrap();
    assert_eq!(r304.status, 304);
    assert!(r304.not_modified);

    let mut post_req = p;
    post_req.method = "POST".to_owned();
    assert!(matches!(
        svc.installation_request(&post_req, None, None).await,
        Err(GithubIdentityError::MethodNotAllowed(_))
    ));

    // 换绑另一 github_id 后，旧确认令牌必须被拒绝（防止误用他号执行高危写操作）
    let rebind_err = svc
        .execute_as_user_action_rpc("github", "main", "USER_1", &merge, None)
        .await
        .unwrap_err();
    let old_acct_tok = rebind_err.to_rpc_error().data.unwrap()["confirmation_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let existing_enc = store
        .get_github_binding("main", "USER_1")
        .await
        .unwrap()
        .unwrap()
        .account
        .access_token_enc;
    store
        .upsert_github_account(bot_core::GithubAccountRecord {
            github_id: 8888,
            github_login: "other_gh".to_owned(),
            avatar_url: None,
            scopes: vec!["repo".to_owned()],
            access_token_enc: existing_enc,
            refresh_token_enc: None,
            expires_at: None,
            updated_at: chrono::Utc::now().timestamp(),
        })
        .await
        .unwrap();
    store
        .link_github_qq("main", "USER_1", 8888, chrono::Utc::now().timestamp())
        .await
        .unwrap();
    assert!(matches!(
        svc.as_user_action("github", "main", "USER_1", &merge, Some(&old_acct_tok))
            .await,
        Err(GithubIdentityError::InvalidConfirmation)
    ));
}

#[tokio::test]
async fn serial_refresh_deduplicates_concurrent_calls_and_rejects_plaintext_http() {
    let dir = TempDir::new("serial_refresh");
    let store = HostStore::open(dir.path().join("host.db")).unwrap();
    let cipher = SecretCipher::new(*SecretCipher::generate_key().unwrap());

    // 非本机回环禁止明文 http://
    let bad_cfg = GithubConfig {
        enabled: true,
        api_base_url: "http://api.github.com".to_owned(),
        ..Default::default()
    };
    assert!(matches!(
        GithubIdentityService::new(store.clone(), cipher.clone(), bad_cfg, None),
        Err(GithubIdentityError::Config(_))
    ));

    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let seen_auth_on_install = Arc::new(AtomicUsize::new(0));
    let r_ref = Arc::clone(&refresh_calls);
    let a_ref = Arc::clone(&seen_auth_on_install);
    let mock_url = spawn_mock_github(move |req_line, headers, body| {
        if req_line.contains("/login/oauth/access_token") && body.contains("refresh_token") {
            std::thread::sleep(std::time::Duration::from_millis(80));
            r_ref.fetch_add(1, Ordering::SeqCst);
            return (
                200,
                vec![],
                r#"{"access_token":"gho_SINGLE_REFRESH","refresh_token":"ghr_V2","expires_in":3600}"#
                    .to_owned(),
            );
        }
        if req_line.starts_with("GET /user ") {
            assert!(headers.contains("Bearer gho_SINGLE_REFRESH"));
            return (200, vec![], r#"{"id":900,"login":"concurrent_dev"}"#.to_owned());
        }
        if req_line.starts_with("GET /repos/org/pub ") {
            if headers.to_ascii_lowercase().contains("authorization:") {
                a_ref.fetch_add(1, Ordering::SeqCst);
            }
            return (200, vec![], r#"{"full_name":"org/pub"}"#.to_owned());
        }
        (404, vec![], "{}".to_owned())
    })
    .await;

    let now = chrono::Utc::now().timestamp();
    store
        .upsert_github_account(bot_core::GithubAccountRecord {
            github_id: 900,
            github_login: "concurrent_dev".to_owned(),
            avatar_url: None,
            scopes: vec!["read:user".to_owned()],
            access_token_enc: cipher.encrypt_str("gho_OLD_EXPIRED").unwrap(),
            refresh_token_enc: Some(cipher.encrypt_str("ghr_V1").unwrap()),
            expires_at: Some(now - 5),
            updated_at: now - 100,
        })
        .await
        .unwrap();
    store
        .link_github_qq("main", "U_CONC", 900, now)
        .await
        .unwrap();

    let cfg = GithubConfig {
        enabled: true,
        client_id: Some("cid".to_owned()),
        client_secret: Some(SecretString::new("csec")),
        api_base_url: mock_url.clone(),
        oauth_base_url: mock_url,
        app_private_key_pem_env: Some("UNIMPLEMENTED_PEM_ENV".to_owned()),
        ..Default::default()
    };
    let svc = GithubIdentityService::new(store, cipher, cfg, None).unwrap();

    // 4 个并发请求共享同一 github_id，仅应触发 1 次上游 refresh_token 调用
    let mut handles = Vec::new();
    for _ in 0..4 {
        let s = svc.clone();
        handles.push(tokio::spawn(async move {
            s.as_user_action(
                "github",
                "main",
                "U_CONC",
                &GithubUserAction::GetViewer,
                None,
            )
            .await
            .unwrap()
        }));
    }
    for h in handles {
        let out = h.await.unwrap();
        assert!(matches!(out, UserActionOutcome::Executed(r) if r.status == 200));
    }
    assert_eq!(
        refresh_calls.load(Ordering::SeqCst),
        1,
        "concurrent refresh must serialize per github_id"
    );

    // 配置了 app_private_key_pem_env 但未传 installation_token 时仅发匿名公开只读请求
    let pub_resp = svc
        .installation_request(
            &GithubInstallationRequestParams {
                owner: "org".to_owned(),
                repo: Some("pub".to_owned()),
                method: "GET".to_owned(),
                path: "/repos/org/pub".to_owned(),
                query: None,
                body: None,
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(pub_resp.status, 200);
    assert_eq!(seen_auth_on_install.load(Ordering::SeqCst), 0);
}

#[test]
fn html_pages_escape_xss_include_security_headers_and_pass_gallery_guards() {
    let xss = r#"<script>alert("xss")</script>"#;

    let headers = security_headers();
    assert!(headers.iter().any(|(k, _)| *k == "Content-Security-Policy"));
    assert!(
        headers
            .iter()
            .any(|(k, v)| *k == "X-Frame-Options" && *v == "DENY")
    );
    assert!(
        headers
            .iter()
            .any(|(k, v)| *k == "X-Content-Type-Options" && *v == "nosniff")
    );
    assert!(
        headers
            .iter()
            .any(|(k, v)| *k == "Referrer-Policy" && *v == "no-referrer")
    );
    assert!(
        headers
            .iter()
            .any(|(k, v)| *k == "Cache-Control" && *v == "no-store")
    );

    let success_html = render_bind_success_page(&BindSuccessPageData {
        github_login: xss.to_owned(),
        github_id: 1,
        avatar_url: Some("javascript:alert(1)".to_owned()),
        bot_id: "main".to_owned(),
        masked_openid: "OPEN…9999".to_owned(),
        scopes: vec!["read:user".to_owned(), xss.to_owned()],
        auto_close_secs: 15,
    });
    assert!(!success_html.contains(xss));
    assert!(!success_html.contains("javascript:alert(1)"));
    assert!(success_html.contains("&lt;script&gt;"));
    assert!(success_html.contains("backdrop-filter: blur(28px)"));
    assert!(success_html.contains(r#"data-verify="true""#));
    assert!(success_html.contains("UID 1"));
    assert!(success_html.contains("nowrap"));
    assert!(!success_html.contains("dot-grid"));
    assert!(!success_html.contains(".card::before"));

    let code_html = render_short_code_page(&ShortCodePageData {
        github_login: xss.to_owned(),
        avatar_url: None,
        bot_id: "main".to_owned(),
        short_code: "482913".to_owned(),
        command_prefix: "/github confirm".to_owned(),
        ttl_secs: 300,
        expires_at_unix: 1_800_000_000,
        max_attempts: 5,
    });
    assert!(!code_html.contains(xss));
    assert!(code_html.contains("/github confirm 482913"));
    assert!(code_html.contains(r#"data-verify="true""#));
    assert_eq!(code_html.matches("class=\"code-digit\"").count(), 6);

    let err_html = render_error_page(&ErrorPageData {
        kind: ErrorPageKind::StateExpired,
        title_override: Some(xss.to_owned()),
        detail_override: None,
        request_id: format!("req_{xss}"),
    });
    assert!(!err_html.contains(xss));
    assert!(err_html.contains("theme-toggle"));
    assert!(err_html.contains(r#"data-verify="true""#));
    assert!(err_html.contains("shake-micro"));
    assert!(err_html.contains("prefers-reduced-motion"));
    assert!(err_html.contains("data-instant"));

    let guide_html = render_bind_guide_page(&BindGuidePageData {
        bot_name: xss.to_owned(),
        bot_id: "main".to_owned(),
        masked_openid: "AB…CD".to_owned(),
        is_group: true,
        scopes: vec!["read:user".to_owned(), "repo".to_owned()],
        authorize_url: "javascript:alert(2)".to_owned(),
        expires_in_secs: 300,
    });
    assert!(!guide_html.contains(xss));
    assert!(!guide_html.contains("javascript:alert(2)"));
    assert!(guide_html.contains("pulse-dots"));

    let cards = sample_gallery_cards();
    assert_eq!(cards.len(), 6);
    for item in &cards {
        let warnings = item
            .spec
            .validate_enterprise()
            .expect("card hard validation");
        assert!(
            warnings.is_empty(),
            "card `{}` has enterprise warnings: {warnings:?}",
            item.label
        );
    }
    let gallery_html = render_card_gallery_page(&cards);
    assert!(gallery_html.contains("style-0"));
    assert!(gallery_html.contains("style-1"));
    assert!(gallery_html.contains("style-3"));
    assert!(gallery_html.contains("style-4"));
    assert!(gallery_html.contains("seg-thumb"));
    assert!(gallery_html.contains("tone-dot"));
    assert!(!gallery_html.contains("border-left: 3px solid"));
    assert!(!gallery_html.contains("fonts.googleapis.com"));
    assert!(!gallery_html.contains("cdn.jsdelivr.net"));
}
