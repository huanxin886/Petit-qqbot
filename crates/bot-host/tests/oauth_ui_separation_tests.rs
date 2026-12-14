//! 前后端分离（`server.oauth_ui_base_url`）后端重定向与一次性 Ticket API 端到端集成测试。

#![forbid(unsafe_code)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bot_core::{
    BotConfig, GithubConfig, GithubVerifyConfig, HostConfig, SecretCipher, SecretString,
    ServerConfig, StorageConfig,
};
use bot_host::{HostRuntime, build_kastron_app};
use common::TempDir;
use kastron::KastronServer;
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const BIND_ACCESS_SECRET: &str = "gho_BIND_PLAINTEXT_SECRET_999";
const BIND_REFRESH_SECRET: &str = "ghr_BIND_REFRESH_SECRET_888";
const VERIFY_ACCESS_SECRET: &str = "ghu_VERIFY_ZERO_TOKEN_SECRET_777";
const BIND_CLIENT_SECRET: &str = "cs_bind_secret_should_never_leak";
const VERIFY_CLIENT_SECRET: &str = "cs_verify_secret_should_never_leak";
const UI_BASE: &str = "https://verify.example.com";

async fn spawn_mock_github() -> (String, Arc<AtomicBool>) {
    let verify_should_pass = Arc::new(AtomicBool::new(true));
    let pass_ref = Arc::clone(&verify_should_pass);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let pass_flag = Arc::clone(&pass_ref);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let req_line = req.lines().next().unwrap_or("");
                let is_verify_req = req.contains(VERIFY_ACCESS_SECRET)
                    || req.contains("code_verify")
                    || req.contains(VERIFY_CLIENT_SECRET);
                let should_pass = pass_flag.load(Ordering::SeqCst);

                let (code, body) = if req_line.contains("/login/oauth/access_token") {
                    if is_verify_req {
                        (
                            200,
                            format!(
                                r#"{{"access_token":"{VERIFY_ACCESS_SECRET}","scope":"read:user"}}"#
                            ),
                        )
                    } else {
                        (
                            200,
                            format!(
                                r#"{{"access_token":"{BIND_ACCESS_SECRET}","refresh_token":"{BIND_REFRESH_SECRET}","expires_in":28800,"scope":"read:user,repo"}}"#
                            ),
                        )
                    }
                } else if req_line.starts_with("GET /user ") {
                    let repos = if is_verify_req && !should_pass { 0 } else { 4 };
                    (
                        200,
                        format!(
                            r#"{{"id":4242,"login":"bot-tester","avatar_url":"https://avatars.githubusercontent.com/u/4242","public_repos":{repos}}}"#
                        ),
                    )
                } else if req_line.starts_with("GET /user/starred/") {
                    if should_pass {
                        (204, String::new())
                    } else {
                        (404, "{}".to_owned())
                    }
                } else if req_line.starts_with("GET /search/issues?") {
                    if should_pass {
                        (200, r#"{"total_count":2,"items":[]}"#.to_owned())
                    } else {
                        (200, r#"{"total_count":0,"items":[]}"#.to_owned())
                    }
                } else {
                    (404, "{}".to_owned())
                };

                let reason = if code == 204 { "No Content" } else { "OK" };
                let resp = format!(
                    "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), verify_should_pass)
}

async fn boot_separated_host(
    dir: &TempDir,
    mock_url: &str,
    github_enabled: bool,
    verify_enabled: bool,
) -> (String, HostRuntime, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}/"); // 故意带尾斜杠验证去除

    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: addr.to_string(),
            public_base_url: Some(base.clone()),
            oauth_ui_base_url: Some(format!("{UI_BASE}/")), // 故意带尾斜杠
            admin_tokens: vec![SecretString::new("adm_sep_token")],
            ..Default::default()
        },
        storage: StorageConfig {
            db_path: dir.path.join("host.db"),
            plugins_dir: dir.path.join("plugins"),
            plugins_data_dir: dir.path.join("data/plugins"),
            media_dir: dir.path.join("data/media"),
            ..Default::default()
        },
        bots: vec![BotConfig {
            id: "main".to_owned(),
            app_id: "10209999".to_owned(),
            app_secret: Some(SecretString::new("qq_secret_sep")),
            app_secret_env: None,
            sandbox: true,
            api_base_url: Some(mock_url.to_owned()),
            token_url: Some(format!("{mock_url}/token")),
            default_render_mode: Default::default(),
            markdown_template_id: None,
            template_param_mapping: None,
            enabled: true,
        }],
        github: GithubConfig {
            enabled: github_enabled,
            client_id: Some("cid_bind".to_owned()),
            client_secret: Some(SecretString::new(BIND_CLIENT_SECRET)),
            api_base_url: mock_url.to_owned(),
            oauth_base_url: mock_url.to_owned(),
            oauth_scopes: vec!["read:user".to_owned(), "repo".to_owned()],
            bot_display_name: Some("ExampleBot".to_owned()),
            ..Default::default()
        },
        github_verify: GithubVerifyConfig {
            enabled: verify_enabled,
            client_id: Some("cid_verify".to_owned()),
            client_secret: Some(SecretString::new(VERIFY_CLIENT_SECRET)),
            client_secret_env: None,
            api_base_url: mock_url.to_owned(),
            oauth_base_url: mock_url.to_owned(),
            target_repos: vec!["HxOrg/Static-Repo".to_owned()],
            include_dynamic_repos: true,
            bot_display_name: "ExampleBot".to_owned(),
            ..Default::default()
        },
        ..Default::default()
    };

    let key = *SecretCipher::generate_key().unwrap();
    let runtime = HostRuntime::bootstrap(cfg, key, None, None).await.unwrap();
    let app = build_kastron_app(runtime.state.clone()).unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = KastronServer::new(listener, app)
            .drain_timeout(Duration::from_secs(1))
            .run_with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    (format!("http://{addr}"), runtime, tx)
}

fn no_redirect_client() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn extract_ticket_from_location(loc: &str) -> String {
    let prefix = format!("{UI_BASE}/result#t=");
    assert!(
        loc.starts_with(&prefix),
        "expected Location starting with `{prefix}`, got `{loc}`"
    );
    let ticket = &loc[prefix.len()..];
    assert_eq!(ticket.len(), 43, "expected 43-char base64url ticket");
    ticket.to_owned()
}

fn assert_redirect_security_headers(headers: &reqwest::header::HeaderMap) {
    assert_eq!(
        headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "no-store"
    );
    assert_eq!(
        headers
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "no-referrer"
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "nosniff"
    );
    assert_eq!(
        headers
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "DENY"
    );
    if let Some(ct) = headers.get("content-type").and_then(|v| v.to_str().ok()) {
        assert!(
            !ct.to_ascii_lowercase().contains("text/html"),
            "302 redirect must not emit text/html content-type, got `{ct}`"
        );
    }
}

fn extract_query_param(url: &str, key: &str) -> String {
    let parsed = reqwest::Url::parse(url).expect("valid url");
    parsed
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| panic!("missing query `{key}` in `{url}`"))
}

async fn consume_ticket_json(client: &Client, base: &str, ticket: &str) -> (u16, Value) {
    let resp = client
        .post(format!("{base}/api/oauth/result"))
        .json(&json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    assert_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "no-store"
    );
    assert_eq!(
        resp.headers()
            .get("referrer-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "no-referrer"
    );
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "nosniff"
    );
    let text = resp.text().await.unwrap();
    for secret in [
        BIND_ACCESS_SECRET,
        BIND_REFRESH_SECRET,
        VERIFY_ACCESS_SECRET,
        BIND_CLIENT_SECRET,
        VERIFY_CLIENT_SECRET,
    ] {
        assert!(!text.contains(secret), "secret leaked in API response!");
    }
    let val: Value = serde_json::from_str(&text).expect("valid json response");
    (status, val)
}

#[tokio::test]
async fn test_oauth_ui_separation_full_flow_and_zero_html() {
    let dir = TempDir::new("oauth_ui_sep");
    let (mock_url, verify_pass_flag) = spawn_mock_github().await;
    let (base, runtime, stop_tx) = boot_separated_host(&dir, &mock_url, true, true).await;
    let client = no_redirect_client();

    // 添加动态校验仓库（含与静态重复项测试去重）。
    runtime
        .state
        .github_verify
        .add_repo("hxorg/dynamic-repo", Some("manual"), Some("admin"))
        .await
        .unwrap();
    runtime
        .state
        .github_verify
        .add_repo("hxorg/static-repo", Some("subscription"), Some("plugin"))
        .await
        .unwrap();

    // 1. GET /api/oauth/meta
    let meta_resp = client
        .get(format!("{base}/api/oauth/meta"))
        .send()
        .await
        .unwrap();
    assert_eq!(meta_resp.status().as_u16(), 200);
    assert_eq!(
        meta_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        meta_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let meta: Value = meta_resp.json().await.unwrap();
    assert_eq!(meta["bot_name"], "ExampleBot");
    assert_eq!(meta["github_enabled"], true);
    assert_eq!(meta["github_verify_enabled"], true);
    assert_eq!(
        meta["start_urls"]["bind"],
        format!("{base}/oauth/github/start")
    );
    assert_eq!(
        meta["start_urls"]["verify"],
        format!("{base}/oauth/github-verify/start")
    );
    assert_eq!(
        meta["verify_rules"]["target_repos"],
        json!(["hxorg/static-repo", "hxorg/dynamic-repo"])
    );

    // 2. guide 302 兼容重定向与 query 注入过滤（零 HTML）。
    for (src_path, dst_path) in [
        ("/oauth/github/guide", "/guide"),
        ("/oauth/github-verify/guide", "/verify-guide"),
    ] {
        let ok_res = client
            .get(format!(
                "{base}{src_path}?state=Abc_123-xyz&mode=short_code&theme=dark&next=https://evil.com"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_res.status().as_u16(), 302);
        assert_redirect_security_headers(ok_res.headers());
        assert_eq!(
            ok_res.headers().get("location").unwrap().to_str().unwrap(),
            format!("{UI_BASE}{dst_path}?state=Abc_123-xyz&mode=short_code&theme=dark")
        );
        assert!(ok_res.text().await.unwrap().is_empty());

        let dirty_res = client
            .get(format!(
                "{base}{src_path}?state=bad%3Cscript%3E&mode=admin&theme=neon&redirect=http://evil"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(dirty_res.status().as_u16(), 302);
        assert_eq!(
            dirty_res
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap(),
            format!("{UI_BASE}{dst_path}")
        );
        assert!(dirty_res.text().await.unwrap().is_empty());
    }

    // 3. start_bind（私聊直连）-> guide/start/callback -> bind_success
    let bind_direct = runtime
        .state
        .github
        .start_bind("main", "OPENID_DIRECT_1234", false, "c2c:1")
        .await
        .unwrap();
    assert_eq!(
        bind_direct.authorize_url,
        format!("{UI_BASE}/guide?state={}&mode=direct", bind_direct.state)
    );

    // start 无 go=1 -> 302 到 Cloudflare guide
    let st_no_go = client
        .get(format!(
            "{base}/oauth/github/start?state={}",
            bind_direct.state
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(st_no_go.status().as_u16(), 302);
    assert_redirect_security_headers(st_no_go.headers());
    assert_eq!(
        st_no_go
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
        format!("{UI_BASE}/guide?state={}&mode=direct", bind_direct.state)
    );
    assert!(st_no_go.text().await.unwrap().is_empty());

    // start 带 go=1 -> 302 到 GitHub authorize（redirect_uri 仍指向后端）
    let st_go = client
        .get(format!(
            "{base}/oauth/github/start?state={}&go=1",
            bind_direct.state
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(st_go.status().as_u16(), 302);
    assert_redirect_security_headers(st_go.headers());
    let gh_loc = st_go.headers().get("location").unwrap().to_str().unwrap();
    assert!(gh_loc.starts_with(&format!("{mock_url}/login/oauth/authorize?")));
    assert!(gh_loc.contains("%2Foauth%2Fgithub%2Fcallback"));

    // callback -> 302 /result#t=<ticket> -> POST /api/oauth/result (200 -> 410)
    let cb_bind_direct = client
        .get(format!(
            "{base}/oauth/github/callback?code=code_bind_1&state={}",
            bind_direct.state
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_bind_direct.status().as_u16(), 302);
    assert_redirect_security_headers(cb_bind_direct.headers());
    let t1 = extract_ticket_from_location(
        cb_bind_direct
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    );
    assert!(cb_bind_direct.text().await.unwrap().is_empty());

    let (code, body) = consume_ticket_json(&client, &base, &t1).await;
    assert_eq!(code, 200);
    assert_eq!(body["kind"], "bind_success");
    assert_eq!(body["bot_name"], "ExampleBot");
    assert_eq!(body["data"]["github_login"], "bot-tester");
    assert_eq!(body["data"]["github_id"], 4242);
    assert_eq!(
        body["data"]["avatar_url"],
        "https://avatars.githubusercontent.com/u/4242"
    );
    assert_eq!(body["data"]["bot_id"], "main");
    assert_eq!(body["data"]["scopes"], json!(["read:user", "repo"]));
    assert!(body["data"]["bound_at"].is_string());

    // 二次消费 -> 410 expired_or_used
    let (code_again, body_again) = consume_ticket_json(&client, &base, &t1).await;
    assert_eq!(code_again, 410);
    assert_eq!(body_again["error"], "expired_or_used");

    // 4. start_bind（群聊短码）-> bind_short_code
    let bind_group = runtime
        .state
        .github
        .start_bind("main", "OPENID_GROUP_5678", true, "group:g1")
        .await
        .unwrap();
    assert_eq!(
        bind_group.authorize_url,
        format!("{UI_BASE}/guide?state={}&mode=short_code", bind_group.state)
    );
    let cb_bind_group = client
        .get(format!(
            "{base}/oauth/github/callback?code=code_bind_2&state={}",
            bind_group.state
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_bind_group.status().as_u16(), 302);
    let t2 = extract_ticket_from_location(
        cb_bind_group
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let (c2, b2) = consume_ticket_json(&client, &base, &t2).await;
    assert_eq!(c2, 200);
    assert_eq!(b2["kind"], "bind_short_code");
    let sc = b2["data"]["short_code"].as_str().unwrap();
    assert_eq!(sc.len(), 6);
    assert_eq!(b2["data"]["command"], format!("/github confirm {sc}"));
    assert_eq!(b2["data"]["max_attempts"], 5);
    assert!(b2["data"]["expires_at"].is_string());

    // 5. start_verify（私聊直连通过）-> verify_pass
    let v_direct = runtime
        .state
        .github_verify
        .start_verify("main", "OPENID_V_DIRECT", false, None, &[])
        .await
        .unwrap();
    assert!(
        v_direct
            .authorize_url
            .starts_with(&format!("{UI_BASE}/verify-guide?state="))
    );
    assert!(v_direct.authorize_url.ends_with("&mode=direct"));
    let v_direct_state = extract_query_param(&v_direct.authorize_url, "state");

    let cb_v_direct = client
        .get(format!(
            "{base}/oauth/github-verify/callback?code=code_verify_1&state={v_direct_state}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_v_direct.status().as_u16(), 302);
    assert_redirect_security_headers(cb_v_direct.headers());
    let t3 = extract_ticket_from_location(
        cb_v_direct
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let (c3, b3) = consume_ticket_json(&client, &base, &t3).await;
    assert_eq!(c3, 200);
    assert_eq!(b3["kind"], "verify_pass");
    assert_eq!(b3["data"]["passed"], true);
    assert_eq!(b3["data"]["pass_reason"], "both");
    assert!(b3["data"].get("short_code").is_none());
    assert!(!b3["data"]["matched_repos"].as_array().unwrap().is_empty());

    // 6. start_verify（群聊通过）-> verify_pass_short_code
    let v_group = runtime
        .state
        .github_verify
        .start_verify("main", "OPENID_V_GROUP", true, Some("group:g2"), &[])
        .await
        .unwrap();
    assert!(v_group.authorize_url.ends_with("&mode=short_code"));
    let v_group_state = extract_query_param(&v_group.authorize_url, "state");

    let vst_go = client
        .get(format!(
            "{base}/oauth/github-verify/start?state={v_group_state}&go=1"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(vst_go.status().as_u16(), 302);
    assert!(
        vst_go
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("%2Foauth%2Fgithub-verify%2Fcallback")
    );

    let cb_v_group = client
        .get(format!(
            "{base}/oauth/github-verify/callback?code=code_verify_2&state={v_group_state}"
        ))
        .send()
        .await
        .unwrap();
    let t4 = extract_ticket_from_location(
        cb_v_group
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let (c4, b4) = consume_ticket_json(&client, &base, &t4).await;
    assert_eq!(c4, 200);
    assert_eq!(b4["kind"], "verify_pass_short_code");
    let vsc = b4["data"]["short_code"].as_str().unwrap();
    assert_eq!(vsc.len(), 6);
    assert_eq!(b4["data"]["command"], format!("/gh verify-confirm {vsc}"));

    // 7. start_verify（未达标）-> verify_fail（无 short_code，含中文 hints）
    verify_pass_flag.store(false, Ordering::SeqCst);
    let v_fail = runtime
        .state
        .github_verify
        .start_verify("main", "OPENID_V_FAIL", true, Some("group:g2"), &[])
        .await
        .unwrap();
    let v_fail_state = extract_query_param(&v_fail.authorize_url, "state");
    let cb_v_fail = client
        .get(format!(
            "{base}/oauth/github-verify/callback?code=code_verify_3&state={v_fail_state}"
        ))
        .send()
        .await
        .unwrap();
    let t5 = extract_ticket_from_location(
        cb_v_fail
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let (c5, b5) = consume_ticket_json(&client, &base, &t5).await;
    assert_eq!(c5, 200);
    assert_eq!(b5["kind"], "verify_fail");
    assert_eq!(b5["data"]["passed"], false);
    assert_eq!(b5["data"]["pass_reason"], "none");
    assert!(b5["data"].get("short_code").is_none());
    assert!(!b5["data"]["hints"].as_array().unwrap().is_empty());

    // 8. callback 拒绝授权 & start 无效 state -> error ticket
    let cb_denied = client
        .get(format!(
            "{base}/oauth/github-verify/callback?error=access_denied"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_denied.status().as_u16(), 302);
    let t6 = extract_ticket_from_location(
        cb_denied
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let (c6, b6) = consume_ticket_json(&client, &base, &t6).await;
    assert_eq!(c6, 200);
    assert_eq!(b6["kind"], "error");
    assert_eq!(b6["data"]["code"], "oauth_denied");
    assert!(
        b6["data"]["request_id"]
            .as_str()
            .unwrap()
            .starts_with("req_")
    );

    let bad_start = client
        .get(format!(
            "{base}/oauth/github/start?state=invalid_unknown_state"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_start.status().as_u16(), 302);
    assert!(bad_start.text().await.unwrap().is_empty());

    // 9. POST /api/oauth/result 错误状态码（400 / 404 / 413）
    let bad_json = client
        .post(format!("{base}/api/oauth/result"))
        .header("content-type", "application/json")
        .body("{not-json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_json.status().as_u16(), 400);
    assert_eq!(
        bad_json.json::<Value>().await.unwrap()["error"],
        "invalid_ticket"
    );

    let (c_bad, b_bad) = consume_ticket_json(&client, &base, "too_short").await;
    assert_eq!(c_bad, 400);
    assert_eq!(b_bad["error"], "invalid_ticket");

    let (c_nf, b_nf) =
        consume_ticket_json(&client, &base, "ValidFormatButMissingTicket_1234567890").await;
    assert_eq!(c_nf, 404);
    assert_eq!(b_nf["error"], "not_found");

    let too_big = client
        .post(format!("{base}/api/oauth/result"))
        .header("content-type", "application/json")
        .body(format!(r#"{{"ticket":"{}"}}"#, "a".repeat(5000)))
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status().as_u16(), 413);

    // 10. 零明文 token 扫描（SQLite 主库 + WAL）
    let db_path = dir.path.join("host.db");
    for file in [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
    ] {
        if let Ok(bytes) = std::fs::read(&file) {
            let text = String::from_utf8_lossy(&bytes);
            for secret in [
                BIND_ACCESS_SECRET,
                BIND_REFRESH_SECRET,
                VERIFY_ACCESS_SECRET,
                BIND_CLIENT_SECRET,
                VERIFY_CLIENT_SECRET,
            ] {
                assert!(
                    !text.contains(secret),
                    "plaintext secret `{secret}` found in {}",
                    file.display()
                );
            }
        }
    }

    let _ = stop_tx.send(());
    runtime.shutdown("test_done").await;
}

#[tokio::test]
async fn test_verify_guide_disabled_still_redirects_when_oauth_ui_enabled() {
    let dir = TempDir::new("oauth_ui_disabled");
    let (mock_url, _) = spawn_mock_github().await;
    let (base, runtime, stop_tx) = boot_separated_host(&dir, &mock_url, false, false).await;
    let client = no_redirect_client();

    let guide = client
        .get(format!("{base}/oauth/github-verify/guide?theme=light"))
        .send()
        .await
        .unwrap();
    assert_eq!(guide.status().as_u16(), 302);
    assert_redirect_security_headers(guide.headers());
    assert_eq!(
        guide.headers().get("location").unwrap().to_str().unwrap(),
        format!("{UI_BASE}/verify-guide?theme=light")
    );
    assert!(guide.text().await.unwrap().is_empty());

    let start = client
        .get(format!("{base}/oauth/github-verify/start?state=some_state"))
        .send()
        .await
        .unwrap();
    assert_eq!(start.status().as_u16(), 302);
    let ticket =
        extract_ticket_from_location(start.headers().get("location").unwrap().to_str().unwrap());
    let (status, body) = consume_ticket_json(&client, &base, &ticket).await;
    assert_eq!(status, 200);
    assert_eq!(body["kind"], "error");
    assert_eq!(body["data"]["code"], "channel_disabled");

    let meta: Value = client
        .get(format!("{base}/api/oauth/meta"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta["github_enabled"], false);
    assert_eq!(meta["github_verify_enabled"], false);

    let _ = stop_tx.send(());
    runtime.shutdown("test_done").await;
}
