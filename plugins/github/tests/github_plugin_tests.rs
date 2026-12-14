//! `hx-plugin-github` 单元测试（清单校验、短 ID、卡片企业规范、HMAC 验签、ETag 304/200 轮询、指令解析）。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use bot_rpc_schema::{
    Capability, GithubVerifyRecord, GithubVerifyRepoMatch, GithubVerifyStartResult,
    HttpForwardParams, MergeMethod, PluginManifest, VerifyPassReason,
};
use hx_plugin_github::cards::{
    WorkflowCardData, build_confirmation_card, build_digest_card, build_help_card,
    build_verify_record_card, build_verify_repos_card, build_verify_start_card,
    build_verify_unchecked_card, build_workflow_card,
};
use hx_plugin_github::command::{
    GhCommand, TargetRef, VerifyRepoAction, parse_gh_args, validate_repo_name,
};
use hx_plugin_github::poller::{
    PollError, PollOutcome, build_poller_http_client, poll_subscription, validate_api_base_url,
};
use hx_plugin_github::store::{
    DeliveryMode, GithubStore, NewPendingDigest, NewSubscription, ShortRefKind, SubscriptionSource,
};
use hx_plugin_github::webhook::{
    ManualWebhookVerdict, ParsedEventKind, compute_hub_signature_256, parse_webhook_event,
    verify_and_parse_manual_webhook, verify_hub_signature_256,
};
use qq_official_types::message::PermissionType;
use qq_official_types::{ButtonStyle, CardTone, MessageTarget};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[test]
fn plugin_toml_passes_manifest_validation() {
    let raw = include_str!("../plugin.toml");
    let manifest = PluginManifest::from_toml_str(raw).expect("plugin.toml must validate");
    assert_eq!(manifest.id, "github");
    assert_eq!(manifest.command, "hx-plugin-github");
    assert!(manifest.has_capability(Capability::GithubRead));
    assert!(manifest.has_capability(Capability::GithubWriteAsUser));
    assert!(manifest.has_capability(Capability::GithubVerify));
    assert!(manifest.env_allowlist.iter().any(|k| k == "HTTPS_PROXY"));
    assert!(manifest.env_allowlist.iter().any(|k| k == "HTTP_PROXY"));
    assert!(manifest.env_allowlist.iter().any(|k| k == "NO_PROXY"));
    assert!(manifest.has_capability(Capability::HttpMount));
    assert!(manifest.has_capability(Capability::CronRegister));
    assert!(manifest.has_capability(Capability::SessionLock));
    assert!(manifest.has_capability(Capability::InboxRead));
    assert_eq!(manifest.http_mount.as_ref().unwrap().prefix, "/ext/github");
}

#[test]
fn short_ref_mapping_reuse_and_secret_redaction() {
    let store = GithubStore::open_in_memory().unwrap();
    let r1 = store
        .get_or_create_short_ref(
            "Example-Org/Example-Repo",
            ShortRefKind::Pr,
            12,
            None,
            "https://github.com/example-org/example-repo/pull/12",
            "Initial title",
        )
        .unwrap();
    assert_eq!(r1.short_id, 1);
    assert_eq!(r1.tag(), "#r1");

    // 同一 PR 再次入库复用 #r1 并更新标题
    let r1_again = store
        .get_or_create_short_ref(
            "example-org/example-repo",
            ShortRefKind::Pr,
            12,
            None,
            "https://github.com/example-org/example-repo/pull/12",
            "Updated title",
        )
        .unwrap();
    assert_eq!(r1_again.short_id, 1);
    assert_eq!(r1_again.title, "Updated title");

    // 行内 Review 评论分配独立 #r2
    let r2 = store
        .get_or_create_short_ref(
            "example-org/example-repo",
            ShortRefKind::ReviewComment,
            12,
            Some(9988),
            "https://github.com/example-org/example-repo/pull/12#discussion_r9988",
            "Updated title",
        )
        .unwrap();
    assert_eq!(r2.short_id, 2);
    assert_eq!(r2.comment_id, Some(9988));

    // Debug 脱敏手工 Webhook secret
    let sub = store
        .upsert_subscription(&NewSubscription {
            bot_id: "main".to_owned(),
            target: MessageTarget::group("G1"),
            repo_full_name: "example-org/example-repo".to_owned(),
            source: SubscriptionSource::ManualWebhook,
            events: vec!["pull_request".to_owned()],
            delivery_mode: DeliveryMode::Digest,
            webhook_secret: Some("super_secret_hmac_key".to_owned()),
            created_by: "U1".to_owned(),
        })
        .unwrap();
    assert!(!format!("{sub:?}").contains("super_secret_hmac_key"));
    assert!(sub.webhook_secret_hash.is_some());
}

#[test]
fn cards_render_and_pass_enterprise_validation_without_warnings() {
    let store = GithubStore::open_in_memory().unwrap();
    let ts = "2026-12-07 18:20 UTC";

    let pr_open = parse_webhook_event(
        "pull_request",
        &json!({
            "action": "opened",
            "repository": { "full_name": "example-org/example-repo" },
            "pull_request": {
                "number": 12,
                "title": "Add singleflight token manager",
                "html_url": "https://github.com/example-org/example-repo/pull/12",
                "user": { "login": "example-user" },
                "head": { "ref": "feat/token" },
                "base": { "ref": "main" },
                "additions": 120,
                "deletions": 14,
                "changed_files": 3,
                "body": "Eliminates duplicate token refreshes."
            }
        }),
        ts,
    )
    .unwrap();
    let (sid, pr_card) = pr_open.materialize_card(&store).unwrap();
    assert_eq!(sid, Some(1));
    assert_eq!(
        pr_card.eyebrow.as_deref(),
        Some("GitHub · example-org/example-repo · #r1")
    );
    assert_eq!(pr_card.badge.as_deref(), Some("开启"));
    assert_eq!(pr_card.validate_enterprise().unwrap(), vec![]);
    assert_eq!(pr_card.actions.len(), 2);
    assert_eq!(pr_card.actions[0][0].style, ButtonStyle::Primary);
    assert_eq!(pr_card.actions[0][0].label, "批准");
    assert_eq!(pr_card.actions[1][0].style, ButtonStyle::Danger);
    assert_eq!(pr_card.actions[1][0].label, "合并");

    let pr_merged = parse_webhook_event(
        "pull_request",
        &json!({
            "action": "closed",
            "repository": { "full_name": "example-org/example-repo" },
            "pull_request": {
                "number": 12,
                "merged": true,
                "title": "Add singleflight token manager",
                "html_url": "https://github.com/example-org/example-repo/pull/12",
                "user": { "login": "example-user" }
            }
        }),
        ts,
    )
    .unwrap();
    let (_, merged_card) = pr_merged.materialize_card(&store).unwrap();
    assert_eq!(merged_card.tone, CardTone::Merged);
    assert_eq!(merged_card.badge.as_deref(), Some("已合并"));
    assert_eq!(merged_card.validate_enterprise().unwrap(), vec![]);

    let push = parse_webhook_event(
        "push",
        &json!({
            "ref": "refs/heads/main",
            "after": "abcdef1234567890",
            "compare": "https://github.com/example-org/example-repo/compare/a...b",
            "pusher": { "name": "example-user" },
            "repository": { "full_name": "example-org/example-repo" },
            "commits": [{ "id": "abcdef1234567890", "message": "fix: handle 204" }]
        }),
        ts,
    )
    .unwrap();
    let (_, push_card) = push.materialize_card(&store).unwrap();
    assert_eq!(push_card.validate_enterprise().unwrap(), vec![]);

    let comment = parse_webhook_event(
        "pull_request_review_comment",
        &json!({
            "action": "created",
            "repository": { "full_name": "example-org/example-repo" },
            "pull_request": { "number": 12, "title": "Token", "html_url": "https://github.com/x" },
            "comment": {
                "id": 77,
                "path": "src/token.rs",
                "body": "Consider zeroizing seed",
                "user": { "login": "reviewer" },
                "html_url": "https://github.com/x#r77"
            }
        }),
        ts,
    )
    .unwrap();
    let (_, comment_card) = comment.materialize_card(&store).unwrap();
    assert_eq!(comment_card.validate_enterprise().unwrap(), vec![]);
    assert_eq!(comment_card.actions[0][0].style, ButtonStyle::Outline);

    let ci_fail = parse_webhook_event(
        "workflow_run",
        &json!({
            "action": "completed",
            "repository": { "full_name": "example-org/example-repo" },
            "workflow_run": {
                "name": "Rust CI",
                "head_branch": "main",
                "head_sha": "1234567890",
                "conclusion": "failure",
                "html_url": "https://github.com/runs/1"
            },
            "sender": { "login": "example-user" }
        }),
        ts,
    )
    .unwrap();
    let (_, ci_card) = ci_fail.materialize_card(&store).unwrap();
    assert_eq!(ci_card.tone, CardTone::Danger);
    assert_eq!(ci_card.badge.as_deref(), Some("失败"));
    assert_eq!(ci_card.validate_enterprise().unwrap(), vec![]);

    store
        .enqueue_digest(&NewPendingDigest {
            subscription_id: 1,
            bot_id: "main".to_owned(),
            target: MessageTarget::group("G1"),
            repo_full_name: "example-org/example-repo".to_owned(),
            short_id: Some(1),
            event_type: "pull_request".to_owned(),
            tone: CardTone::Info,
            summary: "PR #12 OPEN".to_owned(),
            html_url: None,
        })
        .unwrap();
    let pending = store.list_unflushed_digests().unwrap();
    let digest_card = build_digest_card(&pending, ts);
    assert_eq!(digest_card.validate_enterprise().unwrap(), vec![]);

    let cfm_card = build_confirmation_card(
        "example-org/example-repo",
        Some(1),
        "OPENID_OWNER",
        "合并 PR example-org/example-repo#12",
        "tok_1",
        "300s",
    );
    assert_eq!(cfm_card.tone, CardTone::Danger);
    assert_eq!(cfm_card.badge.as_deref(), Some("待确认"));
    assert_eq!(cfm_card.validate_enterprise().unwrap(), vec![]);
    assert_eq!(
        cfm_card.actions[0][0].permission.permission_type,
        PermissionType::SpecifyUsers
    );
    assert_eq!(
        cfm_card.actions[0][0].permission.specify_user_ids,
        vec!["OPENID_OWNER"]
    );
}

#[test]
fn manual_webhook_hmac_sha256_and_repo_verification() {
    let secret = "whsec_test_12345";
    let raw = br#"{"action":"opened","repository":{"full_name":"example-org/example-repo"},"issue":{"number":5,"title":"Bug","html_url":"https://github.com/example-org/example-repo/issues/5","user":{"login":"alice"}}}"#;
    let sig = compute_hub_signature_256(secret, raw);
    assert!(verify_hub_signature_256(secret, &sig, raw));
    assert!(!verify_hub_signature_256(secret, &sig, b"{}"));
    assert!(!verify_hub_signature_256(secret, "sha1=deadbeef", raw));

    let store = GithubStore::open_in_memory().unwrap();
    let sub = store
        .upsert_subscription(&NewSubscription {
            bot_id: "main".to_owned(),
            target: MessageTarget::channel("CH1"),
            repo_full_name: "example-org/example-repo".to_owned(),
            source: SubscriptionSource::ManualWebhook,
            events: vec![],
            delivery_mode: DeliveryMode::Realtime,
            webhook_secret: Some(secret.to_owned()),
            created_by: "U1".to_owned(),
        })
        .unwrap();

    let mut headers = BTreeMap::new();
    headers.insert("X-Hub-Signature-256".to_owned(), sig);
    headers.insert("X-GitHub-Event".to_owned(), "issues".to_owned());

    let ok_req = HttpForwardParams {
        method: "POST".to_owned(),
        path: format!("/webhook/{}", sub.id),
        query: String::new(),
        headers,
        body_base64: base64::engine::general_purpose::STANDARD.encode(raw),
        remote_addr: None,
    };
    match verify_and_parse_manual_webhook(&store, &ok_req) {
        ManualWebhookVerdict::Accepted {
            event: Some(ev), ..
        } => {
            assert_eq!(ev.event_type, "issues");
        }
        _ => panic!("expected Accepted with parsed issue event"),
    }

    // 篡改 body 必须返回 401
    let mut tampered = ok_req;
    tampered.body_base64 = base64::engine::general_purpose::STANDARD.encode(b"{}");
    match verify_and_parse_manual_webhook(&store, &tampered) {
        ManualWebhookVerdict::Rejected(resp) => assert_eq!(resp.status, 401),
        _ => panic!("expected 401 on tampered body"),
    }

    // 跨仓伪造必须返回 403
    let other_repo = br#"{"repository":{"full_name":"evil/other"}}"#;
    let mut bad_repo_headers = BTreeMap::new();
    bad_repo_headers.insert(
        "x-hub-signature-256".to_owned(),
        compute_hub_signature_256(secret, other_repo),
    );
    bad_repo_headers.insert("x-github-event".to_owned(), "issues".to_owned());
    let cross_repo = HttpForwardParams {
        method: "POST".to_owned(),
        path: format!("/webhook/{}", sub.id),
        query: String::new(),
        headers: bad_repo_headers,
        body_base64: base64::engine::general_purpose::STANDARD.encode(other_repo),
        remote_addr: None,
    };
    match verify_and_parse_manual_webhook(&store, &cross_repo) {
        ManualWebhookVerdict::Rejected(resp) => assert_eq!(resp.status, 403),
        _ => panic!("expected 403 on cross-repo payload"),
    }
}

#[tokio::test]
async fn etag_poller_handles_seed_304_and_200_new_events() {
    assert!(validate_api_base_url("http://169.254.169.254").is_err());
    assert!(validate_api_base_url("https://api.github.com").is_ok());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let call_num = Arc::new(AtomicUsize::new(0));
    let seen_inm = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let cn = Arc::clone(&call_num);
    let inm_bg = Arc::clone(&seen_inm);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let n_call = cn.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let mut inm = None;
            for line in req.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("if-none-match") {
                        inm = Some(v.trim().to_owned());
                    }
                }
            }
            inm_bg.lock().await.push(inm);

            let resp = match n_call {
                0 => {
                    let body = json!([
                        { "id": "100", "type": "PushEvent", "actor": { "login": "a" }, "payload": {} }
                    ])
                    .to_string();
                    format!(
                        "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                }
                1 => "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n"
                    .to_owned(),
                _ => {
                    let body = json!([
                        {
                            "id": "101",
                            "type": "IssuesEvent",
                            "created_at": "2026-12-07T10:00:00Z",
                            "actor": { "login": "bob" },
                            "payload": {
                                "action": "opened",
                                "issue": {
                                    "number": 9,
                                    "title": "New public issue",
                                    "html_url": "https://github.com/rust-lang/rust/issues/9",
                                    "user": { "login": "bob" }
                                }
                            }
                        },
                        { "id": "100", "type": "PushEvent", "actor": { "login": "a" }, "payload": {} }
                    ])
                    .to_string();
                    format!(
                        "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                }
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let store = GithubStore::open_in_memory().unwrap();
    let sub = store
        .upsert_subscription(&NewSubscription {
            bot_id: "main".to_owned(),
            target: MessageTarget::group("G1"),
            repo_full_name: "rust-lang/rust".to_owned(),
            source: SubscriptionSource::PollPublic,
            events: vec![],
            delivery_mode: DeliveryMode::Digest,
            webhook_secret: None,
            created_by: "U1".to_owned(),
        })
        .unwrap();

    let http = build_poller_http_client(Duration::from_secs(5)).unwrap();
    let base = format!("http://{addr}");

    let o1 = poll_subscription(&http, &base, &store, &sub).await.unwrap();
    assert!(matches!(o1, PollOutcome::Seeded { latest_event_id: Some(ref id), .. } if id == "100"));

    let sub2 = store.get_subscription(sub.id).unwrap().unwrap();
    let o2 = poll_subscription(&http, &base, &store, &sub2)
        .await
        .unwrap();
    assert!(matches!(o2, PollOutcome::NotModified));

    let o3 = poll_subscription(&http, &base, &store, &sub2)
        .await
        .unwrap();
    match o3 {
        PollOutcome::NewEvents {
            events,
            latest_event_id,
            etag,
        } => {
            assert_eq!(latest_event_id, "101");
            assert_eq!(etag.as_deref(), Some("\"v2\""));
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].event_type, "issues");
        }
        other => panic!("expected NewEvents, got {other:?}"),
    }

    let inms = seen_inm.lock().await;
    assert_eq!(inms[0], None);
    assert_eq!(inms[1].as_deref(), Some("\"v1\""));
}

#[test]
fn command_parser_handles_refs_and_flags() {
    assert_eq!(
        parse_gh_args("pr #r12").unwrap(),
        GhCommand::Pr {
            target: TargetRef::ShortId(12)
        }
    );
    assert_eq!(
        parse_gh_args("issue Example-Org/Example-Repo#42").unwrap(),
        GhCommand::Issue {
            target: TargetRef::RepoNumber {
                owner: "example-org".to_owned(),
                repo: "example-repo".to_owned(),
                number: 42,
            }
        }
    );
    assert_eq!(
        parse_gh_args("watch owner/repo --mode realtime --source poll --events push,issues")
            .unwrap(),
        GhCommand::Watch {
            repo: "owner/repo".to_owned(),
            mode: Some(DeliveryMode::Realtime),
            source: SubscriptionSource::PollPublic,
            events: vec!["push".to_owned(), "issues".to_owned()],
        }
    );
    assert_eq!(
        parse_gh_args("r #r3 LGTM, ship it!").unwrap(),
        GhCommand::Reply {
            target: TargetRef::ShortId(3),
            body: "LGTM, ship it!".to_owned()
        }
    );
    assert_eq!(
        parse_gh_args("label #r3 +bug -wip").unwrap(),
        GhCommand::Label {
            target: TargetRef::ShortId(3),
            add: vec!["bug".to_owned()],
            remove: vec!["wip".to_owned()],
        }
    );
    assert_eq!(
        parse_gh_args("merge #r3 squash").unwrap(),
        GhCommand::Merge {
            target: TargetRef::ShortId(3),
            method: Some(MergeMethod::Squash)
        }
    );
    assert_eq!(
        parse_gh_args("close r3").unwrap(),
        GhCommand::Close {
            target: TargetRef::ShortId(3)
        }
    );
    assert!(validate_repo_name("../etc/passwd").is_err());
    assert!(parse_gh_args("r #r3").is_err());
}

#[tokio::test]
async fn poller_rejects_ssrf_url_tricks_and_disables_redirects() {
    for bad in [
        "http://127.0.0.1@169.254.169.254",
        "http://user:pass@localhost:8080",
        "https://user@api.github.com",
        "http://localhost.evil.com",
        "http://127.0.0.1.evil.com",
        "http://169.254.169.254",
        "ftp://api.github.com",
        "https://api.github.com?x=1",
        "https://api.github.com#frag",
        "not-a-url",
    ] {
        assert!(
            validate_api_base_url(bad).is_err(),
            "expected UnsafeBaseUrl for `{bad}`"
        );
    }

    for good in [
        "https://api.github.com",
        "https://api.github.com/",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://LOCALHOST:9000/",
        "http://[::1]:8080",
    ] {
        assert!(
            validate_api_base_url(good).is_ok(),
            "expected valid URL for `{good}`"
        );
    }

    // 验证 build_poller_http_client 绝不跟随 302 重定向
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let store = GithubStore::open_in_memory().unwrap();
    let sub = store
        .upsert_subscription(&NewSubscription {
            bot_id: "main".to_owned(),
            target: MessageTarget::group("G1"),
            repo_full_name: "rust-lang/rust".to_owned(),
            source: SubscriptionSource::PollPublic,
            events: vec![],
            delivery_mode: DeliveryMode::Digest,
            webhook_secret: None,
            created_by: "U1".to_owned(),
        })
        .unwrap();
    let http = build_poller_http_client(Duration::from_secs(5)).unwrap();
    let err = poll_subscription(&http, &format!("http://{addr}"), &store, &sub)
        .await
        .unwrap_err();
    assert!(matches!(err, PollError::UnexpectedStatus { status: 302 }));
}

#[test]
fn verify_commands_and_cards_enterprise_validation() {
    assert_eq!(parse_gh_args("verify").unwrap(), GhCommand::Verify);
    assert_eq!(
        parse_gh_args("verify-confirm 482913").unwrap(),
        GhCommand::VerifyConfirm {
            code: "482913".to_owned(),
        }
    );
    assert_eq!(
        parse_gh_args("vconfirm 009912").unwrap(),
        GhCommand::VerifyConfirm {
            code: "009912".to_owned(),
        }
    );
    assert!(parse_gh_args("verify-confirm 12345").is_err());
    assert!(parse_gh_args("vconfirm abcdef").is_err());

    assert_eq!(
        parse_gh_args("check").unwrap(),
        GhCommand::Check { openid: None }
    );
    assert_eq!(
        parse_gh_args("check OPENID_123").unwrap(),
        GhCommand::Check {
            openid: Some("OPENID_123".to_owned()),
        }
    );
    assert_eq!(
        parse_gh_args("verify-repo list").unwrap(),
        GhCommand::VerifyRepo {
            action: VerifyRepoAction::List,
        }
    );
    assert_eq!(
        parse_gh_args("verify-repo add Example-Org/Example-Repo").unwrap(),
        GhCommand::VerifyRepo {
            action: VerifyRepoAction::Add {
                repo: "example-org/example-repo".to_owned(),
            },
        }
    );
    assert_eq!(
        parse_gh_args("verify-repo remove example-org/example-repo").unwrap(),
        GhCommand::VerifyRepo {
            action: VerifyRepoAction::Remove {
                repo: "example-org/example-repo".to_owned(),
            },
        }
    );
    assert!(parse_gh_args("verify-repo add ../evil").is_err());

    let start_card = build_verify_start_card(
        &GithubVerifyStartResult {
            mode: "short_code".to_owned(),
            authorize_url: "https://bot.example.com/oauth/github-verify/start".to_owned(),
            expires_at: "2026-12-07T13:15:00Z".to_owned(),
            require_short_code: true,
            target_repos_count: 3,
        },
        true,
    );
    assert_eq!(start_card.badge.as_deref(), Some("短码确认"));
    assert_eq!(start_card.validate_enterprise().unwrap(), vec![]);

    let pass_card = build_verify_record_card(&GithubVerifyRecord {
        bot_id: "main".to_owned(),
        qq_openid: "U1".to_owned(),
        github_id: 1001,
        github_login: "alice".to_owned(),
        avatar_url: None,
        public_repos: 8,
        recent_days: 14,
        recent_pr_count: 3,
        recent_issue_count: 1,
        path_a_passed: true,
        path_b_passed: true,
        passed: true,
        pass_reason: VerifyPassReason::Both,
        checked_repos: vec!["example-org/example-repo".to_owned()],
        matched_repos: vec![GithubVerifyRepoMatch {
            repo: "example-org/example-repo".to_owned(),
            starred: true,
            pr_count: 2,
            issue_count: 1,
        }],
        verified_at: "2026-12-07T13:10:00Z".to_owned(),
    });
    assert_eq!(pass_card.tone, CardTone::Success);
    assert_eq!(pass_card.badge.as_deref(), Some("已通过"));
    assert_eq!(pass_card.validate_enterprise().unwrap(), vec![]);
    assert!(
        pass_card
            .render_plain_text()
            .contains("Star · PR ×2 · Issue ×1")
    );

    let fail_card = build_verify_record_card(&GithubVerifyRecord {
        bot_id: "main".to_owned(),
        qq_openid: "U2".to_owned(),
        github_id: 1002,
        github_login: "bob".to_owned(),
        avatar_url: None,
        public_repos: 0,
        recent_days: 14,
        recent_pr_count: 0,
        recent_issue_count: 1,
        path_a_passed: false,
        path_b_passed: false,
        passed: false,
        pass_reason: VerifyPassReason::None,
        checked_repos: vec!["example-org/example-repo".to_owned()],
        matched_repos: vec![],
        verified_at: "2026-12-07T13:11:00Z".to_owned(),
    });
    assert_eq!(fail_card.tone, CardTone::Warning);
    assert_eq!(fail_card.badge.as_deref(), Some("未通过"));
    assert_eq!(fail_card.validate_enterprise().unwrap(), vec![]);

    let uncheck_self = build_verify_unchecked_card(true, "USER_1234567890");
    assert_eq!(uncheck_self.validate_enterprise().unwrap(), vec![]);
    assert_eq!(uncheck_self.actions.len(), 1);

    let uncheck_other = build_verify_unchecked_card(false, "USER_1234567890");
    assert_eq!(uncheck_other.validate_enterprise().unwrap(), vec![]);
    assert!(uncheck_other.actions.is_empty());

    let repos_card = build_verify_repos_card(
        CardTone::Info,
        "白名单",
        "只读校验仓库白名单",
        &["example-org/example-repo".to_owned()],
        &["example-org/petit-qqbot".to_owned()],
        &[
            "example-org/petit-qqbot".to_owned(),
            "example-org/example-repo".to_owned(),
        ],
    );
    assert_eq!(repos_card.validate_enterprise().unwrap(), vec![]);
    assert!(
        !repos_card
            .footnote
            .as_deref()
            .unwrap_or("")
            .contains("add|remove")
    );

    let wf = build_workflow_card(&WorkflowCardData {
        repo: "example-org/example-repo".to_owned(),
        workflow_name: "CI".to_owned(),
        branch: "main".to_owned(),
        head_sha_short: "abc1234".to_owned(),
        conclusion: "success".to_owned(),
        passed: true,
        actor: "alice".to_owned(),
        html_url: "https://github.com/example-org/example-repo/actions/runs/1".to_owned(),
        timestamp: "2026-12-07 23:00".to_owned(),
        ..Default::default()
    });
    assert!(!wf.summary_quote.as_deref().unwrap_or("").contains('`'));

    // 分权限 /gh help：普通成员零管理员子命令泄漏，管理员全量展示且不含 GFM 表格
    let member_help = build_help_card(false);
    assert_eq!(member_help.badge.as_deref(), Some("成员"));
    assert!(!member_help.escape_body);
    let m_body = member_help.body_markdown.as_deref().unwrap();
    assert!(m_body.contains("**只读验证**"));
    assert!(m_body.contains("/gh verify"));
    for secret in [
        "/gh bind",
        "/gh watch",
        "/gh unwatch",
        "/gh merge",
        "/gh close",
        "/gh inbox",
        "add/remove",
        "管理员",
        "| ---",
    ] {
        assert!(!m_body.contains(secret), "member help leaked `{secret}`");
    }

    let admin_help = build_help_card(true);
    assert_eq!(admin_help.badge.as_deref(), Some("管理员"));
    let a_body = admin_help.body_markdown.as_deref().unwrap();
    assert!(a_body.contains("**只读验证**"));
    assert!(a_body.contains("**账号与订阅（管理员）**"));
    assert!(a_body.contains("**仓库协作（管理员）**"));
    assert!(a_body.contains("/gh bind") && a_body.contains("/gh watch"));
    assert!(a_body.contains("/gh inbox") && !a_body.contains("| ---"));
}

#[test]
fn push_event_aggregates_changed_files_and_keeps_compare_shas() {
    use hx_plugin_github::cards::PushCardData;

    let ts = "2026-02-11 10:00 UTC";
    let before = "1111111111111111111111111111111111111111";
    let after = "2222222222222222222222222222222222222222";
    let ev = parse_webhook_event(
        "push",
        &json!({
            "ref": "refs/heads/main",
            "before": before,
            "after": after,
            "compare": "https://github.com/acme/demo/compare/111...222",
            "pusher": { "name": "example-user" },
            "repository": { "full_name": "acme/demo" },
            "commits": [
                {
                    "id": after,
                    "message": "feat: 增加 push 卡片 diffstat\n\nbody",
                    "author": { "username": "example-user" },
                    "added": ["src/a.rs"],
                    "removed": [],
                    "modified": ["src/b.rs"]
                },
                {
                    "id": "3333333333333333333333333333333333333333",
                    "message": "fix: 复用同一文件不重复计数",
                    "author": { "name": "octocat" },
                    "added": [],
                    "removed": ["src/b.rs"],
                    "modified": ["src/c.rs", "src/d.rs"]
                }
            ]
        }),
        ts,
    )
    .unwrap();

    let ParsedEventKind::Push(data) = &ev.kind else {
        panic!("expected push event");
    };
    // 文件数取 added/removed/modified 的并集：a/b/c/d 共 4 个
    assert_eq!(data.changed_files, Some(4));
    assert!(!data.has_line_stats(), "webhook 载荷不含行级增删");
    assert_eq!(data.change_summary().as_deref(), Some("4 个文件"));
    assert_eq!(data.before_sha, before);
    assert_eq!(data.after_sha, after);
    assert_eq!(data.commit_count, 2);
    assert_eq!(data.commits[1].author, "octocat");

    let payload = hx_plugin_github::image_render::GithubImageCardPayload::from_push(data);
    let value = serde_json::to_value(&payload).unwrap();
    assert_eq!(value["changed_files"], 4);
    assert!(value.get("additions").is_none(), "未拿到 compare 时不伪造 +N");
    assert!(value.get("files_truncated").is_none());

    // compare 补齐后：行级增删 + 截断标记 + 卡面文案
    let enriched = PushCardData {
        additions: Some(1268),
        deletions: Some(143),
        files_truncated: true,
        ..data.clone()
    };
    assert!(enriched.has_line_stats());
    assert_eq!(
        enriched.change_summary().as_deref(),
        Some("+1268 / -143 · 4+ 个文件")
    );
    let enriched_payload =
        hx_plugin_github::image_render::GithubImageCardPayload::from_push(&enriched);
    let enriched_value = serde_json::to_value(&enriched_payload).unwrap();
    assert_eq!(enriched_value["additions"], 1268);
    assert_eq!(enriched_value["deletions"], 143);
    assert_eq!(enriched_value["files_truncated"], true);
}

#[test]
fn polled_push_without_commits_still_parses_but_drops_zero_sha() {
    let ts = "2026-02-11 10:00 UTC";
    // Public Events 的真实形状：只有 ref/before/head，没有 commits
    let ev = parse_webhook_event(
        "push",
        &json!({
            "ref": "refs/heads/main",
            "before": "1111111111111111111111111111111111111111",
            "head": "2222222222222222222222222222222222222222",
            "after": "2222222222222222222222222222222222222222",
            "pusher": { "name": "octocat" },
            "repository": { "full_name": "acme/demo" }
        }),
        ts,
    )
    .expect("polled push without commits must not be dropped");

    let ParsedEventKind::Push(data) = &ev.kind else {
        panic!("expected push event");
    };
    assert_eq!(data.commit_count, 0);
    assert!(data.commits.is_empty());
    assert_eq!(data.changed_files, None);
    let payload = hx_plugin_github::image_render::GithubImageCardPayload::from_push(data);
    assert_eq!(payload.title, "推送到 main");

    // 分支删除（after 全零）没有可比较的 head，不应出卡
    assert!(
        parse_webhook_event(
            "push",
            &json!({
                "ref": "refs/heads/gone",
                "before": "1111111111111111111111111111111111111111",
                "after": "0000000000000000000000000000000000000000",
                "repository": { "full_name": "acme/demo" }
            }),
            ts,
        )
        .is_none()
    );
}
