//! `bot-host` 只读 GitHub 校验通道（HTTP/Admin/WS RPC/内置兜底）与内置 `/ping` 集成测试。

#![forbid(unsafe_code)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bot_core::{
    AdminIdentity, BotConfig, GithubConfig, GithubVerifyConfig, HostConfig, RbacConfig,
    SecretCipher, SecretString, ServerConfig, StorageConfig,
};
use bot_host::builtin_cmds::try_handle_builtin;
use bot_host::builtin_verify::build_ping_card;
use bot_host::{HostRuntime, build_kastron_app};
use bot_rpc_schema::{
    Capability, CommandRoute, EventEnvelope, GithubVerifyConfirmParams, GithubVerifyRecord,
    GithubVerifyRepoMutateParams, GithubVerifyReposListResult, GithubVerifyStartParams,
    GithubVerifyStartResult, GithubVerifyStatusParams, GithubVerifyStatusResult,
    PluginRegisterParams, RouteScope, error_codes, methods,
};
use chrono::{TimeZone, Utc};
use common::{TempDir, connect_and_hello, make_group_msg, register_and_start_plugin, ws_rpc};
use kastron::KastronServer;
use qq_official_types::events::group::{GroupAuthor, GroupMessageEvent};
use qq_official_types::{CardTone, QqEvent};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn spawn_mock_gh_and_qq() -> (String, Arc<AtomicUsize>) {
    let qq_sends = Arc::new(AtomicUsize::new(0));
    let s_ref = Arc::clone(&qq_sends);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let sends = Arc::clone(&s_ref);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let req_line = head.lines().next().unwrap_or("");
                let (code, body) = if req_line.contains("/login/oauth/access_token") {
                    (
                        200,
                        r#"{"access_token":"ghu_HOST_ZERO_PERSIST","scope":"read:user"}"#,
                    )
                } else if req_line.starts_with("GET /user ") {
                    (200, r#"{"id":777,"login":"host-tester","public_repos":3}"#)
                } else if req_line.starts_with("GET /user/starred/") {
                    (204, "")
                } else if req_line.starts_with("GET /search/issues?") {
                    (200, r#"{"total_count":2,"items":[]}"#)
                } else if req_line.contains("/token") {
                    (200, r#"{"access_token":"qq_tok","expires_in":7200}"#)
                } else if req_line.contains("/messages") {
                    sends.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"id":"m_ok","timestamp":"2026-12-07T12:00:00Z"}"#)
                } else {
                    (404, "{}")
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
    (format!("http://{addr}"), qq_sends)
}

async fn boot_host(
    dir: &TempDir,
    mock_url: &str,
    verify_enabled: bool,
) -> (String, HostRuntime, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: addr.to_string(),
            public_base_url: Some(base.clone()),
            admin_tokens: vec![SecretString::new("adm_verify_tok")],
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
            app_id: "10203040".to_owned(),
            app_secret: Some(SecretString::new("qq_secret_123456")),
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
            enabled: false, // 故意关闭主读写 GitHub App，验证只读校验完全独立！
            ..Default::default()
        },
        rbac: RbacConfig {
            super_admins: vec![AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "ADMIN_OPENID_1".to_owned(),
            }],
            ..Default::default()
        },
        github_verify: GithubVerifyConfig {
            enabled: verify_enabled,
            client_id: Some("Iv_verify_host".to_owned()),
            client_secret: Some(SecretString::new("verify_csec")),
            api_base_url: mock_url.to_owned(),
            oauth_base_url: mock_url.to_owned(),
            target_repos: vec!["example-org/petit-qqbot".to_owned()],
            ..Default::default()
        },
        ..Default::default()
    };
    let key = SecretCipher::generate_key().unwrap();
    let runtime = HostRuntime::bootstrap(cfg, *key, None, None).await.unwrap();
    let app = build_kastron_app(runtime.state.clone()).unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = KastronServer::new(listener, app)
            .drain_timeout(Duration::from_secs(1))
            .run_with_graceful_shutdown(async move {
                let _ = rx.await;
            })
            .await;
    });
    (base, runtime, tx)
}

#[test]
fn ping_card_formats_openid_shanghai_time_and_clamps_negative_latency() {
    let now = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let rx_ok = (now - chrono::Duration::milliseconds(42)).to_rfc3339();
    let ev = QqEvent::GroupAtMessageCreate(GroupMessageEvent {
        id: "m1".to_owned(),
        content: "/ping".to_owned(),
        timestamp: rx_ok.clone(),
        group_id: None,
        group_openid: "G1".to_owned(),
        author: GroupAuthor {
            member_openid: Some("OPENID_FULL_COPY_ME_9988".to_owned()),
            ..Default::default()
        },
        ..Default::default()
    });
    let env = EventEnvelope::from_event("main", "10203040", false, "ev_p1", rx_ok, ev);
    let card = build_ping_card(&env, now);
    assert_eq!(card.tone, CardTone::Success);
    let warnings = card.validate_enterprise().expect("valid ping card");
    assert!(warnings.is_empty(), "ping card warnings: {warnings:?}");
    let plain = card.render_plain_text();
    assert!(plain.contains("OPENID_FULL_COPY_ME_9988"));
    assert!(plain.contains("2026-12-07 20:00:00 +08:00"));
    assert!(plain.contains("42 ms"));
    assert!(!plain.contains("当前时间"));
    assert!(!plain.contains("super_admins"));
    assert!(!plain.contains("当前身份"));
    assert!(plain.contains("2026-12-07 20:00:00 +08:00 · 发送 /help 查看可用指令"));
    let (native_md, _) = card.render_native_markdown();
    let md = native_md.content.unwrap();
    assert!(!md.contains("\\["));
    assert!(!md.contains("\\]"));
    assert!(!md.contains("**当前时间**"));
    assert!(!md.contains("super_admins"));
    assert!(md.contains("\n***\n> 2026-12-07 20:00:00 +08:00 · 发送 /help 查看可用指令"));

    // 管理员调用 /ping 展示当前身份与含时间角标的完整菜单提示
    let mut admin_env = env.clone();
    admin_env.actor_is_admin = true;
    let admin_card = build_ping_card(&admin_env, now);
    assert!(admin_card.validate_enterprise().unwrap().is_empty());
    let admin_plain = admin_card.render_plain_text();
    assert!(admin_plain.contains("当前身份"));
    assert!(admin_plain.contains("管理员"));
    assert!(!admin_plain.contains("当前时间"));
    assert!(
        admin_plain.contains("2026-12-07 20:00:00 +08:00 · 已拥有管理员权限 · /help 查看完整菜单")
    );

    // 时钟回拨（received_at 晚于当前时间 5s）必须钳制为 0.0 ms 且缺失 openid 显示 unknown
    let mut future_env = env;
    future_env.actor_openid = None;
    future_env.received_at = (now + chrono::Duration::seconds(5)).to_rfc3339();
    let clamped = build_ping_card(&future_env, now);
    let clamped_plain = clamped.render_plain_text();
    assert!(clamped_plain.contains("unknown"));
    assert!(clamped_plain.contains("0.0 ms"));
    assert!(!clamped_plain.contains("-5000"));
}

#[tokio::test]
async fn verify_routes_disabled_returns_503_with_security_headers() {
    let dir = TempDir::new("v_disabled");
    let (mock_url, _) = spawn_mock_gh_and_qq().await;
    let (base, runtime, stop_tx) = boot_host(&dir, &mock_url, false).await;
    let client = Client::new();

    for path in [
        "/oauth/github-verify/guide",
        "/oauth/github-verify/start?state=abc",
        "/oauth/github-verify/callback?code=x&state=y",
    ] {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), 503, "path={path}");
        assert!(resp.headers().contains_key("content-security-policy"));
        assert_eq!(resp.headers()["x-frame-options"], "DENY");
        assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
        let text = resp.text().await.unwrap();
        assert!(text.contains("只读校验暂未启用"));
    }

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}

#[tokio::test]
async fn verify_channel_e2e_rpc_oauth_admin_and_builtin_ping() {
    let dir = TempDir::new("v_e2e");
    let (mock_url, qq_sends) = spawn_mock_gh_and_qq().await;
    let (base, runtime, stop_tx) = boot_host(&dir, &mock_url, true).await;
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. 普通用户无需管理员权限即可执行 /ping，且独立 /gh verify 兜底不依赖 [github].enabled
    assert!(try_handle_builtin(&runtime.state, &make_group_msg("ev_ping", "/ping")).await);
    assert!(try_handle_builtin(&runtime.state, &make_group_msg("ev_v", "/gh verify")).await);
    assert!(try_handle_builtin(&runtime.state, &make_group_msg("ev_chk", "/gh check")).await);
    assert!(!try_handle_builtin(&runtime.state, &make_group_msg("ev_pa", "/ping-api")).await);
    assert_eq!(qq_sends.load(Ordering::SeqCst), 3);

    // 2. 未授予 github:verify 能力的插件调用必须返回 -32010 CAPABILITY_DENIED
    let tok_no = register_and_start_plugin(&runtime, &dir, "no_cap", vec![], 1024, None).await;
    let mut ws_no = connect_and_hello(&runtime.state.rpc_ws_url, "no_cap", &tok_no).await;
    let denied = ws_rpc(&mut ws_no, 2, methods::GITHUB_VERIFY_REPOS_LIST, json!({})).await;
    assert_eq!(denied.error.unwrap().code, error_codes::CAPABILITY_DENIED);

    // 3. 授予 github:verify 能力的插件完整跑通 6 个 RPC + OAuth HTML 路由
    let tok_v = register_and_start_plugin(
        &runtime,
        &dir,
        "gh_v",
        vec![Capability::GithubVerify],
        1024,
        None,
    )
    .await;
    let mut ws_v = connect_and_hello(&runtime.state.rpc_ws_url, "gh_v", &tok_v).await;

    // 未授权 / 缺少 bot_id / 缺少 added_by / 未知 bot_id 的白名单写操作必须全部拒绝且不改变白名单
    for (rpc_id, method, bot_id, added_by) in [
        (
            3,
            methods::GITHUB_VERIFY_REPOS_ADD,
            None,
            Some("ADMIN_OPENID_1"),
        ),
        (4, methods::GITHUB_VERIFY_REPOS_ADD, Some("main"), None),
        (
            5,
            methods::GITHUB_VERIFY_REPOS_ADD,
            Some("main"),
            Some("   "),
        ),
        (
            6,
            methods::GITHUB_VERIFY_REPOS_ADD,
            Some("unknown_bot"),
            Some("ADMIN_OPENID_1"),
        ),
        (
            7,
            methods::GITHUB_VERIFY_REPOS_ADD,
            Some("main"),
            Some("NORMAL_USER"),
        ),
        (
            8,
            methods::GITHUB_VERIFY_REPOS_REMOVE,
            None,
            Some("ADMIN_OPENID_1"),
        ),
        (9, methods::GITHUB_VERIFY_REPOS_REMOVE, Some("main"), None),
        (
            13,
            methods::GITHUB_VERIFY_REPOS_REMOVE,
            Some("main"),
            Some("NORMAL_USER"),
        ),
    ] {
        let r = ws_rpc(
            &mut ws_v,
            rpc_id,
            method,
            serde_json::to_value(GithubVerifyRepoMutateParams {
                repo: "attacker/evil-repo".to_owned(),
                source: Some("manual".to_owned()),
                bot_id: bot_id.map(ToOwned::to_owned),
                added_by: added_by.map(ToOwned::to_owned),
            })
            .unwrap(),
        )
        .await;
        let err = r
            .error
            .expect("non-admin verify repo mutate must be rejected");
        assert_eq!(
            err.code,
            error_codes::CAPABILITY_DENIED,
            "case rpc_id={rpc_id}"
        );
        assert!(
            err.message.contains("仅管理员可修改只读校验仓库白名单"),
            "unexpected message: {}",
            err.message
        );
    }

    let add_m = ws_rpc(
        &mut ws_v,
        10,
        methods::GITHUB_VERIFY_REPOS_ADD,
        serde_json::to_value(GithubVerifyRepoMutateParams {
            repo: "Org/Manual".to_owned(),
            source: Some("manual".to_owned()),
            bot_id: Some("main".to_owned()),
            added_by: Some("ADMIN_OPENID_1".to_owned()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(add_m.result.unwrap()["changed"], true);

    // 普通用户尝试删除管理员添加的仓库同样被拒绝
    let rm_unauth = ws_rpc(
        &mut ws_v,
        14,
        methods::GITHUB_VERIFY_REPOS_REMOVE,
        serde_json::to_value(GithubVerifyRepoMutateParams {
            repo: "org/manual".to_owned(),
            source: Some("manual".to_owned()),
            bot_id: Some("main".to_owned()),
            added_by: Some("NORMAL_USER".to_owned()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(
        rm_unauth.error.unwrap().code,
        error_codes::CAPABILITY_DENIED
    );

    let rm_sub = ws_rpc(
        &mut ws_v,
        11,
        methods::GITHUB_VERIFY_REPOS_REMOVE,
        serde_json::to_value(GithubVerifyRepoMutateParams {
            repo: "org/manual".to_owned(),
            source: Some("subscription".to_owned()),
            bot_id: Some("main".to_owned()),
            added_by: Some("ADMIN_OPENID_1".to_owned()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(rm_sub.result.unwrap()["changed"], false);

    let list_r = ws_rpc(&mut ws_v, 12, methods::GITHUB_VERIFY_REPOS_LIST, json!({})).await;
    let list_val: GithubVerifyReposListResult =
        serde_json::from_value(list_r.result.unwrap()).unwrap();
    assert_eq!(
        list_val.effective_repos,
        vec!["example-org/petit-qqbot", "org/manual"]
    );

    // 管理员可正常添加并删除临时仓库
    let add_tmp = ws_rpc(
        &mut ws_v,
        15,
        methods::GITHUB_VERIFY_REPOS_ADD,
        serde_json::to_value(GithubVerifyRepoMutateParams {
            repo: "Org/Temp".to_owned(),
            source: Some("manual".to_owned()),
            bot_id: Some("main".to_owned()),
            added_by: Some("ADMIN_OPENID_1".to_owned()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(add_tmp.result.unwrap()["changed"], true);
    let rm_tmp = ws_rpc(
        &mut ws_v,
        16,
        methods::GITHUB_VERIFY_REPOS_REMOVE,
        serde_json::to_value(GithubVerifyRepoMutateParams {
            repo: "org/temp".to_owned(),
            source: Some("manual".to_owned()),
            bot_id: Some("main".to_owned()),
            added_by: Some("ADMIN_OPENID_1".to_owned()),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(rm_tmp.result.unwrap()["changed"], true);

    // 纵深防御：模拟 Sidecar `github` 插件在线注册 `/gh` 与 `/github` 别名，
    // 宿主必须拦截普通用户的 `/gh verify-repo add|remove|rm|del`，放行只读与管理员指令。
    runtime
        .state
        .router
        .register_plugin(
            "github",
            vec![],
            PluginRegisterParams {
                commands: vec![CommandRoute {
                    name: "/gh".to_owned(),
                    aliases: vec!["/github".to_owned()],
                    description: "GitHub sidecar".to_owned(),
                    scopes: vec![RouteScope::Group, RouteScope::C2c],
                    priority: 100,
                    admin_only: false,
                    min_level: None,
                    usage: None,
                    category: None,
                    subcommands: vec![],
                }],
                interactions: vec![],
                guards: vec![],
                observers: vec![],
                crons: vec![],
                github_webhook_events: vec![],
                fallback: false,
                http_enabled: false,
            },
        )
        .unwrap();

    for (idx, cmd) in [
        "/gh verify-repo add attacker/repo",
        "/github verify-repos remove org/manual",
        "/gh vrepo rm org/manual",
        "/GH VERIFY-REPO DEL org/manual",
    ]
    .iter()
    .enumerate()
    {
        let mut env = make_group_msg(&format!("ev_deny_{idx}"), cmd);
        env.actor_openid = Some("NORMAL_USER".to_owned());
        let intercepted = try_handle_builtin(&runtime.state, &env).await;
        assert!(intercepted, "host must intercept non-admin `{cmd}`");
    }
    for (idx, cmd) in ["/gh verify-repo list", "/gh verify", "/gh check"]
        .iter()
        .enumerate()
    {
        let mut env = make_group_msg(&format!("ev_ro_{idx}"), cmd);
        env.actor_openid = Some("NORMAL_USER".to_owned());
        assert!(
            !try_handle_builtin(&runtime.state, &env).await,
            "host must forward read-only `{cmd}` to sidecar"
        );
    }
    let mut admin_env = make_group_msg("ev_adm_1", "/gh verify-repo add org/ok");
    admin_env.actor_openid = Some("ADMIN_OPENID_1".to_owned());
    assert!(
        !try_handle_builtin(&runtime.state, &admin_env).await,
        "host should forward admin `/gh verify-repo add` to sidecar"
    );
    let after_intercept = runtime.state.github_verify.list_repos().await.unwrap();
    assert_eq!(
        after_intercept.effective_repos,
        vec!["example-org/petit-qqbot", "org/manual"]
    );

    // 仅 c2c 允许直绑，channel/group/None 强制短码
    for (hint, want_code) in [
        (Some("c2c"), false),
        (Some("channel"), true),
        (Some("group"), true),
        (None, true),
    ] {
        let r = ws_rpc(
            &mut ws_v,
            20,
            methods::GITHUB_VERIFY_START,
            serde_json::to_value(GithubVerifyStartParams {
                bot_id: "main".to_owned(),
                qq_openid: "U_CHECK".to_owned(),
                display_hint: hint.map(ToOwned::to_owned),
                scope_id: None,
                target_repos: vec![],
            })
            .unwrap(),
        )
        .await;
        let parsed: GithubVerifyStartResult = serde_json::from_value(r.result.unwrap()).unwrap();
        assert_eq!(parsed.require_short_code, want_code, "hint={hint:?}");
    }

    let start_grp = ws_rpc(
        &mut ws_v,
        21,
        methods::GITHUB_VERIFY_START,
        serde_json::to_value(GithubVerifyStartParams {
            bot_id: "main".to_owned(),
            qq_openid: "U_GRP_1".to_owned(),
            display_hint: Some("group".to_owned()),
            scope_id: Some("group:G9".to_owned()),
            target_repos: vec![],
        })
        .unwrap(),
    )
    .await;
    let started: GithubVerifyStartResult =
        serde_json::from_value(start_grp.result.unwrap()).unwrap();
    let state_tok = started
        .authorize_url
        .split("state=")
        .nth(1)
        .unwrap()
        .to_owned();

    // /oauth/github-verify/start 引导页 + go=1 302 跳转
    let g_resp = client.get(&started.authorize_url).send().await.unwrap();
    assert_eq!(g_resp.status(), 200);
    assert!(g_resp.text().await.unwrap().contains("只读核验"));

    let redir = client
        .get(format!("{}&go=1", started.authorize_url))
        .send()
        .await
        .unwrap();
    assert_eq!(redir.status(), 302);
    assert!(
        redir.headers()["location"]
            .to_str()
            .unwrap()
            .contains("/login/oauth/authorize")
    );

    // /oauth/github-verify/callback -> 200 含 6 位短码
    let cb_resp = client
        .get(format!(
            "{base}/oauth/github-verify/callback?code=c_ok&state={state_tok}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), 200);
    let cb_html = cb_resp.text().await.unwrap();
    assert!(cb_html.contains("host-tester"));
    let marker = "/gh verify-confirm ";
    let idx = cb_html.find(marker).expect("short code command in HTML") + marker.len();
    let code = &cb_html[idx..idx + 6];
    assert!(code.bytes().all(|b| b.is_ascii_digit()));

    // github.verify_confirm 直接返回扁平 GithubVerifyRecord
    let conf = ws_rpc(
        &mut ws_v,
        22,
        methods::GITHUB_VERIFY_CONFIRM,
        serde_json::to_value(GithubVerifyConfirmParams {
            bot_id: "main".to_owned(),
            qq_openid: "U_GRP_1".to_owned(),
            code: code.to_owned(),
        })
        .unwrap(),
    )
    .await;
    let rec: GithubVerifyRecord = serde_json::from_value(conf.result.unwrap()).unwrap();
    assert!(rec.passed);
    assert_eq!(rec.github_login, "host-tester");

    let st_r = ws_rpc(
        &mut ws_v,
        23,
        methods::GITHUB_VERIFY_STATUS,
        serde_json::to_value(GithubVerifyStatusParams {
            bot_id: "main".to_owned(),
            qq_openid: "U_GRP_1".to_owned(),
        })
        .unwrap(),
    )
    .await;
    let st_val: GithubVerifyStatusResult = serde_json::from_value(st_r.result.unwrap()).unwrap();
    assert!(st_val.verified);

    // 4. Admin API 鉴权与 CRUD
    assert_eq!(
        client
            .get(format!("{base}/admin/github/verifications"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let adm_v: Value = client
        .get(format!("{base}/admin/github/verifications"))
        .bearer_auth("adm_verify_tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(adm_v["count"], 1);

    let adm_add = client
        .post(format!("{base}/admin/github/verify-repos"))
        .bearer_auth("adm_verify_tok")
        .json(&json!({ "repo": "Owner/AdminAdded" }))
        .send()
        .await
        .unwrap();
    assert_eq!(adm_add.status(), 200);

    let adm_del = client
        .delete(format!(
            "{base}/admin/github/verify-repos?repo=owner/adminadded"
        ))
        .bearer_auth("adm_verify_tok")
        .send()
        .await
        .unwrap();
    assert_eq!(adm_del.status(), 200);

    // 确认 SQLite 中零只读 token 落盘
    let db_raw = std::fs::read(dir.path.join("host.db")).unwrap();
    assert!(!String::from_utf8_lossy(&db_raw).contains("ghu_HOST_ZERO_PERSIST"));

    let _ = stop_tx.send(());
    runtime.shutdown("done").await;
}
