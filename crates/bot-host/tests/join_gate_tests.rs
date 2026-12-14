//! 新成员入群自动 GitHub 身份守卫端到端测试：
//! 1. 入群自动禁言约 30 天 + 发送直连免确认码链接 -> OAuth 回调通过 -> 自动解禁 + 发送欢迎语 + 前端 `join_gate_unmuted: true`
//! 2. 1 小时超时且仍处于禁言状态 -> 实查禁言名单确认 -> 调用 `batch_remove_members` 移出
//! 3. 1 小时超时但管理员已人工解除禁言 -> 实查禁言名单为空 -> 豁免绝不踢人
//! 4. 成员中途退群 (`GROUP_MEMBER_QUIT`) -> 取消挂起任务，超时不踢人
//! 5. 实查禁言接口返回 500 瞬时故障 -> 仅退避重试，绝不盲踢

#![forbid(unsafe_code)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bot_core::{
    BotConfig, GithubVerifyConfig, GroupJoinGateConfig, HostConfig, SecretCipher, SecretString,
    ServerConfig, StorageConfig,
};
use bot_host::dispatcher::dispatch_single_event;
use bot_host::join_gate::sweep_expired_join_gates;
use bot_host::{HostRuntime, build_kastron_app};
use bot_rpc_schema::EventEnvelope;
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use common::TempDir;
use kastron::KastronServer;
use qq_official_types::{GroupMemberEvent, QqEvent};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const UI_BASE: &str = "https://verify.example.com";

#[derive(Default)]
struct MockQqState {
    muted_members: Vec<(String, String)>, // (member_openid, mute_expire_at)
    sent_messages: Vec<Value>,
    kicked_members: Vec<String>,
    unmuted_members: Vec<String>,
    fail_restrict_get: bool,
}

async fn spawn_mock_qq_and_github() -> (String, Arc<Mutex<MockQqState>>) {
    let state = Arc::new(Mutex::new(MockQqState::default()));
    let state_ref = Arc::clone(&state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state_ref);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let req_line = req.lines().next().unwrap_or("");
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");

                let (code, body) = if req_line.starts_with("POST /token ") {
                    (
                        200,
                        r#"{"access_token":"qq_tok_test","expires_in":"7200"}"#.to_owned(),
                    )
                } else if req_line.contains("/login/oauth/access_token") {
                    (
                        200,
                        r#"{"access_token":"ghu_mock_verify_tok","scope":"read:user"}"#.to_owned(),
                    )
                } else if req_line.starts_with("GET /user ") {
                    (
                        200,
                        r#"{"id":9527,"login":"new-dev-ok","avatar_url":"https://avatars.githubusercontent.com/u/9527","public_repos":5}"#.to_owned(),
                    )
                } else if req_line.starts_with("GET /search/issues?") {
                    (200, r#"{"total_count":3,"items":[]}"#.to_owned())
                } else if req_line.starts_with("GET /v2/groups/")
                    && req_line.contains("/restrict_chat_setting")
                {
                    let guard = st.lock().unwrap();
                    if guard.fail_restrict_get {
                        (
                            500,
                            r#"{"code":500,"message":"temporary error"}"#.to_owned(),
                        )
                    } else {
                        let members: Vec<Value> = guard
                            .muted_members
                            .iter()
                            .map(|(m, exp)| json!({ "member_openid": m, "mute_expire_at": exp }))
                            .collect();
                        (
                            200,
                            json!({
                                "global_rule": { "mode": "none" },
                                "members": members
                            })
                            .to_string(),
                        )
                    }
                } else if req_line.starts_with("POST /v2/groups/")
                    && req_line.contains("/restrict_chat_setting")
                {
                    let parsed: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    let mut guard = st.lock().unwrap();
                    if let Some(arr) = parsed.get("members").and_then(Value::as_array) {
                        for item in arr {
                            let op = item.get("op").and_then(Value::as_str).unwrap_or("");
                            let m = item
                                .get("member_openid")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            let exp = item
                                .get("mute_expire_at")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            if op == "add" {
                                guard.muted_members.retain(|(id, _)| id != &m);
                                guard.muted_members.push((m, exp));
                            } else if op == "del" {
                                guard.muted_members.retain(|(id, _)| id != &m);
                                guard.unmuted_members.push(m);
                            }
                        }
                    }
                    (200, "{}".to_owned())
                } else if req_line.starts_with("POST /v2/groups/")
                    && req_line.contains("/batch_remove_members")
                {
                    let parsed: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    let mut guard = st.lock().unwrap();
                    if let Some(arr) = parsed.get("member_openids").and_then(Value::as_array) {
                        for v in arr {
                            if let Some(m) = v.as_str() {
                                guard.kicked_members.push(m.to_owned());
                                guard.muted_members.retain(|(id, _)| id != m);
                            }
                        }
                    }
                    (200, r#"{"remove_members_result":"success"}"#.to_owned())
                } else if req_line.starts_with("POST /v2/groups/") && req_line.contains("/messages")
                {
                    let parsed: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                    st.lock().unwrap().sent_messages.push(parsed);
                    (
                        200,
                        r#"{"id":"msg_mock_1","timestamp":"2026-12-08T16:00:00Z"}"#.to_owned(),
                    )
                } else {
                    (404, "{}".to_owned())
                };

                let resp = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), state)
}

async fn boot_join_gate_host(
    dir: &TempDir,
    mock_url: &str,
) -> (String, HostRuntime, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");

    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: addr.to_string(),
            public_base_url: Some(base.clone()),
            oauth_ui_base_url: Some(UI_BASE.to_owned()),
            admin_tokens: vec![SecretString::new("adm_jg_token")],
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
            app_id: "102000001".to_owned(),
            app_secret: Some(SecretString::new("qq_secret_jg")),
            app_secret_env: None,
            sandbox: true,
            api_base_url: Some(mock_url.to_owned()),
            token_url: Some(format!("{mock_url}/token")),
            default_render_mode: Default::default(),
            markdown_template_id: None,
            template_param_mapping: None,
            enabled: true,
        }],
        github_verify: GithubVerifyConfig {
            enabled: true,
            client_id: Some("cid_verify_jg".to_owned()),
            client_secret: Some(SecretString::new("cs_verify_jg")),
            client_secret_env: None,
            api_base_url: mock_url.to_owned(),
            oauth_base_url: mock_url.to_owned(),
            require_confirm_code: false,
            bot_display_name: "ExampleBot".to_owned(),
            join_gate: GroupJoinGateConfig {
                enabled: true,
                apply_to_all_groups: false,
                group_openids: vec!["GRP_DEV_1".to_owned()],
                group_display_name: "星布喵开发群".to_owned(),
                fallback_group_hint: "日常交流请移步用户群 100000002。".to_owned(),
                mute_duration_secs: 2_591_400,
                verify_timeout_secs: 3_600,
                skip_if_already_verified: true,
                welcome_template: None,
            },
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
    (base, runtime, tx)
}

fn make_member_event(event_id: &str, event: QqEvent) -> EventEnvelope {
    EventEnvelope::from_event(
        "main".to_owned(),
        "102000001".to_owned(),
        true,
        event_id.to_owned(),
        Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        event,
    )
}

#[tokio::test]
async fn test_join_gate_full_lifecycle_verify_kick_exempt_quit_and_retry() {
    let dir = TempDir::new("join_gate_e2e");
    let (mock_url, mock_qq) = spawn_mock_qq_and_github().await;
    let (host_base, runtime, stop_tx) = boot_join_gate_host(&dir, &mock_url).await;
    let state = runtime.state.clone();
    let http = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // ------------------------------------------------------------------
    // 场景 1：新成员 U_PASS 入群 -> 自动禁言 30 天 + 发直连链接 -> 回调通过 -> 自动解禁 + 欢迎语
    // ------------------------------------------------------------------
    let add_pass = make_member_event(
        "evt_join_pass",
        QqEvent::GroupMemberAdd(GroupMemberEvent {
            group_openid: "GRP_DEV_1".to_owned(),
            member_openid: "U_PASS".to_owned(),
            op_member_openid: None,
            union_group_openid: None,
            timestamp: Utc::now().timestamp().to_string(),
        }),
    );
    dispatch_single_event(&state, add_pass).await;

    {
        let g = mock_qq.lock().unwrap();
        assert!(
            g.muted_members.iter().any(|(m, _)| m == "U_PASS"),
            "U_PASS should be muted immediately on join"
        );
        assert_eq!(g.sent_messages.len(), 1);
        let md_content = g.sent_messages[0]["markdown"]["content"]
            .as_str()
            .unwrap_or("");
        assert!(md_content.contains(r#"<qqbot-at-user id="U_PASS" />"#));
        assert!(!md_content.contains("<@U_PASS>"));
        assert!(!md_content.contains("超时未验证且仍处于禁言状态将自动移出本群"));
        assert!(md_content.contains("mode=direct"));
        assert!(!md_content.contains("verify-confirm"));
    }

    let pending = state
        .store
        .list_pending_join_gates_for_member("main", "U_PASS")
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    let verify_state = pending[0].verify_state.clone();

    let cb_resp = http
        .get(format!(
            "{host_base}/oauth/github-verify/callback?code=code_ok&state={verify_state}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_resp.status().as_u16(), 302);
    let loc = cb_resp.headers().get("location").unwrap().to_str().unwrap();
    let ticket = loc
        .strip_prefix(&format!("{UI_BASE}/result#t="))
        .expect("redirect to verify-web result ticket");

    let res_json: Value = http
        .post(format!("{host_base}/api/oauth/result"))
        .json(&json!({ "ticket": ticket }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res_json["kind"], "verify_pass");
    assert_eq!(res_json["data"]["join_gate_unmuted"], true);
    assert!(res_json["data"].get("short_code").is_none());

    {
        let g = mock_qq.lock().unwrap();
        assert!(
            g.unmuted_members.contains(&"U_PASS".to_owned()),
            "U_PASS should be auto-unmuted after passing verify"
        );
        assert!(
            g.sent_messages.len() >= 2,
            "welcome message should be sent after unmute"
        );
        let welcome = g.sent_messages.last().unwrap()["markdown"]["content"]
            .as_str()
            .unwrap_or("");
        assert!(welcome.contains(r#"<qqbot-at-user id="U_PASS" />"#));
        assert!(!welcome.contains("<@U_PASS>"));
        assert!(welcome.contains("@new-dev-ok"));
        assert!(welcome.contains("解除禁言"));
    }
    assert!(
        state
            .store
            .list_pending_join_gates_for_member("main", "U_PASS")
            .await
            .unwrap()
            .is_empty()
    );

    // ------------------------------------------------------------------
    // 场景 2：U_KICK 超时 1 小时且仍在禁言状态 -> 实查确认后移出群聊
    // ------------------------------------------------------------------
    dispatch_single_event(
        &state,
        make_member_event(
            "evt_join_kick",
            QqEvent::GroupMemberAdd(GroupMemberEvent {
                group_openid: "GRP_DEV_1".to_owned(),
                member_openid: "U_KICK".to_owned(),
                op_member_openid: None,
                union_group_openid: None,
                timestamp: String::new(),
            }),
        ),
    )
    .await;

    // ------------------------------------------------------------------
    // 场景 3：U_EXEMPT 超时 1 小时，但管理员已人工解除禁言 -> 豁免不踢
    // ------------------------------------------------------------------
    dispatch_single_event(
        &state,
        make_member_event(
            "evt_join_exempt",
            QqEvent::GroupMemberAdd(GroupMemberEvent {
                group_openid: "GRP_DEV_1".to_owned(),
                member_openid: "U_EXEMPT".to_owned(),
                op_member_openid: None,
                union_group_openid: None,
                timestamp: String::new(),
            }),
        ),
    )
    .await;
    mock_qq
        .lock()
        .unwrap()
        .muted_members
        .retain(|(m, _)| m != "U_EXEMPT");

    // ------------------------------------------------------------------
    // 场景 4：U_QUIT 提前退群 -> 自动取消挂起任务，不踢
    // ------------------------------------------------------------------
    dispatch_single_event(
        &state,
        make_member_event(
            "evt_join_quit",
            QqEvent::GroupMemberAdd(GroupMemberEvent {
                group_openid: "GRP_DEV_1".to_owned(),
                member_openid: "U_QUIT".to_owned(),
                op_member_openid: None,
                union_group_openid: None,
                timestamp: String::new(),
            }),
        ),
    )
    .await;
    dispatch_single_event(
        &state,
        make_member_event(
            "evt_member_quit",
            QqEvent::GroupMemberQuit(GroupMemberEvent {
                group_openid: "GRP_DEV_1".to_owned(),
                member_openid: "U_QUIT".to_owned(),
                op_member_openid: None,
                union_group_openid: None,
                timestamp: String::new(),
            }),
        ),
    )
    .await;

    // ------------------------------------------------------------------
    // 场景 5：接口 500 瞬时故障时绝不盲踢，恢复后再踢 U_KICK
    // ------------------------------------------------------------------
    let after_1h = Utc::now() + ChronoDuration::seconds(3_700);
    mock_qq.lock().unwrap().fail_restrict_get = true;
    sweep_expired_join_gates(&state, after_1h).await;
    assert!(
        mock_qq.lock().unwrap().kicked_members.is_empty(),
        "must NEVER kick when restrict_chat_setting query fails"
    );

    // 恢复接口并推进至退避重试时间点后再次巡检
    mock_qq.lock().unwrap().fail_restrict_get = false;
    sweep_expired_join_gates(&state, after_1h + ChronoDuration::seconds(120)).await;

    {
        let g = mock_qq.lock().unwrap();
        assert_eq!(
            g.kicked_members,
            vec!["U_KICK".to_owned()],
            "only U_KICK (still muted after 1h) should be kicked"
        );
    }

    let _ = stop_tx.send(());
    runtime.shutdown("test").await;
}
