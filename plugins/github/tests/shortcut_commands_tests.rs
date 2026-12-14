//! 无空格顶层快捷指令（`/gh-verify`、`/gh-confirm`、`/gh-check`、`/gh-repos`）与四级权限回环测试。

use std::path::PathBuf;
use std::sync::Arc;

use bot_plugin_sdk::{PermissionLevel, PluginEnvConfig, PluginRuntime};
use bot_rpc_schema::{
    Capability, EventDispatchParams, EventEnvelope, GithubVerifyConfirmParams, GithubVerifyRecord,
    GithubVerifyReposListResult, GithubVerifyStartParams, GithubVerifyStartResult,
    GithubVerifyStatusParams, GithubVerifyStatusResult, HostShutdownParams, MessageBody,
    PluginHelloResult, PluginRegisterParams, PluginRegisterResult, QqSendParams, QqSendResult,
    RpcFrame, RpcId, RpcRequest, RpcResponse, VerifyPassReason, methods,
};
use futures_util::{SinkExt, StreamExt};
use hx_plugin_github::build_plugin_app;
use hx_plugin_github::handlers::PluginContext;
use hx_plugin_github::store::GithubStore;
use qq_official_types::{QqEvent, RenderMode};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

#[derive(Default)]
struct ShortcutRecorder {
    verify_starts: Vec<GithubVerifyStartParams>,
    verify_confirms: Vec<GithubVerifyConfirmParams>,
    verify_statuses: Vec<GithubVerifyStatusParams>,
    repo_lists: usize,
    repo_adds: usize,
    sent: Vec<QqSendParams>,
}

fn make_verify_record(qq_openid: &str) -> GithubVerifyRecord {
    GithubVerifyRecord {
        bot_id: "main".to_owned(),
        qq_openid: qq_openid.to_owned(),
        github_id: 9001,
        github_login: "dev-user".to_owned(),
        avatar_url: None,
        public_repos: 3,
        recent_days: 90,
        recent_pr_count: 2,
        recent_issue_count: 1,
        path_a_passed: true,
        path_b_passed: false,
        passed: true,
        pass_reason: VerifyPassReason::ActiveDeveloper,
        checked_repos: vec!["example-org/petit-qqbot".to_owned()],
        matched_repos: vec![],
        verified_at: "2026-12-08T02:00:00Z".to_owned(),
    }
}

async fn handle_rpc_request(req: RpcRequest, rec: &Arc<Mutex<ShortcutRecorder>>) -> RpcResponse {
    let id = req.id.clone().unwrap_or(RpcId::Number(0));
    match req.method.as_str() {
        methods::GITHUB_VERIFY_START => {
            let p: GithubVerifyStartParams = serde_json::from_value(req.params).unwrap();
            let need_code = p.display_hint.as_deref() != Some("c2c");
            rec.lock().await.verify_starts.push(p);
            RpcResponse::ok(
                id,
                serde_json::to_value(GithubVerifyStartResult {
                    mode: if need_code { "short_code" } else { "direct" }.to_owned(),
                    authorize_url: "https://example.test/verify?state=st_sc".to_owned(),
                    expires_at: "2026-12-08T02:10:00Z".to_owned(),
                    require_short_code: need_code,
                    target_repos_count: 1,
                })
                .unwrap(),
            )
        }
        methods::GITHUB_VERIFY_CONFIRM => {
            let p: GithubVerifyConfirmParams = serde_json::from_value(req.params).unwrap();
            let qq = p.qq_openid.clone();
            rec.lock().await.verify_confirms.push(p);
            RpcResponse::ok(id, serde_json::to_value(make_verify_record(&qq)).unwrap())
        }
        methods::GITHUB_VERIFY_STATUS => {
            let p: GithubVerifyStatusParams = serde_json::from_value(req.params).unwrap();
            let qq = p.qq_openid.clone();
            rec.lock().await.verify_statuses.push(p);
            RpcResponse::ok(
                id,
                serde_json::to_value(GithubVerifyStatusResult {
                    verified: true,
                    record: Some(make_verify_record(&qq)),
                })
                .unwrap(),
            )
        }
        methods::GITHUB_VERIFY_REPOS_LIST => {
            rec.lock().await.repo_lists += 1;
            RpcResponse::ok(
                id,
                serde_json::to_value(GithubVerifyReposListResult {
                    static_repos: vec!["example-org/petit-qqbot".to_owned()],
                    dynamic_repos: vec![],
                    effective_repos: vec!["example-org/petit-qqbot".to_owned()],
                })
                .unwrap(),
            )
        }
        methods::GITHUB_VERIFY_REPOS_ADD => {
            rec.lock().await.repo_adds += 1;
            RpcResponse::ok(id, json!({}))
        }
        methods::QQ_SEND => {
            let p: QqSendParams = serde_json::from_value(req.params).unwrap();
            rec.lock().await.sent.push(p);
            RpcResponse::ok(
                id,
                serde_json::to_value(QqSendResult {
                    message_id: Some("m_ok".to_owned()),
                    timestamp: Some("1".to_owned()),
                    rendered_mode: RenderMode::NativeMarkdown,
                    queued_to_inbox: false,
                    inbox_item_id: None,
                })
                .unwrap(),
            )
        }
        other => panic!("unexpected rpc method: {other}"),
    }
}

#[tokio::test]
async fn spaceless_shortcuts_dispatch_and_enforce_rbac() {
    let store = GithubStore::open_in_memory().unwrap();
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();

    let rec = Arc::new(Mutex::new(ShortcutRecorder::default()));
    let rec_bg = Arc::clone(&rec);

    let server = tokio::spawn(async move {
        let (stream, _) = ws_listener.accept().await.unwrap();
        let ws = accept_async(stream).await.unwrap();
        let (mut sink, mut source) = ws.split();

        // 1. plugin.hello + plugin.register
        for step in 0..2 {
            let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                panic!("expected text frame");
            };
            let RpcFrame::Request(req) = serde_json::from_str(&t).unwrap() else {
                panic!("expected request");
            };
            let val = if step == 0 {
                serde_json::to_value(PluginHelloResult {
                    host_version: "0.1.0".to_owned(),
                    protocol_version: "1.0".to_owned(),
                    granted_capabilities: vec![Capability::QqSendPassive, Capability::GithubVerify],
                    heartbeat_interval_ms: 60_000,
                    bot_ids: vec!["main".to_owned()],
                })
                .unwrap()
            } else {
                let reg: PluginRegisterParams = serde_json::from_value(req.params).unwrap();
                assert_eq!(reg.commands.len(), 5);
                let expected = [
                    ("/gh-verify", "发起只读 GitHub 活跃度校验（零令牌落盘）"),
                    ("/gh-confirm", "回填 6 位短码完成 GitHub 验证"),
                    ("/gh-check", "查询本人 GitHub 校验状态"),
                    ("/gh-repos", "查看指定验证仓库列表"),
                ];
                for (name, desc) in expected {
                    let route = reg
                        .commands
                        .iter()
                        .find(|c| c.name == name)
                        .unwrap_or_else(|| panic!("missing route {name}"));
                    assert_eq!(route.description, desc);
                    assert_eq!(route.category.as_deref(), Some("GitHub 验证"));
                    assert_eq!(route.min_level, Some(PermissionLevel::User));
                    assert!(!route.admin_only);
                    assert_eq!(route.effective_min_level(), PermissionLevel::User);
                }
                serde_json::to_value(PluginRegisterResult {
                    registered: true,
                    warnings: vec![],
                })
                .unwrap()
            };
            let _ = sink
                .send(Message::Text(
                    serde_json::to_string(&RpcFrame::Response(RpcResponse::ok(
                        req.id.unwrap(),
                        val,
                    )))
                    .unwrap(),
                ))
                .await;
        }

        // 2. 派发 6 条快捷指令（覆盖 4 个无空格路由、参数透传、防注入与 SuperAdmin actor_level 识别）
        struct DispatchCase {
            req_id: i64,
            route_key: &'static str,
            args: Option<&'static str>,
            actor: &'static str,
            level: PermissionLevel,
            is_admin_flag: bool,
        }
        let cases = [
            DispatchCase {
                req_id: 1,
                route_key: "/gh-verify",
                args: None,
                actor: "U_SHORT",
                level: PermissionLevel::User,
                is_admin_flag: false,
            },
            DispatchCase {
                req_id: 2,
                route_key: "/gh-confirm",
                args: Some("619204"),
                actor: "U_SHORT",
                level: PermissionLevel::User,
                is_admin_flag: false,
            },
            DispatchCase {
                req_id: 3,
                route_key: "/gh-check",
                args: None,
                actor: "U_SHORT",
                level: PermissionLevel::User,
                is_admin_flag: false,
            },
            DispatchCase {
                req_id: 4,
                route_key: "/gh-check",
                args: Some("OTHER_U"),
                actor: "U_SHORT",
                level: PermissionLevel::Trusted,
                is_admin_flag: false,
            },
            DispatchCase {
                req_id: 5,
                route_key: "/gh-check",
                args: Some("OTHER_U"),
                actor: "SUPER_U",
                level: PermissionLevel::SuperAdmin,
                is_admin_flag: false,
            },
            DispatchCase {
                req_id: 6,
                route_key: "/gh-repos",
                args: Some("add evil/repo"),
                actor: "U_SHORT",
                level: PermissionLevel::User,
                is_admin_flag: false,
            },
        ];

        for DispatchCase {
            req_id,
            route_key,
            args,
            actor,
            level,
            is_admin_flag,
        } in cases
        {
            let ev = QqEvent::from_dispatch(
                "GROUP_AT_MESSAGE_CREATE",
                json!({
                    "id": format!("m_{req_id}"),
                    "content": route_key,
                    "group_openid": "G_SC",
                    "author": { "member_openid": actor }
                }),
            );
            let mut env = EventEnvelope::from_event(
                "main",
                "10001",
                false,
                format!("ev_{req_id}"),
                "2026-12-08T02:00:00Z",
                ev,
            );
            env.actor_level = level;
            env.actor_is_admin = is_admin_flag;

            let dispatch = RpcFrame::Request(RpcRequest::request(
                req_id,
                methods::EVENT_DISPATCH,
                serde_json::to_value(EventDispatchParams {
                    route_kind: "command".to_owned(),
                    route_key: Some(route_key.to_owned()),
                    command_args: args.map(ToOwned::to_owned),
                    envelope: env,
                })
                .unwrap(),
            ));
            let _ = sink
                .send(Message::Text(serde_json::to_string(&dispatch).unwrap()))
                .await;

            loop {
                let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                    continue;
                };
                match serde_json::from_str::<RpcFrame>(&t).unwrap() {
                    RpcFrame::Response(r) if r.id == RpcId::Number(req_id) => break,
                    RpcFrame::Request(req) => {
                        let resp = handle_rpc_request(req, &rec_bg).await;
                        let _ = sink
                            .send(Message::Text(
                                serde_json::to_string(&RpcFrame::Response(resp)).unwrap(),
                            ))
                            .await;
                    }
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
        }

        let sd = RpcFrame::Request(RpcRequest::request(
            "sd",
            methods::HOST_SHUTDOWN,
            serde_json::to_value(HostShutdownParams {
                reason: "done".to_owned(),
                grace_period_ms: 2000,
            })
            .unwrap(),
        ));
        let _ = sink
            .send(Message::Text(serde_json::to_string(&sd).unwrap()))
            .await;
        while let Some(Ok(Message::Text(t))) = source.next().await {
            if let Ok(RpcFrame::Response(r)) = serde_json::from_str::<RpcFrame>(&t) {
                if r.id == RpcId::from("sd") {
                    break;
                }
            }
        }
    });

    let ctx = PluginContext::new(
        store,
        reqwest::Client::new(),
        "https://api.github.com".to_owned(),
    );
    let runtime = PluginRuntime::new(PluginEnvConfig {
        plugin_id: "github".to_owned(),
        rpc_ws_url: format!("ws://{ws_addr}/rpc"),
        media_http_url: format!("http://{ws_addr}/media"),
        plugin_token: "tok_sc".to_owned(),
        data_dir: PathBuf::from("data"),
        tmp_dir: PathBuf::from("tmp"),
    });
    let summary = runtime.run(build_plugin_app(ctx)).await.unwrap();
    server.await.unwrap();
    assert!(summary.graceful);

    let g = rec.lock().await;
    // /gh-verify -> github.verify_start (群聊强制 short-code hint="group")
    assert_eq!(g.verify_starts.len(), 1);
    assert_eq!(g.verify_starts[0].display_hint.as_deref(), Some("group"));

    // /gh-confirm 619204 -> github.verify_confirm
    assert_eq!(g.verify_confirms.len(), 1);
    assert_eq!(g.verify_confirms[0].code, "619204");

    // /gh-check（本人 U_SHORT + SuperAdmin 查 OTHER_U；Trusted 查 OTHER_U 在插件入口被拒）
    assert_eq!(g.verify_statuses.len(), 2);
    assert_eq!(g.verify_statuses[0].qq_openid, "U_SHORT");
    assert_eq!(g.verify_statuses[1].qq_openid, "OTHER_U");

    // /gh-repos add evil/repo -> 严格仅查列表，绝不触发 add
    assert_eq!(g.repo_lists, 1);
    assert_eq!(g.repo_adds, 0);

    // 确认 Trusted 越权查他人收到了「仅管理员」拒绝卡片
    let denied = g
        .sent
        .iter()
        .filter(
            |s| matches!(&s.body, MessageBody::Card(c) if c.badge.as_deref() == Some("仅管理员")),
        )
        .count();
    assert_eq!(denied, 1);
}
