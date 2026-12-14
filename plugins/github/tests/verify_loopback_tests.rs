//! 只读 GitHub 身份与活跃度校验通道端到端回环 WebSocket 测试。
//!
//! 覆盖：启动 `.on_ready` 同步已有订阅、`/gh verify` 仅 C2C 直绑（群/频道/私信强制 `"group"`）、
//! `/gh vconfirm`、`/gh check [openid]`、`/gh verify-repo list|add|remove`、
//! `/gh watch` 联动失败不阻断订阅、`/gh unwatch` 仅在无剩余订阅时移除白名单。

use std::path::PathBuf;
use std::sync::Arc;

use bot_plugin_sdk::{PluginEnvConfig, PluginRuntime};
use bot_rpc_schema::{
    Capability, EventDispatchParams, EventEnvelope, GithubVerifyConfirmParams, GithubVerifyRecord,
    GithubVerifyRepoMatch, GithubVerifyRepoMutateParams, GithubVerifyRepoMutateResult,
    GithubVerifyReposListResult, GithubVerifyStartParams, GithubVerifyStartResult,
    GithubVerifyStatusParams, GithubVerifyStatusResult, HostShutdownParams, MessageBody,
    PluginHelloResult, PluginRegisterResult, QqSendParams, QqSendResult, RpcError, RpcFrame, RpcId,
    RpcRequest, RpcResponse, VerifyPassReason, error_codes, methods,
};
use futures_util::{SinkExt, StreamExt};
use hx_plugin_github::build_plugin_app;
use hx_plugin_github::handlers::PluginContext;
use hx_plugin_github::store::{DeliveryMode, GithubStore, NewSubscription, SubscriptionSource};
use qq_official_types::{MessageTarget, QqEvent, RenderMode};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

#[derive(Default)]
struct RecordedRpc {
    verify_starts: Vec<GithubVerifyStartParams>,
    verify_confirms: Vec<GithubVerifyConfirmParams>,
    verify_statuses: Vec<GithubVerifyStatusParams>,
    repo_adds: Vec<GithubVerifyRepoMutateParams>,
    repo_removes: Vec<GithubVerifyRepoMutateParams>,
    repo_lists: usize,
    sent: Vec<QqSendParams>,
}

async fn handle_plugin_request(req: RpcRequest, rec: &Arc<Mutex<RecordedRpc>>) -> RpcResponse {
    let id = req.id.unwrap();
    let mut g = rec.lock().await;
    match req.method.as_str() {
        methods::QQ_SEND => {
            g.sent.push(serde_json::from_value(req.params).unwrap());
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
        methods::GITHUB_VERIFY_START => {
            let p: GithubVerifyStartParams = serde_json::from_value(req.params).unwrap();
            let need_code = p.display_hint.as_deref() != Some("c2c");
            g.verify_starts.push(p);
            RpcResponse::ok(
                id,
                serde_json::to_value(GithubVerifyStartResult {
                    mode: if need_code { "short_code" } else { "direct" }.to_owned(),
                    authorize_url: "https://bot.example.com/oauth/github-verify".to_owned(),
                    expires_at: "2026-12-07T13:15:00Z".to_owned(),
                    require_short_code: need_code,
                    target_repos_count: 1,
                })
                .unwrap(),
            )
        }
        methods::GITHUB_VERIFY_CONFIRM => {
            let p: GithubVerifyConfirmParams = serde_json::from_value(req.params).unwrap();
            let bot_id = p.bot_id.clone();
            let qq_openid = p.qq_openid.clone();
            g.verify_confirms.push(p);
            RpcResponse::ok(
                id,
                serde_json::to_value(GithubVerifyRecord {
                    bot_id,
                    qq_openid,
                    github_id: 77,
                    github_login: "alice".to_owned(),
                    avatar_url: None,
                    public_repos: 3,
                    recent_days: 14,
                    recent_pr_count: 2,
                    recent_issue_count: 1,
                    path_a_passed: true,
                    path_b_passed: true,
                    passed: true,
                    pass_reason: VerifyPassReason::Both,
                    checked_repos: vec!["owner/pre-watched".to_owned()],
                    matched_repos: vec![GithubVerifyRepoMatch {
                        repo: "owner/pre-watched".to_owned(),
                        starred: true,
                        pr_count: 1,
                        issue_count: 0,
                    }],
                    verified_at: "2026-12-07T13:10:00Z".to_owned(),
                })
                .unwrap(),
            )
        }
        methods::GITHUB_VERIFY_STATUS => {
            let p: GithubVerifyStatusParams = serde_json::from_value(req.params).unwrap();
            g.verify_statuses.push(p);
            RpcResponse::ok(
                id,
                serde_json::to_value(GithubVerifyStatusResult {
                    verified: false,
                    record: None,
                })
                .unwrap(),
            )
        }
        methods::GITHUB_VERIFY_REPOS_LIST => {
            g.repo_lists += 1;
            RpcResponse::ok(
                id,
                serde_json::to_value(GithubVerifyReposListResult {
                    static_repos: vec!["example-org/example-repo".to_owned()],
                    dynamic_repos: vec!["owner/pre-watched".to_owned()],
                    effective_repos: vec![
                        "example-org/example-repo".to_owned(),
                        "owner/pre-watched".to_owned(),
                    ],
                })
                .unwrap(),
            )
        }
        methods::GITHUB_VERIFY_REPOS_ADD => {
            let p: GithubVerifyRepoMutateParams = serde_json::from_value(req.params).unwrap();
            let repo = p.repo.clone();
            let is_admin =
                p.bot_id.as_deref() == Some("main") && p.added_by.as_deref() == Some("ADMIN");
            g.repo_adds.push(p);
            if !is_admin {
                return RpcResponse::err(
                    id,
                    RpcError::new(
                        error_codes::CAPABILITY_DENIED,
                        "仅管理员可修改只读校验仓库白名单",
                    ),
                );
            }
            // 模拟 owner/fail-sync 同步失败，验证不阻断 /gh watch 成功
            if repo == "owner/fail-sync" {
                return RpcResponse::err(id, RpcError::internal("transient whitelist error"));
            }
            RpcResponse::ok(
                id,
                serde_json::to_value(GithubVerifyRepoMutateResult {
                    changed: true,
                    effective_repos: vec![repo],
                })
                .unwrap(),
            )
        }
        methods::GITHUB_VERIFY_REPOS_REMOVE => {
            let p: GithubVerifyRepoMutateParams = serde_json::from_value(req.params).unwrap();
            let is_admin =
                p.bot_id.as_deref() == Some("main") && p.added_by.as_deref() == Some("ADMIN");
            g.repo_removes.push(p);
            if !is_admin {
                return RpcResponse::err(
                    id,
                    RpcError::new(
                        error_codes::UNAUTHORIZED,
                        "仅管理员可修改只读校验仓库白名单",
                    ),
                );
            }
            RpcResponse::ok(
                id,
                serde_json::to_value(GithubVerifyRepoMutateResult {
                    changed: true,
                    effective_repos: vec![],
                })
                .unwrap(),
            )
        }
        other => panic!("unexpected RPC call: {other}"),
    }
}

#[tokio::test]
async fn verify_channel_and_subscription_sync_end_to_end() {
    let store = GithubStore::open_in_memory().unwrap();
    // 预置旧库缺失 created_by 的记录：启动同步必须跳过
    store
        .upsert_subscription(&NewSubscription {
            bot_id: "main".to_owned(),
            target: MessageTarget::group("G_EMPTY"),
            repo_full_name: "owner/empty-creator".to_owned(),
            source: SubscriptionSource::AppWebhook,
            events: vec![],
            delivery_mode: DeliveryMode::Digest,
            webhook_secret: None,
            created_by: "   ".to_owned(),
        })
        .unwrap();
    // 同一仓库同时存在普通用户（字典序靠前 AAA_USER）、管理员（ADMIN）与另一普通用户（ZZZ_USER）：
    // 验证普通用户被宿主拒绝后仍会继续同步管理员记录，且管理员成功后跳过同仓后续冗余调用。
    for (gid, creator) in [
        ("G_PRE_U1", "AAA_USER"),
        ("G_PRE_ADMIN", "ADMIN"),
        ("G_PRE_U2", "ZZZ_USER"),
    ] {
        store
            .upsert_subscription(&NewSubscription {
                bot_id: "main".to_owned(),
                target: MessageTarget::group(gid),
                repo_full_name: "owner/pre-watched".to_owned(),
                source: SubscriptionSource::AppWebhook,
                events: vec![],
                delivery_mode: DeliveryMode::Digest,
                webhook_secret: None,
                created_by: creator.to_owned(),
            })
            .unwrap();
    }

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let rec = Arc::new(Mutex::new(RecordedRpc::default()));
    let rec_bg = Arc::clone(&rec);

    let server = tokio::spawn(async move {
        let (stream, _) = ws_listener.accept().await.unwrap();
        let ws = accept_async(stream).await.unwrap();
        let (mut sink, mut source) = ws.split();

        // 1. hello + register
        for step in 0..2 {
            let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                panic!()
            };
            let RpcFrame::Request(req) = serde_json::from_str(&t).unwrap() else {
                panic!()
            };
            let val = if step == 0 {
                serde_json::to_value(PluginHelloResult {
                    host_version: "0.1.0".to_owned(),
                    protocol_version: "1.0".to_owned(),
                    granted_capabilities: vec![
                        Capability::QqSendPassive,
                        Capability::GithubRead,
                        Capability::GithubVerify,
                    ],
                    heartbeat_interval_ms: 60_000,
                    bot_ids: vec!["main".to_owned()],
                })
                .unwrap()
            } else {
                let reg: bot_rpc_schema::PluginRegisterParams =
                    serde_json::from_value(req.params).unwrap();
                assert_eq!(reg.commands.len(), 5);
                let gh = &reg.commands[0];
                assert_eq!(gh.name, "/gh");
                assert!(!gh.admin_only);
                assert_eq!(gh.min_level, Some(bot_rpc_schema::PermissionLevel::User));
                assert_eq!(gh.subcommands.iter().filter(|s| !s.admin_only).count(), 4);
                assert_eq!(gh.subcommands.iter().filter(|s| s.admin_only).count(), 13);
                assert!(gh.subcommands.iter().all(|s| s.min_level.is_some()));
                let shortcut_names: Vec<&str> =
                    reg.commands[1..].iter().map(|c| c.name.as_str()).collect();
                assert_eq!(
                    shortcut_names,
                    vec!["/gh-verify", "/gh-confirm", "/gh-check", "/gh-repos"]
                );
                for sc in &reg.commands[1..] {
                    assert!(!sc.admin_only);
                    assert_eq!(sc.min_level, Some(bot_rpc_schema::PermissionLevel::User));
                    assert_eq!(sc.category.as_deref(), Some("GitHub 验证"));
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

        // 2. 等待启动同步：AAA_USER 被拒后继续同步 ADMIN 的 owner/pre-watched（共 2 次 RPC）
        let mut startup_adds = 0usize;
        loop {
            let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                continue;
            };
            let RpcFrame::Request(req) = serde_json::from_str(&t).unwrap() else {
                panic!()
            };
            let is_add = req.method == methods::GITHUB_VERIFY_REPOS_ADD;
            let resp = handle_plugin_request(req, &rec_bg).await;
            let _ = sink
                .send(Message::Text(
                    serde_json::to_string(&RpcFrame::Response(resp)).unwrap(),
                ))
                .await;
            if is_add {
                startup_adds += 1;
                if startup_adds == 2 {
                    break;
                }
            }
        }

        let dispatches: Vec<(i64, &str, bool, QqEvent)> = vec![
            (
                1,
                "verify",
                false,
                QqEvent::from_dispatch(
                    "C2C_MESSAGE_CREATE",
                    json!({ "id": "m1", "content": "/gh verify", "author": { "user_openid": "U1" } }),
                ),
            ),
            (
                2,
                "verify",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m2", "content": "/gh verify", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                3,
                "verify",
                false,
                QqEvent::from_dispatch(
                    "AT_MESSAGE_CREATE",
                    json!({ "id": "m3", "guild_id": "GLD1", "channel_id": "CH1", "content": "/gh verify", "author": { "id": "U1" } }),
                ),
            ),
            (
                4,
                "verify",
                false,
                QqEvent::from_dispatch(
                    "DIRECT_MESSAGE_CREATE",
                    json!({ "id": "m4", "guild_id": "DM1", "channel_id": "CD1", "content": "/gh verify", "author": { "id": "U1" } }),
                ),
            ),
            (
                5,
                "vconfirm 482913",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m5", "content": "/gh vconfirm 482913", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                6,
                "check",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m6", "content": "/gh check", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                7,
                "verify-repo list",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m7", "content": "/gh verify-repo list", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            // 普通成员调用管理员子命令（含 check 他人 / bind / watch / pr / inbox / verify-repo add|remove）：
            // 插件纵深 RBAC 必须直接拦截，不发任何业务 RPC。
            (
                8,
                "bind",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m8", "content": "/gh bind", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                9,
                "watch owner/blocked",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m9", "content": "/gh watch owner/blocked", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                10,
                "pr #r1",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m10", "content": "/gh pr #r1", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                11,
                "inbox",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m11", "content": "/gh inbox", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                12,
                "check OTHER_U",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m12", "content": "/gh check OTHER_U", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                13,
                "verify-repo add owner/blocked",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m13", "content": "/gh verify-repo add owner/blocked", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            // 管理员查询他人 check 与执行 verify-repo add/remove
            (
                14,
                "check OTHER_U",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m14", "content": "/gh check OTHER_U", "group_openid": "G1", "author": { "member_openid": "ADMIN" } }),
                ),
            ),
            // 模拟信封 actor_is_admin=true 但宿主 Broker 二次拒绝（STALE_ADMIN）
            (
                15,
                "verify-repo add owner/manual-repo",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m15", "content": "/gh verify-repo add owner/manual-repo", "group_openid": "G1", "author": { "member_openid": "STALE_ADMIN" } }),
                ),
            ),
            (
                16,
                "verify-repo remove owner/manual-repo",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m16", "content": "/gh verify-repo remove owner/manual-repo", "group_openid": "G1", "author": { "member_openid": "STALE_ADMIN" } }),
                ),
            ),
            (
                17,
                "verify-repo add owner/manual-repo",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m17", "content": "/gh verify-repo add owner/manual-repo", "group_openid": "G1", "author": { "member_openid": "ADMIN" } }),
                ),
            ),
            (
                18,
                "verify-repo remove owner/manual-repo",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m18", "content": "/gh verify-repo remove owner/manual-repo", "group_openid": "G1", "author": { "member_openid": "ADMIN" } }),
                ),
            ),
            // watch 同步被宿主拒绝（STALE_ADMIN）或临时异常仍返回 ACTIVE 成功卡
            (
                19,
                "watch owner/user-only",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m19", "content": "/gh watch owner/user-only", "group_openid": "G1", "author": { "member_openid": "STALE_ADMIN" } }),
                ),
            ),
            (
                20,
                "watch owner/fail-sync",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m20", "content": "/gh watch owner/fail-sync", "group_openid": "G1", "author": { "member_openid": "ADMIN" } }),
                ),
            ),
            // 两个群同时订阅 owner/shared，第一个 unwatch 不得移除白名单，第二个 unwatch 才移除并携带 (bot_id, added_by)
            (
                21,
                "watch owner/shared",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m21", "content": "/gh watch owner/shared", "group_openid": "G1", "author": { "member_openid": "ADMIN" } }),
                ),
            ),
            (
                22,
                "watch owner/shared",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m22", "content": "/gh watch owner/shared", "group_openid": "G2", "author": { "member_openid": "ADMIN" } }),
                ),
            ),
            (
                23,
                "unwatch owner/shared",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m23", "content": "/gh unwatch owner/shared", "group_openid": "G1", "author": { "member_openid": "ADMIN" } }),
                ),
            ),
            (
                24,
                "unwatch owner/shared",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m24", "content": "/gh unwatch owner/shared", "group_openid": "G2", "author": { "member_openid": "ADMIN" } }),
                ),
            ),
            // 分权限 /gh help
            (
                25,
                "help",
                false,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m25", "content": "/gh help", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                26,
                "help",
                true,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m26", "content": "/gh help", "group_openid": "G1", "author": { "member_openid": "ADMIN" } }),
                ),
            ),
        ];

        for (req_id, args, is_admin, ev) in dispatches {
            let mut env = EventEnvelope::from_event(
                "main",
                "100",
                true,
                format!("ev_{req_id}"),
                "2026-12-07T13:10:00Z",
                ev,
            );
            env.actor_is_admin = is_admin;
            let f = RpcFrame::Request(RpcRequest::request(
                req_id,
                methods::EVENT_DISPATCH,
                serde_json::to_value(EventDispatchParams {
                    route_kind: "command".to_owned(),
                    route_key: Some("/gh".to_owned()),
                    command_args: Some(args.to_owned()),
                    envelope: env,
                })
                .unwrap(),
            ));
            let _ = sink
                .send(Message::Text(serde_json::to_string(&f).unwrap()))
                .await;
            loop {
                let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                    continue;
                };
                match serde_json::from_str::<RpcFrame>(&t).unwrap() {
                    RpcFrame::Response(r) if r.id == RpcId::Number(req_id) => break,
                    RpcFrame::Request(req) => {
                        let resp = handle_plugin_request(req, &rec_bg).await;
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
        plugin_token: "tok_verify".to_owned(),
        data_dir: PathBuf::from("data"),
        tmp_dir: PathBuf::from("tmp"),
    });
    let summary = runtime.run(build_plugin_app(ctx)).await.unwrap();
    server.await.unwrap();
    assert!(summary.graceful);

    let g = rec.lock().await;
    // 启动同步：跳过空 created_by，先尝试 AAA_USER（被拒）后继续同步 ADMIN（成功），跳过同仓 ZZZ_USER
    assert!(g.repo_adds.iter().all(|p| p.repo != "owner/empty-creator"));
    assert!(
        g.repo_adds
            .iter()
            .all(|p| p.added_by.as_deref() != Some("ZZZ_USER"))
    );
    assert_eq!(g.repo_adds[0].repo, "owner/pre-watched");
    assert_eq!(g.repo_adds[0].source.as_deref(), Some("subscription"));
    assert_eq!(g.repo_adds[0].bot_id.as_deref(), Some("main"));
    assert_eq!(g.repo_adds[0].added_by.as_deref(), Some("AAA_USER"));
    assert_eq!(g.repo_adds[1].repo, "owner/pre-watched");
    assert_eq!(g.repo_adds[1].source.as_deref(), Some("subscription"));
    assert_eq!(g.repo_adds[1].bot_id.as_deref(), Some("main"));
    assert_eq!(g.repo_adds[1].added_by.as_deref(), Some("ADMIN"));
    assert_eq!(g.repo_lists, 1);

    // 所有 add / remove 调用均携带 bot_id 与 added_by
    assert!(
        g.repo_adds
            .iter()
            .all(|p| p.bot_id.as_deref() == Some("main") && p.added_by.is_some())
    );
    assert!(
        g.repo_removes
            .iter()
            .all(|p| p.bot_id.as_deref() == Some("main") && p.added_by.is_some())
    );

    // 仅 C2C 为 "c2c"，其余（Group / Channel / DirectMessage）一律强制 "group"
    let hints: Vec<Option<&str>> = g
        .verify_starts
        .iter()
        .map(|s| s.display_hint.as_deref())
        .collect();
    assert_eq!(
        hints,
        vec![Some("c2c"), Some("group"), Some("group"), Some("group")]
    );

    assert_eq!(g.verify_confirms.len(), 1);
    assert_eq!(g.verify_confirms[0].code, "482913");
    // 仅普通成员自查 U1 与管理员查 OTHER_U 发出 RPC（普通成员查 OTHER_U 被插件纵深 RBAC 直接拦截）
    assert_eq!(g.verify_statuses.len(), 2);
    assert_eq!(g.verify_statuses[0].qq_openid, "U1");
    assert_eq!(g.verify_statuses[1].qq_openid, "OTHER_U");
    assert!(g.repo_adds.iter().all(|p| p.repo != "owner/blocked"));

    // 普通成员 6 个管理员指令（bind/watch/pr/inbox/check 他人/verify-repo add）全部在插件入口被拒
    let local_rbac_denied = g
        .sent
        .iter()
        .filter(|s| match &s.body {
            MessageBody::Card(c) => {
                c.badge.as_deref() == Some("仅管理员")
                    && c.title == "权限不足"
                    && c.summary_quote.as_deref()
                        == Some("该指令仅限管理员使用，发送 /gh help 查看可用指令。")
            }
            _ => false,
        })
        .count();
    assert_eq!(local_rbac_denied, 6);

    // 宿主 Broker 二次拒绝 STALE_ADMIN 的 verify-repo add/remove（2 张）
    let broker_denied = g
        .sent
        .iter()
        .filter(|s| match &s.body {
            MessageBody::Card(c) => {
                c.badge.as_deref() == Some("仅管理员")
                    && c.title == "权限不足"
                    && c.summary_quote.as_deref() == Some("仅管理员可修改校验仓库白名单。")
            }
            _ => false,
        })
        .count();
    assert_eq!(broker_denied, 2);

    // watch 同步被拒与临时异常均返回 已启用 卡片（不阻断订阅本身）
    for repo in ["owner/user-only", "owner/fail-sync"] {
        let ok = g.sent.iter().any(|s| match &s.body {
            MessageBody::Card(c) => c.badge.as_deref() == Some("已启用") && c.title.contains(repo),
            _ => false,
        });
        assert!(ok, "expected 已启用 card for {repo}");
    }

    // 分权限 /gh help 验证：成员卡不含管理员指令，管理员卡含全部分组
    let member_help = g.sent.iter().find_map(|s| match &s.body {
        MessageBody::Card(c) if c.badge.as_deref() == Some("成员") => c.body_markdown.as_deref(),
        _ => None,
    });
    assert!(member_help.is_some_and(|b| b.contains("/gh verify") && !b.contains("/gh bind")));
    let admin_help = g.sent.iter().find_map(|s| match &s.body {
        MessageBody::Card(c) if c.badge.as_deref() == Some("管理员") => {
            c.body_markdown.as_deref()
        }
        _ => None,
    });
    assert!(admin_help.is_some_and(|b| b.contains("/gh bind") && b.contains("/gh inbox")));

    // remove 共 3 次：STALE_ADMIN(manual, 被拒) + ADMIN(manual, 成功) + ADMIN(shared, 仅末次 unwatch)
    assert_eq!(g.repo_removes.len(), 3);
    assert_eq!(g.repo_removes[0].repo, "owner/manual-repo");
    assert_eq!(g.repo_removes[0].added_by.as_deref(), Some("STALE_ADMIN"));
    assert_eq!(g.repo_removes[1].repo, "owner/manual-repo");
    assert_eq!(g.repo_removes[1].added_by.as_deref(), Some("ADMIN"));
    assert_eq!(g.repo_removes[2].repo, "owner/shared");
    assert_eq!(g.repo_removes[2].source.as_deref(), Some("subscription"));
    assert_eq!(g.repo_removes[2].bot_id.as_deref(), Some("main"));
    assert_eq!(g.repo_removes[2].added_by.as_deref(), Some("ADMIN"));
}
