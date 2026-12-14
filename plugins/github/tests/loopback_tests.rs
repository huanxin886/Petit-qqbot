//! `hx-plugin-github` 回环 WebSocket 集成测试（高危二次确认、防他人抢点、重放拦截与快速回复会话锁）。

use std::path::PathBuf;
use std::sync::Arc;

use bot_plugin_sdk::{PluginEnvConfig, PluginRuntime};
use bot_rpc_schema::{
    Capability, DispatchOutcome, EventDispatchParams, EventDispatchResult, EventEnvelope,
    GithubAsUserActionParams, GithubAsUserActionResult, GithubStartBindParams,
    GithubStartBindResult, GithubUserAction, HostShutdownParams, MergeMethod, MessageBody,
    PluginHelloResult, PluginRegisterResult, QqInteractionAckParams, QqInteractionAckResult,
    QqSendParams, QqSendResult, RpcError, RpcFrame, RpcId, RpcRequest, RpcResponse,
    SessionAcquireResult, SessionReleaseResult, error_codes, methods,
};
use futures_util::{SinkExt, StreamExt};
use hx_plugin_github::build_plugin_app;
use hx_plugin_github::handlers::PluginContext;
use hx_plugin_github::store::{GithubStore, ReplySession, ShortRefKind};
use qq_official_types::{InteractionAckCode, QqEvent, RenderMode};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

#[derive(Default)]
struct LoopbackRecorder {
    acks: Vec<(String, InteractionAckCode)>,
    gh_calls: Vec<GithubAsUserActionParams>,
    sends: Vec<QqSendParams>,
    session_acquires: usize,
    session_releases: usize,
}

async fn wait_for_response<S, R>(
    sink: &mut S,
    source: &mut R,
    expect_id: RpcId,
    rec: &Arc<Mutex<LoopbackRecorder>>,
) -> RpcResponse
where
    S: futures_util::Sink<Message> + Unpin,
    R: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        let Message::Text(text) = source.next().await.unwrap().unwrap() else {
            continue;
        };
        match serde_json::from_str::<RpcFrame>(&text).unwrap() {
            RpcFrame::Response(resp) if resp.id == expect_id => return resp,
            RpcFrame::Request(req) => {
                let id = req.id.unwrap();
                let reply = match req.method.as_str() {
                    methods::QQ_SEND => {
                        let sp: QqSendParams = serde_json::from_value(req.params).unwrap();
                        rec.lock().await.sends.push(sp);
                        RpcResponse::ok(
                            id,
                            serde_json::to_value(QqSendResult {
                                message_id: Some("m_out".to_owned()),
                                timestamp: Some("1".to_owned()),
                                rendered_mode: RenderMode::NativeMarkdown,
                                queued_to_inbox: false,
                                inbox_item_id: None,
                            })
                            .unwrap(),
                        )
                    }
                    methods::QQ_INTERACTION_ACK => {
                        let ap: QqInteractionAckParams =
                            serde_json::from_value(req.params).unwrap();
                        rec.lock().await.acks.push((ap.interaction_id, ap.code));
                        RpcResponse::ok(
                            id,
                            serde_json::to_value(QqInteractionAckResult { ack: true }).unwrap(),
                        )
                    }
                    methods::SESSION_ACQUIRE => {
                        rec.lock().await.session_acquires += 1;
                        RpcResponse::ok(
                            id,
                            serde_json::to_value(SessionAcquireResult {
                                acquired: true,
                                lease_token: Some("lease_1".to_owned()),
                                owner_plugin_id: Some("github".to_owned()),
                                expires_at: None,
                            })
                            .unwrap(),
                        )
                    }
                    methods::SESSION_RELEASE => {
                        rec.lock().await.session_releases += 1;
                        RpcResponse::ok(
                            id,
                            serde_json::to_value(SessionReleaseResult { released: true }).unwrap(),
                        )
                    }
                    methods::GITHUB_AS_USER_ACTION => {
                        let gp: GithubAsUserActionParams =
                            serde_json::from_value(req.params).unwrap();
                        rec.lock().await.gh_calls.push(gp.clone());
                        match (&gp.action, gp.confirmation_id.as_deref()) {
                            (GithubUserAction::MergePullRequest { .. }, None) => RpcResponse::ok(
                                id,
                                serde_json::to_value(GithubAsUserActionResult {
                                    status: 202,
                                    data: json!({
                                        "needs_confirmation": true,
                                        "confirmation_token": "cfm_merge_1",
                                        "summary": "Squash merge example-org/example-repo#12",
                                        "ttl_seconds": 300
                                    }),
                                    actor_login: Some("alice".to_owned()),
                                })
                                .unwrap(),
                            ),
                            (GithubUserAction::ClosePullRequest { .. }, None) => RpcResponse::err(
                                id,
                                RpcError::with_data(
                                    error_codes::CONFIRMATION_REQUIRED,
                                    "confirmation required",
                                    json!({
                                        "confirmation_id": "cfm_close_1",
                                        "summary": "Close PR #12"
                                    }),
                                ),
                            ),
                            _ => RpcResponse::ok(
                                id,
                                serde_json::to_value(GithubAsUserActionResult {
                                    status: 200,
                                    data: json!({ "ok": true }),
                                    actor_login: Some("alice".to_owned()),
                                })
                                .unwrap(),
                            ),
                        }
                    }
                    other => panic!("unexpected RPC call from plugin: {other}"),
                };
                let _ = sink
                    .send(Message::Text(
                        serde_json::to_string(&RpcFrame::Response(reply)).unwrap(),
                    ))
                    .await;
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }
}

#[tokio::test]
async fn loopback_high_risk_confirmation_anti_hijack_and_quick_reply() {
    let store = GithubStore::open_in_memory().unwrap();
    let pr_ref = store
        .get_or_create_short_ref(
            "example-org/example-repo",
            ShortRefKind::Pr,
            12,
            None,
            "https://github.com/example-org/example-repo/pull/12",
            "Fix token race",
        )
        .unwrap();
    let rc_ref = store
        .get_or_create_short_ref(
            "example-org/example-repo",
            ShortRefKind::ReviewComment,
            12,
            Some(555),
            "https://github.com/example-org/example-repo/pull/12#discussion_r555",
            "Fix token race",
        )
        .unwrap();
    assert_eq!(pr_ref.short_id, 1);
    assert_eq!(rc_ref.short_id, 2);
    // 预置一条已降权用户的残留快速回复会话，验证 fallback 顺手释放锁并直接忽略
    store
        .save_reply_session(&ReplySession {
            session_key: "gh:reply:main:group:G1:NON_ADMIN".to_owned(),
            bot_id: "main".to_owned(),
            actor_openid: "NON_ADMIN".to_owned(),
            short_id: 2,
            lease_token: Some("lease_stale".to_owned()),
            expires_at_unix: chrono::Utc::now().timestamp() + 120,
        })
        .unwrap();

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();

    let rec = Arc::new(Mutex::new(LoopbackRecorder::default()));
    let rec_bg = Arc::clone(&rec);

    let server = tokio::spawn(async move {
        let (stream, _) = ws_listener.accept().await.unwrap();
        let ws = accept_async(stream).await.unwrap();
        let (mut sink, mut source) = ws.split();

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
                        Capability::GithubWriteAsUser,
                        Capability::SessionLock,
                    ],
                    heartbeat_interval_ms: 60_000,
                    bot_ids: vec!["main".to_owned()],
                })
                .unwrap()
            } else {
                serde_json::to_value(PluginRegisterResult {
                    registered: true,
                    warnings: vec![],
                })
                .unwrap()
            };
            let resp = RpcFrame::Response(RpcResponse::ok(req.id.unwrap(), val));
            let _ = sink
                .send(Message::Text(serde_json::to_string(&resp).unwrap()))
                .await;
        }

        let make_interaction = |id: &str, actor: &str, is_admin: bool, data: &str| {
            let ev = QqEvent::from_dispatch(
                "INTERACTION_CREATE",
                json!({
                    "id": id,
                    "group_openid": "G1",
                    "group_member_openid": actor,
                    "data": { "resolved": { "button_data": data } }
                }),
            );
            let mut env =
                EventEnvelope::from_event("main", "100", true, id, "2026-12-07T10:00:00Z", ev);
            env.actor_is_admin = is_admin;
            EventDispatchParams {
                route_kind: "interaction".to_owned(),
                route_key: Some("gh:".to_owned()),
                command_args: None,
                envelope: env,
            }
        };

        // 1) 管理员 USER_A 触发 /gh merge #r1 squash -> 弹出二次确认卡
        let cmd_ev = QqEvent::from_dispatch(
            "GROUP_AT_MESSAGE_CREATE",
            json!({ "id": "m1", "content": "/gh merge #r1 squash", "group_openid": "G1", "author": { "member_openid": "USER_A" } }),
        );
        let mut cmd_env =
            EventEnvelope::from_event("main", "100", true, "e1", "2026-12-07T10:00:00Z", cmd_ev);
        cmd_env.actor_is_admin = true;
        let r1 = RpcFrame::Request(RpcRequest::request(
            1i64,
            methods::EVENT_DISPATCH,
            serde_json::to_value(EventDispatchParams {
                route_kind: "command".to_owned(),
                route_key: Some("/gh".to_owned()),
                command_args: Some("merge #r1 squash".to_owned()),
                envelope: cmd_env,
            })
            .unwrap(),
        ));
        let _ = sink
            .send(Message::Text(serde_json::to_string(&r1).unwrap()))
            .await;
        let _ = wait_for_response(&mut sink, &mut source, RpcId::Number(1), &rec_bg).await;

        // 1.5) 非管理员点击 gh:reply / gh:approve / gh:merge / gh:confirm -> 全部 ack AdminOnly，零锁零 RPC
        for (req_id, int_id, data) in [
            (101i64, "int_non_admin_reply", "gh:reply:#r2"),
            (102i64, "int_non_admin_approve", "gh:approve:#r1"),
            (103i64, "int_non_admin_merge", "gh:merge:#r1"),
            (104i64, "int_non_admin_confirm", "gh:confirm:cfm_merge_1"),
        ] {
            let f = RpcFrame::Request(RpcRequest::request(
                req_id,
                methods::EVENT_DISPATCH,
                serde_json::to_value(make_interaction(int_id, "NON_ADMIN", false, data)).unwrap(),
            ));
            let _ = sink
                .send(Message::Text(serde_json::to_string(&f).unwrap()))
                .await;
            let _ = wait_for_response(&mut sink, &mut source, RpcId::Number(req_id), &rec_bg).await;
        }

        // 1.6) 非管理员触发 fallback（即便存在残留会话）-> 释放残留锁并直接 Ignored，不发任何消息
        let non_admin_fb_ev = QqEvent::from_dispatch(
            "GROUP_AT_MESSAGE_CREATE",
            json!({ "id": "m_na_fb", "content": "try hijack reply", "group_openid": "G1", "author": { "member_openid": "NON_ADMIN" } }),
        );
        let non_admin_fb = RpcFrame::Request(RpcRequest::request(
            105i64,
            methods::EVENT_DISPATCH,
            serde_json::to_value(EventDispatchParams {
                route_kind: "fallback".to_owned(),
                route_key: None,
                command_args: None,
                envelope: EventEnvelope::from_event(
                    "main",
                    "100",
                    true,
                    "e_na_fb",
                    "2026-12-07T10:00:30Z",
                    non_admin_fb_ev,
                ),
            })
            .unwrap(),
        ));
        let _ = sink
            .send(Message::Text(serde_json::to_string(&non_admin_fb).unwrap()))
            .await;
        let na_fb_resp =
            wait_for_response(&mut sink, &mut source, RpcId::Number(105), &rec_bg).await;
        let na_dr: EventDispatchResult =
            serde_json::from_value(na_fb_resp.into_result().unwrap()).unwrap();
        assert_eq!(na_dr.outcome, DispatchOutcome::Ignored);

        // 2) 另一管理员 USER_B 抢点 confirm / cancel -> 必须 ack NoPermission
        for (req_id, int_id, data) in [
            (2i64, "int_hijack_confirm", "gh:confirm:cfm_merge_1"),
            (3i64, "int_hijack_cancel", "gh:cancel:cfm_merge_1"),
        ] {
            let f = RpcFrame::Request(RpcRequest::request(
                req_id,
                methods::EVENT_DISPATCH,
                serde_json::to_value(make_interaction(int_id, "USER_B", true, data)).unwrap(),
            ));
            let _ = sink
                .send(Message::Text(serde_json::to_string(&f).unwrap()))
                .await;
            let _ = wait_for_response(&mut sink, &mut source, RpcId::Number(req_id), &rec_bg).await;
        }

        // 3) 管理员 USER_A 确认与重放
        for (req_id, int_id) in [(4i64, "int_ok_confirm"), (5i64, "int_replay_confirm")] {
            let f = RpcFrame::Request(RpcRequest::request(
                req_id,
                methods::EVENT_DISPATCH,
                serde_json::to_value(make_interaction(
                    int_id,
                    "USER_A",
                    true,
                    "gh:confirm:cfm_merge_1",
                ))
                .unwrap(),
            ));
            let _ = sink
                .send(Message::Text(serde_json::to_string(&f).unwrap()))
                .await;
            let _ = wait_for_response(&mut sink, &mut source, RpcId::Number(req_id), &rec_bg).await;
        }

        // 4) -32014 close 二次确认路径
        let close_f = RpcFrame::Request(RpcRequest::request(
            6i64,
            methods::EVENT_DISPATCH,
            serde_json::to_value(make_interaction(
                "int_close",
                "USER_A",
                true,
                "gh:close:#r1",
            ))
            .unwrap(),
        ));
        let _ = sink
            .send(Message::Text(serde_json::to_string(&close_f).unwrap()))
            .await;
        let _ = wait_for_response(&mut sink, &mut source, RpcId::Number(6), &rec_bg).await;

        // 5) 管理员快速回复会话锁 -> ReplyReviewComment(555)
        let qr_f = RpcFrame::Request(RpcRequest::request(
            7i64,
            methods::EVENT_DISPATCH,
            serde_json::to_value(make_interaction("int_qr", "USER_A", true, "gh:reply:#r2"))
                .unwrap(),
        ));
        let _ = sink
            .send(Message::Text(serde_json::to_string(&qr_f).unwrap()))
            .await;
        let _ = wait_for_response(&mut sink, &mut source, RpcId::Number(7), &rec_bg).await;

        let fb_ev = QqEvent::from_dispatch(
            "GROUP_AT_MESSAGE_CREATE",
            json!({ "id": "m_qr", "content": "Fixed in latest commit", "group_openid": "G1", "author": { "member_openid": "USER_A" } }),
        );
        let mut fb_env =
            EventEnvelope::from_event("main", "100", true, "e_qr", "2026-12-07T10:01:00Z", fb_ev);
        fb_env.actor_is_admin = true;
        let fb_f = RpcFrame::Request(RpcRequest::request(
            8i64,
            methods::EVENT_DISPATCH,
            serde_json::to_value(EventDispatchParams {
                route_kind: "fallback".to_owned(),
                route_key: None,
                command_args: None,
                envelope: fb_env,
            })
            .unwrap(),
        ));
        let _ = sink
            .send(Message::Text(serde_json::to_string(&fb_f).unwrap()))
            .await;
        let fb_resp = wait_for_response(&mut sink, &mut source, RpcId::Number(8), &rec_bg).await;
        let dr: EventDispatchResult =
            serde_json::from_value(fb_resp.into_result().unwrap()).unwrap();
        assert_eq!(dr.outcome, DispatchOutcome::Handled);

        // 6) 优雅停机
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
        let _ = wait_for_response(&mut sink, &mut source, RpcId::from("sd"), &rec_bg).await;
    });

    let ctx = PluginContext::new(
        store,
        reqwest::Client::new(),
        "https://api.github.com".to_owned(),
    );
    let app = build_plugin_app(ctx);
    let runtime = PluginRuntime::new(PluginEnvConfig {
        plugin_id: "github".to_owned(),
        rpc_ws_url: format!("ws://{ws_addr}/rpc"),
        media_http_url: format!("http://{ws_addr}/media"),
        plugin_token: "tok_test".to_owned(),
        data_dir: PathBuf::from("data"),
        tmp_dir: PathBuf::from("tmp"),
    });

    let summary = runtime.run(app).await.unwrap();
    server.await.unwrap();
    assert!(summary.graceful);

    let g = rec.lock().await;
    for int_id in [
        "int_non_admin_reply",
        "int_non_admin_approve",
        "int_non_admin_merge",
        "int_non_admin_confirm",
    ] {
        assert!(
            g.acks
                .contains(&(int_id.to_owned(), InteractionAckCode::AdminOnly)),
            "expected AdminOnly ack for {int_id}"
        );
    }
    assert!(g.acks.contains(&(
        "int_hijack_confirm".to_owned(),
        InteractionAckCode::NoPermission
    )));
    assert!(g.acks.contains(&(
        "int_hijack_cancel".to_owned(),
        InteractionAckCode::NoPermission
    )));
    assert!(
        g.acks
            .contains(&("int_ok_confirm".to_owned(), InteractionAckCode::Success))
    );
    assert!(g.acks.contains(&(
        "int_replay_confirm".to_owned(),
        InteractionAckCode::Duplicate
    )));
    // 仅管理员 USER_A 申请过 1 次会话锁；释放 2 次（NON_ADMIN 残留锁 + USER_A 正常完成）
    assert_eq!(g.session_acquires, 1);
    assert_eq!(g.session_releases, 2);

    assert_eq!(g.gh_calls.len(), 4);
    assert!(g.gh_calls.iter().all(|c| c.qq_openid == "USER_A"));
    assert_eq!(
        g.gh_calls[1].confirmation_id.as_deref(),
        Some("cfm_merge_1")
    );
    assert!(matches!(
        g.gh_calls[1].action,
        GithubUserAction::MergePullRequest {
            merge_method: Some(MergeMethod::Squash),
            number: 12,
            ..
        }
    ));
    assert!(matches!(
        g.gh_calls[3].action,
        GithubUserAction::ReplyReviewComment {
            pull_number: 12,
            comment_id: 555,
            ..
        }
    ));

    assert!(
        g.sends
            .iter()
            .all(|s| s.reply_to_msg_id.as_deref() != Some("m_na_fb"))
    );
    let has_close_confirm = g.sends.iter().any(|s| match &s.body {
        MessageBody::Card(c) => {
            c.badge.as_deref() == Some("待确认") && c.title.contains("Close PR #12")
        }
        _ => false,
    });
    assert!(has_close_confirm);
}

#[tokio::test]
async fn start_bind_forces_short_code_for_group_channel_and_dm() {
    let store = GithubStore::open_in_memory().unwrap();
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let hints = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let hints_bg = Arc::clone(&hints);

    let server = tokio::spawn(async move {
        let (stream, _) = ws_listener.accept().await.unwrap();
        let ws = accept_async(stream).await.unwrap();
        let (mut sink, mut source) = ws.split();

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
                    granted_capabilities: vec![Capability::QqSendPassive, Capability::GithubRead],
                    heartbeat_interval_ms: 60_000,
                    bot_ids: vec!["main".to_owned()],
                })
                .unwrap()
            } else {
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

        let cases = [
            (
                1i64,
                QqEvent::from_dispatch(
                    "C2C_MESSAGE_CREATE",
                    json!({ "id": "m1", "content": "/gh bind", "author": { "user_openid": "U1" } }),
                ),
            ),
            (
                2i64,
                QqEvent::from_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    json!({ "id": "m2", "content": "/gh bind", "group_openid": "G1", "author": { "member_openid": "U1" } }),
                ),
            ),
            (
                3i64,
                QqEvent::from_dispatch(
                    "AT_MESSAGE_CREATE",
                    json!({ "id": "m3", "guild_id": "GLD1", "channel_id": "CH1", "content": "/gh bind", "author": { "id": "U1" } }),
                ),
            ),
            (
                4i64,
                QqEvent::from_dispatch(
                    "DIRECT_MESSAGE_CREATE",
                    json!({ "id": "m4", "guild_id": "DM1", "channel_id": "CH_DM", "content": "/gh bind", "author": { "id": "U1" } }),
                ),
            ),
        ];

        for (req_id, ev) in cases {
            let mut env = EventEnvelope::from_event(
                "main",
                "100",
                true,
                format!("ev_{req_id}"),
                "2026-12-07T11:35:00Z",
                ev,
            );
            env.actor_is_admin = true;
            let f = RpcFrame::Request(RpcRequest::request(
                req_id,
                methods::EVENT_DISPATCH,
                serde_json::to_value(EventDispatchParams {
                    route_kind: "command".to_owned(),
                    route_key: Some("/gh".to_owned()),
                    command_args: Some("bind".to_owned()),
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
                    RpcFrame::Request(req) if req.method == methods::GITHUB_START_BIND => {
                        let p: GithubStartBindParams = serde_json::from_value(req.params).unwrap();
                        let requires_code = p.display_hint.as_deref() != Some("c2c");
                        hints_bg.lock().await.push(p.display_hint);
                        let resp = RpcResponse::ok(
                            req.id.unwrap(),
                            serde_json::to_value(GithubStartBindResult {
                                authorize_url: "https://bot.example.com/oauth".to_owned(),
                                expires_at: "2026-12-07T11:40:00Z".to_owned(),
                                requires_confirm_code: requires_code,
                            })
                            .unwrap(),
                        );
                        let _ = sink
                            .send(Message::Text(
                                serde_json::to_string(&RpcFrame::Response(resp)).unwrap(),
                            ))
                            .await;
                    }
                    RpcFrame::Request(req) if req.method == methods::QQ_SEND => {
                        let resp = RpcResponse::ok(
                            req.id.unwrap(),
                            serde_json::to_value(QqSendResult {
                                message_id: Some("ok".to_owned()),
                                timestamp: Some("1".to_owned()),
                                rendered_mode: RenderMode::NativeMarkdown,
                                queued_to_inbox: false,
                                inbox_item_id: None,
                            })
                            .unwrap(),
                        );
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
        plugin_token: "tok_test".to_owned(),
        data_dir: PathBuf::from("data"),
        tmp_dir: PathBuf::from("tmp"),
    });
    let summary = runtime.run(build_plugin_app(ctx)).await.unwrap();
    server.await.unwrap();
    assert!(summary.graceful);

    assert_eq!(
        *hints.lock().await,
        vec![
            Some("c2c".to_owned()),
            Some("group".to_owned()),
            Some("group".to_owned()),
            Some("group".to_owned()),
        ]
    );
}
