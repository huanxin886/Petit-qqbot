//! `bot-plugin-sdk` 回环 mock WebSocket 双向 RPC、富媒体上传与优雅停机测试。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use bot_plugin_sdk::{
    CommandRouteBuilder, PermissionLevel, PluginBuilder, PluginEnvConfig, PluginRuntime, SdkError,
};
use bot_rpc_schema::{
    Capability, CommandRoute, CommandSubroute, DispatchOutcome, EventDispatchParams,
    EventDispatchResult, EventEnvelope, GuardAction, GuardRegistration, HostShutdownParams,
    HostShutdownResult, KvGetResult, MediaRegisterFileResult, PluginHelloParams, PluginHelloResult,
    PluginRegisterParams, PluginRegisterResult, QqSendParams, QqSendResult, RpcFrame, RpcId,
    RpcRequest, RpcResponse, env_keys, methods,
};
use futures_util::{SinkExt, StreamExt};
use qq_official_types::{CardSpec, FileType, QqEvent, RenderMode};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

#[test]
fn env_config_loader_and_redaction() {
    let mut map = HashMap::new();
    map.insert(env_keys::BOT_PLUGIN_ID, "demo");
    map.insert(env_keys::BOT_RPC_WS_URL, "ws://127.0.0.1:18080/rpc");
    map.insert(env_keys::BOT_MEDIA_HTTP_URL, "http://127.0.0.1:18080/media");
    map.insert(env_keys::BOT_PLUGIN_TOKEN, "secret_tok_999");
    map.insert(env_keys::BOT_PLUGIN_DATA_DIR, "/tmp/data");
    map.insert(env_keys::BOT_PLUGIN_TMP_DIR, "/tmp/tmp");

    let cfg = PluginEnvConfig::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())).unwrap();
    assert_eq!(cfg.plugin_id, "demo");
    assert!(!format!("{cfg:?}").contains("secret_tok_999"));

    map.remove(env_keys::BOT_PLUGIN_TOKEN);
    let err = PluginEnvConfig::from_lookup(|k| map.get(k).map(|v| (*v).to_owned())).unwrap_err();
    assert!(matches!(
        err,
        SdkError::MissingEnv {
            name: "BOT_PLUGIN_TOKEN"
        }
    ));
}

#[test]
fn command_route_builder_supports_rbac_metadata_and_defaults() {
    let default_route: CommandRoute = CommandRouteBuilder::new("/hello").build();
    assert_eq!(default_route.name, "/hello");
    assert_eq!(default_route.priority, 100);
    assert!(!default_route.admin_only);
    assert_eq!(default_route.min_level, None);
    assert_eq!(default_route.effective_min_level(), PermissionLevel::User);
    assert_eq!(default_route.usage, None);
    assert_eq!(default_route.category, None);
    assert!(default_route.subcommands.is_empty());

    let default_json = serde_json::to_value(&default_route).unwrap();
    assert!(default_json.get("admin_only").is_none());
    assert!(default_json.get("min_level").is_none());
    assert!(default_json.get("usage").is_none());
    assert!(default_json.get("category").is_none());
    assert!(default_json.get("subcommands").is_none());

    let trusted_route = CommandRouteBuilder::new("/beta")
        .min_level(PermissionLevel::Trusted)
        .build();
    assert!(!trusted_route.admin_only);
    assert_eq!(trusted_route.min_level, Some(PermissionLevel::Trusted));
    assert_eq!(
        trusted_route.effective_min_level(),
        PermissionLevel::Trusted
    );

    let super_route = CommandRouteBuilder::new("/root")
        .min_level(PermissionLevel::SuperAdmin)
        .build();
    assert!(super_route.admin_only);
    assert_eq!(super_route.min_level, Some(PermissionLevel::SuperAdmin));

    let downgraded_route = CommandRouteBuilder::new("/open")
        .admin_only(true)
        .min_level(PermissionLevel::User)
        .build();
    assert!(!downgraded_route.admin_only);
    assert_eq!(
        downgraded_route.effective_min_level(),
        PermissionLevel::User
    );

    let rich = CommandRouteBuilder::new("/ops")
        .alias("/admin-ops")
        .description("运维指令")
        .priority(20)
        .min_level(PermissionLevel::Admin)
        .usage("<subcmd>")
        .category("系统运维与调试")
        .subcommands(vec![
            CommandSubroute::with_min_level("reload", "重载配置", PermissionLevel::Admin),
            CommandSubroute::with_min_level("info", "查看状态", PermissionLevel::User),
        ])
        .subcommand_with_level("audit", "查看审计", PermissionLevel::SuperAdmin)
        .build();
    assert!(rich.admin_only);
    assert_eq!(rich.min_level, Some(PermissionLevel::Admin));
    assert_eq!(rich.aliases, vec!["/admin-ops"]);
    assert_eq!(rich.usage.as_deref(), Some("<subcmd>"));
    assert_eq!(rich.category.as_deref(), Some("系统运维与调试"));
    assert_eq!(rich.subcommands.len(), 3);
    assert_eq!(
        rich.subcommands[2].effective_min_level(),
        PermissionLevel::SuperAdmin
    );
    assert!(rich.subcommands[2].admin_only);

    let roundtrip: CommandRoute =
        serde_json::from_value(serde_json::to_value(&rich).unwrap()).unwrap();
    assert_eq!(roundtrip, rich);
}

#[tokio::test]
async fn loopback_bidirectional_ws_rpc_media_upload_and_graceful_shutdown() {
    // 启动 mock HTTP 富媒体上传端点
    let media_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let media_addr = media_listener.local_addr().unwrap();
    let media_auth_seen = Arc::new(Mutex::new(None::<String>));
    let media_auth_bg = Arc::clone(&media_auth_seen);
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = media_listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            for line in req.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("authorization") {
                        *media_auth_bg.lock().await = Some(v.trim().to_owned());
                    }
                }
            }
            let body = serde_json::to_string(&MediaRegisterFileResult {
                media_id: "med_123".to_owned(),
                size_bytes: 4,
                sha256: "deadbeef".to_owned(),
                expires_at: None,
            })
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // 启动 mock Host WebSocket 服务器
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let recorded_sends = Arc::new(Mutex::new(Vec::<QqSendParams>::new()));
    let sends_bg = Arc::clone(&recorded_sends);
    let shutdown_acked = Arc::new(Mutex::new(false));
    let shutdown_acked_bg = Arc::clone(&shutdown_acked);

    let server_task = tokio::spawn(async move {
        let (stream, _) = ws_listener.accept().await.unwrap();
        let ws = accept_hdr_async(stream, |req: &Request, resp: Response| {
            assert_eq!(
                req.headers().get("authorization").unwrap(),
                "Bearer tok_loopback"
            );
            assert_eq!(req.headers().get("x-plugin-id").unwrap(), "echo");
            Ok(resp)
        })
        .await
        .unwrap();
        let (mut sink, mut source) = ws.split();

        // 1. 接收 plugin.hello
        let hello_text = match source.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected text hello, got {other:?}"),
        };
        let RpcFrame::Request(hello_req) = serde_json::from_str(&hello_text).unwrap() else {
            panic!("expected Request");
        };
        assert_eq!(hello_req.method, methods::PLUGIN_HELLO);
        let hp: PluginHelloParams = serde_json::from_value(hello_req.params).unwrap();
        assert_eq!(hp.plugin_id, "echo");
        assert_eq!(hp.token, "tok_loopback");
        let hello_resp = RpcFrame::Response(RpcResponse::ok(
            hello_req.id.unwrap(),
            serde_json::to_value(PluginHelloResult {
                host_version: "0.1.0-test".to_owned(),
                protocol_version: "1.0".to_owned(),
                granted_capabilities: vec![
                    Capability::QqSendPassive,
                    Capability::KvRw,
                    Capability::MediaUpload,
                ],
                heartbeat_interval_ms: 60_000,
                bot_ids: vec!["main".to_owned()],
            })
            .unwrap(),
        ));
        sink.send(Message::Text(serde_json::to_string(&hello_resp).unwrap()))
            .await
            .unwrap();

        // 2. 接收 plugin.register
        let reg_text = match source.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected text register, got {other:?}"),
        };
        let RpcFrame::Request(reg_req) = serde_json::from_str(&reg_text).unwrap() else {
            panic!("expected Request");
        };
        assert_eq!(reg_req.method, methods::PLUGIN_REGISTER);
        let rp: PluginRegisterParams = serde_json::from_value(reg_req.params).unwrap();
        assert_eq!(rp.commands.len(), 1);
        assert_eq!(rp.commands[0].usage.as_deref(), Some("[text]"));
        assert_eq!(rp.commands[0].category.as_deref(), Some("娱乐与工具"));
        assert!(!rp.commands[0].admin_only);
        assert_eq!(rp.guards.len(), 1);
        let reg_resp = RpcFrame::Response(RpcResponse::ok(
            reg_req.id.unwrap(),
            serde_json::to_value(PluginRegisterResult {
                registered: true,
                warnings: vec![],
            })
            .unwrap(),
        ));
        sink.send(Message::Text(serde_json::to_string(&reg_resp).unwrap()))
            .await
            .unwrap();

        // 3. 下发 event.dispatch，同时处理插件在回调中反向调用的 kv.get 与 qq.send
        let ev = QqEvent::from_dispatch(
            "GROUP_AT_MESSAGE_CREATE",
            json!({
                "id": "m_42",
                "content": "/ping world",
                "group_openid": "G_42",
                "author": { "member_openid": "U_42" }
            }),
        );
        let dispatch_req = RpcFrame::Request(RpcRequest::request(
            RpcId::Number(101),
            methods::EVENT_DISPATCH,
            serde_json::to_value(EventDispatchParams {
                route_kind: "command".to_owned(),
                route_key: Some("/ping".to_owned()),
                command_args: Some("world".to_owned()),
                envelope: EventEnvelope::from_event(
                    "main",
                    "10001",
                    true,
                    "ev_42",
                    "2026-12-07T09:50:00Z",
                    ev,
                ),
            })
            .unwrap(),
        ));
        sink.send(Message::Text(serde_json::to_string(&dispatch_req).unwrap()))
            .await
            .unwrap();

        loop {
            let msg = source.next().await.unwrap().unwrap();
            let Message::Text(text) = msg else { continue };
            match serde_json::from_str::<RpcFrame>(&text).unwrap() {
                RpcFrame::Request(req) if req.method == methods::KV_GET => {
                    let resp = RpcFrame::Response(RpcResponse::ok(
                        req.id.unwrap(),
                        serde_json::to_value(KvGetResult {
                            found: true,
                            value: Some(json!("ok-from-kv")),
                            expires_at: None,
                        })
                        .unwrap(),
                    ));
                    sink.send(Message::Text(serde_json::to_string(&resp).unwrap()))
                        .await
                        .unwrap();
                }
                RpcFrame::Request(req) if req.method == methods::QQ_SEND => {
                    let sp: QqSendParams = serde_json::from_value(req.params).unwrap();
                    sends_bg.lock().await.push(sp);
                    let resp = RpcFrame::Response(RpcResponse::ok(
                        req.id.unwrap(),
                        serde_json::to_value(QqSendResult {
                            message_id: Some("sent_1".to_owned()),
                            timestamp: Some("1733560100".to_owned()),
                            rendered_mode: RenderMode::NativeMarkdown,
                            queued_to_inbox: false,
                            inbox_item_id: None,
                        })
                        .unwrap(),
                    ));
                    sink.send(Message::Text(serde_json::to_string(&resp).unwrap()))
                        .await
                        .unwrap();
                }
                RpcFrame::Response(resp) if resp.id == RpcId::Number(101) => {
                    let dr: EventDispatchResult =
                        serde_json::from_value(resp.into_result().unwrap()).unwrap();
                    assert_eq!(dr.outcome, DispatchOutcome::Handled);
                    break;
                }
                other => panic!("unexpected frame during dispatch: {other:?}"),
            }
        }

        // 4. 下发 host.shutdown 并验证收到 { ack: true }
        let sd_req = RpcFrame::Request(RpcRequest::request(
            RpcId::from("sd-1"),
            methods::HOST_SHUTDOWN,
            serde_json::to_value(HostShutdownParams {
                reason: "upgrade".to_owned(),
                grace_period_ms: 2_000,
            })
            .unwrap(),
        ));
        sink.send(Message::Text(serde_json::to_string(&sd_req).unwrap()))
            .await
            .unwrap();

        while let Some(Ok(msg)) = source.next().await {
            if let Message::Text(text) = msg {
                if let RpcFrame::Response(resp) = serde_json::from_str::<RpcFrame>(&text).unwrap() {
                    if resp.id == RpcId::from("sd-1") {
                        let res: HostShutdownResult =
                            serde_json::from_value(resp.into_result().unwrap()).unwrap();
                        *shutdown_acked_bg.lock().await = res.ack;
                        break;
                    }
                }
            }
        }
    });

    let app = PluginBuilder::new()
        .plugin_version("0.1.0")
        .guard(
            GuardRegistration {
                id: "allow_all".to_owned(),
                event_types: vec![],
                priority: 10,
            },
            |_client, _params| async {
                Ok(bot_rpc_schema::EventGuardResult {
                    action: GuardAction::Allow,
                    reason: None,
                })
            },
        )
        .command(
            CommandRouteBuilder::new("/ping")
                .alias("/p")
                .description("Ping command")
                .priority(50)
                .usage("[text]")
                .category("娱乐与工具"),
            |client, params| async move {
                let kv = client.kv_get("greeting").await?;
                let media = client
                    .upload_media_bytes(FileType::Image, "a.png", "image/png", vec![1u8, 2, 3, 4])
                    .await?;
                let card = CardSpec::builder(format!(
                    "Pong {} ({})",
                    params.command_args.unwrap_or_default(),
                    kv.value.unwrap_or_default()
                ))
                .code_field("Media", media.media_id)
                .build();
                client.reply_card(&params.envelope, card).await?;
                Ok(DispatchOutcome::Handled)
            },
        )
        .build();

    let runtime = PluginRuntime::new(PluginEnvConfig {
        plugin_id: "echo".to_owned(),
        rpc_ws_url: format!("ws://{ws_addr}/internal/rpc"),
        media_http_url: format!("http://{media_addr}/internal/media"),
        plugin_token: "tok_loopback".to_owned(),
        data_dir: PathBuf::from("data"),
        tmp_dir: PathBuf::from("tmp"),
    });

    let summary = runtime.run(app).await.unwrap();
    server_task.await.unwrap();

    assert!(summary.graceful);
    assert_eq!(summary.reason.as_deref(), Some("upgrade"));
    assert!(*shutdown_acked.lock().await);
    assert_eq!(
        media_auth_seen.lock().await.as_deref(),
        Some("Bearer tok_loopback")
    );
    let sends = recorded_sends.lock().await;
    assert_eq!(sends.len(), 1);
    assert_eq!(sends[0].reply_to_msg_id.as_deref(), Some("m_42"));
    assert!(!sends[0].proactive);
}

#[tokio::test]
async fn shutdown_drain_delivers_inflight_rpc_responses_and_rejects_new_requests() {
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();

    let kv_seen_by_handler = Arc::new(Mutex::new(None::<String>));
    let kv_seen_bg = Arc::clone(&kv_seen_by_handler);
    let post_shutdown_err = Arc::new(Mutex::new(None::<i32>));
    let post_shutdown_err_bg = Arc::clone(&post_shutdown_err);
    let second_rpc_seen = Arc::new(Mutex::new(false));
    let second_rpc_bg = Arc::clone(&second_rpc_seen);

    let server_task = tokio::spawn(async move {
        let (stream, _) = ws_listener.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let (mut sink, mut source) = ws.split();

        // 1. 完成 hello + register 握手
        for step in 0..2 {
            let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                panic!()
            };
            let RpcFrame::Request(req) = serde_json::from_str(&t).unwrap() else {
                panic!()
            };
            let val = if step == 0 {
                serde_json::to_value(PluginHelloResult {
                    host_version: "0.1.0-test".to_owned(),
                    protocol_version: "1.0".to_owned(),
                    granted_capabilities: vec![Capability::KvRw, Capability::QqSendPassive],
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
            sink.send(Message::Text(serde_json::to_string(&resp).unwrap()))
                .await
                .unwrap();
        }

        let make_dispatch = |req_id: i64, ev_id: &str| {
            let ev = QqEvent::from_dispatch(
                "GROUP_AT_MESSAGE_CREATE",
                json!({
                    "id": ev_id,
                    "content": "/slow",
                    "group_openid": "G_1",
                    "author": { "member_openid": "U_1" }
                }),
            );
            RpcFrame::Request(RpcRequest::request(
                RpcId::Number(req_id),
                methods::EVENT_DISPATCH,
                serde_json::to_value(EventDispatchParams {
                    route_kind: "command".to_owned(),
                    route_key: Some("/slow".to_owned()),
                    command_args: Some(String::new()),
                    envelope: EventEnvelope::from_event(
                        "main",
                        "10001",
                        true,
                        ev_id,
                        "2026-12-07T11:30:00Z",
                        ev,
                    ),
                })
                .unwrap(),
            ))
        };

        // 2. 下发在途请求 201，并暂缓回复它的 kv.get
        sink.send(Message::Text(
            serde_json::to_string(&make_dispatch(201, "m_201")).unwrap(),
        ))
        .await
        .unwrap();
        let kv_req_id = loop {
            let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                continue;
            };
            if let RpcFrame::Request(req) = serde_json::from_str::<RpcFrame>(&t).unwrap() {
                assert_eq!(req.method, methods::KV_GET);
                break req.id.unwrap();
            }
        };

        // 3. 在 kv.get 尚未返回时下发 host.shutdown，确认先收到 { ack: true }
        let sd_req = RpcFrame::Request(RpcRequest::request(
            RpcId::from("sd-drain"),
            methods::HOST_SHUTDOWN,
            serde_json::to_value(HostShutdownParams {
                reason: "rolling_reload".to_owned(),
                grace_period_ms: 5_000,
            })
            .unwrap(),
        ));
        sink.send(Message::Text(serde_json::to_string(&sd_req).unwrap()))
            .await
            .unwrap();
        loop {
            let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                continue;
            };
            if let RpcFrame::Response(resp) = serde_json::from_str::<RpcFrame>(&t).unwrap() {
                assert_eq!(resp.id, RpcId::from("sd-drain"));
                let res: HostShutdownResult =
                    serde_json::from_value(resp.into_result().unwrap()).unwrap();
                assert!(res.ack);
                break;
            }
        }

        // 4. 排空期发送新入站请求 202，必须直接返回 -32000 shutting down
        sink.send(Message::Text(
            serde_json::to_string(&make_dispatch(202, "m_202")).unwrap(),
        ))
        .await
        .unwrap();
        loop {
            let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                continue;
            };
            if let RpcFrame::Response(resp) = serde_json::from_str::<RpcFrame>(&t).unwrap() {
                assert_eq!(resp.id, RpcId::Number(202));
                let err = resp.into_result().unwrap_err();
                *post_shutdown_err_bg.lock().await = Some(err.code);
                break;
            }
        }

        // 5. 此时再回传在途 kv.get 的响应，并响应 handler 在排空期新发起的 qq.send
        let kv_resp = RpcFrame::Response(RpcResponse::ok(
            kv_req_id,
            serde_json::to_value(KvGetResult {
                found: true,
                value: Some(json!("drain-ok")),
                expires_at: None,
            })
            .unwrap(),
        ));
        sink.send(Message::Text(serde_json::to_string(&kv_resp).unwrap()))
            .await
            .unwrap();

        loop {
            let Message::Text(t) = source.next().await.unwrap().unwrap() else {
                continue;
            };
            match serde_json::from_str::<RpcFrame>(&t).unwrap() {
                RpcFrame::Request(req) if req.method == methods::QQ_SEND => {
                    *second_rpc_bg.lock().await = true;
                    let resp = RpcFrame::Response(RpcResponse::ok(
                        req.id.unwrap(),
                        serde_json::to_value(QqSendResult {
                            message_id: Some("sent_drain".to_owned()),
                            timestamp: Some("1".to_owned()),
                            rendered_mode: RenderMode::PlainText,
                            queued_to_inbox: false,
                            inbox_item_id: None,
                        })
                        .unwrap(),
                    ));
                    sink.send(Message::Text(serde_json::to_string(&resp).unwrap()))
                        .await
                        .unwrap();
                }
                RpcFrame::Response(resp) if resp.id == RpcId::Number(201) => {
                    let dr: EventDispatchResult =
                        serde_json::from_value(resp.into_result().unwrap()).unwrap();
                    assert_eq!(dr.outcome, DispatchOutcome::Handled);
                    break;
                }
                other => panic!("unexpected frame while draining: {other:?}"),
            }
        }
    });

    let app = PluginBuilder::new()
        .command(
            CommandRouteBuilder::new("/slow")
                .description("slow command")
                .priority(50),
            move |client, params| {
                let kv_seen = Arc::clone(&kv_seen_bg);
                async move {
                    let kv = client.kv_get("inflight").await?;
                    let val = kv.value.and_then(|v| v.as_str().map(ToOwned::to_owned));
                    *kv_seen.lock().await = val.clone();
                    client
                        .reply_text(
                            &params.envelope,
                            format!("done:{}", val.unwrap_or_default()),
                        )
                        .await?;
                    Ok(DispatchOutcome::Handled)
                }
            },
        )
        .build();

    let runtime = PluginRuntime::new(PluginEnvConfig {
        plugin_id: "echo".to_owned(),
        rpc_ws_url: format!("ws://{ws_addr}/internal/rpc"),
        media_http_url: format!("http://{ws_addr}/internal/media"),
        plugin_token: "tok_drain".to_owned(),
        data_dir: PathBuf::from("data"),
        tmp_dir: PathBuf::from("tmp"),
    });

    let summary = runtime.run(app).await.unwrap();
    server_task.await.unwrap();

    assert!(summary.graceful);
    assert_eq!(summary.reason.as_deref(), Some("rolling_reload"));
    assert_eq!(*post_shutdown_err.lock().await, Some(-32000));
    assert_eq!(kv_seen_by_handler.lock().await.as_deref(), Some("drain-ok"));
    assert!(*second_rpc_seen.lock().await);
}
