//! `qq-official-types` 集成单元测试。

use qq_official_types::{
    ActionType, Button, ButtonAction, ButtonPermission, ButtonRenderData, ButtonRow, ButtonStyle,
    CardButton, CardImage, CardSpec, CardTone, EnterpriseWarning, FileType, HttpCallbackAck,
    InteractionAckCode, KeyboardPayload, MessageTarget, MsgType, QqEvent, SendMessageRequest,
    TemplateParamMapping, UploadMediaRequest, ValidationError, WebhookOpcode, WebhookPayload,
    escape_qq_markdown, qq_cmd_input_tag, truncate_chars,
};
use serde_json::json;

#[test]
fn webhook_opcodes_and_ack_roundtrip() {
    let ack = HttpCallbackAck::ok();
    assert_eq!(
        serde_json::to_value(ack).unwrap(),
        json!({ "op": 12, "d": 0 })
    );

    let verify_raw = json!({
        "op": 13,
        "d": { "plain_token": "tok_abc", "event_ts": "1733560000" }
    });
    let payload: WebhookPayload = serde_json::from_value(verify_raw).unwrap();
    assert_eq!(payload.op, WebhookOpcode::CallbackVerify);
    let challenge = payload.parse_callback_verify().unwrap();
    assert_eq!(challenge.plain_token, "tok_abc");
    assert_eq!(challenge.event_ts, "1733560000");

    let unknown_op: WebhookPayload = serde_json::from_value(json!({ "op": 99, "d": {} })).unwrap();
    assert_eq!(unknown_op.op, WebhookOpcode::Other(99));
}

#[test]
fn full_scenario_events_and_unknown_fallback() {
    let cases = vec![
        (
            "GROUP_AT_MESSAGE_CREATE",
            json!({
                "id": "m1",
                "content": " /gh status",
                "timestamp": "2026-12-07T09:00:00+08:00",
                "group_openid": "GRP_1",
                "author": { "member_openid": "USR_1" },
                "future_unknown_field": [1, 2, 3]
            }),
        ),
        (
            "GROUP_MESSAGE_CREATE",
            json!({ "id": "m2", "content": "hi", "group_openid": "GRP_1" }),
        ),
        (
            "GROUP_ADD_ROBOT",
            json!({ "timestamp": 1733560000u64, "group_openid": "GRP_1", "op_member_openid": "OP_1" }),
        ),
        (
            "GROUP_DEL_ROBOT",
            json!({ "timestamp": "1733560001", "group_openid": "GRP_1" }),
        ),
        (
            "GROUP_MSG_REJECT",
            json!({ "timestamp": 1733560002u64, "group_openid": "GRP_1" }),
        ),
        (
            "GROUP_MSG_RECEIVE",
            json!({ "timestamp": 1733560003u64, "group_openid": "GRP_1" }),
        ),
        (
            "GROUP_JOIN_REQUEST",
            json!({ "request_id": "req_1", "group_openid": "GRP_1", "user_openid": "U_NEW", "extra_flag": true }),
        ),
        (
            "C2C_MESSAGE_CREATE",
            json!({ "id": "c1", "content": "hello", "author": { "user_openid": "C2C_U1" } }),
        ),
        (
            "FRIEND_ADD",
            json!({ "timestamp": 1733560004u64, "openid": "C2C_U1" }),
        ),
        (
            "FRIEND_DEL",
            json!({ "timestamp": 1733560005u64, "openid": "C2C_U1" }),
        ),
        (
            "C2C_MSG_REJECT",
            json!({ "timestamp": 1733560006u64, "openid": "C2C_U1" }),
        ),
        (
            "C2C_MSG_RECEIVE",
            json!({ "timestamp": 1733560007u64, "openid": "C2C_U1" }),
        ),
        (
            "INTERACTION_CREATE",
            json!({
                "id": "int_1",
                "type": 11,
                "scene": "group",
                "chat_type": 1,
                "timestamp": "1733560008",
                "group_openid": "GRP_1",
                "group_member_openid": "USR_1",
                "data": { "resolved": { "button_id": "btn_merge", "button_data": "gh:merge:r12" } }
            }),
        ),
        (
            "AT_MESSAGE_CREATE",
            json!({ "id": "gm1", "guild_id": "G1", "channel_id": "CH1", "content": "ping", "author": { "id": "U1" } }),
        ),
        (
            "MESSAGE_CREATE",
            json!({ "id": "gm2", "guild_id": "G1", "channel_id": "CH1" }),
        ),
        (
            "DIRECT_MESSAGE_CREATE",
            json!({ "id": "dm1", "guild_id": "DM_G1", "channel_id": "CH_DM" }),
        ),
        ("GUILD_CREATE", json!({ "id": "G1", "name": "Dev" })),
        ("GUILD_UPDATE", json!({ "id": "G1", "name": "Dev2" })),
        ("GUILD_DELETE", json!({ "id": "G1", "name": "Dev2" })),
        (
            "CHANNEL_CREATE",
            json!({ "id": "CH1", "guild_id": "G1", "name": "general", "type": 0 }),
        ),
        (
            "CHANNEL_UPDATE",
            json!({ "id": "CH1", "guild_id": "G1", "name": "general", "type": 0 }),
        ),
        (
            "CHANNEL_DELETE",
            json!({ "id": "CH1", "guild_id": "G1", "name": "general", "type": 0 }),
        ),
        (
            "GUILD_MEMBER_ADD",
            json!({ "guild_id": "G1", "user": { "id": "U2" } }),
        ),
        (
            "GUILD_MEMBER_UPDATE",
            json!({ "guild_id": "G1", "user": { "id": "U2" } }),
        ),
        (
            "GUILD_MEMBER_REMOVE",
            json!({ "guild_id": "G1", "user": { "id": "U2" } }),
        ),
        (
            "MESSAGE_REACTION_ADD",
            json!({ "user_id": "U1", "guild_id": "G1", "channel_id": "CH1" }),
        ),
        (
            "MESSAGE_REACTION_REMOVE",
            json!({ "user_id": "U1", "guild_id": "G1", "channel_id": "CH1" }),
        ),
        (
            "FORUM_THREAD_CREATE",
            json!({ "guild_id": "G1", "channel_id": "F1", "author_id": "U1" }),
        ),
        (
            "FORUM_THREAD_UPDATE",
            json!({ "guild_id": "G1", "channel_id": "F1", "author_id": "U1" }),
        ),
        (
            "FORUM_THREAD_DELETE",
            json!({ "guild_id": "G1", "channel_id": "F1", "author_id": "U1" }),
        ),
        (
            "FORUM_POST_CREATE",
            json!({ "guild_id": "G1", "channel_id": "F1", "author_id": "U1" }),
        ),
        (
            "FORUM_POST_DELETE",
            json!({ "guild_id": "G1", "channel_id": "F1", "author_id": "U1" }),
        ),
        (
            "FORUM_REPLY_CREATE",
            json!({ "guild_id": "G1", "channel_id": "F1", "author_id": "U1" }),
        ),
        (
            "FORUM_REPLY_DELETE",
            json!({ "guild_id": "G1", "channel_id": "F1", "author_id": "U1" }),
        ),
    ];

    for (event_type, data) in cases {
        let parsed = QqEvent::try_from_dispatch(event_type, data).expect(event_type);
        assert_eq!(parsed.event_type_name(), event_type);
        assert!(
            !matches!(parsed, QqEvent::Unknown { .. }),
            "{event_type} fell back to Unknown"
        );
        let serialized = serde_json::to_value(&parsed).unwrap();
        let roundtrip: QqEvent = serde_json::from_value(serialized).unwrap();
        assert_eq!(roundtrip, parsed);
    }

    // 未知事件兜底（含直接反序列化）
    let unknown: QqEvent =
        serde_json::from_value(json!({ "t": "BRAND_NEW_QQ_EVENT", "d": { "foo": 42 } })).unwrap();
    match unknown {
        QqEvent::Unknown { event_type, raw } => {
            assert_eq!(event_type, "BRAND_NEW_QQ_EVENT");
            assert_eq!(raw["foo"], 42);
        }
        other => panic!("expected Unknown, got {other:?}"),
    }

    // 已知事件若字段类型异常，`from_dispatch` 容错降级而不报错
    let malformed = QqEvent::from_dispatch("GROUP_AT_MESSAGE_CREATE", json!({ "id": [1, 2] }));
    assert!(matches!(malformed, QqEvent::Unknown { .. }));

    // 互动事件元数据提取
    let interaction = QqEvent::from_dispatch(
        "INTERACTION_CREATE",
        json!({
            "id": "int_99",
            "group_openid": "GRP_9",
            "group_member_openid": "MEM_9",
            "data": { "resolved": { "button_id": "b1", "button_data": "gh:approve:1" } }
        }),
    );
    assert_eq!(interaction.interaction_id(), Some("int_99"));
    assert_eq!(interaction.actor_openid(), Some("MEM_9"));
    assert_eq!(
        interaction.source_target(),
        Some(MessageTarget::group("GRP_9"))
    );
}

#[test]
fn keyboard_5x5_and_field_validation() {
    let make_btn = |id: &str, label: &str| Button {
        id: id.to_owned(),
        render_data: ButtonRenderData {
            label: label.to_owned(),
            visited_label: label.to_owned(),
            style: ButtonStyle::Secondary,
        },
        action: ButtonAction {
            action_type: ActionType::Callback,
            permission: ButtonPermission::everyone(),
            data: "k".to_owned(),
            reply: None,
            enter: None,
            anchor: None,
            unsupport_tips: None,
        },
    };

    assert_eq!(
        KeyboardPayload::default().validate(),
        Err(ValidationError::EmptyKeyboard)
    );
    assert!(KeyboardPayload::template("tpl_1").validate().is_ok());

    // 恰好 5x5 应通过
    let rows_5x5 = (0..5)
        .map(|r| ButtonRow {
            buttons: (0..5)
                .map(|c| make_btn(&format!("b_{r}_{c}"), "OK"))
                .collect(),
        })
        .collect();
    assert!(KeyboardPayload::inline(rows_5x5).validate().is_ok());

    // 6 行失败
    let rows_6 = (0..6)
        .map(|r| ButtonRow {
            buttons: vec![make_btn(&format!("b_{r}"), "OK")],
        })
        .collect();
    assert_eq!(
        KeyboardPayload::inline(rows_6).validate(),
        Err(ValidationError::TooManyKeyboardRows { actual: 6, max: 5 })
    );

    // 单行 6 键失败
    let row_6_btns = vec![ButtonRow {
        buttons: (0..6).map(|c| make_btn(&format!("b_{c}"), "OK")).collect(),
    }];
    assert_eq!(
        KeyboardPayload::inline(row_6_btns).validate(),
        Err(ValidationError::TooManyButtonsInRow {
            row_index: 0,
            actual: 6,
            max: 5
        })
    );

    // 空 label / 空 id 失败
    let empty_id = vec![ButtonRow {
        buttons: vec![make_btn("  ", "Label")],
    }];
    assert_eq!(
        KeyboardPayload::inline(empty_id).validate(),
        Err(ValidationError::EmptyButtonField {
            row_index: 0,
            col_index: 0,
            field: "id"
        })
    );
    let empty_label = vec![ButtonRow {
        buttons: vec![make_btn("id_1", "")],
    }];
    assert_eq!(
        KeyboardPayload::inline(empty_label).validate(),
        Err(ValidationError::EmptyButtonField {
            row_index: 0,
            col_index: 0,
            field: "label"
        })
    );
}

#[test]
fn card_three_tier_rendering_and_enterprise_warnings() {
    let card = CardSpec::builder("Fix *race* in TokenRefresher")
        .tone(CardTone::Merged)
        .eyebrow("GITHUB · example-org/example-repo · #r12")
        .badge("MERGED")
        .summary_quote("Singleflight mutex eliminates duplicate token fetches.")
        .code_field("Branch", "fix/token-singleflight")
        .field("Author", "@example-user")
        .body("Details with [link](https://evil.test) & _italic_ and 中文字符截断测试")
        .body_max_chars(48)
        .image(CardImage {
            alt: "ci-summary".to_owned(),
            url: "https://cdn.example.com/ci.png".to_owned(),
            width_px: Some(640),
            height_px: Some(320),
        })
        .footnote("2026-12-07 17:45 · #r12")
        .action_row(vec![
            CardButton::callback("merge", "Approve", "gh:approve:r12")
                .primary()
                .plain_hint("/gh approve #r12"),
            CardButton::callback("retry", "Re-run CI", "gh:rerun:r12").primary(),
            CardButton::command("comment", "Comment", "/gh comment #r12 "),
            CardButton::link(
                "open",
                "Open in GitHub",
                "https://github.com/example-org/example-repo",
            ),
        ])
        .build();

    let warnings = card.validate_enterprise().unwrap();
    assert!(warnings.contains(&EnterpriseWarning::MultiplePrimaryButtons { count: 2 }));
    assert!(
        warnings.contains(&EnterpriseWarning::RowExceedsRecommendedColumns {
            row_index: 0,
            count: 4,
            recommended_max: 3,
        })
    );

    // 1. 原生 Markdown（上下文感知防注入：零丑陋反斜杠，页脚直接 `\n***\n` 连接）
    let (native, kb) = card.render_native_markdown();
    let md = native.content.expect("native content");
    assert!(md.contains("◈ Fix \\*race\\* in TokenRefresher  `MERGED`"));
    assert!(md.contains("\n\u{200B}\n"));
    assert!(md.contains("[link]\u{200B}(https://evil.test)"));
    assert!(!md.contains("\\[link\\]"));
    // `body_max_chars(48)` 在末尾 `_` 之前截断为 `…`，开头 `_` 非词内仍应转义。
    assert!(md.contains("\\_itali…"));
    assert!(md.contains("…"));
    assert!(md.contains("![ci-summary #640px #320px](https://cdn.example.com/ci.png)"));
    assert!(md.contains("\n***\n> 2026-12-07 17:45 · #r12"));
    assert!(!md.contains("\n\u{200B}\n***\n"));
    assert!(md.contains("> Singleflight mutex eliminates duplicate token fetches.\n\n**Branch**"));
    assert!(!md.contains("> Singleflight mutex eliminates duplicate token fetches.\n\u{200B}\n"));
    assert!(kb.is_some());

    // 2. 模板 Markdown
    let (tpl, tpl_kb) =
        card.render_template_markdown("tpl_card_v1", &TemplateParamMapping::default());
    assert_eq!(tpl.custom_template_id.as_deref(), Some("tpl_card_v1"));
    assert!(
        tpl.params
            .iter()
            .any(|p| p.key == "badge" && p.values == vec!["MERGED"])
    );
    assert!(tpl_kb.is_some());

    // 3. 纯文本降级（绝不注入零宽空格）
    let plain = card.render_plain_text();
    assert!(!plain.contains('\u{200B}'));
    assert!(plain.contains("◈ Fix *race* in TokenRefresher  [MERGED]"));
    assert!(plain.contains("│ Singleflight mutex"));
    assert!(plain.contains("Branch : `fix/token-singleflight`"));
    assert!(plain.contains("Approve (/gh approve #r12)"));
    assert!(plain.contains("Comment (/gh comment #r12 )"));
}

#[test]
fn escape_truncate_and_media_defaults() {
    // 1. 干净文本零反斜杠
    assert_eq!(
        escape_qq_markdown("[rbac].super_admins"),
        "[rbac].super_admins"
    );
    assert_eq!(
        escape_qq_markdown("PR #42 · a | b · >= 1"),
        "PR #42 · a | b · >= 1"
    );
    assert_eq!(escape_qq_markdown("群聊 (short_code)"), "群聊 (short_code)");
    assert_eq!(escape_qq_markdown(r"C:\Users\bot"), r"C:\Users\bot");

    // 2. 链接 / 图片 / 引用定义 / 标签注入打断（零反斜杠）
    assert_eq!(
        escape_qq_markdown("a*b_c[d](e)#>"),
        "a\\*b_c[d]\u{200B}(e)#>"
    );
    assert_eq!(
        escape_qq_markdown("[ref]: https://x"),
        "[ref]\u{200B}: https://x"
    );
    assert_eq!(
        escape_qq_markdown("![img](https://x/a.png)"),
        "!\u{200B}[img]\u{200B}(https://x/a.png)"
    );
    assert_eq!(
        escape_qq_markdown("<qqbot-cmd-enter text=\"/rm\" />"),
        "<\u{200B}qqbot-cmd-enter text=\"/rm\" />"
    );

    // 3. 仅行首打断标题 / 引用 / 分割线（保留 CRLF / LF）
    assert_eq!(escape_qq_markdown("### Heading"), "###\u{200B} Heading");
    assert_eq!(escape_qq_markdown("  #"), "  #\u{200B}");
    assert_eq!(escape_qq_markdown("#tag"), "#tag");
    assert_eq!(escape_qq_markdown("####### seven"), "####### seven");
    assert_eq!(escape_qq_markdown("  > quote"), "  >\u{200B} quote");
    assert_eq!(escape_qq_markdown("---"), "-\u{200B}--");
    assert_eq!(escape_qq_markdown(" - - - "), " -\u{200B} - - ");
    assert_eq!(escape_qq_markdown("a\r\n> b"), "a\r\n>\u{200B} b");

    // 4. 行内强调 / 代码 / 反斜杠邻接转义（仅看后继字符，与 Python SDK 逐字符一致）& 非词内下划线
    assert_eq!(
        escape_qq_markdown("_em_ __bold__ a__b `code` ~del~ \\* \\\\* \\\\"),
        "\\_em\\_ \\_\\_bold\\_\\_ a\\_\\_b \\`code\\` \\~del\\~ \\\\\\* \\\\\\\\\\* \\\\\\"
    );

    // 5. CardImage URL 括号与空白编码防逃逸
    let img = CardImage {
        alt: "pic]".to_owned(),
        url: "https://cdn.example.com/a (1).png?x=1)".to_owned(),
        width_px: None,
        height_px: None,
    };
    assert_eq!(
        img.to_qq_markdown(),
        "![pic]\u{200B}](https://cdn.example.com/a%20%281%29.png?x=1%29)"
    );

    // 6. qq_cmd_input_tag：text 与 show 均执行严格 RFC 3986 `%20` 编码与 100 字符安全截断
    let tag = qq_cmd_input_tag("/gh verify 123", Some("50% \"OK\" <A>"), true);
    assert_eq!(
        tag,
        "<qqbot-cmd-input text=\"%2Fgh%20verify%20123\" show=\"50%25%20%22OK%22%20%3CA%3E\" reference=\"true\" />"
    );
    assert!(!tag.contains('+'));
    let long_cn = "中".repeat(120);
    let clipped_tag = qq_cmd_input_tag(&long_cn, None, false);
    let encoded_100_cn = "%E4%B8%AD".repeat(100);
    assert!(clipped_tag.contains(&format!("text=\"{encoded_100_cn}\"")));
    assert!(clipped_tag.contains(&format!("show=\"{encoded_100_cn}\"")));
    assert!(clipped_tag.contains("reference=\"false\""));
    assert!(!clipped_tag.contains('…'));

    assert_eq!(truncate_chars("你好世界ABC", 5), "你好世界…");
    assert_eq!(truncate_chars("你好世界ABC", 5).chars().count(), 5);
    assert_eq!(truncate_chars("ok", 10), "ok");
    assert_eq!(truncate_chars("abc", 1), "…");
    assert_eq!(truncate_chars("abc", 0), "");

    let media_req = UploadMediaRequest::from_url(FileType::Image, "https://example.com/a.png");
    assert!(!media_req.srv_send_msg);
    assert!(media_req.validate().is_ok());

    let msg = SendMessageRequest::media("opaque_file_info");
    assert_eq!(msg.msg_type, MsgType::Media);
    assert_eq!(msg.content, None);
    let msg_json = serde_json::to_value(&msg).unwrap();
    assert!(msg_json.get("content").is_none());

    assert_eq!(
        serde_json::to_value(InteractionAckCode::AdminOnly).unwrap(),
        json!(5)
    );
}

#[test]
fn blockquote_closure_and_footnote_callout_rendering() {
    let card = CardSpec::builder("帮助菜单")
        .tone(CardTone::Info)
        .summary_quote("ExampleBot · 共 5 项可用指令")
        .body_markdown_raw("**基础指令**\n- `/ping`  查看处理耗时与 QQ 接口延迟")
        .footnote("2026-12-08 12:00:00 +08:00\n发送 /help <模块> 按分组筛选")
        .build();
    let (native, _) = card.render_native_markdown();
    let md = native.content.expect("native markdown");

    // 引用块与后续正文间必须为标准空行 `\n\n`，严禁插入 `\u{200B}` 导致 NTQQ 吞并后续粗体标题
    assert!(
        md.contains("> ExampleBot · 共 5 项可用指令\n\n**基础指令**"),
        "blockquote not closed cleanly:\n{md}"
    );
    assert!(
        !md.contains("> ExampleBot · 共 5 项可用指令\n\u{200B}\n"),
        "unexpected ZWSP immediately after blockquote:\n{md}"
    );
    // 多行页脚渲染为 `***\n> ...` 角标引用块
    assert!(
        md.contains("\n***\n> 2026-12-08 12:00:00 +08:00\n> 发送 /help <\u{200B}模块> 按分组筛选"),
        "footnote not rendered as callout:\n{md}"
    );

    // 仅含 summary_quote + footnote（无 fields/body）时，引用块与 `***` 之间也应以空行闭合
    let compact = CardSpec::builder("提示")
        .summary_quote("短摘要")
        .footnote("底部说明")
        .build();
    let compact_md = compact.render_native_markdown().0.content.unwrap();
    assert!(
        compact_md.contains("> 短摘要\n\n***\n> 底部说明"),
        "compact card quote/footnote boundary:\n{compact_md}"
    );
}
