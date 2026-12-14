//! `/gh`（别名 `/github`）纯函数指令解析器与参数校验。

use bot_rpc_schema::MergeMethod;
use thiserror::Error;

use crate::store::{DeliveryMode, SubscriptionSource};

/// 指向 GitHub Issue / PR / Review Comment 的目标引用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRef {
    /// 短 ID（如 `#r12` 或 `r12`）。
    ShortId(i64),
    /// 完整仓库与编号（如 `example-org/example-repo#12`）。
    RepoNumber {
        owner: String,
        repo: String,
        number: u64,
    },
}

/// `/gh verify-repo` 子动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyRepoAction {
    List,
    Add { repo: String },
    Remove { repo: String },
}

/// `/gh` 子命令集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhCommand {
    Bind,
    Confirm {
        code: String,
    },
    Status,
    Unbind,
    Verify,
    VerifyConfirm {
        code: String,
    },
    Check {
        openid: Option<String>,
    },
    VerifyRepo {
        action: VerifyRepoAction,
    },
    Watch {
        repo: String,
        mode: Option<DeliveryMode>,
        source: SubscriptionSource,
        events: Vec<String>,
    },
    Unwatch {
        repo: String,
    },
    List,
    Pr {
        target: TargetRef,
    },
    Issue {
        target: TargetRef,
    },
    Reply {
        target: TargetRef,
        body: String,
    },
    Label {
        target: TargetRef,
        add: Vec<String>,
        remove: Vec<String>,
    },
    Approve {
        target: TargetRef,
        body: Option<String>,
    },
    Merge {
        target: TargetRef,
        method: Option<MergeMethod>,
    },
    Close {
        target: TargetRef,
    },
    Inbox {
        limit: Option<u32>,
    },
    Help,
}

/// 指令解析错误（直接展示给用户的中文友好提示）。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct CommandParseError(pub String);

/// 解析剥离 `/gh` 前缀后的参数文本（无图片附件）。
pub fn parse_gh_args(raw: &str) -> Result<GhCommand, CommandParseError> {
    parse_gh_args_with_attachments(raw, false)
}

/// 解析剥离 `/gh` 前缀后的参数文本；当消息附带图片时允许 `/gh r <目标>` 省略文字仅发图片回复。
pub fn parse_gh_args_with_attachments(
    raw: &str,
    has_image_attachments: bool,
) -> Result<GhCommand, CommandParseError> {
    let cleaned = strip_qq_attachment_tags(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return Ok(GhCommand::Help);
    }

    let (sub, rest) = split_first_token(trimmed);
    match sub.to_ascii_lowercase().as_str() {
        "help" | "-h" | "--help" => Ok(GhCommand::Help),
        "bind" | "login" => Ok(GhCommand::Bind),
        "status" | "whoami" => Ok(GhCommand::Status),
        "unbind" | "logout" => Ok(GhCommand::Unbind),
        "verify" => Ok(GhCommand::Verify),
        "verify-confirm" | "vconfirm" => {
            let code = rest.trim();
            if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
                return Err(CommandParseError(
                    "用法: /gh verify-confirm <6位数字短码>".to_owned(),
                ));
            }
            Ok(GhCommand::VerifyConfirm {
                code: code.to_owned(),
            })
        }
        "check" => {
            let arg = rest.trim();
            if arg.is_empty() {
                Ok(GhCommand::Check { openid: None })
            } else if arg.len() > 128 || arg.chars().any(|c| c.is_whitespace() || c.is_control()) {
                Err(CommandParseError("用法: /gh check [openid]".to_owned()))
            } else {
                Ok(GhCommand::Check {
                    openid: Some(arg.to_owned()),
                })
            }
        }
        "verify-repo" | "verify-repos" | "vrepo" => parse_verify_repo(rest),
        "confirm" => {
            let code = rest.trim();
            if code.is_empty()
                || code.len() > 32
                || !code.chars().all(|c| c.is_ascii_alphanumeric())
            {
                return Err(CommandParseError("用法: /gh confirm <6位短码>".to_owned()));
            }
            Ok(GhCommand::Confirm {
                code: code.to_owned(),
            })
        }
        "watch" => parse_watch(rest),
        "unwatch" => {
            let repo = validate_repo_name(rest.trim())?;
            Ok(GhCommand::Unwatch { repo })
        }
        "list" | "ls" => Ok(GhCommand::List),
        "pr" => {
            let target = parse_target_ref(rest.trim())?;
            Ok(GhCommand::Pr { target })
        }
        "issue" => {
            let target = parse_target_ref(rest.trim())?;
            Ok(GhCommand::Issue { target })
        }
        "r" | "reply" => {
            let (target_tok, body) = split_first_token(rest.trim());
            let target = parse_target_ref(target_tok)?;
            let body = body.trim();
            if body.is_empty() && !has_image_attachments {
                return Err(CommandParseError(
                    "回复内容不能为空（支持文字、图文或仅发图片），用法: /gh r <#rID | owner/repo#num> [内容]"
                        .to_owned(),
                ));
            }
            Ok(GhCommand::Reply {
                target,
                body: body.to_owned(),
            })
        }
        "label" | "labels" => parse_label(rest),
        "approve" => {
            let (target_tok, body) = split_first_token(rest.trim());
            let target = parse_target_ref(target_tok)?;
            let body = body.trim();
            Ok(GhCommand::Approve {
                target,
                body: if body.is_empty() {
                    None
                } else {
                    Some(body.to_owned())
                },
            })
        }
        "merge" => {
            let (target_tok, method_tok) = split_first_token(rest.trim());
            let target = parse_target_ref(target_tok)?;
            let m = method_tok.trim();
            let method = if m.is_empty() {
                None
            } else {
                match m.to_ascii_lowercase().as_str() {
                    "merge" => Some(MergeMethod::Merge),
                    "squash" => Some(MergeMethod::Squash),
                    "rebase" => Some(MergeMethod::Rebase),
                    _ => {
                        return Err(CommandParseError(
                            "无效的合并方式，仅支持 merge | squash | rebase".to_owned(),
                        ));
                    }
                }
            };
            Ok(GhCommand::Merge { target, method })
        }
        "close" => {
            let target = parse_target_ref(rest.trim())?;
            Ok(GhCommand::Close { target })
        }
        "inbox" => {
            let arg = rest.trim();
            let limit = if arg.is_empty() {
                None
            } else {
                let n = arg
                    .parse::<u32>()
                    .map_err(|_| CommandParseError("用法: /gh inbox [1..20]".to_owned()))?;
                Some(n.clamp(1, 20))
            };
            Ok(GhCommand::Inbox { limit })
        }
        other => Err(CommandParseError(format!(
            "未知子命令「{other}」，点击下方按钮查看用法"
        ))),
    }
}

fn parse_verify_repo(rest: &str) -> Result<GhCommand, CommandParseError> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.is_empty() {
        return Ok(GhCommand::VerifyRepo {
            action: VerifyRepoAction::List,
        });
    }
    match tokens[0].to_ascii_lowercase().as_str() {
        "list" | "ls" if tokens.len() == 1 => Ok(GhCommand::VerifyRepo {
            action: VerifyRepoAction::List,
        }),
        "add" if tokens.len() == 2 => Ok(GhCommand::VerifyRepo {
            action: VerifyRepoAction::Add {
                repo: validate_repo_name(tokens[1])?,
            },
        }),
        "remove" | "rm" | "del" if tokens.len() == 2 => Ok(GhCommand::VerifyRepo {
            action: VerifyRepoAction::Remove {
                repo: validate_repo_name(tokens[1])?,
            },
        }),
        _ => Err(CommandParseError(
            "用法: /gh verify-repo list | add <owner/repo> | remove <owner/repo>".to_owned(),
        )),
    }
}

fn parse_watch(rest: &str) -> Result<GhCommand, CommandParseError> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.is_empty() {
        return Err(CommandParseError(
            "用法: /gh watch <owner/repo> [--mode realtime|digest] [--source app|poll|manual] [--events e1,e2] [--branches main,!wip/*]"
                .to_owned(),
        ));
    }
    let repo = validate_repo_name(tokens[0])?;
    let mut mode = None;
    let mut source = SubscriptionSource::AppWebhook;
    let mut events = Vec::new();
    let mut i = 1usize;

    while i < tokens.len() {
        match tokens[i] {
            "--mode" | "-m" => {
                let val = tokens.get(i + 1).ok_or_else(|| {
                    CommandParseError("--mode 缺少参数 (realtime|digest)".to_owned())
                })?;
                mode = Some(DeliveryMode::parse(val).ok_or_else(|| {
                    CommandParseError(format!("无效 --mode「{val}」，仅支持 realtime|digest"))
                })?);
                i += 2;
            }
            "--source" | "-s" => {
                let val = tokens.get(i + 1).ok_or_else(|| {
                    CommandParseError("--source 缺少参数 (app|poll|manual)".to_owned())
                })?;
                source = SubscriptionSource::parse(val).ok_or_else(|| {
                    CommandParseError(format!("无效 --source「{val}」，仅支持 app|poll|manual"))
                })?;
                i += 2;
            }
            "--events" | "-e" => {
                let val = tokens
                    .get(i + 1)
                    .ok_or_else(|| CommandParseError("--events 缺少事件列表".to_owned()))?;
                for ev in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !ev
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '*')
                    {
                        return Err(CommandParseError(format!("非法事件名「{ev}」")));
                    }
                    events.push(ev.to_ascii_lowercase());
                }
                i += 2;
            }
            "--branches" | "--branch" | "-b" => {
                let val = tokens
                    .get(i + 1)
                    .ok_or_else(|| CommandParseError("--branches 缺少分支列表，例如 main,!wip/*".to_owned()))?;
                for raw_pat in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let (neg, pat) = match raw_pat.strip_prefix('!') {
                        Some(p) => (true, p.trim()),
                        None => (false, raw_pat),
                    };
                    if pat.is_empty()
                        || pat.len() > 80
                        || !pat.chars().all(|c| {
                            c.is_ascii_alphanumeric()
                                || matches!(c, '.' | '_' | '-' | '/' | '*')
                        })
                    {
                        return Err(CommandParseError(format!("非法分支规则「{raw_pat}」")));
                    }
                    if neg {
                        events.push(format!("!branch:{pat}"));
                    } else {
                        events.push(format!("branch:{pat}"));
                    }
                }
                i += 2;
            }
            other => {
                return Err(CommandParseError(format!(
                    "无法识别的 watch 参数「{other}」"
                )));
            }
        }
    }

    Ok(GhCommand::Watch {
        repo,
        mode,
        source,
        events,
    })
}

fn parse_label(rest: &str) -> Result<GhCommand, CommandParseError> {
    let mut iter = rest.split_whitespace();
    let target_tok = iter
        .next()
        .ok_or_else(|| CommandParseError("用法: /gh label <#rID> +bug -wip".to_owned()))?;
    let target = parse_target_ref(target_tok)?;
    let mut add = Vec::new();
    let mut remove = Vec::new();
    for tok in iter {
        if let Some(name) = tok.strip_prefix('+').filter(|s| !s.is_empty()) {
            add.push(name.to_owned());
        } else if let Some(name) = tok.strip_prefix('-').filter(|s| !s.is_empty()) {
            remove.push(name.to_owned());
        } else {
            return Err(CommandParseError(format!(
                "标签「{tok}」必须以 +（添加）或 -（移除）开头"
            )));
        }
    }
    if add.is_empty() && remove.is_empty() {
        return Err(CommandParseError(
            "请至少指定一个 +label 或 -label".to_owned(),
        ));
    }
    Ok(GhCommand::Label {
        target,
        add,
        remove,
    })
}

/// 解析目标引用：`#r12` / `r12` / 裸数字 `12` 或 `owner/repo#12`。
pub fn parse_target_ref(raw: &str) -> Result<TargetRef, CommandParseError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(CommandParseError(
            "缺少目标引用，请提供 #rID、纯数字或 owner/repo#编号".to_owned(),
        ));
    }
    if let Some(digits) = s
        .strip_prefix("#r")
        .or_else(|| s.strip_prefix("#R"))
        .or_else(|| s.strip_prefix('r'))
        .or_else(|| s.strip_prefix('R'))
        .or(Some(s).filter(|v| v.bytes().all(|b| b.is_ascii_digit())))
    {
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            let id = digits
                .parse::<i64>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| CommandParseError(format!("无效短 ID「{s}」")))?;
            return Ok(TargetRef::ShortId(id));
        }
    }

    let Some((repo_part, num_part)) = s.split_once('#') else {
        return Err(CommandParseError(format!(
            "无法解析目标「{s}」，期望 #r12、12 或 owner/repo#12"
        )));
    };
    let normalized = validate_repo_name(repo_part)?;
    let number = num_part
        .parse::<u64>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| CommandParseError(format!("无效编号「{num_part}」")))?;
    let (owner, repo) = normalized
        .split_once('/')
        .expect("validated repo contains slash");
    Ok(TargetRef::RepoNumber {
        owner: owner.to_owned(),
        repo: repo.to_owned(),
        number,
    })
}

/// 校验并规范化 `owner/repo`（小写，禁止 `..` 与非法路径字符防 SSRF/路径穿越）。
pub fn validate_repo_name(raw: &str) -> Result<String, CommandParseError> {
    let s = raw.trim();
    let Some((owner, repo)) = s.split_once('/') else {
        return Err(CommandParseError(format!(
            "无效仓库名「{s}」，期望 owner/repo"
        )));
    };
    if repo.contains('/') || !is_valid_slug(owner) || !is_valid_slug(repo) {
        return Err(CommandParseError(format!(
            "无效仓库名「{s}」，仅允许字母、数字、._-"
        )));
    }
    Ok(format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    ))
}

fn is_valid_slug(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 100
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// 剥离 QQ 官方机器人协议在图文/表情消息中注入的 `<attachmentType=...>` 内联占位标签。
pub fn strip_qq_attachment_tags(input: &str) -> String {
    const PREFIX: &str = "<attachmentType=";
    let bytes = input.as_bytes();
    let prefix_len = PREFIX.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + prefix_len <= bytes.len()
            && bytes[i..i + prefix_len].eq_ignore_ascii_case(PREFIX.as_bytes())
        {
            let mut j = i + prefix_len;
            let mut in_quotes = false;
            let mut escaped = false;
            let mut found_end = None;

            while j < bytes.len() {
                let b = bytes[j];
                if in_quotes {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_quotes = false;
                    }
                } else if b == b'"' {
                    in_quotes = true;
                } else if b == b'>' {
                    found_end = Some(j);
                    break;
                }
                j += 1;
            }

            if let Some(end_idx) = found_end {
                let next = end_idx + 1;
                if out.ends_with(' ') && next < bytes.len() && bytes[next] == b' ' {
                    out.pop();
                }
                i = next;
                continue;
            }
        }

        let ch = input[i..].chars().next().expect("valid utf-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out.trim().to_owned()
}

fn split_first_token(input: &str) -> (&str, &str) {
    match input.find(char::is_whitespace) {
        Some(idx) => (&input[..idx], &input[idx..]),
        None => (input, ""),
    }
}

#[cfg(test)]
mod target_ref_tests {
    use super::*;

    #[test]
    fn accepts_bare_digits_as_short_id() {
        // 卡片上的「快捷回复」按钮填的就是裸短号（如 `/gh r 3`），必须能解析。
        assert_eq!(parse_target_ref("3").unwrap(), TargetRef::ShortId(3));
        assert_eq!(parse_target_ref("#r3").unwrap(), TargetRef::ShortId(3));
        assert_eq!(parse_target_ref("r3").unwrap(), TargetRef::ShortId(3));
    }

    #[test]
    fn still_accepts_repo_hash_number() {
        assert_eq!(
            parse_target_ref("example-user/exampleapp#12").unwrap(),
            TargetRef::RepoNumber {
                owner: "example-user".to_owned(),
                repo: "exampleapp".to_owned(),
                number: 12,
            }
        );
    }

    #[test]
    fn rejects_garbage_and_zero() {
        assert!(parse_target_ref("abc").is_err());
        assert!(parse_target_ref("0").is_err());
        assert!(parse_target_ref("").is_err());
    }

    #[test]
    fn strips_qq_attachment_placeholder_tags() {
        let raw = r#"<attachmentType="image/png",attachmentIndex=0,description="eyJ0ZXh0Ijoi8J+NmiJ9">"#;
        assert_eq!(strip_qq_attachment_tags(raw), "");

        let mixed = format!("看看这张图 {raw} 谢谢");
        assert_eq!(strip_qq_attachment_tags(&mixed), "看看这张图 谢谢");

        let code = "a < b && Vec<String> > 0";
        assert_eq!(strip_qq_attachment_tags(code), code);

        let cmd = parse_gh_args_with_attachments(&format!("r 8 {raw}"), true).unwrap();
        assert_eq!(
            cmd,
            GhCommand::Reply {
                target: TargetRef::ShortId(8),
                body: String::new(),
            }
        );
    }
}
