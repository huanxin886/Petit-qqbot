/* /result 各结果态视图渲染器（纯 DOM API 构建，通过 trackInterval 移交定时器生命周期） */
(function () {
  "use strict";

  var Hx = window.HxWeb;
  if (!Hx) return;

  var REASON_LABELS = {
    active_developer: "活跃开发者",
    bound_repo_contributor: "仓库贡献者",
    both: "双轨通过",
    none: "暂未满足",
  };

  function makeStatusCircle(tone, iconType) {
    var cls = "status-circle tone-" + tone + (iconType === "x" ? " shake-micro" : "");
    var circle = Hx.el("div", { className: cls });
    var baseAttrs = {
      viewBox: "0 0 24 24",
      fill: "none",
      stroke: "currentColor",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
    };
    if (iconType === "check") {
      circle.appendChild(Hx.el("span", { className: "ripple-once", attrs: { "aria-hidden": "true" } }));
      circle.appendChild(
        Hx.svgEl(
          "svg",
          Object.assign({ "stroke-width": "2.2" }, baseAttrs),
          Hx.svgEl("path", { class: "draw-check", d: "M5 13l4 4L19 7" })
        )
      );
    } else if (iconType === "x") {
      circle.appendChild(
        Hx.svgEl(
          "svg",
          Object.assign({ "stroke-width": "2.2" }, baseAttrs),
          Hx.svgEl("path", { class: "draw-x-1", d: "M7 7l10 10" }),
          Hx.svgEl("path", { class: "draw-x-2", d: "M17 7L7 17" })
        )
      );
    } else {
      circle.appendChild(
        Hx.svgEl(
          "svg",
          Object.assign({ "stroke-width": "2" }, baseAttrs),
          Hx.svgEl("rect", { x: "5", y: "11", width: "14", height: "9", rx: "2.5" }),
          Hx.svgEl("path", { d: "M8 11V7a4 4 0 0 1 8 0v4" })
        )
      );
    }
    return circle;
  }

  function renderViewerPill(data, badgeTone, badgeText) {
    var login = data.github_login || "github-user";
    var uid = data.github_id ? "UID " + data.github_id : "GitHub";
    return Hx.el(
      "div",
      { className: "viewer-pill" },
      Hx.el(
        "div",
        { className: "viewer-left" },
        Hx.createAvatarNode(data.avatar_url, login, true),
        Hx.el(
          "div",
          { className: "id-text" },
          Hx.el("div", { className: "viewer-login", text: "@" + login }),
          Hx.el("div", { className: "viewer-sub mono", text: uid })
        )
      ),
      Hx.el(
        "span",
        { className: "reason-pill" },
        Hx.el("span", { className: "tone-dot", dataset: { tone: badgeTone } }),
        badgeText
      )
    );
  }

  function renderShortCodeBlock(opts, trackInterval) {
    var code = String(opts.shortCode || "").trim();
    var command = String(opts.command || "").trim() || code;
    var ttlTotal = Math.max(1, Number.isFinite(opts.expiresInSecs) ? Math.floor(opts.expiresInSecs) : 300);
    var maxAttempts = Number.isFinite(opts.maxAttempts) ? opts.maxAttempts : null;

    var chars = code.split("");
    while (chars.length < 6 && chars.length > 0) chars.push("·");
    var grid = Hx.el("div", { className: "code-grid" });
    if (chars.length > 0 && chars.length !== 6) {
      grid.style.gridTemplateColumns = "repeat(" + Math.min(chars.length, 8) + ", minmax(0, 1fr))";
    }
    for (var i = 0; i < chars.length; i++) {
      grid.appendChild(Hx.el("span", { className: "code-digit", text: chars[i] }));
    }

    var ttlText = Hx.el("span", { className: "mono nowrap" });
    var ttlHint = Hx.el("span", {
      text: maxAttempts ? "最多可尝试 " + maxAttempts + " 次 · 点击短码复制" : "点击短码即可复制",
    });
    var barFill = Hx.el("div", { className: "ttl-bar-fill" });
    var panel = Hx.el(
      "div",
      {
        className: "code-panel",
        attrs: { role: "button", tabindex: "0", "aria-label": "点击复制 6 位确认短码" },
      },
      grid,
      Hx.el("div", { className: "ttl-meta" }, ttlHint, ttlText),
      Hx.el("div", { className: "ttl-bar" }, barFill)
    );

    var copyCmdLabel = Hx.el("span", { text: "复制完整 QQ 指令" });
    var copyCmdBtn = Hx.el("button", { type: "button", className: "btn btn-primary" }, Hx.createCopyIconSpan(), copyCmdLabel);
    var copyCodeLabel = Hx.el("span", { text: "仅复制短码" });
    var copyCodeBtn = Hx.el("button", { type: "button", className: "btn btn-glass" }, Hx.createCopyIconSpan(), copyCodeLabel);
    var expiredNote = Hx.el("p", {
      className: "hint-note danger hidden",
      text: "短码已过期，请返回 QQ 重新发起指令获取新短码。",
    });

    var expired = false;
    var copyCodeAction = function () {
      if (expired) return;
      Hx.copyText(code).then(function (ok) {
        if (ok) Hx.flashCopied(copyCodeBtn, copyCodeLabel, "短码已复制", "仅复制短码");
      });
    };
    panel.addEventListener("click", copyCodeAction);
    panel.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        copyCodeAction();
      }
    });
    copyCodeBtn.addEventListener("click", copyCodeAction);
    copyCmdBtn.addEventListener("click", function () {
      if (expired) return;
      Hx.copyText(command).then(function (ok) {
        if (ok) Hx.flashCopied(copyCmdBtn, copyCmdLabel, "已复制，去 QQ 粘贴发送", "复制完整 QQ 指令");
      });
    });

    var remaining = ttlTotal;
    var intervalId = null;
    var updateTtl = function () {
      var m = String(Math.floor(remaining / 60)).padStart(2, "0");
      var s = String(remaining % 60).padStart(2, "0");
      ttlText.textContent = remaining > 0 ? m + ":" + s : "已过期";
      barFill.style.transform = "scaleX(" + Math.max(0, remaining / ttlTotal) + ")";
      if (remaining <= 0) {
        expired = true;
        panel.classList.add("expired");
        copyCmdBtn.disabled = true;
        copyCodeBtn.disabled = true;
        expiredNote.classList.remove("hidden");
        if (intervalId) window.clearInterval(intervalId);
      }
    };
    updateTtl();
    intervalId = window.setInterval(function () {
      remaining = Math.max(0, remaining - 1);
      updateTtl();
    }, 1000);
    trackInterval(intervalId);

    var wrap = Hx.el("div", { className: "code-block-compact" });
    if (opts.label) wrap.appendChild(Hx.el("p", { className: "code-block-label", text: opts.label }));
    wrap.appendChild(panel);
    wrap.appendChild(Hx.el("div", { className: "cmd-preview", text: command, title: command }));
    wrap.appendChild(Hx.el("div", { className: "btn-stack" }, copyCmdBtn, copyCodeBtn));
    wrap.appendChild(expiredNote);
    return wrap;
  }

  function renderBindSuccess(pane, data, botName, trackInterval) {
    var login = data.github_login || "github-user";
    var uid = data.github_id ? "UID " + data.github_id : "GitHub";
    var scopes = Array.isArray(data.scopes) ? data.scopes : [];
    var boundTime = Hx.formatTime(data.bound_at);

    pane.appendChild(makeStatusCircle("success", "check"));
    pane.appendChild(Hx.el("h1", { className: "title", text: "GitHub 绑定完成" }));
    pane.appendChild(
      Hx.el("p", {
        className: "subtitle",
        text: "账号已成功关联至 " + botName + "，现在可以返回 QQ 使用仓库监控与互动指令。",
      })
    );

    pane.appendChild(
      Hx.el(
        "div",
        { className: "identity-row" },
        Hx.el(
          "div",
          { className: "id-side" },
          Hx.createAvatarNode(data.avatar_url, login, false),
          Hx.el("div", { className: "id-text" }, Hx.el("div", { className: "id-name", text: "@" + login }), Hx.el("div", { className: "id-sub mono", text: uid }))
        ),
        Hx.el("span", { className: "id-swap", text: "⇄", attrs: { "aria-hidden": "true" } }),
        Hx.el(
          "div",
          { className: "id-side right" },
          Hx.el("div", { className: "id-text" }, Hx.el("div", { className: "id-name", text: botName }), Hx.el("div", { className: "id-sub mono", text: data.masked_openid || "QQ 账号" })),
          Hx.createAvatarNode("", botName, false)
        )
      )
    );

    if (scopes.length > 0) {
      var tags = Hx.el("span", { className: "scope-tags" });
      for (var i = 0; i < scopes.length; i++) tags.appendChild(Hx.el("span", { text: String(scopes[i]) }));
      pane.appendChild(Hx.el("div", { className: "scope-line" }, Hx.el("span", { text: "已授予权限" }), tags));
    }

    var closeBtn = Hx.el("button", { type: "button", className: "btn btn-primary", text: "关闭此窗口" });
    var closeHint = Hx.el("p", { className: "hint-note", text: "你现在可以安全关闭此页面返回 QQ。" });
    var tryClose = function () {
      window.close();
      closeHint.textContent = "若浏览器未自动关闭，请直接关闭当前标签页并返回 QQ。";
    };
    closeBtn.addEventListener("click", tryClose);
    pane.appendChild(closeBtn);

    var autoSecs = Number.isFinite(data.auto_close_secs) && data.auto_close_secs > 0 ? Math.floor(data.auto_close_secs) : 0;
    if (autoSecs > 0) {
      var left = autoSecs;
      closeHint.textContent = "将于 " + left + " 秒后尝试自动关闭窗口。";
      var id = window.setInterval(function () {
        left -= 1;
        if (left <= 0) {
          window.clearInterval(id);
          tryClose();
        } else {
          closeHint.textContent = "将于 " + left + " 秒后尝试自动关闭窗口。";
        }
      }, 1000);
      trackInterval(id);
    }
    pane.appendChild(closeHint);
    pane.appendChild(
      Hx.el("div", { className: "card-foot" }, Hx.el("span", { text: "可在 QQ 发送 /gh unbind 随时解绑" }), Hx.el("span", { className: "mono nowrap", text: boundTime || "已加密存储" }))
    );
  }

  function renderBindShortCode(pane, data, botName, trackInterval) {
    pane.appendChild(makeStatusCircle("info", "lock"));
    pane.appendChild(Hx.el("h1", { className: "title", text: "请在 QQ 中确认绑定" }));
    pane.appendChild(
      Hx.el("p", {
        className: "subtitle",
        text: "为防止群聊链接被他人代绑，请复制下方一次性确认短码并发送给 " + botName + "。",
      })
    );
    pane.appendChild(renderViewerPill(data, "info", "待确认"));
    pane.appendChild(
      renderShortCodeBlock(
        {
          shortCode: data.short_code,
          command: data.command || "/gh confirm " + (data.short_code || ""),
          expiresInSecs: data.expires_in_secs,
          maxAttempts: data.max_attempts,
        },
        trackInterval
      )
    );
    pane.appendChild(
      Hx.el("div", { className: "card-foot" }, Hx.el("span", { text: "仅限本人 QQ 账号回填生效" }), Hx.el("span", { className: "nowrap", text: "单次有效" }))
    );
  }

  function renderRepoRows(checkedRepos, matchedRepos) {
    var bySlug = new Map();
    if (Array.isArray(matchedRepos)) {
      for (var i = 0; i < matchedRepos.length; i++) {
        var m = matchedRepos[i];
        if (m && Hx.isSafeRepoSlug(m.repo)) bySlug.set(m.repo, m);
      }
    }
    var slugs = [];
    if (Array.isArray(checkedRepos)) {
      for (var j = 0; j < checkedRepos.length; j++) {
        if (Hx.isSafeRepoSlug(checkedRepos[j]) && slugs.indexOf(checkedRepos[j]) === -1) {
          slugs.push(checkedRepos[j]);
        }
      }
    }
    bySlug.forEach(function (_, key) {
      if (slugs.indexOf(key) === -1) slugs.push(key);
    });
    if (slugs.length === 0) return null;

    var list = Hx.el("div", { className: "repo-list" });
    for (var k = 0; k < slugs.length; k++) {
      var slug = slugs[k];
      var hit = bySlug.get(slug);
      var badges = Hx.el("span", { className: "repo-badges" });
      if (hit) {
        if (hit.starred) badges.appendChild(Hx.el("span", { className: "repo-tag is-hit", text: "Star" }));
        if (Number(hit.pr_count) > 0) badges.appendChild(Hx.el("span", { className: "repo-tag is-hit", text: "PR " + hit.pr_count }));
        if (Number(hit.issue_count) > 0) badges.appendChild(Hx.el("span", { className: "repo-tag is-hit", text: "Issue " + hit.issue_count }));
      }
      if (badges.childNodes.length === 0) badges.appendChild(Hx.el("span", { className: "repo-tag", text: "未命中" }));
      list.appendChild(
        Hx.el(
          "a",
          { className: "repo-row", href: "https://github.com/" + slug, target: "_blank", rel: "noopener noreferrer" },
          Hx.el("span", { className: "repo-slug", text: slug }),
          badges
        )
      );
    }
    return list;
  }

  function renderVerifyResult(pane, kind, data, botName, trackInterval) {
    var passed = kind !== "verify_fail" && data.passed !== false;
    var needsCode =
      kind === "verify_pass_short_code" ||
      (passed && typeof data.short_code === "string" && data.short_code.trim() !== "");
    var reasonText = REASON_LABELS[data.pass_reason] || (passed ? "已通过" : "未达标");
    var pathAOk = data.path_a_passed === true;
    var pathBOk = data.path_b_passed === true;
    var pubRepos = Number(data.public_repos) || 0;
    var pubMin = Number(data.public_repos_min) || 1;
    var days = Number(data.recent_days) || 14;
    var prs = Number(data.recent_pr_count) || 0;
    var issues = Number(data.recent_issue_count) || 0;
    var actMin = Number(data.recent_activity_min) || 2;
    var verifiedAt = Hx.formatTime(data.verified_at);

    var joinGateUnmuted = passed && !needsCode && data.join_gate_unmuted === true;

    pane.appendChild(makeStatusCircle(passed ? "success" : "danger", passed ? "check" : "x"));
    pane.appendChild(
      Hx.el("h1", {
        className: "title",
        text: passed
          ? needsCode
            ? "校验通过，请回填短码"
            : joinGateUnmuted
            ? "验证通过 · 已自动解除禁言"
            : "只读身份校验通过"
          : "暂未达到校验门槛",
      })
    );
    pane.appendChild(
      Hx.el("p", {
        className: "subtitle",
        text: passed
          ? needsCode
            ? "已核验你的公开资料与活跃度，请复制下方 6 位短码发送给 " + botName + " 完成登记。"
            : joinGateUnmuted
            ? "已通过 " + botName + " 只读核验并自动解除开发群禁言，欢迎消息已发送至群内，临时令牌已立即销毁。"
            : "已通过 " + botName + " 只读核验，临时令牌已立即销毁，未落盘保存。"
          : "两条校验路径当前均未满足，补齐任一项后即可返回 QQ 重新发起校验。",
      })
    );
    pane.appendChild(renderViewerPill(data, passed ? "success" : "danger", reasonText));

    var pathA = Hx.el(
      "div",
      { className: "path-panel", dataset: { passed: String(pathAOk) } },
      Hx.el(
        "div",
        { className: "path-head" },
        Hx.el("span", { className: "path-title" }, Hx.el("span", { className: "tone-dot", dataset: { tone: pathAOk ? "success" : "neutral" } }), "路径 A · 活跃开发者"),
        Hx.el("span", { className: "path-state", text: pathAOk ? "已通过" : "未达标" })
      ),
      Hx.el("p", { className: "path-desc", text: "要求公开仓库 ≥ " + pubMin + "，且近 " + days + " 天 PR + Issue ≥ " + actMin + "（当前合计 " + (prs + issues) + "）。" }),
      Hx.el(
        "div",
        { className: "metric-grid" },
        Hx.el("div", { className: "metric-cell" }, Hx.el("span", { className: "metric-val", text: pubRepos + " / " + pubMin }), Hx.el("span", { className: "metric-lbl", text: "公开仓库" })),
        Hx.el("div", { className: "metric-cell" }, Hx.el("span", { className: "metric-val", text: String(prs) }), Hx.el("span", { className: "metric-lbl", text: "近 " + days + " 天 PR" })),
        Hx.el("div", { className: "metric-cell" }, Hx.el("span", { className: "metric-val", text: String(issues) }), Hx.el("span", { className: "metric-lbl", text: "近 " + days + " 天 Issue" }))
      )
    );

    var repoListNode = renderRepoRows(data.checked_repos, data.matched_repos);
    var pathB = Hx.el(
      "div",
      { className: "path-panel", dataset: { passed: String(pathBOk) } },
      Hx.el(
        "div",
        { className: "path-head" },
        Hx.el("span", { className: "path-title" }, Hx.el("span", { className: "tone-dot", dataset: { tone: pathBOk ? "success" : "neutral" } }), "路径 B · 指定仓库贡献"),
        Hx.el("span", { className: "path-state", text: pathBOk ? "已通过" : "未命中" })
      ),
      Hx.el("p", { className: "path-desc", text: repoListNode ? "核验指定仓库的 Star、公开 PR 或 Issue 记录（满足任一即可）。" : "当前未配置指定仓库白名单。" }),
      repoListNode
    );
    pane.appendChild(Hx.el("div", { className: "path-stack" }, pathA, pathB));

    if (needsCode) {
      pane.appendChild(
        renderShortCodeBlock(
          {
            shortCode: data.short_code,
            command: data.command || "/gh verify-confirm " + (data.short_code || ""),
            expiresInSecs: data.expires_in_secs,
            maxAttempts: data.max_attempts,
            label: "在 QQ 中发送下方一次性短码以完成校验登记：",
          },
          trackInterval
        )
      );
    } else if (passed) {
      var closeBtn = Hx.el("button", { type: "button", className: "btn btn-primary", text: "完成并返回 QQ" });
      var closeMsg = Hx.el("p", { className: "hint-note", text: "你现在可以安全关闭此标签页。" });
      closeBtn.addEventListener("click", function () {
        window.close();
        closeMsg.textContent = "若浏览器未自动关闭，请直接关闭标签页返回 QQ。";
      });
      pane.appendChild(closeBtn);
      pane.appendChild(closeMsg);
    } else {
      var hints =
        Array.isArray(data.hints) && data.hints.length > 0
          ? data.hints
          : [
              "确保至少有 " + pubMin + " 个公开仓库，且近 " + days + " 天公开 PR + Issue ≥ " + actMin + "；",
              "或前往上方任一绑定仓库点亮 Star 后，返回 QQ 发送 /gh verify 重试。",
            ];
      var ul = Hx.el("ul", { className: "hint-list" });
      for (var h = 0; h < hints.length; h++) ul.appendChild(Hx.el("li", { text: String(hints[h]) }));
      pane.appendChild(ul);

      var retryLbl = Hx.el("span", { text: "复制 /gh verify 重新校验" });
      var retryBtn = Hx.el("button", { type: "button", className: "btn btn-primary" }, Hx.createCopyIconSpan(), retryLbl);
      retryBtn.addEventListener("click", function () {
        Hx.copyText("/gh verify").then(function (ok) {
          if (ok) Hx.flashCopied(retryBtn, retryLbl, "已复制 /gh verify", "复制 /gh verify 重新校验");
        });
      });
      pane.appendChild(Hx.el("div", { className: "btn-stack" }, retryBtn, Hx.el("a", { className: "btn btn-glass", href: "/", text: "查看验证规则说明" })));
    }

    pane.appendChild(
      Hx.el("div", { className: "card-foot" }, Hx.el("span", { text: "只读令牌仅驻留内存，已销毁" }), Hx.el("span", { className: "mono nowrap", text: verifiedAt || "零落盘" }))
    );
  }

  function renderError(pane, data) {
    pane.appendChild(makeStatusCircle("danger", "x"));
    pane.appendChild(Hx.el("h1", { className: "title", text: data.title || "验证未能完成" }));
    pane.appendChild(Hx.el("p", { className: "subtitle", text: data.message || "处理本次授权回执时出现异常，请稍后重试。" }));

    if (data.request_id) {
      var rid = String(data.request_id).slice(0, 64);
      var chipText = Hx.el("span", { text: "参考码 " + rid });
      var chip = Hx.el("button", { type: "button", className: "ref-chip", title: "点击复制参考码", attrs: { "aria-label": "复制参考码 " + rid } }, chipText);
      chip.addEventListener("click", function () {
        Hx.copyText(rid).then(function (ok) {
          if (!ok) return;
          chipText.textContent = "已复制 " + rid;
          window.setTimeout(function () {
            chipText.textContent = "参考码 " + rid;
          }, 1600);
        });
      });
      pane.appendChild(chip);
    }

    if (data.hint) {
      pane.appendChild(Hx.el("div", { className: "notice-box" }, Hx.el("span", { className: "tone-dot", dataset: { tone: "neutral" } }), Hx.el("span", { text: String(data.hint) })));
    }

    pane.appendChild(
      Hx.el("div", { className: "btn-stack" }, Hx.el("a", { className: "btn btn-primary", href: "/", text: "返回验证首页" }))
    );
    pane.appendChild(
      Hx.el("div", { className: "card-foot" }, Hx.el("span", { className: "mono", text: data.code || "error" }), Hx.el("span", { className: "nowrap", text: "单次票据保护" }))
    );
  }

  window.HxResultViews = {
    renderBindSuccess: renderBindSuccess,
    renderBindShortCode: renderBindShortCode,
    renderVerifyResult: renderVerifyResult,
    renderError: renderError,
  };
})();
