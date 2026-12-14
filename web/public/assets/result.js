/* 统一一次性回执结果页控制器：立即擦除 URL hash、兑换票据、编排 2/3 步校验动效（零离线 demo 伪造） */
(function () {
  "use strict";

  var Hx = window.HxWeb;
  var Views = window.HxResultViews;
  if (!Hx || !Views) return;

  var ERR_MAP = {
    no_ticket: {
      title: "暂无可展示的验证回执",
      message: "请从 QQ 内重新打开专属链接。为保护隐私，回执仅在授权回调后一次性展示。",
      hint: "刷新或直接访问此页面不会保留历史验证结果。",
    },
    access_denied: {
      title: "已取消 GitHub 授权",
      message: "你在 GitHub 授权页拒绝了本次请求，未写入任何账号信息。",
      hint: "如需继续，请返回 QQ 重新打开机器人发送的专属链接。",
    },
    invalid_state: {
      title: "授权会话无效或已过期",
      message: "state 校验未通过，可能是链接已超时或已被使用。",
      hint: "请返回 QQ 重新发起指令获取新的专属链接。",
    },
    invalid_ticket: {
      title: "回执票据无效",
      message: "地址中的一次性票据格式无效，无法查询本次操作结果。",
      hint: "请返回 QQ 重新打开专属链接或重新发起指令。",
    },
    not_found: {
      title: "未找到回执记录",
      message: "该票据不存在或已被服务端清理。",
      hint: "如果此前已完成验证，可在 QQ 中向机器人查询状态。",
    },
    expired_or_used: {
      title: "一次性回执已失效",
      message: "该结果票据已被读取或超过有效期，为保护隐私无法再次查看。",
      hint: "刷新页面不会保留结果；请返回 QQ 重新发起或查询最新状态。",
    },
    rate_limited: {
      title: "请求过于频繁",
      message: "当前查询次数已触达限流阈值，请稍等片刻再试。",
      hint: "无需重复点击链接，等待约 1 分钟后重新发起即可。",
    },
    upstream_unavailable: {
      title: "校验服务暂时不可用",
      message: "边缘节点暂时无法连接上游验证服务。",
      hint: "请稍后返回 QQ 重新发送指令，或联系管理员检查后端状态。",
    },
    github_error: {
      title: "GitHub 接口返回异常",
      message: "上游 GitHub OAuth 或公开资料接口请求失败。",
      hint: "请稍后重试；若持续失败可联系管理员排查网络连通性。",
    },
    internal_error: {
      title: "生成回执时发生内部异常",
      message: "服务端未能保存本次一次性校验回执，请稍后重试。",
      hint: "可在 QQ 中确认是否已生效，或重新发起指令。",
    },
  };

  var activeTimers = [];
  var activeIntervals = [];

  function clearAsyncHandles() {
    for (var i = 0; i < activeTimers.length; i++) window.clearTimeout(activeTimers[i]);
    for (var j = 0; j < activeIntervals.length; j++) window.clearInterval(activeIntervals[j]);
    activeTimers = [];
    activeIntervals = [];
  }

  function schedule(fn, ms) {
    activeTimers.push(window.setTimeout(fn, ms));
  }

  function trackInterval(id) {
    activeIntervals.push(id);
  }

  /** 在脚本加载瞬间读取 hash 并立即擦除，防止一次性 ticket 残留浏览器历史。 */
  function consumeHashParams() {
    var raw = window.location.hash || "";
    if (raw.length > 0 && window.history && typeof window.history.replaceState === "function") {
      try {
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      } catch {
        // 受限环境静默忽略。
      }
    }
    if (raw.startsWith("#")) raw = raw.slice(1);
    var hp = new URLSearchParams(raw);
    return {
      hasTicket: hp.has("t"),
      ticket: hp.get("t") || "",
      err: hp.get("err") || "",
      requestId: hp.get("rid") || "",
    };
  }

  var initialHash = consumeHashParams();

  function buildErrorPayload(code, overrideMsg, requestId) {
    var safeCode = typeof code === "string" && code.trim() ? code.trim().slice(0, 48) : "error";
    var preset = ERR_MAP[safeCode] || {
      title: "验证未能完成",
      message: "处理本次授权回执时发生异常。",
      hint: "请返回 QQ 重新发起指令。",
    };
    return {
      kind: "error",
      bot_name: "ExampleBot",
      data: {
        code: safeCode,
        title: preset.title,
        message:
          typeof overrideMsg === "string" && overrideMsg.trim()
            ? overrideMsg.trim().slice(0, 240)
            : preset.message,
        hint: preset.hint,
        request_id: requestId || "",
      },
    };
  }

  function updateVerifySteps(stepList, activeIdx, allDone) {
    var items = stepList.querySelectorAll(".vstep");
    for (var i = 0; i < items.length; i++) {
      items[i].classList.remove("is-active", "is-done");
      if (allDone || i < activeIdx) items[i].classList.add("is-done");
      else if (i === activeIdx) items[i].classList.add("is-active");
    }
  }

  function revealResult(card) {
    card.classList.remove("is-verifying", "is-exiting-verify");
    card.classList.add("is-revealed");
  }

  function playAnimationAndRender(payload, skipVerifyAnim) {
    clearAsyncHandles();

    var card = document.getElementById("result-card");
    var caption = document.getElementById("verify-caption");
    var stepList = document.getElementById("vstep-list");
    var pane = document.getElementById("result-pane");
    if (!card || !pane) return;

    var botName = Hx.applyBotName(payload.bot_name);
    var kind = payload.kind || "error";
    var data = payload.data && typeof payload.data === "object" ? payload.data : {};
    var isVerify =
      kind === "verify_pass" || kind === "verify_pass_short_code" || kind === "verify_fail";

    card.classList.toggle("verify-card", isVerify);
    pane.textContent = "";

    if (kind === "bind_success") {
      document.title = "绑定完成 · " + botName;
      Views.renderBindSuccess(pane, data, botName, trackInterval);
    } else if (kind === "bind_short_code") {
      document.title = "确认绑定短码 · " + botName;
      Views.renderBindShortCode(pane, data, botName, trackInterval);
    } else if (isVerify) {
      document.title = (kind === "verify_fail" ? "暂未通过校验" : "校验通过") + " · " + botName;
      Views.renderVerifyResult(pane, kind, data, botName, trackInterval);
    } else {
      document.title = (data.title || "验证回执") + " · " + botName;
      Views.renderError(pane, data);
    }

    if (skipVerifyAnim || Hx.prefersReducedMotion()) {
      revealResult(card);
      return;
    }

    card.classList.remove("is-revealed", "is-exiting-verify");
    card.classList.add("is-verifying");

    if (isVerify && stepList) {
      var days = Number(data.recent_days) || 14;
      var labels = [
        "读取 GitHub 公开资料",
        "统计近 " + days + " 天 PR / Issue",
        "核验绑定仓库 Star / PR / Issue",
      ];
      stepList.textContent = "";
      for (var i = 0; i < labels.length; i++) {
        stepList.appendChild(
          Hx.el(
            "li",
            { className: "vstep", dataset: { vstep: String(i) } },
            Hx.el("span", { className: "vstep-ind" }),
            Hx.el("span", { text: labels[i] })
          )
        );
      }
      stepList.classList.remove("hidden");
      if (caption) caption.textContent = "正在完成只读身份核验…";
      updateVerifySteps(stepList, 0, false);

      schedule(function () { updateVerifySteps(stepList, 1, false); }, 340);
      schedule(function () { updateVerifySteps(stepList, 2, false); }, 700);
      schedule(function () {
        updateVerifySteps(stepList, 3, true);
        card.classList.remove("is-verifying");
        card.classList.add("is-exiting-verify");
      }, 1040);
      schedule(function () { revealResult(card); }, 1180);
    } else {
      if (stepList) stepList.classList.add("hidden");
      var secondText =
        kind === "bind_short_code"
          ? "正在生成一次性确认短码…"
          : kind === "error"
            ? "正在整理回执信息…"
            : "正在同步账号关联状态…";
      if (caption) caption.textContent = "正在核验授权票据…";

      schedule(function () {
        if (!caption) return;
        caption.classList.add("is-swapping");
        schedule(function () {
          caption.textContent = secondText;
          caption.classList.remove("is-swapping");
        }, 120);
      }, 280);
      schedule(function () {
        card.classList.remove("is-verifying");
        card.classList.add("is-exiting-verify");
      }, 640);
      schedule(function () { revealResult(card); }, 780);
    }
  }

  function exchangeTicket(ticket) {
    var controller = typeof AbortController === "function" ? new AbortController() : null;
    var timer = controller ? window.setTimeout(function () { controller.abort(); }, 10000) : null;

    return window
      .fetch("/api/oauth/ticket", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        cache: "no-store",
        body: JSON.stringify({ ticket: ticket }),
        signal: controller ? controller.signal : undefined,
      })
      .then(function (res) {
        return res
          .json()
          .catch(function () { return null; })
          .then(function (body) {
            if (res.ok && body && typeof body === "object" && typeof body.kind === "string") {
              return body;
            }
            var fallback =
              res.status === 410
                ? "expired_or_used"
                : res.status === 404
                  ? "not_found"
                  : res.status === 429
                    ? "rate_limited"
                    : res.status === 400
                      ? "invalid_ticket"
                      : "upstream_unavailable";
            var errCode = body && typeof body.error === "string" ? body.error : fallback;
            var errMsg = body && typeof body.message === "string" ? body.message : "";
            var rid = body && typeof body.request_id === "string" ? body.request_id : "";
            return buildErrorPayload(errCode, errMsg, rid);
          });
      })
      .catch(function () {
        return buildErrorPayload("upstream_unavailable", "", "");
      })
      .finally(function () {
        if (timer) window.clearTimeout(timer);
      });
  }

  function init() {
    if (initialHash.err) {
      playAnimationAndRender(buildErrorPayload(initialHash.err, "", initialHash.requestId), false);
      return;
    }

    if (!initialHash.hasTicket) {
      playAnimationAndRender(buildErrorPayload("no_ticket", "", ""), true);
      return;
    }

    if (!Hx.isValidTicket(initialHash.ticket)) {
      playAnimationAndRender(buildErrorPayload("invalid_ticket", "", ""), true);
      return;
    }

    exchangeTicket(initialHash.ticket).then(function (payload) {
      playAnimationAndRender(payload, false);
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
