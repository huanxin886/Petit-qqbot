/* 纯验证首页（/ 与 /verify-guide）及静默绑定引导页（/guide）共享脚本 */
(function () {
  "use strict";

  var Hx = window.HxWeb;
  if (!Hx) return;

  var DEFAULT_RULES = {
    public_repos_min: 1,
    recent_days: 14,
    recent_activity_min: 2,
    target_repos: [],
  };

  function setChannelStatus(tone, text) {
    var dot = document.getElementById("channel-dot");
    var label = document.getElementById("channel-label");
    if (dot) dot.dataset.tone = tone;
    if (label) label.textContent = text;
  }

  function setGuidePill(tone, text) {
    var pill = document.getElementById("guide-pill");
    var dot = document.getElementById("guide-pill-dot");
    var label = document.getElementById("guide-pill-text");
    if (dot) dot.dataset.tone = tone;
    if (label) label.textContent = text;
    if (pill) pill.classList.remove("hidden");
  }

  function showNotice(box, tone, message) {
    if (!box) return;
    box.textContent = "";
    box.appendChild(Hx.el("span", { className: "tone-dot", dataset: { tone: tone } }));
    box.appendChild(Hx.el("span", { text: message }));
    box.classList.remove("hidden");
  }

  function showCta(btn, href, label) {
    if (!btn) return;
    btn.classList.remove("hidden", "is-disabled");
    btn.removeAttribute("aria-disabled");
    btn.setAttribute("href", href);
    var textEl = btn.querySelector("[data-cta-text]");
    if (textEl && label) textEl.textContent = label;
    if (!btn._boundClick) {
      btn._boundClick = true;
      btn.addEventListener("click", function () {
        if (btn.classList.contains("is-disabled")) return;
        btn.classList.add("is-loading");
        if (textEl) textEl.textContent = "正在前往 GitHub…";
      });
    }
  }

  function renderVerifyRules(rules) {
    var stack = document.getElementById("verify-rules");
    if (!stack) return;
    stack.textContent = "";

    var reposMin = Number.isFinite(rules.public_repos_min) ? rules.public_repos_min : 1;
    var days = Number.isFinite(rules.recent_days) ? rules.recent_days : 14;
    var actMin = Number.isFinite(rules.recent_activity_min) ? rules.recent_activity_min : 2;
    var rawTargets = Array.isArray(rules.target_repos) ? rules.target_repos : [];
    var targets = rawTargets.filter(Hx.isSafeRepoSlug);

    var pathA = Hx.el(
      "div",
      { className: "path-panel" },
      Hx.el(
        "div",
        { className: "path-head" },
        Hx.el(
          "span",
          { className: "path-title" },
          Hx.el("span", { className: "tone-dot", dataset: { tone: "info" } }),
          "路径 A · 活跃开发者"
        ),
        Hx.el("span", { className: "path-state", text: "同时满足" })
      ),
      Hx.el("p", {
        className: "path-desc",
        text:
          "公开仓库数 ≥ " +
          reposMin +
          "，且近 " +
          days +
          " 天内累计公开 PR 与 Issue ≥ " +
          actMin +
          "。",
      }),
      Hx.el(
        "div",
        { className: "metric-grid" },
        Hx.el(
          "div",
          { className: "metric-cell" },
          Hx.el("span", { className: "metric-val", text: "≥ " + reposMin }),
          Hx.el("span", { className: "metric-lbl", text: "公开仓库" })
        ),
        Hx.el(
          "div",
          { className: "metric-cell" },
          Hx.el("span", { className: "metric-val", text: days + " 天" }),
          Hx.el("span", { className: "metric-lbl", text: "统计窗口" })
        ),
        Hx.el(
          "div",
          { className: "metric-cell" },
          Hx.el("span", { className: "metric-val", text: "≥ " + actMin }),
          Hx.el("span", { className: "metric-lbl", text: "PR + Issue" })
        )
      )
    );

    var pathBChildren = [
      Hx.el(
        "div",
        { className: "path-head" },
        Hx.el(
          "span",
          { className: "path-title" },
          Hx.el("span", { className: "tone-dot", dataset: { tone: "merged" } }),
          "路径 B · 指定仓库贡献"
        ),
        Hx.el("span", { className: "path-state", text: "任一仓库" })
      ),
    ];

    if (targets.length > 0) {
      pathBChildren.push(
        Hx.el("p", {
          className: "path-desc",
          text: "对以下任一指定仓库点过 Star，或提交过公开 PR / Issue 即可通过。",
        })
      );
      var repoList = Hx.el("div", { className: "repo-list" });
      for (var i = 0; i < targets.length; i++) {
        var slug = targets[i];
        repoList.appendChild(
          Hx.el(
            "a",
            {
              className: "repo-row",
              href: "https://github.com/" + slug,
              target: "_blank",
              rel: "noopener noreferrer",
            },
            Hx.el("span", { className: "repo-slug", text: slug }),
            Hx.el("span", { className: "repo-meta", text: "Star / PR / Issue ↗" })
          )
        );
      }
      pathBChildren.push(repoList);
    } else {
      pathBChildren.push(
        Hx.el("p", {
          className: "path-desc",
          text: "管理员暂未配置指定仓库，当前按路径 A 活跃度规则核验。",
        })
      );
    }

    stack.appendChild(pathA);
    stack.appendChild(Hx.el("div", { className: "or-divider", text: "或（OR，满足其一即可）" }));
    stack.appendChild(Hx.el("div", { className: "path-panel" }, pathBChildren));
  }

  function initVerifyHome(params) {
    var rawState = params.get("state");
    var mode = params.get("mode");
    var hasValidState = Hx.isValidState(rawState);
    var cta = document.getElementById("start-btn");
    var pill = document.getElementById("guide-pill");
    var modeHint = document.getElementById("mode-hint");
    var footStatus = document.getElementById("foot-status");

    renderVerifyRules(DEFAULT_RULES);

    Hx.fetchMeta().then(function (meta) {
      if (!meta) {
        setChannelStatus("warning", "状态暂不可达");
        setGuidePill("warning", "暂时无法连接上游验证服务，请稍后刷新重试");
        if (footStatus) footStatus.textContent = "上游不可达";
        return;
      }

      var botName = Hx.applyBotName(meta.bot_name);
      document.title = botName + " GitHub 验证";

      if (meta.verify_rules && typeof meta.verify_rules === "object") {
        renderVerifyRules(meta.verify_rules);
      }

      if (meta.github_verify_enabled !== true) {
        setChannelStatus("neutral", "验证通道待启用");
        setGuidePill("warning", "只读验证通道尚未启用，请联系管理员完成配置");
        if (footStatus) footStatus.textContent = "通道待启用";
        return;
      }

      setChannelStatus("success", "验证通道已启用");

      if (!hasValidState) {
        var msg =
          rawState && rawState.length > 0
            ? "验证链接中的 state 参数无效，请从 QQ 重新打开专属验证链接"
            : "请从 QQ 对话中打开机器人发送的专属验证链接";
        setGuidePill(rawState ? "warning" : "neutral", msg);
        if (footStatus) footStatus.textContent = "等待专属链接";
        return;
      }

      var startUrl =
        meta.start_urls && typeof meta.start_urls === "object" ? meta.start_urls.verify : null;
      if (!Hx.isSafeStartUrl(startUrl)) {
        setGuidePill("danger", "验证入口地址未通过安全校验，已中止跳转");
        if (footStatus) footStatus.textContent = "安全拦截";
        return;
      }

      var target = new URL(startUrl);
      target.searchParams.set("state", rawState);
      target.searchParams.set("go", "1");
      if (pill) pill.classList.add("hidden");
      showCta(cta, target.toString(), "前往 GitHub 完成验证");

      if (modeHint && mode === "short_code") {
        modeHint.textContent = "群聊发起需在验证通过后回填 6 位短码。";
        modeHint.classList.remove("hidden");
      }
      if (footStatus) footStatus.textContent = "单次 state 已就绪";
    });
  }

  function initBindGuide(params) {
    var rawState = params.get("state");
    var mode = params.get("mode");
    var hasValidState = Hx.isValidState(rawState);
    var permList = document.getElementById("perm-list");
    var notice = document.getElementById("guide-notice");
    var subtitle = document.getElementById("guide-subtitle");
    var cta = document.getElementById("start-btn");
    var backBtn = document.getElementById("back-home-btn");
    var modeHint = document.getElementById("mode-hint");
    var footStatus = document.getElementById("foot-status");

    if (!hasValidState) {
      if (subtitle) {
        subtitle.textContent = "该链接仅限由 QQ 私聊/群聊指令发起，请返回首页查看验证说明。";
      }
      showNotice(
        notice,
        rawState ? "warning" : "neutral",
        rawState
          ? "链接中的 state 参数格式无效或已损坏，请返回 QQ 重新发起指令。"
          : "未检测到有效授权会话，无法直接在此页面发起绑定。"
      );
      if (backBtn) backBtn.classList.remove("hidden");
      if (footStatus) footStatus.textContent = "需从 QQ 发起";
      Hx.fetchMeta().then(function (meta) {
        if (meta && meta.bot_name) {
          document.title = "连接 GitHub · " + Hx.applyBotName(meta.bot_name);
        }
      });
      return;
    }

    Hx.fetchMeta().then(function (meta) {
      if (meta && meta.bot_name) {
        document.title = "连接 GitHub · " + Hx.applyBotName(meta.bot_name);
      }

      if (!meta) {
        showNotice(notice, "danger", "暂时无法获取授权配置，请稍后刷新重试。");
        if (backBtn) backBtn.classList.remove("hidden");
        if (footStatus) footStatus.textContent = "上游不可达";
        return;
      }

      if (meta.github_enabled !== true) {
        showNotice(notice, "warning", "管理员尚未启用 GitHub 账号绑定功能，请联系管理员配置后再试。");
        if (backBtn) backBtn.classList.remove("hidden");
        if (footStatus) footStatus.textContent = "通道未启用";
        return;
      }

      var startUrl =
        meta.start_urls && typeof meta.start_urls === "object" ? meta.start_urls.bind : null;
      if (!Hx.isSafeStartUrl(startUrl)) {
        showNotice(notice, "danger", "授权入口地址未通过安全校验，已中止跳转。");
        if (backBtn) backBtn.classList.remove("hidden");
        if (footStatus) footStatus.textContent = "安全拦截";
        return;
      }

      if (permList) permList.classList.remove("hidden");
      var target = new URL(startUrl);
      target.searchParams.set("state", rawState);
      target.searchParams.set("go", "1");
      showCta(cta, target.toString(), "继续前往 GitHub 授权");

      if (modeHint && mode === "short_code") {
        modeHint.textContent = "授权完成后将生成 6 位一次性短码，请在 QQ 中发送 /gh confirm <短码> 完成绑定。";
        modeHint.classList.remove("hidden");
      }
      if (footStatus) footStatus.textContent = "单次 state 已就绪";
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var params = new URLSearchParams(window.location.search);
    if (document.body.dataset.page === "guide") {
      initBindGuide(params);
    } else {
      initVerifyHome(params);
    }
  });
})();
