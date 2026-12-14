(function () {
  var root = document.documentElement;
  var STORAGE_KEY = "hx_qqbot_theme";
  var params;
  try {
    params = new URLSearchParams(window.location.search);
  } catch (_) {
    params = null;
  }

  function getParam(k) {
    return params ? params.get(k) : null;
  }

  var reducedMotion =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var instantMode = getParam("instant") === "1" || reducedMotion;
  if (instantMode) root.setAttribute("data-instant", "true");
  if (getParam("demo") === "1") root.setAttribute("data-demo", "true");

  function resolveInitialTheme() {
    var q = getParam("theme");
    if (q === "light" || q === "dark") return q;
    try {
      var saved = window.sessionStorage.getItem(STORAGE_KEY);
      if (saved === "light" || saved === "dark") return saved;
    } catch (_) {}
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      return "dark";
    }
    return "light";
  }

  function applyTheme(theme, persist) {
    root.setAttribute("data-theme", theme);
    var btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.setAttribute("aria-label", theme === "dark" ? "切换到浅色主题" : "切换到深色主题");
      btn.setAttribute("title", theme === "dark" ? "切换浅色" : "切换深色");
    }
    if (persist) {
      try { window.sessionStorage.setItem(STORAGE_KEY, theme); } catch (_) {}
    }
  }

  // 首屏前立即确定主题，杜绝闪烁
  applyTheme(resolveInitialTheme(), false);

  function copyText(text, onDone) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(onDone, function () {
        fallbackCopy(text, onDone);
      });
    } else {
      fallbackCopy(text, onDone);
    }
  }

  function fallbackCopy(text, onDone) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_) {}
    document.body.removeChild(ta);
    onDone();
  }

  document.addEventListener("DOMContentLoaded", function () {
    applyTheme(root.getAttribute("data-theme") || resolveInitialTheme(), false);

    // 圆形玻璃主题切换钮
    var toggle = document.getElementById("theme-toggle");
    if (toggle) {
      toggle.addEventListener("click", function () {
        var cur = root.getAttribute("data-theme") === "dark" ? "dark" : "light";
        applyTheme(cur === "dark" ? "light" : "dark", true);
      });
    }

    // 桌面端精细指针镜面边缘微光
    var finePointer =
      window.matchMedia && window.matchMedia("(hover: hover) and (pointer: fine)").matches;
    var card = document.querySelector(".glass-card");
    if (card && finePointer && !reducedMotion) {
      card.addEventListener("pointermove", function (e) {
        var rect = card.getBoundingClientRect();
        card.style.setProperty("--mx", (e.clientX - rect.left).toFixed(1) + "px");
        card.style.setProperty("--my", (e.clientY - rect.top).toFixed(1) + "px");
        card.classList.add("has-pointer");
      });
      card.addEventListener("pointerleave", function () {
        card.classList.remove("has-pointer");
      });
    }

    // 两阶段类 ChatGPT 校验动画（~700ms spinner + 步进文案 -> spring reveal）
    var verifyTimers = [];
    function clearVerifyTimers() {
      for (var t = 0; t < verifyTimers.length; t++) window.clearTimeout(verifyTimers[t]);
      verifyTimers = [];
    }

    function runVerifySequence(forcePlay) {
      if (!card || card.getAttribute("data-verify") !== "true") return;
      clearVerifyTimers();
      if (instantMode && !forcePlay) {
        card.classList.remove("is-verifying", "is-exiting-verify");
        card.classList.add("is-revealed");
        return;
      }
      root.removeAttribute("data-instant");
      var caption = document.getElementById("verify-caption");
      var step1 = card.getAttribute("data-step-1") || "正在校验授权…";
      var step2 = card.getAttribute("data-step-2") || "验证签名状态…";
      var step3 = card.getAttribute("data-step-3");
      var vsteps = card.querySelectorAll(".vstep[data-vstep]");

      function setVStep(activeIdx) {
        for (var i = 0; i < vsteps.length; i++) {
          var el = vsteps[i];
          el.classList.remove("is-active", "is-done");
          if (i < activeIdx) el.classList.add("is-done");
          else if (i === activeIdx) el.classList.add("is-active");
        }
      }

      function swapCaption(nextText) {
        if (!caption) return;
        caption.classList.add("is-swapping");
        verifyTimers.push(window.setTimeout(function () {
          caption.textContent = nextText;
          caption.classList.remove("is-swapping");
        }, 105));
      }

      if (caption) {
        caption.classList.remove("is-swapping");
        caption.textContent = step1;
      }
      setVStep(0);
      card.classList.remove("is-revealed", "is-exiting-verify");
      card.classList.add("is-verifying");

      if (step3) {
        // 三步递进只读校验动画（~1.1s -> spring reveal）
        verifyTimers.push(window.setTimeout(function () {
          setVStep(1);
          swapCaption(step2);
        }, 340));
        verifyTimers.push(window.setTimeout(function () {
          setVStep(2);
          swapCaption(step3);
        }, 700));
        verifyTimers.push(window.setTimeout(function () {
          setVStep(3);
          card.classList.remove("is-verifying");
          card.classList.add("is-exiting-verify");
        }, 1040));
        verifyTimers.push(window.setTimeout(function () {
          card.classList.remove("is-exiting-verify");
          void card.offsetWidth;
          card.classList.add("is-revealed");
        }, 1180));
      } else {
        // 两阶段 OAuth 校验动画（~780ms -> spring reveal）
        verifyTimers.push(window.setTimeout(function () {
          swapCaption(step2);
        }, 280));
        verifyTimers.push(window.setTimeout(function () {
          card.classList.remove("is-verifying");
          card.classList.add("is-exiting-verify");
        }, 640));
        verifyTimers.push(window.setTimeout(function () {
          card.classList.remove("is-exiting-verify");
          void card.offsetWidth;
          card.classList.add("is-revealed");
        }, 780));
      }
    }

    if (card && card.getAttribute("data-verify") === "true") {
      runVerifySequence(false);
    }

    var replayBtn = document.getElementById("replay-verify-btn");
    if (replayBtn) {
      replayBtn.addEventListener("click", function () {
        runVerifySequence(true);
      });
    }

    // 引导页 CTA 点击进入内联 spinner 反馈
    var authCta = document.getElementById("github-auth-cta");
    if (authCta) {
      authCta.addEventListener("click", function () {
        var href = authCta.getAttribute("href") || "";
        if (href === "#" || href === "") return;
        authCta.classList.add("is-loading");
        var span = authCta.querySelector("[data-btn-text]");
        if (span) span.textContent = "正在前往 GitHub…";
      });
    }

    // 复制交互（支持按钮图标平滑形变为对勾 + 点击数字面板直接复制）
    function triggerCopy(btn) {
      if (!btn || btn.disabled) return;
      var payload = btn.getAttribute("data-copy") || "";
      var original = btn.getAttribute("data-label") || "";
      var doneLabel = btn.getAttribute("data-copied-label") || "已复制";
      copyText(payload, function () {
        btn.classList.add("copied");
        var span = btn.querySelector("[data-btn-text]");
        if (span && doneLabel) span.textContent = doneLabel;
        window.clearTimeout(btn._copyTimer);
        btn._copyTimer = window.setTimeout(function () {
          btn.classList.remove("copied");
          if (span && original) span.textContent = original;
        }, 1800);
      });
    }

    var copyEls = document.querySelectorAll("[data-copy]");
    for (var i = 0; i < copyEls.length; i++) {
      (function (el) {
        el.addEventListener("click", function () { triggerCopy(el); });
      })(copyEls[i]);
    }

    // 短码 5 分钟倒计时 + 极细 2px 玻璃进度条 + 过期锁定
    var panel = document.getElementById("short-code-panel");
    if (panel) {
      var total = parseInt(panel.getAttribute("data-ttl") || "300", 10);
      var rem = total;
      var textEl = document.getElementById("ttl-text");
      var barEl = document.getElementById("ttl-bar-fill");
      var copyBtn = document.getElementById("copy-code-btn");
      var expNotice = document.getElementById("expired-notice");

      panel.addEventListener("click", function () {
        if (!panel.classList.contains("expired") && copyBtn) triggerCopy(copyBtn);
      });

      function fmt(secs) {
        var s = Math.max(0, secs);
        var m = Math.floor(s / 60);
        var r = s % 60;
        return (m < 10 ? "0" : "") + m + ":" + (r < 10 ? "0" : "") + r;
      }

      function tick() {
        var ratio = total > 0 ? Math.max(0, rem) / total : 0;
        if (textEl) textEl.textContent = fmt(rem);
        if (barEl) barEl.style.transform = "scaleX(" + ratio.toFixed(4) + ")";
        if (rem <= 0) {
          panel.classList.add("expired");
          if (copyBtn) copyBtn.disabled = true;
          if (expNotice) expNotice.classList.remove("hidden");
        }
      }

      tick();
      var timer = window.setInterval(function () {
        rem -= 1;
        tick();
        if (rem <= 0) window.clearInterval(timer);
      }, 1000);
    }

    // 关闭页面按钮与柔和关闭提示
    var closeBtn = document.getElementById("close-page-btn");
    var closeHint = document.getElementById("auto-close-text");
    if (closeBtn) {
      closeBtn.addEventListener("click", function () {
        window.close();
        if (closeHint) closeHint.textContent = "可直接关闭此标签页返回 QQ";
      });
    }
    if (closeHint) {
      var secs = parseInt(closeHint.getAttribute("data-close-secs") || "0", 10);
      if (secs > 0) {
        var left = secs;
        var ct = window.setInterval(function () {
          left -= 1;
          if (left <= 0) {
            window.clearInterval(ct);
            closeHint.textContent = "可直接关闭此页面返回 QQ";
            try { window.close(); } catch (_) {}
          } else {
            closeHint.textContent = left + " 秒后可自动关闭";
          }
        }, 1000);
      }
    }

    // 画廊滑动玻璃 pill 分段切换器
    var grid = document.getElementById("gallery-grid");
    var seg = document.getElementById("gallery-segmented");
    var thumb = document.getElementById("seg-thumb");
    if (grid && seg) {
      var segBtns = seg.querySelectorAll("[data-gallery-view]");
      function positionThumb(activeBtn) {
        if (!thumb || !activeBtn) return;
        thumb.style.width = activeBtn.offsetWidth + "px";
        thumb.style.transform = "translateX(" + (activeBtn.offsetLeft - 3) + "px)";
      }
      function setView(mode) {
        grid.setAttribute("data-view", mode);
        var current = null;
        for (var k = 0; k < segBtns.length; k++) {
          var isAct = segBtns[k].getAttribute("data-gallery-view") === mode;
          segBtns[k].classList.toggle("active", isAct);
          segBtns[k].setAttribute("aria-selected", isAct ? "true" : "false");
          if (isAct) current = segBtns[k];
        }
        positionThumb(current || segBtns[0]);
      }
      var initView = getParam("view");
      if (initView !== "rich" && initView !== "plain" && initView !== "compare") initView = "rich";
      setView(initView);
      for (var j = 0; j < segBtns.length; j++) {
        (function (btn) {
          btn.addEventListener("click", function () {
            setView(btn.getAttribute("data-gallery-view") || "rich");
          });
        })(segBtns[j]);
      }
      window.addEventListener("resize", function () {
        var act = seg.querySelector(".seg-btn.active");
        if (act) positionThumb(act);
      });
    }
  });
})();
