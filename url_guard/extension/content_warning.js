(() => {
  const BANNER_HOST_ID = "url-guard-warning-host";

  function removeBanner() {
    const existing = document.getElementById(BANNER_HOST_ID);
    if (existing) {
      existing.remove();
    }
  }

  function renderWarningBanner(verdict) {
    removeBanner();

    const host = document.createElement("div");
    host.id = BANNER_HOST_ID;
    const shadow = host.attachShadow({ mode: "open" });

    const confidencePct =
      typeof verdict.confidence === "number"
        ? `${Math.round(verdict.confidence * 100)}%`
        : "High";

    const riskFactors = Array.isArray(verdict.risk_factors)
      ? verdict.risk_factors.slice(0, 3)
      : [];

    const wrapper = document.createElement("div");
    wrapper.className = "ug-banner";
    wrapper.setAttribute("role", "alert");

    const style = document.createElement("style");
    style.textContent = `
      .ug-banner {
        position: fixed;
        top: 14px;
        left: 50%;
        transform: translateX(-50%);
        width: min(760px, calc(100vw - 28px));
        background: #111827;
        color: #f8fafc;
        border: 1px solid #ef4444;
        border-left: 6px solid #ef4444;
        border-radius: 12px;
        box-shadow: 0 16px 38px rgba(0, 0, 0, 0.35);
        padding: 14px 18px;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        font-size: 13px;
        line-height: 1.45;
        z-index: 2147483647;
      }
      .ug-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
        margin-bottom: 6px;
      }
      .ug-title-row {
        display: flex;
        align-items: center;
        gap: 8px;
        font-weight: 700;
        font-size: 14px;
        color: #fca5a5;
      }
      .ug-badge {
        background: #dc2626;
        color: #ffffff;
        font-size: 11px;
        font-weight: 700;
        padding: 2px 8px;
        border-radius: 999px;
      }
      .ug-url {
        color: #cbd5e1;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 12px;
        word-break: break-all;
        margin-bottom: 8px;
      }
      .ug-factors {
        margin: 0 0 10px 18px;
        padding: 0;
        color: #e2e8f0;
      }
      .ug-factors li {
        margin-bottom: 2px;
      }
      .ug-actions {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 10px;
      }
      .ug-tip {
        color: #93c5fd;
        font-size: 12px;
        flex: 1 1 260px;
      }
      .ug-btn-group {
        display: flex;
        gap: 8px;
      }
      button {
        border: none;
        border-radius: 8px;
        padding: 8px 14px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      }
      .ug-btn-back {
        background: #dc2626;
        color: #ffffff;
      }
      .ug-btn-back:hover {
        background: #b91c1c;
      }
      .ug-btn-proceed {
        background: #334155;
        color: #f1f5f9;
      }
      .ug-btn-proceed:hover {
        background: #475569;
      }
    `;

    const header = document.createElement("div");
    header.className = "ug-header";

    const titleRow = document.createElement("div");
    titleRow.className = "ug-title-row";
    titleRow.textContent = "URL Guard Alert: Potentially Malicious Site";

    const badge = document.createElement("span");
    badge.className = "ug-badge";
    badge.textContent = `Confidence: ${confidencePct}`;

    header.appendChild(titleRow);
    header.appendChild(badge);

    const urlDiv = document.createElement("div");
    urlDiv.className = "ug-url";
    urlDiv.textContent = verdict.url || window.location.href;

    wrapper.appendChild(header);
    wrapper.appendChild(urlDiv);

    if (riskFactors.length > 0) {
      const list = document.createElement("ul");
      list.className = "ug-factors";
      for (const factor of riskFactors) {
        const li = document.createElement("li");
        li.textContent = factor;
        list.appendChild(li);
      }
      wrapper.appendChild(list);
    }

    const actions = document.createElement("div");
    actions.className = "ug-actions";

    const tip = document.createElement("div");
    tip.className = "ug-tip";
    tip.textContent = verdict.tip || "Avoid entering credentials or downloading files here.";

    const btnGroup = document.createElement("div");
    btnGroup.className = "ug-btn-group";

    const backBtn = document.createElement("button");
    backBtn.className = "ug-btn-back";
    backBtn.textContent = "Go Back";
    backBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "GO_BACK" });
    });

    const proceedBtn = document.createElement("button");
    proceedBtn.className = "ug-btn-proceed";
    proceedBtn.textContent = "Proceed Anyway (30m)";
    proceedBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage(
        { type: "ALLOW_URL_TEMPORARILY", url: verdict.url || window.location.href },
        () => removeBanner()
      );
    });

    btnGroup.appendChild(backBtn);
    btnGroup.appendChild(proceedBtn);
    actions.appendChild(tip);
    actions.appendChild(btnGroup);
    wrapper.appendChild(actions);

    shadow.appendChild(style);
    shadow.appendChild(wrapper);
    (document.body || document.documentElement).appendChild(host);
  }

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type === "SHOW_WARNING" && message.verdict) {
      renderWarningBanner(message.verdict);
    }
  });
})();
