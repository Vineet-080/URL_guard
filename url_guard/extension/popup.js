document.addEventListener("DOMContentLoaded", async () => {
  const scanToggle = document.getElementById("scanToggle");
  const statusBadge = document.getElementById("statusBadge");
  const confidenceText = document.getElementById("confidenceText");
  const currentUrlEl = document.getElementById("currentUrl");
  const riskListEl = document.getElementById("riskList");

  const manualScanForm = document.getElementById("manualScanForm");
  const manualUrlInput = document.getElementById("manualUrlInput");
  const manualResult = document.getElementById("manualResult");

  const tipCategorySelect = document.getElementById("tipCategorySelect");
  const tipTitleEl = document.getElementById("tipTitle");
  const tipBodyEl = document.getElementById("tipBody");
  const tipCategoryTagEl = document.getElementById("tipCategoryTag");
  const nextTipBtn = document.getElementById("nextTipBtn");

  const allTips = Array.isArray(window.URL_GUARD_TIPS) ? window.URL_GUARD_TIPS : [];
  let filteredTips = [...allTips];
  let tipIndex = 0;

  function renderTip() {
    if (filteredTips.length === 0) {
      tipTitleEl.textContent = "No tips available";
      tipBodyEl.textContent = "Select another category to view cybersecurity tips.";
      tipCategoryTagEl.textContent = "";
      return;
    }
    const tip = filteredTips[tipIndex % filteredTips.length];
    tipTitleEl.textContent = tip.title;
    tipBodyEl.textContent = tip.body;
    tipCategoryTagEl.textContent = tip.category;
  }

  function applyTipFilter() {
    const selected = tipCategorySelect.value;
    filteredTips =
      selected === "All"
        ? [...allTips]
        : allTips.filter((item) => item.category === selected);
    tipIndex = 0;
    renderTip();
  }

  function renderStatus(status) {
    const state = status?.state || "checking";
    const labels = {
      safe: "Safe",
      malicious: "Malicious",
      checking: "Checking...",
      offline: "Backend Offline",
      paused: "Paused",
      unsupported: "Not Scanned"
    };

    statusBadge.className = `status-pill ${state}`;
    statusBadge.textContent = labels[state] || "Unknown";

    if (typeof status?.confidence === "number") {
      confidenceText.textContent = `Confidence: ${Math.round(status.confidence * 100)}%`;
    } else {
      confidenceText.textContent = "";
    }

    currentUrlEl.textContent = status?.url || "Unavailable";
    riskListEl.innerHTML = "";

    const items = [];
    if (Array.isArray(status?.risk_factors) && status.risk_factors.length > 0) {
      items.push(...status.risk_factors);
    } else if (status?.tip) {
      items.push(status.tip);
    }

    for (const text of items) {
      const li = document.createElement("li");
      li.textContent = text;
      riskListEl.appendChild(li);
    }
  }

  applyTipFilter();

  tipCategorySelect.addEventListener("change", applyTipFilter);
  nextTipBtn.addEventListener("click", () => {
    if (filteredTips.length > 0) {
      tipIndex = (tipIndex + 1) % filteredTips.length;
      renderTip();
    }
  });

  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (activeTab?.id) {
    chrome.runtime.sendMessage(
      { type: "GET_TAB_STATUS", tabId: activeTab.id, url: activeTab.url || "" },
      (response) => {
        if (response) {
          scanToggle.checked = response.scanningEnabled !== false;
          renderStatus(response.status);
        }
      }
    );
  }

  scanToggle.addEventListener("change", () => {
    chrome.runtime.sendMessage(
      { type: "SET_SCANNING_ENABLED", enabled: scanToggle.checked },
      () => {
        if (activeTab?.id) {
          setTimeout(() => {
            chrome.runtime.sendMessage(
              { type: "GET_TAB_STATUS", tabId: activeTab.id, url: activeTab.url || "" },
              (resp) => {
                if (resp?.status) renderStatus(resp.status);
              }
            );
          }, 250);
        }
      }
    );
  });

  manualScanForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const url = manualUrlInput.value.trim();
    if (!url) return;

    manualResult.classList.remove("hidden");
    manualResult.textContent = "Scanning...";

    chrome.runtime.sendMessage({ type: "SCAN_URL", url }, (response) => {
      if (!response?.ok) {
        manualResult.textContent = response?.error || "Scan failed.";
        return;
      }
      const v = response.verdict;
      const pct = Math.round((v.confidence || 0) * 100);
      const factors =
        Array.isArray(v.risk_factors) && v.risk_factors.length > 0
          ? ` • Signals: ${v.risk_factors.slice(0, 2).join("; ")}`
          : "";
      manualResult.textContent = `${v.prediction.toUpperCase()} (${pct}% confidence)${factors}`;
    });
  });
});
