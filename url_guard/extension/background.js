const BACKEND_URL = "http://127.0.0.1:8000/predict";
const CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
const ALLOWLIST_TTL_MS = 30 * 60 * 1000; // 30 minutes
const MAX_CACHE_ENTRIES = 200;

const STORAGE_KEYS = {
  SCANNING_ENABLED: "scanningEnabled",
  URL_CACHE: "urlVerdictCache",
  ALLOWLIST: "temporaryAllowlist",
  TAB_STATUS: "tabStatusMap"
};

function isInspectableUrl(url) {
  if (!url || typeof url !== "string") return false;
  return url.startsWith("http://") || url.startsWith("https://");
}

function getHostname(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return url;
  }
}

async function getStorage(keys) {
  return chrome.storage.local.get(keys);
}

async function setStorage(obj) {
  return chrome.storage.local.set(obj);
}

async function isScanningEnabled() {
  const data = await getStorage([STORAGE_KEYS.SCANNING_ENABLED]);
  return data[STORAGE_KEYS.SCANNING_ENABLED] !== false;
}

async function isTemporarilyAllowlisted(url) {
  const data = await getStorage([STORAGE_KEYS.ALLOWLIST]);
  const allowlist = data[STORAGE_KEYS.ALLOWLIST] || {};
  const host = getHostname(url);
  const now = Date.now();

  const exactExp = allowlist[url];
  const hostExp = allowlist[`host:${host}`];

  if ((exactExp && exactExp > now) || (hostExp && hostExp > now)) {
    return true;
  }

  let changed = false;
  for (const [key, exp] of Object.entries(allowlist)) {
    if (exp <= now) {
      delete allowlist[key];
      changed = true;
    }
  }
  if (changed) {
    await setStorage({ [STORAGE_KEYS.ALLOWLIST]: allowlist });
  }
  return false;
}

async function addTemporaryAllowlist(url) {
  const data = await getStorage([STORAGE_KEYS.ALLOWLIST]);
  const allowlist = data[STORAGE_KEYS.ALLOWLIST] || {};
  const expiresAt = Date.now() + ALLOWLIST_TTL_MS;
  allowlist[url] = expiresAt;
  allowlist[`host:${getHostname(url)}`] = expiresAt;
  await setStorage({ [STORAGE_KEYS.ALLOWLIST]: allowlist });
}

async function getCachedVerdict(url) {
  const data = await getStorage([STORAGE_KEYS.URL_CACHE]);
  const cache = data[STORAGE_KEYS.URL_CACHE] || {};
  const entry = cache[url];
  if (!entry) return null;

  if (Date.now() - entry.cachedAt > CACHE_TTL_MS) {
    delete cache[url];
    await setStorage({ [STORAGE_KEYS.URL_CACHE]: cache });
    return null;
  }
  return entry.verdict;
}

async function setCachedVerdict(url, verdict) {
  const data = await getStorage([STORAGE_KEYS.URL_CACHE]);
  const cache = data[STORAGE_KEYS.URL_CACHE] || {};

  cache[url] = {
    verdict,
    cachedAt: Date.now()
  };

  const keys = Object.keys(cache);
  if (keys.length > MAX_CACHE_ENTRIES) {
    keys.sort((a, b) => cache[a].cachedAt - cache[b].cachedAt);
    const removeCount = keys.length - MAX_CACHE_ENTRIES;
    for (let i = 0; i < removeCount; i += 1) {
      delete cache[keys[i]];
    }
  }

  await setStorage({ [STORAGE_KEYS.URL_CACHE]: cache });
}

async function setTabStatus(tabId, statusObj) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const data = await getStorage([STORAGE_KEYS.TAB_STATUS]);
  const tabMap = data[STORAGE_KEYS.TAB_STATUS] || {};
  tabMap[String(tabId)] = {
    ...statusObj,
    updatedAt: Date.now()
  };
  await setStorage({ [STORAGE_KEYS.TAB_STATUS]: tabMap });
}

async function getTabStatus(tabId) {
  const data = await getStorage([STORAGE_KEYS.TAB_STATUS]);
  const tabMap = data[STORAGE_KEYS.TAB_STATUS] || {};
  return tabMap[String(tabId)] || null;
}

async function updateBadge(tabId, state) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const badgeConfig = {
    safe: { text: "OK", color: "#15803d" },
    malicious: { text: "!", color: "#dc2626" },
    checking: { text: "...", color: "#d97706" },
    offline: { text: "OFF", color: "#64748b" },
    paused: { text: "OFF", color: "#64748b" },
    unsupported: { text: "", color: "#64748b" }
  };

  const cfg = badgeConfig[state] || badgeConfig.unsupported;
  try {
    await chrome.action.setBadgeText({ tabId, text: cfg.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color });
  } catch {
    // Tab may have been closed before badge update completed.
  }
}

async function queryBackend(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4500);
  try {
    const response = await fetch(BACKEND_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
      signal: controller.signal
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

async function notifyContentScript(tabId, verdict) {
  try {
    await chrome.tabs.sendMessage(tabId, {
      type: "SHOW_WARNING",
      verdict
    });
  } catch {
    // Content script may not be ready or page is restricted.
  }
}

async function evaluateTabUrl(tabId, url) {
  if (!isInspectableUrl(url)) {
    await setTabStatus(tabId, {
      url: url || "",
      state: "unsupported",
      prediction: null,
      confidence: null,
      risk_factors: [],
      tip: "Internal browser pages are not scanned."
    });
    await updateBadge(tabId, "unsupported");
    return;
  }

  const enabled = await isScanningEnabled();
  if (!enabled) {
    await setTabStatus(tabId, {
      url,
      state: "paused",
      prediction: null,
      confidence: null,
      risk_factors: [],
      tip: "Real-time scanning is paused. Enable it anytime from this popup."
    });
    await updateBadge(tabId, "paused");
    return;
  }

  await setTabStatus(tabId, {
    url,
    state: "checking",
    prediction: null,
    confidence: null,
    risk_factors: [],
    tip: "Scanning URL against local inference server..."
  });
  await updateBadge(tabId, "checking");

  let verdict = await getCachedVerdict(url);
  if (!verdict) {
    try {
      verdict = await queryBackend(url);
      await setCachedVerdict(url, verdict);
    } catch {
      await setTabStatus(tabId, {
        url,
        state: "offline",
        prediction: null,
        confidence: null,
        risk_factors: [],
        tip: "Local Python backend (127.0.0.1:8000) is offline. Start it to enable live scanning."
      });
      await updateBadge(tabId, "offline");
      return;
    }
  }

  const state = verdict.prediction === "malicious" ? "malicious" : "safe";
  const allowlisted = state === "malicious" ? await isTemporarilyAllowlisted(url) : false;

  await setTabStatus(tabId, {
    url: verdict.url || url,
    state,
    prediction: verdict.prediction,
    confidence: verdict.confidence,
    risk_factors: verdict.risk_factors || [],
    tip: verdict.tip || "",
    allowlisted
  });

  await updateBadge(tabId, state);

  if (state === "malicious" && !allowlisted) {
    await notifyContentScript(tabId, verdict);
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  const existing = await getStorage([STORAGE_KEYS.SCANNING_ENABLED]);
  if (typeof existing[STORAGE_KEYS.SCANNING_ENABLED] !== "boolean") {
    await setStorage({ [STORAGE_KEYS.SCANNING_ENABLED]: true });
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab?.url) {
    evaluateTabUrl(tabId, tab.url);
  } else if (changeInfo.url) {
    evaluateTabUrl(tabId, changeInfo.url);
  }
});

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await chrome.tabs.get(activeInfo.tabId);
    if (tab?.url) {
      const existing = await getTabStatus(activeInfo.tabId);
      if (!existing || existing.url !== tab.url) {
        evaluateTabUrl(activeInfo.tabId, tab.url);
      } else {
        await updateBadge(activeInfo.tabId, existing.state);
      }
    }
  } catch {
    // Ignore closed/inaccessible tabs.
  }
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const data = await getStorage([STORAGE_KEYS.TAB_STATUS]);
  const tabMap = data[STORAGE_KEYS.TAB_STATUS] || {};
  if (tabMap[String(tabId)]) {
    delete tabMap[String(tabId)];
    await setStorage({ [STORAGE_KEYS.TAB_STATUS]: tabMap });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || !message.type) return false;

  if (message.type === "GET_TAB_STATUS") {
    (async () => {
      const tabId = message.tabId;
      let status = await getTabStatus(tabId);
      if (!status && message.url) {
        await evaluateTabUrl(tabId, message.url);
        status = await getTabStatus(tabId);
      }
      const enabled = await isScanningEnabled();
      sendResponse({ status, scanningEnabled: enabled });
    })();
    return true;
  }

  if (message.type === "SCAN_URL") {
    (async () => {
      const rawUrl = (message.url || "").trim();
      if (!rawUrl) {
        sendResponse({ ok: false, error: "Please enter a URL to scan." });
        return;
      }
      try {
        const verdict = await queryBackend(rawUrl);
        await setCachedVerdict(verdict.url || rawUrl, verdict);
        sendResponse({ ok: true, verdict });
      } catch {
        sendResponse({
          ok: false,
          error: "Backend offline. Start the FastAPI server at http://127.0.0.1:8000."
        });
      }
    })();
    return true;
  }

  if (message.type === "SET_SCANNING_ENABLED") {
    (async () => {
      const enabled = Boolean(message.enabled);
      await setStorage({ [STORAGE_KEYS.SCANNING_ENABLED]: enabled });
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (activeTab?.id && activeTab?.url) {
        await evaluateTabUrl(activeTab.id, activeTab.url);
      }
      sendResponse({ ok: true, scanningEnabled: enabled });
    })();
    return true;
  }

  if (message.type === "ALLOW_URL_TEMPORARILY") {
    (async () => {
      const targetUrl = message.url || sender?.tab?.url;
      if (targetUrl) {
        await addTemporaryAllowlist(targetUrl);
        if (sender?.tab?.id) {
          const current = await getTabStatus(sender.tab.id);
          if (current) {
            current.allowlisted = true;
            await setTabStatus(sender.tab.id, current);
          }
        }
      }
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (message.type === "GO_BACK") {
    (async () => {
      const tabId = sender?.tab?.id;
      if (typeof tabId === "number") {
        try {
          await chrome.tabs.goBack(tabId);
        } catch {
          await chrome.tabs.update(tabId, { url: "chrome://newtab" });
        }
      }
      sendResponse({ ok: true });
    })();
    return true;
  }

  return false;
});
