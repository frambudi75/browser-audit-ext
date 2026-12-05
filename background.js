const SECURITY_HEADERS = [
  "content-security-policy",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy"
];

const SENSITIVE_NAME_RE = /session|sess|token|auth|sid|jwt|csrf|xsrf|login|secret|passwd|key/i;

const memoryHeaders = new Map();
const memoryTabUrls = new Map();

async function getSettings() {
  const defaults = {
    autoCleanEnabled: false,
    badgeAlertEnabled: true,
    whitelistDomains: []
  };
  try {
    const res = await chrome.storage.local.get(defaults);
    return {
      autoCleanEnabled: Boolean(res.autoCleanEnabled),
      badgeAlertEnabled: Boolean(res.badgeAlertEnabled),
      whitelistDomains: Array.isArray(res.whitelistDomains) ? res.whitelistDomains : []
    };
  } catch (_) {
    return defaults;
  }
}

function isDomainWhitelisted(hostname, whitelist) {
  const host = (hostname || "").toLowerCase();
  return whitelist.some((entry) => {
    const clean = entry.toLowerCase().trim().replace(/^\.+/, "");
    return clean && (host === clean || host.endsWith(`.${clean}`));
  });
}

function buildCookieUrl(cookie) {
  const scheme = cookie.secure ? "https://" : "http://";
  const host = cookie.domain.startsWith(".") ? cookie.domain.slice(1) : cookie.domain;
  return `${scheme}${host}${cookie.path || "/"}`;
}

async function saveTabHeaders(tabId, data) {
  memoryHeaders.set(tabId, data);
  if (chrome.storage && chrome.storage.session) {
    try {
      await chrome.storage.session.set({ [`headers_${tabId}`]: data });
    } catch (_) {}
  }
}

async function getTabHeaders(tabId) {
  if (memoryHeaders.has(tabId)) {
    return memoryHeaders.get(tabId);
  }
  if (chrome.storage && chrome.storage.session) {
    try {
      const res = await chrome.storage.session.get(`headers_${tabId}`);
      return res[`headers_${tabId}`] || null;
    } catch (_) {
      return null;
    }
  }
  return null;
}

async function saveTabUrl(tabId, url) {
  memoryTabUrls.set(tabId, url);
  if (chrome.storage && chrome.storage.session) {
    try {
      await chrome.storage.session.set({ [`taburl_${tabId}`]: url });
    } catch (_) {}
  }
}

async function getTabUrl(tabId) {
  if (memoryTabUrls.has(tabId)) {
    return memoryTabUrls.get(tabId);
  }
  if (chrome.storage && chrome.storage.session) {
    try {
      const res = await chrome.storage.session.get(`taburl_${tabId}`);
      return res[`taburl_${tabId}`] || null;
    } catch (_) {
      return null;
    }
  }
  return null;
}

async function updateBadgeForTab(tabId, url) {
  const settings = await getSettings();
  if (!settings.badgeAlertEnabled || !url || !/^https?:\/\//i.test(url)) {
    await chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }

  try {
    const parsed = new URL(url);
    if (parsed.protocol === "http:") {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#B91C1C" });
      await chrome.action.setBadgeText({ tabId, text: "!" });
      return;
    }

    const cookies = await chrome.cookies.getAll({ url });
    const hasRiskySession = cookies.some(
      (c) => SENSITIVE_NAME_RE.test(c.name) && !c.httpOnly
    );

    if (hasRiskySession) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#B45309" });
      await chrome.action.setBadgeText({ tabId, text: "!" });
    } else {
      await chrome.action.setBadgeText({ tabId, text: "" });
    }
  } catch (_) {
    await chrome.action.setBadgeText({ tabId, text: "" });
  }
}

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId < 0 || details.type !== "main_frame") {
      return;
    }

    const found = {};
    for (const h of details.responseHeaders || []) {
      const lower = h.name.toLowerCase();
      if (SECURITY_HEADERS.includes(lower)) {
        found[lower] = h.value || "";
      }
    }

    saveTabHeaders(details.tabId, {
      url: details.url,
      statusCode: details.statusCode,
      headers: found,
      capturedAt: Date.now()
    });
  },
  { urls: ["<all_urls>"], types: ["main_frame"] },
  ["responseHeaders"]
);

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const url = changeInfo.url || (tab && tab.url);
  if (url && /^https?:\/\//i.test(url)) {
    saveTabUrl(tabId, url);
  }
  if (changeInfo.status === "complete" && url) {
    updateBadgeForTab(tabId, url);
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab && tab.url) {
      if (/^https?:\/\//i.test(tab.url)) {
        saveTabUrl(tabId, tab.url);
      }
      updateBadgeForTab(tabId, tab.url);
    }
  } catch (_) {}
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const closedUrl = await getTabUrl(tabId);
  memoryHeaders.delete(tabId);
  memoryTabUrls.delete(tabId);

  if (chrome.storage && chrome.storage.session) {
    try {
      await chrome.storage.session.remove([`headers_${tabId}`, `taburl_${tabId}`]);
    } catch (_) {}
  }

  if (!closedUrl || !/^https?:\/\//i.test(closedUrl)) {
    return;
  }

  const settings = await getSettings();
  if (!settings.autoCleanEnabled) {
    return;
  }

  try {
    const closedHost = new URL(closedUrl).hostname;
    if (isDomainWhitelisted(closedHost, settings.whitelistDomains)) {
      return;
    }

    const remainingTabs = await chrome.tabs.query({});
    const stillOpen = remainingTabs.some((t) => {
      if (!t.url || !/^https?:\/\//i.test(t.url)) return false;
      try {
        return new URL(t.url).hostname === closedHost;
      } catch (_) {
        return false;
      }
    });

    if (stillOpen) {
      return;
    }

    const cookies = await chrome.cookies.getAll({ url: closedUrl });
    for (const c of cookies) {
      await chrome.cookies.remove({
        url: buildCookieUrl(c),
        name: c.name,
        storeId: c.storeId
      });
    }
  } catch (_) {}
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message) return;

  if (message.type === "GET_TAB_HEADERS") {
    getTabHeaders(message.tabId).then((data) => sendResponse({ data }));
    return true;
  }

  if (message.type === "REFRESH_BADGE" && message.tabId) {
    chrome.tabs.get(message.tabId)
      .then((tab) => updateBadgeForTab(tab.id, tab.url))
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
});
