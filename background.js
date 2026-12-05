const SECURITY_HEADERS = [
  "content-security-policy",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy"
];

const SENSITIVE_NAME_RE = /session|sess|token|auth|sid|jwt|csrf|xsrf|login|secret|passwd|key|refresh|access/i;

const OFFICIAL_BRAND_DOMAINS = {
  google: ["google.com", "google.co.id", "googleapis.com", "gstatic.com"],
  paypal: ["paypal.com"],
  microsoft: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
  apple: ["apple.com", "icloud.com"],
  facebook: ["facebook.com", "fb.com"],
  instagram: ["instagram.com"],
  whatsapp: ["whatsapp.com"],
  github: ["github.com", "githubusercontent.com"],
  bca: ["bca.co.id", "klikbca.com"],
  mandiri: ["bankmandiri.co.id", "livinbymandiri.id"],
  bri: ["bri.co.id"],
  bni: ["bni.co.id"],
  tokopedia: ["tokopedia.com"],
  shopee: ["shopee.co.id", "shopee.com"],
  dana: ["dana.id"],
  ovo: ["ovo.id"],
  binance: ["binance.com"]
};

const LURE_WORDS_RE = /(login|signin|verify|secure|update|support|alert|auth|account|confirm|wallet|claim|recover|suspend)/i;
const RISKY_TLDS = /\.(xyz|top|tk|ml|ga|cf|gq|buzz|click|work|support|vip)$/i;

const memoryHeaders = new Map();
const memoryTabUrls = new Map();

const DEFAULT_SETTINGS = {
  policyMode: "balanced", // "balanced" | "strict" | "custom"
  autoCleanEnabled: false,
  badgeAlertEnabled: true,
  phishingGuardEnabled: true,
  whitelistDomains: [],
  customBlocklist: []
};

async function getSettings() {
  try {
    const res = await chrome.storage.local.get(DEFAULT_SETTINGS);
    return {
      policyMode: ["balanced", "strict", "custom"].includes(res.policyMode) ? res.policyMode : "balanced",
      autoCleanEnabled: Boolean(res.autoCleanEnabled),
      badgeAlertEnabled: Boolean(res.badgeAlertEnabled),
      phishingGuardEnabled: Boolean(res.phishingGuardEnabled),
      whitelistDomains: Array.isArray(res.whitelistDomains) ? res.whitelistDomains : [],
      customBlocklist: Array.isArray(res.customBlocklist) ? res.customBlocklist : []
    };
  } catch (_) {
    return { ...DEFAULT_SETTINGS };
  }
}

async function logSecurityEvent(level, type, domain, message) {
  try {
    const res = await chrome.storage.local.get({ securityEvents: [] });
    const events = Array.isArray(res.securityEvents) ? res.securityEvents : [];
    events.unshift({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date().toISOString(),
      level,   // "critical" | "high" | "low" | "info"
      type,    // "PHISHING_BLOCK" | "AUTO_CLEAN" | "HTTP_WARNING" | "SESSION_RISK"
      domain: domain || "-",
      message
    });
    if (events.length > 200) {
      events.length = 200;
    }
    await chrome.storage.local.set({ securityEvents: events });
  } catch (_) {}
}

function isDomainInList(hostname, list) {
  const host = (hostname || "").toLowerCase();
  return list.some((entry) => {
    const clean = entry.toLowerCase().trim().replace(/^\.+/, "");
    return clean && (host === clean || host.endsWith(`.${clean}`));
  });
}

async function isSessionAllowlisted(hostname) {
  if (!chrome.storage || !chrome.storage.session) return false;
  try {
    const res = await chrome.storage.session.get({ sessionAllowlist: [] });
    return isDomainInList(hostname, res.sessionAllowlist || []);
  } catch (_) {
    return false;
  }
}

function isPrivateOrLocalHost(host) {
  const h = (host || "").toLowerCase();
  if (h === "localhost" || h === "127.0.0.1" || h === "::1") return true;
  if (/^10\./.test(h) || /^192\.168\./.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(h)) return true;
  return false;
}

function assessUrlThreat(rawUrl, settings) {
  if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) {
    return { level: "safe", reasons: [] };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_) {
    return { level: "safe", reasons: [] };
  }

  const host = parsed.hostname.toLowerCase();
  if (isDomainInList(host, settings.whitelistDomains)) {
    return { level: "safe", reasons: [] };
  }

  const reasons = [];

  // 1. Custom blocklist match
  if (isDomainInList(host, settings.customBlocklist)) {
    reasons.push("Domain listed in your custom blocklist.");
  }

  // 2. Authority @ spoofing (e.g. https://google.com@evil.com)
  if (parsed.username || parsed.password) {
    reasons.push("URL contains '@' credentials/authority spoofing pattern.");
  }

  // 3. Punycode / IDN homograph
  if (/(^|\.)xn--/i.test(host)) {
    reasons.push("Domain uses Punycode (xn--) which can disguise homograph phishing links.");
  }

  // 4. Brand impersonation lookalike
  for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
    if (host.includes(brand)) {
      const isOfficial = isDomainInList(host, officialDomains);
      if (!isOfficial && (LURE_WORDS_RE.test(host) || RISKY_TLDS.test(host) || host.includes("-"))) {
        reasons.push(`Possible "${brand}" brand impersonation on untrusted domain (${host}).`);
        break;
      }
    }
  }

  // 5. Strict-only extra checks
  if (settings.policyMode === "strict" && !isPrivateOrLocalHost(host)) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) && LURE_WORDS_RE.test(parsed.pathname)) {
      reasons.push("Public IP address used with login/verification path.");
    }
    if (host.split(".").length >= 5 && RISKY_TLDS.test(host)) {
      reasons.push("Excessive subdomains on high-risk TLD.");
    }
  }

  if (reasons.length > 0) {
    return { level: "critical", reasons };
  }
  return { level: "safe", reasons: [] };
}

function buildCookieUrl(cookie) {
  const scheme = cookie.secure ? "https://" : "http://";
  const host = cookie.domain.startsWith(".") ? cookie.domain.slice(1) : cookie.domain;
  return `${scheme}${host}${cookie.path || "/"}`;
}

function cookieMatchesHost(cookie, hostname) {
  const cookieHost = (cookie.domain || "").toLowerCase().replace(/^\./, "");
  const h = (hostname || "").toLowerCase();
  if (!cookieHost || !h) return false;
  if (cookie.hostOnly) {
    return h === cookieHost;
  }
  return h === cookieHost || h.endsWith(`.${cookieHost}`);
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

// 4-Level Badge: Green (OK), Yellow (!), Orange (!), Red (!!)
async function updateBadgeForTab(tabId, url) {
  const settings = await getSettings();
  if (!settings.badgeAlertEnabled || !url || !/^https?:\/\//i.test(url)) {
    await chrome.action.setBadgeText({ tabId, text: "" });
    return { status: "none", reason: "" };
  }

  try {
    const parsed = new URL(url);
    const threat = settings.phishingGuardEnabled
      ? assessUrlThreat(url, settings)
      : { level: "safe", reasons: [] };

    if (threat.level === "critical") {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#B91C1C" });
      await chrome.action.setBadgeText({ tabId, text: "!!" });
      return { status: "critical", reason: threat.reasons[0] };
    }

    const cookies = await chrome.cookies.getAll({ url });
    const hasRiskySession = cookies.some((c) => SENSITIVE_NAME_RE.test(c.name) && !c.httpOnly);

    if (parsed.protocol === "http:" || hasRiskySession) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#C2410C" });
      await chrome.action.setBadgeText({ tabId, text: "!" });
      const msg = parsed.protocol === "http:"
        ? "Unencrypted HTTP connection"
        : "Session cookie without HttpOnly";
      return { status: "high", reason: msg };
    }

    const headerData = await getTabHeaders(tabId);
    const hdrs = (headerData && headerData.headers) || {};
    const missingCriticalHeaders =
      headerData && hdrs["content-security-policy"] === undefined && hdrs["strict-transport-security"] === undefined;
    const hasInsecureCookie = cookies.some((c) => !c.secure);

    if (hasInsecureCookie || missingCriticalHeaders) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#B45309" });
      await chrome.action.setBadgeText({ tabId, text: "!" });
      return { status: "low", reason: "Low-risk configuration findings" };
    }

    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#15803D" });
    await chrome.action.setBadgeText({ tabId, text: "OK" });
    return { status: "ok", reason: "No issues found in available checks" };
  } catch (_) {
    await chrome.action.setBadgeText({ tabId, text: "" });
    return { status: "none", reason: "" };
  }
}

async function runSmartAutoCleanForUrl(closedUrl, excludeTabId) {
  if (!closedUrl || !/^https?:\/\//i.test(closedUrl)) return;
  const settings = await getSettings();
  if (!settings.autoCleanEnabled) return;

  let closedHost;
  try {
    closedHost = new URL(closedUrl).hostname.toLowerCase();
  } catch (_) {
    return;
  }

  if (isDomainInList(closedHost, settings.whitelistDomains)) {
    return;
  }

  const allTabs = await chrome.tabs.query({});
  const remainingHosts = [];
  for (const t of allTabs) {
    if (t.id === excludeTabId || !t.url || !/^https?:\/\//i.test(t.url)) continue;
    try {
      remainingHosts.push(new URL(t.url).hostname.toLowerCase());
    } catch (_) {}
  }

  const candidateCookies = await chrome.cookies.getAll({ url: closedUrl });
  let removedCount = 0;

  for (const c of candidateCookies) {
    const cookieHost = (c.domain || "").toLowerCase().replace(/^\./, "");
    if (isDomainInList(cookieHost, settings.whitelistDomains)) {
      continue;
    }

    // Do not delete shared domain cookies (e.g. .example.com) if another tab (e.g. dashboard.example.com) still uses it
    const stillUsedByAnotherTab = remainingHosts.some((h) => cookieMatchesHost(c, h));
    if (stillUsedByAnotherTab) {
      continue;
    }

    await chrome.cookies.remove({
      url: buildCookieUrl(c),
      name: c.name,
      storeId: c.storeId
    });
    removedCount++;
  }

  if (removedCount > 0) {
    await logSecurityEvent(
      "info",
      "AUTO_CLEAN",
      closedHost,
      `Cleaned ${removedCount} unused cookie(s) after closing/leaving ${closedHost}.`
    );
  }
}

async function checkAndProtectNavigation(tabId, url) {
  if (!url || !/^https?:\/\//i.test(url)) return;
  if (url.startsWith(chrome.runtime.getURL(""))) return;

  const settings = await getSettings();
  if (!settings.phishingGuardEnabled) return;

  let host = "";
  try {
    host = new URL(url).hostname.toLowerCase();
  } catch (_) {
    return;
  }

  if (await isSessionAllowlisted(host)) return;

  const threat = assessUrlThreat(url, settings);
  if (threat.level === "critical") {
    await logSecurityEvent("critical", "PHISHING_BLOCK", host, threat.reasons.join(" "));
    const warnUrl = chrome.runtime.getURL(
      `warning.html?target=${encodeURIComponent(url)}&reason=${encodeURIComponent(threat.reasons.join(" | "))}`
    );
    try {
      await chrome.tabs.update(tabId, { url: warnUrl });
    } catch (_) {}
  }
}

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId < 0 || details.type !== "main_frame") return;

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

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const newUrl = changeInfo.url || (tab && tab.url);

  if (changeInfo.url) {
    const prevUrl = await getTabUrl(tabId);
    if (prevUrl && /^https?:\/\//i.test(prevUrl)) {
      try {
        const prevHost = new URL(prevUrl).hostname;
        const nextHost = /^https?:\/\//i.test(changeInfo.url)
          ? new URL(changeInfo.url).hostname
          : "";
        if (prevHost && prevHost !== nextHost) {
          runSmartAutoCleanForUrl(prevUrl, null);
        }
      } catch (_) {}
    }

    if (/^https?:\/\//i.test(changeInfo.url)) {
      await saveTabUrl(tabId, changeInfo.url);
      await checkAndProtectNavigation(tabId, changeInfo.url);
    }
  } else if (newUrl && /^https?:\/\//i.test(newUrl)) {
    saveTabUrl(tabId, newUrl);
  }

  if (changeInfo.status === "complete" && newUrl) {
    updateBadgeForTab(tabId, newUrl);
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

  await runSmartAutoCleanForUrl(closedUrl, tabId);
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
      .then((result) => sendResponse({ ok: true, result }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }

  if (message.type === "GET_PROTECTION_STATUS" && message.url) {
    getSettings().then(async (settings) => {
      const threat = settings.phishingGuardEnabled
        ? assessUrlThreat(message.url, settings)
        : { level: "safe", reasons: [] };
      const badge = message.tabId
        ? await updateBadgeForTab(message.tabId, message.url)
        : { status: "none", reason: "" };
      sendResponse({ threat, badge, policyMode: settings.policyMode });
    });
    return true;
  }
});
