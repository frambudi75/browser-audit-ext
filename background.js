importScripts("threat.js");

const { assessUrlThreat, shouldBlockNavigation, isDomainInList, isExactHostInList, isValidHostname, cookieMatchesHost, buildDynamicDnrRules, verifyDnrRulesMatch, upsertLruHost } = self.ThreatEngine;

const SECURITY_HEADERS = [
  "content-security-policy",
  "strict-transport-security",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy"
];

const SENSITIVE_NAME_RE = /session|sess|token|auth|sid|jwt|csrf|xsrf|login|secret|passwd|key|refresh|access/i;

const memoryHeaders = new Map();
const memoryTabUrls = new Map();
const loggedWarningHosts = new Set();
const recentNavChecks = new Map();

const DEFAULT_SETTINGS = {
  policyMode: "balanced", // "balanced" | "strict" | "custom"
  autoCleanEnabled: false,
  badgeAlertEnabled: true,
  phishingGuardEnabled: true,
  networkBlockerEnabled: false,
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
      networkBlockerEnabled: Boolean(res.networkBlockerEnabled),
      whitelistDomains: Array.isArray(res.whitelistDomains) ? res.whitelistDomains : [],
      customBlocklist: Array.isArray(res.customBlocklist) ? res.customBlocklist : []
    };
  } catch (_) {
    return { ...DEFAULT_SETTINGS };
  }
}

const TRACKER_DOMAINS = [
  "google-analytics.com",
  "googletagmanager.com",
  "doubleclick.net",
  "connect.facebook.net",
  "analytics.tiktok.com",
  "static.hotjar.com",
  "clarity.ms",
  "cdn.mxpnl.com"
];

let eventLogQueue = Promise.resolve();
let dnrSyncQueue = Promise.resolve();
let tempBlockQueue = Promise.resolve();

async function getTempBlockedHosts() {
  if (!chrome.storage || !chrome.storage.session) {
    return { ok: false, error: "chrome.storage.session unavailable", hosts: [] };
  }
  try {
    const res = await chrome.storage.session.get("sessionTempBlockedHosts");
    const raw = res ? res.sessionTempBlockedHosts : undefined;
    if (raw === undefined) {
      return { ok: true, error: null, hosts: [] };
    }
    if (!Array.isArray(raw) || raw.some((item) => !isValidHostname(item))) {
      const msg = "STORAGE_CORRUPT: sessionTempBlockedHosts contains invalid entries";
      await logSecurityEvent("high", "STORAGE_CORRUPT", "-", msg);
      return { ok: false, error: msg, hosts: [] };
    }
    return { ok: true, error: null, hosts: raw };
  } catch (err) {
    const errorMsg = err && err.message ? err.message : "unknown";
    await logSecurityEvent("high", "STORAGE_ERROR", "-", `Failed to read session storage: ${errorMsg}`);
    return { ok: false, error: errorMsg, hosts: [] };
  }
}

async function writeSessionWithRetry(obj, maxAttempts = 2) {
  if (!chrome.storage || !chrome.storage.session) {
    return { ok: false, error: "chrome.storage.session unavailable" };
  }
  let lastErr = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await chrome.storage.session.set(obj);
      return { ok: true, error: null };
    } catch (err) {
      lastErr = err;
    }
  }
  return {
    ok: false,
    error: lastErr && lastErr.message ? lastErr.message : "Session storage write failed"
  };
}

function addTempBlockedHost(host) {
  const op = tempBlockQueue.then(async () => {
    if (!host) return { ok: false, error: "Empty host" };
    const readRes = await getTempBlockedHosts();
    if (!readRes.ok) {
      return { ok: false, error: `Aborted write after read failure: ${readRes.error}` };
    }
    const next = upsertLruHost(readRes.hosts, host);
    const res = await writeSessionWithRetry({ sessionTempBlockedHosts: next }, 2);
    if (!res.ok) {
      await logSecurityEvent("high", "STORAGE_ERROR", host, `Failed to store temporary block: ${res.error}`);
    }
    return res;
  });
  tempBlockQueue = op.catch(() => {});
  return op;
}

function removeTempBlockedHost(host) {
  const op = tempBlockQueue.then(async () => {
    if (!host) return { ok: false, error: "Empty host" };
    const readRes = await getTempBlockedHosts();
    if (!readRes.ok) {
      return { ok: false, error: `Aborted remove after read failure: ${readRes.error}` };
    }
    const next = readRes.hosts.filter((h) => h !== host.toLowerCase());
    const res = await writeSessionWithRetry({ sessionTempBlockedHosts: next }, 2);
    if (!res.ok) {
      await logSecurityEvent("high", "STORAGE_ERROR", host, `Failed to update temporary block: ${res.error}`);
    }
    return res;
  });
  tempBlockQueue = op.catch(() => {});
  return op;
}

async function verifyFullDnrState(expectedDynamicRules, wantTrackerEnabled) {
  const actualDynamic = await chrome.declarativeNetRequest.getDynamicRules();
  const dynCheck = verifyDnrRulesMatch(expectedDynamicRules, actualDynamic);
  if (!dynCheck.ok) {
    return { ok: false, reason: dynCheck.reason, actualDynamic };
  }
  if (typeof chrome.declarativeNetRequest.getEnabledRulesets === "function") {
    const actualRulesets = await chrome.declarativeNetRequest.getEnabledRulesets();
    if (!Array.isArray(actualRulesets)) {
      return {
        ok: false,
        reason: "Invalid enabled rulesets response.",
        actualDynamic
      };
    }
    const isEnabled = actualRulesets.includes("tracker_ruleset");
    if (isEnabled !== wantTrackerEnabled) {
      return {
        ok: false,
        reason: `Static ruleset mismatch (expected ${wantTrackerEnabled ? "enabled" : "disabled"}, actual ${isEnabled ? "enabled" : "disabled"}).`,
        actualDynamic
      };
    }
  }
  return { ok: true, reason: null, actualDynamic };
}

async function rollbackDnrState(previousEnabledRulesets, previousDynamicRules) {
  try {
    if (Array.isArray(previousEnabledRulesets)) {
      const wasEnabled = previousEnabledRulesets.includes("tracker_ruleset");
      await chrome.declarativeNetRequest.updateEnabledRulesets(
        wasEnabled
          ? { enableRulesetIds: ["tracker_ruleset"] }
          : { disableRulesetIds: ["tracker_ruleset"] }
      );
    }

    const currentDynamic = await chrome.declarativeNetRequest.getDynamicRules();
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: currentDynamic.map((r) => r.id),
      addRules: previousDynamicRules
    });

    const wantPrevEnabled = Array.isArray(previousEnabledRulesets)
      ? previousEnabledRulesets.includes("tracker_ruleset")
      : false;
    const verify = await verifyFullDnrState(previousDynamicRules, wantPrevEnabled);
    if (!verify.ok) {
      await logSecurityEvent("high", "DNR_ROLLBACK_FAILED", "-", `Rollback verification failed: ${verify.reason}`);
      return { rolledBack: false, error: verify.reason, actualRules: verify.actualDynamic.length };
    }
    return { rolledBack: true, error: null, actualRules: verify.actualDynamic.length };
  } catch (rbErr) {
    const msg = rbErr && rbErr.message ? rbErr.message : "Rollback threw an exception";
    await logSecurityEvent("high", "DNR_ROLLBACK_FAILED", "-", msg);
    return { rolledBack: false, error: msg, actualRules: 0 };
  }
}

async function runDnrSync() {
  if (!chrome.declarativeNetRequest) {
    const status = { ok: false, rolledBack: false, error: "declarativeNetRequest API unavailable.", expectedRules: 0, actualRules: 0, updatedAt: Date.now() };
    await chrome.storage.local.set({ lastDnrStatus: status }).catch(() => {});
    return status;
  }

  const settings = await getSettings();

  // Pre-validation guard: validate session storage and capture full DNR snapshot BEFORE any mutation.
  const tempRead = await getTempBlockedHosts();
  if (!tempRead.ok) {
    const status = {
      ok: false,
      rolledBack: false,
      error: `Aborted DNR sync after session read failure: ${tempRead.error}`,
      expectedRules: 0,
      actualRules: 0,
      updatedAt: Date.now()
    };
    await chrome.storage.local.set({ lastDnrStatus: status }).catch(() => {});
    return status;
  }

  let previousDynamicRules;
  let previousEnabledRulesets = null;
  try {
    previousDynamicRules = JSON.parse(JSON.stringify(await chrome.declarativeNetRequest.getDynamicRules()));
    if (typeof chrome.declarativeNetRequest.getEnabledRulesets === "function") {
      previousEnabledRulesets = await chrome.declarativeNetRequest.getEnabledRulesets();
      if (!Array.isArray(previousEnabledRulesets)) {
        throw new Error("getEnabledRulesets() returned non-array snapshot.");
      }
    }
  } catch (snapErr) {
    const msg = `Aborted DNR sync: failed to capture initial snapshot (${snapErr && snapErr.message ? snapErr.message : "unknown"}).`;
    const status = { ok: false, rolledBack: false, error: msg, expectedRules: 0, actualRules: 0, updatedAt: Date.now() };
    await chrome.storage.local.set({ lastDnrStatus: status }).catch(() => {});
    await logSecurityEvent("high", "DNR_ERROR", "-", msg);
    return status;
  }

  const addRules = buildDynamicDnrRules(settings, TRACKER_DOMAINS, tempRead.hosts);

  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets(
      settings.networkBlockerEnabled
        ? { enableRulesetIds: ["tracker_ruleset"] }
        : { disableRulesetIds: ["tracker_ruleset"] }
    );

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: previousDynamicRules.map((r) => r.id),
      addRules
    });

    let check = await verifyFullDnrState(addRules, settings.networkBlockerEnabled);

    // One recovery attempt if verification detects mismatched rules or ruleset state.
    if (!check.ok) {
      await chrome.declarativeNetRequest.updateEnabledRulesets(
        settings.networkBlockerEnabled
          ? { enableRulesetIds: ["tracker_ruleset"] }
          : { disableRulesetIds: ["tracker_ruleset"] }
      );
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: check.actualDynamic.map((r) => r.id),
        addRules
      });
      check = await verifyFullDnrState(addRules, settings.networkBlockerEnabled);
    }

    if (!check.ok) {
      const rb = await rollbackDnrState(previousEnabledRulesets, previousDynamicRules);
      const status = {
        ok: false,
        rolledBack: rb.rolledBack,
        error: check.reason,
        rollbackError: rb.error,
        expectedRules: addRules.length,
        actualRules: rb.actualRules,
        updatedAt: Date.now()
      };
      await logSecurityEvent("high", "DNR_ERROR", "-", status.error);
      await chrome.storage.local.set({ lastDnrStatus: status }).catch(() => {});
      return status;
    }

    const status = {
      ok: true,
      rolledBack: false,
      error: null,
      expectedRules: addRules.length,
      actualRules: check.actualDynamic.length,
      updatedAt: Date.now()
    };
    await chrome.storage.local.set({ lastDnrStatus: status }).catch(() => {});
    return status;
  } catch (err) {
    const rb = await rollbackDnrState(previousEnabledRulesets, previousDynamicRules);
    const errorMsg = err && err.message ? err.message : "Failed to sync declarativeNetRequest rules.";
    const status = {
      ok: false,
      rolledBack: rb.rolledBack,
      error: errorMsg,
      rollbackError: rb.error,
      expectedRules: addRules.length,
      actualRules: rb.actualRules,
      updatedAt: Date.now()
    };
    await chrome.storage.local.set({ lastDnrStatus: status }).catch(() => {});
    await logSecurityEvent("high", "DNR_ERROR", "-", errorMsg);
    return status;
  }
}

function syncNetworkRules() {
  const next = dnrSyncQueue.then(() => runDnrSync(), () => runDnrSync());
  dnrSyncQueue = next.catch(() => {});
  return next;
}

function logSecurityEvent(level, type, domain, message) {
  eventLogQueue = eventLogQueue.then(async () => {
    try {
      const res = await chrome.storage.local.get({ securityEvents: [] });
      const events = Array.isArray(res.securityEvents) ? res.securityEvents : [];
      events.unshift({
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        timestamp: new Date().toISOString(),
        level,   // "critical" | "high" | "low" | "info"
        type,    // "PHISHING_BLOCK" | "PHISHING_WARNING" | "AUTO_CLEAN" | "DNR_ERROR"
        domain: domain || "-",
        message
      });
      if (events.length > 200) {
        events.length = 200;
      }
      await chrome.storage.local.set({ securityEvents: events });
    } catch (_) {}
  });
  return eventLogQueue;
}

async function isSessionAllowlisted(hostname) {
  if (!chrome.storage || !chrome.storage.session) return false;
  try {
    const res = await chrome.storage.session.get({ sessionAllowlist: [] });
    return isExactHostInList(hostname, res.sessionAllowlist || []);
  } catch (_) {
    return false;
  }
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

// 4-level badge: green "OK", yellow "!" (low), orange "!" (high), red "!!" (critical).
// Green only means no findings from the checks this extension runs, not that a site is safe.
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

    if (threat.level === "high" || parsed.protocol === "http:" || hasRiskySession) {
      let reason = "Session cookie without HttpOnly";
      if (threat.level === "high") reason = threat.reasons[0];
      else if (parsed.protocol === "http:") reason = "Unencrypted HTTP connection";
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#C2410C" });
      await chrome.action.setBadgeText({ tabId, text: "!" });
      return { status: "high", reason };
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

// Runs only when a tab is closed. Cleaning on cross-domain navigation was removed because
// it deleted session cookies in the middle of OAuth/SSO redirects (app.com -> accounts.google.com -> app.com).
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
    if (t.id === excludeTabId) continue;
    const tabUrl = t.pendingUrl || t.url;
    if (!tabUrl || !/^https?:\/\//i.test(tabUrl)) continue;
    try {
      remainingHosts.push(new URL(tabUrl).hostname.toLowerCase());
    } catch (_) {}
  }

  const candidateCookies = await chrome.cookies.getAll({ url: closedUrl });
  let removedCount = 0;

  for (const c of candidateCookies) {
    const cookieHost = (c.domain || "").toLowerCase().replace(/^\./, "");
    if (isDomainInList(cookieHost, settings.whitelistDomains)) {
      continue;
    }

    // Keep shared cookies (.example.com) while another tab such as dashboard.example.com still uses them.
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
      `Cleaned ${removedCount} unused cookie(s) after closing ${closedHost}.`
    );
  }
}

async function checkAndProtectNavigation(tabId, url, previousUrl) {
  if (!url || !/^https?:\/\//i.test(url)) return;

  const prev = recentNavChecks.get(tabId);
  const now = Date.now();
  if (prev && prev.url === url && now - prev.at < 1500) {
    return;
  }
  recentNavChecks.set(tabId, { url, at: now });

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
  if (threat.level === "safe") return;

  if (shouldBlockNavigation(threat, settings.policyMode)) {
    const storeRes = await addTempBlockedHost(host);
    const dnrStatus = storeRes.ok ? await syncNetworkRules() : { ok: false, error: storeRes.error };
    const suffix = dnrStatus.ok ? "" : " (DNR rule not persisted)";
    await logSecurityEvent(threat.level, "PHISHING_BLOCK", host, `${threat.reasons.join(" ")}${suffix}`);

    // Give the warning page a safe place to return to, so "Back" never re-opens the blocked URL.
    let backUrl = "";
    if (previousUrl && /^https?:\/\//i.test(previousUrl)) {
      const prevThreat = assessUrlThreat(previousUrl, settings);
      if (!shouldBlockNavigation(prevThreat, settings.policyMode)) {
        backUrl = previousUrl;
      }
    }

    const params = new URLSearchParams({
      target: url,
      reason: threat.reasons.join(" | "),
      level: threat.level,
      back: backUrl
    });
    try {
      await chrome.tabs.update(tabId, { url: chrome.runtime.getURL(`warning.html?${params.toString()}`) });
    } catch (_) {}
    return;
  }

  // Heuristic warning under Balanced/Custom: shown in badge and popup, logged once per host.
  if (!loggedWarningHosts.has(host)) {
    loggedWarningHosts.add(host);
    await logSecurityEvent("high", "PHISHING_WARNING", host, threat.reasons.join(" "));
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

if (chrome.webNavigation && chrome.webNavigation.onBeforeNavigate) {
  chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
    if (details.frameId !== 0 || !details.url || !/^https?:\/\//i.test(details.url)) return;
    const previousUrl = await getTabUrl(details.tabId);
    await saveTabUrl(details.tabId, details.url);
    await checkAndProtectNavigation(details.tabId, details.url, previousUrl);
  });
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const newUrl = changeInfo.url || (tab && tab.url);

  if (changeInfo.url && /^https?:\/\//i.test(changeInfo.url)) {
    const previousUrl = await getTabUrl(tabId);
    if (previousUrl !== changeInfo.url) {
      await saveTabUrl(tabId, changeInfo.url);
      await checkAndProtectNavigation(tabId, changeInfo.url, previousUrl);
    }
  } else if (!changeInfo.url && newUrl && /^https?:\/\//i.test(newUrl)) {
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
  recentNavChecks.delete(tabId);

  if (chrome.storage && chrome.storage.session) {
    try {
      await chrome.storage.session.remove([`headers_${tabId}`, `taburl_${tabId}`]);
    } catch (_) {}
  }

  await runSmartAutoCleanForUrl(closedUrl, tabId);
});

chrome.runtime.onInstalled.addListener(() => {
  syncNetworkRules();
});

chrome.runtime.onStartup.addListener(() => {
  syncNetworkRules();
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

  if (message.type === "SYNC_NETWORK_RULES") {
    syncNetworkRules()
      .then((status) => sendResponse(status))
      .catch((err) => sendResponse({ ok: false, error: err && err.message ? err.message : "Sync failed" }));
    return true;
  }

  if (message.type === "ALLOW_SESSION_HOST" && message.host) {
    removeTempBlockedHost(message.host)
      .then(() => syncNetworkRules())
      .then((status) => sendResponse(status))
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
