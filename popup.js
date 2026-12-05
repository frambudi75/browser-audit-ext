const EXPECTED_HEADERS = [
  {
    key: "content-security-policy",
    label: "CSP",
    desc: "Membatasi sumber skrip dan resource untuk mencegah serangan XSS."
  },
  {
    key: "strict-transport-security",
    label: "HSTS",
    desc: "Memaksa browser selalu memakai HTTPS agar tidak bisa di-downgrade ke HTTP."
  },
  {
    key: "x-frame-options",
    label: "X-Frame-Options",
    desc: "Mencegah halaman disematkan di iframe situs lain (anti-Clickjacking)."
  },
  {
    key: "x-content-type-options",
    label: "X-Content-Type",
    desc: "Mencegah browser menebak tipe MIME secara sembarangan (nosniff)."
  },
  {
    key: "referrer-policy",
    label: "Referrer-Policy",
    desc: "Mengontrol informasi URL asal yang dikirim saat berpindah ke situs lain."
  },
  {
    key: "permissions-policy",
    label: "Permissions-Policy",
    desc: "Membatasi akses fitur browser sensitif seperti kamera, mikrofon, dan lokasi."
  }
];

const SENSITIVE_NAME_RE = /session|sess|token|auth|sid|jwt|csrf|xsrf|login|secret|passwd|key|refresh|access/i;
const RISKY_EXT_PERMS = new Set([
  "cookies",
  "webRequest",
  "webRequestBlocking",
  "scripting",
  "history",
  "clipboardRead",
  "debugger"
]);
const BROAD_HOST_RE = /^(<all_urls>|\*:\/\/\*\/\*|https?:\/\/\*\/\*)$/i;

let currentTab = null;
let currentHostname = "";
let siteCookies = [];
let siteStorageItems = [];
let allCookies = [];
let filteredCookies = [];
let groupByDomain = false;
let selectedHeaderKey = null;
let protectionSettings = {
  autoCleanEnabled: false,
  badgeAlertEnabled: true,
  whitelistDomains: []
};

const $ = (id) => document.getElementById(id);

function setStatus(msg) {
  $("statusMsg").textContent = msg;
}

function showBanner(type, msg) {
  const banner = $("stateBanner");
  banner.className = `state-banner ${type}`;
  banner.textContent = msg;
  banner.hidden = false;
}

function hideBanner() {
  const banner = $("stateBanner");
  banner.hidden = true;
  banner.textContent = "";
}

function isSensitiveName(name) {
  return SENSITIVE_NAME_RE.test(name || "");
}

function isRiskyCookie(c) {
  return !c.httpOnly || !c.secure || c.sameSite === "unspecified" || c.sameSite === "no_restriction";
}

function buildCookieUrl(cookie) {
  const scheme = cookie.secure ? "https://" : "http://";
  const host = cookie.domain.startsWith(".") ? cookie.domain.slice(1) : cookie.domain;
  return `${scheme}${host}${cookie.path || "/"}`;
}

async function removeCookie(cookie) {
  await chrome.cookies.remove({
    url: buildCookieUrl(cookie),
    name: cookie.name,
    storeId: cookie.storeId
  });
}

function createBadge(text, variant) {
  const span = document.createElement("span");
  span.className = `badge ${variant}`;
  span.textContent = text;
  return span;
}

function renderCookieList(container, cookies, emptyMessage, onDelete) {
  container.textContent = "";

  if (!cookies.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = emptyMessage;
    container.appendChild(empty);
    return;
  }

  const maxRender = 150;
  const slice = cookies.slice(0, maxRender);

  for (const c of slice) {
    const card = document.createElement("div");
    card.className = "cookie-card";

    const top = document.createElement("div");
    top.className = "cookie-top";

    const meta = document.createElement("div");
    const nameEl = document.createElement("div");
    nameEl.className = "cookie-name";
    nameEl.textContent = c.name;

    const domainEl = document.createElement("div");
    domainEl.className = "cookie-domain";
    domainEl.textContent = `${c.domain}${c.path}`;

    meta.appendChild(nameEl);
    meta.appendChild(domainEl);

    const delBtn = document.createElement("button");
    delBtn.className = "btn-danger-sm";
    delBtn.type = "button";
    delBtn.textContent = "Hapus";
    delBtn.addEventListener("click", () => onDelete(c));

    top.appendChild(meta);
    top.appendChild(delBtn);

    const badges = document.createElement("div");
    badges.className = "badges";

    const sensitive = isSensitiveName(c.name);
    if (sensitive) {
      badges.appendChild(createBadge("Sesi/Token", "info"));
    }

    if (c.httpOnly) {
      badges.appendChild(createBadge("HttpOnly", "ok"));
    } else {
      badges.appendChild(createBadge("No HttpOnly", sensitive ? "danger" : "warn"));
    }

    if (c.secure) {
      badges.appendChild(createBadge("Secure", "ok"));
    } else {
      badges.appendChild(createBadge("No Secure", "danger"));
    }

    const sameSiteLabel = c.sameSite || "unspecified";
    const sameSiteVariant =
      sameSiteLabel === "strict" || sameSiteLabel === "lax" ? "ok" : "warn";
    badges.appendChild(createBadge(`SameSite: ${sameSiteLabel}`, sameSiteVariant));

    if (c.session) {
      badges.appendChild(createBadge("Session", "info"));
    }

    card.appendChild(top);
    card.appendChild(badges);
    container.appendChild(card);
  }

  if (cookies.length > maxRender) {
    const more = document.createElement("div");
    more.className = "empty-state";
    more.textContent = `Menampilkan ${maxRender} dari ${cookies.length} cookie. Gunakan kolom pencarian atau aktifkan Grup Domain.`;
    container.appendChild(more);
  }
}

function renderGroupedCookies(container, cookies, emptyMessage) {
  container.textContent = "";

  if (!cookies.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = emptyMessage;
    container.appendChild(empty);
    return;
  }

  const groups = new Map();
  for (const c of cookies) {
    const dom = c.domain.replace(/^\./, "");
    if (!groups.has(dom)) groups.set(dom, []);
    groups.get(dom).push(c);
  }

  const sorted = Array.from(groups.entries()).sort((a, b) => b[1].length - a[1].length);

  for (const [dom, list] of sorted.slice(0, 120)) {
    const card = document.createElement("div");
    card.className = "cookie-card";

    const top = document.createElement("div");
    top.className = "cookie-top";

    const meta = document.createElement("div");
    const nameEl = document.createElement("div");
    nameEl.className = "cookie-name";
    nameEl.textContent = dom;

    const infoEl = document.createElement("div");
    infoEl.className = "cookie-domain";
    const riskyCount = list.filter(isRiskyCookie).length;
    infoEl.textContent = `${list.length} cookie (${riskyCount} berisiko)`;

    meta.appendChild(nameEl);
    meta.appendChild(infoEl);

    const delBtn = document.createElement("button");
    delBtn.className = "btn-danger-sm";
    delBtn.type = "button";
    delBtn.textContent = "Hapus Domain";
    delBtn.addEventListener("click", async () => {
      for (const c of list) {
        await removeCookie(c);
      }
      setStatus(`${list.length} cookie milik "${dom}" dihapus.`);
      await refreshAll();
    });

    top.appendChild(meta);
    top.appendChild(delBtn);

    const badges = document.createElement("div");
    badges.className = "badges";
    badges.appendChild(createBadge(`Total: ${list.length}`, "info"));
    if (riskyCount > 0) {
      badges.appendChild(createBadge(`Berisiko: ${riskyCount}`, "warn"));
    } else {
      badges.appendChild(createBadge("Semua Aman", "ok"));
    }
    if (list.some((c) => isSensitiveName(c.name) && !c.httpOnly)) {
      badges.appendChild(createBadge("Sesi No HttpOnly", "danger"));
    }

    card.appendChild(top);
    card.appendChild(badges);
    container.appendChild(card);
  }
}

async function inspectWebStorage(tabId) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    func: () => {
      const jwtRe = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
      const keyRe = /session|sess|token|auth|sid|jwt|csrf|xsrf|login|secret|passwd|key|refresh|access/i;
      const items = [];

      function scan(store, storageType) {
        try {
          for (let i = 0; i < store.length; i++) {
            const k = store.key(i);
            const v = store.getItem(k) || "";
            items.push({
              storageType,
              key: k,
              valueLength: v.length,
              sensitiveKey: keyRe.test(k),
              looksLikeJwt: jwtRe.test(v.trim())
            });
          }
        } catch (_) {}
      }

      scan(window.localStorage, "localStorage");
      scan(window.sessionStorage, "sessionStorage");
      return items;
    }
  });

  return (results && results[0] && results[0].result) || [];
}

async function removeStorageKey(tabId, storageType, key) {
  await chrome.scripting.executeScript({
    target: { tabId },
    args: [storageType, key],
    func: (type, k) => {
      if (type === "localStorage") window.localStorage.removeItem(k);
      if (type === "sessionStorage") window.sessionStorage.removeItem(k);
    }
  });
}

async function clearAllStorage(tabId) {
  await chrome.scripting.executeScript({
    target: { tabId },
    func: () => {
      window.localStorage.clear();
      window.sessionStorage.clear();
    }
  });
}

function renderStorageList(items) {
  const container = $("storageList");
  container.textContent = "";
  $("storageCount").textContent = String(items.length);
  $("btnClearStorage").disabled = items.length === 0;

  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "Tidak ada data di localStorage atau sessionStorage pada tab ini.";
    container.appendChild(empty);
    return;
  }

  for (const item of items.slice(0, 100)) {
    const card = document.createElement("div");
    card.className = "cookie-card";

    const top = document.createElement("div");
    top.className = "cookie-top";

    const meta = document.createElement("div");
    const nameEl = document.createElement("div");
    nameEl.className = "cookie-name";
    nameEl.textContent = item.key;

    const infoEl = document.createElement("div");
    infoEl.className = "cookie-domain";
    infoEl.textContent = `${item.storageType} (${item.valueLength} karakter)`;

    meta.appendChild(nameEl);
    meta.appendChild(infoEl);

    const delBtn = document.createElement("button");
    delBtn.className = "btn-danger-sm";
    delBtn.type = "button";
    delBtn.textContent = "Hapus";
    delBtn.addEventListener("click", async () => {
      if (!currentTab) return;
      await removeStorageKey(currentTab.id, item.storageType, item.key);
      setStatus(`Item "${item.key}" dihapus dari ${item.storageType}.`);
      await refreshAll();
    });

    top.appendChild(meta);
    top.appendChild(delBtn);

    const badges = document.createElement("div");
    badges.className = "badges";
    badges.appendChild(createBadge(item.storageType, "info"));

    if (item.looksLikeJwt) {
      badges.appendChild(createBadge("Terdeteksi JWT (Rentan XSS)", "danger"));
    } else if (item.sensitiveKey) {
      badges.appendChild(createBadge("Indikasi Token/Sesi (Rentan XSS)", "warn"));
    } else {
      badges.appendChild(createBadge("Data Umum", "ok"));
    }

    card.appendChild(top);
    card.appendChild(badges);
    container.appendChild(card);
  }
}

function calculateScore(isHttps, headerMap, cookies, storageItems) {
  let score = 0;
  if (isHttps) score += 30;

  let headerHits = 0;
  for (const h of EXPECTED_HEADERS) {
    if (headerMap[h.key] !== undefined) headerHits++;
  }
  score += Math.round((headerHits / EXPECTED_HEADERS.length) * 40);

  if (cookies.length === 0) {
    score += 30;
  } else {
    const safeCount = cookies.filter((c) => c.httpOnly && c.secure).length;
    score += Math.round((safeCount / cookies.length) * 30);
  }

  const hasJwtInStorage = storageItems.some((i) => i.looksLikeJwt);
  if (hasJwtInStorage) score -= 10;

  return Math.max(0, Math.min(100, score));
}

function renderHeaders(headerMap) {
  const container = $("headersList");
  const detailBox = $("headerDetail");
  container.textContent = "";
  detailBox.hidden = true;
  selectedHeaderKey = null;
  let presentCount = 0;

  for (const h of EXPECTED_HEADERS) {
    const present = headerMap && headerMap[h.key] !== undefined;
    if (present) presentCount++;

    const item = document.createElement("button");
    item.type = "button";
    item.className = "header-item";

    const name = document.createElement("span");
    name.className = "header-name";
    name.textContent = h.label;

    const state = document.createElement("span");
    state.className = `header-state ${present ? "ok" : "missing"}`;
    state.textContent = present ? "Ada" : "Tidak ada";

    item.appendChild(name);
    item.appendChild(state);

    item.addEventListener("click", () => {
      container.querySelectorAll(".header-item").forEach((el) => el.classList.remove("selected"));
      if (selectedHeaderKey === h.key) {
        selectedHeaderKey = null;
        detailBox.hidden = true;
        return;
      }
      selectedHeaderKey = h.key;
      item.classList.add("selected");
      detailBox.textContent = "";

      const title = document.createElement("strong");
      title.textContent = `${h.label} (${present ? "Terpasang" : "Belum Terpasang"})`;
      const desc = document.createElement("span");
      desc.textContent = h.desc;
      detailBox.appendChild(title);
      detailBox.appendChild(desc);

      if (present) {
        const val = document.createElement("code");
        val.textContent = headerMap[h.key] || "(nilai kosong)";
        detailBox.appendChild(val);
      }
      detailBox.hidden = false;
    });

    container.appendChild(item);
  }

  $("headerCount").textContent = `${presentCount}/${EXPECTED_HEADERS.length}`;
}

async function loadSiteAudit() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTab = tabs[0] || null;

  if (!currentTab || !currentTab.url || !/^https?:\/\//i.test(currentTab.url)) {
    currentHostname = "";
    $("btnWhitelistCurrent").disabled = true;
    $("siteDomain").textContent = "Halaman Internal Browser";
    $("siteProto").textContent = "Buka situs HTTP atau HTTPS untuk menjalankan audit.";
    $("siteProto").className = "site-proto";
    $("scoreValue").textContent = "-";
    $("scoreBox").className = "score-box";
    renderHeaders({});
    siteCookies = [];
    siteStorageItems = [];
    $("siteCookieCount").textContent = "0";
    $("btnClearSite").disabled = true;
    renderCookieList(
      $("siteCookiesList"),
      [],
      "Halaman internal browser tidak memiliki cookie web. Buka tab website biasa untuk mengaudit cookie situs.",
      async () => {}
    );
    renderStorageList([]);
    return;
  }

  const parsed = new URL(currentTab.url);
  currentHostname = parsed.hostname;
  $("btnWhitelistCurrent").disabled = false;

  const isHttps = parsed.protocol === "https:";
  $("siteDomain").textContent = parsed.hostname;
  $("siteProto").textContent = isHttps
    ? "HTTPS (Koneksi Terenkripsi)"
    : "HTTP Tidak Terenkripsi (Rentan Penyadapan)";
  $("siteProto").className = `site-proto ${isHttps ? "proto-ok" : "proto-bad"}`;

  let headerMap = {};
  try {
    const resp = await chrome.runtime.sendMessage({
      type: "GET_TAB_HEADERS",
      tabId: currentTab.id
    });
    if (resp && resp.data && resp.data.headers) {
      headerMap = resp.data.headers;
    }
  } catch (_) {}

  renderHeaders(headerMap);

  siteCookies = await chrome.cookies.getAll({ url: currentTab.url });
  $("siteCookieCount").textContent = String(siteCookies.length);
  $("btnClearSite").disabled = siteCookies.length === 0;

  try {
    siteStorageItems = await inspectWebStorage(currentTab.id);
    renderStorageList(siteStorageItems);
  } catch (_) {
    siteStorageItems = [];
    $("storageCount").textContent = "0";
    $("btnClearStorage").disabled = true;
    const container = $("storageList");
    container.textContent = "";
    const msg = document.createElement("div");
    msg.className = "empty-state";
    msg.textContent = "Web Storage tidak dapat diakses pada halaman ini karena pembatasan izin browser.";
    container.appendChild(msg);
  }

  const score = calculateScore(isHttps, headerMap, siteCookies, siteStorageItems);
  $("scoreValue").textContent = String(score);
  $("scoreBox").className = `score-box ${
    score >= 75 ? "score-good" : score >= 45 ? "score-mid" : "score-low"
  }`;

  const emptySiteMsg =
    "Situs ini belum menyimpan cookie di profil browser Anda. Jika header HTTP masih 0/6, muat ulang halaman (F5) satu kali.";

  renderCookieList($("siteCookiesList"), siteCookies, emptySiteMsg, async (cookie) => {
    await removeCookie(cookie);
    setStatus(`Cookie "${cookie.name}" dihapus.`);
    await refreshAll();
  });
}

function applyAllFilter() {
  const q = $("searchInput").value.trim().toLowerCase();
  const mode = $("filterSelect").value;

  filteredCookies = allCookies.filter((c) => {
    const matchText =
      !q ||
      c.name.toLowerCase().includes(q) ||
      c.domain.toLowerCase().includes(q);
    if (!matchText) return false;

    if (mode === "risky") return isRiskyCookie(c);
    if (mode === "sensitive") return isSensitiveName(c.name);
    if (mode === "insecure") return !c.secure;
    return true;
  });

  $("btnClearFiltered").disabled = filteredCookies.length === 0;

  const emptyAllMsg = allCookies.length === 0
    ? "Belum ada cookie yang tersimpan di profil browser ini."
    : "Tidak ada cookie yang cocok dengan kata kunci atau filter saat ini. Ubah pencarian atau pilih filter 'Semua'.";

  if (groupByDomain) {
    renderGroupedCookies($("allCookiesList"), filteredCookies, emptyAllMsg);
  } else {
    renderCookieList($("allCookiesList"), filteredCookies, emptyAllMsg, async (cookie) => {
      await removeCookie(cookie);
      setStatus(`Cookie "${cookie.name}" dihapus.`);
      await refreshAll();
    });
  }
}

async function loadAllCookies() {
  allCookies = await chrome.cookies.getAll({});
  $("statTotal").textContent = String(allCookies.length);
  $("statNoHttpOnly").textContent = String(allCookies.filter((c) => !c.httpOnly).length);
  $("statNoSecure").textContent = String(allCookies.filter((c) => !c.secure).length);
  applyAllFilter();
}

async function loadExtensionsAudit() {
  const container = $("extensionsList");
  container.textContent = "";

  if (!chrome.management || !chrome.management.getAll) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "Izin management belum aktif. Muat ulang extension di chrome://extensions.";
    container.appendChild(empty);
    return;
  }

  const all = await chrome.management.getAll();
  const exts = all.filter((item) => item.type === "extension");

  const enabledExts = exts.filter((e) => e.enabled);
  const cookieExts = enabledExts.filter((e) => (e.permissions || []).includes("cookies"));
  const broadExts = enabledExts.filter((e) =>
    (e.hostPermissions || []).some((h) => BROAD_HOST_RE.test(h))
  );

  $("extTotal").textContent = String(enabledExts.length);
  $("extCookieAccess").textContent = String(cookieExts.length);
  $("extBroadHost").textContent = String(broadExts.length);

  if (!exts.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "Tidak ada extension terpasang yang ditemukan.";
    container.appendChild(empty);
    return;
  }

  exts.sort((a, b) => {
    if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
    const aRisk = (a.permissions || []).filter((p) => RISKY_EXT_PERMS.has(p)).length;
    const bRisk = (b.permissions || []).filter((p) => RISKY_EXT_PERMS.has(p)).length;
    return bRisk - aRisk;
  });

  for (const ext of exts) {
    const card = document.createElement("div");
    card.className = "cookie-card";

    const top = document.createElement("div");
    top.className = "cookie-top";

    const meta = document.createElement("div");
    const nameEl = document.createElement("div");
    nameEl.className = "ext-title";
    nameEl.textContent = `${ext.name} (v${ext.version})`;

    const idEl = document.createElement("div");
    idEl.className = "cookie-domain";
    idEl.textContent = ext.id === chrome.runtime.id ? `${ext.id} (Extension ini)` : ext.id;

    meta.appendChild(nameEl);
    meta.appendChild(idEl);

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = ext.enabled ? "btn-danger-sm" : "btn-secondary-sm";
    toggleBtn.textContent = ext.enabled ? "Nonaktifkan" : "Aktifkan";
    toggleBtn.disabled = ext.id === chrome.runtime.id;
    toggleBtn.addEventListener("click", async () => {
      await chrome.management.setEnabled(ext.id, !ext.enabled);
      setStatus(`Extension "${ext.name}" ${ext.enabled ? "dinonaktifkan" : "diaktifkan"}.`);
      await loadExtensionsAudit();
    });

    top.appendChild(meta);
    top.appendChild(toggleBtn);

    const badges = document.createElement("div");
    badges.className = "badges";
    badges.appendChild(createBadge(ext.enabled ? "Aktif" : "Nonaktif", ext.enabled ? "info" : "warn"));

    const perms = ext.permissions || [];
    const hosts = ext.hostPermissions || [];
    const hasCookies = perms.includes("cookies");
    const hasBroadHost = hosts.some((h) => BROAD_HOST_RE.test(h));
    const otherRisky = perms.filter((p) => RISKY_EXT_PERMS.has(p) && p !== "cookies");

    if (hasCookies) {
      badges.appendChild(createBadge("Izin: cookies", "danger"));
    }
    if (hasBroadHost) {
      badges.appendChild(createBadge("Akses: Semua Situs", "danger"));
    }
    for (const p of otherRisky.slice(0, 3)) {
      badges.appendChild(createBadge(`Izin: ${p}`, "warn"));
    }
    if (!hasCookies && !hasBroadHost && otherRisky.length === 0) {
      badges.appendChild(createBadge("Izin Terbatas", "ok"));
    }

    card.appendChild(top);
    card.appendChild(badges);
    container.appendChild(card);
  }
}

async function loadProtectionSettings() {
  const defaults = {
    autoCleanEnabled: false,
    badgeAlertEnabled: true,
    whitelistDomains: []
  };
  const res = await chrome.storage.local.get(defaults);
  protectionSettings = {
    autoCleanEnabled: Boolean(res.autoCleanEnabled),
    badgeAlertEnabled: Boolean(res.badgeAlertEnabled),
    whitelistDomains: Array.isArray(res.whitelistDomains) ? res.whitelistDomains : []
  };

  $("toggleAutoClean").checked = protectionSettings.autoCleanEnabled;
  $("labelAutoClean").textContent = protectionSettings.autoCleanEnabled ? "Aktif" : "Mati";

  $("toggleBadge").checked = protectionSettings.badgeAlertEnabled;
  $("labelBadge").textContent = protectionSettings.badgeAlertEnabled ? "Aktif" : "Mati";

  renderWhitelist();
}

function renderWhitelist() {
  const list = $("whitelistList");
  list.textContent = "";
  const domains = protectionSettings.whitelistDomains;
  $("whitelistCount").textContent = String(domains.length);

  if (!domains.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "Whitelist masih kosong. Tambahkan domain tepercaya (misalnya akun kerja atau bank) sebelum mengaktifkan Auto-Clean.";
    list.appendChild(empty);
    return;
  }

  for (const domain of domains) {
    const card = document.createElement("div");
    card.className = "cookie-card";

    const top = document.createElement("div");
    top.className = "cookie-top";

    const nameEl = document.createElement("div");
    nameEl.className = "cookie-name";
    nameEl.textContent = domain;

    const delBtn = document.createElement("button");
    delBtn.className = "btn-danger-sm";
    delBtn.type = "button";
    delBtn.textContent = "Hapus";
    delBtn.addEventListener("click", async () => {
      protectionSettings.whitelistDomains = protectionSettings.whitelistDomains.filter(
        (d) => d !== domain
      );
      await chrome.storage.local.set({ whitelistDomains: protectionSettings.whitelistDomains });
      renderWhitelist();
      setStatus(`"${domain}" dihapus dari whitelist.`);
    });

    top.appendChild(nameEl);
    top.appendChild(delBtn);
    card.appendChild(top);
    list.appendChild(card);
  }
}

async function addDomainToWhitelist(raw) {
  const clean = raw.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/^\.+/, "");
  if (!clean || !clean.includes(".")) {
    setStatus("Masukkan nama domain yang valid, misalnya github.com.");
    return;
  }
  if (!protectionSettings.whitelistDomains.includes(clean)) {
    protectionSettings.whitelistDomains.push(clean);
    protectionSettings.whitelistDomains.sort();
    await chrome.storage.local.set({ whitelistDomains: protectionSettings.whitelistDomains });
    renderWhitelist();
    setStatus(`"${clean}" ditambahkan ke whitelist.`);
  } else {
    setStatus(`"${clean}" sudah ada di whitelist.`);
  }
}

async function refreshAll() {
  showBanner("loading", "Memeriksa cookie, web storage, header, dan ekstensi...");
  setStatus("Memuat ulang audit...");
  try {
    await Promise.all([
      loadSiteAudit(),
      loadAllCookies(),
      loadExtensionsAudit(),
      loadProtectionSettings()
    ]);
    if (currentTab && currentTab.id) {
      chrome.runtime.sendMessage({ type: "REFRESH_BADGE", tabId: currentTab.id }).catch(() => {});
    }
    hideBanner();
    setStatus("Audit selesai.");
  } catch (err) {
    showBanner("error", `Gagal memuat data audit: ${err && err.message ? err.message : "Kesalahan tidak diketahui"}. Coba muat ulang.`);
    setStatus("Terjadi kesalahan saat audit.");
  }
}

function setupTabs() {
  const buttons = Array.from(document.querySelectorAll(".tab-btn"));

  function activateTab(btn) {
    buttons.forEach((b) => {
      b.classList.remove("active");
      b.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));

    btn.classList.add("active");
    btn.setAttribute("aria-selected", "true");
    $(`tab-${btn.dataset.tab}`).classList.add("active");
  }

  buttons.forEach((btn, idx) => {
    btn.addEventListener("click", () => activateTab(btn));
    btn.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        const nextIdx = e.key === "ArrowRight"
          ? (idx + 1) % buttons.length
          : (idx - 1 + buttons.length) % buttons.length;
        buttons[nextIdx].focus();
        activateTab(buttons[nextIdx]);
      }
    });
  });
}

async function initTheme() {
  let theme = "light";
  try {
    const res = await chrome.storage.local.get("auditTheme");
    if (res && (res.auditTheme === "dark" || res.auditTheme === "light")) {
      theme = res.auditTheme;
    }
  } catch (_) {}
  applyTheme(theme);

  $("btnTheme").addEventListener("click", async () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
    try {
      await chrome.storage.local.set({ auditTheme: next });
    } catch (_) {}
  });
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  $("btnTheme").textContent = theme === "dark" ? "Terang" : "Gelap";
}

document.addEventListener("DOMContentLoaded", async () => {
  await initTheme();
  setupTabs();

  $("btnRefresh").addEventListener("click", refreshAll);
  $("searchInput").addEventListener("input", applyAllFilter);
  $("filterSelect").addEventListener("change", applyAllFilter);

  $("btnGroupView").addEventListener("click", () => {
    groupByDomain = !groupByDomain;
    $("btnGroupView").classList.toggle("active-tool", groupByDomain);
    $("btnGroupView").textContent = groupByDomain ? "Daftar Cookie" : "Grup Domain";
    applyAllFilter();
  });

  $("btnClearSite").addEventListener("click", async () => {
    if (!siteCookies.length) return;
    try {
      for (const c of siteCookies) {
        await removeCookie(c);
      }
      setStatus(`${siteCookies.length} cookie situs ini dihapus.`);
      await refreshAll();
    } catch (err) {
      showBanner("error", `Gagal menghapus cookie situs: ${err.message}`);
    }
  });

  $("btnClearStorage").addEventListener("click", async () => {
    if (!currentTab || !siteStorageItems.length) return;
    try {
      await clearAllStorage(currentTab.id);
      setStatus("localStorage dan sessionStorage situs ini dibersihkan.");
      await refreshAll();
    } catch (err) {
      showBanner("error", `Gagal membersihkan Web Storage: ${err.message}`);
    }
  });

  $("btnClearFiltered").addEventListener("click", async () => {
    if (!filteredCookies.length) return;
    try {
      const count = filteredCookies.length;
      for (const c of filteredCookies) {
        await removeCookie(c);
      }
      setStatus(`${count} cookie hasil filter dihapus.`);
      await refreshAll();
    } catch (err) {
      showBanner("error", `Gagal menghapus cookie: ${err.message}`);
    }
  });

  $("btnExport").addEventListener("click", () => {
    const report = {
      exportedAt: new Date().toISOString(),
      note: "Nilai cookie dan token sengaja tidak disertakan demi keamanan.",
      totalCookies: filteredCookies.length,
      cookies: filteredCookies.map((c) => ({
        domain: c.domain,
        path: c.path,
        name: c.name,
        httpOnly: c.httpOnly,
        secure: c.secure,
        sameSite: c.sameSite,
        session: c.session,
        sensitiveName: isSensitiveName(c.name)
      }))
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cookie-audit-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setStatus("Laporan audit JSON diunduh.");
  });

  $("toggleAutoClean").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    protectionSettings.autoCleanEnabled = enabled;
    $("labelAutoClean").textContent = enabled ? "Aktif" : "Mati";
    await chrome.storage.local.set({ autoCleanEnabled: enabled });
    setStatus(enabled ? "Auto-Clean saat tab ditutup diaktifkan." : "Auto-Clean dimatikan.");
  });

  $("toggleBadge").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    protectionSettings.badgeAlertEnabled = enabled;
    $("labelBadge").textContent = enabled ? "Aktif" : "Mati";
    await chrome.storage.local.set({ badgeAlertEnabled: enabled });
    if (currentTab && currentTab.id) {
      chrome.runtime.sendMessage({ type: "REFRESH_BADGE", tabId: currentTab.id }).catch(() => {});
    }
    setStatus(enabled ? "Badge peringatan ikon diaktifkan." : "Badge peringatan ikon dimatikan.");
  });

  $("btnWhitelistCurrent").addEventListener("click", async () => {
    if (currentHostname) {
      await addDomainToWhitelist(currentHostname);
    }
  });

  $("whitelistForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const val = $("whitelistInput").value;
    await addDomainToWhitelist(val);
    $("whitelistInput").value = "";
  });

  await refreshAll();
});
