const EXPECTED_HEADERS = [
  {
    key: "content-security-policy",
    label: "CSP",
    descId: "Membatasi sumber skrip dan resource untuk mencegah serangan XSS.",
    descEn: "Restricts script and resource origins to mitigate XSS attacks."
  },
  {
    key: "strict-transport-security",
    label: "HSTS",
    descId: "Memaksa browser selalu memakai HTTPS agar tidak bisa di-downgrade ke HTTP.",
    descEn: "Forces HTTPS connections to prevent protocol downgrade attacks."
  },
  {
    key: "x-frame-options",
    label: "X-Frame-Options",
    descId: "Mencegah halaman disematkan di iframe situs lain (anti-Clickjacking).",
    descEn: "Prevents the page from being embedded in iframes (anti-clickjacking)."
  },
  {
    key: "x-content-type-options",
    label: "X-Content-Type",
    descId: "Mencegah browser menebak tipe MIME secara sembarangan (nosniff).",
    descEn: "Prevents MIME-type sniffing by the browser (nosniff)."
  },
  {
    key: "referrer-policy",
    label: "Referrer-Policy",
    descId: "Mengontrol informasi URL asal yang dikirim saat berpindah ke situs lain.",
    descEn: "Controls how much referrer URL information is sent across origins."
  },
  {
    key: "permissions-policy",
    label: "Permissions-Policy",
    descId: "Membatasi akses fitur browser sensitif seperti kamera, mikrofon, dan lokasi.",
    descEn: "Restricts access to sensitive browser features like camera, mic, and location."
  }
];

const SENSITIVE_NAME_RE = /session|sess|token|auth|sid|jwt|csrf|xsrf|login|secret|passwd|key|refresh|access/i;
const TRACKER_NAME_RE = /^(_ga|_gid|_gat|_fbp|_fbc|_tt_|_uetsid|_uetvid|_clck|_clsk|_hj|__utm|mp_|ajs_|amplitude_|_pin_unauth|_gcl_)/i;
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

const I18N = {
  id: {
    subtitle: "Audit lokal & Protection Mode",
    refresh: "Muat Ulang",
    tabSite: "Situs Aktif",
    tabAll: "Cookie",
    tabExt: "Ekstensi",
    tabProtect: "Proteksi",
    tabEvents: "Events",
    copyAudit: "Salin Laporan (MD)",
    score: "Skor",
    hdrHttp: "Header Keamanan HTTP (klik untuk detail)",
    hdrSiteCookies: "Cookie Situs Ini",
    clearAll: "Hapus Semua",
    clean: "Bersihkan",
    hdrScripts: "Skrip Eksternal (Third-Party)",
    statTotal: "Total Cookie",
    statNoHttp: "Tanpa HttpOnly",
    statNoSec: "Tanpa Secure",
    searchPh: "Cari domain atau nama cookie...",
    optAll: "Semua",
    optRisky: "Berisiko (Tanpa HttpOnly/Secure)",
    optSensitive: "Indikasi Sesi/Token",
    optTracker: "Tracker / Analytics",
    optInsecure: "Tanpa Secure (HTTP)",
    clearFilter: "Hapus Filter",
    clearTrackers: "Hapus Tracker",
    groupDomain: "Grup Domain",
    listCookie: "Daftar Cookie",
    extTotal: "Ekstensi Aktif",
    extCookie: "Akses Cookie",
    extBroad: "Akses Semua Situs",
    hdrExtAudit: "Audit Izin Ekstensi Terpasang",
    titlePolicy: "Kebijakan Proteksi (Protection Policy)",
    descPolicy: "Balanced: seimbang. Strict: Auto-Clean aktif + deteksi phishing ketat. Custom: atur manual.",
    titlePhishing: "Deteksi Link Phishing & Domain Berbahaya",
    descPhishing: "Peringatkan saat membuka domain Punycode (xn--), spoofing @, tiruan brand, atau blocklist.",
    titleNetwork: "Blokir Tracker Jaringan (DNR)",
    descNetwork: "Blokir request ke domain pelacak pihak ketiga secara langsung (dikecualikan untuk Whitelist).",
    titleAutoClean: "Smart Auto-Clean Cookie",
    descAutoClean: "Menghapus cookie saat tab ditutup/pindah hanya jika tidak ada tab subdomain lain yang masih memakainya (kecuali Whitelist).",
    titleBadge: "Badge Indikator 4-Level",
    descBadge: "Hijau (OK), Kuning (risiko rendah), Oranye (risiko tinggi), Merah (ancaman kritis).",
    hdrWhitelist: "Whitelist Domain",
    addCurrentSite: "Tambah Situs Aktif",
    whitelistPh: "Contoh: github.com atau mail.google.com",
    add: "Tambah",
    hdrBlocklist: "Blocklist Domain Berbahaya",
    blocklistPh: "Tambah domain mencurigakan, misal: evil-phish.xyz",
    block: "Blokir",
    clearEvents: "Bersihkan Log",
    exportEvents: "Export Events JSON",
    hdrConfigBackup: "Backup & Restore Pengaturan",
    exportConfig: "Export Config JSON",
    importConfig: "Import Config JSON",
    on: "Aktif",
    off: "Mati",
    themeLight: "Terang",
    themeDark: "Gelap"
  },
  en: {
    subtitle: "Local audit & Protection Mode",
    refresh: "Refresh",
    tabSite: "Active Site",
    tabAll: "Cookies",
    tabExt: "Extensions",
    tabProtect: "Protection",
    tabEvents: "Events",
    copyAudit: "Copy Report (MD)",
    score: "Score",
    hdrHttp: "HTTP Security Headers (click for details)",
    hdrSiteCookies: "Site Cookies",
    clearAll: "Delete All",
    clean: "Clear",
    hdrScripts: "External Scripts (Third-Party)",
    statTotal: "Total Cookies",
    statNoHttp: "No HttpOnly",
    statNoSec: "No Secure",
    searchPh: "Search domain or cookie name...",
    optAll: "All",
    optRisky: "Risky (No HttpOnly/Secure)",
    optSensitive: "Session / Token",
    optTracker: "Tracker / Analytics",
    optInsecure: "No Secure (HTTP)",
    clearFilter: "Delete Filtered",
    clearTrackers: "Delete Trackers",
    groupDomain: "Group by Domain",
    listCookie: "Cookie List",
    extTotal: "Active Extensions",
    extCookie: "Cookie Access",
    extBroad: "All Sites Access",
    hdrExtAudit: "Installed Extensions Permission Audit",
    titlePolicy: "Protection Policy",
    descPolicy: "Balanced: standard protection. Strict: Auto-Clean on + strict phishing rules. Custom: manual toggles.",
    titlePhishing: "Phishing & Malicious Domain Detection",
    descPhishing: "Warn on Punycode (xn--), '@' authority spoofing, brand impersonation, or blocklist matches.",
    titleNetwork: "Network Tracker Blocker (DNR)",
    descNetwork: "Block requests to third-party tracking domains at the network layer (Whitelisted sites exempted).",
    titleAutoClean: "Smart Auto-Clean Cookies",
    descAutoClean: "Removes cookies on tab close/navigation only when no other open subdomain tab shares them (except Whitelist).",
    titleBadge: "4-Level Indicator Badge",
    descBadge: "Green (OK), Yellow (low risk), Orange (high risk), Red (critical threat).",
    hdrWhitelist: "Domain Whitelist",
    addCurrentSite: "Add Active Site",
    whitelistPh: "e.g. github.com or mail.google.com",
    add: "Add",
    hdrBlocklist: "Malicious Domain Blocklist",
    blocklistPh: "Add suspicious domain, e.g. evil-phish.xyz",
    block: "Block",
    clearEvents: "Clear Log",
    exportEvents: "Export Events JSON",
    hdrConfigBackup: "Backup & Restore Settings",
    exportConfig: "Export Config JSON",
    importConfig: "Import Config JSON",
    on: "On",
    off: "Off",
    themeLight: "Light",
    themeDark: "Dark"
  }
};

let currentLang = "id";
let currentTab = null;
let currentHostname = "";
let lastSiteAudit = null;
let siteCookies = [];
let siteStorageItems = [];
let siteExternalScripts = [];
let allCookies = [];
let filteredCookies = [];
let securityEvents = [];
let groupByDomain = false;
let selectedHeaderKey = null;
let protectionSettings = {
  policyMode: "balanced",
  autoCleanEnabled: false,
  badgeAlertEnabled: true,
  phishingGuardEnabled: true,
  whitelistDomains: [],
  customBlocklist: []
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

function isTrackerCookie(c) {
  return TRACKER_NAME_RE.test(c.name || "");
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
    delBtn.textContent = currentLang === "en" ? "Delete" : "Hapus";
    delBtn.addEventListener("click", () => onDelete(c));

    top.appendChild(meta);
    top.appendChild(delBtn);

    const badges = document.createElement("div");
    badges.className = "badges";

    const sensitive = isSensitiveName(c.name);
    if (sensitive) {
      badges.appendChild(createBadge(currentLang === "en" ? "Session/Token" : "Sesi/Token", "info"));
    }
    if (isTrackerCookie(c)) {
      badges.appendChild(createBadge("Tracker", "warn"));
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
    more.textContent = currentLang === "en"
      ? `Showing ${maxRender} of ${cookies.length} cookies. Use search or Group by Domain.`
      : `Menampilkan ${maxRender} dari ${cookies.length} cookie. Gunakan kolom pencarian atau aktifkan Grup Domain.`;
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
    infoEl.textContent = currentLang === "en"
      ? `${list.length} cookies (${riskyCount} risky)`
      : `${list.length} cookie (${riskyCount} berisiko)`;

    meta.appendChild(nameEl);
    meta.appendChild(infoEl);

    const delBtn = document.createElement("button");
    delBtn.className = "btn-danger-sm";
    delBtn.type = "button";
    delBtn.textContent = currentLang === "en" ? "Delete Domain" : "Hapus Domain";
    delBtn.addEventListener("click", async () => {
      for (const c of list) {
        await removeCookie(c);
      }
      setStatus(`${list.length} cookie (${dom}) deleted.`);
      await refreshAll();
    });

    top.appendChild(meta);
    top.appendChild(delBtn);

    const badges = document.createElement("div");
    badges.className = "badges";
    badges.appendChild(createBadge(`Total: ${list.length}`, "info"));
    if (riskyCount > 0) {
      badges.appendChild(createBadge(`${currentLang === "en" ? "Risky" : "Berisiko"}: ${riskyCount}`, "warn"));
    } else {
      badges.appendChild(createBadge(currentLang === "en" ? "All Safe" : "Semua Aman", "ok"));
    }
    if (list.some((c) => isSensitiveName(c.name) && !c.httpOnly)) {
      badges.appendChild(createBadge("Session No HttpOnly", "danger"));
    }

    card.appendChild(top);
    card.appendChild(badges);
    container.appendChild(card);
  }
}

async function inspectPageSecurity(tabId) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    func: () => {
      const jwtRe = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
      const keyRe = /session|sess|token|auth|sid|jwt|csrf|xsrf|login|secret|passwd|key|refresh|access/i;
      const storageItems = [];

      function scan(store, storageType) {
        try {
          for (let i = 0; i < store.length; i++) {
            const k = store.key(i);
            const v = store.getItem(k) || "";
            storageItems.push({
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

      const scriptHosts = new Map();
      const pageHost = window.location.hostname;
      document.querySelectorAll("script[src]").forEach((el) => {
        try {
          const u = new URL(el.src, window.location.href);
          if (u.hostname && u.hostname !== pageHost) {
            const existing = scriptHosts.get(u.hostname) || { host: u.hostname, count: 0, mixedContent: false };
            existing.count += 1;
            if (u.protocol === "http:") existing.mixedContent = true;
            scriptHosts.set(u.hostname, existing);
          }
        } catch (_) {}
      });

      return {
        storageItems,
        externalScripts: Array.from(scriptHosts.values())
      };
    }
  });

  return (results && results[0] && results[0].result) || { storageItems: [], externalScripts: [] };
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
    empty.textContent = currentLang === "en"
      ? "No data in localStorage or sessionStorage on this tab."
      : "Tidak ada data di localStorage atau sessionStorage pada tab ini.";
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
    infoEl.textContent = `${item.storageType} (${item.valueLength} chars)`;

    meta.appendChild(nameEl);
    meta.appendChild(infoEl);

    const delBtn = document.createElement("button");
    delBtn.className = "btn-danger-sm";
    delBtn.type = "button";
    delBtn.textContent = currentLang === "en" ? "Delete" : "Hapus";
    delBtn.addEventListener("click", async () => {
      if (!currentTab) return;
      await removeStorageKey(currentTab.id, item.storageType, item.key);
      setStatus(`"${item.key}" deleted from ${item.storageType}.`);
      await refreshAll();
    });

    top.appendChild(meta);
    top.appendChild(delBtn);

    const badges = document.createElement("div");
    badges.className = "badges";
    badges.appendChild(createBadge(item.storageType, "info"));

    if (item.looksLikeJwt) {
      badges.appendChild(createBadge("JWT Detected (XSS Risk)", "danger"));
    } else if (item.sensitiveKey) {
      badges.appendChild(createBadge("Token/Session Key (XSS Risk)", "warn"));
    } else {
      badges.appendChild(createBadge(currentLang === "en" ? "General Data" : "Data Umum", "ok"));
    }

    card.appendChild(top);
    card.appendChild(badges);
    container.appendChild(card);
  }
}

function renderExternalScripts(scripts) {
  const container = $("scriptsList");
  container.textContent = "";
  $("scriptsCount").textContent = String(scripts.length);

  if (!scripts.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = currentLang === "en"
      ? "No third-party external scripts detected on this page."
      : "Tidak ada skrip eksternal (third-party) yang terdeteksi di halaman ini.";
    container.appendChild(empty);
    return;
  }

  for (const s of scripts.slice(0, 60)) {
    const card = document.createElement("div");
    card.className = "cookie-card";

    const top = document.createElement("div");
    top.className = "cookie-top";

    const nameEl = document.createElement("div");
    nameEl.className = "cookie-name";
    nameEl.textContent = s.host;

    const countEl = document.createElement("span");
    countEl.className = "meta-count";
    countEl.textContent = `${s.count} script`;

    top.appendChild(nameEl);
    top.appendChild(countEl);

    const badges = document.createElement("div");
    badges.className = "badges";
    badges.appendChild(createBadge("Third-Party", "info"));
    if (s.mixedContent) {
      badges.appendChild(createBadge("HTTP (Mixed Content!)", "danger"));
    } else {
      badges.appendChild(createBadge("HTTPS", "ok"));
    }

    card.appendChild(top);
    card.appendChild(badges);
    container.appendChild(card);
  }
}

function calculateScore(isHttps, headerMap, cookies, storageItems, scripts) {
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

  if (storageItems.some((i) => i.looksLikeJwt)) score -= 10;
  if (scripts.some((s) => s.mixedContent)) score -= 10;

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
    state.textContent = present
      ? (currentLang === "en" ? "Present" : "Ada")
      : (currentLang === "en" ? "Missing" : "Tidak ada");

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
      title.textContent = `${h.label} (${present ? (currentLang === "en" ? "Present" : "Terpasang") : (currentLang === "en" ? "Missing" : "Belum Terpasang")})`;
      const desc = document.createElement("span");
      desc.textContent = currentLang === "en" ? h.descEn : h.descId;
      detailBox.appendChild(title);
      detailBox.appendChild(desc);

      if (present) {
        const val = document.createElement("code");
        val.textContent = headerMap[h.key] || "(empty value)";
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
    lastSiteAudit = null;
    $("btnCopyAudit").disabled = true;
    $("btnWhitelistCurrent").disabled = true;
    $("siteDomain").textContent = currentLang === "en" ? "Internal Browser Page" : "Halaman Internal Browser";
    $("siteProto").textContent = currentLang === "en"
      ? "Open an HTTP or HTTPS website to run the audit."
      : "Buka situs HTTP atau HTTPS untuk menjalankan audit.";
    $("siteProto").className = "site-proto";
    $("siteProtStatus").className = "badge info";
    $("siteProtStatus").textContent = currentLang === "en" ? "Protection: Standby" : "Proteksi: Standby";
    $("scoreValue").textContent = "-";
    $("scoreBox").className = "score-box";
    renderHeaders({});
    siteCookies = [];
    siteStorageItems = [];
    siteExternalScripts = [];
    $("siteCookieCount").textContent = "0";
    $("btnClearSite").disabled = true;
    renderCookieList(
      $("siteCookiesList"),
      [],
      currentLang === "en"
        ? "Internal browser pages do not store web cookies."
        : "Halaman internal browser tidak memiliki cookie web.",
      async () => {}
    );
    renderStorageList([]);
    renderExternalScripts([]);
    return;
  }

  const parsed = new URL(currentTab.url);
  currentHostname = parsed.hostname;
  $("btnWhitelistCurrent").disabled = false;

  const isHttps = parsed.protocol === "https:";
  $("siteDomain").textContent = parsed.hostname;
  $("siteProto").textContent = isHttps
    ? (currentLang === "en" ? "HTTPS (Encrypted)" : "HTTPS (Koneksi Terenkripsi)")
    : (currentLang === "en" ? "HTTP Unencrypted (Risky!)" : "HTTP Tidak Terenkripsi (Rentan Penyadapan)");
  $("siteProto").className = `site-proto ${isHttps ? "proto-ok" : "proto-bad"}`;

  try {
    const prot = await chrome.runtime.sendMessage({
      type: "GET_PROTECTION_STATUS",
      tabId: currentTab.id,
      url: currentTab.url
    });
    const badgeEl = $("siteProtStatus");
    badgeEl.title = "";
    if (prot && prot.threat && prot.threat.level === "critical") {
      badgeEl.className = "badge danger";
      badgeEl.textContent = currentLang === "en" ? "Protection: Threat Detected" : "Proteksi: Ancaman Terdeteksi";
      badgeEl.title = (prot.threat.reasons || [])[0] || "";
    } else if (prot && prot.threat && prot.threat.level === "high") {
      badgeEl.className = "badge warn";
      badgeEl.textContent = currentLang === "en" ? "Protection: Suspicious Domain" : "Proteksi: Domain Mencurigakan";
      badgeEl.title = (prot.threat.reasons || [])[0] || "";
    } else if (prot && prot.badge && (prot.badge.status === "high" || prot.badge.status === "low")) {
      badgeEl.className = "badge warn";
      badgeEl.textContent = currentLang === "en" ? "Protection: Warning" : "Proteksi: Peringatan";
      badgeEl.title = prot.badge.reason || "";
    } else {
      badgeEl.className = "badge ok";
      badgeEl.textContent = currentLang === "en" ? "Protection: Active (No Findings)" : "Proteksi: Aktif (Tanpa Temuan)";
    }
  } catch (_) {}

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
    const pageSec = await inspectPageSecurity(currentTab.id);
    siteStorageItems = pageSec.storageItems || [];
    siteExternalScripts = pageSec.externalScripts || [];
    renderStorageList(siteStorageItems);
    renderExternalScripts(siteExternalScripts);
  } catch (_) {
    siteStorageItems = [];
    siteExternalScripts = [];
    $("storageCount").textContent = "0";
    $("scriptsCount").textContent = "0";
    $("btnClearStorage").disabled = true;
  }

  const score = calculateScore(isHttps, headerMap, siteCookies, siteStorageItems, siteExternalScripts);
  $("scoreValue").textContent = String(score);
  $("scoreBox").className = `score-box ${
    score >= 75 ? "score-good" : score >= 45 ? "score-mid" : "score-low"
  }`;

  lastSiteAudit = {
    hostname: parsed.hostname,
    protocol: parsed.protocol,
    score,
    headerMap,
    cookies: siteCookies,
    storageItems: siteStorageItems,
    externalScripts: siteExternalScripts
  };
  $("btnCopyAudit").disabled = false;

  const emptySiteMsg = currentLang === "en"
    ? "No cookies stored for this site. If HTTP headers show 0/6, refresh the page (F5) once."
    : "Situs ini belum menyimpan cookie di profil browser Anda. Jika header HTTP masih 0/6, muat ulang halaman (F5) satu kali.";

  renderCookieList($("siteCookiesList"), siteCookies, emptySiteMsg, async (cookie) => {
    await removeCookie(cookie);
    setStatus(`Cookie "${cookie.name}" deleted.`);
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
    if (mode === "tracker") return isTrackerCookie(c);
    if (mode === "insecure") return !c.secure;
    return true;
  });

  $("btnClearFiltered").disabled = filteredCookies.length === 0;
  const trackerCount = allCookies.filter(isTrackerCookie).length;
  $("btnClearTrackers").disabled = trackerCount === 0;

  const emptyAllMsg = allCookies.length === 0
    ? (currentLang === "en" ? "No cookies stored in this browser profile." : "Belum ada cookie yang tersimpan di profil browser ini.")
    : (currentLang === "en" ? "No cookies match the current filter." : "Tidak ada cookie yang cocok dengan kata kunci atau filter saat ini.");

  if (groupByDomain) {
    renderGroupedCookies($("allCookiesList"), filteredCookies, emptyAllMsg);
  } else {
    renderCookieList($("allCookiesList"), filteredCookies, emptyAllMsg, async (cookie) => {
      await removeCookie(cookie);
      setStatus(`Cookie "${cookie.name}" deleted.`);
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
    empty.textContent = "Management API unavailable. Reload the extension.";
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
    idEl.textContent = ext.id === chrome.runtime.id ? `${ext.id} (Self)` : ext.id;

    meta.appendChild(nameEl);
    meta.appendChild(idEl);

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = ext.enabled ? "btn-danger-sm" : "btn-secondary-sm";
    toggleBtn.textContent = ext.enabled
      ? (currentLang === "en" ? "Disable" : "Nonaktifkan")
      : (currentLang === "en" ? "Enable" : "Aktifkan");
    toggleBtn.disabled = ext.id === chrome.runtime.id;
    toggleBtn.addEventListener("click", async () => {
      await chrome.management.setEnabled(ext.id, !ext.enabled);
      setStatus(`"${ext.name}" ${ext.enabled ? "disabled" : "enabled"}.`);
      await loadExtensionsAudit();
    });

    top.appendChild(meta);
    top.appendChild(toggleBtn);

    const badges = document.createElement("div");
    badges.className = "badges";
    badges.appendChild(createBadge(
      ext.enabled ? (currentLang === "en" ? "Active" : "Aktif") : (currentLang === "en" ? "Disabled" : "Nonaktif"),
      ext.enabled ? "info" : "warn"
    ));

    const perms = ext.permissions || [];
    const hosts = ext.hostPermissions || [];
    const hasCookies = perms.includes("cookies");
    const hasBroadHost = hosts.some((h) => BROAD_HOST_RE.test(h));
    const otherRisky = perms.filter((p) => RISKY_EXT_PERMS.has(p) && p !== "cookies");

    if (hasCookies) {
      badges.appendChild(createBadge("Perm: cookies", "danger"));
    }
    if (hasBroadHost) {
      badges.appendChild(createBadge("Host: All Sites", "danger"));
    }
    for (const p of otherRisky.slice(0, 3)) {
      badges.appendChild(createBadge(`Perm: ${p}`, "warn"));
    }
    if (!hasCookies && !hasBroadHost && otherRisky.length === 0) {
      badges.appendChild(createBadge(currentLang === "en" ? "Minimal Perms" : "Izin Terbatas", "ok"));
    }

    card.appendChild(top);
    card.appendChild(badges);
    container.appendChild(card);
  }
}

async function loadProtectionSettings() {
  const defaults = {
    policyMode: "balanced",
    autoCleanEnabled: false,
    badgeAlertEnabled: true,
    phishingGuardEnabled: true,
    networkBlockerEnabled: false,
    whitelistDomains: [],
    customBlocklist: [],
    lastDnrStatus: null
  };
  const res = await chrome.storage.local.get(defaults);
  protectionSettings = {
    policyMode: ["balanced", "strict", "custom"].includes(res.policyMode) ? res.policyMode : "balanced",
    autoCleanEnabled: Boolean(res.autoCleanEnabled),
    badgeAlertEnabled: Boolean(res.badgeAlertEnabled),
    phishingGuardEnabled: Boolean(res.phishingGuardEnabled),
    networkBlockerEnabled: Boolean(res.networkBlockerEnabled),
    whitelistDomains: Array.isArray(res.whitelistDomains) ? res.whitelistDomains : [],
    customBlocklist: Array.isArray(res.customBlocklist) ? res.customBlocklist : []
  };

  const t = I18N[currentLang];
  $("policySelect").value = protectionSettings.policyMode;

  $("togglePhishing").checked = protectionSettings.phishingGuardEnabled;
  $("labelPhishing").textContent = protectionSettings.phishingGuardEnabled ? t.on : t.off;

  const dnrFailed = res.lastDnrStatus && res.lastDnrStatus.ok === false;
  $("toggleNetworkBlocker").checked = protectionSettings.networkBlockerEnabled && !dnrFailed;
  $("labelNetworkBlocker").textContent = dnrFailed
    ? "Error"
    : (protectionSettings.networkBlockerEnabled ? t.on : t.off);
  if (dnrFailed && res.lastDnrStatus.error) {
    showBanner("error", `DNR Rule Error: ${res.lastDnrStatus.error}`);
  }

  $("toggleAutoClean").checked = protectionSettings.autoCleanEnabled;
  $("labelAutoClean").textContent = protectionSettings.autoCleanEnabled ? t.on : t.off;

  $("toggleBadge").checked = protectionSettings.badgeAlertEnabled;
  $("labelBadge").textContent = protectionSettings.badgeAlertEnabled ? t.on : t.off;

  renderDomainList($("whitelistList"), $("whitelistCount"), protectionSettings.whitelistDomains, "whitelistDomains",
    currentLang === "en"
      ? "Whitelist is empty. Add trusted domains before enabling Auto-Clean."
      : "Whitelist masih kosong. Tambahkan domain tepercaya sebelum mengaktifkan Auto-Clean."
  );

  renderDomainList($("blocklistList"), $("blocklistCount"), protectionSettings.customBlocklist, "customBlocklist",
    currentLang === "en"
      ? "Custom blocklist is empty. Built-in phishing rules remain active."
      : "Blocklist kustom kosong. Aturan deteksi phishing bawaan tetap aktif."
  );
}

function renderDomainList(container, countEl, domains, storageKey, emptyMsg) {
  container.textContent = "";
  countEl.textContent = String(domains.length);

  if (!domains.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = emptyMsg;
    container.appendChild(empty);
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
    delBtn.textContent = currentLang === "en" ? "Remove" : "Hapus";
    delBtn.addEventListener("click", async () => {
      protectionSettings[storageKey] = protectionSettings[storageKey].filter((d) => d !== domain);
      await chrome.storage.local.set({ [storageKey]: protectionSettings[storageKey] });
      await syncDnrRulesAndNotify();
      await loadProtectionSettings();
      setStatus(`"${domain}" removed.`);
    });

    top.appendChild(nameEl);
    top.appendChild(delBtn);
    card.appendChild(top);
    container.appendChild(card);
  }
}

async function syncDnrRulesAndNotify() {
  try {
    const resp = await chrome.runtime.sendMessage({ type: "SYNC_NETWORK_RULES" });
    if (!resp || !resp.ok) {
      const msg = (resp && resp.error) || "Failed to sync network rules.";
      showBanner("error", `DNR Sync Error: ${msg}`);
      return false;
    }
    hideBanner();
    return true;
  } catch (err) {
    showBanner("error", `DNR Sync Error: ${err && err.message ? err.message : "Unknown error"}`);
    return false;
  }
}

async function addDomainToList(raw, storageKey) {
  const clean = raw.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/^\.+/, "");
  if (!clean || !clean.includes(".")) {
    setStatus(currentLang === "en" ? "Enter a valid domain, e.g. github.com." : "Masukkan nama domain yang valid, misalnya github.com.");
    return;
  }
  const list = protectionSettings[storageKey];
  if (!list.includes(clean)) {
    list.push(clean);
    list.sort();
    await chrome.storage.local.set({ [storageKey]: list });
    await syncDnrRulesAndNotify();
    await loadProtectionSettings();
    setStatus(`"${clean}" added.`);
  } else {
    setStatus(`"${clean}" already exists.`);
  }
}

async function loadSecurityEvents() {
  const res = await chrome.storage.local.get({ securityEvents: [] });
  securityEvents = Array.isArray(res.securityEvents) ? res.securityEvents : [];

  const container = $("eventsList");
  container.textContent = "";
  $("btnClearEvents").disabled = securityEvents.length === 0;
  $("btnExportEvents").disabled = securityEvents.length === 0;

  if (!securityEvents.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = currentLang === "en"
      ? "No security events recorded yet. Phishing blocks and Auto-Clean activity will appear here."
      : "Belum ada event keamanan yang tercatat. Blokir phishing dan aktivitas Auto-Clean akan muncul di sini.";
    container.appendChild(empty);
    return;
  }

  for (const ev of securityEvents.slice(0, 100)) {
    const card = document.createElement("div");
    card.className = "cookie-card";

    const top = document.createElement("div");
    top.className = "cookie-top";

    const meta = document.createElement("div");
    const domEl = document.createElement("div");
    domEl.className = "cookie-name";
    domEl.textContent = `${ev.type} — ${ev.domain}`;

    const msgEl = document.createElement("div");
    msgEl.className = "cookie-domain";
    msgEl.textContent = ev.message;

    meta.appendChild(domEl);
    meta.appendChild(msgEl);

    const timeEl = document.createElement("span");
    timeEl.className = "meta-count";
    timeEl.textContent = new Date(ev.timestamp).toLocaleTimeString();

    top.appendChild(meta);
    top.appendChild(timeEl);

    const badges = document.createElement("div");
    badges.className = "badges";
    const variant = ev.level === "critical" ? "danger" : ev.level === "high" ? "warn" : "info";
    badges.appendChild(createBadge(ev.level.toUpperCase(), variant));

    card.appendChild(top);
    card.appendChild(badges);
    container.appendChild(card);
  }
}

function applyLanguage(lang) {
  currentLang = lang;
  const t = I18N[lang];
  document.documentElement.lang = lang;
  $("btnLang").textContent = lang === "id" ? "EN" : "ID";

  $("appSubtitle").textContent = t.subtitle;
  $("btnRefresh").textContent = t.refresh;
  $("tabBtnSite").textContent = t.tabSite;
  $("tabBtnAll").textContent = t.tabAll;
  $("tabBtnExt").textContent = t.tabExt;
  $("tabBtnProtect").textContent = t.tabProtect;
  $("tabBtnEvents").textContent = t.tabEvents;
  $("btnCopyAudit").textContent = t.copyAudit;
  $("scoreLabel").textContent = t.score;
  $("hdrHttpTitle").textContent = t.hdrHttp;
  $("hdrSiteCookies").textContent = t.hdrSiteCookies;
  $("btnClearSite").textContent = t.clearAll;
  $("btnClearStorage").textContent = t.clean;
  $("hdrExtScripts").textContent = t.hdrScripts;
  $("lblStatTotal").textContent = t.statTotal;
  $("lblStatNoHttp").textContent = t.statNoHttp;
  $("lblStatNoSec").textContent = t.statNoSec;
  $("searchInput").placeholder = t.searchPh;
  $("optAll").textContent = t.optAll;
  $("optRisky").textContent = t.optRisky;
  $("optSensitive").textContent = t.optSensitive;
  $("optTracker").textContent = t.optTracker;
  $("optInsecure").textContent = t.optInsecure;
  $("btnClearFiltered").textContent = t.clearFilter;
  $("btnClearTrackers").textContent = t.clearTrackers;
  $("btnGroupView").textContent = groupByDomain ? t.listCookie : t.groupDomain;
  $("lblExtTotal").textContent = t.extTotal;
  $("lblExtCookie").textContent = t.extCookie;
  $("lblExtBroad").textContent = t.extBroad;
  $("hdrExtAudit").textContent = t.hdrExtAudit;
  $("titlePolicy").textContent = t.titlePolicy;
  $("descPolicy").textContent = t.descPolicy;
  $("titlePhishing").textContent = t.titlePhishing;
  $("descPhishing").textContent = t.descPhishing;
  $("titleNetwork").textContent = t.titleNetwork;
  $("descNetwork").textContent = t.descNetwork;
  $("titleAutoClean").textContent = t.titleAutoClean;
  $("descAutoClean").textContent = t.descAutoClean;
  $("titleBadge").textContent = t.titleBadge;
  $("descBadge").textContent = t.descBadge;
  $("hdrWhitelist").textContent = t.hdrWhitelist;
  $("btnWhitelistCurrent").textContent = t.addCurrentSite;
  $("whitelistInput").placeholder = t.whitelistPh;
  $("btnAddWhitelist").textContent = t.add;
  $("hdrBlocklist").textContent = t.hdrBlocklist;
  $("blocklistInput").placeholder = t.blocklistPh;
  $("btnAddBlocklist").textContent = t.block;
  $("btnClearEvents").textContent = t.clearEvents;
  $("btnExportEvents").textContent = t.exportEvents;
  $("hdrConfigBackup").textContent = t.hdrConfigBackup;
  $("btnExportConfig").textContent = t.exportConfig;
  $("btnImportConfig").textContent = t.importConfig;

  const theme = document.documentElement.getAttribute("data-theme");
  $("btnTheme").textContent = theme === "dark" ? t.themeLight : t.themeDark;
}

async function initPreferences() {
  let theme = "light";
  let lang = "id";
  try {
    const res = await chrome.storage.local.get(["auditTheme", "auditLang"]);
    if (res.auditTheme === "dark" || res.auditTheme === "light") theme = res.auditTheme;
    if (res.auditLang === "en" || res.auditLang === "id") lang = res.auditLang;
  } catch (_) {}

  document.documentElement.setAttribute("data-theme", theme);
  applyLanguage(lang);

  $("btnTheme").addEventListener("click", async () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    $("btnTheme").textContent = next === "dark" ? I18N[currentLang].themeLight : I18N[currentLang].themeDark;
    try {
      await chrome.storage.local.set({ auditTheme: next });
    } catch (_) {}
  });

  $("btnLang").addEventListener("click", async () => {
    const next = currentLang === "id" ? "en" : "id";
    applyLanguage(next);
    try {
      await chrome.storage.local.set({ auditLang: next });
    } catch (_) {}
    await refreshAll();
  });
}

async function refreshAll() {
  showBanner("loading", currentLang === "en" ? "Running security audit..." : "Memeriksa cookie, storage, header & ekstensi...");
  setStatus(currentLang === "en" ? "Refreshing..." : "Memuat ulang audit...");
  try {
    await Promise.all([
      loadSiteAudit(),
      loadAllCookies(),
      loadExtensionsAudit(),
      loadProtectionSettings(),
      loadSecurityEvents()
    ]);
    hideBanner();
    setStatus(currentLang === "en" ? "Audit complete." : "Audit selesai.");
  } catch (err) {
    showBanner("error", `Audit error: ${err && err.message ? err.message : "Unknown error"}`);
    setStatus("Error.");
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

document.addEventListener("DOMContentLoaded", async () => {
  await initPreferences();
  setupTabs();

  $("btnRefresh").addEventListener("click", refreshAll);
  $("searchInput").addEventListener("input", applyAllFilter);
  $("filterSelect").addEventListener("change", applyAllFilter);

  $("btnGroupView").addEventListener("click", () => {
    groupByDomain = !groupByDomain;
    $("btnGroupView").classList.toggle("active-tool", groupByDomain);
    $("btnGroupView").textContent = groupByDomain
      ? I18N[currentLang].listCookie
      : I18N[currentLang].groupDomain;
    applyAllFilter();
  });

  $("btnCopyAudit").addEventListener("click", async () => {
    if (!lastSiteAudit) return;
    const a = lastSiteAudit;
    const headerLines = EXPECTED_HEADERS.map((h) => {
      const ok = a.headerMap[h.key] !== undefined;
      return `- ${h.label}: ${ok ? "Present" : "Missing"}`;
    }).join("\n");
    const riskyCookies = a.cookies.filter(isRiskyCookie).length;
    const jwtCount = a.storageItems.filter((i) => i.looksLikeJwt).length;
    const mixedCount = a.externalScripts.filter((s) => s.mixedContent).length;

    const md = [
      `# Security Audit: ${a.hostname}`,
      `- Protocol: ${a.protocol.replace(":", "").toUpperCase()}`,
      `- Score: ${a.score}/100`,
      `- Cookies: ${a.cookies.length} total (${riskyCookies} risky)`,
      `- Web Storage: ${a.storageItems.length} keys (${jwtCount} JWT indicators)`,
      `- External Scripts: ${a.externalScripts.length} domains (${mixedCount} HTTP mixed content)`,
      "",
      "## HTTP Security Headers",
      headerLines
    ].join("\n");

    try {
      await navigator.clipboard.writeText(md);
      const copyBtn = $("btnCopyAudit");
      copyBtn.textContent = currentLang === "en" ? "Copied!" : "Tersalin!";
      copyBtn.classList.add("active-tool");
      setTimeout(() => {
        copyBtn.textContent = I18N[currentLang].copyAudit;
        copyBtn.classList.remove("active-tool");
      }, 1500);
      setStatus(currentLang === "en" ? "Markdown report copied to clipboard." : "Laporan Markdown disalin ke clipboard.");
    } catch (_) {
      setStatus("Failed to copy to clipboard.");
    }
  });

  $("btnClearSite").addEventListener("click", async () => {
    if (!siteCookies.length) return;
    try {
      for (const c of siteCookies) {
        await removeCookie(c);
      }
      setStatus(`${siteCookies.length} site cookies deleted.`);
      await refreshAll();
    } catch (err) {
      showBanner("error", err.message);
    }
  });

  $("btnClearStorage").addEventListener("click", async () => {
    if (!currentTab || !siteStorageItems.length) return;
    try {
      await clearAllStorage(currentTab.id);
      setStatus("Web Storage cleared.");
      await refreshAll();
    } catch (err) {
      showBanner("error", err.message);
    }
  });

  $("btnClearFiltered").addEventListener("click", async () => {
    if (!filteredCookies.length) return;
    try {
      const count = filteredCookies.length;
      for (const c of filteredCookies) {
        await removeCookie(c);
      }
      setStatus(`${count} filtered cookies deleted.`);
      await refreshAll();
    } catch (err) {
      showBanner("error", err.message);
    }
  });

  $("btnClearTrackers").addEventListener("click", async () => {
    const trackers = allCookies.filter(isTrackerCookie);
    if (!trackers.length) return;
    try {
      for (const c of trackers) {
        await removeCookie(c);
      }
      setStatus(`${trackers.length} tracker cookies deleted.`);
      await refreshAll();
    } catch (err) {
      showBanner("error", err.message);
    }
  });

  $("btnExport").addEventListener("click", () => {
    const report = {
      exportedAt: new Date().toISOString(),
      note: "Cookie and token values are intentionally omitted for security.",
      totalCookies: filteredCookies.length,
      cookies: filteredCookies.map((c) => ({
        domain: c.domain,
        path: c.path,
        name: c.name,
        httpOnly: c.httpOnly,
        secure: c.secure,
        sameSite: c.sameSite,
        session: c.session,
        sensitiveName: isSensitiveName(c.name),
        tracker: isTrackerCookie(c)
      }))
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cookie-audit-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setStatus(currentLang === "en" ? "JSON report downloaded." : "Laporan audit JSON diunduh.");
  });

  $("policySelect").addEventListener("change", async (e) => {
    const mode = e.target.value;
    protectionSettings.policyMode = mode;
    if (mode === "balanced") {
      protectionSettings.phishingGuardEnabled = true;
      protectionSettings.badgeAlertEnabled = true;
      protectionSettings.networkBlockerEnabled = false;
    } else if (mode === "strict") {
      protectionSettings.phishingGuardEnabled = true;
      protectionSettings.badgeAlertEnabled = true;
      protectionSettings.autoCleanEnabled = true;
      protectionSettings.networkBlockerEnabled = true;
    }
    await chrome.storage.local.set({
      policyMode: mode,
      phishingGuardEnabled: protectionSettings.phishingGuardEnabled,
      badgeAlertEnabled: protectionSettings.badgeAlertEnabled,
      autoCleanEnabled: protectionSettings.autoCleanEnabled,
      networkBlockerEnabled: protectionSettings.networkBlockerEnabled
    });
    await syncDnrRulesAndNotify();
    await loadProtectionSettings();
    if (currentTab && currentTab.id) {
      chrome.runtime.sendMessage({ type: "REFRESH_BADGE", tabId: currentTab.id }).catch(() => {});
    }
    setStatus(`Policy: ${mode}`);
  });

  $("togglePhishing").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    protectionSettings.phishingGuardEnabled = enabled;
    protectionSettings.policyMode = "custom";
    await chrome.storage.local.set({ phishingGuardEnabled: enabled, policyMode: "custom" });
    await loadProtectionSettings();
    setStatus(enabled ? "Phishing detection enabled." : "Phishing detection disabled.");
  });

  $("toggleNetworkBlocker").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    protectionSettings.networkBlockerEnabled = enabled;
    protectionSettings.policyMode = "custom";
    await chrome.storage.local.set({ networkBlockerEnabled: enabled, policyMode: "custom" });
    const ok = await syncDnrRulesAndNotify();
    await loadProtectionSettings();
    if (ok) {
      setStatus(enabled ? "Network tracker blocker enabled." : "Network tracker blocker disabled.");
    }
  });

  $("toggleAutoClean").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    protectionSettings.autoCleanEnabled = enabled;
    protectionSettings.policyMode = "custom";
    await chrome.storage.local.set({ autoCleanEnabled: enabled, policyMode: "custom" });
    await loadProtectionSettings();
    setStatus(enabled ? "Smart Auto-Clean enabled." : "Smart Auto-Clean disabled.");
  });

  $("toggleBadge").addEventListener("change", async (e) => {
    const enabled = e.target.checked;
    protectionSettings.badgeAlertEnabled = enabled;
    protectionSettings.policyMode = "custom";
    await chrome.storage.local.set({ badgeAlertEnabled: enabled, policyMode: "custom" });
    await loadProtectionSettings();
    if (currentTab && currentTab.id) {
      chrome.runtime.sendMessage({ type: "REFRESH_BADGE", tabId: currentTab.id }).catch(() => {});
    }
    setStatus(enabled ? "4-level badge enabled." : "Badge disabled.");
  });

  $("btnWhitelistCurrent").addEventListener("click", async () => {
    if (currentHostname) {
      await addDomainToList(currentHostname, "whitelistDomains");
    }
  });

  $("whitelistForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    await addDomainToList($("whitelistInput").value, "whitelistDomains");
    $("whitelistInput").value = "";
  });

  $("blocklistForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    await addDomainToList($("blocklistInput").value, "customBlocklist");
    $("blocklistInput").value = "";
  });

  $("btnClearEvents").addEventListener("click", async () => {
    await chrome.storage.local.set({ securityEvents: [] });
    await loadSecurityEvents();
    setStatus("Security events cleared.");
  });

  $("btnExportEvents").addEventListener("click", () => {
    const report = {
      exportedAt: new Date().toISOString(),
      totalEvents: securityEvents.length,
      events: securityEvents
    };
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `security-events-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setStatus("Events JSON exported.");
  });

  $("btnExportConfig").addEventListener("click", () => {
    const cfg = {
      schemaVersion: 1,
      exportedAt: new Date().toISOString(),
      ...protectionSettings
    };
    const blob = new Blob([JSON.stringify(cfg, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `security-auditor-config-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setStatus(currentLang === "en" ? "Config exported." : "Konfigurasi diekspor.");
  });

  $("btnImportConfig").addEventListener("click", () => {
    $("importConfigFile").click();
  });

  $("importConfigFile").addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (!parsed || typeof parsed !== "object") throw new Error("Invalid JSON");

      const cleanDomains = (arr) =>
        Array.isArray(arr)
          ? Array.from(new Set(arr.map((x) => String(x).trim().toLowerCase()).filter((x) => x && x.includes(".")))).sort()
          : [];

      const next = {
        policyMode: ["balanced", "strict", "custom"].includes(parsed.policyMode) ? parsed.policyMode : "balanced",
        autoCleanEnabled: Boolean(parsed.autoCleanEnabled),
        badgeAlertEnabled: parsed.badgeAlertEnabled !== undefined ? Boolean(parsed.badgeAlertEnabled) : true,
        phishingGuardEnabled: parsed.phishingGuardEnabled !== undefined ? Boolean(parsed.phishingGuardEnabled) : true,
        networkBlockerEnabled: Boolean(parsed.networkBlockerEnabled),
        whitelistDomains: cleanDomains(parsed.whitelistDomains),
        customBlocklist: cleanDomains(parsed.customBlocklist)
      };

      await chrome.storage.local.set(next);
      await syncDnrRulesAndNotify();
      await refreshAll();
      setStatus(currentLang === "en" ? "Config imported." : "Konfigurasi berhasil diimpor.");
    } catch (_) {
      showBanner("error", currentLang === "en" ? "Invalid config JSON file." : "File JSON konfigurasi tidak valid.");
    }
  });

  await refreshAll();
});
