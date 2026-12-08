// Threat detection engine. Pure functions, no chrome.* calls, so the same file
// runs in the service worker (via importScripts) and in Node unit tests.
(function (root) {
  const OFFICIAL_BRAND_DOMAINS = {
    google: ["google.com", "google.co.id", "google.co.uk", "google.de", "google.com.au", "google.co.jp", "googleapis.com", "gstatic.com", "youtube.com"],
    paypal: ["paypal.com"],
    microsoft: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    apple: ["apple.com", "icloud.com"],
    facebook: ["facebook.com", "fb.com"],
    instagram: ["instagram.com"],
    whatsapp: ["whatsapp.com", "whatsapp.net"],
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

  const LURE_WORDS = new Set([
    "login", "signin", "logon", "verify", "verification", "secure", "security",
    "update", "support", "alert", "auth", "account", "confirm", "wallet", "claim",
    "recover", "recovery", "suspend", "suspended", "unlock", "billing", "payment",
    "reset", "validate", "validation", "helpdesk"
  ]);

  const RISKY_TLDS = new Set([
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "click", "work", "support", "vip", "rest", "cam"
  ]);

  // Suffixes where the registrable domain has three labels.
  // Includes common ccSLDs and shared hosting platforms where each subdomain has a different owner.
  const MULTI_PART_SUFFIXES = new Set([
    "co.id", "ac.id", "go.id", "or.id", "web.id", "my.id", "biz.id", "sch.id", "net.id", "mil.id",
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "com.br", "com.sg",
    "com.my", "co.in", "co.nz", "com.tr", "com.mx",
    "github.io", "vercel.app", "netlify.app", "pages.dev", "web.app", "firebaseapp.com",
    "blogspot.com", "herokuapp.com", "glitch.me", "workers.dev"
  ]);

  const LOCAL_TLDS = new Set(["localhost", "test", "local", "internal", "lan", "home", "example", "invalid"]);

  function isDomainInList(hostname, list) {
    const host = (hostname || "").toLowerCase();
    return (list || []).some((entry) => {
      const clean = String(entry || "").toLowerCase().trim().replace(/^\.+/, "");
      return clean !== "" && (host === clean || host.endsWith(`.${clean}`));
    });
  }

  function isIPv4(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  }

  function isPrivateOrLocalHost(host) {
    const h = (host || "").toLowerCase().replace(/^\[|\]$/g, "");
    if (!h) return false;
    if (h === "localhost" || h === "::1" || h.endsWith(".localhost")) return true;
    // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:192.168.1.1)
    if (h.startsWith("::ffff:")) {
      return isPrivateOrLocalHost(h.slice(7));
    }
    // IPv6 ULA (fc00::/7 -> fc.. or fd..) and link-local (fe80::/10 -> fe80..febf)
    if (h.includes(":")) {
      if (/^(fc|fd)[0-9a-f]{2}:/.test(h)) return true;
      if (/^fe[89ab][0-9a-f]:/.test(h)) return true;
      return false;
    }
    if (/^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h)) return true;
    if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(h)) return true;
    if (/^169\.254\./.test(h)) return true;
    if (!h.includes(".")) return true; // intranet single-label host
    const tld = h.split(".").pop();
    return LOCAL_TLDS.has(tld);
  }

  function getRegistrableDomain(host) {
    const labels = (host || "").toLowerCase().split(".").filter(Boolean);
    if (labels.length <= 2) return labels.join(".");
    const lastTwo = labels.slice(-2).join(".");
    if (MULTI_PART_SUFFIXES.has(lastTwo)) {
      return labels.slice(-3).join(".");
    }
    return lastTwo;
  }

  // Normalize common character substitutions (paypa1 -> paypal, g00gle -> google).
  function normalizeLeet(text) {
    return text
      .replace(/0/g, "o")
      .replace(/1/g, "l")
      .replace(/3/g, "e")
      .replace(/5/g, "s")
      .replace(/7/g, "t");
  }

  function hostTokens(host) {
    return normalizeLeet(host.toLowerCase())
      .split(/[^a-z]+/)
      .filter(Boolean);
  }

  // Explicit curated domains only; never trust arbitrary <brand>.<2-char-tld> combinations.
  function isOfficialForBrand(host, brand) {
    const officialDomains = OFFICIAL_BRAND_DOMAINS[brand] || [];
    return isDomainInList(host, officialDomains);
  }

  // Finds a brand token in the host. Short brands (<= 4 letters) must match a whole token,
  // longer brands may also be glued to a lure word (paypallogin).
  function findBrandInHost(host) {
    const tokens = hostTokens(host);
    for (const brand of Object.keys(OFFICIAL_BRAND_DOMAINS)) {
      for (const token of tokens) {
        if (token === brand) return { brand, tokens, gluedLure: false };
        if (brand.length >= 5 && token.startsWith(brand) && LURE_WORDS.has(token.slice(brand.length))) {
          return { brand, tokens, gluedLure: true };
        }
        if (brand.length >= 5 && token.endsWith(brand) && LURE_WORDS.has(token.slice(0, token.length - brand.length))) {
          return { brand, tokens, gluedLure: true };
        }
      }
    }
    return null;
  }

  // Detects an official domain used as a subdomain prefix: paypal.com.secure-login.xyz
  function findEmbeddedOfficialDomain(host) {
    for (const [brand, domains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
      for (const d of domains) {
        const embedded = host.startsWith(`${d}.`) || host.includes(`.${d}.`);
        if (embedded && !isOfficialForBrand(host, brand)) {
          return { brand, domain: d };
        }
      }
    }
    return null;
  }

  const LEVEL_RANK = { safe: 0, high: 1, critical: 2 };

  function safeDecodeURIComponent(value) {
    try {
      return decodeURIComponent(value || "");
    } catch (_) {
      return String(value || "");
    }
  }

  function isExactHostInList(hostname, list) {
    const host = (hostname || "").toLowerCase();
    if (!host) return false;
    return (list || []).some((entry) => typeof entry === "string" && entry.trim().toLowerCase() === host);
  }

  /**
   * Returns { level: "safe" | "high" | "critical", reasons: string[] }.
   * critical = strong evidence (blocklist, credential spoofing, embedded official domain).
   * high = heuristic suspicion; only blocks navigation under the Strict policy.
   */
  function assessUrlThreat(rawUrl, settings) {
    const cfg = settings || {};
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
    let level = "safe";
    const reasons = [];
    const raise = (newLevel, reason) => {
      reasons.push(reason);
      if (LEVEL_RANK[newLevel] > LEVEL_RANK[level]) level = newLevel;
    };

    // Custom blocklist always takes precedence over whitelist and local host exemptions.
    if (isDomainInList(host, cfg.customBlocklist)) {
      raise("critical", "Domain is listed in your custom blocklist.");
      return { level, reasons };
    }

    if (isDomainInList(host, cfg.whitelistDomains)) {
      return { level: "safe", reasons: [] };
    }

    // Local development hosts (localhost, XAMPP, intranet) only honor the blocklist.
    if (isPrivateOrLocalHost(host)) {
      return { level, reasons };
    }

    if (parsed.username) {
      const user = safeDecodeURIComponent(parsed.username).toLowerCase();
      if (user.includes(".")) {
        raise("critical", `URL hides the real destination behind "${user}@" (credential spoofing).`);
      } else {
        raise("high", "URL contains embedded credentials (user@host).");
      }
    }

    const embedded = findEmbeddedOfficialDomain(host);
    if (embedded) {
      raise("critical", `Official domain "${embedded.domain}" is used as a subdomain of an unrelated site.`);
    }

    const tld = host.split(".").pop();
    const riskyTld = RISKY_TLDS.has(tld);
    const brandHit = embedded ? null : findBrandInHost(host);
    if (brandHit && !isOfficialForBrand(host, brandHit.brand)) {
      const hasLure = brandHit.gluedLure || brandHit.tokens.some((t) => LURE_WORDS.has(t));
      if (hasLure && riskyTld) {
        raise("critical", `Impersonates "${brandHit.brand}" with login-style words on a high-risk TLD.`);
      } else if (hasLure || riskyTld) {
        raise("high", `Possible "${brandHit.brand}" impersonation on an unofficial domain.`);
      }
    }

    if (/(^|\.)xn--/.test(host)) {
      raise("high", "Domain uses Punycode (xn--), which can disguise lookalike characters.");
    }

    if (cfg.policyMode === "strict") {
      if (isIPv4(host) && /login|signin|verify|account|auth/i.test(parsed.pathname)) {
        raise("high", "Public IP address serving a login or verification path.");
      }
      if (host.split(".").length >= 5 && riskyTld) {
        raise("high", "Excessive subdomains on a high-risk TLD.");
      }
    }

    return { level, reasons };
  }

  function shouldBlockNavigation(threat, policyMode) {
    if (!threat) return false;
    if (threat.level === "critical") return true;
    return threat.level === "high" && policyMode === "strict";
  }

  function cookieMatchesHost(cookie, hostname) {
    const cookieHost = String(cookie.domain || "").toLowerCase().replace(/^\./, "");
    const h = (hostname || "").toLowerCase();
    if (!cookieHost || !h) return false;
    if (cookie.hostOnly) {
      return h === cookieHost;
    }
    return h === cookieHost || h.endsWith(`.${cookieHost}`);
  }

  const SAFE_REFERRER_POLICIES = new Set([
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin"
  ]);

  const PARTIAL_REFERRER_POLICIES = new Set([
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin"
  ]);

  const KNOWN_PERMISSIONS_FEATURES = new Set([
    "accelerometer", "ambient-light-sensor", "autoplay", "battery", "browsing-topics",
    "camera", "clipboard-read", "clipboard-write", "display-capture", "document-domain",
    "encrypted-media", "execution-while-not-rendered", "execution-while-out-of-viewport",
    "fullscreen", "gamepad", "geolocation", "gyroscope", "hid", "identity-credentials-get",
    "idle-detection", "interest-cohort", "local-fonts", "magnetometer", "microphone",
    "midi", "otp-credentials", "payment", "picture-in-picture", "publickey-credentials-create",
    "publickey-credentials-get", "screen-wake-lock", "serial", "speaker-selection",
    "storage-access", "usb", "web-share", "window-management", "xr-spatial-tracking"
  ]);

  const MAX_TEMP_BLOCKED_HOSTS = 50;

  function isValidHostname(host) {
    if (typeof host !== "string") return false;
    const h = host.trim().toLowerCase().replace(/^\.+/, "");
    if (!h || h.length > 253) return false;
    return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(h);
  }

  function upsertLruHost(list, host, max = MAX_TEMP_BLOCKED_HOSTS) {
    const clean = typeof host === "string" ? host.trim().toLowerCase().replace(/^\.+/, "") : "";
    const next = (Array.isArray(list) ? list : [])
      .filter((h) => isValidHostname(h))
      .map((h) => h.trim().toLowerCase().replace(/^\.+/, ""))
      .filter((h) => h !== clean);
    if (isValidHostname(clean)) {
      next.unshift(clean);
    }
    if (next.length > max) {
      next.length = max;
    }
    return next;
  }

  // Per W3C CSP spec, the first occurrence of a duplicate directive wins.
  // Directive names are ASCII case-insensitive; source tokens preserve case (nonces/hashes are case-sensitive).
  function parseCspDirectives(raw) {
    const map = {};
    for (const part of String(raw || "").split(";")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const tokens = trimmed.split(/\s+/);
      const name = tokens[0].toLowerCase();
      if (!/^[a-z0-9-]+$/.test(name)) continue;
      if (!(name in map)) {
        map[name] = tokens.slice(1);
      }
    }
    return map;
  }

  function isValidPermissionsAllowlist(inner) {
    const trimmed = String(inner || "").trim();
    if (!trimmed) return true; // empty () means disabled for all origins
    if (trimmed === "*") return true;
    const items = trimmed.split(/\s+/);
    return items.every((tok) => {
      if (tok === "self") return true;
      if (!/^"[^"]+"$/.test(tok)) return false;
      const rawOrigin = tok.slice(1, -1);
      try {
        const u = new URL(rawOrigin);
        if (u.protocol !== "http:" && u.protocol !== "https:") return false;
        if (u.username || u.password) return false;
        if (u.search || u.hash) return false;
        // Origin must not contain a path (only optional trailing / is allowed by URL, reject explicit path).
        if (u.pathname !== "/" || rawOrigin.endsWith("/")) return false;
        return true;
      } catch (_) {
        return false;
      }
    });
  }

  function base64ByteLength(b64) {
    // Support standard Base64 and Base64URL without Node-only Buffer so it runs in browser + Node.
    const std = String(b64 || "").replace(/-/g, "+").replace(/_/g, "/");
    if (!std || /[^A-Za-z0-9+/=]/.test(std)) return -1;
    const eqIdx = std.indexOf("=");
    if (eqIdx !== -1 && !/^=+$/.test(std.slice(eqIdx))) return -1;
    const padLen = eqIdx === -1 ? (4 - (std.length % 4)) % 4 : std.length - eqIdx;
    if (padLen > 2) return -1;
    const padded = eqIdx === -1 ? std + "=".repeat(padLen) : std;
    if (padded.length % 4 !== 0) return -1;
    return (padded.length / 4) * 3 - padLen;
  }

  function isValidCspHash(tok) {
    const m = /^'sha(256|384|512)-([A-Za-z0-9+/=_-]+)'$/.exec(tok || "");
    if (!m) return false;
    const expectedBytes = m[1] === "256" ? 32 : m[1] === "384" ? 48 : 64;
    return base64ByteLength(m[2]) === expectedBytes;
  }

  function cspNonceByteLength(tok) {
    const m = /^'nonce-([A-Za-z0-9+/=_-]+)'$/.exec(tok || "");
    if (!m) return -1;
    return base64ByteLength(m[1]);
  }

  function isValidCspNonce(tok) {
    return cspNonceByteLength(tok) > 0;
  }

  function hasAdequateNonceLength(tok) {
    return cspNonceByteLength(tok) >= 16;
  }

  // Accepts pure hostnames only; rejects full URLs, paths, queries, fragments, and ports
  // so scope is never silently widened.
  function sanitizeDomainList(arr) {
    if (!Array.isArray(arr)) return [];
    const seen = new Set();
    for (const item of arr) {
      if (typeof item !== "string") continue;
      const trimmed = item.trim().toLowerCase();
      if (!trimmed || /[:/?#\s]/.test(trimmed)) continue;
      const clean = trimmed.replace(/^\.+/, "");
      if (isValidHostname(clean) && clean.includes(".")) {
        seen.add(clean);
      }
    }
    return Array.from(seen).sort();
  }

  const CSP_SOURCE_LIST_DIRECTIVES = new Set([
    "default-src", "script-src", "script-src-elem", "script-src-attr",
    "style-src", "style-src-elem", "style-src-attr", "img-src", "connect-src",
    "font-src", "object-src", "media-src", "frame-src", "child-src",
    "worker-src", "manifest-src", "frame-ancestors", "base-uri", "form-action",
    "navigate-to", "prefetch-src"
  ]);

  const CSP_SANDBOX_TOKENS = new Set([
    "allow-downloads", "allow-forms", "allow-modals", "allow-orientation-lock",
    "allow-pointer-lock", "allow-popups", "allow-popups-to-escape-sandbox",
    "allow-presentation", "allow-same-origin", "allow-scripts",
    "allow-top-navigation", "allow-top-navigation-by-user-activation",
    "allow-top-navigation-to-custom-protocols"
  ]);

  function isValidCspDirective(dName, tokens) {
    if (CSP_SOURCE_LIST_DIRECTIVES.has(dName)) {
      return tokens.every(isValidCspSourceExpr);
    }
    if (dName === "upgrade-insecure-requests" || dName === "block-all-mixed-content") {
      return tokens.length === 0;
    }
    if (dName === "sandbox") {
      return tokens.every((t) => CSP_SANDBOX_TOKENS.has(t.toLowerCase()));
    }
    if (dName === "report-to") {
      return tokens.length === 1 && /^[A-Za-z0-9_.-]+$/.test(tokens[0]);
    }
    if (dName === "report-uri") {
      return tokens.length >= 1 && tokens.every((t) => /^[^\s;]+$/.test(t));
    }
    return true;
  }

  function isValidCspHostOnly(tok) {
    const m = /^(?:https?:\/\/)?(\*\.)?([^:/?#\s]+)(?::(\d{1,5}|\*))?$/.exec(tok || "");
    if (!m) return false;
    const host = m[2];
    const port = m[3];
    if (port && port !== "*") {
      const n = Number(port);
      if (n < 1 || n > 65535) return false;
    }
    return isValidHostname(host);
  }

  function isValidCspSourceExpr(tok) {
    if (!tok) return false;
    const lower = tok.toLowerCase();
    if (
      lower === "*" ||
      lower === "'none'" ||
      lower === "'self'" ||
      lower === "'unsafe-inline'" ||
      lower === "'unsafe-eval'" ||
      lower === "'unsafe-hashes'" ||
      lower === "'inline-speculation-rules'" ||
      lower === "'strict-dynamic'" ||
      lower === "'report-sample'" ||
      lower === "'wasm-unsafe-eval'"
    ) {
      return true;
    }
    if (isValidCspNonce(tok) || isValidCspHash(tok)) return true;
    if (tok.startsWith("'")) return false; // unknown or malformed quoted keyword
    if (/^[a-z][a-z0-9+.-]*:$/.test(lower)) return true; // scheme-source e.g. https:, data:
    const m = /^(?:https?:\/\/)?(\*\.)?([^:/?#\s]+)(?::(\d{1,5}|\*))?(?:\/[^\s]*)?$/.exec(lower);
    if (!m) return false;
    const host = m[2];
    const port = m[3];
    if (port && port !== "*") {
      const n = Number(port);
      if (n < 1 || n > 65535) return false;
    }
    return isValidHostname(host);
  }

  function isHardenedFrameAncestors(tokens) {
    if (!Array.isArray(tokens) || tokens.length === 0) return false;
    const lowered = tokens.map((t) => t.toLowerCase());
    if (lowered.includes("'none'")) return lowered.length === 1;
    return lowered.every((t) => t === "'self'" || (t !== "*" && isValidCspHostOnly(t)));
  }

  function validateSecurityHeader(key, rawValue) {
    const lowerKey = String(key || "").toLowerCase();
    const hasHeader = typeof rawValue === "string";
    const val = hasHeader ? rawValue.trim() : "";

    if (lowerKey === "content-security-policy") {
      if (!hasHeader) return { status: "missing", points: 0, maxPoints: 12, note: "Header missing" };
      if (!val) return { status: "invalid", points: 0, maxPoints: 12, note: "Empty CSP header" };
      const dirs = parseCspDirectives(val);
      const dirNames = Object.keys(dirs);
      if (dirNames.length === 0) {
        return { status: "invalid", points: 0, maxPoints: 12, note: "Malformed CSP header" };
      }
      for (const dName of dirNames) {
        if (!isValidCspDirective(dName, dirs[dName])) {
          return { status: "invalid", points: 0, maxPoints: 12, note: `Malformed directive or value in ${dName}` };
        }
      }
      const execDirs = dirs["script-src"] || dirs["default-src"];
      if (!execDirs || execDirs.length === 0) {
        return { status: "weak", points: 4, maxPoints: 12, note: "Missing or empty script-src/default-src" };
      }
      const hasShortNonce = execDirs.some((t) => isValidCspNonce(t) && !hasAdequateNonceLength(t));
      const hasLengthQualifiedNonceOrHash = execDirs.some((t) => hasAdequateNonceLength(t) || isValidCspHash(t));
      const loweredExec = execDirs.map((t) => t.toLowerCase());
      const hasUnsafeInline = loweredExec.includes("'unsafe-inline'") && !hasLengthQualifiedNonceOrHash;
      const hasUnsafeEvalOrWildcard = loweredExec.some((t) => t === "'unsafe-eval'" || t === "*");
      if (hasShortNonce) {
        return { status: "weak", points: 6, maxPoints: 12, note: "CSP nonce is under 16 bytes (128-bit); length alone does not prove randomness" };
      }
      if (hasUnsafeInline || hasUnsafeEvalOrWildcard) {
        return { status: "weak", points: 6, maxPoints: 12, note: "Allows unsafe-inline (without length-qualified nonce/hash), unsafe-eval, or wildcard (*)" };
      }
      const objDir = dirs["object-src"];
      const objectOk = Array.isArray(objDir) && objDir.length === 1 && objDir[0].toLowerCase() === "'none'";
      const frameOk = isHardenedFrameAncestors(dirs["frame-ancestors"]);
      const baseDir = dirs["base-uri"];
      const baseOk = Array.isArray(baseDir) && baseDir.length === 1 && (baseDir[0].toLowerCase() === "'none'" || baseDir[0].toLowerCase() === "'self'");
      const bonus = objectOk && frameOk && baseOk;
      return {
        status: "strong",
        points: bonus ? 12 : 10,
        maxPoints: 12,
        note: bonus
          ? "Strong CSP directives (object-src/frame-ancestors/base-uri hardened)"
          : "Valid script/default-src; harden object-src 'none', frame-ancestors, and base-uri"
      };
    }

    if (lowerKey === "strict-transport-security") {
      if (!hasHeader) return { status: "missing", points: 0, maxPoints: 10, note: "Header missing" };
      const match = /max-age=(\d+)/i.exec(val);
      const maxAge = match ? Number(match[1]) : 0;
      if (maxAge >= 15768000) {
        return { status: "strong", points: 10, maxPoints: 10, note: `max-age=${maxAge} (>= 6 months)` };
      }
      if (maxAge > 0) {
        return { status: "weak", points: 5, maxPoints: 10, note: `max-age=${maxAge} is below 6 months (15768000)` };
      }
      return { status: "weak", points: 0, maxPoints: 10, note: "Invalid or zero max-age" };
    }

    if (lowerKey === "x-frame-options") {
      if (!hasHeader) return { status: "missing", points: 0, maxPoints: 6, note: "Header missing" };
      const upper = val.toUpperCase();
      if (upper === "DENY" || upper === "SAMEORIGIN") {
        return { status: "strong", points: 6, maxPoints: 6, note: `Valid (${upper})` };
      }
      return { status: "weak", points: 0, maxPoints: 6, note: "Invalid value (only DENY or SAMEORIGIN accepted)" };
    }

    if (lowerKey === "x-content-type-options") {
      if (!hasHeader) return { status: "missing", points: 0, maxPoints: 4, note: "Header missing" };
      if (val.toLowerCase() === "nosniff") {
        return { status: "strong", points: 4, maxPoints: 4, note: "Valid (nosniff)" };
      }
      return { status: "weak", points: 0, maxPoints: 4, note: "Invalid value (expected nosniff)" };
    }

    if (lowerKey === "referrer-policy") {
      if (!hasHeader) return { status: "missing", points: 0, maxPoints: 4, note: "Header missing" };
      const tokens = val.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
      const effective = tokens[tokens.length - 1] || "";
      if (SAFE_REFERRER_POLICIES.has(effective)) {
        return { status: "strong", points: 4, maxPoints: 4, note: `Safe policy (${effective})` };
      }
      if (PARTIAL_REFERRER_POLICIES.has(effective)) {
        return { status: "weak", points: 2, maxPoints: 4, note: `Moderate policy (${effective})` };
      }
      return { status: "weak", points: 0, maxPoints: 4, note: "Weak or unrecognized Referrer-Policy" };
    }

    if (lowerKey === "permissions-policy") {
      if (!hasHeader) return { status: "missing", points: 0, maxPoints: 4, note: "Header missing" };
      const directives = val.split(",").map((s) => s.trim()).filter(Boolean);
      if (directives.length === 0) {
        return { status: "weak", points: 0, maxPoints: 4, note: "Empty Permissions-Policy" };
      }
      let validCount = 0;
      for (const d of directives) {
        const m = /^([a-z0-9-]+)\s*=\s*\(([^)]*)\)$/i.exec(d);
        if (!m) {
          return { status: "weak", points: 0, maxPoints: 4, note: `Malformed directive: ${d}` };
        }
        const feature = m[1].toLowerCase();
        if (!KNOWN_PERMISSIONS_FEATURES.has(feature)) {
          return { status: "weak", points: 0, maxPoints: 4, note: `Unknown Permissions-Policy feature: ${feature}` };
        }
        if (!isValidPermissionsAllowlist(m[2])) {
          return { status: "weak", points: 0, maxPoints: 4, note: `Invalid allowlist for ${feature}` };
        }
        validCount++;
      }
      return { status: "strong", points: 4, maxPoints: 4, note: `${validCount} valid directive(s)` };
    }

    return { status: "missing", points: 0, maxPoints: 0, note: "Unknown header" };
  }

  function scoreHeaderQuality(headerMap) {
    const h = headerMap || {};
    const keys = [
      "content-security-policy",
      "strict-transport-security",
      "x-frame-options",
      "x-content-type-options",
      "referrer-policy",
      "permissions-policy"
    ];
    let pts = 0;
    for (const k of keys) {
      pts += validateSecurityHeader(k, h[k]).points;
    }
    return pts; // max 40
  }

  function calculateSecurityScore(isHttps, headerMap, cookies, storageItems, scripts) {
    let score = 0;
    if (isHttps) score += 30;
    score += scoreHeaderQuality(headerMap);

    const cookieList = Array.isArray(cookies) ? cookies : [];
    if (cookieList.length === 0) {
      // Neutral baseline (15/30) when no cookies exist, instead of awarding full 30/30 automatically.
      score += 15;
    } else {
      const safeCount = cookieList.filter((c) => c.httpOnly && c.secure).length;
      score += Math.round((safeCount / cookieList.length) * 30);
    }

    if (Array.isArray(storageItems) && storageItems.some((i) => i.looksLikeJwt)) score -= 10;
    if (Array.isArray(scripts) && scripts.some((s) => s.mixedContent)) score -= 10;

    return Math.max(0, Math.min(100, score));
  }

  function buildDynamicDnrRules(settings, trackerDomains, tempBlockedHosts) {
    const cfg = settings || {};
    const addRules = [];
    let nextId = 1000;

    const whitelist = Array.isArray(cfg.whitelistDomains) ? cfg.whitelistDomains : [];
    if (cfg.networkBlockerEnabled && whitelist.length > 0 && Array.isArray(trackerDomains) && trackerDomains.length > 0) {
      addRules.push({
        id: nextId++,
        priority: 2,
        action: { type: "allow" },
        condition: {
          initiatorDomains: whitelist,
          requestDomains: trackerDomains
        }
      });
    }

    const combinedBlock = new Set();
    for (const dom of (cfg.customBlocklist || []).slice(0, 100)) {
      const clean = String(dom || "").trim().toLowerCase().replace(/^\.+/, "");
      if (clean) combinedBlock.add(clean);
    }
    for (const dom of (tempBlockedHosts || []).slice(0, 50)) {
      const clean = String(dom || "").trim().toLowerCase().replace(/^\.+/, "");
      if (clean) combinedBlock.add(clean);
    }

    for (const clean of combinedBlock) {
      addRules.push({
        id: nextId++,
        priority: 10,
        action: { type: "block" },
        condition: {
          urlFilter: `||${clean}^`,
          resourceTypes: ["script", "xmlhttprequest", "image", "sub_frame", "ping"]
        }
      });
      addRules.push({
        id: nextId++,
        priority: 10,
        action: {
          type: "redirect",
          redirect: { extensionPath: "/warning.html" }
        },
        condition: {
          urlFilter: `||${clean}^`,
          resourceTypes: ["main_frame"]
        }
      });
    }

    return addRules;
  }

  const UNORDERED_DNR_ARRAY_KEYS = new Set([
    "resourceTypes",
    "excludedResourceTypes",
    "initiatorDomains",
    "excludedInitiatorDomains",
    "requestDomains",
    "excludedRequestDomains",
    "domains",
    "excludedDomains",
    "requestMethods",
    "excludedRequestMethods",
    "tabIds",
    "excludedTabIds"
  ]);

  function canonicalizeDnrValue(val, keyName) {
    if (Array.isArray(val)) {
      const mapped = val.map((item) => canonicalizeDnrValue(item, null));
      if (keyName && UNORDERED_DNR_ARRAY_KEYS.has(keyName)) {
        return mapped.sort((a, b) => {
          const sa = JSON.stringify(a);
          const sb = JSON.stringify(b);
          return sa < sb ? -1 : sa > sb ? 1 : 0;
        });
      }
      return mapped;
    }
    if (val && typeof val === "object") {
      const out = {};
      for (const k of Object.keys(val).sort()) {
        if (val[k] !== undefined) {
          out[k] = canonicalizeDnrValue(val[k], k);
        }
      }
      return out;
    }
    return val;
  }

  function verifyDnrRulesMatch(expectedRules, actualRules) {
    const exp = Array.isArray(expectedRules) ? expectedRules : [];
    const act = Array.isArray(actualRules) ? actualRules : [];
    if (exp.length !== act.length) {
      return { ok: false, reason: `Rule count mismatch (expected ${exp.length}, active ${act.length}).` };
    }

    const actById = new Map(act.map((r) => [r.id, r]));
    for (const e of exp) {
      const a = actById.get(e.id);
      if (!a) return { ok: false, reason: `Missing rule id ${e.id}.` };
      if (JSON.stringify(canonicalizeDnrValue(e)) !== JSON.stringify(canonicalizeDnrValue(a))) {
        return { ok: false, reason: `Rule ${e.id} mismatch against expected configuration.` };
      }
    }
    return { ok: true, reason: null };
  }

  const api = {
    OFFICIAL_BRAND_DOMAINS,
    MAX_TEMP_BLOCKED_HOSTS,
    isValidHostname,
    sanitizeDomainList,
    upsertLruHost,
    isDomainInList,
    isExactHostInList,
    isPrivateOrLocalHost,
    getRegistrableDomain,
    assessUrlThreat,
    shouldBlockNavigation,
    cookieMatchesHost,
    validateSecurityHeader,
    calculateSecurityScore,
    buildDynamicDnrRules,
    verifyDnrRulesMatch
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ThreatEngine = api;
  }
})(typeof self !== "undefined" ? self : globalThis);
