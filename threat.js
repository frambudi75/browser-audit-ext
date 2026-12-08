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
    if (isDomainInList(host, cfg.whitelistDomains)) {
      return { level: "safe", reasons: [] };
    }

    let level = "safe";
    const reasons = [];
    const raise = (newLevel, reason) => {
      reasons.push(reason);
      if (LEVEL_RANK[newLevel] > LEVEL_RANK[level]) level = newLevel;
    };

    if (isDomainInList(host, cfg.customBlocklist)) {
      raise("critical", "Domain is listed in your custom blocklist.");
    }

    // Local development hosts (localhost, XAMPP, intranet) only honor the blocklist.
    if (isPrivateOrLocalHost(host)) {
      return { level, reasons };
    }

    if (parsed.username) {
      const user = decodeURIComponent(parsed.username).toLowerCase();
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

  const api = {
    OFFICIAL_BRAND_DOMAINS,
    isDomainInList,
    isPrivateOrLocalHost,
    getRegistrableDomain,
    assessUrlThreat,
    shouldBlockNavigation,
    cookieMatchesHost
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ThreatEngine = api;
  }
})(typeof self !== "undefined" ? self : globalThis);
