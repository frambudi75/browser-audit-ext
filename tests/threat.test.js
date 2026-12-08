const test = require("node:test");
const assert = require("node:assert/strict");
const {
  MAX_TEMP_BLOCKED_HOSTS,
  sanitizeDomainList,
  upsertLruHost,
  assessUrlThreat,
  shouldBlockNavigation,
  cookieMatchesHost,
  getRegistrableDomain,
  isExactHostInList,
  validateSecurityHeader,
  calculateSecurityScore,
  buildDynamicDnrRules,
  verifyDnrRulesMatch
} = require("../threat.js");

const balanced = { policyMode: "balanced", whitelistDomains: [], customBlocklist: [] };
const strict = { policyMode: "strict", whitelistDomains: [], customBlocklist: [] };

function levelOf(url, settings = balanced) {
  return assessUrlThreat(url, settings).level;
}

test("legitimate sites are not flagged", () => {
  const safeUrls = [
    "https://www.google.com/search?q=test",
    "https://accounts.google.com/signin",
    "https://www.google.com.au/",
    "https://www.google.co.uk/",
    "https://www.google.de/",
    "https://github.com/frambudi75/browser-audit-ext",
    "https://frambudi75.github.io/",
    "https://github-readme-stats.vercel.app/api",
    "https://ib.bri.co.id/",
    "https://www.klikbca.com/",
    "https://login.microsoftonline.com/",
    "https://www.paypal.com/signin",
    "https://appleid.apple.com/",
    "https://otakudesu.blog/",
    "https://www.youtube.com/watch?v=1"
  ];
  for (const url of safeUrls) {
    assert.equal(levelOf(url), "safe", url);
  }
});

test("brand names inside unrelated words are not flagged", () => {
  const safeUrls = [
    "https://pineapple-recipes.com/",
    "https://fabric-store.com/",
    "https://novo-shop.com/",
    "https://cambridge-university.org/",
    "https://brilliant.org/",
    "https://danamon.co.id/",
    "https://applebees.com/",
    "https://www.abcabc.com/",
    "https://jordana-store.com/login"
  ];
  for (const url of safeUrls) {
    assert.equal(levelOf(url), "safe", url);
  }
});

test("brand mention without login words is not flagged", () => {
  assert.equal(levelOf("https://google-fonts-helper.dev/"), "safe");
  assert.equal(levelOf("https://paypal-community-fans.com/"), "safe");
});

test("local and development hosts are ignored", () => {
  const localUrls = [
    "http://localhost/keamanan/",
    "http://127.0.0.1:8080/login",
    "http://192.168.5.11/admin",
    "http://bca-login.test/",
    "http://paypal-verify.localhost/",
    "http://intranet/login",
    "http://[fd00::1]/login",
    "http://[fe80::1]/login",
    "http://[::ffff:127.0.0.1]/login"
  ];
  for (const url of localUrls) {
    assert.equal(levelOf(url, strict), "safe", url);
  }
});

test("unlisted ccTLD brand domains are not blindly trusted", () => {
  assert.equal(levelOf("https://login.paypal.co.uk/"), "high");
  assert.equal(levelOf("https://secure-apple.io/"), "high");
});

test("local hosts still respect the custom blocklist", () => {
  const cfg = { ...balanced, customBlocklist: ["evil.test"] };
  assert.equal(levelOf("http://evil.test/", cfg), "critical");
});

test("custom blocklist matches domain and subdomains", () => {
  const cfg = { ...balanced, customBlocklist: ["evil-phish.xyz"] };
  assert.equal(levelOf("https://evil-phish.xyz/", cfg), "critical");
  assert.equal(levelOf("https://login.evil-phish.xyz/", cfg), "critical");
  assert.equal(levelOf("https://notevil-phish.xyz/", cfg), "safe");
});

test("whitelist overrides heuristics", () => {
  const cfg = { ...balanced, whitelistDomains: ["paypal-login.com"] };
  assert.equal(levelOf("https://paypal-login.com/", cfg), "safe");
});

test("credential spoofing with a domain before @ is critical", () => {
  assert.equal(levelOf("https://google.com@evil.example.org/"), "critical");
  assert.equal(levelOf("https://user@example.org/"), "high");
});

test("official domain used as subdomain is critical", () => {
  assert.equal(levelOf("https://paypal.com.secure-account.net/"), "critical");
  assert.equal(levelOf("https://www.bca.co.id.verify-now.com/"), "critical");
});

test("brand impersonation with login words is flagged", () => {
  assert.equal(levelOf("https://paypal-login.com/"), "high");
  assert.equal(levelOf("https://bca-verify.net/"), "high");
  assert.equal(levelOf("https://paypallogin.com/"), "high");
  assert.equal(levelOf("https://paypa1-secure.com/"), "high");
  assert.equal(levelOf("https://g00gle-account.net/"), "high");
  assert.equal(levelOf("https://login.bri.id/"), "high");
});

test("brand + login words + risky TLD is critical", () => {
  assert.equal(levelOf("https://bca-login.xyz/"), "critical");
  assert.equal(levelOf("https://microsoft-verify.top/"), "critical");
});

test("punycode is a warning, not a block", () => {
  assert.equal(levelOf("https://xn--mnchen-3ya.de/"), "high");
  assert.equal(shouldBlockNavigation(assessUrlThreat("https://xn--mnchen-3ya.de/", balanced), "balanced"), false);
});

test("block decision follows policy", () => {
  const high = { level: "high", reasons: ["x"] };
  const critical = { level: "critical", reasons: ["x"] };
  assert.equal(shouldBlockNavigation(high, "balanced"), false);
  assert.equal(shouldBlockNavigation(high, "custom"), false);
  assert.equal(shouldBlockNavigation(high, "strict"), true);
  assert.equal(shouldBlockNavigation(critical, "balanced"), true);
  assert.equal(shouldBlockNavigation({ level: "safe", reasons: [] }, "strict"), false);
});

test("strict-only checks", () => {
  assert.equal(levelOf("http://45.12.33.10/login", balanced), "safe");
  assert.equal(levelOf("http://45.12.33.10/login", strict), "high");
});

test("non-http URLs are safe", () => {
  assert.equal(levelOf("chrome://extensions"), "safe");
  assert.equal(levelOf("edge://settings"), "safe");
  assert.equal(levelOf(""), "safe");
  assert.equal(levelOf("not a url"), "safe");
});

test("registrable domain handles multi-part suffixes", () => {
  assert.equal(getRegistrableDomain("ib.bri.co.id"), "bri.co.id");
  assert.equal(getRegistrableDomain("a.b.example.com"), "example.com");
  assert.equal(getRegistrableDomain("user.github.io"), "user.github.io");
});

test("cookie host matching respects host-only and domain cookies", () => {
  const shared = { domain: ".example.com", hostOnly: false };
  const hostOnlyApi = { domain: "api.example.com", hostOnly: true };

  assert.equal(cookieMatchesHost(shared, "dashboard.example.com"), true);
  assert.equal(cookieMatchesHost(shared, "example.com"), true);
  assert.equal(cookieMatchesHost(shared, "notexample.com"), false);

  assert.equal(cookieMatchesHost(hostOnlyApi, "api.example.com"), true);
  assert.equal(cookieMatchesHost(hostOnlyApi, "dashboard.example.com"), false);
  assert.equal(cookieMatchesHost(hostOnlyApi, "v2.api.example.com"), false);
});

test("custom blocklist wins over whitelist", () => {
  const cfg = {
    policyMode: "balanced",
    whitelistDomains: ["example.com", "evil-phish.xyz"],
    customBlocklist: ["evil-phish.xyz", "bad.example.com"]
  };
  assert.equal(levelOf("https://evil-phish.xyz/", cfg), "critical");
  assert.equal(levelOf("https://bad.example.com/login", cfg), "critical");
  assert.equal(levelOf("https://app.example.com/", cfg), "safe");
});

test("malformed percent-encoding in username does not throw", () => {
  assert.doesNotThrow(() => assessUrlThreat("https://%E0%A4%A@example.com/", balanced));
  assert.equal(levelOf("https://%E0%A4%A@example.com/"), "high");
});

test("session allowlist helper matches exact host only", () => {
  const allowlist = ["evil-phish.xyz"];
  assert.equal(isExactHostInList("evil-phish.xyz", allowlist), true);
  assert.equal(isExactHostInList("sub.evil-phish.xyz", allowlist), false);
});

test("security score evaluates header quality and 0-cookie baseline", () => {
  const strongHeaders = {
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=()"
  };
  const weakHeaders = {
    "content-security-policy": "default-src * 'unsafe-inline'",
    "strict-transport-security": "max-age=60",
    "x-frame-options": "",
    "x-content-type-options": "invalid"
  };

  const strongScore = calculateSecurityScore(true, strongHeaders, [], [], []);
  const weakScore = calculateSecurityScore(true, weakHeaders, [], [], []);
  // 30 (HTTPS) + 38 (strong headers without object-src/frame-ancestors/base-uri) + 15 (neutral 0-cookie baseline) = 83
  assert.equal(strongScore, 83);
  assert.ok(weakScore < strongScore);
});

test("strict header validation checks actual directive values", () => {
  assert.equal(validateSecurityHeader("x-frame-options", "DENY").status, "strong");
  assert.equal(validateSecurityHeader("x-frame-options", "ALLOWALL").status, "weak");
  assert.equal(validateSecurityHeader("x-frame-options", "ALLOWALL").points, 0);

  assert.equal(validateSecurityHeader("referrer-policy", "no-referrer, strict-origin").status, "strong");
  assert.equal(validateSecurityHeader("referrer-policy", "unsafe-url").points, 0);

  assert.equal(validateSecurityHeader("permissions-policy", "camera=(), geolocation=()").status, "strong");
  assert.equal(validateSecurityHeader("permissions-policy", "not-a-valid-policy").status, "weak");

  assert.equal(
    validateSecurityHeader("content-security-policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'").points,
    12
  );
  assert.equal(validateSecurityHeader("content-security-policy", "upgrade-insecure-requests").status, "weak");
});

test("DNR rule builder keeps custom blocklist and temp phishing hosts above whitelist", () => {
  const rules = buildDynamicDnrRules(
    {
      networkBlockerEnabled: true,
      whitelistDomains: ["example.com", "evil.xyz"],
      customBlocklist: ["evil.xyz"]
    },
    ["google-analytics.com"],
    ["phish-login.top"]
  );

  const allowRule = rules.find((r) => r.action.type === "allow");
  assert.ok(allowRule);
  assert.equal(allowRule.priority, 2);
  assert.deepEqual(allowRule.condition.requestDomains, ["google-analytics.com"]);

  const redirectRules = rules.filter((r) => r.action.type === "redirect");
  assert.equal(redirectRules.length, 2);
  assert.ok(redirectRules.every((r) => r.priority === 10 && r.action.redirect.extensionPath === "/warning.html"));
});

test("LRU temporary blocklist keeps newest 50 hosts so #51 is always protected", () => {
  let list = [];
  for (let i = 1; i <= 55; i++) {
    list = upsertLruHost(list, `phish-${i}.xyz`);
  }
  assert.equal(list.length, MAX_TEMP_BLOCKED_HOSTS);
  assert.equal(list[0], "phish-55.xyz");
  assert.equal(list.includes("phish-1.xyz"), false);

  const rules = buildDynamicDnrRules({ customBlocklist: [] }, [], list);
  const hasNewest = rules.some((r) => r.condition.urlFilter === "||phish-55.xyz^");
  assert.equal(hasNewest, true);
});

test("CSP parser handles duplicate directives, nonces, hashes, and malformed input", () => {
  // Duplicate directive: first occurrence wins per W3C CSP spec.
  const dupFirstStrong = validateSecurityHeader(
    "content-security-policy",
    "script-src 'self'; script-src 'unsafe-inline'"
  );
  assert.equal(dupFirstStrong.status, "strong");

  const dupFirstWeak = validateSecurityHeader(
    "content-security-policy",
    "script-src 'unsafe-inline'; script-src 'self'"
  );
  assert.equal(dupFirstWeak.status, "weak");

  // 'unsafe-inline' is ignored by browsers when a >= 128-bit (16-byte) nonce or sha256 hash is present.
  const withNonce = validateSecurityHeader(
    "content-security-policy",
    "script-src 'nonce-AAAAAAAAAAAAAAAAAAAAAA==' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
  );
  assert.equal(withNonce.status, "strong");
  assert.equal(withNonce.points, 12);

  const withHash = validateSecurityHeader(
    "content-security-policy",
    "script-src 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=' 'unsafe-inline'"
  );
  assert.equal(withHash.status, "strong");

  // Wrong-length or invalid Base64 CSP hashes must be rejected as invalid
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'sha256-xyz987=='").status, "invalid");
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'sha384-short'").status, "invalid");
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'sha512-short'").status, "invalid");

  // Malformed CSP
  assert.equal(validateSecurityHeader("content-security-policy", ";;; !!!").status, "invalid");
  assert.equal(validateSecurityHeader("content-security-policy", ";;; !!!").points, 0);
});

test("Permissions-Policy rejects unknown features and invalid allowlists", () => {
  assert.equal(validateSecurityHeader("permissions-policy", "unknown-xyz=()").status, "weak");
  assert.equal(validateSecurityHeader("permissions-policy", "camera=(bad-token)").status, "weak");
  assert.equal(
    validateSecurityHeader("permissions-policy", "camera=(), microphone=(self \"https://app.example.com\")").status,
    "strong"
  );
});

test("DNR sync serialization and storage failure handling with mocked chrome API", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const threatEngine = require("../threat.js");

  let dynamicRules = [];
  let localStore = {
    policyMode: "strict",
    networkBlockerEnabled: true,
    whitelistDomains: ["trusted.com"],
    customBlocklist: ["evil.xyz"],
    securityEvents: []
  };
  let failStorageWrite = false;

  const chromeMock = {
    runtime: {
      getURL: (p) => `chrome-extension://testid/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: {
        get: async (defaults) => ({ ...defaults, ...localStore }),
        set: async (obj) => {
          if (failStorageWrite) throw new Error("Quota exceeded");
          localStore = { ...localStore, ...obj };
        }
      },
      session: {
        get: async (defaults) => ({ ...defaults }),
        set: async () => {},
        remove: async () => {}
      }
    },
    declarativeNetRequest: {
      updateEnabledRulesets: async () => {},
      getDynamicRules: async () => dynamicRules,
      updateDynamicRules: async ({ removeRuleIds, addRules }) => {
        const removeSet = new Set(removeRuleIds || []);
        dynamicRules = dynamicRules.filter((r) => !removeSet.has(r.id)).concat(addRules || []);
      }
    },
    webRequest: { onHeadersReceived: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      query: async () => [],
      update: async () => {}
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    cookies: { getAll: async () => [], remove: async () => {} }
  };

  const sandbox = {
    self: { ThreatEngine: threatEngine },
    importScripts: () => {},
    chrome: chromeMock,
    URL,
    URLSearchParams,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Array,
    String,
    Boolean,
    Object
  };
  sandbox.self.ThreatEngine = threatEngine;

  const bgCode = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  vm.runInNewContext(bgCode, sandbox);

  const [r1, r2] = await Promise.all([sandbox.syncNetworkRules(), sandbox.syncNetworkRules()]);
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(r2.actualRules, r2.expectedRules);
  assert.equal(dynamicRules.length, 3); // 1 allow + 2 customBlocklist rules

  failStorageWrite = true;
  await assert.doesNotReject(() => sandbox.addTempBlockedHost("new-phish.xyz"));
});

test("CSP rejects malformed source expressions and Permissions-Policy rejects origins with path/query/hash", () => {
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'nonce-'").status, "invalid");
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'bogus'").status, "invalid");
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'self").status, "invalid");

  assert.equal(validateSecurityHeader("permissions-policy", 'camera=("https://app.example.com")').status, "strong");
  assert.equal(validateSecurityHeader("permissions-policy", 'camera=("https://app.example.com/path")').status, "weak");
  assert.equal(validateSecurityHeader("permissions-policy", 'camera=("https://app.example.com?q=1")').status, "weak");
  assert.equal(validateSecurityHeader("permissions-policy", 'camera=("https://app.example.com#frag")').status, "weak");
  assert.equal(validateSecurityHeader("permissions-policy", 'camera=("https://user@app.example.com")').status, "weak");
});

test("deep DNR rule verification detects priority, resourceTypes, and action mismatches", () => {
  const expected = buildDynamicDnrRules({ customBlocklist: ["evil.xyz"] }, [], []);
  assert.equal(verifyDnrRulesMatch(expected, expected).ok, true);

  const wrongPriority = JSON.parse(JSON.stringify(expected));
  wrongPriority[0].priority = 1;
  assert.equal(verifyDnrRulesMatch(expected, wrongPriority).ok, false);

  const wrongTypes = JSON.parse(JSON.stringify(expected));
  wrongTypes[0].condition.resourceTypes = ["script"];
  assert.equal(verifyDnrRulesMatch(expected, wrongTypes).ok, false);
});

test("concurrent add/remove temp blocklist has no lost updates and DNR recovers on mismatch", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const threatEngine = require("../threat.js");

  let dynamicRules = [];
  let dropOnce = true;
  let sessionStore = { sessionTempBlockedHosts: [] };
  let localStore = {
    policyMode: "strict",
    networkBlockerEnabled: true,
    whitelistDomains: [],
    customBlocklist: ["perm-bad.xyz"],
    securityEvents: []
  };

  const chromeMock = {
    runtime: {
      getURL: (p) => `chrome-extension://testid/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: {
        get: async (defaults) => ({ ...defaults, ...localStore }),
        set: async (obj) => {
          localStore = { ...localStore, ...obj };
        }
      },
      session: {
        get: async (defaults) => ({ ...defaults, ...sessionStore }),
        set: async (obj) => {
          // Simulate async delay so concurrent updates would race without tempBlockQueue
          await new Promise((r) => setTimeout(r, 5));
          sessionStore = { ...sessionStore, ...obj };
        },
        remove: async () => {}
      }
    },
    declarativeNetRequest: {
      updateEnabledRulesets: async () => {},
      getDynamicRules: async () => dynamicRules,
      updateDynamicRules: async ({ removeRuleIds, addRules }) => {
        const removeSet = new Set(removeRuleIds || []);
        let next = dynamicRules.filter((r) => !removeSet.has(r.id)).concat(addRules || []);
        if (dropOnce && next.length > 0) {
          dropOnce = false;
          next = next.slice(0, next.length - 1); // simulate partial apply triggering recovery
        }
        dynamicRules = next;
      }
    },
    webRequest: { onHeadersReceived: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      query: async () => [],
      update: async () => {}
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    cookies: { getAll: async () => [], remove: async () => {} }
  };

  const sandbox = {
    self: { ThreatEngine: threatEngine },
    importScripts: () => {},
    chrome: chromeMock,
    URL,
    URLSearchParams,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Array,
    String,
    Boolean,
    Object
  };
  sandbox.self.ThreatEngine = threatEngine;

  const bgCode = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  vm.runInNewContext(bgCode, sandbox);

  // Fire 5 concurrent adds and 1 remove: all 4 remaining hosts must be preserved.
  await Promise.all([
    sandbox.addTempBlockedHost("a.xyz"),
    sandbox.addTempBlockedHost("b.xyz"),
    sandbox.addTempBlockedHost("c.xyz"),
    sandbox.removeTempBlockedHost("b.xyz"),
    sandbox.addTempBlockedHost("d.xyz")
  ]);

  assert.deepEqual(sessionStore.sessionTempBlockedHosts.sort(), ["a.xyz", "c.xyz", "d.xyz"]);

  // DNR sync encounters partial apply on first write and recovers cleanly on second pass.
  const status = await sandbox.syncNetworkRules();
  assert.equal(status.ok, true);
  assert.equal(status.actualRules, status.expectedRules);
});

test("CSP semantics reject mixed 'none' and wildcard schemes, and preserve nonce case", () => {
  // object-src 'none' mixed with another origin must not earn full 12-pt bonus
  const mixedObject = validateSecurityHeader(
    "content-security-policy",
    "script-src 'self'; object-src 'none' https://cdn.example.com; frame-ancestors 'none'; base-uri 'self'"
  );
  assert.equal(mixedObject.points, 10);

  // frame-ancestors with bare scheme https: must not earn full bonus
  const bareSchemeFrame = validateSecurityHeader(
    "content-security-policy",
    "script-src 'self'; object-src 'none'; frame-ancestors https:; base-uri 'self'"
  );
  assert.equal(bareSchemeFrame.points, 10);

  // Case-sensitive >= 16-byte nonce works
  const mixedCaseNonce = validateSecurityHeader(
    "content-security-policy",
    "script-src 'nonce-AbCdEf1234567890GhIjKg==' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
  );
  assert.equal(mixedCaseNonce.status, "strong");
  assert.equal(mixedCaseNonce.points, 12);
});

test("canonical DNR verifier detects excludedResourceTypes and other condition fields", () => {
  const expected = buildDynamicDnrRules({ customBlocklist: ["evil.xyz"] }, [], []);
  const extraCond = JSON.parse(JSON.stringify(expected));
  extraCond[0].condition.excludedResourceTypes = ["font"];
  assert.equal(verifyDnrRulesMatch(expected, extraCond).ok, false);

  const extraBool = JSON.parse(JSON.stringify(expected));
  extraBool[0].condition.isUrlFilterCaseSensitive = false;
  assert.equal(verifyDnrRulesMatch(expected, extraBool).ok, false);

  // Ordered arrays (e.g. modifyHeaders.requestHeaders) must preserve order
  const modA = [{ id: 1, priority: 1, action: { type: "modifyHeaders", requestHeaders: [{ header: "A", operation: "set", value: "1" }, { header: "B", operation: "set", value: "2" }] }, condition: { urlFilter: "||a.com^", resourceTypes: ["script", "xmlhttprequest"] } }];
  const modB = [{ id: 1, priority: 1, action: { type: "modifyHeaders", requestHeaders: [{ header: "B", operation: "set", value: "2" }, { header: "A", operation: "set", value: "1" }] }, condition: { urlFilter: "||a.com^", resourceTypes: ["xmlhttprequest", "script"] } }];
  assert.equal(verifyDnrRulesMatch(modA, modB).ok, false);
});

test("storage read failure aborts temp blocklist write without wiping existing hosts", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const threatEngine = require("../threat.js");

  let writeAttempted = false;
  let dnrUpdateAttempted = false;
  let rulesetUpdateAttempted = false;
  let sessionStore = { sessionTempBlockedHosts: ["existing-bad.xyz"] };
  let localStore = { policyMode: "strict", customBlocklist: [], securityEvents: [] };

  const chromeMock = {
    runtime: {
      getURL: (p) => `chrome-extension://testid/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: {
        get: async (defaults) => ({ ...defaults, ...localStore }),
        set: async (obj) => { localStore = { ...localStore, ...obj }; }
      },
      session: {
        get: async () => { throw new Error("Session storage read error"); },
        set: async (obj) => {
          writeAttempted = true;
          sessionStore = { ...sessionStore, ...obj };
        },
        remove: async () => {}
      }
    },
    declarativeNetRequest: {
      updateEnabledRulesets: async () => {
        rulesetUpdateAttempted = true;
      },
      getDynamicRules: async () => [],
      updateDynamicRules: async () => {
        dnrUpdateAttempted = true;
      }
    },
    webRequest: { onHeadersReceived: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      query: async () => [],
      update: async () => {}
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    cookies: { getAll: async () => [], remove: async () => {} }
  };

  const sandbox = {
    self: { ThreatEngine: threatEngine },
    importScripts: () => {},
    chrome: chromeMock,
    URL,
    URLSearchParams,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Array,
    String,
    Boolean,
    Object
  };
  sandbox.self.ThreatEngine = threatEngine;

  const bgCode = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  vm.runInNewContext(bgCode, sandbox);

  const addRes = await sandbox.addTempBlockedHost("new-bad.xyz");
  assert.equal(addRes.ok, false);
  assert.equal(writeAttempted, false);
  assert.deepEqual(sessionStore.sessionTempBlockedHosts, ["existing-bad.xyz"]);

  const syncRes = await sandbox.syncNetworkRules();
  assert.equal(syncRes.ok, false);
  assert.equal(dnrUpdateAttempted, false);
  assert.equal(rulesetUpdateAttempted, false);
});

test("CSP supports non-source-list directives and rejects malformed nonce padding", () => {
  const withReportTo = validateSecurityHeader(
    "content-security-policy",
    "script-src 'self'; report-to csp-reporting-endpoint; upgrade-insecure-requests; sandbox allow-scripts allow-same-origin"
  );
  assert.equal(withReportTo.status, "strong");

  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'self'; sandbox allow-bogus").status, "invalid");
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'self'; upgrade-insecure-requests extra").status, "invalid");

  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'nonce-abc=defgh'").status, "invalid");
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'nonce-abcdefgh==='").status, "invalid");
  // Short Base64 nonce (valid syntax, < 16 bytes) is weak, not strong
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'nonce-AA=='").status, "weak");
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'nonce-abcdef=='").status, "weak");
  // >= 16 bytes (128-bit) valid Base64 nonce is strong
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'nonce-AAAAAAAAAAAAAAAAAAAAAA=='").status, "strong");

  // 'unsafe-hashes' and wildcard port :* are valid CSP source expressions
  assert.equal(
    validateSecurityHeader("content-security-policy", "script-src 'self' 'unsafe-hashes' https://example.com:*").status,
    "strong"
  );
});

test("sanitizeDomainList rejects full URLs, paths, ports, and invalid hostnames", () => {
  const cleaned = sanitizeDomainList([
    "github.com",
    "Sub.Example.COM",
    "https://bank.example/login",
    "example.com:8080",
    "bad domain.com",
    "foo^bar.xyz",
    "invalid_underscore.com",
    "localhost",
    null,
    123
  ]);
  assert.deepEqual(cleaned, ["github.com", "sub.example.com"]);
});

test("CSP host-source rejects malformed labels like bad..example.com", () => {
  assert.equal(validateSecurityHeader("content-security-policy", "script-src https://bad..example.com").status, "invalid");
  assert.equal(validateSecurityHeader("content-security-policy", "script-src 'self'; frame-ancestors https://bad..example.com").status, "invalid");
  assert.equal(validateSecurityHeader("content-security-policy", "script-src https://example.com:99999").status, "invalid");
});

test("DNR sync rolls back both static ruleset and previous dynamic rules if updateDynamicRules fails", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const threatEngine = require("../threat.js");

  const initialRule = { id: 99, priority: 1, action: { type: "block" }, condition: { urlFilter: "||old.xyz^", resourceTypes: ["script"] } };
  let enabledRulesets = [];
  let dynamicRules = [JSON.parse(JSON.stringify(initialRule))];
  let localStore = {
    policyMode: "strict",
    networkBlockerEnabled: true,
    whitelistDomains: [],
    customBlocklist: ["evil.xyz"],
    securityEvents: []
  };

  const chromeMock = {
    runtime: {
      getURL: (p) => `chrome-extension://testid/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: {
        get: async (defaults) => ({ ...defaults, ...localStore }),
        set: async (obj) => { localStore = { ...localStore, ...obj }; }
      },
      session: {
        get: async () => ({ sessionTempBlockedHosts: [] }),
        set: async () => {},
        remove: async () => {}
      }
    },
    declarativeNetRequest: {
      getEnabledRulesets: async () => [...enabledRulesets],
      updateEnabledRulesets: async ({ enableRulesetIds, disableRulesetIds }) => {
        if (enableRulesetIds) {
          for (const id of enableRulesetIds) {
            if (!enabledRulesets.includes(id)) enabledRulesets.push(id);
          }
        }
        if (disableRulesetIds) {
          enabledRulesets = enabledRulesets.filter((id) => !disableRulesetIds.includes(id));
        }
      },
      getDynamicRules: async () => dynamicRules,
      updateDynamicRules: async ({ removeRuleIds, addRules }) => {
        if (addRules && addRules.some((r) => r.id >= 1000)) {
          throw new Error("DNR quota exceeded");
        }
        const removeSet = new Set(removeRuleIds || []);
        dynamicRules = dynamicRules.filter((r) => !removeSet.has(r.id)).concat(addRules || []);
      }
    },
    webRequest: { onHeadersReceived: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      query: async () => [],
      update: async () => {}
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    cookies: { getAll: async () => [], remove: async () => {} }
  };

  const sandbox = {
    self: { ThreatEngine: threatEngine },
    importScripts: () => {},
    chrome: chromeMock,
    URL,
    URLSearchParams,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Array,
    String,
    Boolean,
    Object
  };
  sandbox.self.ThreatEngine = threatEngine;

  const bgCode = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  vm.runInNewContext(bgCode, sandbox);

  const res = await sandbox.syncNetworkRules();
  assert.equal(res.ok, false);
  assert.equal(res.rolledBack, true);
  assert.deepEqual(enabledRulesets, []);
  assert.deepEqual(JSON.parse(JSON.stringify(dynamicRules)), [initialRule]);
});

test("DNR sync aborts without mutating state if getEnabledRulesets fails", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const threatEngine = require("../threat.js");

  let rulesetUpdateAttempted = false;
  let dnrUpdateAttempted = false;
  let localStore = { policyMode: "strict", networkBlockerEnabled: true, customBlocklist: ["evil.xyz"], securityEvents: [] };

  const chromeMock = {
    runtime: {
      getURL: (p) => `chrome-extension://testid/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: {
        get: async (defaults) => ({ ...defaults, ...localStore }),
        set: async (obj) => { localStore = { ...localStore, ...obj }; }
      },
      session: {
        get: async () => ({ sessionTempBlockedHosts: [] }),
        set: async () => {},
        remove: async () => {}
      }
    },
    declarativeNetRequest: {
      getEnabledRulesets: async () => { throw new Error("Ruleset read failure"); },
      updateEnabledRulesets: async () => { rulesetUpdateAttempted = true; },
      getDynamicRules: async () => [],
      updateDynamicRules: async () => { dnrUpdateAttempted = true; }
    },
    webRequest: { onHeadersReceived: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      query: async () => [],
      update: async () => {}
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    cookies: { getAll: async () => [], remove: async () => {} }
  };

  const sandbox = {
    self: { ThreatEngine: threatEngine },
    importScripts: () => {},
    chrome: chromeMock,
    URL,
    URLSearchParams,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Array,
    String,
    Boolean,
    Object
  };
  sandbox.self.ThreatEngine = threatEngine;

  const bgCode = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  vm.runInNewContext(bgCode, sandbox);

  const res = await sandbox.syncNetworkRules();
  assert.equal(res.ok, false);
  assert.equal(rulesetUpdateAttempted, false);
  assert.equal(dnrUpdateAttempted, false);
});

test("DNR sync rolls back dynamic rules when verification fails after recovery, and logs DNR_ROLLBACK_FAILED if rollback fails", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const threatEngine = require("../threat.js");

  const initialRule = { id: 77, priority: 1, action: { type: "block" }, condition: { urlFilter: "||prev.xyz^", resourceTypes: ["script"] } };
  let enabledRulesets = [];
  let dynamicRules = [JSON.parse(JSON.stringify(initialRule))];
  let corruptVerify = true;
  let breakRollback = false;
  let localStore = { policyMode: "strict", networkBlockerEnabled: true, customBlocklist: ["evil.xyz"], securityEvents: [] };

  const chromeMock = {
    runtime: {
      getURL: (p) => `chrome-extension://testid/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: {
        get: async (defaults) => ({ ...defaults, ...localStore }),
        set: async (obj) => { localStore = { ...localStore, ...obj }; }
      },
      session: {
        get: async () => ({ sessionTempBlockedHosts: [] }),
        set: async () => {},
        remove: async () => {}
      }
    },
    declarativeNetRequest: {
      getEnabledRulesets: async () => [...enabledRulesets],
      updateEnabledRulesets: async ({ enableRulesetIds, disableRulesetIds }) => {
        if (enableRulesetIds) {
          for (const id of enableRulesetIds) {
            if (!enabledRulesets.includes(id)) enabledRulesets.push(id);
          }
        }
        if (disableRulesetIds) {
          enabledRulesets = enabledRulesets.filter((id) => !disableRulesetIds.includes(id));
        }
      },
      getDynamicRules: async () => dynamicRules,
      updateDynamicRules: async ({ removeRuleIds, addRules }) => {
        const removeSet = new Set(removeRuleIds || []);
        let next = dynamicRules.filter((r) => !removeSet.has(r.id)).concat(addRules || []);
        // Corrupt the new rules (id >= 1000) so verification + recovery fail; allow rollback (id === 77) unless breakRollback is true
        if (corruptVerify && addRules && addRules.some((r) => r.id >= 1000)) {
          next = next.slice(0, 1);
        }
        if (breakRollback && addRules && addRules.some((r) => r.id === 77)) {
          next = []; // rollback drops rule 77!
        }
        dynamicRules = next;
      }
    },
    webRequest: { onHeadersReceived: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      query: async () => [],
      update: async () => {}
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    cookies: { getAll: async () => [], remove: async () => {} }
  };

  const sandbox = {
    self: { ThreatEngine: threatEngine },
    importScripts: () => {},
    chrome: chromeMock,
    URL,
    URLSearchParams,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Array,
    String,
    Boolean,
    Object
  };
  sandbox.self.ThreatEngine = threatEngine;

  const bgCode = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  vm.runInNewContext(bgCode, sandbox);

  // Case A: Verification fails -> full rollback succeeds
  const resA = await sandbox.syncNetworkRules();
  assert.equal(resA.ok, false);
  assert.equal(resA.rolledBack, true);
  assert.deepEqual(enabledRulesets, []);
  assert.deepEqual(JSON.parse(JSON.stringify(dynamicRules)), [initialRule]);

  // Case B: Rollback itself fails verification -> DNR_ROLLBACK_FAILED logged
  breakRollback = true;
  const resB = await sandbox.syncNetworkRules();
  assert.equal(resB.ok, false);
  assert.equal(resB.rolledBack, false);
  assert.equal(localStore.securityEvents.some((e) => e.type === "DNR_ROLLBACK_FAILED"), true);
});

test("verifyFullDnrState rejects non-array getEnabledRulesets responses even when ruleset should be disabled", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");

  const threatEngine = require("../threat.js");
  let rulesetsResponse = null;

  const chromeMock = {
    runtime: {
      getURL: (p) => `chrome-extension://testid/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: { get: async (d) => d, set: async () => {} },
      session: { get: async () => ({ sessionTempBlockedHosts: [] }), set: async () => {}, remove: async () => {} }
    },
    declarativeNetRequest: {
      getEnabledRulesets: async () => rulesetsResponse,
      updateEnabledRulesets: async () => {},
      getDynamicRules: async () => [],
      updateDynamicRules: async () => {}
    },
    webRequest: { onHeadersReceived: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      query: async () => [],
      update: async () => {}
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    cookies: { getAll: async () => [], remove: async () => {} }
  };

  const sandbox = {
    self: { ThreatEngine: threatEngine },
    importScripts: () => {},
    chrome: chromeMock,
    URL,
    URLSearchParams,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Array,
    String,
    Boolean,
    Object
  };
  sandbox.self.ThreatEngine = threatEngine;

  const bgCode = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  vm.runInNewContext(bgCode, sandbox);

  rulesetsResponse = null;
  const nullCheck = await sandbox.verifyFullDnrState([], false);
  assert.equal(nullCheck.ok, false);
  assert.equal(nullCheck.reason, "Invalid enabled rulesets response.");

  rulesetsResponse = { unexpected: true };
  const objCheck = await sandbox.verifyFullDnrState([], false);
  assert.equal(objCheck.ok, false);
  assert.equal(objCheck.reason, "Invalid enabled rulesets response.");

  rulesetsResponse = [];
  const validDisabledCheck = await sandbox.verifyFullDnrState([], false);
  assert.equal(validDisabledCheck.ok, true);
});

test("session storage array with invalid elements is flagged as STORAGE_CORRUPT", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const threatEngine = require("../threat.js");

  let writeAttempted = false;
  let dnrUpdateAttempted = false;
  let sessionStore = { sessionTempBlockedHosts: ["bad-domain.example", {}, null, 123] };
  let localStore = { policyMode: "strict", customBlocklist: [], securityEvents: [] };

  const chromeMock = {
    runtime: {
      getURL: (p) => `chrome-extension://testid/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: {
        get: async (defaults) => ({ ...defaults, ...localStore }),
        set: async (obj) => { localStore = { ...localStore, ...obj }; }
      },
      session: {
        get: async () => ({ ...sessionStore }),
        set: async () => { writeAttempted = true; },
        remove: async () => {}
      }
    },
    declarativeNetRequest: {
      updateEnabledRulesets: async () => {},
      getDynamicRules: async () => [],
      updateDynamicRules: async () => { dnrUpdateAttempted = true; }
    },
    webRequest: { onHeadersReceived: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      query: async () => [],
      update: async () => {}
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    cookies: { getAll: async () => [], remove: async () => {} }
  };

  const sandbox = {
    self: { ThreatEngine: threatEngine },
    importScripts: () => {},
    chrome: chromeMock,
    URL,
    URLSearchParams,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Array,
    String,
    Boolean,
    Object
  };
  sandbox.self.ThreatEngine = threatEngine;

  const bgCode = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  vm.runInNewContext(bgCode, sandbox);

  const addRes = await sandbox.addTempBlockedHost("another-bad.xyz");
  assert.equal(addRes.ok, false);
  assert.equal(writeAttempted, false);
  assert.equal(localStore.securityEvents.some((e) => e.type === "STORAGE_CORRUPT"), true);

  const syncRes = await sandbox.syncNetworkRules();
  assert.equal(syncRes.ok, false);
  assert.equal(dnrUpdateAttempted, false);
});

test("corrupt non-array session storage is flagged as STORAGE_CORRUPT and never overwritten", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const vm = require("node:vm");
  const threatEngine = require("../threat.js");

  let writeAttempted = false;
  let dnrUpdateAttempted = false;
  let sessionStore = { sessionTempBlockedHosts: { corrupt: true } };
  let localStore = { policyMode: "strict", customBlocklist: [], securityEvents: [] };

  const chromeMock = {
    runtime: {
      getURL: (p) => `chrome-extension://testid/${p}`,
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: () => {} }
    },
    storage: {
      local: {
        get: async (defaults) => ({ ...defaults, ...localStore }),
        set: async (obj) => { localStore = { ...localStore, ...obj }; }
      },
      session: {
        get: async () => ({ ...sessionStore }),
        set: async (obj) => {
          writeAttempted = true;
          sessionStore = { ...sessionStore, ...obj };
        },
        remove: async () => {}
      }
    },
    declarativeNetRequest: {
      updateEnabledRulesets: async () => {},
      getDynamicRules: async () => [],
      updateDynamicRules: async () => {
        dnrUpdateAttempted = true;
      }
    },
    webRequest: { onHeadersReceived: { addListener: () => {} } },
    webNavigation: { onBeforeNavigate: { addListener: () => {} } },
    tabs: {
      onUpdated: { addListener: () => {} },
      onActivated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
      query: async () => [],
      update: async () => {}
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    cookies: { getAll: async () => [], remove: async () => {} }
  };

  const sandbox = {
    self: { ThreatEngine: threatEngine },
    importScripts: () => {},
    chrome: chromeMock,
    URL,
    URLSearchParams,
    Map,
    Set,
    Promise,
    Date,
    Math,
    Array,
    String,
    Boolean,
    Object
  };
  sandbox.self.ThreatEngine = threatEngine;

  const bgCode = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
  vm.runInNewContext(bgCode, sandbox);

  const addRes = await sandbox.addTempBlockedHost("new-bad.xyz");
  assert.equal(addRes.ok, false);
  assert.equal(writeAttempted, false);
  assert.equal(localStore.securityEvents.some((e) => e.type === "STORAGE_CORRUPT"), true);

  const syncRes = await sandbox.syncNetworkRules();
  assert.equal(syncRes.ok, false);
  assert.equal(dnrUpdateAttempted, false);
});
