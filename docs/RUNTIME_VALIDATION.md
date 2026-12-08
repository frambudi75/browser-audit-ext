# Runtime Validation Report — v1.7.8

This document records the cross-browser runtime validation for **Cookie & Security Auditor** (`manifest.json` `1.7.8`).

## Test Environment

| Component | Value |
| :--- | :--- |
| **Extension Version** | `1.7.8` |
| **Validated Commit SHA** | `73fe98e` |
| **Unit Test Baseline** | `node --test tests/threat.test.js` — `43/43` passed |
| **Operating System** | `Windows_NT 10.0.19045` (`x64`) |
| **Microsoft Edge** | `Edg/158.0.4370.61` |
| **Google Chrome (Chrome for Testing)** | `Chrome/158.0.8127.107` |
| **Profile Isolation** | Temporary `--user-data-dir` per browser run |

---

## Scenarios & Actual Results

### Stage 1 — DNR Failure Simulation

Simulated via an in-memory CDP wrapper around `chrome.declarativeNetRequest` inside the isolated extension service worker, restored in a `finally` block.

| Scenario | Expected Behavior | Edge (`Edg/158.0.4370.61`) | Chrome for Testing (`158.0.8127.107`) |
| :--- | :--- | :--- | :--- |
| `getDynamicRules()` fails | Sync aborts; no DNR mutation | `ok: false`, `rulesUnchanged: true` | `ok: false`, `rulesUnchanged: true` |
| `getEnabledRulesets()` fails | Sync aborts; no ruleset mutation | `ok: false`, `rulesetsUnchanged: true` | `ok: false`, `rulesetsUnchanged: true` |
| `updateEnabledRulesets()` fails | State remains unchanged | `ok: false`, `rulesetsUnchanged: true` | `ok: false`, `rulesetsUnchanged: true` |
| `updateDynamicRules()` fails | Full rollback to baseline rules | `ok: false`, `rolledBack: true`, `restoredBaseline: true` | `ok: false`, `rolledBack: true`, `restoredBaseline: true` |
| Verification fails once | Single recovery succeeds | `ok: true` | `ok: true` |
| Verification + recovery fail | Full rollback to baseline rules | `ok: false`, `rolledBack: true`, `restoredBaseline: true` | `ok: false`, `rolledBack: true`, `restoredBaseline: true` |
| Full rollback fails verification | `DNR_ROLLBACK_FAILED` logged | `ok: false`, `rolledBack: false`, `hasEvent: true` | `ok: false`, `rolledBack: false`, `hasEvent: true` |

### Stage 2 — Service Worker Lifecycle

| Scenario | Expected Behavior | Edge | Chrome for Testing |
| :--- | :--- | :--- | :--- |
| Stop SW (`Target.closeTarget`) and wake via new tab | `sessionTempBlockedHosts`, dynamic rules, custom blocklist, and `tracker_ruleset` remain consistent | `tempOk: true`, `hasTempHost: true`, `hasTempRule: true`, `hasCustomRule: true`, `trackerEnabled: true` | `tempOk: true`, `hasTempHost: true`, `hasTempRule: true`, `hasCustomRule: true`, `trackerEnabled: true` |

### Stage 3 — Tracker Blocking, Custom Blocklist & Whitelist

Tested on a local HTTP test page (`http://127.0.0.1:<port>/test.html`) inspecting CDP `Network.responseReceived` and `Network.loadingFailed`.

| Request | Condition | Edge | Chrome for Testing |
| :--- | :--- | :--- | :--- |
| `/app.js` (same-origin local script) | Default (`trackerBlocking: true`) | HTTP `200` (no false positive) | HTTP `200` (no false positive) |
| `https://www.google-analytics.com/analytics.js` | Default (`trackerBlocking: true`) | Blocked by DNR (`net::ERR_BLOCKED_BY_CLIENT`, `blockedReason: "other"`) | Blocked by DNR (`net::ERR_BLOCKED_BY_CLIENT`, `blockedReason: "other"`) |
| `https://custom-blocked.test/evil.js` | `customBlocklist: ["custom-blocked.test"]` | Blocked by DNR (`net::ERR_BLOCKED_BY_CLIENT`) | Blocked by DNR (`net::ERR_BLOCKED_BY_CLIENT`) |
| `https://www.google-analytics.com/analytics.js` | `whitelistDomains: ["127.0.0.1"]` (initiator allow rule, `priority: 2`) | Not blocked by DNR (`blocked: false`, `blockedReason: null`) | Not blocked by DNR (`blocked: false`, `blockedReason: null`) |

### Stage 4 — Concurrency, Multi-Tab, Repeated SW Restart & Full Browser Restart

| Scenario | Expected Behavior | Edge | Chrome for Testing |
| :--- | :--- | :--- | :--- |
| **4a. Two tabs, different initiators** | `localhost` (non-whitelisted) still blocks tracker while `127.0.0.1` (whitelisted) allows it | `localhostNotWhitelistedBlocked: true` | `localhostNotWhitelistedBlocked: true` |
| **4b. Whitelist + blocklist overlap** | `customBlocklist` (`priority: 10`) overrides `whitelistDomains` (`priority: 2`) | `overlapBlockWinsOverWhitelist: true` | `overlapBlockWinsOverWhitelist: true` |
| **4c. 5x concurrent `syncNetworkRules()`** | Queue serializes updates (`maxActive === 1`) and converges on final state | `allOk: true`, `maxActive: 1`, `hasFinal4: true` | `allOk: true`, `maxActive: 1`, `hasFinal4: true` |
| **4d. 3x repeated SW restarts** | Dynamic rules remain consistent across restarts | `hasFinal4: true`, `hasCustom: true` | `hasFinal4: true`, `hasCustom: true` |
| **4e. Full browser restart (same `userDataDir`)** | `chrome.storage.local`, dynamic rules, and `tracker_ruleset` persist after startup sync | `trackerEnabled: true`, `hasCustom: true`, `hasFinal4: true`, `storedCustomCount: 2`, `storedWhitelistCount: 1` | `trackerEnabled: true`, `hasCustom: true`, `hasFinal4: true`, `storedCustomCount: 2`, `storedWhitelistCount: 1` |

---

## Behavioral Observations & Differences

1. **Chrome Stable vs. Chrome for Testing (`--load-extension`)**:
   - Branded Google Chrome Stable ignores `--load-extension` by policy, so automated CDP validation used the official **Chrome for Testing** binary (`158.0.8127.107`), while Microsoft Edge (`158.0.4370.61`) loaded the unpacked extension directly via `--load-extension`.
2. **Asynchronous `onStartup` Ruleset Re-sync**:
   - On full browser restart with an unpacked extension, `chrome.runtime.onStartup` triggers `syncNetworkRules()` asynchronously. Reading `getEnabledRulesets()` immediately before `onStartup` finishes can briefly observe `tracker_ruleset` disabled until `syncNetworkRules()` completes and updates `lastDnrStatus`.
3. **Whitelist Semantics**:
   - `whitelistDomains` is compiled into a dynamic `allow` rule (`priority: 2`) scoped by `initiatorDomains` (the visited page origin), while `customBlocklist` compiles into `block`/`redirect` rules at `priority: 10`. Therefore, `customBlocklist` takes precedence over `whitelistDomains` when both apply.

---

## Testing Limitations

- **DNR API failure injection**: Stage 1 simulated `chrome.declarativeNetRequest` failures via an in-memory wrapper inside the isolated test profile rather than OS/browser-level disk corruption.
- **Headless CDP execution**: Both Edge and Chrome for Testing ran with `--headless=new` against a local HTTP server (`127.0.0.1` / `localhost`) and external tracker URLs; interactive popup UI clicks were not automated in this suite.
- **Session storage across browser restart**: By MV3 design, `chrome.storage.session` is cleared on full browser restart; Stage 4e verified persistence of `chrome.storage.local`, dynamic rules, and `tracker_ruleset`.
