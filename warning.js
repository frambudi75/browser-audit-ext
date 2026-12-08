document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const target = params.get("target") || "";
  const reason = params.get("reason") || (target ? "Suspicious URL or domain pattern detected." : "Blocked at the network layer by your custom blocklist.");
  const backUrl = params.get("back") || "";

  document.getElementById("warnTarget").textContent = target || "Custom Blocklist Rule";
  document.getElementById("warnReason").textContent = reason;

  const proceedBtn = document.getElementById("btnProceed");
  if (!target || !/^https?:\/\//i.test(target)) {
    proceedBtn.hidden = true;
  }

  document.getElementById("btnBack").addEventListener("click", () => {
    if (backUrl && /^https?:\/\//i.test(backUrl)) {
      window.location.href = backUrl;
    } else if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });

  document.getElementById("btnProceed").addEventListener("click", async () => {
    if (!target || !/^https?:\/\//i.test(target)) return;
    try {
      const host = new URL(target).hostname.toLowerCase();
      if (chrome.storage && chrome.storage.session) {
        const res = await chrome.storage.session.get({ sessionAllowlist: [] });
        const list = Array.isArray(res.sessionAllowlist) ? res.sessionAllowlist : [];
        if (!list.includes(host)) {
          list.push(host);
          await chrome.storage.session.set({ sessionAllowlist: list });
        }
      }
      await chrome.runtime.sendMessage({ type: "ALLOW_SESSION_HOST", host }).catch(() => {});
      window.location.href = target;
    } catch (_) {}
  });
});
