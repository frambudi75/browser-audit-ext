document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const target = params.get("target") || "";
  const reason = params.get("reason") || "Suspicious URL or domain pattern detected.";
  const backUrl = params.get("back") || "";

  document.getElementById("warnTarget").textContent = target || "-";
  document.getElementById("warnReason").textContent = reason;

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
      window.location.href = target;
    } catch (_) {}
  });
});
