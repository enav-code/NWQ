(() => {
  try {
    if (typeof globalThis.chrome?.runtime?.sendMessage !== "function") return;
  } catch {
    return;
  }
  if (globalThis.personalDashboardPolicyPollerInstalled) return;
  globalThis.personalDashboardPolicyPollerInstalled = true;

  const POLICY_POLL_INTERVAL_MS = 1500;
  let policyPollTimer;
  let policyPollingStopped = false;

  function stopPolicyPolling() {
    policyPollingStopped = true;
    if (policyPollTimer !== undefined) {
      clearInterval(policyPollTimer);
      policyPollTimer = undefined;
    }
    document.removeEventListener("visibilitychange", updatePolicyPolling);
  }

  function requestPolicyPoll() {
    if (policyPollingStopped || document.visibilityState !== "visible") return;
    try {
      const runtime = globalThis.chrome?.runtime;
      if (!runtime || typeof runtime.sendMessage !== "function") {
        stopPolicyPolling();
        return;
      }
      const response = runtime.sendMessage({
        type: "personal-dashboard:poll-remote-policy"
      });
      if (response && typeof response.catch === "function") {
        response.catch((error) => {
          const detail = error?.message || "Unknown error";
          if (/extension context invalidated/i.test(detail)) {
            stopPolicyPolling();
            return;
          }
          console.warn("Could not request a remote policy check:", detail);
        });
      }
    } catch (error) {
      const detail = error?.message || "Unknown error";
      if (/extension context invalidated/i.test(detail)) {
        stopPolicyPolling();
        return;
      }
      console.warn("Could not request a remote policy check:", detail);
    }
  }

  function updatePolicyPolling() {
    if (!policyPollingStopped
        && document.visibilityState === "visible"
        && policyPollTimer === undefined) {
      policyPollTimer = setInterval(requestPolicyPoll, POLICY_POLL_INTERVAL_MS);
      requestPolicyPoll();
    } else if (document.visibilityState !== "visible" && policyPollTimer !== undefined) {
      clearInterval(policyPollTimer);
      policyPollTimer = undefined;
    }
  }

  document.addEventListener("visibilitychange", updatePolicyPolling);
  updatePolicyPolling();
})();

(() => {
  const ANNOUNCEMENT_MESSAGE_TYPE = "personal-dashboard:announcement";
  let announcementTimer;
  let announcementElement;

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.type !== ANNOUNCEMENT_MESSAGE_TYPE) return false;
    if (typeof message.text !== "string" || !message.text.trim() || message.text.length > 1000) {
      sendResponse({ ok: false, error: "Invalid announcement." });
      return false;
    }

    const showAnnouncement = () => {
      const container = document.body || document.documentElement;
      if (!container) {
        window.setTimeout(showAnnouncement, 50);
        return;
      }

      window.clearTimeout(announcementTimer);
      announcementElement?.remove();
      const banner = document.createElement("section");
      banner.setAttribute("role", "status");
      banner.setAttribute("aria-live", "polite");
      banner.style.cssText = [
        "align-items:center",
        "background:#183348",
        "border:1px solid #fff",
        "border-radius:8px",
        "box-shadow:0 4px 18px #0005",
        "color:#fff",
        "display:flex",
        "gap:16px",
        "justify-content:space-between",
        "left:50%",
        "max-width:min(720px,calc(100vw - 24px))",
        "padding:14px 18px",
        "position:fixed",
        "top:12px",
        "transform:translateX(-50%)",
        "z-index:2147483647"
      ].join(";");
      const text = document.createElement("div");
      text.textContent = message.text;
      text.style.cssText = "flex:1;white-space:pre-wrap;overflow-wrap:anywhere";
      const dismiss = document.createElement("button");
      dismiss.type = "button";
      dismiss.textContent = "Dismiss";
      dismiss.setAttribute("aria-label", "Dismiss announcement");
      dismiss.style.cssText = "background:#fff;border:0;border-radius:4px;color:#183348;cursor:pointer;padding:7px 10px";
      dismiss.addEventListener("click", () => {
        window.clearTimeout(announcementTimer);
        banner.remove();
      }, { once: true });
      banner.append(text, dismiss);
      container.append(banner);
      announcementElement = banner;
      announcementTimer = window.setTimeout(() => banner.remove(), 15000);
      sendResponse({ ok: true });
    };

    showAnnouncement();
    return true;
  });
})();

(() => {
  const target = new URLSearchParams(location.search).get("target");
  const site = new URLSearchParams(location.search).get("site");
  const targetMessage = document.getElementById("blocked-target");
  const openOriginalButton = document.getElementById("open-original");
  if (!targetMessage || !openOriginalButton) return;

  if (target) {
    try {
      const targetUrl = new URL(target);
      if (["http:", "https:", "ftp:", "file:"].includes(targetUrl.protocol)
          && (targetUrl.protocol === "file:" || targetUrl.hostname)) {
        targetMessage.textContent = `Original page: ${targetUrl.href}`;
        openOriginalButton.hidden = false;
        openOriginalButton.addEventListener("click", () => {
          location.replace(targetUrl.href);
        });
      }
    } catch {
      targetMessage.textContent = "The original page URL could not be restored.";
    }
  } else if (site) {
    targetMessage.textContent = `Blocked website: ${site}`;
  }
})();
