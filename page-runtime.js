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
