const BLOCK_SITE_REQUEST = "personal-dashboard:block-site";
const APPLY_BLOCKLIST_REQUEST = "personal-dashboard:apply-blocklist";
const BLOCK_SITE_RESULT = "personal-dashboard:block-site-result";
const VIEWER_ORIGIN = "https://stratview.pythonanywhere.com";
const POLICY_MESSAGE_TYPE = "personal-dashboard:remote-policy";

function handleLocalViewerMessage(event) {
  const message = event.data;
  if (!message || ![BLOCK_SITE_REQUEST, APPLY_BLOCKLIST_REQUEST].includes(message.type)
      || typeof message.requestId !== "string"
      || !/^[a-f0-9-]{36}$/i.test(message.requestId)) {
    return;
  }

  const isBlocklistUpdate = message.type === APPLY_BLOCKLIST_REQUEST;
  const site = (message.site ?? message.domain)?.trim();
  const blockedSites = message.blockedSites;
  if (isBlocklistUpdate
      ? !Array.isArray(blockedSites) || blockedSites.length > 500
        || !blockedSites.every((entry) => typeof entry === "string" && entry.length <= 4096)
      : typeof site !== "string" || !site || site.length > 4096) {
    window.postMessage({
      type: BLOCK_SITE_RESULT,
      requestId: message.requestId,
      ok: false,
      error: "Invalid website rule request."
    }, window.location.origin);
    return;
  }

  chrome.runtime.sendMessage(
    isBlocklistUpdate
      ? { type: APPLY_BLOCKLIST_REQUEST, blockedSites }
      : { type: BLOCK_SITE_REQUEST, site, blockedSites },
    (response) => {
      const runtimeError = chrome.runtime.lastError;
      window.postMessage({
        type: BLOCK_SITE_RESULT,
        requestId: message.requestId,
        ok: !runtimeError && response?.ok === true,
        error: runtimeError?.message || response?.error || ""
      }, window.location.origin);
    }
  );
}

function handleRemoteViewerMessage(event) {
  const message = event.data;
  if (!message
      || message.type !== POLICY_MESSAGE_TYPE
      || !Array.isArray(message.blockedSites)
      || !Number.isSafeInteger(message.rulesRevision)
      || message.rulesRevision < 0
      || message.blockedSites.length > 500
      || !message.blockedSites.every((site) => typeof site === "string" && (site === "*" || site.length <= 4096))) {
    return;
  }

  chrome.runtime.sendMessage({
    type: POLICY_MESSAGE_TYPE,
    blockedSites: message.blockedSites,
    rulesRevision: message.rulesRevision
  }).then((response) => {
    if (response?.ok === false) {
      console.warn("Could not apply updated viewer rules:", response.error || "Unknown error");
    }
  }).catch((error) => {
    console.warn("Could not send updated viewer rules to the extension:", error?.message || "Unknown error");
  });
}

window.addEventListener("message", (event) => {
  if (event.source !== window) return;

  if (event.origin === VIEWER_ORIGIN) {
    handleRemoteViewerMessage(event);
  } else if (event.origin === window.location.origin) {
    handleLocalViewerMessage(event);
  }
});
