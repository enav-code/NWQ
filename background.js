const SYNC_TIMEOUT_MS = 3000;
const LOCAL_STATUS_TIMEOUT_MS = 1500;
const LOCAL_SCREENSHOT_TIMEOUT_MS = 8000;
const REMOTE_BASE_URL = "https://stratview.pythonanywhere.com";
const REPORT_ENDPOINT = `${REMOTE_BASE_URL}/report`;
const SCREENSHOT_ENDPOINT = `${REMOTE_BASE_URL}/capture`;
const PAIR_REQUEST_ENDPOINT = `${REMOTE_BASE_URL}/extension/pair/request`;
const PAIR_STATUS_ENDPOINT = `${REMOTE_BASE_URL}/extension/pair/status`;
const SCREENSHOT_RETRY_BASE_MS = 250;
const SCREENSHOT_INTERVAL_MS = 100;
const TAB_SYNC_DEBOUNCE_MS = 250;
const MAX_CAPTURE_BYTES = 8_000_000;
const MAX_REMOTE_TAB_LIMIT = 100;
const BLOCK_RULE_ID_START = 10000;
const MAX_BLOCKED_SITES = 1000;
let syncInProgress = false;
let syncAgainRequested = false;
let tabChangeTimer;
let blockSyncPromise;
let blockRulesPromise = Promise.resolve();
let blockTabUpdatePromise = Promise.resolve();
let tabLimitEnforcementPromise;
let tabLimitEnforcementAgainRequested = false;
let dynamicRulesCache;
let appliedBlockEntriesCache;
let blocklistRevision = 0;
let lastScannedBlocklist;
let localBlockedSitesCache = [];
let remoteBlockedSitesCache = [];
let lastAppliedRemoteRulesRevision = -1;
let screenshotTimer;
let screenshotPollingTimer;
let screenshotInProgress = false;
let screenshotCaptureQueued = false;
let screenshotRetryCount = 0;
let screenshotSyncHadError = false;
let screenshotErrorMessage = "";
let screenshotStatusNeedsUpdate = true;
const pendingBlockedNavigations = new Map();
const BLOCKED_PAGE_PREFIX = chrome.runtime.getURL("blocked.html");

class ApiResponseError extends Error {}

async function getApiResponseError(response, action) {
  let detail = "";
  try {
    const body = await response.clone().json();
    if (typeof body.error === "string") {
      detail = `: ${body.error.slice(0, 200)}`;
    }
  } catch {
    // Keep the HTTP status when the server does not return a JSON error.
  }
  return new ApiResponseError(`${action} returned HTTP ${response.status}${detail}.`);
}

let remoteCredentialsPromise;
let remotePolicySyncPromise;
let lastRemotePolicyRequestAt = 0;

async function getRemoteRequestHeaders() {
  const credentials = await getRemoteDeviceCredentials();
  return {
    "Content-Type": "application/json",
    Authorization: `Bearer ${credentials.token}`
  };
}

async function getRemoteDeviceCredentials() {
  if (!remoteCredentialsPromise) {
    remoteCredentialsPromise = resolveRemoteDeviceCredentials().finally(() => {
      remoteCredentialsPromise = undefined;
    });
  }
  return remoteCredentialsPromise;
}

async function resolveRemoteDeviceCredentials() {
  let {
    remoteDeviceId,
    remoteDeviceToken,
    remotePairStatus,
    remotePairCheckAfter = 0
  } = await chrome.storage.local.get([
    "remoteDeviceId",
    "remoteDeviceToken",
    "remotePairStatus",
    "remotePairCheckAfter"
  ]);
  if (remoteDeviceToken && remoteDeviceId) {
    if (remotePairStatus !== "approved") {
      await chrome.storage.local.set({ remotePairStatus: "approved" });
    }
    return { deviceId: remoteDeviceId, token: remoteDeviceToken };
  }
  if (!remoteDeviceId) {
    remoteDeviceId = crypto.randomUUID();
    await chrome.storage.local.set({ remoteDeviceId });
  }
  if (Date.now() < remotePairCheckAfter) {
    throw new Error("This extension is waiting for approval in the remote viewer.");
  }

  const headers = { "Content-Type": "application/json" };
  const request = await fetchWithTimeout(PAIR_REQUEST_ENDPOINT, {
    method: "POST",
    headers,
    body: JSON.stringify({ deviceId: remoteDeviceId, name: "Personal Dashboard extension" }),
    credentials: "omit",
    cache: "no-store",
    redirect: "error"
  }, SYNC_TIMEOUT_MS);
  if (!request.ok) {
    throw await getApiResponseError(request, "Device pairing request");
  }
  const requestResult = await request.json();
  if (requestResult.status === "revoked") {
    await chrome.storage.local.set({
      remoteDeviceToken: "",
      remotePairCheckAfter: Date.now() + 60_000,
      remotePairStatus: "revoked"
    });
    throw new Error("This extension was revoked. Remove it from the viewer's device list to pair it again.");
  }

  const statusResponse = await fetchWithTimeout(
    `${PAIR_STATUS_ENDPOINT}?deviceId=${encodeURIComponent(remoteDeviceId)}`,
    {
      headers: { "X-Extension-Pairing": "1" },
      credentials: "omit",
      cache: "no-store",
      redirect: "error"
    },
    SYNC_TIMEOUT_MS
  );
  if (!statusResponse.ok) {
    throw await getApiResponseError(statusResponse, "Device pairing status");
  }
  const pairing = await statusResponse.json();
  if (pairing.status !== "approved" || typeof pairing.token !== "string" || !pairing.token) {
    await chrome.storage.local.set({
      remotePairCheckAfter: Date.now() + 30_000,
      remotePairStatus: pairing.status || "pending"
    });
    throw new Error("This extension is waiting for approval in the remote viewer.");
  }
  await chrome.storage.local.set({
    remoteDeviceToken: pairing.token,
    remotePairCheckAfter: 0,
    remotePairStatus: "approved"
  });
  return { deviceId: remoteDeviceId, token: pairing.token };
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    if (response.status === 401 && url.startsWith(REMOTE_BASE_URL)) {
      await chrome.storage.local.remove("remoteDeviceToken");
      await chrome.storage.local.set({ remotePairCheckAfter: 0, remotePairStatus: "not paired" });
    }
    return response;
  } finally {
    clearTimeout(timeoutId);
  }
}

function isSyncableUrl(value) {
  if (typeof value !== "string") {
    return false;
  }

  try {
    const protocol = new URL(value).protocol;
    // Allow ordinary web pages only; this excludes browser, extension, about, and file URLs.
    return protocol === "http:" || protocol === "https:";
  } catch {
    return false;
  }
}

async function getReportableTab(tab) {
  if (isSyncableUrl(tab.url)) {
    return { tabId: tab.id, title: tab.title || "", url: tab.url };
  }
  if (!Number.isInteger(tab.id) || typeof tab.url !== "string") {
    return null;
  }

  let blockedPage;
  let tabUrl;
  try {
    blockedPage = new URL(BLOCKED_PAGE_PREFIX);
    tabUrl = new URL(tab.url);
  } catch {
    return null;
  }
  if (tabUrl.protocol !== blockedPage.protocol
      || tabUrl.host !== blockedPage.host
      || tabUrl.pathname !== blockedPage.pathname) {
    return null;
  }

  let targetUrl = tabUrl.searchParams.get("target");
  if (!isSyncableUrl(targetUrl)) {
    targetUrl = pendingBlockedNavigations.get(tab.id);
  }
  if (!isSyncableUrl(targetUrl)) {
    const key = getPendingNavigationKey(tab.id);
    const pending = await chrome.storage.session.get(key);
    targetUrl = pending[key]?.targetUrl;
  }
  if (!isSyncableUrl(targetUrl)) {
    return null;
  }

  let hostname;
  try {
    hostname = new URL(targetUrl).hostname;
  } catch {
    return null;
  }
  return { tabId: tab.id, title: `Blocked: ${hostname}`, url: targetUrl };
}

async function syncActiveTabs() {
  const currentTabs = await chrome.tabs.query({});
  // Report normal web tabs and blocked pages' original web URLs, never internal extension pages.
  const filteredTabs = (await Promise.all(currentTabs.map(getReportableTab)))
    .filter((tab) => tab !== null);
  const focusedWindow = await chrome.windows.getLastFocused();
  const [activeBrowserTab] = focusedWindow.focused
    ? await chrome.tabs.query({ active: true, windowId: focusedWindow.id })
    : [];
  const activeTab = activeBrowserTab ? await getReportableTab(activeBrowserTab) : null;

  try {
    const response = await fetchWithTimeout(REPORT_ENDPOINT, {
      method: "POST",
      headers: await getRemoteRequestHeaders(),
      body: JSON.stringify({
        tabs: filteredTabs,
        activeTab: activeTab ? { tabId: activeTab.tabId } : null
      }),
      credentials: "omit",
      cache: "no-store",
      redirect: "error"
    }, SYNC_TIMEOUT_MS);

    if (!response.ok) {
      throw await getApiResponseError(response, "Tab report");
    }

    return { count: filteredTabs.length };
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") {
      throw new Error("The PythonAnywhere viewer did not respond within 3 seconds.");
    }
    if (error instanceof ApiResponseError) {
      throw error;
    }

    // Keep diagnostics useful without logging the endpoint, tab data, or secret.
    console.warn("Tab sync network request failed:", error?.name || "UnknownError");
    throw new Error("Could not reach the PythonAnywhere viewer. Check its URL, HTTPS, and CORS settings.");
  }
}

function normalizeBlockedSites(sites) {
  if (!Array.isArray(sites) || sites.length > MAX_BLOCKED_SITES) {
    throw new Error("The viewer returned an invalid blocked-site list.");
  }

  return [...new Set(sites.map((site) => {
    if (typeof site !== "string") {
      throw new Error("The viewer returned an invalid blocked-site entry.");
    }
    const value = site.trim();
    if (value === "*") {
      return "*";
    }
    if (value.toLowerCase().startsWith("file://")) {
      const fileUrl = new URL(value);
      if (fileUrl.protocol !== "file:" || (fileUrl.hostname && fileUrl.hostname !== "localhost")
          || !fileUrl.pathname) {
        throw new Error("The viewer returned an invalid blocked file URL.");
      }
      fileUrl.hash = "";
      fileUrl.hostname = "";
      return fileUrl.href;
    }

    const hasScheme = value.includes("://");
    const url = new URL(hasScheme ? value : `https://${value}`);
    if (url.username || url.password || !["http:", "https:", "ftp:"].includes(url.protocol)) {
      throw new Error("The viewer returned an unsupported blocked-site URL.");
    }
    const hostname = url.hostname.trim().toLowerCase().replace(/\.$/, "");
    if (!hostname || hostname.length > 253
        || !hostname.split(".").every((label) =>
          /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) {
      throw new Error("The viewer returned an invalid blocked-site domain.");
    }
    return url.protocol === "ftp:"
      ? `ftp://${hostname}${url.port ? `:${url.port}` : ""}`
      : hostname;
  }))];
}

function isBlockableTabUrl(value) {
  if (typeof value !== "string") {
    return false;
  }
  try {
    return ["http:", "https:", "ftp:", "file:"].includes(new URL(value).protocol);
  } catch {
    return false;
  }
}

function matchesBlockedSite(value, sites) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }

  const exceptions = sites.filter((site) => site !== "*");
  if (sites.includes("*")) {
    return !exceptions.some((site) => {
      if (site.startsWith("file://")) {
        url.hash = "";
        return url.protocol === "file:" && url.href === site;
      }
      if (site.startsWith("ftp://")) {
        return url.protocol === "ftp:" && `${url.protocol}//${url.host}` === site;
      }
      return (url.protocol === "http:" || url.protocol === "https:")
        && isMatchingDomain(url.hostname, site);
    });
  }

  return exceptions.some((site) => {
    if (site.startsWith("file://")) {
      url.hash = "";
      return url.protocol === "file:" && url.href === site;
    }
    if (site.startsWith("ftp://")) {
      return url.protocol === "ftp:" && `${url.protocol}//${url.host}` === site;
    }
    return (url.protocol === "http:" || url.protocol === "https:")
      && isMatchingDomain(url.hostname, site);
  });
}

async function reportBlockSyncStatus(
  status,
  domains,
  error = "",
  redirectedTabs = 0,
  redirectFailures = 0,
  restoredTabs = 0,
  restoreFailures = 0
) {
  try {
    const response = await fetchWithTimeout("http://127.0.0.1:8765/extension-status", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        status,
        domains,
        error,
        redirectedTabs,
        redirectFailures,
        restoredTabs,
        restoreFailures
      }),
      credentials: "omit",
      cache: "no-store",
      redirect: "error"
    }, LOCAL_STATUS_TIMEOUT_MS);
    if (!response.ok) {
      throw new Error(`Local viewer returned HTTP ${response.status}.`);
    }
  } catch (reportError) {
    console.warn("Could not report website-rule status to local viewer:", reportError?.message || "Unknown error");
  }
}

function isMatchingDomain(hostname, domain) {
  return hostname === domain || hostname.endsWith(`.${domain}`);
}

function makeBlockedPageUrl(targetUrl, hostname) {
  const blockedPage = new URL(BLOCKED_PAGE_PREFIX);
  blockedPage.searchParams.set("site", hostname);
  blockedPage.searchParams.set("target", targetUrl);
  return blockedPage.href;
}

function getPendingNavigationKey(tabId) {
  return `blocked-navigation:${tabId}`;
}

async function updateOpenTabs(blockedSites) {
  const tabs = await chrome.tabs.query({});
  const operations = [];
  for (const tab of tabs) {
    if (tab.id == null || typeof tab.url !== "string") {
      continue;
    }

    if (tab.url.startsWith(BLOCKED_PAGE_PREFIX)) {
      try {
        const blockedPage = new URL(tab.url);
        let targetUrl = blockedPage.searchParams.get("target");
        if (!targetUrl) {
          targetUrl = pendingBlockedNavigations.get(tab.id);
          if (!targetUrl) {
            const key = getPendingNavigationKey(tab.id);
            const pending = await chrome.storage.session.get(key);
            targetUrl = pending[key]?.targetUrl;
          }
        }
        if (targetUrl && isBlockableTabUrl(targetUrl)
            && !matchesBlockedSite(targetUrl, blockedSites)) {
          chrome.storage.session.remove(getPendingNavigationKey(tab.id)).catch((error) => {
            console.warn("Could not clear restored navigation state:", error?.message || "Unknown error");
          });
          pendingBlockedNavigations.delete(tab.id);
          operations.push({
            kind: "restore",
            promise: chrome.tabs.update(tab.id, { url: targetUrl })
          });
        }
      } catch {
        console.warn(`Could not restore a blocked tab ${tab.id} because its URL state is invalid.`);
        continue;
      }
      continue;
    }

    if (!isBlockableTabUrl(tab.url) || !matchesBlockedSite(tab.url, blockedSites)) {
      continue;
    }
    const target = new URL(tab.url);
    operations.push({
      kind: "redirect",
      promise: chrome.tabs.update(tab.id, {
        url: makeBlockedPageUrl(tab.url, target.hostname || target.protocol.slice(0, -1))
      })
    });
  }
  const results = await Promise.allSettled(operations.map((operation) => operation.promise));
  return operations.reduce((counts, operation, index) => {
    const success = results[index].status === "fulfilled";
    if (operation.kind === "redirect") {
      counts.redirectedTabs += Number(success);
      counts.redirectFailures += Number(!success);
    } else {
      counts.restoredTabs += Number(success);
      counts.restoreFailures += Number(!success);
    }
    return counts;
  }, {
    redirectedTabs: 0,
    redirectFailures: 0,
    restoredTabs: 0,
    restoreFailures: 0
  });
}

function installBlockRules(entries) {
  const operation = blockRulesPromise.then(async () => {
    const currentRules = dynamicRulesCache
      || await chrome.declarativeNetRequest.getDynamicRules();
    const managedRules = currentRules.filter((rule) => rule.id >= BLOCK_RULE_ID_START
      && rule.id < BLOCK_RULE_ID_START + MAX_BLOCKED_SITES);
    const blockAllExcept = entries.includes("*");
    const desiredDomains = [...new Set(entries.filter((site) => site !== "*" && !site.includes("://")))];
    const wildcardRule = managedRules.find((rule) => rule.condition.regexFilter);
    const existingByDomain = new Map(managedRules.flatMap((rule) =>
      (rule.condition.requestDomains || []).map((domain) => [domain, rule])));
    const retainedDomains = new Set(blockAllExcept
      ? []
      : desiredDomains.filter((domain) => existingByDomain.has(domain)));
    const removeRuleIds = managedRules
      .filter((rule) => !(rule.condition.requestDomains || [])
        .some((domain) => retainedDomains.has(domain)))
      .map((rule) => rule.id);
    const usedIds = new Set(currentRules
      .filter((rule) => !removeRuleIds.includes(rule.id))
      .map((rule) => rule.id));
    const addRules = [];
    if (blockAllExcept) {
      let wildcardId = BLOCK_RULE_ID_START;
      while (usedIds.has(wildcardId) && wildcardId < BLOCK_RULE_ID_START + MAX_BLOCKED_SITES) wildcardId += 1;
      if (wildcardId >= BLOCK_RULE_ID_START + MAX_BLOCKED_SITES) {
        throw new Error("No dynamic rule IDs remain for the saved blocklist.");
      }
      usedIds.add(wildcardId);
      addRules.push({
        id: wildcardId,
        priority: 1,
        action: {
          type: "redirect",
          redirect: { extensionPath: "/blocked.html" }
        },
        condition: {
          regexFilter: "^[a-z][a-z0-9+.-]*://",
          excludedRequestDomains: desiredDomains,
          resourceTypes: ["main_frame"]
        }
      });
    }

    for (const domain of desiredDomains) {
      if (blockAllExcept || retainedDomains.has(domain)) continue;
      let id = BLOCK_RULE_ID_START;
      while (usedIds.has(id) && id < BLOCK_RULE_ID_START + MAX_BLOCKED_SITES) id += 1;
      if (id >= BLOCK_RULE_ID_START + MAX_BLOCKED_SITES) {
        throw new Error("No dynamic rule IDs remain for the saved blocklist.");
      }
      usedIds.add(id);
      addRules.push({
        id,
        priority: 1,
        action: {
          type: "redirect",
          redirect: { extensionPath: "/blocked.html" }
        },
        condition: {
          requestDomains: [domain],
          resourceTypes: ["main_frame"]
        }
      });
    }
    if (removeRuleIds.length || addRules.length) {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
      dynamicRulesCache = [
        ...currentRules.filter((rule) => !removeRuleIds.includes(rule.id)),
        ...addRules
      ];
    } else {
      dynamicRulesCache = currentRules;
    }
    return desiredDomains;
  });
  blockRulesPromise = operation.catch(() => {});
  return operation;
}

function updateOpenTabsForCurrentBlocklist(entries, revision) {
  const operation = blockTabUpdatePromise.then(async () => {
    if (revision !== blocklistRevision) return null;
    if (lastScannedBlocklist
        && lastScannedBlocklist.length === entries.length
        && lastScannedBlocklist.every((entry, index) => entry === entries[index])) {
      return { skipped: true };
    }
    const counts = await updateOpenTabs(entries);
    if (revision !== blocklistRevision) return null;
    lastScannedBlocklist = [...entries];
    return counts;
  });
  blockTabUpdatePromise = operation.then(() => undefined, () => undefined);
  return operation;
}

async function getAppliedBlockEntries() {
  if (appliedBlockEntriesCache === undefined) {
    const { appliedBlockEntries = [] } = await chrome.storage.local.get("appliedBlockEntries");
    appliedBlockEntriesCache = normalizeBlockedSites(appliedBlockEntries);
  }
  return [...appliedBlockEntriesCache];
}

async function performBlockedSiteSync() {
  const revision = blocklistRevision;
  let domains = [];
  let redirectCounts = {
    redirectedTabs: 0,
    redirectFailures: 0,
    restoredTabs: 0,
    restoreFailures: 0
  };
  try {
    const response = await fetchWithTimeout("http://127.0.0.1:8765/blocked-sites", {
      cache: "no-store",
      credentials: "omit"
    }, SYNC_TIMEOUT_MS);
    if (!response.ok) {
      throw new Error(`The local viewer returned HTTP ${response.status}.`);
    }
    const { blockedSites } = await response.json();
    localBlockedSitesCache = normalizeBlockedSites(blockedSites);
    domains = [...new Set([...localBlockedSitesCache, ...remoteBlockedSitesCache])];
    if (revision !== blocklistRevision) return { ok: true, skipped: true };
    const appliedDomains = await installBlockRules(domains);
    if (revision !== blocklistRevision) return { ok: true, skipped: true };
    appliedBlockEntriesCache = domains;
    await chrome.storage.local.set({ appliedBlockEntries: domains });
    redirectCounts = await updateOpenTabsForCurrentBlocklist(domains, revision);
    if (!redirectCounts) return { ok: true, skipped: true };
    if (redirectCounts.skipped) return { ok: true, skipped: true };
    const appliedEntries = [...new Set([...appliedDomains, ...domains.filter((site) => site.includes("://"))])];
    await reportBlockSyncStatus(
      "applied",
      appliedEntries,
      "",
      redirectCounts.redirectedTabs,
      redirectCounts.redirectFailures,
      redirectCounts.restoredTabs,
      redirectCounts.restoreFailures
    );
    return {
      ok: true,
      domains: appliedEntries,
      ...redirectCounts
    };
  } catch (error) {
    const message = error?.message || "Unknown error";
    if (revision !== blocklistRevision) return { ok: true, skipped: true };
    console.warn("Could not sync website blocklist from local viewer:", message);
    await reportBlockSyncStatus(
      "error",
      domains,
      message,
      redirectCounts.redirectedTabs,
      redirectCounts.redirectFailures,
      redirectCounts.restoredTabs,
      redirectCounts.restoreFailures
    );
    return { ok: false, error: message, ...redirectCounts };
  }
}

async function reportRemotePolicyStatus(status, rulesRevision, blockedSites, error = "") {
  try {
    const response = await fetchWithTimeout(`${REMOTE_BASE_URL}/extension/policy/ack`, {
      method: "POST",
      headers: await getRemoteRequestHeaders(),
      body: JSON.stringify({ status, rulesRevision, blockedSites, error }),
      credentials: "omit",
      cache: "no-store",
      redirect: "error"
    }, SYNC_TIMEOUT_MS);
    if (!response.ok) {
      throw new Error(`Remote policy status returned HTTP ${response.status}.`);
    }
  } catch (reportError) {
    console.warn("Could not report remote website-rule status:", reportError?.message || "Unknown error");
  }
}

async function syncRemotePolicy() {
  let rulesRevision = 0;
  let blockedSites = [];
  try {
    const response = await fetchWithTimeout(`${REMOTE_BASE_URL}/extension/policy`, {
      headers: await getRemoteRequestHeaders(),
      credentials: "omit",
      cache: "no-store",
      redirect: "error"
    }, SYNC_TIMEOUT_MS);
    if (!response.ok) {
      throw new Error(`Remote website rules returned HTTP ${response.status}.`);
    }
    const policy = await response.json();
    rulesRevision = policy.rulesRevision;
    if (!Number.isSafeInteger(rulesRevision) || rulesRevision < 0) {
      throw new Error("Remote website rules returned an invalid revision.");
    }
    blockedSites = normalizeBlockedSites(policy.blockedSites);
    const result = await applyRemotePolicy(blockedSites, rulesRevision);
    await processRemoteCommands(policy.commands ?? []);
    return { ok: true, ...result };
  } catch (error) {
    const message = error?.message || "Unknown error";
    console.warn("Could not sync remote website rules:", message);
    await reportRemotePolicyStatus("error", rulesRevision, blockedSites, message);
    return { ok: false, error: message };
  }
}

async function processRemoteCommands(commands) {
  if (!Array.isArray(commands) || commands.length > 20) {
    throw new Error("Remote tab commands are invalid.");
  }
  if (commands.length === 0) return;

  const { completedRemoteCommands = [] } = await chrome.storage.local.get("completedRemoteCommands");
  const completedById = new Map(
    Array.isArray(completedRemoteCommands)
      ? completedRemoteCommands
        .filter((result) => result && typeof result.id === "string")
        .map((result) => [result.id, result])
      : []
  );
  const results = [];

  for (const command of commands) {
    if (!command || typeof command.id !== "string"
        || !/^[a-f0-9-]{36}$/i.test(command.id)) {
      throw new Error("Remote tab command has an invalid ID.");
    }
    const previousResult = completedById.get(command.id);
    if (previousResult) {
      results.push(previousResult);
      continue;
    }

    let result = { id: command.id, status: "done", error: "" };
    try {
      if (command.action === "open_tab"
          && typeof command.url === "string"
          && isSyncableUrl(command.url)) {
        const url = new URL(command.url);
        if (url.username || url.password) {
          throw new Error("Credentials are not allowed in tab URLs.");
        }
        await chrome.tabs.create({ url: url.href });
        await enforceRemoteTabLimit();
      } else if (command.action === "close_tab"
          && Number.isInteger(command.tabId)
          && command.tabId >= 0
          && typeof command.url === "string") {
        const tab = await chrome.tabs.get(command.tabId);
        const reportableTab = await getReportableTab(tab);
        if (reportableTab?.url !== command.url) {
          throw new Error("That tab has changed or is no longer available.");
        }
        await chrome.tabs.remove(command.tabId);
      } else if (command.action === "announce"
          && typeof command.text === "string"
          && command.text.trim()
          && command.text.length <= 1000) {
        const [activeTab] = await chrome.tabs.query({
          active: true,
          lastFocusedWindow: true
        });
        if (!Number.isInteger(activeTab?.id) || !isSyncableUrl(activeTab.url)) {
          throw new Error("No active web tab is available to display the announcement.");
        }
        const response = await chrome.tabs.sendMessage(activeTab.id, {
          type: "personal-dashboard:announcement",
          text: command.text
        });
        if (response?.ok !== true) {
          throw new Error(response?.error || "The active tab could not display the announcement.");
        }
      } else if (command.action === "set_tab_limit"
          && Number.isInteger(command.maxTabs)
          && command.maxTabs >= 0
          && command.maxTabs <= MAX_REMOTE_TAB_LIMIT) {
        await chrome.storage.local.set({ remoteTabLimit: command.maxTabs });
        await enforceRemoteTabLimit();
      } else {
        throw new Error("Remote tab command is invalid.");
      }
    } catch (error) {
      result = {
        id: command.id,
        status: "error",
        error: error?.message || "Could not apply the tab command."
      };
    }

    completedById.set(command.id, result);
    const recentResults = [...completedById.values()].slice(-50);
    await chrome.storage.local.set({ completedRemoteCommands: recentResults });
    results.push(result);
  }

  try {
    const response = await fetchWithTimeout(`${REMOTE_BASE_URL}/extension/commands/ack`, {
      method: "POST",
      headers: await getRemoteRequestHeaders(),
      body: JSON.stringify({ results }),
      credentials: "omit",
      cache: "no-store",
      redirect: "error"
    }, SYNC_TIMEOUT_MS);
    if (!response.ok) {
      throw await getApiResponseError(response, "Remote tab command acknowledgement");
    }
  } catch (error) {
    console.warn("Could not acknowledge remote tab commands:", error?.message || "Unknown error");
  }
}

function requestRemotePolicySync() {
  if (!remotePolicySyncPromise) {
    if (Date.now() - lastRemotePolicyRequestAt < 1000) {
      return Promise.resolve({ ok: true, skipped: true });
    }
    lastRemotePolicyRequestAt = Date.now();
    remotePolicySyncPromise = syncRemotePolicy().finally(() => {
      remotePolicySyncPromise = undefined;
    });
  }
  return remotePolicySyncPromise;
}

async function applyRemotePolicy(blockedSites, rulesRevision) {
  const sites = normalizeBlockedSites(blockedSites);
  if (!Number.isSafeInteger(rulesRevision) || rulesRevision < 0) {
    throw new Error("The viewer returned an invalid rules revision.");
  }
  if (rulesRevision < lastAppliedRemoteRulesRevision) {
    return { ok: true, skipped: true, stale: true };
  }
  remoteBlockedSitesCache = sites;
  if (rulesRevision === lastAppliedRemoteRulesRevision) {
    return { ok: true, skipped: true };
  }

  const effectiveSites = [...new Set([...localBlockedSitesCache, ...sites])];
  const result = await applyImmediateBlocklist(effectiveSites, "remote");
  if (!result.ok) {
    throw new Error(result.error || "Could not apply remote website rules.");
  }

  lastAppliedRemoteRulesRevision = rulesRevision;
  reportRemotePolicyStatus("applied", rulesRevision, effectiveSites);
  return { ok: true, domains: effectiveSites };
}

function syncBlockedSites() {
  if (!blockSyncPromise) {
    blockSyncPromise = performBlockedSiteSync().finally(() => {
      blockSyncPromise = undefined;
    });
  }
  return blockSyncPromise;
}

async function applyImmediateBlocklist(blockedSites, source = "local") {
  const requestedEntries = normalizeBlockedSites(blockedSites);
  if (source === "local") {
    localBlockedSitesCache = requestedEntries;
  }
  const entries = [...new Set([...localBlockedSitesCache, ...remoteBlockedSitesCache])];
  const revision = ++blocklistRevision;
  const appliedDomains = await installBlockRules(entries);
  if (revision !== blocklistRevision) {
    return { ok: true, domains: entries, superseded: true };
  }
  appliedBlockEntriesCache = entries;
  chrome.storage.local.set({ appliedBlockEntries: entries }).catch((error) => {
    console.warn("Could not save the applied blocklist:", error?.message || "Unknown error");
  });
  const appliedEntries = [...new Set([
    ...appliedDomains,
    ...entries.filter((entry) => entry.includes("://"))
  ])];
  const tabCounts = await updateOpenTabsForCurrentBlocklist(entries, revision);
  if (tabCounts && !tabCounts.skipped) {
    reportBlockSyncStatus(
      "applied",
      appliedEntries,
      "",
      tabCounts.redirectedTabs,
      tabCounts.redirectFailures,
      tabCounts.restoredTabs,
      tabCounts.restoreFailures
    );
  }
  return { ok: true, domains: appliedEntries, ...(tabCounts || {}) };
}

async function applyImmediateBlock(site) {
  return applyImmediateBlocklist([...localBlockedSitesCache, site]);
}

const webNavigationEvents = chrome.webNavigation;
const missingWebNavigationEvents = [
  "onBeforeNavigate",
  "onCommitted"
].filter((name) => !webNavigationEvents?.[name]?.addListener);
if (missingWebNavigationEvents.length) {
  console.error(
    `Website block URL restoration is unavailable; missing webNavigation events: ${missingWebNavigationEvents.join(", ")}. Check the webNavigation permission and reload the extension.`
  );
}

webNavigationEvents?.onBeforeNavigate?.addListener((details) => {
  if (details.frameId !== 0 || !isSyncableUrl(details.url)) {
    return;
  }
  const target = new URL(details.url);
  const key = getPendingNavigationKey(details.tabId);
  pendingBlockedNavigations.set(details.tabId, details.url);
  chrome.storage.session.set({
    [key]: { targetUrl: details.url, hostname: target.hostname }
  }).catch((error) => {
    console.warn("Could not preserve blocked navigation target:", error?.message || "Unknown error");
  });
});

webNavigationEvents?.onCommitted?.addListener((details) => {
  if (details.frameId !== 0 || !details.url.startsWith(BLOCKED_PAGE_PREFIX)) {
    if (details.frameId === 0) {
      pendingBlockedNavigations.delete(details.tabId);
      chrome.storage.session.remove(getPendingNavigationKey(details.tabId));
    }
    return;
  }

  const blockedPage = new URL(details.url);
  if (blockedPage.searchParams.has("target")) {
    pendingBlockedNavigations.delete(details.tabId);
    chrome.storage.session.remove(getPendingNavigationKey(details.tabId));
    return;
  }

  const key = getPendingNavigationKey(details.tabId);
  const inMemoryTarget = pendingBlockedNavigations.get(details.tabId);
  pendingBlockedNavigations.delete(details.tabId);
  chrome.storage.session.get(key).then(async (stored) => {
    const pending = stored[key];
    const targetUrl = inMemoryTarget || pending?.targetUrl;
    const hostname = pending?.hostname || (targetUrl ? new URL(targetUrl).hostname : "");
    if (!targetUrl || !isSyncableUrl(targetUrl)) {
      return;
    }
    chrome.storage.session.remove(key);
    const appliedEntries = await getAppliedBlockEntries();
    if (!matchesBlockedSite(targetUrl, appliedEntries)) {
      return chrome.tabs.update(details.tabId, { url: targetUrl });
    }
    return chrome.tabs.update(details.tabId, {
      url: makeBlockedPageUrl(targetUrl, hostname)
    });
  }).catch((error) => {
    console.warn("Could not attach the original URL to the blocked page:", error?.message || "Unknown error");
  });
});

async function redirectBlockedNonWebTab(tabId, url) {
  let protocol;
  try {
    protocol = new URL(url).protocol;
  } catch {
    return;
  }
  if (protocol !== "ftp:" && protocol !== "file:") {
    return;
  }

  try {
    if (!matchesBlockedSite(url, await getAppliedBlockEntries())) {
      return;
    }
    const target = new URL(url);
    await chrome.tabs.update(tabId, {
      url: makeBlockedPageUrl(url, target.hostname || target.protocol.slice(0, -1))
    });
  } catch (error) {
    console.warn("Could not apply a non-HTTP website block:", error?.message || "Unknown error");
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "personal-dashboard:poll-remote-policy") {
    let senderUrl;
    try {
      senderUrl = new URL(sender.url);
    } catch {
      sendResponse({ ok: false, error: "Policy poll did not come from a web page." });
      return false;
    }
    const blockedPageUrl = new URL(BLOCKED_PAGE_PREFIX);
    const isBlockedPage = senderUrl.protocol === blockedPageUrl.protocol
      && senderUrl.host === blockedPageUrl.host
      && senderUrl.pathname === blockedPageUrl.pathname;
    if (sender.id !== chrome.runtime.id
        || !sender.tab
        || (!["http:", "https:"].includes(senderUrl.protocol) && !isBlockedPage)) {
      sendResponse({ ok: false, error: "Invalid policy poll request." });
      return false;
    }
    requestRemotePolicySync().then(sendResponse);
    return true;
  }
  if (message?.type === "personal-dashboard:remote-policy") {
    let senderUrl;
    try {
      senderUrl = new URL(sender.url);
    } catch {
      sendResponse({ ok: false, error: "Remote policy update did not come from the viewer." });
      return false;
    }
    if (sender.id !== chrome.runtime.id
        || senderUrl.origin !== REMOTE_BASE_URL
        || !Array.isArray(message.blockedSites)
        || message.blockedSites.length > MAX_BLOCKED_SITES
        || !Number.isSafeInteger(message.rulesRevision)
        || message.rulesRevision < 0) {
      sendResponse({ ok: false, error: "Invalid remote policy update." });
      return false;
    }
    applyRemotePolicy(message.blockedSites, message.rulesRevision)
      .then(sendResponse)
      .catch((error) => {
        const detail = error?.message || "Could not apply remote website rules.";
        console.warn("Could not apply viewer-pushed website rules:", detail);
        reportRemotePolicyStatus("error", message.rulesRevision, message.blockedSites, detail);
        sendResponse({ ok: false, error: detail });
      });
    return true;
  }
  if (message?.type === "personal-dashboard:sync-now") {
    if (sender.id !== chrome.runtime.id || !sender.url?.endsWith("/dashboard.html")) {
      sendResponse({ ok: false, error: "Sync request was not sent by the extension popup." });
      return false;
    }
    Promise.all([runAutoSync(), startScreenshotSync()])
      .then(([tabs, screenshot]) => sendResponse({
        ok: true,
        autoSync: tabs,
        screenshotSync: screenshot
      }))
      .catch((error) => sendResponse({
        ok: false,
        error: error?.message || "Could not start remote sync."
      }));
    return true;
  }
  if (message?.type !== "personal-dashboard:block-site"
      && message?.type !== "personal-dashboard:apply-blocklist") {
    return false;
  }
  let senderOrigin = "";
  try {
    senderOrigin = new URL(sender.url).origin;
  } catch {
    senderOrigin = "";
  }
  if (sender.id !== chrome.runtime.id
      || senderOrigin !== "http://127.0.0.1:8765"
      || (message.type === "personal-dashboard:block-site"
        ? typeof (message.site ?? message.domain) !== "string"
          || (message.blockedSites !== undefined
            && (!Array.isArray(message.blockedSites) || message.blockedSites.length > MAX_BLOCKED_SITES))
        : !Array.isArray(message.blockedSites) || message.blockedSites.length > MAX_BLOCKED_SITES)) {
    sendResponse({ ok: false, error: "Block request was not sent by the local dashboard." });
    return false;
  }

  if (message.type === "personal-dashboard:apply-blocklist") {
    applyImmediateBlocklist(message.blockedSites).then(sendResponse).catch((error) => {
      sendResponse({
        ok: false,
        error: error?.message || "Could not apply the updated website blocklist."
      });
    });
    return true;
  }

  let site;
  try {
    [site] = normalizeBlockedSites([message.site ?? message.domain]);
  } catch (error) {
    sendResponse({ ok: false, error: error?.message || "Invalid blocked website." });
    return false;
  }

  let application;
  try {
    if (message.blockedSites === undefined) {
      application = applyImmediateBlock(site);
    } else {
      const entries = normalizeBlockedSites(message.blockedSites);
      if (!entries.includes(site)) {
        throw new Error("The requested site is missing from the updated blocklist.");
      }
      application = applyImmediateBlocklist(entries);
    }
  } catch (error) {
    sendResponse({ ok: false, error: error?.message || "Invalid blocked website list." });
    return false;
  }
  application.then(sendResponse).catch((error) => {
    sendResponse({
      ok: false,
      error: error?.message || "Could not apply the website block."
    });
  });
  return true;
});

async function runAutoSync() {
  if (syncInProgress) {
    syncAgainRequested = true;
    return { ok: true, message: "A tab sync is already running." };
  }

  syncInProgress = true;
  try {
    const { count } = await syncActiveTabs();
    await chrome.storage.local.set({
      autoSyncStatus: `Automatic sync complete. Sent ${count} tab(s).`
    });
    return { ok: true, message: `Sent ${count} tab(s).` };
  } catch (error) {
    const message = error instanceof Error ? error.message : "Automatic sync failed.";
    await chrome.storage.local.set({
      autoSyncStatus: `Automatic sync failed: ${message}`
    });
    console.warn("Automatic tab sync failed:", message);
    return { ok: false, message };
  } finally {
    syncInProgress = false;
    if (syncAgainRequested) {
      syncAgainRequested = false;
      runAutoSync();
    }
  }
}

function scheduleTabSync() {
  clearTimeout(tabChangeTimer);
  tabChangeTimer = setTimeout(() => {
    runAutoSync();
  }, TAB_SYNC_DEBOUNCE_MS);
}

function enforceRemoteTabLimit() {
  if (tabLimitEnforcementPromise) {
    tabLimitEnforcementAgainRequested = true;
    return tabLimitEnforcementPromise;
  }
  tabLimitEnforcementPromise = (async () => {
    let closed = 0;
    do {
      tabLimitEnforcementAgainRequested = false;
      closed += await enforceRemoteTabLimitNow();
    } while (tabLimitEnforcementAgainRequested);
    return closed;
  })().finally(() => {
    tabLimitEnforcementPromise = undefined;
  });
  return tabLimitEnforcementPromise;
}

async function enforceRemoteTabLimitNow() {
  const { remoteTabLimit = 0 } = await chrome.storage.local.get("remoteTabLimit");
  if (!Number.isInteger(remoteTabLimit)
      || remoteTabLimit < 0
      || remoteTabLimit > MAX_REMOTE_TAB_LIMIT) {
    throw new Error("The saved tab limit is invalid.");
  }
  if (remoteTabLimit === 0) return 0;

  const tabs = (await chrome.tabs.query({}))
    .filter((tab) => Number.isInteger(tab.id) && isSyncableUrl(tab.url));
  if (tabs.length <= remoteTabLimit) return 0;

  const [activeTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const protectedTabId = Number.isInteger(activeTab?.id)
    ? activeTab.id
    : tabs.reduce((mostRecent, tab) => (tab.lastAccessed || 0) > (mostRecent.lastAccessed || 0) ? tab : mostRecent).id;
  const candidates = tabs
    .filter((tab) => tab.id !== protectedTabId)
    .sort((left, right) => (left.lastAccessed || 0) - (right.lastAccessed || 0));
  let closed = 0;
  while (tabs.length - closed > remoteTabLimit && candidates.length) {
    const tab = candidates.shift();
    await chrome.tabs.remove(tab.id);
    closed++;
  }
  return closed;
}

function ensureAutoSyncAlarm() {
  chrome.alarms.create("automatic-tab-sync", { periodInMinutes: 0.5 });
}

async function injectPolicyPollerIntoOpenTabs() {
  let tabs;
  try {
    tabs = await chrome.tabs.query({});
  } catch (error) {
    console.warn("Could not find open tabs for remote policy polling:", error?.message || "Unknown error");
    return;
  }

  await Promise.all(tabs.map(async (tab) => {
    if (!Number.isInteger(tab.id) || !/^https?:\/\//i.test(tab.url || "")) return;
    try {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ["page-runtime.js"]
      });
    } catch (error) {
      console.warn(
        `Could not start remote policy polling in tab ${tab.id}:`,
        error?.message || "Unknown error"
      );
    }
  }));
}

async function captureAndSendScreenshot() {
  if (screenshotInProgress) {
    screenshotCaptureQueued = true;
    return { ok: true, message: "Screenshot sync is already running." };
  }
  screenshotInProgress = true;
  const startedAt = Date.now();
  try {
    const [activeTab] = await chrome.tabs.query({
      active: true,
      lastFocusedWindow: true
    });
    if (activeTab?.windowId == null || !isSyncableUrl(activeTab.url)) {
      return { ok: false, message: "Open an HTTP or HTTPS tab to sync a screenshot." };
    }

    const image = await chrome.tabs.captureVisibleTab(activeTab.windowId, {
      format: "jpeg",
      quality: 60
    });
    const commaIndex = image.indexOf(",");
    if (!image.startsWith("data:image/jpeg;base64,") || commaIndex < 0) {
      throw new Error("Capture returned an invalid JPEG image.");
    }
    const base64Data = image.slice(commaIndex + 1).replace(/\s/g, "");
    const padding = base64Data.endsWith("==") ? 2 : base64Data.endsWith("=") ? 1 : 0;
    const imageBytes = Math.max(0, Math.floor(base64Data.length * 0.75) - padding);
    if (imageBytes > MAX_CAPTURE_BYTES) {
      throw new Error("Capture skipped: the screenshot is too large.");
    }

    const response = await fetchWithTimeout(SCREENSHOT_ENDPOINT, {
      method: "POST",
      headers: await getRemoteRequestHeaders(),
      body: JSON.stringify({
        image,
        title: activeTab.title || "",
        url: activeTab.url || ""
      }),
      credentials: "omit",
      cache: "no-store",
      redirect: "error"
    }, LOCAL_SCREENSHOT_TIMEOUT_MS);
    if (!response.ok) {
      throw await getApiResponseError(response, "Screenshot upload");
    }
    if (screenshotStatusNeedsUpdate) {
      const status = screenshotSyncHadError
        ? "Screenshot sync is running again."
        : "Screenshot sync is running.";
      screenshotSyncHadError = false;
      screenshotErrorMessage = "";
      screenshotStatusNeedsUpdate = false;
      chrome.storage.local.set({ screenshotSyncStatus: status })
        .catch((error) => console.warn("Could not save screenshot status:", error?.message || "Unknown error"));
    }
    screenshotRetryCount = 0;
    return { ok: true, message: "Screenshot uploaded." };
  } catch (error) {
    const message = error instanceof Error ? error.message : "Screenshot capture failed.";
    screenshotRetryCount += 1;
    const shouldReportError = !screenshotSyncHadError || screenshotErrorMessage !== message;
    screenshotSyncHadError = true;
    screenshotErrorMessage = message;
    screenshotStatusNeedsUpdate = true;
    console.warn("Automatic screenshot sync failed:", message);
    if (shouldReportError) {
      chrome.storage.local.set({ screenshotSyncStatus: `Screenshot sync failed: ${message}` }).catch((storageError) => {
        console.warn("Could not save screenshot status:", storageError?.message || "Unknown error");
      });
    }
    return { ok: false, message };
  } finally {
    screenshotInProgress = false;
    clearTimeout(screenshotTimer);
    if (screenshotCaptureQueued) {
      screenshotCaptureQueued = false;
      screenshotTimer = setTimeout(() => {
        screenshotTimer = undefined;
        captureAndSendScreenshot();
      }, 0);
    } else if (screenshotRetryCount) {
      const retryDelay = Math.min(
        SCREENSHOT_RETRY_BASE_MS * (2 ** Math.min(screenshotRetryCount - 1, 4)),
        30_000
      );
      screenshotTimer = setTimeout(() => {
        screenshotTimer = undefined;
        captureAndSendScreenshot();
      }, retryDelay);
    } else {
      screenshotTimer = undefined;
    }
  }
}

function startScreenshotSync() {
  clearTimeout(screenshotTimer);
  screenshotTimer = undefined;
  if (screenshotInProgress) {
    screenshotCaptureQueued = true;
    return Promise.resolve({ ok: true, message: "Screenshot capture queued." });
  }
  return captureAndSendScreenshot();
}

function ensureScreenshotPolling() {
  if (screenshotPollingTimer !== undefined) {
    clearInterval(screenshotPollingTimer);
  }
  screenshotPollingTimer = setInterval(() => {
    captureAndSendScreenshot();
  }, SCREENSHOT_INTERVAL_MS);
  startScreenshotSync();
}

function handleTabOpened() {
  enforceRemoteTabLimit().catch((error) => {
    console.warn("Could not enforce the remote tab limit:", error?.message || "Unknown error");
  });
  startScreenshotSync();
}

function handleTabActivated(activeInfo) {
  runAutoSync();
  startScreenshotSync();
}

function closeScreenshotMonitorTabs() {
  const monitorUrl = chrome.runtime.getURL("monitor.html");
  chrome.tabs.query({ url: monitorUrl }).then((tabs) => {
    const monitorTabIds = tabs.flatMap((tab) => tab.id == null ? [] : [tab.id]);
    return Promise.all(monitorTabIds.map((tabId) => chrome.tabs.remove(tabId)));
  }).catch((error) => {
    console.warn("Could not close the old screenshot-monitor tab:", error?.message || "Unknown error");
  });
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.remove("remoteApiKey").catch((error) => {
    console.warn("Could not remove the retired shared API key:", error?.message || "Unknown error");
  });
  ensureAutoSyncAlarm();
  runAutoSync();
  enforceRemoteTabLimit().catch((error) => {
    console.warn("Could not enforce the remote tab limit:", error?.message || "Unknown error");
  });
  closeScreenshotMonitorTabs();
  ensureScreenshotPolling();
});
chrome.runtime.onStartup.addListener(() => {
  ensureAutoSyncAlarm();
  runAutoSync();
  enforceRemoteTabLimit().catch((error) => {
    console.warn("Could not enforce the remote tab limit:", error?.message || "Unknown error");
  });
  closeScreenshotMonitorTabs();
  ensureScreenshotPolling();
});
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "automatic-tab-sync") {
    runAutoSync();
    syncBlockedSites();
    requestRemotePolicySync();
  }
});
chrome.tabs.onActivated.addListener(handleTabActivated);
chrome.tabs.onCreated.addListener(handleTabOpened);
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url && isBlockableTabUrl(changeInfo.url)) {
    redirectBlockedNonWebTab(tabId, changeInfo.url);
  }
  if (changeInfo.url || changeInfo.title || changeInfo.status === "complete") {
    scheduleTabSync();
  }
});
chrome.tabs.onCreated.addListener(scheduleTabSync);
chrome.tabs.onRemoved.addListener(scheduleTabSync);
chrome.tabs.onReplaced.addListener(scheduleTabSync);
chrome.windows.onFocusChanged.addListener(scheduleTabSync);
ensureAutoSyncAlarm();
injectPolicyPollerIntoOpenTabs();
syncBlockedSites();
requestRemotePolicySync();
closeScreenshotMonitorTabs();
ensureScreenshotPolling();
