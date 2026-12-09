const VIEWER_ORIGIN = "https://stratview.pythonanywhere.com";
const statusMessage = document.getElementById("status");
const tabList = document.getElementById("tab-list");
const showTabUrlsInput = document.getElementById("show-tab-urls");
const viewerButton = document.getElementById("open-viewer");
let autoSyncStatus = "Automatic tab sync is always on.";
let screenshotSyncStatus = "Screenshot sync is running.";
let pairingStatus = "not paired";

function renderSyncStatus() {
  const pairingMessage = pairingStatus === "pending"
    ? "Waiting for approval in the remote viewer."
    : pairingStatus === "approved"
      ? "Paired with the remote viewer."
      : pairingStatus === "revoked"
        ? "Access revoked. Remove this extension from the viewer to request pairing again."
        : "Open the remote viewer to approve this browser.";
  statusMessage.textContent = `${pairingMessage} · ${autoSyncStatus} · ${screenshotSyncStatus}`;
}

async function loadSettings() {
  const {
    showTabUrls = true,
    remotePairStatus: savedPairingStatus = "not paired",
    autoSyncStatus: savedAutoSyncStatus = autoSyncStatus,
    screenshotSyncStatus: savedScreenshotSyncStatus = screenshotSyncStatus
  } = await chrome.storage.local.get([
    "showTabUrls",
    "remotePairStatus",
    "autoSyncStatus",
    "screenshotSyncStatus"
  ]);
  autoSyncStatus = savedAutoSyncStatus;
  screenshotSyncStatus = savedScreenshotSyncStatus;
  pairingStatus = savedPairingStatus;
  showTabUrlsInput.checked = showTabUrls;
  renderSyncStatus();
  renderCurrentTabs();
}

async function getActiveTabs() {
  const tabs = await chrome.tabs.query({});
  return tabs
    .filter((tab) => Number.isInteger(tab.id) && isSyncableUrl(tab.url))
    .map(({ id, title, url }) => ({ id, title: title || "", url }));
}

function isSyncableUrl(value) {
  if (typeof value !== "string") {
    return false;
  }

  try {
    const protocol = new URL(value).protocol;
    return protocol === "http:" || protocol === "https:";
  } catch {
    return false;
  }
}

function renderTabs(tabs) {
  currentTabs = tabs;
  renderCurrentTabs();
}

let currentTabs = [];

function renderCurrentTabs() {
  const items = document.createDocumentFragment();

  for (const tab of currentTabs) {
    const item = document.createElement("li");
    const row = document.createElement("div");
    row.className = "tab-row";
    const info = document.createElement("div");
    info.className = "tab-info";
    const title = document.createElement("div");
    title.className = "tab-title";
    title.textContent = tab.title || (showTabUrlsInput.checked ? tab.url : "Untitled tab");
    info.append(title);
    if (showTabUrlsInput.checked) {
      const url = document.createElement("div");
      url.className = "tab-url";
      url.textContent = tab.url;
      info.append(url);
    }
    const closeButton = document.createElement("button");
    closeButton.className = "close-tab";
    closeButton.type = "button";
    closeButton.dataset.tabId = String(tab.id);
    closeButton.textContent = "Close";
    closeButton.setAttribute("aria-label", `Close ${tab.title || tab.url}`);
    row.append(info, closeButton);
    item.append(row);
    items.append(item);
  }

  if (currentTabs.length === 0) {
    const item = document.createElement("li");
    item.textContent = "No active tabs found.";
    items.append(item);
  }
  tabList.replaceChildren(items);
}

async function openLocalViewer() {
  try {
    await chrome.tabs.create({ url: `${VIEWER_ORIGIN}/` });
  } catch (error) {
    statusMessage.textContent = error instanceof Error ? error.message : "Could not open viewer.";
  }
}

async function refreshLocalTabs() {
  renderTabs(await getActiveTabs());
}

document.getElementById("open-url-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const input = document.getElementById("open-url");
  const actionStatus = document.getElementById("tab-action-status");
  const url = input.value.trim();
  if (!isSyncableUrl(url)) {
    actionStatus.textContent = "Enter a valid HTTP or HTTPS website URL.";
    return;
  }

  const submitButton = form.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  try {
    await chrome.tabs.create({ url: new URL(url).href });
    input.value = "";
    actionStatus.textContent = "Opened a tab in this browser.";
    await refreshLocalTabs();
  } catch (error) {
    actionStatus.textContent = `Could not open tab: ${error.message}`;
  } finally {
    submitButton.disabled = false;
  }
});

tabList.addEventListener("click", async (event) => {
  const button = event.target.closest("button.close-tab");
  if (!button || !tabList.contains(button)) return;

  const tabId = Number(button.dataset.tabId);
  const actionStatus = document.getElementById("tab-action-status");
  if (!Number.isInteger(tabId)) {
    actionStatus.textContent = "Could not identify that tab.";
    return;
  }

  button.disabled = true;
  try {
    await chrome.tabs.remove(tabId);
    actionStatus.textContent = "Closed a tab in this browser.";
    await refreshLocalTabs();
  } catch (error) {
    actionStatus.textContent = `Could not close tab: ${error.message}`;
    button.disabled = false;
  }
});

viewerButton.addEventListener("click", openLocalViewer);
document.getElementById("sync-now").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const result = await chrome.runtime.sendMessage({ type: "personal-dashboard:sync-now" });
    if (!result?.ok) {
      throw new Error(result?.error || "Could not start remote sync.");
    }
    const tabStatus = result.autoSync?.ok
      ? `Tabs: ${result.autoSync.message}`
      : `Tab sync failed: ${result.autoSync?.message || "Unknown error"}`;
    const screenshotStatus = result.screenshotSync?.ok
      ? `Screenshot: ${result.screenshotSync.message}`
      : `Screenshot failed: ${result.screenshotSync?.message || "Unknown error"}`;
    statusMessage.textContent = `${tabStatus} · ${screenshotStatus}`;
  } catch (error) {
    statusMessage.textContent = `Could not start sync: ${error.message}`;
  } finally {
    button.disabled = false;
  }
});
showTabUrlsInput.addEventListener("change", async () => {
  renderCurrentTabs();
  try {
    await chrome.storage.local.set({ showTabUrls: showTabUrlsInput.checked });
  } catch (error) {
    statusMessage.textContent = `Could not save URL display preference: ${error.message}`;
  }
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local") return;
  if (changes.autoSyncStatus) autoSyncStatus = changes.autoSyncStatus.newValue || "Automatic tab sync is always on.";
  if (changes.screenshotSyncStatus) screenshotSyncStatus = changes.screenshotSyncStatus.newValue || "Screenshot sync is running.";
  if (changes.remotePairStatus) pairingStatus = changes.remotePairStatus.newValue || "not paired";
  if (changes.autoSyncStatus || changes.screenshotSyncStatus || changes.remotePairStatus) renderSyncStatus();
});

loadSettings().catch((error) => {
  statusMessage.textContent = `Could not load saved settings: ${error.message}`;
});

getActiveTabs()
  .then(renderTabs)
  .catch((error) => {
    statusMessage.textContent = `Could not load active tabs: ${error.message}`;
  });
