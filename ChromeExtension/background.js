import { API_PORT, API_TOKEN } from "./config.js";

const MENU_ID_ENABLED = "torvpn-toggle-enabled";
const MENU_ID_OPEN_SELECTOR = "torvpn-open-selector";
const BASE_URL = `http://127.0.0.1:${API_PORT}`;

const DEFAULT_MENU_ENABLED_TITLE = "Website rules active";
const DEFAULT_MENU_OPEN_SELECTOR_TITLE = "Detailed filter selection (open in VPN app)…";

const ICONS_ACTIVE = {
  16: "icons/icon-16.png",
  32: "icons/icon-32.png",
  48: "icons/icon-48.png",
  128: "icons/icon-128.png"
};

const ICONS_DIRECT = {
  16: "icons/icon-direct-16.png",
  32: "icons/icon-direct-32.png",
  48: "icons/icon-direct-48.png",
  128: "icons/icon-direct-128.png"
};

const ICONS_DISABLED = {
  16: "icons/icon-disabled-16.png",
  32: "icons/icon-disabled-32.png",
  48: "icons/icon-disabled-48.png",
  128: "icons/icon-disabled-128.png"
};

let menuQueue = Promise.resolve();

function runMenuTask(task) {
  menuQueue = menuQueue.then(task, task);
  return menuQueue;
}

function removeAllMenuItems() {
  return new Promise((resolve) => {
    chrome.contextMenus.removeAll(() => {
      void chrome.runtime.lastError;
      resolve();
    });
  });
}

function createMenuItem(createProperties) {
  return new Promise((resolve) => {
    chrome.contextMenus.create(createProperties, () => {
      void chrome.runtime.lastError;
      resolve();
    });
  });
}

function updateMenuItem(id, updateProperties) {
  return new Promise((resolve) => {
    chrome.contextMenus.update(id, updateProperties, () => {
      resolve(!chrome.runtime.lastError);
    });
  });
}

async function createAllMenuItems(enabledTitle, enabledChecked, openSelectorTitle) {
  await removeAllMenuItems();
  await createMenuItem({
    id: MENU_ID_ENABLED,
    title: enabledTitle,
    type: "checkbox",
    checked: enabledChecked,
    contexts: ["action"]
  });
  await createMenuItem({
    id: MENU_ID_OPEN_SELECTOR,
    title: openSelectorTitle,
    type: "normal",
    contexts: ["action"]
  });
}

async function apiRequest(path, method = "GET", body = null) {
  const headers = {
    "X-TorVpn-Token": API_TOKEN
  };
  const init = { method, headers };
  if (body !== null) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const response = await fetch(`${BASE_URL}${path}`, init);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  return await response.json();
}

function ensureContextMenu(
  enabledTitle = DEFAULT_MENU_ENABLED_TITLE,
  enabledChecked = true,
  openSelectorTitle = DEFAULT_MENU_OPEN_SELECTOR_TITLE
) {
  return runMenuTask(async () => {
    await createAllMenuItems(enabledTitle, enabledChecked, openSelectorTitle);
  });
}

function updateContextMenu(
  enabledTitle = DEFAULT_MENU_ENABLED_TITLE,
  enabledChecked = true,
  openSelectorTitle = DEFAULT_MENU_OPEN_SELECTOR_TITLE
) {
  return runMenuTask(async () => {
    const updatedEnabled = await updateMenuItem(MENU_ID_ENABLED, {
      title: enabledTitle,
      checked: enabledChecked
    });
    const updatedSelector = await updateMenuItem(MENU_ID_OPEN_SELECTOR, {
      title: openSelectorTitle
    });
    if (!updatedEnabled || !updatedSelector) {
      await createAllMenuItems(enabledTitle, enabledChecked, openSelectorTitle);
    }
  });
}

function isHttpUrl(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

async function applyTabStatus(tabId, status) {
  if (!status) {
    await chrome.action.setIcon({ tabId, path: ICONS_DISABLED });
    await chrome.action.setBadgeText({ tabId, text: "!" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#8D96AC" });
    await chrome.action.setTitle({ tabId, title: "Tor VPN for Windows (offline)" });
    return;
  }

  const labels = status.labels || {};
  await updateContextMenu(
    labels.menuEnabled || DEFAULT_MENU_ENABLED_TITLE,
    Boolean(status.enabled),
    labels.menuOpenSelector || DEFAULT_MENU_OPEN_SELECTOR_TITLE
  );

  if (!status.enabled) {
    await chrome.action.setIcon({ tabId, path: ICONS_DISABLED });
    await chrome.action.setBadgeText({ tabId, text: "OFF" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#8D96AC" });
    await chrome.action.setTitle({ tabId, title: labels.tooltipDisabled || "Website rules paused" });
    return;
  }

  if (status.inTunnelBlacklist || status.matchedAction === "Direct") {
    await chrome.action.setIcon({ tabId, path: ICONS_DIRECT });
    await chrome.action.setBadgeText({ tabId, text: "OUT" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#3FB950" });
    await chrome.action.setTitle({ tabId, title: labels.tooltipDirect || "VPN exception (click to remove)" });
    return;
  }

  if (status.matchedAction === "Block") {
    await chrome.action.setIcon({ tabId, path: ICONS_DISABLED });
    await chrome.action.setBadgeText({ tabId, text: "BLK" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#F85149" });
    await chrome.action.setTitle({ tabId, title: labels.tooltipBlock || "Blocked" });
    return;
  }

  if (status.matchedAction === "Tor") {
    await chrome.action.setIcon({ tabId, path: ICONS_ACTIVE });
    await chrome.action.setBadgeText({ tabId, text: "TOR" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#8B5CF6" });
    await chrome.action.setTitle({ tabId, title: labels.tooltipTorRule || "In Tunnel white list" });
    return;
  }

  await chrome.action.setIcon({ tabId, path: ICONS_ACTIVE });
  await chrome.action.setBadgeText({ tabId, text: "" });
  await chrome.action.setTitle({ tabId, title: labels.tooltipDefault || "Tor VPN: Left-click to add tunnel exception" });
}

async function refreshTab(tab) {
  if (!tab || typeof tab.id !== "number") {
    return;
  }
  const encodedUrl = isHttpUrl(tab.url) ? encodeURIComponent(tab.url) : "";
  try {
    const status = await apiRequest(`/api/websites/status?url=${encodedUrl}`);
    await applyTabStatus(tab.id, status);
  } catch {
    await applyTabStatus(tab.id, null);
  }
}

async function refreshActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (tabs.length > 0) {
    await refreshTab(tabs[0]);
  }
}

chrome.runtime.onInstalled.addListener(() => {
  void ensureContextMenu();
  void refreshActiveTab();
});

chrome.runtime.onStartup.addListener(() => {
  void ensureContextMenu();
  void refreshActiveTab();
});

chrome.action.onClicked.addListener(async (tab) => {
  if (!tab || typeof tab.id !== "number") {
    return;
  }
  if (!isHttpUrl(tab.url)) {
    try {
      await apiRequest("/api/websites/open-selector", "POST", { url: "" });
    } catch {
      await applyTabStatus(tab.id, null);
    }
    return;
  }
  try {
    const status = await apiRequest("/api/websites/toggle", "POST", { url: tab.url });
    await applyTabStatus(tab.id, status);
  } catch {
    await applyTabStatus(tab.id, null);
  }
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId === MENU_ID_ENABLED) {
    try {
      await apiRequest("/api/websites/enabled", "POST", { enabled: Boolean(info.checked) });
      await refreshActiveTab();
    } catch {
      if (tab && typeof tab.id === "number") {
        await applyTabStatus(tab.id, null);
      }
    }
    return;
  }

  if (info.menuItemId === MENU_ID_OPEN_SELECTOR) {
    let targetTab = tab;
    if (!targetTab || typeof targetTab.url !== "string") {
      const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      targetTab = tabs[0];
    }
    const url = isHttpUrl(targetTab?.url) ? targetTab.url : "";
    try {
      await apiRequest("/api/websites/open-selector", "POST", { url });
    } catch {
      if (targetTab && typeof targetTab.id === "number") {
        await applyTabStatus(targetTab.id, null);
      }
    }
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    await refreshTab(tab);
  } catch {
    // Tab closed before lookup.
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url || changeInfo.status === "complete") {
    void refreshTab(tab);
  }
});

chrome.windows.onFocusChanged.addListener((windowId) => {
  if (windowId !== chrome.windows.WINDOW_ID_NONE) {
    void refreshActiveTab();
  }
});
