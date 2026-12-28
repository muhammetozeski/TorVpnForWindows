import { API_PORT, API_TOKEN } from "./config.js";

const MENU_ID_ENABLED = "torvpn-toggle-enabled";
const BASE_URL = `http://127.0.0.1:${API_PORT}`;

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

function ensureContextMenu(title = "Website filtering active", checked = true) {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_ID_ENABLED,
      title,
      type: "checkbox",
      checked,
      contexts: ["action"]
    }, () => {
      void chrome.runtime.lastError;
    });
  });
}

function updateContextMenu(title, checked) {
  chrome.contextMenus.update(MENU_ID_ENABLED, { title, checked }, () => {
    if (chrome.runtime.lastError) {
      ensureContextMenu(title, checked);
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
  updateContextMenu(labels.menuEnabled || "Website filtering active", Boolean(status.enabled));

  if (!status.enabled) {
    await chrome.action.setIcon({ tabId, path: ICONS_DISABLED });
    await chrome.action.setBadgeText({ tabId, text: "OFF" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#8D96AC" });
    await chrome.action.setTitle({ tabId, title: labels.tooltipDisabled || "Website filtering paused" });
    return;
  }

  if (status.matchedAction === "Direct") {
    await chrome.action.setIcon({ tabId, path: ICONS_DIRECT });
    await chrome.action.setBadgeText({ tabId, text: "OUT" });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: "#3FB950" });
    await chrome.action.setTitle({ tabId, title: labels.tooltipDirect || "Direct (VPN exception)" });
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
    await chrome.action.setTitle({ tabId, title: labels.tooltipTorRule || "Pinned to Tor" });
    return;
  }

  await chrome.action.setIcon({ tabId, path: ICONS_ACTIVE });
  await chrome.action.setBadgeText({ tabId, text: "" });
  await chrome.action.setTitle({ tabId, title: labels.tooltipDefault || "Tor VPN for Windows" });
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
  ensureContextMenu();
  void refreshActiveTab();
});

chrome.runtime.onStartup.addListener(() => {
  ensureContextMenu();
  void refreshActiveTab();
});

chrome.action.onClicked.addListener(async (tab) => {
  if (!tab || typeof tab.id !== "number" || !isHttpUrl(tab.url)) {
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
  if (info.menuItemId !== MENU_ID_ENABLED) {
    return;
  }
  try {
    const status = await apiRequest("/api/websites/enabled", "POST", { enabled: Boolean(info.checked) });
    if (tab && typeof tab.id === "number") {
      await applyTabStatus(tab.id, status);
    } else {
      await refreshActiveTab();
    }
  } catch {
    if (tab && typeof tab.id === "number") {
      await applyTabStatus(tab.id, null);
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
