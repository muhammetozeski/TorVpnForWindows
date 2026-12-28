import { API_PORT, API_TOKEN } from "./config.js";

const MENU_ID_ENABLED = "torvpn-toggle-enabled";
const MENU_ID_PARENT = "torvpn-open-selector";
const MENU_LIST_MAP = {
  "torvpn-list-tunnel-black": "TunnelBlacklist",
  "torvpn-list-tunnel-white": "TunnelWhitelist",
  "torvpn-list-internet-black": "InternetBlacklist",
  "torvpn-list-internet-white": "InternetWhitelist"
};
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

let menuQueue = Promise.resolve();
let menuCreated = false;

async function apiRequest(path, method = "GET", body = null) {
  const headers = { "X-TorVpn-Token": API_TOKEN };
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

function defaultLabels() {
  return {
    menuEnabled: "Website rules active",
    menuOpenSelector: "Add/edit in filter list…",
    menuTunnelBlack: "Tunnel black list (VPN exception)",
    menuTunnelWhite: "Tunnel white list",
    menuInternetBlack: "Internet black list (block)",
    menuInternetWhite: "Internet white list"
  };
}

function enqueueMenu(task) {
  menuQueue = menuQueue.then(task, task);
  return menuQueue;
}

function rebuildContextMenu(labels = defaultLabels(), checked = true) {
  return enqueueMenu(() => new Promise((resolve) => {
    chrome.contextMenus.removeAll(() => {
      void chrome.runtime.lastError;
      chrome.contextMenus.create({
        id: MENU_ID_ENABLED,
        title: labels.menuEnabled || "Website rules active",
        type: "checkbox",
        checked: Boolean(checked),
        contexts: ["action"]
      }, () => { void chrome.runtime.lastError; });

      chrome.contextMenus.create({
        id: MENU_ID_PARENT,
        title: labels.menuOpenSelector || "Add/edit in filter list…",
        type: "normal",
        contexts: ["action"]
      }, () => { void chrome.runtime.lastError; });

      const children = [
        ["torvpn-list-tunnel-black", labels.menuTunnelBlack || "Tunnel black list"],
        ["torvpn-list-tunnel-white", labels.menuTunnelWhite || "Tunnel white list"],
        ["torvpn-list-internet-black", labels.menuInternetBlack || "Internet black list"],
        ["torvpn-list-internet-white", labels.menuInternetWhite || "Internet white list"]
      ];
      for (const [id, title] of children) {
        chrome.contextMenus.create({
          id,
          parentId: MENU_ID_PARENT,
          title,
          type: "normal",
          contexts: ["action"]
        }, () => { void chrome.runtime.lastError; });
      }
      menuCreated = true;
      resolve();
    });
  }));
}

function syncContextMenu(labels, checked) {
  if (!menuCreated) {
    return rebuildContextMenu(labels, checked);
  }
  return enqueueMenu(() => new Promise((resolve) => {
    chrome.contextMenus.update(MENU_ID_ENABLED, {
      title: labels.menuEnabled || "Website rules active",
      checked: Boolean(checked)
    }, () => {
      if (chrome.runtime.lastError) {
        menuCreated = false;
        resolve(rebuildContextMenu(labels, checked));
        return;
      }
      chrome.contextMenus.update(MENU_ID_PARENT, { title: labels.menuOpenSelector || "Add/edit in filter list…" }, () => { void chrome.runtime.lastError; });
      chrome.contextMenus.update("torvpn-list-tunnel-black", { title: labels.menuTunnelBlack || "Tunnel black list" }, () => { void chrome.runtime.lastError; });
      chrome.contextMenus.update("torvpn-list-tunnel-white", { title: labels.menuTunnelWhite || "Tunnel white list" }, () => { void chrome.runtime.lastError; });
      chrome.contextMenus.update("torvpn-list-internet-black", { title: labels.menuInternetBlack || "Internet black list" }, () => { void chrome.runtime.lastError; });
      chrome.contextMenus.update("torvpn-list-internet-white", { title: labels.menuInternetWhite || "Internet white list" }, () => {
        void chrome.runtime.lastError;
        resolve();
      });
    });
  }));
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

  const labels = status.labels || defaultLabels();
  await syncContextMenu(labels, Boolean(status.enabled));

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
  void rebuildContextMenu();
  void refreshActiveTab();
});

chrome.runtime.onStartup.addListener(() => {
  void rebuildContextMenu();
  void refreshActiveTab();
});

chrome.action.onClicked.addListener(async (tab) => {
  if (!tab || typeof tab.id !== "number") {
    return;
  }
  if (!isHttpUrl(tab.url)) {
    try {
      await apiRequest("/api/websites/open-selector", "POST", { url: "", list: "TunnelBlacklist" });
    } catch { }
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
    return;
  }

  const targetList = MENU_LIST_MAP[info.menuItemId];
  if (targetList) {
    let activeUrl = tab && isHttpUrl(tab.url) ? tab.url : "";
    if (!activeUrl) {
      const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      if (tabs.length > 0 && isHttpUrl(tabs[0].url)) {
        activeUrl = tabs[0].url;
      }
    }
    try {
      await apiRequest("/api/websites/open-selector", "POST", { url: activeUrl, list: targetList });
    } catch { }
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    await refreshTab(tab);
  } catch { }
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
