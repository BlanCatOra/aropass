const NATIVE_HOST = "io.github.blancatora.aropass";

let nativePort = null;
let pending = [];

function msgText(key, fallback) {
  return (chrome.i18n && chrome.i18n.getMessage(key)) || fallback;
}

function ensurePort() {
  if (nativePort) {
    return nativePort;
  }
  const port = chrome.runtime.connectNative(NATIVE_HOST);
  port.onMessage.addListener((msg) => {
    const next = pending.shift();
    if (next) {
      next.resolve(msg);
    }
  });
  port.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError?.message || msgText("nativeDisconnected", "Native host disconnected");
    nativePort = null;
    while (pending.length > 0) {
      const next = pending.shift();
      next.reject(new Error(err));
    }
  });
  nativePort = port;
  return port;
}

function sendNative(payload) {
  return new Promise((resolve, reject) => {
    try {
      const port = ensurePort();
      pending.push({ resolve, reject });
      port.postMessage(payload);
    } catch (err) {
      reject(err);
    }
  });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (msg.action === "rpc") {
      const resp = await sendNative(msg.payload);
      return { ok: true, data: resp };
    }
    if (msg.action === "autofill") {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.id || !tab.url) {
        return { ok: false, error: msgText("noActiveTab", "No active tab found") };
      }
      const origin = new URL(tab.url).origin;
      const resp = await sendNative({
        type: "match_credentials",
        origin,
        unix_timestamp: Math.floor(Date.now() / 1000)
      });
      if (resp.type !== "matches") {
        return { ok: false, error: resp.message || msgText("vaultLocked", "Vault is locked") };
      }
      const selected = resp.credentials.find((c) => c.entry_id === msg.entryId);
      if (!selected) {
        return { ok: false, error: msgText("credentialMissing", "Matching credential no longer available") };
      }
      await chrome.scripting.executeScript({
        target: { tabId: tab.id, allFrames: false },
        files: ["content.js"]
      });
      await chrome.tabs.sendMessage(tab.id, {
        action: "fill_credentials",
        username: selected.username,
        password: selected.password,
        totp: selected.totp_code
      });
      return { ok: true };
    }
    return { ok: false, error: msgText("unknownAction", "Unknown action") };
  })()
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: err?.message || String(err) }));
  return true;
});
