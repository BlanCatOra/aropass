const NATIVE_HOST = "io.github.blancatora.aropass";

let nativePort = null;
let pending = [];

function msgText(key, fallback) {
  return (chrome.i18n && chrome.i18n.getMessage(key)) || fallback;
}

function isSupportedOrigin(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) return false;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_) {
    return false;
  }
  if (parsed.protocol === "https:") return true;
  if (parsed.protocol !== "http:") return false;
  const host = (parsed.hostname || "").toLowerCase();
  return (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "[::1]" ||
    host === "::1"
  );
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
    const err =
      chrome.runtime.lastError?.message ||
      msgText("nativeDisconnected", "Native host disconnected");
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

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab || null;
}

async function requireSupportedTab() {
  const tab = await getActiveTab();
  if (!tab?.id || !tab.url) {
    return {
      error: { ok: false, error: msgText("noActiveTab", "No active tab found") },
    };
  }
  if (!isSupportedOrigin(tab.url)) {
    return {
      error: {
        ok: false,
        error: msgText(
          "unsupportedOrigin",
          "This site is not supported. Use HTTPS or a localhost page."
        ),
        code: "unsupported_origin",
      },
    };
  }
  return { tab, origin: new URL(tab.url).origin };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (!msg || typeof msg.action !== "string") {
      return { ok: false, error: msgText("unknownAction", "Unknown action") };
    }
    if (msg.action === "rpc") {
      const resp = await sendNative(msg.payload);
      return { ok: true, data: resp };
    }
    if (msg.action === "autofill") {
      const ctx = await requireSupportedTab();
      if (ctx.error) return ctx.error;
      const { tab, origin } = ctx;
      const resp = await sendNative({
        type: "match_credentials",
        origin,
        unix_timestamp: Math.floor(Date.now() / 1000),
      });
      if (resp.type !== "matches") {
        return {
          ok: false,
          error: resp.message || msgText("vaultLocked", "Vault is locked"),
        };
      }
      const selected = resp.credentials.find((c) => c.entry_id === msg.entryId);
      if (!selected) {
        return {
          ok: false,
          error: msgText(
            "credentialMissing",
            "Matching credential no longer available"
          ),
        };
      }
      await chrome.scripting.executeScript({
        target: { tabId: tab.id, allFrames: false },
        files: ["content.js"],
      });
      const fillRes = await chrome.tabs.sendMessage(tab.id, {
        action: "fill_credentials",
        username: selected.username,
        password: selected.password,
        totp: selected.totp_code,
      });
      return {
        ok: true,
        filled: Boolean(fillRes?.filled),
        otp_boxes: fillRes?.otp_boxes || 0,
      };
    }
    if (msg.action === "capture_credentials") {
      const ctx = await requireSupportedTab();
      if (ctx.error) return ctx.error;
      await chrome.scripting.executeScript({
        target: { tabId: ctx.tab.id, allFrames: false },
        files: ["content.js"],
      });
      const captureRes = await chrome.tabs.sendMessage(ctx.tab.id, {
        action: "capture_credentials",
      });
      if (!captureRes) {
        return {
          ok: false,
          error: msgText("captureFailed", "Could not read this page"),
        };
      }
      return { ok: true, ...captureRes };
    }
    if (msg.action === "match_passkeys") {
      const ctx = await requireSupportedTab();
      if (ctx.error) return ctx.error;
      const resp = await sendNative({
        type: "match_passkeys",
        origin: ctx.origin,
      });
      if (resp?.type === "error") {
        return {
          ok: false,
          error: resp.message || msgText("vaultLocked", "Vault is locked"),
        };
      }
      return { ok: true, data: resp };
    }
    if (msg.action === "save_credential") {
      const ctx = await requireSupportedTab();
      if (ctx.error) return ctx.error;
      const resp = await sendNative({
        type: "save_credential",
        origin: ctx.origin,
        title: typeof msg.title === "string" ? msg.title : "",
        username: typeof msg.username === "string" ? msg.username : "",
        password: typeof msg.password === "string" ? msg.password : "",
        url:
          typeof msg.url === "string" && msg.url.length > 0
            ? msg.url
            : ctx.tab.url,
        folder:
          typeof msg.folder === "string" && msg.folder.trim().length > 0
            ? msg.folder.trim()
            : null,
      });
      if (resp?.type === "error") {
        return {
          ok: false,
          error: resp.message || msgText("saveFailed", "Could not save"),
        };
      }
      return { ok: true, data: resp };
    }
    return { ok: false, error: msgText("unknownAction", "Unknown action") };
  })()
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: err?.message || String(err) }));
  return true;
});
