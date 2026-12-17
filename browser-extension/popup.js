const { t, applyI18n, getLangPreference, setLangPreference } = window.AropassI18n;

const unlockView = document.getElementById("unlock-view");
const vaultView = document.getElementById("vault-view");
const badge = document.getElementById("badge");
const langSelect = document.getElementById("lang-select");
const lockBtn = document.getElementById("lock-btn");
const unlockBtn = document.getElementById("unlock-btn");
const unlockErr = document.getElementById("unlock-err");
const unlockHelpBtn = document.getElementById("unlock-help-btn");
const unlockHelpBox = document.getElementById("unlock-help-box");
const originLine = document.getElementById("origin-line");
const matchesEl = document.getElementById("matches");
const passkeysSection = document.getElementById("passkeys-section");
const passkeysList = document.getElementById("passkeys-list");
const saveToggleBtn = document.getElementById("save-toggle-btn");
const saveCard = document.getElementById("save-card");
const saveTitle = document.getElementById("save-title");
const saveUsername = document.getElementById("save-username");
const savePassword = document.getElementById("save-password");
const saveFolder = document.getElementById("save-folder");
const capturePageBtn = document.getElementById("capture-page-btn");
const saveSubmitBtn = document.getElementById("save-submit-btn");
const genBtn = document.getElementById("gen-btn");
const genOut = document.getElementById("gen-out");
const statusEl = document.getElementById("status");

function playOnce(el, cls) {
  if (!el) return;
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  el.classList.remove(cls);
  void el.offsetWidth;
  el.classList.add(cls);
  el.addEventListener(
    "animationend",
    () => el.classList.remove(cls),
    { once: true },
  );
}

function pulseStatus() {
  playOnce(statusEl, "status-pulse");
}

function setStatus(text, ok) {
  statusEl.textContent = text;
  statusEl.className = ok ? "hint" : "hint error";
  if (ok) {
    pulseStatus();
  }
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

function sendRuntimeMessage(payload) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage(payload, (res) => {
        const err = chrome.runtime.lastError;
        if (err) {
          resolve({ ok: false, error: err.message || String(err) });
          return;
        }
        resolve(res);
      });
    } catch (err) {
      resolve({ ok: false, error: err?.message || String(err) });
    }
  });
}

function rpc(payload) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ action: "rpc", payload }, (res) => {
      if (!res?.ok) {
        reject(new Error(res?.error || t("nativeFailed")));
        return;
      }
      resolve(res.data);
    });
  });
}

async function queryActiveTab() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return tab || null;
  } catch (_) {
    return null;
  }
}

async function refreshView(animate = true) {
  try {
    const st = await rpc({ type: "status" });
    if (st.type === "status" && st.unlocked) {
      unlockView.hidden = true;
      vaultView.hidden = false;
      document.body.dataset.view = "vault";
      if (animate) playOnce(vaultView, "ap-enter");
      lockBtn.hidden = false;
      badge.textContent = t("itemsCount", st.active_entries);
      await loadMatches();
    } else {
      unlockView.hidden = false;
      document.body.dataset.view = "unlock";
      if (animate) playOnce(unlockView, "ap-enter");
      vaultView.hidden = true;
      lockBtn.hidden = true;
      badge.textContent = t("locked");
    }
  } catch (err) {
    unlockView.hidden = false;
    vaultView.hidden = true;
    unlockErr.hidden = false;
    unlockErr.textContent = err.message;
  }
}

function renderPasskeys(passkeys) {
  passkeysList.innerHTML = "";
  if (!Array.isArray(passkeys) || passkeys.length === 0) {
    passkeysSection.hidden = true;
    return;
  }
  passkeysSection.hidden = false;
  for (const pk of passkeys) {
    const card = document.createElement("div");
    card.className = "card passkey-card";

    const meta = document.createElement("div");
    meta.className = "card-meta";
    const title = document.createElement("div");
    title.className = "card-title";
    title.textContent = pk.title || pk.rp_name || pk.rp_id || "";
    const rp = document.createElement("div");
    rp.className = "card-sub";
    rp.textContent = pk.rp_id || "";
    const user = document.createElement("div");
    user.className = "card-sub";
    user.textContent = pk.user_name || t("noUsername");
    meta.append(title, rp, user);

    const side = document.createElement("div");
    side.className = "passkey-side";
    const pill = document.createElement("span");
    pill.className = "pill passkey-pill";
    pill.textContent = t("passkeyPill");
    const sign = document.createElement("span");
    sign.className = "badge sign-count";
    sign.textContent = t("signCount", pk.sign_count ?? 0);
    side.append(pill, sign);

    card.append(meta, side);
    passkeysList.appendChild(card);
  }
}

async function loadMatches() {
  matchesEl.innerHTML = "";
  passkeysList.innerHTML = "";
  passkeysSection.hidden = true;

  const tab = await queryActiveTab();
  if (!tab || !tab.url) {
    originLine.textContent = t("noActiveTab");
    return;
  }
  if (!isSupportedOrigin(tab.url)) {
    const message = t("unsupportedOrigin");
    originLine.textContent = message;
    const hint = document.createElement("p");
    hint.className = "hint";
    hint.textContent = message;
    matchesEl.appendChild(hint);
    return;
  }

  const origin = new URL(tab.url).origin;
  originLine.textContent = t("originPrefix", origin);

  let resp = null;
  try {
    resp = await rpc({
      type: "match_credentials",
      origin,
      unix_timestamp: Math.floor(Date.now() / 1000),
    });
  } catch (err) {
    const hint = document.createElement("p");
    hint.className = "hint";
    hint.textContent = err?.message || t("nativeFailed");
    matchesEl.appendChild(hint);
  }

  if (
    !resp ||
    resp.type !== "matches" ||
    !Array.isArray(resp.credentials) ||
    resp.credentials.length === 0
  ) {
    if (matchesEl.childElementCount === 0) {
      const empty = document.createElement("p");
      empty.className = "hint";
      empty.textContent = t("noMatches");
      matchesEl.appendChild(empty);
    }
  } else {
    for (const cred of resp.credentials) {
      const card = document.createElement("div");
      card.className = "card";

      const meta = document.createElement("div");
      meta.className = "card-meta";
      const title = document.createElement("div");
      title.className = "card-title";
      title.textContent = cred.title;
      const sub = document.createElement("div");
      sub.className = "card-sub";
      sub.textContent = cred.username || t("noUsername");
      meta.append(title, sub);

      if (cred.totp_code) {
        const otp = document.createElement("div");
        otp.className = "card-otp";
        otp.textContent = t("totpLine", cred.totp_code, cred.remaining_seconds ?? 30);
        meta.appendChild(otp);
      }

      const fillBtn = document.createElement("button");
      fillBtn.className = "btn-ghost";
      fillBtn.textContent = t("fillBtn");
      fillBtn.addEventListener("click", () => {
        chrome.runtime.sendMessage({ action: "autofill", entryId: cred.entry_id }, (res) => {
          const ok = res?.ok;
          setStatus(ok ? t("filledStatus", cred.title) : res?.error || t("fillFailed"), ok);
          if (ok) {
            playOnce(card, "ap-fill");
          }
        });
      });

      card.append(meta, fillBtn);
      matchesEl.appendChild(card);
    }
  }

  let passkeyResp = null;
  try {
    passkeyResp = await rpc({ type: "match_passkeys", origin });
  } catch (_) {
    passkeyResp = null;
  }
  const passkeys =
    passkeyResp &&
    passkeyResp.type === "passkey_matches" &&
    Array.isArray(passkeyResp.passkeys)
      ? passkeyResp.passkeys
      : [];
  renderPasskeys(passkeys);
}

unlockHelpBtn.addEventListener("click", () => {
  const expanded = unlockHelpBox.hidden;
  unlockHelpBox.hidden = !expanded;
  unlockHelpBtn.setAttribute("aria-expanded", String(expanded));
});

unlockBtn.addEventListener("click", async () => {
  unlockErr.hidden = true;
  const vaultPath = document.getElementById("vault-path").value.trim();
  const masterPassword = document.getElementById("master-pw").value;
  const trigger = unlockBtn.getBoundingClientRect();
  try {
    const resp = await rpc({
      type: "unlock",
      vault_path: vaultPath,
      master_password: masterPassword,
    });
    if (resp.type === "error") {
      unlockErr.hidden = false;
      unlockErr.textContent = resp.message;
      return;
    }
    document.getElementById("master-pw").value = "";
    await refreshView();
    if (typeof window.playSonarSweep === "function") {
      window.playSonarSweep(trigger.left + trigger.width / 2, trigger.top + trigger.height / 2);
    }
    setStatus(t("unlockedStatus"), true);
  } catch (err) {
    unlockErr.hidden = false;
    unlockErr.textContent = err.message;
  }
});

lockBtn.addEventListener("click", async () => {
  await rpc({ type: "lock" });
  await refreshView();
});

function syncSaveToggleLabel() {
  const expanded = !saveCard.hidden;
  saveToggleBtn.textContent = t(expanded ? "saveToggleClose" : "saveToggleBtn");
  saveToggleBtn.setAttribute("aria-expanded", String(expanded));
}

saveToggleBtn.addEventListener("click", () => {
  const willShow = saveCard.hidden;
  saveCard.hidden = !willShow;
  if (willShow) playOnce(saveCard, "ap-enter");
  syncSaveToggleLabel();
});

capturePageBtn.addEventListener("click", async () => {
  const res = await sendRuntimeMessage({ action: "capture_credentials" });
  if (!res?.ok) {
    const err = res?.error || t("captureFailed");
    setStatus(err === "unsupportedOrigin" ? t("unsupportedOrigin") : err, false);
    return;
  }
  const data = res.data || res;
  if (typeof data.title === "string") saveTitle.value = data.title;
  if (typeof data.username === "string") saveUsername.value = data.username;
  if (typeof data.password === "string") savePassword.value = data.password;
});

saveSubmitBtn.addEventListener("click", async () => {
  statusEl.textContent = "";
  statusEl.className = "hint";
  const title = saveTitle.value.trim();
  const username = saveUsername.value.trim();
  const password = savePassword.value;
  const folder = saveFolder.value.trim();
  if (!password) {
    setStatus(t("saveMissingPassword"), false);
    return;
  }
  const tab = await queryActiveTab();
  const resp = await sendRuntimeMessage({
    action: "save_credential",
    type: "save_credential",
    title,
    username,
    password,
    url: tab?.url || "",
    folder: folder || null,
  });
  if (!resp?.ok) {
    const err = resp?.error || t("saveFailed");
    setStatus(err === "unsupportedOrigin" ? t("unsupportedOrigin") : err, false);
    return;
  }
  const native = resp.data || resp;
  const active =
    typeof native?.active_entries === "number"
      ? native.active_entries
      : typeof resp?.active_entries === "number"
        ? resp.active_entries
        : null;
  if (active !== null) badge.textContent = t("itemsCount", active);
  savePassword.value = "";
  setStatus(t("savedStatus"), true);
  await loadMatches();
});

genBtn.addEventListener("click", async () => {
  const resp = await rpc({
    type: "generate_password",
    length: 20,
    uppercase: true,
    lowercase: true,
    digits: true,
    symbols: true,
    exclude_ambiguous: true,
  });
  if (resp.type === "generated_password") {
    genOut.hidden = false;
    genOut.textContent = t("entropyBits", resp.value, Math.round(resp.entropy_bits));
    try {
      await navigator.clipboard.writeText(resp.value);
      setStatus(t("copiedStatus"), true);
    } catch (_) {
      // Clipboard API can be restricted outside user-activated popup focus.
    }
  }
});

langSelect.value = getLangPreference();
langSelect.addEventListener("change", () => {
  setLangPreference(langSelect.value);
  applyI18n();
  syncSaveToggleLabel();
  refreshView(false);
});

applyI18n();
syncSaveToggleLabel();
// Both views start hidden; status RPC decides which one to show, so an
// already-unlocked vault never flashes the unlock view first.
unlockView.hidden = true;
vaultView.hidden = true;
refreshView(false);
