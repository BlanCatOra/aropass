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
const genBtn = document.getElementById("gen-btn");
const genOut = document.getElementById("gen-out");
const statusEl = document.getElementById("status");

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

async function refreshView() {
  try {
    const st = await rpc({ type: "status" });
    if (st.type === "status" && st.unlocked) {
      unlockView.hidden = true;
      vaultView.hidden = false;
      lockBtn.hidden = false;
      badge.textContent = t("itemsCount", st.active_entries);
      await loadMatches();
    } else {
      unlockView.hidden = false;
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

async function loadMatches() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url) return;
  const origin = new URL(tab.url).origin;
  originLine.textContent = t("originPrefix", origin);
  const resp = await rpc({
    type: "match_credentials",
    origin,
    unix_timestamp: Math.floor(Date.now() / 1000)
  });
  matchesEl.innerHTML = "";
  if (resp.type !== "matches" || resp.credentials.length === 0) {
    const empty = document.createElement("p");
    empty.className = "hint";
    empty.textContent = t("noMatches");
    matchesEl.appendChild(empty);
    return;
  }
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
        statusEl.textContent = res?.ok ? t("filledStatus", cred.title) : res?.error || t("fillFailed");
      });
    });

    card.append(meta, fillBtn);
    matchesEl.appendChild(card);
  }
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
  try {
    const resp = await rpc({
      type: "unlock",
      vault_path: vaultPath,
      master_password: masterPassword
    });
    if (resp.type === "error") {
      unlockErr.hidden = false;
      unlockErr.textContent = resp.message;
      return;
    }
    document.getElementById("master-pw").value = "";
    await refreshView();
  } catch (err) {
    unlockErr.hidden = false;
    unlockErr.textContent = err.message;
  }
});

lockBtn.addEventListener("click", async () => {
  await rpc({ type: "lock" });
  await refreshView();
});

genBtn.addEventListener("click", async () => {
  const resp = await rpc({
    type: "generate_password",
    length: 20,
    uppercase: true,
    lowercase: true,
    digits: true,
    symbols: true,
    exclude_ambiguous: true
  });
  if (resp.type === "generated_password") {
    genOut.hidden = false;
    genOut.textContent = t("entropyBits", resp.value, Math.round(resp.entropy_bits));
    await navigator.clipboard.writeText(resp.value);
    statusEl.textContent = t("copiedStatus");
  }
});

langSelect.value = getLangPreference();
langSelect.addEventListener("change", () => {
  setLangPreference(langSelect.value);
  applyI18n();
  refreshView();
});

applyI18n();
refreshView();
