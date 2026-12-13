const unlockView = document.getElementById("unlock-view");
const vaultView = document.getElementById("vault-view");
const badge = document.getElementById("badge");
const lockBtn = document.getElementById("lock-btn");
const unlockBtn = document.getElementById("unlock-btn");
const unlockErr = document.getElementById("unlock-err");
const originLine = document.getElementById("origin-line");
const matchesEl = document.getElementById("matches");
const genBtn = document.getElementById("gen-btn");
const genOut = document.getElementById("gen-out");
const statusEl = document.getElementById("status");

function rpc(payload) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ action: "rpc", payload }, (res) => {
      if (!res?.ok) {
        reject(new Error(res?.error || "Native messaging failed"));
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
      badge.textContent = `${st.active_entries} items`;
      await loadMatches();
    } else {
      unlockView.hidden = false;
      vaultView.hidden = true;
      lockBtn.hidden = true;
      badge.textContent = "Locked";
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
  originLine.textContent = `Origin: ${origin}`;
  const resp = await rpc({
    type: "match_credentials",
    origin,
    unix_timestamp: Math.floor(Date.now() / 1000)
  });
  matchesEl.innerHTML = "";
  if (resp.type !== "matches" || resp.credentials.length === 0) {
    const empty = document.createElement("p");
    empty.className = "hint";
    empty.textContent = "No matching entries for this origin.";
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
    sub.textContent = cred.username || "(no username)";
    meta.append(title, sub);

    if (cred.totp_code) {
      const otp = document.createElement("div");
      otp.className = "card-otp";
      otp.textContent = `2FA: ${cred.totp_code} (${cred.remaining_seconds ?? 30}s)`;
      meta.appendChild(otp);
    }

    const fillBtn = document.createElement("button");
    fillBtn.className = "btn-ghost";
    fillBtn.textContent = "Fill";
    fillBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ action: "autofill", entryId: cred.entry_id }, (res) => {
        statusEl.textContent = res?.ok ? `Filled ${cred.title}` : res?.error || "Fill failed";
      });
    });

    card.append(meta, fillBtn);
    matchesEl.appendChild(card);
  }
}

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
    genOut.textContent = `${resp.value} (${Math.round(resp.entropy_bits)} bits)`;
    await navigator.clipboard.writeText(resp.value);
    statusEl.textContent = "Generated password copied to clipboard.";
  }
});

refreshView();
