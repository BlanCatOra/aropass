(() => {
  const STORAGE_KEY = "aropass_lang_pref";
  const SUPPORTED = ["en", "zh_CN"];

  const MESSAGES = {
    en: {
      locked: "Locked",
      lockBtn: "Lock",
      unlockHint: "Unlock your local .aropass vault over Native Messaging.",
      helpUnlockBody: "Connects to Aropass Desktop on this computer. Your vault password never leaves it.",
      vaultFileLabel: "Vault file",
      vaultPathPlaceholder: "Path to your .aropass vault file",
      masterPasswordLabel: "Master password",
      masterPasswordPlaceholder: "Master password",
      unlockBtn: "Unlock vault",
      itemsCount: "$1 items",
      originPrefix: "Origin: $1",
      noMatches: "No matching entries for this origin.",
      noUsername: "(no username)",
      totpLine: "2FA: $1 ($2s)",
      fillBtn: "Fill",
      filledStatus: "Filled $1",
      fillFailed: "Fill failed",
      quickPassword: "Quick password",
      generateBtn: "Generate 20c",
      entropyBits: "$1 ($2 bits)",
      copiedStatus: "Generated password copied to clipboard.",
      nativeFailed: "Native messaging failed",
      langLabel: "Language",
      langAuto: "Auto",
      langZhCn: "简体中文",
      langEn: "English"
    },
    zh_CN: {
      locked: "已锁定",
      lockBtn: "锁定",
      unlockHint: "通过本地 Native Messaging 解锁您的 .aropass 密码库。",
      helpUnlockBody: "通过本机连接 Aropass 桌面版解锁，主密码不会离开这台电脑。",
      vaultFileLabel: "密码库文件",
      vaultPathPlaceholder: ".aropass 密码库文件路径",
      masterPasswordLabel: "主密码",
      masterPasswordPlaceholder: "请输入主密码",
      unlockBtn: "解锁密码库",
      itemsCount: "$1 项",
      originPrefix: "当前站点：$1",
      noMatches: "当前站点暂无匹配条目。",
      noUsername: "（无用户名）",
      totpLine: "动态口令：$1（$2秒）",
      fillBtn: "填充",
      filledStatus: "已填充 $1",
      fillFailed: "填充失败",
      quickPassword: "快速生成密码",
      generateBtn: "生成 20 位",
      entropyBits: "$1（$2 位熵）",
      copiedStatus: "已生成密码并复制到剪贴板。",
      nativeFailed: "本地主机通信失败",
      langLabel: "界面语言",
      langAuto: "跟随系统",
      langZhCn: "简体中文",
      langEn: "English"
    }
  };

  function getLangPreference() {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "auto" || SUPPORTED.includes(saved)) {
        return saved;
      }
    } catch (_) {
      // Ignore storage failures inside restricted contexts.
    }
    return "auto";
  }

  function setLangPreference(pref) {
    const next = pref === "auto" || SUPPORTED.includes(pref) ? pref : "auto";
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch (_) {
      // Ignore storage failures.
    }
    return next;
  }

  function detectSystemLocale() {
    const raw =
      (typeof chrome !== "undefined" &&
        chrome.i18n &&
        typeof chrome.i18n.getUILanguage === "function" &&
        chrome.i18n.getUILanguage()) ||
      navigator.language ||
      "en";
    return String(raw).toLowerCase().startsWith("zh") ? "zh_CN" : "en";
  }

  function resolveLocale(pref = getLangPreference()) {
    if (pref === "auto") {
      return detectSystemLocale();
    }
    return SUPPORTED.includes(pref) ? pref : "en";
  }

  function t(key, ...subs) {
    const loc = resolveLocale();
    const dict = MESSAGES[loc] || MESSAGES.en;
    let out = dict[key] ?? MESSAGES.en[key] ?? key;
    subs.forEach((val, idx) => {
      out = out.replaceAll(`$${idx + 1}`, String(val));
    });
    return out;
  }

  function applyI18n(root = document) {
    const loc = resolveLocale();
    document.documentElement.lang = loc === "zh_CN" ? "zh-CN" : "en";
    for (const el of root.querySelectorAll("[data-i18n]")) {
      el.textContent = t(el.getAttribute("data-i18n"));
    }
    for (const el of root.querySelectorAll("[data-i18n-placeholder]")) {
      el.setAttribute("placeholder", t(el.getAttribute("data-i18n-placeholder")));
    }
    for (const el of root.querySelectorAll("[data-i18n-aria-label]")) {
      el.setAttribute("aria-label", t(el.getAttribute("data-i18n-aria-label")));
    }
  }

  window.AropassI18n = {
    getLangPreference,
    setLangPreference,
    resolveLocale,
    t,
    applyI18n
  };
})();
