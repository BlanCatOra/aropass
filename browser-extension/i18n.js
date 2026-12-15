(() => {
  const STORAGE_KEY = "aropass_lang_pref";
  const SUPPORTED = ["en", "zh_CN", "ja", "ko", "es", "fr"];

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
      langEn: "English",
      langJa: "日本語",
      langKo: "한국어",
      langEs: "Español",
      langFr: "Français"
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
      langEn: "English",
      langJa: "日本語",
      langKo: "한국어",
      langEs: "Español",
      langFr: "Français"
    },
    ja: {
      locked: "ロック中",
      lockBtn: "ロック",
      unlockHint: "Native Messaging 経由でローカルの .aropass 保管庫をロック解除します。",
      helpUnlockBody: "このパソコンの Aropass デスクトップ版に接続します。保管庫のパスワードは端末から出ません。",
      vaultFileLabel: "保管庫ファイル",
      vaultPathPlaceholder: ".aropass 保管庫ファイルのパス",
      masterPasswordLabel: "マスターパスワード",
      masterPasswordPlaceholder: "マスターパスワード",
      unlockBtn: "保管庫のロックを解除",
      itemsCount: "$1 件",
      originPrefix: "取得元：$1",
      noMatches: "このサイトに一致する項目はありません。",
      noUsername: "（ユーザー名なし）",
      totpLine: "2FA：$1（残り $2 秒）",
      fillBtn: "入力",
      filledStatus: "$1 を入力しました",
      fillFailed: "入力に失敗しました",
      quickPassword: "パスワードをすぐ作成",
      generateBtn: "20 文字生成",
      entropyBits: "$1（$2 ビット）",
      copiedStatus: "生成したパスワードをクリップボードにコピーしました。",
      nativeFailed: "Native Messaging に失敗しました",
      langLabel: "言語",
      langAuto: "自動",
      langZhCn: "简体中文",
      langEn: "English",
      langJa: "日本語",
      langKo: "한국어",
      langEs: "Español",
      langFr: "Français"
    },
    ko: {
      locked: "잠김",
      lockBtn: "잠금",
      unlockHint: "Native Messaging을 통해 로컬 .aropass 보관함의 잠금을 해제합니다.",
      helpUnlockBody: "이 컴퓨터의 Aropass 데스크톱에 연결합니다. 보관함 비밀번호는 기기를 벗어나지 않습니다.",
      vaultFileLabel: "보관함 파일",
      vaultPathPlaceholder: ".aropass 보관함 파일 경로",
      masterPasswordLabel: "마스터 비밀번호",
      masterPasswordPlaceholder: "마스터 비밀번호",
      unlockBtn: "보관함 잠금 해제",
      itemsCount: "$1개 항목",
      originPrefix: "출처: $1",
      noMatches: "이 출처에 일치하는 항목이 없습니다.",
      noUsername: "(사용자 이름 없음)",
      totpLine: "2FA: $1 ($2초)",
      fillBtn: "입력",
      filledStatus: "$1 입력 완료",
      fillFailed: "입력하지 못했습니다",
      quickPassword: "빠른 비밀번호",
      generateBtn: "20자리 생성",
      entropyBits: "$1 ($2비트)",
      copiedStatus: "생성한 비밀번호를 클립보드에 복사했습니다.",
      nativeFailed: "Native Messaging 실패",
      langLabel: "언어",
      langAuto: "자동",
      langZhCn: "简体中文",
      langEn: "English",
      langJa: "日本語",
      langKo: "한국어",
      langEs: "Español",
      langFr: "Français"
    },
    es: {
      locked: "Bloqueada",
      lockBtn: "Bloquear",
      unlockHint: "Desbloquea tu caja fuerte local .aropass mediante Native Messaging.",
      helpUnlockBody: "Se conecta con Aropass Desktop en este ordenador. La contraseña de tu caja fuerte nunca sale de él.",
      vaultFileLabel: "Archivo de la caja fuerte",
      vaultPathPlaceholder: "Ruta a tu archivo de caja fuerte .aropass",
      masterPasswordLabel: "Contraseña maestra",
      masterPasswordPlaceholder: "Contraseña maestra",
      unlockBtn: "Desbloquear caja fuerte",
      itemsCount: "$1 elementos",
      originPrefix: "Origen: $1",
      noMatches: "No hay entradas coincidentes para este origen.",
      noUsername: "(sin usuario)",
      totpLine: "2FA: $1 ($2s)",
      fillBtn: "Rellenar",
      filledStatus: "Rellenado $1",
      fillFailed: "No se pudo rellenar",
      quickPassword: "Contraseña rápida",
      generateBtn: "Generar 20",
      entropyBits: "$1 ($2 bits)",
      copiedStatus: "Contraseña generada copiada al portapapeles.",
      nativeFailed: "Error de Native Messaging",
      langLabel: "Idioma",
      langAuto: "Automático",
      langZhCn: "简体中文",
      langEn: "English",
      langJa: "日本語",
      langKo: "한국어",
      langEs: "Español",
      langFr: "Français"
    },
    fr: {
      locked: "Verrouillé",
      lockBtn: "Verrouiller",
      unlockHint: "Déverrouillez votre coffre .aropass local via Native Messaging.",
      helpUnlockBody: "Se connecte à Aropass Desktop sur cet ordinateur. Le mot de passe de votre coffre ne le quitte jamais.",
      vaultFileLabel: "Fichier du coffre",
      vaultPathPlaceholder: "Chemin de votre fichier de coffre .aropass",
      masterPasswordLabel: "Mot de passe principal",
      masterPasswordPlaceholder: "Mot de passe principal",
      unlockBtn: "Déverrouiller le coffre",
      itemsCount: "$1 éléments",
      originPrefix: "Origine : $1",
      noMatches: "Aucune entrée correspondante pour cette origine.",
      noUsername: "(sans identifiant)",
      totpLine: "2FA : $1 ($2s)",
      fillBtn: "Remplir",
      filledStatus: "$1 rempli",
      fillFailed: "Échec du remplissage",
      quickPassword: "Mot de passe rapide",
      generateBtn: "Générer 20",
      entropyBits: "$1 ($2 bits)",
      copiedStatus: "Mot de passe généré copié dans le presse-papiers.",
      nativeFailed: "Échec de Native Messaging",
      langLabel: "Langue",
      langAuto: "Automatique",
      langZhCn: "简体中文",
      langEn: "English",
      langJa: "日本語",
      langKo: "한국어",
      langEs: "Español",
      langFr: "Français"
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
      (typeof navigator !== "undefined" && navigator.language) ||
      "en";
    const tag = String(raw).toLowerCase();
    if (tag.startsWith("zh")) {
      return "zh_CN";
    }
    if (tag.startsWith("ja")) {
      return "ja";
    }
    if (tag.startsWith("ko")) {
      return "ko";
    }
    if (tag.startsWith("es")) {
      return "es";
    }
    if (tag.startsWith("fr")) {
      return "fr";
    }
    return "en";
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
    document.documentElement.lang = loc === "zh_CN" ? "zh-CN" : loc;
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
