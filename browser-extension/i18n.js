(() => {
  const STORAGE_KEY = "aropass_lang_pref";
  const SUPPORTED = ["en", "zh_CN", "ja", "ko", "es", "fr"];

  const MESSAGES = {
    en: {
      extName: "Aropass",
      extDescription: "Autofill and verification codes from your Aropass desktop app.",
      extTitle: "Aropass",
      locked: "Locked",
      heroLine: "The key stays with you.",
      heroLocal: "Encrypted on this device",
      lockBtn: "Lock",
      unlockHint: "Unlock your local .aropass vault over Native Messaging.",
      helpUnlockBody: "Connects to Aropass Desktop on this computer. Your vault password never leaves it.",
      vaultFileLabel: "Vault file",
      vaultPathPlaceholder: "Path to your .aropass vault file",
      masterPasswordLabel: "Master password",
      masterPasswordPlaceholder: "Master password",
      unlockBtn: "Unlock vault",
    unlockedStatus: "Vault unlocked",
      itemsCount: "$1 items",
      originPrefix: "Origin: $1",
      noMatches: "No matching entries for this origin.",
      noUsername: "(no username)",
      totpLine: "2FA: $1 ($2s)",
      fillBtn: "Fill",
      filledStatus: "Filled $1",
      fillFailed: "Fill failed",
      nativeFailed: "Native messaging failed",
      nativeDisconnected: "Native host disconnected",
      noActiveTab: "No active tab found",
      vaultLocked: "Vault is locked",
      credentialMissing: "Matching credential no longer available",
      unknownAction: "Unknown action",
      passkeysTitle: "Passkeys",
      passkeyPill: "Passkey",
      signCount: "Sign count $1",
      saveToggleBtn: "Save login",
      saveToggleClose: "Close",
      saveTitleLabel: "Title",
      saveTitlePlaceholder: "Entry title",
      saveUsernameLabel: "Username",
      saveUsernamePlaceholder: "Username or email",
      savePasswordLabel: "Password",
      savePasswordPlaceholder: "Password",
      saveFolderLabel: "Folder",
      saveFolderPlaceholder: "Folder (optional)",
      capturePageBtn: "Read from page",
      saveSubmitBtn: "Save to vault",
      savedStatus: "Saved to vault",
      saveFailed: "Could not save",
      captureFailed: "Could not read this page",
      saveMissingPassword: "Enter a password to save",
      unsupportedOrigin: "This site is not supported. Use HTTPS or a localhost page.",
      quickPassword: "Quick password",
      generateBtn: "Generate 20c",
      entropyBits: "$1 ($2 bits)",
      copiedStatus: "Generated password copied to clipboard.",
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
      extName: "Aropass",
      extDescription: "把桌面版 Aropass 的密码和验证码填进网页。",
      extTitle: "Aropass",
      locked: "已锁定",
      heroLine: "钥匙，\n只在你手里。",
      heroLocal: "本机加密",
      lockBtn: "锁定",
      unlockHint: "通过本地 Native Messaging 解锁您的 .aropass 密码库。",
      helpUnlockBody: "通过本机连接 Aropass 桌面版解锁，主密码不会离开这台电脑。",
      vaultFileLabel: "密码库文件",
      vaultPathPlaceholder: ".aropass 密码库文件路径",
      masterPasswordLabel: "主密码",
      masterPasswordPlaceholder: "请输入主密码",
      unlockBtn: "解锁密码库",
    unlockedStatus: "已解锁",
      itemsCount: "$1 项",
      originPrefix: "当前站点：$1",
      noMatches: "当前站点暂无匹配条目。",
      noUsername: "（无用户名）",
      totpLine: "动态口令：$1（$2秒）",
      fillBtn: "填充",
      filledStatus: "已填充 $1",
      fillFailed: "填充失败",
      nativeFailed: "本地主机通信失败",
      nativeDisconnected: "Aropass 桌面版已断开",
      noActiveTab: "没有打开的标签页",
      vaultLocked: "密码库已锁定",
      credentialMissing: "这条密码已不存在",
      unknownAction: "未知操作",
      passkeysTitle: "通行密钥",
      passkeyPill: "通行密钥",
      signCount: "签名计数 $1",
      saveToggleBtn: "保存登录",
      saveToggleClose: "收起",
      saveTitleLabel: "标题",
      saveTitlePlaceholder: "条目名称",
      saveUsernameLabel: "用户名",
      saveUsernamePlaceholder: "用户名或邮箱",
      savePasswordLabel: "密码",
      savePasswordPlaceholder: "密码",
      saveFolderLabel: "文件夹",
      saveFolderPlaceholder: "文件夹（可选）",
      capturePageBtn: "从页面读取",
      saveSubmitBtn: "保存到密码库",
      savedStatus: "已保存到密码库",
      saveFailed: "保存失败",
      captureFailed: "无法读取此页面",
      saveMissingPassword: "请输入要保存的密码",
      unsupportedOrigin: "不支持此网站。请使用 HTTPS 或本地 localhost 页面。",
      quickPassword: "快速生成密码",
      generateBtn: "生成 20 位",
      entropyBits: "$1（$2 位熵）",
      copiedStatus: "已生成密码并复制到剪贴板。",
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
      extName: "Aropass",
      extDescription: "Aropass デスクトップ版の自動入力と認証コード。",
      extTitle: "Aropass",
      locked: "ロック中",
      heroLine: "鍵は、\nあなたの手の中に。",
      heroLocal: "この端末で暗号化",
      lockBtn: "ロック",
      unlockHint: "Native Messaging 経由でローカルの .aropass 保管庫をロック解除します。",
      helpUnlockBody: "このパソコンの Aropass デスクトップ版に接続します。保管庫のパスワードは端末から出ません。",
      vaultFileLabel: "保管庫ファイル",
      vaultPathPlaceholder: ".aropass 保管庫ファイルのパス",
      masterPasswordLabel: "マスターパスワード",
      masterPasswordPlaceholder: "マスターパスワード",
      unlockBtn: "保管庫のロックを解除",
    unlockedStatus: "ロックを解除しました",
      itemsCount: "$1 件",
      originPrefix: "取得元：$1",
      noMatches: "このサイトに一致する項目はありません。",
      noUsername: "（ユーザー名なし）",
      totpLine: "2FA：$1（残り $2 秒）",
      fillBtn: "入力",
      filledStatus: "$1 を入力しました",
      fillFailed: "入力に失敗しました",
      nativeFailed: "Native Messaging に失敗しました",
      nativeDisconnected: "Aropass デスクトップ版との接続が切れました",
      noActiveTab: "アクティブなタブがありません",
      vaultLocked: "保管庫はロックされています",
      credentialMissing: "この項目はもう利用できません",
      unknownAction: "不明な操作",
      passkeysTitle: "パスキー",
      passkeyPill: "パスキー",
      signCount: "署名回数 $1",
      saveToggleBtn: "ログインを保存",
      saveToggleClose: "閉じる",
      saveTitleLabel: "タイトル",
      saveTitlePlaceholder: "項目のタイトル",
      saveUsernameLabel: "ユーザー名",
      saveUsernamePlaceholder: "ユーザー名またはメール",
      savePasswordLabel: "パスワード",
      savePasswordPlaceholder: "パスワード",
      saveFolderLabel: "フォルダー",
      saveFolderPlaceholder: "フォルダー（任意）",
      capturePageBtn: "ページから読み取る",
      saveSubmitBtn: "保管庫に保存",
      savedStatus: "保管庫に保存しました",
      saveFailed: "保存できませんでした",
      captureFailed: "このページを読み取れませんでした",
      saveMissingPassword: "保存するパスワードを入力してください",
      unsupportedOrigin: "このサイトはサポートされていません。HTTPS または localhost のページを使用してください。",
      quickPassword: "パスワードをすぐ作成",
      generateBtn: "20 文字生成",
      entropyBits: "$1（$2 ビット）",
      copiedStatus: "生成したパスワードをクリップボードにコピーしました。",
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
      extName: "Aropass",
      extDescription: "Aropass 데스크톱 앱의 자동 완성과 인증 코드.",
      extTitle: "Aropass",
      locked: "잠김",
      heroLine: "열쇠는\n당신 곁에.",
      heroLocal: "이 기기에서 암호화",
      lockBtn: "잠금",
      unlockHint: "Native Messaging을 통해 로컬 .aropass 보관함의 잠금을 해제합니다.",
      helpUnlockBody: "이 컴퓨터의 Aropass 데스크톱에 연결합니다. 보관함 비밀번호는 기기를 벗어나지 않습니다.",
      vaultFileLabel: "보관함 파일",
      vaultPathPlaceholder: ".aropass 보관함 파일 경로",
      masterPasswordLabel: "마스터 비밀번호",
      masterPasswordPlaceholder: "마스터 비밀번호",
      unlockBtn: "보관함 잠금 해제",
    unlockedStatus: "잠금이 해제되었습니다",
      itemsCount: "$1개 항목",
      originPrefix: "출처: $1",
      noMatches: "이 출처에 일치하는 항목이 없습니다.",
      noUsername: "(사용자 이름 없음)",
      totpLine: "2FA: $1 ($2초)",
      fillBtn: "입력",
      filledStatus: "$1 입력 완료",
      fillFailed: "입력하지 못했습니다",
      nativeFailed: "Native Messaging 실패",
      nativeDisconnected: "Aropass 데스크톱과 연결이 끊어졌습니다",
      noActiveTab: "활성 탭이 없습니다",
      vaultLocked: "보관함이 잠겨 있습니다",
      credentialMissing: "이 항목은 더 이상 사용할 수 없습니다",
      unknownAction: "알 수 없는 동작",
      passkeysTitle: "패스키",
      passkeyPill: "패스키",
      signCount: "서명 횟수 $1",
      saveToggleBtn: "로그인 저장",
      saveToggleClose: "닫기",
      saveTitleLabel: "제목",
      saveTitlePlaceholder: "항목 제목",
      saveUsernameLabel: "사용자 이름",
      saveUsernamePlaceholder: "사용자 이름 또는 이메일",
      savePasswordLabel: "비밀번호",
      savePasswordPlaceholder: "비밀번호",
      saveFolderLabel: "폴더",
      saveFolderPlaceholder: "폴더 (선택)",
      capturePageBtn: "페이지에서 읽기",
      saveSubmitBtn: "보관함에 저장",
      savedStatus: "보관함에 저장했습니다",
      saveFailed: "저장하지 못했습니다",
      captureFailed: "이 페이지를 읽을 수 없습니다",
      saveMissingPassword: "저장할 비밀번호를 입력하세요",
      unsupportedOrigin: "지원하지 않는 사이트입니다. HTTPS 또는 localhost 페이지를 사용하세요.",
      quickPassword: "빠른 비밀번호",
      generateBtn: "20자리 생성",
      entropyBits: "$1 ($2비트)",
      copiedStatus: "생성한 비밀번호를 클립보드에 복사했습니다.",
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
      extName: "Aropass",
      extDescription: "Autorrelleno y códigos de verificación desde tu app de escritorio Aropass.",
      extTitle: "Aropass",
      locked: "Bloqueada",
      heroLine: "La llave se queda contigo.",
      heroLocal: "Cifrado en este dispositivo",
      lockBtn: "Bloquear",
      unlockHint: "Desbloquea tu caja fuerte local .aropass mediante Native Messaging.",
      helpUnlockBody: "Se conecta con Aropass Desktop en este ordenador. La contraseña de tu caja fuerte nunca sale de él.",
      vaultFileLabel: "Archivo de la caja fuerte",
      vaultPathPlaceholder: "Ruta a tu archivo de caja fuerte .aropass",
      masterPasswordLabel: "Contraseña maestra",
      masterPasswordPlaceholder: "Contraseña maestra",
      unlockBtn: "Desbloquear caja fuerte",
    unlockedStatus: "Caja fuerte desbloqueada",
      itemsCount: "$1 elementos",
      originPrefix: "Origen: $1",
      noMatches: "No hay entradas coincidentes para este origen.",
      noUsername: "(sin usuario)",
      totpLine: "2FA: $1 ($2s)",
      fillBtn: "Rellenar",
      filledStatus: "Rellenado $1",
      fillFailed: "No se pudo rellenar",
      nativeFailed: "Error de Native Messaging",
      nativeDisconnected: "Aropass Desktop se ha desconectado",
      noActiveTab: "No hay pestaña activa",
      vaultLocked: "La caja fuerte está bloqueada",
      credentialMissing: "Esta entrada ya no está disponible",
      unknownAction: "Acción desconocida",
      passkeysTitle: "Llaves de acceso",
      passkeyPill: "Llave de acceso",
      signCount: "Recuento de firmas $1",
      saveToggleBtn: "Guardar inicio de sesión",
      saveToggleClose: "Cerrar",
      saveTitleLabel: "Título",
      saveTitlePlaceholder: "Título de la entrada",
      saveUsernameLabel: "Usuario",
      saveUsernamePlaceholder: "Usuario o correo",
      savePasswordLabel: "Contraseña",
      savePasswordPlaceholder: "Contraseña",
      saveFolderLabel: "Carpeta",
      saveFolderPlaceholder: "Carpeta (opcional)",
      capturePageBtn: "Leer de la página",
      saveSubmitBtn: "Guardar en la caja fuerte",
      savedStatus: "Guardado en la caja fuerte",
      saveFailed: "No se pudo guardar",
      captureFailed: "No se pudo leer esta página",
      saveMissingPassword: "Introduce una contraseña para guardar",
      unsupportedOrigin: "Este sitio no es compatible. Usa HTTPS o una página localhost.",
      quickPassword: "Contraseña rápida",
      generateBtn: "Generar 20",
      entropyBits: "$1 ($2 bits)",
      copiedStatus: "Contraseña generada copiada al portapapeles.",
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
      extName: "Aropass",
      extDescription: "Remplissage automatique et codes de vérification depuis votre application Aropass pour ordinateur.",
      extTitle: "Aropass",
      locked: "Verrouillé",
      heroLine: "La clé reste avec vous.",
      heroLocal: "Chiffré sur cet appareil",
      lockBtn: "Verrouiller",
      unlockHint: "Déverrouillez votre coffre .aropass local via Native Messaging.",
      helpUnlockBody: "Se connecte à Aropass Desktop sur cet ordinateur. Le mot de passe de votre coffre ne le quitte jamais.",
      vaultFileLabel: "Fichier du coffre",
      vaultPathPlaceholder: "Chemin de votre fichier de coffre .aropass",
      masterPasswordLabel: "Mot de passe principal",
      masterPasswordPlaceholder: "Mot de passe principal",
      unlockBtn: "Déverrouiller le coffre",
    unlockedStatus: "Coffre déverrouillé",
      itemsCount: "$1 éléments",
      originPrefix: "Origine : $1",
      noMatches: "Aucune entrée correspondante pour cette origine.",
      noUsername: "(sans identifiant)",
      totpLine: "2FA : $1 ($2s)",
      fillBtn: "Remplir",
      filledStatus: "$1 rempli",
      fillFailed: "Échec du remplissage",
      nativeFailed: "Échec de Native Messaging",
      nativeDisconnected: "Aropass Desktop s'est déconnecté",
      noActiveTab: "Aucun onglet actif",
      vaultLocked: "Le coffre est verrouillé",
      credentialMissing: "Cette entrée n'est plus disponible",
      unknownAction: "Action inconnue",
      passkeysTitle: "Clés d'accès",
      passkeyPill: "Clé d'accès",
      signCount: "Nombre de signatures $1",
      saveToggleBtn: "Enregistrer la connexion",
      saveToggleClose: "Fermer",
      saveTitleLabel: "Titre",
      saveTitlePlaceholder: "Titre de l'entrée",
      saveUsernameLabel: "Identifiant",
      saveUsernamePlaceholder: "Identifiant ou e-mail",
      savePasswordLabel: "Mot de passe",
      savePasswordPlaceholder: "Mot de passe",
      saveFolderLabel: "Dossier",
      saveFolderPlaceholder: "Dossier (facultatif)",
      capturePageBtn: "Lire depuis la page",
      saveSubmitBtn: "Enregistrer dans le coffre",
      savedStatus: "Enregistré dans le coffre",
      saveFailed: "Échec de l'enregistrement",
      captureFailed: "Impossible de lire cette page",
      saveMissingPassword: "Saisissez un mot de passe à enregistrer",
      unsupportedOrigin: "Ce site n'est pas pris en charge. Utilisez HTTPS ou une page localhost.",
      quickPassword: "Mot de passe rapide",
      generateBtn: "Générer 20",
      entropyBits: "$1 ($2 bits)",
      copiedStatus: "Mot de passe généré copié dans le presse-papiers.",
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
    applyI18n,
    MESSAGES,
    SUPPORTED
  };
})();
