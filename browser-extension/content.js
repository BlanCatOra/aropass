(() => {
  // English, CJK, and domestic-platform one-time-code signals. A bare "code"
  // only counts when the field is not obviously an amount, quantity, zip, or
  // card number.
  const OTP_SIGNAL =
    /(otp|totp|2fa|mfa|one-?time|token|vcode|smscode|verifycode|authcode|verification code|dynamic code)/i;
  const OTP_CJK =
    /(验证码|校验码|动态码|短信码|短信验证码|安全码|口令码|动态口令|口令)/;
  const OTP_BARE = /\bcode\b/i;
  const NON_OTP =
    /(zip|postal|postcode|amount|quantity|qty|price|total|cvv|cvc|card ?number|account number|promo|invite|referral|coupon|discount|金额|数量|邮编|单价|总额|邀请码|优惠码|卡号)/i;

  const ACCOUNT_SIGNAL =
    /(手机号码|手机号|手机|电话号码|账号|帐号|账户|会员名|用户名|登录名|邮箱|电子邮件|account|username|user|login|phone|mobile|e-?mail|member)/i;
  const NON_ACCOUNT =
    /(zip|postal|amount|quantity|cvv|金额|数量|邮编|验证码|校验码|动态码|短信验证码|口令)/i;

  const MAX_SHADOW_DEPTH = 32;

  function collectAllInputs(root = document) {
    const out = [];
    if (!root) return out;
    const seenScopes = new Set();
    const seenInputs = new Set();
    const visit = (scope, depth) => {
      if (!scope || depth > MAX_SHADOW_DEPTH || seenScopes.has(scope)) return;
      seenScopes.add(scope);
      if (scope.tagName === "INPUT" && !seenInputs.has(scope)) {
        seenInputs.add(scope);
        out.push(scope);
      }
      if (typeof scope.querySelectorAll !== "function") return;
      const elements = scope.querySelectorAll("*");
      for (const el of elements) {
        if (el.tagName === "INPUT" && !seenInputs.has(el)) {
          seenInputs.add(el);
          out.push(el);
        }
        if (el.shadowRoot) {
          visit(el.shadowRoot, depth + 1);
        }
      }
    };
    visit(root, 0);
    return out;
  }

  function setInputValue(input, value) {
    if (!input || value == null) return false;
    if (typeof input.focus === "function") {
      try {
        input.focus();
      } catch (_) {
        // Ignore focus errors from detached or cross-shadow inputs.
      }
    }
    const proto = window.HTMLInputElement && window.HTMLInputElement.prototype;
    const descriptor = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    const nextValue = String(value);
    if (descriptor && typeof descriptor.set === "function") {
      descriptor.set.call(input, nextValue);
    } else {
      input.value = nextValue;
    }
    const eventInit = { bubbles: true, composed: true };
    input.dispatchEvent(new Event("input", eventInit));
    input.dispatchEvent(new Event("change", eventInit));
    input.dispatchEvent(new Event("blur", eventInit));
    return true;
  }

  function isVisible(el) {
    if (!el) return false;
    if (el.disabled || el.readOnly) return false;
    if ((el.type || "").toLowerCase() === "hidden") return false;
    const style = window.getComputedStyle(el);
    if (!style) return false;
    if (style.display === "none") return false;
    if (style.visibility === "hidden" || style.visibility === "collapse") return false;
    if (!(parseFloat(style.opacity) > 0)) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function labelText(el) {
    if (el.labels && el.labels.length > 0) {
      return Array.from(el.labels)
        .map((label) => label.textContent || "")
        .join(" ");
    }
    const rootNode = typeof el.getRootNode === "function" ? el.getRootNode() : document;
    const scope =
      rootNode && typeof rootNode.querySelector === "function" ? rootNode : document;
    if (el.id) {
      const escaped = window.CSS && CSS.escape ? CSS.escape(el.id) : el.id;
      const label = scope.querySelector(`label[for="${escaped}"]`);
      if (label) return label.textContent || "";
    }
    const labelledBy = el.getAttribute("aria-labelledby");
    if (labelledBy) {
      return labelledBy
        .split(/\s+/)
        .map((id) => {
          if (rootNode && typeof rootNode.getElementById === "function") {
            return rootNode.getElementById(id);
          }
          return document.getElementById(id);
        })
        .filter(Boolean)
        .map((node) => node.textContent || "")
        .join(" ");
    }
    const wrapper = el.closest("label");
    return wrapper ? wrapper.textContent || "" : "";
  }

  function fieldText(el) {
    return [
      el.name,
      el.id,
      el.placeholder,
      el.getAttribute("aria-label"),
      el.getAttribute("data-testid"),
      el.getAttribute("title"),
      labelText(el),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
  }

  function looksLikeOtp(el) {
    const type = (el.type || "text").toLowerCase();
    if (type === "password") return false;
    const autocomplete = (el.autocomplete || "").toLowerCase();
    if (autocomplete.includes("one-time-code")) return true;
    const text = fieldText(el);
    if (!text || NON_OTP.test(text)) return false;
    return OTP_SIGNAL.test(text) || OTP_CJK.test(text) || OTP_BARE.test(text);
  }

  function looksLikeAccount(el) {
    const type = (el.type || "text").toLowerCase();
    if (!["text", "email", "tel", "number", "search"].includes(type)) return false;
    const autocomplete = (el.autocomplete || "").toLowerCase();
    if (autocomplete.includes("username") || autocomplete.includes("email")) {
      return true;
    }
    const text = fieldText(el);
    if (!text || NON_ACCOUNT.test(text)) return false;
    return ACCOUNT_SIGNAL.test(text);
  }

  function looksLikePassword(el) {
    const type = (el.type || "").toLowerCase();
    if (type === "password") return true;
    const autocomplete = (el.autocomplete || "").toLowerCase();
    return (
      autocomplete.includes("current-password") || autocomplete.includes("new-password")
    );
  }

  function isOtpBoxCandidate(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const type = (el.type || "text").toLowerCase();
    if (
      ["password", "hidden", "checkbox", "radio", "submit", "button", "file", "range", "color"].includes(
        type
      )
    ) {
      return false;
    }
    const maxLength = typeof el.maxLength === "number" ? el.maxLength : -1;
    if (maxLength === 1) return true;
    const inputMode = (
      el.getAttribute("inputmode") ||
      el.inputMode ||
      ""
    ).toLowerCase();
    const numeric =
      inputMode === "numeric" || type === "tel" || type === "number";
    if (numeric && maxLength <= 1) return true;
    if (numeric && el.size === 1) return true;
    const pattern = el.getAttribute("pattern") || "";
    if ((pattern.includes("[0-9]") || pattern.includes("\\d")) && (maxLength <= 1 || el.size === 1)) {
      return true;
    }
    return false;
  }

  // 4–8 single-character boxes belonging to one OTP field. Supports direct
  // sibling boxes and boxes individually wrapped in cells two ancestor levels
  // below a shared container.
  function findOtpBoxes(inputs) {
    const candidates = inputs.filter(isOtpBoxCandidate);
    if (candidates.length < 4) return [];
    const groups = new Map();
    const addToGroup = (key, el) => {
      if (!key) return;
      let list = groups.get(key);
      if (!list) {
        list = [];
        groups.set(key, list);
      }
      if (!list.includes(el)) list.push(el);
    };
    for (const el of candidates) {
      const parent = el.parentElement;
      const grandparent = parent ? parent.parentElement : null;
      addToGroup(parent, el);
      addToGroup(grandparent, el);
    }

    let best = [];
    let bestScore = 0;
    for (const [host, list] of groups) {
      if (list.length < 4 || list.length > 8) continue;
      const hostText = [
        host.textContent || "",
        host.getAttribute("aria-label") || "",
        host.getAttribute("data-testid") || "",
        host.getAttribute("title") || "",
      ]
        .join(" ")
        .slice(0, 240)
        .toLowerCase();
      const hostHint =
        OTP_SIGNAL.test(hostText) || OTP_CJK.test(hostText) || OTP_BARE.test(hostText);
      const boxHint = list.some((el) => looksLikeOtp(el));
      const allMaxOne = list.every((el) => el.maxLength === 1);
      const allNumeric = list.every((el) => {
        const type = (el.type || "").toLowerCase();
        const inputMode = (
          el.getAttribute("inputmode") ||
          el.inputMode ||
          ""
        ).toLowerCase();
        return inputMode === "numeric" || type === "tel" || type === "number";
      });
      if (!(hostHint || boxHint || list.length === 6 || allMaxOne || allNumeric)) continue;
      const score =
        (hostHint ? 4 : 0) +
        (boxHint ? 3 : 0) +
        (list.length === 6 ? 2 : 0) +
        (allMaxOne ? 1 : 0);
      if (score > bestScore) {
        bestScore = score;
        best = list;
      }
    }
    return best;
  }

  function fillOtpBoxes(boxes, code) {
    const digits = String(code).replace(/\s+/g, "");
    let filled = 0;
    boxes.forEach((box, index) => {
      const char = digits[index];
      if (char === undefined) return;
      if (setInputValue(box, char)) filled += 1;
    });
    if (filled > 0) {
      const last = boxes[filled - 1];
      if (last && typeof last.focus === "function") last.focus();
    }
    return filled;
  }

  function findBestFields() {
    const inputs = collectAllInputs(document).filter(isVisible);
    const typedTypes = ["text", "email", "tel", "number", "search"];
    const typed = (list) =>
      list.filter((el) => {
        const type = (el.type || "text").toLowerCase();
        return typedTypes.includes(type) && !looksLikeOtp(el);
      });

    const passwordInput = inputs.find((el) => looksLikePassword(el)) || null;
    const beforePassword = passwordInput
      ? inputs.slice(0, inputs.indexOf(passwordInput))
      : [];

    let usernameInput = null;
    if (passwordInput) {
      const typedBefore = typed(beforePassword);
      const autocompleteUser = typedBefore.filter((el) => {
        const ac = (el.autocomplete || "").toLowerCase();
        return ac.includes("username") || ac.includes("email");
      });
      usernameInput = autocompleteUser[autocompleteUser.length - 1] || null;
      if (!usernameInput) {
        const emailOrTel = typedBefore.filter((el) => {
          const type = (el.type || "").toLowerCase();
          return type === "email" || type === "tel";
        });
        usernameInput = emailOrTel[emailOrTel.length - 1] || null;
      }
      if (!usernameInput) {
        const hinted = typedBefore.filter((el) => looksLikeAccount(el));
        usernameInput = hinted[hinted.length - 1] || null;
      }
      if (!usernameInput && typedBefore.length > 0) {
        usernameInput = typedBefore[typedBefore.length - 1];
      }
    }
    if (!usernameInput) {
      // Step-1 screens ask for a phone number or account before any password
      // field exists, so the whole form is scanned for an account hint.
      const typedAll = typed(inputs);
      usernameInput = typedAll.find((el) => looksLikeAccount(el)) || null;
      if (!usernameInput && !passwordInput) {
        const emailOrTel = typedAll.filter((el) => {
          const type = (el.type || "").toLowerCase();
          return type === "email" || type === "tel";
        });
        if (emailOrTel.length > 0) {
          usernameInput = emailOrTel[0];
        } else if (typedAll.length === 1) {
          usernameInput = typedAll[0];
        }
      }
    }
    if (usernameInput && looksLikePassword(usernameInput)) {
      usernameInput = null;
    }

    const otpInput =
      inputs.find(
        (el) =>
          el !== passwordInput && el !== usernameInput && looksLikeOtp(el)
      ) || null;
    const otpBoxes = findOtpBoxes(inputs);

    return { usernameInput, passwordInput, otpInput, otpBoxes };
  }

  function fillCredentials(msg) {
    const { usernameInput, passwordInput, otpInput, otpBoxes } = findBestFields();
    let filled = 0;
    if (msg && msg.username && usernameInput && setInputValue(usernameInput, msg.username)) {
      filled += 1;
    }
    if (msg && msg.password && passwordInput && setInputValue(passwordInput, msg.password)) {
      filled += 1;
    }
    if (msg && msg.totp) {
      if (otpBoxes.length > 0) {
        filled += fillOtpBoxes(otpBoxes, msg.totp);
      } else if (otpInput && setInputValue(otpInput, msg.totp)) {
        filled += 1;
      }
    }
    return { filled: filled > 0, otp_boxes: otpBoxes.length };
  }

  function isSupportedCaptureOrigin() {
    if (location.protocol === "https:") return true;
    if (location.protocol !== "http:") return false;
    const host = String(location.hostname || "").toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host === "::1";
  }

  function captureCredentials() {
    if (!isSupportedCaptureOrigin()) {
      return { ok: false, error: "unsupportedOrigin" };
    }
    const { usernameInput, passwordInput } = findBestFields();
    const username =
      usernameInput && typeof usernameInput.value === "string"
        ? usernameInput.value.trim()
        : "";
    const password =
      passwordInput && typeof passwordInput.value === "string"
        ? passwordInput.value
        : "";
    return {
      ok: true,
      origin: location.origin,
      url: location.href,
      title: document.title || location.hostname,
      username,
      password,
    };
  }

  window.__aropassContent = {
    collectAllInputs,
    findBestFields,
    fillCredentials,
    captureCredentials,
  };

  if (window.__aropassInjected) return;
  window.__aropassInjected = true;

  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
      if (!msg || typeof msg.action !== "string") return false;
      if (msg.action === "fill_credentials") {
        sendResponse(fillCredentials(msg));
        return true;
      }
      if (msg.action === "capture_credentials") {
        sendResponse(captureCredentials());
        return true;
      }
      return false;
    });
  }
})();
