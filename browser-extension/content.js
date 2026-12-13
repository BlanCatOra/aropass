(() => {
  if (window.__aropassInjected) return;
  window.__aropassInjected = true;

  // English and Chinese one-time-code signals. A bare "code" only counts when
  // the field is not obviously an amount, quantity, zip, or card number.
  const OTP_SIGNAL =
    /(otp|totp|2fa|mfa|one-?time|token|vcode|smscode|verifycode|authcode|verification code)/i;
  const OTP_CJK = /(验证码|校验码|动态码|短信码|安全码|口令码)/;
  const OTP_BARE = /\bcode\b/i;
  const NON_OTP =
    /(zip|postal|postcode|amount|quantity|qty|price|total|cvv|cvc|card ?number|account number|promo|invite|referral|coupon|discount|金额|数量|邮编|单价|总额|邀请码|优惠码)/i;

  const ACCOUNT_SIGNAL =
    /(手机号|手机号码|账号|帐号|用户名|邮箱|account|user|login|phone|mobile|e-?mail)/i;
  const NON_ACCOUNT = /(zip|postal|amount|quantity|cvv|金额|数量|邮编)/i;

  function setInputValue(input, value) {
    if (!input || value == null) return false;
    const proto = window.HTMLInputElement.prototype;
    const descriptor = Object.getOwnPropertyDescriptor(proto, "value");
    if (descriptor && descriptor.set) {
      descriptor.set.call(input, value);
    } else {
      input.value = value;
    }
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  }

  function isVisible(el) {
    if (el.type === "hidden") return false;
    const style = window.getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden" && el.offsetParent !== null;
  }

  function labelText(el) {
    if (el.labels && el.labels.length > 0) {
      return Array.from(el.labels)
        .map((label) => label.textContent || "")
        .join(" ");
    }
    if (el.id) {
      const escaped = window.CSS && CSS.escape ? CSS.escape(el.id) : el.id;
      const label = document.querySelector(`label[for="${escaped}"]`);
      if (label) return label.textContent || "";
    }
    const labelledBy = el.getAttribute("aria-labelledby");
    if (labelledBy) {
      return labelledBy
        .split(/\s+/)
        .map((id) => document.getElementById(id))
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
      labelText(el),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
  }

  function looksLikeOtp(el) {
    const autocomplete = (el.autocomplete || "").toLowerCase();
    if (autocomplete.includes("one-time-code")) return true;
    const text = fieldText(el);
    if (!text || NON_OTP.test(text)) return false;
    return OTP_SIGNAL.test(text) || OTP_CJK.test(text) || OTP_BARE.test(text);
  }

  function looksLikeAccount(el) {
    const type = (el.type || "text").toLowerCase();
    if (!["text", "email", "tel", "number", "search"].includes(type)) return false;
    const text = fieldText(el);
    if (!text || NON_ACCOUNT.test(text)) return false;
    return ACCOUNT_SIGNAL.test(text);
  }

  // 4–8 single-character boxes that belong to one OTP field. The container
  // text (or the boxes themselves) must read like an OTP hint, and a plain
  // six-box group is accepted for the common 6-digit layout.
  function findOtpBoxes(inputs) {
    const single = inputs.filter((el) => el.maxLength === 1 && el.type !== "password");
    const groups = new Map();
    for (const el of single) {
      const host = el.parentElement;
      if (!host) continue;
      const list = groups.get(host) || [];
      list.push(el);
      groups.set(host, list);
    }

    for (const [host, list] of groups) {
      if (list.length < 4 || list.length > 8) continue;
      const hostText = (host.textContent || "").slice(0, 120).toLowerCase();
      const hostHint =
        OTP_SIGNAL.test(hostText) || OTP_CJK.test(hostText) || OTP_BARE.test(hostText);
      if (hostHint || list.some((el) => looksLikeOtp(el)) || list.length === 6) {
        return list;
      }
    }
    return [];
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
    const inputs = Array.from(document.querySelectorAll("input")).filter(
      (el) => !el.disabled && !el.readOnly && isVisible(el)
    );
    const passwordInput = inputs.find((el) => el.type === "password") || null;
    const beforePassword = passwordInput ? inputs.slice(0, inputs.indexOf(passwordInput)) : [];

    const typed = (list) =>
      list.filter((el) =>
        ["text", "email", "tel", "number", "search"].includes((el.type || "text").toLowerCase())
      );

    let usernameInput = null;
    if (passwordInput) {
      const typedBefore = typed(beforePassword);
      const emailOrTel = typedBefore.filter((el) => {
        const type = (el.type || "").toLowerCase();
        return type === "email" || type === "tel";
      });
      usernameInput = emailOrTel[emailOrTel.length - 1] || null;
      if (!usernameInput) {
        const hinted = typedBefore.filter((el) => looksLikeAccount(el) && !looksLikeOtp(el));
        usernameInput = hinted[hinted.length - 1] || null;
      }
      if (!usernameInput && typedBefore.length > 0) {
        usernameInput = typedBefore[typedBefore.length - 1];
      }
    }
    if (!usernameInput) {
      // Step-1 screens ask for a phone number or account before any password
      // field exists, so the whole form is scanned for an account hint.
      usernameInput = typed(inputs).find((el) => looksLikeAccount(el) && !looksLikeOtp(el)) || null;
    }

    const otpInput =
      inputs.find((el) => el.type !== "password" && looksLikeOtp(el)) || null;
    const otpBoxes = findOtpBoxes(inputs);

    return { usernameInput, passwordInput, otpInput, otpBoxes };
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg.action !== "fill_credentials") return false;
    const { usernameInput, passwordInput, otpInput, otpBoxes } = findBestFields();
    let filled = 0;
    if (msg.username && usernameInput && setInputValue(usernameInput, msg.username)) {
      filled += 1;
    }
    if (msg.password && passwordInput && setInputValue(passwordInput, msg.password)) {
      filled += 1;
    }
    if (msg.totp) {
      if (otpBoxes.length > 0) {
        filled += fillOtpBoxes(otpBoxes, msg.totp);
      } else if (otpInput && setInputValue(otpInput, msg.totp)) {
        filled += 1;
      }
    }
    sendResponse({ filled: filled > 0, otp_boxes: otpBoxes.length });
    return true;
  });
})();
