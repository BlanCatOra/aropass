(() => {
  if (window.__aropassInjected) return;
  window.__aropassInjected = true;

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
    const style = window.getComputedStyle(el);
    return style.display !== "none" && style.visibility !== "hidden" && el.offsetParent !== null;
  }

  function findBestFields() {
    const inputs = Array.from(document.querySelectorAll("input")).filter(
      (el) => !el.disabled && !el.readOnly && isVisible(el)
    );
    const passwordInput = inputs.find((el) => el.type === "password") || null;

    let usernameInput = null;
    const userTypes = new Set(["email", "text", "tel"]);
    for (const el of inputs) {
      if (passwordInput && el === passwordInput) break;
      if (userTypes.has((el.type || "text").toLowerCase())) {
        usernameInput = el;
      }
    }

    const otpInput =
      inputs.find((el) => {
        const ac = (el.autocomplete || "").toLowerCase();
        const name = `${el.name || ""} ${el.id || ""}`.toLowerCase();
        return ac === "one-time-code" || /\b(otp|totp|2fa|token|code)\b/.test(name);
      }) || null;

    return { usernameInput, passwordInput, otpInput };
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg.action !== "fill_credentials") return false;
    const { usernameInput, passwordInput, otpInput } = findBestFields();
    if (msg.username && usernameInput) {
      setInputValue(usernameInput, msg.username);
    }
    if (msg.password && passwordInput) {
      setInputValue(passwordInput, msg.password);
    }
    if (msg.totp && otpInput) {
      setInputValue(otpInput, msg.totp);
    }
    sendResponse({ filled: Boolean(usernameInput || passwordInput || otpInput) });
    return true;
  });
})();
