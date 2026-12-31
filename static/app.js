document.addEventListener("click", async (event) => {
  const toggle = event.target.closest("[data-toggle-password]");
  if (toggle) {
    const input = document.getElementById(toggle.getAttribute("aria-controls"));
    const showing = input.type === "password";
    input.type = showing ? "text" : "password";
    toggle.textContent = showing ? "숨김" : "표시";
    toggle.setAttribute("aria-pressed", String(showing));
    return;
  }

  const copy = event.target.closest("[data-copy-password]");
  if (!copy) return;
  const input = document.getElementById(copy.getAttribute("aria-controls"));
  const status = copy.closest(".password-field").querySelector(".copy-status");
  if (!input.value) {
    status.textContent = "복사할 비밀번호가 없습니다.";
    return;
  }
  try {
    await navigator.clipboard.writeText(input.value);
    status.textContent = "클립보드에 복사했습니다.";
  } catch (_error) {
    status.textContent = "클립보드 접근이 차단되었습니다. localhost 또는 HTTPS에서 이용해 주세요.";
  }
});

const entryForm = document.querySelector("[data-entry-form]");
if (entryForm) {
  const lockToggle = entryForm.querySelector("[data-readonly-toggle]");
  const lockableFields = entryForm.querySelectorAll("[data-lockable]");
  const confirmPanel = entryForm.querySelector("[data-master-confirm]");
  const passwordInput = entryForm.querySelector("[data-password-input]");
  const wasLocked = entryForm.dataset.initialLocked === "true";

  const syncLockState = () => {
    for (const field of lockableFields) field.readOnly = lockToggle.checked;
    const passwordChanged = passwordInput.value !== passwordInput.defaultValue;
    confirmPanel.hidden = !(lockToggle.checked || wasLocked || passwordChanged);
  };
  lockToggle.addEventListener("change", syncLockState);
  passwordInput.addEventListener("input", syncLockState);
}

if (document.body.dataset.authenticated === "true") {
  const idleLimit = 10 * 60 * 1000;
  let idleTimer;
  let lastHeartbeat = Date.now();
  const resetIdleTimer = () => {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      const token = document.querySelector('meta[name="csrf-token"]').content;
      const form = document.createElement("form");
      form.method = "post";
      form.action = "/logout";
      const input = document.createElement("input");
      input.type = "hidden";
      input.name = "csrf_token";
      input.value = token;
      form.append(input);
      document.body.append(form);
      form.submit();
    }, idleLimit);

    if (Date.now() - lastHeartbeat > 60 * 1000) {
      lastHeartbeat = Date.now();
      const token = document.querySelector('meta[name="csrf-token"]').content;
      fetch("/activity", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ csrf_token: token }),
        credentials: "same-origin",
      });
    }
  };
  for (const name of ["pointerdown", "keydown", "touchstart", "wheel"]) {
    document.addEventListener(name, resetIdleTimer, { passive: true });
  }
  resetIdleTimer();
}
