"use strict";

const visibilityButton = document.querySelector(".password-toggle");
if (visibilityButton) {
  const field = document.getElementById(visibilityButton.getAttribute("aria-controls"));
  function setVisible(visible) {
    field.type = visible ? "text" : "password";
    const description = visible ? "Скрыть пароль" : "Показать пароль";
    visibilityButton.title = description;
    visibilityButton.setAttribute("aria-label", description);
  }
  visibilityButton.hidden = false;
  visibilityButton.addEventListener("pointerdown", event => {
    if (document.activeElement === field) event.preventDefault();
  });
  visibilityButton.addEventListener("click", () => {
    const start = field.selectionStart, end = field.selectionEnd;
    setVisible(field.type === "password");
    field.setSelectionRange(start, end);
  });
  field.form.addEventListener("submit", () => setVisible(false));
  window.addEventListener("pagehide", () => setVisible(false));
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) setVisible(false);
  });
}

// Keep the initials visible if the photo changed while the picker was open.
for (const photo of document.querySelectorAll(".saved-avatar img")) {
  photo.addEventListener("error", () => photo.remove(), {once:true});
  if (photo.complete && !photo.naturalWidth) photo.remove();
}
const selectedProfile = document.querySelector("form > .saved-profile");
if (selectedProfile) {
  const identity = selectedProfile.closest("form").elements.identity;
  identity.addEventListener("input", () => {
    selectedProfile.hidden = identity.value.trim() !== identity.defaultValue;
  });
}

for (const group of document.querySelectorAll("[data-password-check]")) {
  const password = group.querySelector('[name="password"]');
  const confirmation = group.querySelector('[name="confirm_password"]');
  const meter = group.querySelector("[data-strength]");
  const level = group.querySelector("[data-strength-label]");
  const match = group.querySelector("[data-match]");
  const refresh = () => {
    const value = password.value;
    const length = [...value].length;
    const rules = {
      length: length >= 12 && length <= 128 && !/[\p{C}\p{Z}]/u.test(value.replaceAll(" ", "")),
      letters: /\p{Lu}/u.test(value) && /\p{Ll}/u.test(value),
      digit: /\p{Nd}/u.test(value),
      symbol: /[\p{P}\p{S}]/u.test(value),
      common: !!value && !/password|qwerty|123456|abcdef|пароль|йцукен/i.test(value)
    };
    let points = 0;
    for (const [name, passed] of Object.entries(rules)) {
      group.querySelector(`[data-rule="${name}"]`).classList.toggle("met", passed);
      if (passed) points += 1;
    }
    meter.value = points;
    const text = value ? `${points} из 5` : "";
    if (level.textContent !== text) level.textContent = text;
    const matches = confirmation.value === value;
    match.textContent = confirmation.value ? (matches ? "Пароли совпадают" : "Пароли пока не совпадают") : "";
    match.classList.toggle("met", !!confirmation.value && matches);
    confirmation.setCustomValidity(confirmation.value && !matches ? "Пароли не совпадают." : "");
  };
  password.addEventListener("input", refresh);
  confirmation.addEventListener("input", refresh);
  refresh();
}
