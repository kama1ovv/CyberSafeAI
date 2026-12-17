"use strict";
const copy = document.querySelector("[data-copy-invite]");
if (copy) copy.onclick = async () => {
  const input = document.getElementById("invitation");
  const status = document.querySelector("[data-copy-note]");
  input.select();
  try {
    await navigator.clipboard.writeText(input.value);
    status.textContent = "Приглашение скопировано";
  } catch {
    status.textContent = "Нажмите Ctrl + C, чтобы скопировать выделенный текст";
  }
};
if (document.querySelector("[data-share-wait]")) {
  const timer = setTimeout(() => location.reload(), 3500);
  document.addEventListener("submit", () => clearTimeout(timer));
}
