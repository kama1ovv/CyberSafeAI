"use strict";

const menu = document.querySelector(".nav-toggle");
menu?.addEventListener("click", () => {
  const expanded = document.querySelector(".sidebar").classList.toggle("expanded");
  menu.setAttribute("aria-expanded", String(expanded));
});

for (const field of document.querySelectorAll("[data-role-password]")) {
  const picker = field.closest("form").querySelector("select");
  const initial = Array.from(picker.options).find(option => option.defaultSelected)?.value || picker.value;
  function updateRole() {
    const needsPassword = picker.value !== initial && [picker.value,initial].includes("superadmin");
    field.hidden = !needsPassword;
    const input = field.querySelector("input");
    input.required = needsPassword;
    input.disabled = !needsPassword;
    if (!needsPassword) input.value = "";
  }
  picker.addEventListener("change", updateRole);
  updateRole();
}

document.querySelectorAll("[data-cooldown]").forEach(setupResend);
function setupResend(button) {
  const form = button.form;
  const deadline = Date.now() + Number(button.dataset.cooldown) * 1000;
  const initial = button.textContent;
  let timer;
  function tick() {
    const seconds = Math.ceil((deadline - Date.now()) / 1000);
    button.disabled = seconds > 0;
    button.textContent = seconds > 0 ? "Отправить повторно через " +
      Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0") :
      (button.dataset.cooldown === "0" ? initial : "Отправить повторно");
    if (seconds > 0) timer = setTimeout(tick, 500);
  }
  tick();
  form.addEventListener("submit", async event => {
    if (form.hasAttribute("aria-busy")) return event.preventDefault();
    button.textContent = "Отправляем код…";
    form.setAttribute("aria-busy", "true");
    // Resend without discarding the registration fields or putting them in storage.
    if (form.matches("[data-send]") && form.elements.email.type === "hidden") {
      event.preventDefault();
      button.disabled = true;
      try {
        const response = await fetch(form.getAttribute("action") || location.href, {method: "POST", body: new FormData(form)});
        const page = new DOMParser().parseFromString(await response.text(), "text/html");
        const result = page.querySelector("[data-send] [data-cooldown]");
        if (!result || !response.ok) throw Error();
        form.replaceWith(page.querySelector("[data-send]"));
        const next = document.querySelector("[data-send]");
        const info = page.querySelector(".flash");
        document.querySelectorAll(".flash").forEach(el => el.remove());
        if (info) next.before(info);
        setupResend(next.querySelector("button"));
      } catch {
        form.removeAttribute("aria-busy");
        button.textContent = "Не удалось отправить. Повторить";
        button.disabled = false;
      }
    }
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted) {
      clearTimeout(timer);
      form.removeAttribute("aria-busy");
      tick();
    }
  });
}

function closeMenus(except) {
  for (const pop of document.querySelectorAll(".popover[open]")) {
    if (pop !== except) pop.open = false;
  }
}
document.addEventListener("click", e => closeMenus(e.target.closest(".popover")));
document.addEventListener("keydown", e => { if (e.key === "Escape") closeMenus(); });

const scanner = document.querySelector("[data-scanner]");
scanner?.addEventListener("submit", e => {
  if (scanner.hasAttribute("aria-busy")) return e.preventDefault();
  scanner.setAttribute("aria-busy","true");
  document.querySelector("[data-scan-state]").textContent = "Идёт анализ…";
  scanner.querySelector("button").textContent = "Проверяем…";
});

for (const probe of document.querySelectorAll("[data-probe], [data-ai-advice]")) {
  probe.addEventListener("submit", event => {
    if (probe.hasAttribute("aria-busy")) return event.preventDefault();
    probe.setAttribute("aria-busy", "true");
    probe.querySelector("button").textContent = probe.hasAttribute("data-ai-advice") ? "Получаем объяснение…" : "Проверяем…";
  });
}

// Compare message IDs so refreshing the same conversation or changing its status stays quiet.
function announceReply(previous, fresh) {
  const last = fresh?.lastElementChild;
  if (last?.matches("[data-message]:not(.mine)") &&
      last.dataset.message !== previous?.lastElementChild?.dataset.message) {
    last.classList.add("new-reply");
    document.dispatchEvent(new CustomEvent("cybersafe:cue", {detail:"reply"}));
  }
}

const log = document.querySelector("[data-log]");
if (log) {
  log.scrollTop = log.scrollHeight;
  const form = document.querySelector("[data-chat-form]");
  if (form) {
    const input = form.querySelector("textarea");
    const status = form.querySelector("[data-chat-status]");
    for (const choice of form.querySelectorAll("[data-phrase]")) {
      choice.addEventListener("click", () => {
        input.setRangeText(choice.dataset.phrase, input.selectionStart, input.selectionEnd, "end");
        input.focus();
      });
    }
    form.addEventListener("submit", e => {
      if (form.hasAttribute("aria-busy")) return e.preventDefault();
      form.setAttribute("aria-busy","true");
      status.textContent = log.dataset.since ? "Отправляем…" : "Помощник готовит ответ…";
    });
    async function poll() {
      if (!document.hidden && !form.hasAttribute("aria-busy")) {
        try {
          const url = new URL(location.href);
          url.searchParams.set("since",log.dataset.since);
          const response = await fetch(url);
          if (response.redirected || !response.ok) return location.reload();
          const update = await response.json();
          if (form.hasAttribute("aria-busy")) return;
          if (status.textContent === "Восстанавливаем связь…") status.textContent = "Соединение восстановлено.";
          if (update.changed) {
            const full = await fetch(location.href);
            if (full.redirected || !full.ok) return location.reload();
            const page = new DOMParser().parseFromString(await full.text(),"text/html");
            const fresh = page.querySelector("[data-log]");
            if (!fresh || page.querySelector("[data-chat-user]")?.dataset.chatUser !==
                log.closest("[data-chat-user]").dataset.chatUser) return location.reload();
            if (form.hasAttribute("aria-busy")) return;
            const nearEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 80;
            announceReply(log, fresh);
            log.replaceChildren(...fresh.childNodes);
            if (nearEnd) log.scrollTop = log.scrollHeight;
            document.querySelector("[data-ticket-status]").textContent =
              page.querySelector("[data-ticket-status]").textContent;
            if (!fresh.dataset.since) {
              delete log.dataset.since;
              form.querySelectorAll("button").forEach(button => button.disabled = true);
              input.readOnly = true;
              status.textContent = "Обращение закрыто. Вы можете скопировать черновик.";
              const button = document.querySelector("button[name=action][value=close]");
              if (button) {
                button.value = "reopen";
                button.textContent = "Открыть повторно";
              }
              return;
            }
            log.dataset.since = fresh.dataset.since;
          }
        } catch { status.textContent = "Восстанавливаем связь…"; }
      }
      setTimeout(poll, 5000);
    }
    if (log.dataset.since) setTimeout(poll, 5000);
  }
}

document.querySelector("[data-send-report]")?.addEventListener("submit", event => {
  const form = event.currentTarget;
  if (form.hasAttribute("aria-busy")) return event.preventDefault();
  form.setAttribute("aria-busy", "true");
  form.querySelector("button").textContent = "Отправляем…";
});
