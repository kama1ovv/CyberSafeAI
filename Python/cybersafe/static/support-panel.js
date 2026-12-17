"use strict";

(() => {
  const panel = document.getElementById("quick-support");
  const openButton = document.querySelector(".support-fab");
  const expand = panel.querySelector("[data-expand-chat]");
  const body = panel.querySelector("[data-panel-body]");
  const error = panel.querySelector(".panel-error");
  let endpoint = openButton.href;
  let timer;
  let busy = false;

  const field = () => body.querySelector("textarea");
  const log = () => body.querySelector("[data-log]");

  function schedule() {
    clearTimeout(timer);
    if (panel.open && log()?.dataset.since) timer = setTimeout(poll, 5000);
  }

  async function poll() {
    if (!panel.open || busy) return;
    try {
      if (!document.hidden) {
        const url = new URL(endpoint);
        url.searchParams.set("since", log().dataset.since);
        const response = await fetch(url);
        if (response.redirected || !response.ok) throw Error();
        const update = await response.json();
        if (panel.open && !busy && update.changed) return load(null, true);
        if (!busy) error.hidden = true;
      }
    } catch {
      if (!busy) showError("Восстанавливаем связь…");
    }
    schedule();
  }

  function showError(message) {
    error.querySelector("span").textContent = message;
    error.hidden = false;
  }

  async function load(data = null, polling = false) {
    if (busy) return;
    busy = true;
    clearTimeout(timer);
    error.hidden = true;
    if (!log()) body.textContent = "Открываем чат…";
    const oldForm = body.querySelector("[data-chat-form]");
    const status = body.querySelector("[data-chat-status]");
    if (data && oldForm) {
      oldForm.setAttribute("aria-busy", "true");
      field().readOnly = true;
      status.textContent = data.get("action") === "handoff" ? "Передаём обращение…" :
        log().dataset.since ? "Отправляем…" : "Помощник готовит ответ…";
      expand.setAttribute("aria-disabled","true");
    }
    try {
      const response = await fetch(data || polling ? endpoint : openButton.href,
        data ? {method: "POST", body: data} : {});
      const page = new DOMParser().parseFromString(await response.text(), "text/html");
      const card = page.querySelector("[data-chat-user]");
      if (card?.dataset.chatUser !== panel.dataset.user) {
        if (response.ok || response.status === 403) body.replaceChildren();
        throw Error();
      }
      if (!response.ok) throw Error();
      endpoint = response.url;
      const freshLog = card.querySelector("[data-log]");
      if (panel.open && (polling || data?.get("action") === "reply")) {
        announceReply(log(), freshLog);
      }
      if (polling && freshLog.dataset.since && log()?.dataset.since) {
        const current = log();
        const atEnd = current.scrollHeight - current.clientHeight - current.scrollTop < 75;
        current.replaceChildren(...freshLog.childNodes);
        current.dataset.since = freshLog.dataset.since;
        body.querySelector(".panel-ticket .badge").textContent = card.querySelector(".panel-ticket .badge").textContent;
        if (atEnd) current.scrollTop = current.scrollHeight;
        return;
      }
      const draft = !data && field()?.value;
      card.querySelector(".panel-ticket")?.removeAttribute("hidden");
      if (!card.querySelector("[data-chat-form]")) {
        const restart = document.createElement("button");
        restart.type = "button";
        restart.textContent = "Начать новый чат";
        restart.addEventListener("click", () => load());
        card.append(restart);
      }
      body.replaceChildren(card);
      if (draft && field()) field().value = draft;
      if (panel.open) {
        freshLog.scrollTop = freshLog.scrollHeight;
        if (!polling) field()?.focus({preventScroll:true});
      }
    } catch {
      if (!log()) body.replaceChildren();
      if (status) status.textContent = "";
      showError(data ? "Не удалось подтвердить отправку. Обновите чат перед повтором." :
        "Чат недоступен. Проверьте соединение и вход в аккаунт.");
    } finally {
      busy = false;
      oldForm?.removeAttribute("aria-busy");
      if (field()) field().readOnly = false;
      expand.removeAttribute("aria-disabled");
      schedule();
    }
  }

  openButton.addEventListener("click", event => {
    event.preventDefault();
    panel.showModal();
    load();
  });
  panel.querySelector("[data-close-chat]").addEventListener("click", () => panel.close());
  panel.addEventListener("click", event => {
    if (event.target === panel && event.clientX < panel.getBoundingClientRect().left) panel.close();
    const choice = event.target.closest("[data-phrase]");
    if (choice && !busy) {
      const input = field();
      input.setRangeText(choice.dataset.phrase, input.selectionStart, input.selectionEnd, "end");
      input.focus();
    }
  });
  panel.addEventListener("close", () => {
    clearTimeout(timer);
    openButton.focus({preventScroll:true});
  });
  expand.addEventListener("click", event => {
    if (busy) return event.preventDefault();
    panel.close();
  });
  error.querySelector("button").addEventListener("click", () => load());
  panel.addEventListener("submit", event => {
    event.preventDefault();
    if (busy || !event.target.checkValidity()) return;
    const data = new FormData(event.target, event.submitter);
    if (data.has("body") && !data.get("body").trim()) {
      showError("Введите текст сообщения.");
      field().focus();
      return;
    }
    load(data);
  });
})();
