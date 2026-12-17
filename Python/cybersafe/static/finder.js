"use strict";

(() => {
  const dialog = document.querySelector("#finder");
  if (!dialog) return;
  const trigger = document.querySelector(".find-open");
  const input = dialog.querySelector("input");
  const count = dialog.querySelector("[data-find-count]");
  const list = dialog.querySelector("[role=listbox]");
  const normalize = text => text.toLowerCase().replace(/ё/g,"е").trim();
  const items = [...list.querySelectorAll("a")].map((link, i) => {
    link.id = "destination-" + i;
    const title = normalize(link.firstElementChild.textContent);
    return {link, title, text: title+" "+normalize(link.lastElementChild.textContent+" "+link.dataset.terms)};
  });
  const empty = dialog.querySelector("[data-find-empty]");
  let chosen = null;
  let shown = [];
  let previousQuery = null;

  function select(item, scroll = true) {
    if (chosen && chosen !== item) chosen.link.setAttribute("aria-selected", "false");
    chosen = item;
    if (!chosen) {
      input.removeAttribute("aria-activedescendant");
      return;
    }
    const {link} = chosen;
    if (link.getAttribute("aria-selected") !== "true") {
      link.setAttribute("aria-selected", "true");
      input.setAttribute("aria-activedescendant", link.id);
    }
    // Only the results scroll. The page and the search field stay in place.
    if (scroll) {
      const row = link.getBoundingClientRect(), view = list.getBoundingClientRect();
      if (row.top < view.top) list.scrollTop += row.top - view.top - 1;
      else if (row.bottom > view.bottom) list.scrollTop += row.bottom - view.bottom + 1;
    }
  }

  function filter() {
    const query = normalize(input.value);
    if (query === previousQuery) return;
    previousQuery = query;
    const words = query.split(/\s+/);
    const groups = [[], [], []];
    // Retain DOM nodes, focus and listeners when the number of matches changes.
    for (const item of items) {
      const visible = words.every(word => item.text.includes(word));
      if (item.link.hidden === visible) item.link.hidden = !visible;
      if (!visible) continue;
      const rank = item.title.startsWith(query) ? 0 : item.title.includes(query) ? 1 : 2;
      if (item.rank !== rank) {
        item.rank = rank;
        item.link.dataset.rank = rank;
      }
      groups[rank].push(item);
    }
    shown = groups.flat();
    list.scrollTop = 0;
    empty.hidden = Boolean(shown.length);
    count.textContent = "Найдено · " + shown.length;
    select(shown[0], false);
  }

  function open() {
    if (document.querySelector("dialog[open]")) return;
    input.value = "";
    previousQuery = null;
    filter();
    dialog.showModal();
    list.scrollTop = 0;
    input.focus({preventScroll:true});
  }
  trigger.addEventListener("click",open);
  dialog.querySelector("[data-find-close]").onclick = () => dialog.close();
  dialog.addEventListener("click", e => {
    if (e.target === dialog) dialog.close();
  });
  dialog.addEventListener("close", () => { if (!dialog.open) input.value = ""; });
  input.addEventListener("input",filter);
  list.addEventListener("pointermove", e => {
    if (e.pointerType !== "mouse" || !(e.movementX || e.movementY)) return;
    const target = e.target.closest("a");
    if (target && target !== chosen?.link) select(shown.find(item => item.link === target), false);
  });
  document.addEventListener("keydown", e => {
    if (e.isComposing) return;
    if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.code === "KeyK" || e.key.toLowerCase() === "k")) {
      e.preventDefault();
      if (!e.repeat) dialog.open ? dialog.close() : open();
    } else if (dialog.open && e.key === "Escape") {
      e.preventDefault();
      dialog.close();
    } else if (dialog.open && e.target === input) {
      if (e.key === "Enter") {
        e.preventDefault();
        chosen?.link.click();
      } else if (["ArrowUp","ArrowDown"].includes(e.key)) {
        e.preventDefault();
        if (!shown.length) return;
        const next = shown.indexOf(chosen) + (e.key === "ArrowDown" ? 1 : -1);
        select(shown[(next + shown.length) % shown.length]);
      }
    }
  });
})();