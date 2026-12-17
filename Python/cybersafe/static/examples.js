"use strict";

(() => {
  const panel = document.querySelector("[data-examples]");
  const group = panel.querySelector("[data-group]");
  const outcome = panel.querySelector("[data-outcome]");
  const cases = [...panel.querySelectorAll("[data-case]")];
  const earlier = panel.querySelector("[data-earlier]");
  const later = panel.querySelector("[data-later]");
  const pageSize = 10;
  let page = 0;

  function display(next, focus = false) {
    const rows = cases.filter(row => {
      const result = row.dataset.result;
      return (!group.value || row.dataset.case === group.value) &&
        (outcome.value === "all" || outcome.value === result ||
         (outcome.value === "errors" && result !== "correct"));
    });
    const pages = Math.ceil(rows.length / pageSize);
    page = Math.max(0, Math.min(pages - 1, next));
    const visible = new Set(rows.slice(page * pageSize, (page + 1) * pageSize));
    for (const row of cases) row.hidden = !visible.has(row);
    panel.querySelector("[data-found]").textContent = "Найдено · " + rows.length;
    panel.querySelector("[data-no-matches]").hidden = rows.length !== 0;
    panel.querySelector("[data-page-controls]").hidden = pages < 2;
    panel.querySelector("[data-position]").textContent = "Страница " + (page + 1) + " из " + pages;
    earlier.disabled = page === 0;
    later.disabled = page + 1 >= pages;
    if (focus) {
      group.focus({preventScroll:true});
      panel.scrollIntoView({block:"start"});
    }
  }
  group.addEventListener("change", () => display(0));
  outcome.addEventListener("change", () => display(0));
  earlier.onclick = () => display(page - 1, true);
  later.onclick = () => display(page + 1, true);
  display(0);
})();
