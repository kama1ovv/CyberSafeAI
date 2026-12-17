(() => {
  const root = document.documentElement;
  const system = window.matchMedia("(prefers-color-scheme: dark)");

  function apply(theme) {
    const systemTheme = system.matches ? "dark" : "light";
    root.dataset.theme = theme;
    root.dataset.systemTheme = systemTheme;
    console.info("CyberSafeAI:theme:" + (theme === "system" ? systemTheme : theme));
  }

  function remember(theme) {
    console.info("CyberSafeAI:preference:" + theme);
  }

  apply(root.dataset.theme);
  remember(root.dataset.theme);
  system.addEventListener("change", () => apply(root.dataset.theme));

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.querySelector("[data-theme-form]");
    if (!form) return;
    const buttons = form.querySelectorAll("button[name='theme']");
    const status = form.querySelector("[data-theme-status]");
    let confirmed = root.dataset.theme;
    let saving = false;

    function select(theme) {
      apply(theme);
      for (const button of buttons) {
        button.setAttribute("aria-pressed", String(button.value === theme));
      }
    }

    form.addEventListener("submit", async (event) => {
      const choice = event.submitter;
      if (!choice) return;
      event.preventDefault();
      if (saving || choice.value === confirmed) return;
      const values = new FormData(form);
      values.set("theme", choice.value);
      saving = true;
      form.setAttribute("aria-busy", "true");
      status.textContent = "Сохранение темы…";
      status.classList.remove("theme-error");
      select(choice.value);

      try {
        const response = await fetch(form.getAttribute("action") || location.href, {
          method: "POST",
          body: values,
          headers: { Accept: "application/json" },
          redirect: "error",
        });
        if (!response.ok || (await response.json()).theme !== choice.value) {
          throw new Error("Theme not saved");
        }
        confirmed = choice.value;
        remember(confirmed);
        status.textContent = "Тема сохранена.";
        document.dispatchEvent(new CustomEvent("cybersafe:cue", {detail:"success"}));
      } catch {
        select(confirmed);
        status.classList.add("theme-error");
        document.dispatchEvent(new CustomEvent("cybersafe:cue", {detail:"warning"}));
        status.textContent = "Не удалось сохранить тему. Повторите попытку.";
      } finally {
        saving = false;
        form.removeAttribute("aria-busy");
      }
    });
  });
})();
