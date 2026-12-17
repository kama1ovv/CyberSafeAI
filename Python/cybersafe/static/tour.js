"use strict";
(() => {
  const get = selector => document.querySelector(selector);
  const intro = get("dialog.tour");
  const launch = get("[data-guide-url]");
  const cue = detail => document.dispatchEvent(new CustomEvent("cybersafe:cue", {detail}));
  const focusStep = section => {
    section.hidden = false;
    section.querySelector("h2").focus({preventScroll:true});
    const reduced = document.documentElement.dataset.motion === "reduce" ||
      matchMedia("(prefers-reduced-motion: reduce)").matches;
    section.scrollIntoView({block:"start", behavior:reduced ? "instant" : "smooth"});
  };
  const highlight = element => {
    get(".guide-target")?.classList.remove("guide-target");
    element?.classList.add("guide-target");
  };

  // Move through the real application without leaving a trail of exercise pages in Back.
  function advance(link, url = link.href) {
    link.addEventListener("click", event => {
      event.preventDefault();
      cue("step");
      location.replace(url);
    });
  }
  function activateLaunch() {
    for (const link of [launch, get("[data-scan-route]")]) {
      if (!link) continue;
      link.href = launch.dataset.guideUrl;
      advance(link);
    }
    highlight(launch);
  }
  if (intro) {
    const url = new URL(location.href);
    if (url.searchParams.get("tour") === "start") {
      url.searchParams.delete("tour");
      history.replaceState(history.state, "", url);
    }
    intro.querySelector("[data-skip]").onclick = () => intro.close();
    if (launch) {
      get("[data-begin]").onclick = event => {
        event.preventDefault();
        intro.close();
        cue("step");
        focusStep(get("[data-guide='1']"));
        activateLaunch();
      };
    } else {
      advance(get("[data-begin]"));
    }
    intro.showModal();
  } else if (launch) {
    activateLaunch();
  } else {
    highlight(get("[data-tour-target]"));
  }

  document.querySelectorAll("[data-guide] [data-skip], [data-guide-back], [data-end], [data-continue]").forEach(link => advance(link));
  document.addEventListener("keydown", event => {
    if (event.key !== "Escape" || event.defaultPrevented || get("dialog[open]")) return;
    const exit = get("[data-guide]:not([hidden]) [data-skip], [data-complete]:not([hidden]) [data-end]");
    if (exit) exit.click();
  });
  document.querySelectorAll("[data-other-kind]").forEach(tab => {
    tab.addEventListener("click", event => {
      event.preventDefault();
      get("[data-kind-hint]").hidden = false;
      cue("reply");
    });
  });
  const email = get("a[data-tour-target]:not([data-continue])");
  if (email && !launch) advance(email);

  const prediction = get(".tour-prediction");
  if (prediction) {
    const form = prediction.form;
    const submit = form.querySelector("button[type=submit]");
    const update = () => {
      submit.disabled = !prediction.querySelector(":checked");
      highlight(submit.disabled ? prediction : submit);
    };
    prediction.addEventListener("change", () => {
      update();
      cue("step");
      submit.scrollIntoView({block:"nearest"});
    });
    update();
  }

  const restore = get("[data-restore]");
  if (restore) restore.onclick = () => {
    get(".archive-entry").hidden = true;
    get("header h1 .badge").textContent = "0";
    get("[data-guide='7'] > p").hidden = true;
    get("[data-restored]").hidden = false;
    highlight(get("[data-restored] a"));
    focusStep(get("[data-guide='7']"));
    cue("success");
  };

  const plan = get("[data-trial-plan]");
  if (plan) {
    const boxes = [...plan.querySelectorAll("input")];
    const next = get("[data-open-chat]");
    plan.onchange = () => {
      const count = boxes.filter(box => box.checked).length;
      const points = Math.round(70 * count / boxes.length);
      get("[data-plan-count]").textContent = count;
      get("[data-plan-points]").textContent = points;
      get(".study-score strong").textContent = points + " из 100";
      get(".study-score progress").value = points;
      next.hidden = !count;
      highlight(count ? next : plan.querySelector("label"));
      if (count === 1) focusStep(get("[data-guide='9']"));
      cue("step");
    };
  }

  const chat = get("[data-practice-chat]");
  if (chat) {
    const send = chat.querySelector("[data-trial-send]");
    const field = chat.querySelector("textarea");
    let answer;
    chat.querySelectorAll("[data-practice-answer]").forEach(option => {
      option.onclick = () => {
        answer = option.dataset.practiceAnswer;
        field.value = option.textContent;
        send.disabled = false;
        highlight(send);
        send.scrollIntoView({block:"nearest"});
        cue("step");
      };
    });
    send.onclick = () => {
      const replies = chat.querySelectorAll(".bubble[hidden]");
      replies.forEach((bubble, i) => {
        bubble.querySelector("p").textContent = i ? answer : field.value;
        bubble.hidden = false;
        bubble.classList.add("new-reply");
      });
      chat.querySelector(".composer").hidden = true;
      get("[data-guide='10']").hidden = true;
      const log = chat.querySelector(".conversation");
      log.scrollTop = log.scrollHeight;
      const done = get("[data-complete]");
      done.hidden = false;
      done.querySelector("h2").focus({preventScroll:true});
      done.scrollIntoView({block:"nearest"});
      highlight(get("[data-end]"));
      cue("success");
    };
  }

  const reveal = get("[data-recommend]");
  if (!reveal) return;
  const challenge = get("[data-guide='5']");
  reveal.onclick = () => {
    get("[data-guide='4']").hidden = true;
    focusStep(challenge);
    highlight(get(".decision-panel .choice-banner"));
    cue("step");
  };
  get("[data-show-verdict]").onclick = () => {
    challenge.hidden = true;
    challenge.querySelector("[data-response]").textContent = "";
    focusStep(get("[data-guide='4']"));
    highlight(get(".scan-outcome"));
    cue("step");
  };
  const tips = {
    link: "Ссылка может вести на копию сайта. Как проверить доставку, не открывая её?",
    code: "Код может подтвердить чужой вход в аккаунт. Выберите способ, при котором сообщать код не нужно."
  };
  challenge.querySelectorAll("[data-answer]").forEach(button => {
    button.onclick = () => {
      const answer = button.dataset.answer;
      if (answer !== "app") {
        challenge.querySelector("[data-response]").textContent = tips[answer];
        cue("reply");
        return;
      }
      challenge.hidden = true;
      focusStep(get("[data-complete]"));
      highlight(get("[data-continue]"));
      cue("success");
    };
  });
})();
