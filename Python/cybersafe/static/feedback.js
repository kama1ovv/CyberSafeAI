"use strict";

(() => {
  const root = document.documentElement;
  const slider = document.querySelector("#sound-volume");
  const label = document.querySelector("#volume-label");
  const status = document.querySelector("[data-audio-status]");
  let volume = Number(root.dataset.sound || 0);
  let context, master, last = -Infinity;

  // Start offset, frequency, decay and relative amplitude of each soft sine tone.
  const notes = {
    success: [[0, 523.25, .17, .74], [.09, 783.99, .24, .66]],
    warning: [[0, 440, .19, .82], [.13, 329.63, .27, .86]],
    reply: [[0, 659.25, .13, .67], [.062, 880, .20, .64]],
    step: [[0, 587.33, .09, .50]]
  };

  function updateVolume() {
    volume = slider.valueAsNumber;
    label.textContent = volume ? volume + "%" : "Выключено";
    status.textContent = volume ? "Нажмите на название сигнала, чтобы послушать." : "Звуки отключены.";
    if (master) master.gain.setTargetAtTime(volume * .0018, context.currentTime, .01);
  }
  if (slider) {
    slider.addEventListener("input", updateVolume);
    updateVolume();
  }

  async function play(name, preview = false) {
    if (!volume || document.hidden || !notes[name] || performance.now() - last < 95) return;
    last = performance.now();
    try {
      if (!context) {
        context = new AudioContext();
        master = context.createGain();
        master.gain.value = volume * .0018;
        master.connect(context.destination);
      }
      if (context.state !== "running") {
        if (!navigator.userActivation.isActive && context.state === "suspended") return;
        await context.resume();
      }
      const now = context.currentTime + .008;
      for (const [offset, frequency, duration, amplitude] of notes[name]) {
        const osc = context.createOscillator();
        const envelope = context.createGain();
        const t = now + offset;
        osc.frequency.value = frequency;
        envelope.gain.setValueAtTime(0, t);
        envelope.gain.linearRampToValueAtTime(amplitude, t + .009);
        envelope.gain.exponentialRampToValueAtTime(.0001, t + duration);
        osc.connect(envelope).connect(master);
        osc.onended = () => { osc.disconnect(); envelope.disconnect(); };
        osc.start(t);
        osc.stop(t + duration + .01);
      }
      if (preview) status.textContent = "Предпрослушивание · " + volume + "%";
    } catch {
      if (preview) status.textContent = "Звук недоступен на этом устройстве.";
    }
  }

  document.querySelector("[name=reduce_motion]")?.addEventListener("change", event => {
    if (event.target.checked) root.dataset.motion = "reduce";
    else delete root.dataset.motion;
  });
  document.addEventListener("click", event => {
    const listen = event.target.closest("[data-listen]");
    if (listen) play(listen.dataset.listen, true);
    else if (event.target.closest("[data-prev], [data-next], [data-back], [data-go], [data-replay]")) play("step");
  });
  document.addEventListener("cybersafe:cue", event => play(event.detail));
  document.addEventListener("invalid", () => play("warning"), true);
  window.addEventListener("pagehide", () => {
    if (context) context.close().catch(() => {});
    context = master = null;
  });

  // Full-page bot replies use a redirect. Keep only the submission time across pages.
  try {
    const replyKey = "cybersafe.chatStart";
    const sent = Number(sessionStorage.getItem(replyKey));
    sessionStorage.removeItem(replyKey);
    const thread = document.querySelector("main [data-log]:not([data-since])");
    if (thread && Date.now() - sent < 90000 && thread.lastElementChild?.matches("[data-message]:not(.mine)")) {
      thread.lastElementChild.classList.add("new-reply");
      play("reply");
    }
    thread?.parentElement.querySelector("[data-chat-form]")?.addEventListener("submit", () => {
      try { sessionStorage.setItem(replyKey, String(Date.now())); } catch { /* optional */ }
    });
  } catch { /* Storage may be disabled by the browser. */ }

  // Announce fresh scans and quizzes once. Reloading a saved result stays silent.
  const outcome = document.querySelector("[data-result-level]");
  const key = "cybersafe.scanStart";
  let fresh = false;
  try {
    const started = sessionStorage.getItem(key);
    sessionStorage.removeItem(key);
    fresh = started && Date.now() - Number(started) < 120000;
  } catch { /* Storage may be disabled by the browser. */ }
  document.querySelector("[data-scanner], [data-compare], [data-quiz]")?.addEventListener("submit", () => {
    try { sessionStorage.setItem(key, String(Date.now())); } catch { /* optional */ }
  });
  if (document.querySelector("main > .flash.error, [data-compare] [role=alert]")) play("warning");
  else if (outcome && fresh) play(outcome.dataset.resultLevel === "low" ? "success" : "warning");
  else if (document.querySelector("main > .flash.success") || (fresh && document.querySelector("#quiz-result"))) play("success");
})();