async function inspectTab() {
  const [tab] = await chrome.tabs.query({active: true, currentWindow: true});
  const url = new URL(tab.url);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error();
  document.querySelector("strong").textContent = url.hostname;
  const flags = [];
  if (url.protocol === "http:") flags.push("Нет HTTPS.");
  if (url.username || url.password) flags.push("В адрес встроены данные входа.");
  if (/^\d+\.\d+\.\d+\.\d+$|^\[/.test(url.hostname)) flags.push("Вместо домена указан IP.");
  if (url.hostname.includes("xn--")) flags.push("Проверьте написание международного домена.");
  if (url.hostname.split(".").length > 5) flags.push("Много поддоменов.");
  return flags.join(" ") || "Явных признаков риска в адресе нет.";
}
inspectTab().catch(() => "Нужна обычная веб-страница.").then(text => {
  document.querySelector("p").textContent = text;
});
