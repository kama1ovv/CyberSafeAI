"use strict";

for (const panel of document.querySelectorAll("[data-decision]")) {
  const sliders = [...panel.querySelectorAll('input[type="range"]')];
  const headings = panel.querySelectorAll("[data-weight]");
  const table = panel.querySelector("tbody");
  const actions = [...table.rows].map(row => ({
    row, ratings: [...row.querySelectorAll("[data-rating]")].map(cell => Number(cell.textContent)),
    label: row.querySelector("b").textContent, reason: row.querySelector("span").textContent
  }));
  const dec = n => n.toFixed(2).replace(".", ",");
  function recalculate() {
    const values = sliders.map(el => el.valueAsNumber);
    const total = values.reduce((a,b) => a+b);
    values.forEach((value, i) => {
      const pct = (100*value/total).toLocaleString("ru-RU",{maximumFractionDigits:1}) + "%";
      headings[i].textContent = pct;
      sliders[i].parentElement.querySelector("output").textContent = pct;
      sliders[i].setAttribute("aria-valuetext", pct);
    });
    const ranked = actions.map(item => {
      const sum = item.ratings.reduce((n, rating, i) => n + rating*values[i], 0);
      return {...item, sum, score: sum/total};
    }).sort((a,b) => b.sum-a.sum);
    const best = ranked[0];
    const winners = ranked.filter(a => a.sum === best.sum);
    panel.querySelector("[data-best]").textContent = winners.map(a => a.label).join(" / ");
    panel.querySelector("[data-reason]").textContent = winners.length === 1 ? best.reason : "Несколько действий получили одинаковую оценку.";
    panel.querySelector("[data-top-score]").textContent = dec(best.score);
    panel.querySelector("[data-formula]").textContent =
      "(" + best.ratings.map((r,i) => r + " × " + values[i]).join(" + ") + ") / " + total + " = " + dec(best.score);
    for (const item of ranked) {
      item.row.querySelector("strong").textContent = dec(item.score);
      item.row.querySelector("progress").value = item.score;
      table.append(item.row);
    }
  }
  sliders.forEach(input => input.addEventListener("input", recalculate));
  panel.querySelector("[data-reset]").addEventListener("click", () => {
    sliders.forEach(input => input.value = input.defaultValue);
    recalculate();
  });
  recalculate();
  const ahp = panel.querySelector("[data-ahp]");
  if (ahp) setupHierarchy(ahp, actions);
}

function setupHierarchy(panel, actions) {
  const selects = [...panel.querySelectorAll("select")];
  const sum = a => a.reduce((n,x) => n+x,0);
  const pct = x => (100*x).toFixed(1).replace(".",",")+"%";
  const names = ["Защита", "Подлинность", "Скорость"];
  function calculate() {
    const [a,b,c] = selects.map(el => +el.value > 0 ? +el.value : -1/el.value);
    const matrix = [[1,a,b],[1/a,1,c],[1/b,1/c,1]];
    const means = matrix.map(row => Math.cbrt(row[0]*row[1]*row[2]));
    const weights = means.map(x => x/sum(means));
    const lambda = sum(matrix.map((row,i) => sum(row.map((x,j)=>x*weights[j]))/weights[i]))/3;
    const cr = Math.max(0,(lambda-3)/1.16);
    const table = panel.querySelector("[data-matrix]");
    table.replaceChildren();
    for (const [i,row] of [["Критерий",...names],...matrix.map((r,j)=>[names[j],...r])].entries()) {
      const tr = table.insertRow();
      for (const x of row) tr.insertCell().textContent = typeof x === "number" ? +x.toFixed(3) : x;
    }
    const totals = weights.map((_,i)=>sum(actions.map(item=>item.ratings[i])));
    const ranked = actions.map(item=>({label:item.label, score:sum(weights.map((w,i)=>w*item.ratings[i]/totals[i]))})).sort((x,y)=>y.score-x.score);
    panel.querySelector("[data-consistency]").textContent = "CR = "+pct(cr)+(cr>0.1 ? " · Выше 10%. Пересмотрите сравнения." : " · Сравнения согласованы.");
    panel.querySelector("[data-priorities]").textContent = names.map((name,i)=>name+" "+pct(weights[i])).join(" · ");
    panel.querySelector("[data-ranking]").replaceChildren(...ranked.map(item=>{
      const li=document.createElement("li");
      li.textContent=pct(item.score)+" · "+item.label;
      return li;
    }));
    panel.querySelector("[data-winner]").textContent = cr>0.1 ? "Выбор отложен до согласования критериев." : "Приоритет по Саати — "+ranked.filter(item=>Math.abs(item.score-ranked[0].score)<1e-9).map(item=>item.label).join(" / ");
  }
  selects.forEach(el=>el.addEventListener("change",calculate));
  panel.querySelector("[data-ahp-reset]").onclick = () => {
    for (const sel of selects) sel.value=[...sel.options].find(o=>o.defaultSelected).value;
    calculate();
  };
  calculate();
}
