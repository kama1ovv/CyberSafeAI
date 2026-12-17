"use strict";

const quiz = document.querySelector("[data-quiz]");
if (quiz) {
  let index=0;
  const steps=[...quiz.querySelectorAll("fieldset")];
  const prev=quiz.querySelector("[data-prev]"), next=quiz.querySelector("[data-next]");
  const finish=quiz.querySelector("button[type=submit]");
  function show(i) {
    index=i;
    steps.forEach((step,j)=>step.hidden=j!==i);
    quiz.querySelector("output").textContent="Вопрос "+(i+1)+" из "+steps.length;
    quiz.querySelector("progress").value=quiz.querySelectorAll("input:checked").length;
    prev.hidden=i===0;
    finish.hidden=i!==steps.length-1;
    next.hidden=!finish.hidden;
    next.disabled=!steps[i].querySelector("input:checked");
  }
  prev.onclick=()=>show(index-1);
  next.onclick=()=>show(index+1);
  quiz.onchange=()=>show(index);
  quiz.addEventListener("submit",event=>{if(finish.hidden) event.preventDefault();});
  show(0);
}
