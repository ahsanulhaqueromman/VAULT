/* VAULT - core/responsive.js
   Loaded last by presentation/templates/base.html. On phones (presentation/static/css/app.css, max-width 760px) every data table
   is shown as a list of cards, one per row, with the column name in front of each value.
   This file copies each column heading onto its cells (data-l="Time") and marks the table wrapper
   with .stack, so the pages that build tables (logs.js, users.js, radius.js) need no changes.
   The Devices table (.dt) has its own card layout and is left alone. */
(()=>{
  const phone=matchMedia("(max-width:760px)");
  let queued=false;
  function label(){
    queued=false;
    if(!phone.matches)return;
    document.querySelectorAll(".tbl table:not(.dt)").forEach(t=>{
      const heads=[...t.querySelectorAll("thead th")].map(th=>th.textContent.trim());
      t.querySelectorAll("tbody tr").forEach(tr=>{
        [...tr.children].forEach((td,i)=>{if(heads[i]&&!td.hasAttribute("data-l"))td.setAttribute("data-l",heads[i])});
      });
      const wrap=t.closest(".tbl");if(wrap&&!wrap.classList.contains("stack"))wrap.classList.add("stack");
    });
  }
  const main=document.querySelector("main");
  const observer=new MutationObserver(()=>{if(!queued){queued=true;requestAnimationFrame(label)}});
  function syncLayout(){
    observer.disconnect();
    if(!phone.matches)return;
    if(main)observer.observe(main,{childList:true,subtree:true});
    label();
  }
  phone.addEventListener("change",syncLayout);
  syncLayout();
})();
