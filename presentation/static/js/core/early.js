/* Runs before the page is drawn: restore collapsed-sidebar and theme choices (no inline script for strict CSP). */
try{
  if(localStorage.getItem("nb_side_min")==="1")document.body.classList.add("side-min");
  if(localStorage.getItem("vault_compact_"+document.body.dataset.userId)==="1")document.body.classList.add("compact-tables");
  var t=localStorage.getItem("dbms_theme");
  if(t==="light"||t==="dark")document.documentElement.dataset.theme=t;
}catch(e){}
