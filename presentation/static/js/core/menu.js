/* VAULT - core/menu.js
   The side menu and the top bar. Menu items are ordinary links (/dashboard, /devices, ...); the server renders
   the menu for the signed-in role and highlights the open screen (presentation/templates/base.html, core/pages.py).
   This file only adds: the menu button, the RADIUS / AAA drop-down and the account menu. */

/* ---- the menu button (three lines, top left of the top bar) ----
   desktop: minimise / expand the side menu (icons only when minimised), remembered in this browser;
   phones and tablets: the side menu slides in over the page and closes on outside tap or Esc */
const NAV_DRAWER=matchMedia("(max-width:1024px)");
function closeSide(restoreFocus){
  document.body.classList.remove("nav-open");
  $("#side").inert=NAV_DRAWER.matches;
  const main=$("#main");if(main)main.inert=false;
  if(NAV_DRAWER.matches){$("#menuBtn").setAttribute("aria-expanded","false");if(restoreFocus)$("#menuBtn").focus()}
}
function setMin(on){
  document.body.classList.toggle("side-min",on);
  if(!NAV_DRAWER.matches){const b=$("#menuBtn"),t=on?"Expand menu":"Minimize menu";b.setAttribute("aria-expanded",!on);b.title=t;b.setAttribute("aria-label",t)}
  try{localStorage.setItem("nb_side_min",on?"1":"0")}catch(e){}
}
function paintMenuBtn(){
  const b=$("#menuBtn");
  $("#side").inert=NAV_DRAWER.matches&&!document.body.classList.contains("nav-open");
  if(NAV_DRAWER.matches){b.title="Menu";b.setAttribute("aria-label","Open menu");b.setAttribute("aria-expanded",document.body.classList.contains("nav-open"))}
  else setMin(document.body.classList.contains("side-min"));
}
$("#menuBtn").onclick=()=>{
  if(NAV_DRAWER.matches){
    const o=document.body.classList.toggle("nav-open");
    $("#side").inert=!o;
    $("#menuBtn").setAttribute("aria-expanded",o);
    const main=$("#main");if(main)main.inert=o;
    if(o)$("#side .drawer-close").focus();
  }
  else setMin(!document.body.classList.contains("side-min"));
};
NAV_DRAWER.addEventListener("change",()=>{closeSide(false);paintMenuBtn()});
$("#scrim").onclick=()=>closeSide(true);
$(".drawer-close").onclick=()=>closeSide(true);
const densityBtn=$("#densityBtn");
densityBtn.setAttribute("aria-pressed",String(document.body.classList.contains("compact-tables")));
densityBtn.onclick=()=>{
  const compact=document.body.classList.toggle("compact-tables");
  densityBtn.setAttribute("aria-pressed",String(compact));
  try{localStorage.setItem("vault_compact_"+document.body.dataset.userId,compact?"1":"0")}catch(e){}
};
document.addEventListener("keydown",e=>{
  if(!document.body.classList.contains("nav-open"))return;
  if(e.key==="Escape"){e.preventDefault();closeSide(true);return}
  if(e.key==="Tab"&&NAV_DRAWER.matches){
    const focusable=[...document.querySelectorAll("#side a[href],#side button:not([disabled])")].filter(el=>!el.closest("[hidden]")&&el.getClientRects().length);
    if(!focusable.length)return;
    const first=focusable[0],last=focusable[focusable.length-1];
    if(e.shiftKey&&(!document.activeElement||document.activeElement===first||!$("#side").contains(document.activeElement))){e.preventDefault();last.focus()}
    else if(!e.shiftKey&&(document.activeElement===last||!$("#side").contains(document.activeElement))){e.preventDefault();first.focus()}
  }
});
paintMenuBtn();
/* back to where the menu was scrolled on the last screen (core/transition.js saves it) */
try{const y=+sessionStorage.getItem("vault_nav_y"),n=$(".side nav");if(n&&y>0)n.scrollTop=y}catch(e){}

/* ---- RADIUS / AAA drop-down: opens on click and remembers it; always open while one of its pages is shown ---- */
document.querySelectorAll(".side .dd").forEach(dd=>{
  const t=dd.querySelector(".dd-t"),m=dd.querySelector(".dd-m"),key="nb_dd_"+(dd.dataset.dd||"");
  const set=(open,remember=true)=>{m.hidden=!open;t.setAttribute("aria-expanded",open);if(remember)try{localStorage.setItem(key,open?"1":"0")}catch(e){}};
  t.onclick=()=>set(m.hidden);
  let saved=false;try{saved=localStorage.getItem(key)==="1"}catch(e){}
  set(dd.classList.contains("has-on")||saved,false);
});

/* ---- account menu in the top bar (sound, change password, sign out) ---- */
const userMenu=$("#userMenu");
document.addEventListener("click",e=>{
  if(!userMenu.open)return;
  if(!userMenu.contains(e.target)||e.target.closest("#pwBtn,#outBtn"))userMenu.open=false;   /* the sound switch keeps the menu open */
});

/* ---- keyboard for the two top-bar menus (account, notifications): opening one closes the other, the arrow
   keys / Home / End move between its buttons, Esc closes it and puts focus back on its button, and it closes
   when focus leaves it (Tab) ---- */
const BAR_MENUS=["#userMenu","#notifMenu"].map(s=>$(s)).filter(Boolean);
const menuItems=m=>[...m.querySelectorAll(".umenu-pop button,.notif-pop button")].filter(b=>!b.disabled&&b.getClientRects().length);
BAR_MENUS.forEach(m=>{
  m.addEventListener("toggle",()=>{
    if(!m.open)return;
    BAR_MENUS.forEach(o=>{if(o!==m)o.open=false});
    if(m.matches(":focus-within")){const f=menuItems(m)[0];if(f)f.focus()}   /* opened from the keyboard */
  });
  m.addEventListener("keydown",e=>{
    if(!m.open)return;
    if(e.key==="Escape"){e.preventDefault();e.stopPropagation();m.open=false;m.querySelector("summary").focus();return}
    const items=menuItems(m);if(!items.length)return;
    const i=items.indexOf(document.activeElement);
    const go={ArrowDown:(i+1)%items.length,ArrowUp:(i<=0?items.length:i)-1,Home:0,End:items.length-1}[e.key];
    if(go!=null){e.preventDefault();items[go].focus()}
  });
  m.addEventListener("focusout",e=>{if(m.open&&e.relatedTarget&&!m.contains(e.relatedTarget))m.open=false});
});

/* timers and state shared by several page scripts, declared here because this file loads first */
let dashTimer=0;      /* refresh timer of the dashboard */
let devPageId=null;   /* id of the device shown on its own page (/devices/<id>) */

/* Native disclosure menus in page headers. */
document.addEventListener("click", e=>{
  document.querySelectorAll(".action-menu[open]").forEach(menu=>{
    if(!menu.contains(e.target)||e.target.closest("a,button"))menu.open=false;
  });
});
document.addEventListener("keydown", e=>{
  const menu=document.querySelector(".action-menu[open]");
  if(menu&&e.key==="Escape"){menu.open=false;menu.querySelector("summary").focus()}
});
