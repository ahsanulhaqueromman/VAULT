/* VAULT - core/notifications.js
   The top-bar notifications bell: shows problems that need attention (failed backups, devices waiting to
   retry, hardware alarms from the devices' syslog, RADIUS device limits not enforced), grouped with a count each. Loaded on every app screen.
   Data: GET /api/notifications (presentation/backups/views.py); its "ringing" part goes to core/alarm.js.
   The bell is in presentation/templates/base.html. */

const NOTIF_IC={
  backup:'<path d="M21 12a9 9 0 1 1-6.2-8.5"/><path d="M21 3v6h-6"/>',
  retry:'<path d="M3 12a9 9 0 0 1 15-6.7L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-15 6.7L3 16"/><path d="M3 21v-5h5"/>',
  shield:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
  offline:'<path d="M12 20h.01"/><path d="M8.5 16.4a5 5 0 0 1 7 0"/><path d="M5 12.9a10 10 0 0 1 14 0"/><path d="m2 2 20 20"/>',
  change:'<path d="M12 5v14M5 12h14"/><path d="M5 20h14"/>',
  lock:'<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  hardware:'<rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 9h6v6H9zM9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/>',
  reboot:'<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/>',
};
const NOTIF_CHEV='<svg class="notif-go" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m9 18 6-6-6-6"/></svg>';

let lastNotifCount=null,lastNotifSig="";
function renderNotifications(items){
  const badge=$("#notifBadge"),list=$("#notifList"),menu=$("#notifMenu");
  const n=items.length;
  if(badge){badge.hidden=!n;badge.textContent=n>9?"9+":String(n)}
  if(menu){
    menu.classList.toggle("has",n>0);
    const label=n?`Notifications, ${n} ${n===1?"problem needs":"problems need"} attention`:"Notifications, all clear";
    menu.querySelector("summary")?.setAttribute("aria-label",label);
    let live=$("#notifLive");
    if(!live){live=document.createElement("span");live.id="notifLive";live.className="sr-only";live.setAttribute("role","status");live.setAttribute("aria-live","polite");live.setAttribute("aria-atomic","true");menu.append(live)}
    if(lastNotifCount!==null&&n!==lastNotifCount)live.textContent=label;
  }
  lastNotifCount=n;
  if(!list)return;
  const sig=JSON.stringify(items);
  if(sig===lastNotifSig&&list.childElementCount>0)return;
  lastNotifSig=sig;
  if(!items.length){
    morph(list,`<div class="notif-empty"><span class="notif-ok"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg></span><b>All clear</b><span>No problems need your attention right now.</span></div>`,true);
    return;
  }
  morph(list,items.map(it=>`<button class="notif-it sev-${esc(it.severity)}" type="button" data-key="${esc((it.page||"")+"|"+(it.title||""))}" data-notif-go="${esc(it.page)}">
    <span class="notif-ic"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${NOTIF_IC[it.icon]||NOTIF_IC.backup}</svg></span>
    <span class="notif-tx"><b>${esc(it.title)}</b>${it.detail?`<small>${esc(it.detail)}</small>`:""}</span>${NOTIF_CHEV}</button>`).join(""),true);
}

const OFFLINE_SEQ_KEY="vault.offline.seq";
let lastOfflineSeq=null;
try{const v=sessionStorage.getItem(OFFLINE_SEQ_KEY);if(v!==null&&v!==""){const n=Number(v);if(Number.isFinite(n))lastOfflineSeq=n}}catch(e){}
const fmtDown=s=>{s=Math.max(0,Math.round(s));if(s<60)return s+" s";const m=Math.round(s/60);if(m<60)return m+" min";const h=Math.floor(m/60),r=m%60;return r?`${h} h ${r} min`:`${h} h`};
const evLabel=ev=>ev.name&&ev.ip&&ev.name!==ev.ip?`${ev.name} (${ev.ip})`:(ev.name||ev.ip||`Device #${ev.id}`);
function handleOfflineEvents(offline){
  if(!offline||typeof offline.seq!=="number")return;
  const seq=offline.seq;
  if(lastOfflineSeq===null||seq<lastOfflineSeq){
    lastOfflineSeq=seq;
    try{sessionStorage.setItem(OFFLINE_SEQ_KEY,String(seq))}catch(e){}
    return;
  }
  if(seq===lastOfflineSeq)return;
  const prev=lastOfflineSeq;
  lastOfflineSeq=seq;
  try{sessionStorage.setItem(OFFLINE_SEQ_KEY,String(seq))}catch(e){}
  const fresh=(offline.events||[]).filter(ev=>ev.seq>prev);
  const down=fresh.filter(ev=>ev.kind==="down"),up=fresh.filter(ev=>ev.kind==="up");
  if(down.length){
    const names=down.slice(0,3).map(evLabel).join(", ")+(down.length>3?` +${down.length-3} more`:"");
    toast(names,{type:"error",title:down.length===1?"Device offline":`${down.length} devices offline`,action:{label:"Device Inventory",run:()=>showTab("devices")}});
    if(offline.sound)sfx.play("down");
  }
  if(up.length){
    const names=up.slice(0,3).map(ev=>evLabel(ev)+(ev.down_s!=null?` (down ${fmtDown(ev.down_s)})`:"")).join(", ")+(up.length>3?` +${up.length-3} more`:"");
    toast(names,{type:"success",title:up.length===1?"Device back online":`${up.length} devices back online`});
    if(offline.sound&&!down.length)sfx.play("up");
  }
}

let notifBusy=false,notifAgain=false,notifForce=false;
async function loadNotifications(force){
  if(notifBusy){if(force){notifAgain=true;notifForce=true}return}
  notifBusy=true;
  try{const d=await api(force?"/api/notifications?fresh=1":"/api/notifications");renderNotifications(d.items||[]);handleOfflineEvents(d.offline);if(typeof alarmUpdate==="function")alarmUpdate(d.ringing)}
  catch(e){/* the bell must never nag: a failed poll is ignored */}
  finally{
    notifBusy=false;
    if(notifAgain){const f=notifForce;notifAgain=false;notifForce=false;loadNotifications(f)}
  }
}

/* a notification opens the page that shows the problem in full */
document.addEventListener("click",e=>{
  const b=e.target.closest("[data-notif-go]");if(!b)return;
  $("#notifMenu")?.removeAttribute("open");
  showTab(b.dataset.notifGo);
});
$o("#notifRefresh").addEventListener("click",e=>{e.preventDefault();loadNotifications(true)});
/* refresh when the panel is opened, and every 15 s, also in a background tab: hardware alarms and device-down
   alerts must ring promptly on any open VAULT screen. */
$o("#notifMenu").addEventListener("toggle",e=>{if(e.target.open)loadNotifications()});
document.addEventListener("click",e=>{const m=$("#notifMenu");if(m&&m.open&&!m.contains(e.target))m.removeAttribute("open")});
document.addEventListener("keydown",e=>{const m=$("#notifMenu");if(e.key==="Escape"&&m&&m.open){m.removeAttribute("open");m.querySelector("summary")?.focus()}});
setInterval(loadNotifications,15000);
loadNotifications();
