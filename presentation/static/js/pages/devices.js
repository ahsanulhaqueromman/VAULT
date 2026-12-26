/* VAULT - pages/devices.js
   Devices page: the table, filters and selection, live ping, Add / Edit / Import pop-ups, saved logins, row Action menu.
   Loaded by presentation/templates/base.html on every screen; all scripts share one global scope (see core/helpers.js). */

/* ---- devices table ---- */
/* VENDORS comes from the server (app.py VENDORS table): label, vendor name and hint per platform */
const VENDORS=JSON.parse(document.getElementById("vendors-data").textContent);
const vInfo=t=>VENDORS[t]||{label:t,group:"",hint:""};
const slug=g=>g.toLowerCase().replace(/[^a-z0-9]+/g,"-");
/* Type column: shows the vendor name only (Cisco, Huawei ...), the full platform name is the tooltip */
const VENDOR_LOGO={Cisco:"cisco.svg",Huawei:"huawei.svg",Juniper:"juniper.svg",MikroTik:"mikrotik.svg",Fortinet:"fortinet.svg"};
const brandMark=t=>{const g=vInfo(t).group||t;if(VENDOR_LOGO[g])return `<img src="/static/img/vendors/${VENDOR_LOGO[g]}" alt="${esc(g)} logo" loading="lazy">`;const marks={Cisco:"cisco",Huawei:"H",Juniper:"J",BDCOM:"BD", "V-SOL":"VS", "TP-Link Omada":"TP",MikroTik:"M",Arista:"A",HPE:"HPE",Fortinet:"F",Other:"SSH"};return marks[g]||esc(String(g).slice(0,3).toUpperCase())};
/* the line under the device name: a reachability dot and the address the backups connect to (the vendor is the logo) */
const addrLine=d=>`<span class="vt addr ${devBad(d)?"st-bad":"st-ok"}" data-vid="${d.id}" title="${esc(vInfo(d.device_type).label)}"><span>${esc(d.ip)}<span class="port">:${d.port}</span></span></span>`;
const HW_IC={
  power:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.2 1.8 3.5 9h4l-.7 5.2L12.5 7h-4l.7-5.2Z"/></svg>',
  fan:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 2.4 14 13H2L8 2.4Z"/><path d="M8 6.5v2.8M8 11.2h.01"/></svg>',
  temperature:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.5 9.2V3.8a1.5 1.5 0 0 0-3 0v5.4a2.8 2.8 0 1 0 3 0Z"/></svg>',
  cpu:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="4" width="8" height="8" rx="1.5"/><path d="M6.5 1.8v2.2M9.5 1.8v2.2M6.5 12v2.2M9.5 12v2.2M1.8 6.5H4M1.8 9.5H4M12 6.5h2.2M12 9.5h2.2"/></svg>',
  reboot:'<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.8 8a5.2 5.2 0 1 0 1.5-3.7L2.8 5.8"/><path d="M2.8 2.8v3h3"/></svg>'
};
function hwAlarmBadges(d){
  const list=Array.isArray(d.hw_alarms)?d.hw_alarms:[];
  if(!list.length)return "";
  const id=Number(d.id),shown=list.slice(0,2),extra=list.slice(2);
  const chips=shown.map(a=>{
    const sev=a.severity==="critical"?"critical":"warning";
    const tip=a.detail||a.label||"Hardware alarm";
    const ic=HW_IC[a.kind]||HW_IC.fan;
    return `<a class="hw-chip is-${sev}" href="/devices/${id}#snmp" title="${esc(tip)}" aria-label="${esc(tip)}">${ic}<span>${esc(a.label)}</span></a>`;
  }).join("");
  const more=extra.length?`<a class="hw-chip is-more" href="/devices/${id}#snmp" title="${esc(extra.map(a=>a.detail||a.label).join(" | "))}" aria-label="${extra.length} more hardware alarms">+${extra.length}</a>`:"";
  return `<span class="dv-hw">${chips}${more}</span>`;
}
function rowTone(d){
  const list=Array.isArray(d.hw_alarms)?d.hw_alarms:[];
  if((d.backup_enabled!==false&&d.last_status==="FAILED")||list.some(a=>a.severity==="critical"))return "bad";
  if(list.some(a=>a.severity==="warning"))return "warn";
  return "";
}
/* `devs` = the FULL inventory, shared with global search, Backups, Settings and the backup bar: they load it
   themselves when it is empty. The Device Inventory table does not use it: the server searches, filters, sorts and
   pages (GET /api/devices?page=...), so the browser holds only the rows on screen, even with 20,000 devices. */
let devs=[];
let devRows=[],devMeta={total:0,page:1,pages:1,size:10,counts:{all:0,failed:0,online:null,offline:null}},devLoaded=false;
const requestedFilter=new URLSearchParams(location.search).get("filter");
let devFilter=["failed","online","offline"].includes(requestedFilter)?requestedFilter:"all",devSort={k:"priority",dir:1};
const pUp=d=>pingMap[d.id]&&pingMap[d.id].up,pDown=d=>pingMap[d.id]&&!pingMap[d.id].up;
/* The dot by the address shows reachability only: a failed backup is already shown by the red pill and the row bar. */
const devBad=d=>!!pDown(d);
/* Online / Offline come from the ping monitor's latest sweep (the same numbers as the Dashboard) */
const FILTERS=[["all","All"],["online","Online"],["offline","Offline"],["failed","Backup failed"]];
/* filter chips with the server's counts for the whole inventory ("" while the monitor has no sweep yet) */
function paintChips(){
  const box=$("#devChips");if(!box)return;
  if(!box.children.length)box.innerHTML=FILTERS.map(([k,l])=>`<button type="button" class="chip" data-f="${k}">${l}<small data-c="${k}"></small></button>`).join("");
  box.querySelectorAll(".chip").forEach(c=>{
    c.classList.toggle("on",c.dataset.f===devFilter);
    c.setAttribute("aria-pressed",String(c.dataset.f===devFilter));
  });
  FILTERS.forEach(([k])=>{const el=box.querySelector(`[data-c="${k}"]`),n=devMeta.counts[k];const v=n==null?"":fmtNum(n);if(el&&el.textContent!==v)el.textContent=v});
}
const th=(k,l,c)=>sortHeading(devSort,k,l,c);
const devQuery=(extra={})=>new URLSearchParams({page:PAGES.devices,size:SIZES.devices,q:($("#q")?.value||"").trim(),filter:devFilter,sort:devSort.k,dir:devSort.dir,...extra});
/* fetch the page the controls ask for; false when a newer request (typing, paging) already answered */
let devSeq=0;
async function fetchDevPage(){
  const seq=++devSeq,query=devQuery().toString();
  const d=await api("/api/devices?"+query);
  if(seq!==devSeq)return false;
  devRows=d.rows;devMeta=d;PAGES.devices=d.page;devLoaded=true;
  seedPing(d.ping);
  try{sessionStorage.setItem("devPageCache",JSON.stringify({user:document.body.dataset.userId,query:devQuery().toString(),d}))}catch(e){}
  return true;
}
/* search, a filter chip, a sort or a page change: ask the server, then draw (REDRAW.devices in helpers.js) */
function renderDevices(){
  return fetchDevPage().then(ok=>{if(ok)drawDevices()}).catch(e=>{
    if(!devLoaded)$("#devList").innerHTML=errorState("Could not load the devices",e);else toast(e.message,{type:"error"});
  });
}
function drawDevices(){
  closeMenu();paintChips();
  const missing=devMeta.unavailable_alarm_sources||[],notice=$("#devAlarmNotice");
  notice.hidden=!missing.length;
  const message=missing.length?`Alerts unavailable from ${missing.join(", ")}. Device priorities may be incomplete.`:"";
  if(notice.textContent!==message)notice.textContent=message;
  const list=devRows,total=devMeta.total,any=devMeta.counts.all,bar=pagerBar("devices",devMeta);
  morph($("#devList"),total?`<div class="mcheck"><label class="ck"><input type="checkbox" id="allM"> Select all on this page</label></div><div class="tbl cards"><table class="dt"><thead><tr><th class="c"><input type="checkbox" id="all" aria-label="Select all"></th>${th("name","Device")}${th("ping","Ping","ctr")}<th class="usr ctr">User</th><th class="added-by ctr">Added by</th>${th("status","Backup status","ctr")}${th("when","Last backup","ctr")}<th class="ac">Action</th></tr></thead><tbody>`+
  list.map(d=>`<tr data-key="${d.id}" class="${rowTone(d)}"><td class="c"><input type="checkbox" class="sel" value="${d.id}"${selected.has(d.id)?" checked":""} aria-label="Select ${esc(d.ip)}"></td>
   <td class="dv" data-device-backups="${d.id}" title="Click to open this device's backup folders"><div class="dcell"><span class="brand-logo v-${slug(vInfo(d.device_type).group||d.device_type)}" title="${esc(vInfo(d.device_type).group||d.device_type)}" aria-label="${esc(vInfo(d.device_type).group||d.device_type)} logo">${brandMark(d.device_type)}</span><div><div class="dv-head"><a class="dv-a" href="/devices/${Number(d.id)}">${d.name?`<span class="dn">${esc(d.name)}</span>`:d.backup_enabled===false?'<span class="none">No name set</span>':'<span class="none">Awaiting first backup</span>'}</a>${d.favourite?'<span class="pin-mark" aria-label="Favourite">&#9733;</span>':""}${d.maintenance_until?'<span class="tag">Maintenance</span>':""}${hwAlarmBadges(d)}</div><span class="sub">${addrLine(d)}</span></div></div></td>
   <td class="ping pg ctr" data-id="${d.id}" data-morph-skip></td>
   <td class="usr ctr" data-l="User">${esc(d.username||"-")}</td>
   <td class="added-by ctr" data-l="Added by" title="${esc(d.created_at||"")}">${esc(d.created_by||"Unknown")}</td>
   <td class="st ctr">${d.backup_enabled===false?'<span class="pill" title="Configuration backups paused">Paused</span>':pill(d.last_status)}</td><td class="when ctr" data-l="Last backup" title="${esc(d.last_run||"")}">${fmtWhen(d.last_run)}</td>
   <td class="acts"><button type="button" class="menu-btn" data-id="${d.id}" aria-haspopup="menu" aria-expanded="false" aria-label="Actions for ${esc(d.ip)}"><span>Action</span> <i aria-hidden="true">&#9662;</i></button></td></tr>`).join("")+`</tbody></table></div>`+bar
  :`<div class="empty"><b>${any?"No matching devices":"No devices yet"}</b>${any?"Try a different search or filter.":$("#addBtn")?"Enter one IP or a comma-separated list of IPs.":"No devices have been added."}${!any&&$("#addBtn")?emptyAct("Add device","#addBtn"):""}</div>`);
  updSel();
  paintPing();
  pingVisibleSoon();
}
$o("#devChips").addEventListener("click",e=>{const c=e.target.closest(".chip");if(!c)return;devFilter=c.dataset.f;
  const url=new URL(location.href);
  if(devFilter==="all")url.searchParams.delete("filter");else url.searchParams.set("filter",devFilter);
  history.replaceState(history.state,"",url);PAGES.devices=1;renderDevices()});
$o("#devList").addEventListener("click",e=>{const h=e.target.closest("th.sortable");if(!h)return;devSort=nextSort(devSort,h.dataset.sort);PAGES.devices=1;renderDevices()});
$o("#devList").addEventListener("click",e=>{const cell=e.target.closest("td[data-device-backups]");if(!cell||e.target.closest("a"))return;openDevice(cell.dataset.deviceBackups)});   /* opens the device's own page (see "device page" below) */
$o("#clrSel").onclick=()=>{selected.clear();document.querySelectorAll(".sel").forEach(c=>c.checked=false);updSel()};
function fmtWhen(s){
  if(!s)return '<span class="none">Never</span>';
  const t=parseBdDate(s);if(!t)return esc(s);
  const diff=Math.round((Date.parse(bdDateKey(new Date()))-Date.parse(bdDateKey(t)))/864e5),clock=bdClock(s);
  /* date and time as two spans: one line normally, a tidy date-over-time pair inside table cells (app.css .tm) */
  const day=diff===0?"Today":diff===1?"Yesterday":fmtBdDateTime(s).split(", ")[0];
  return `<span class="dd">${esc(day)}</span><span class="tm">${esc(clock)}</span>`;
}
/* ids of the selected devices; kept when you move to another page */
const selected=new Set();
const selectMode=$("#devSelectMode");
function setSelectionMode(enabled){
  $("#devList").classList.toggle("select-mode",enabled);
  selectMode.setAttribute("aria-pressed",String(enabled));
  selectMode.textContent=enabled?"Done":"Select devices";
}
selectMode?.addEventListener("click",()=>{
  const enabled=selectMode.getAttribute("aria-pressed")!=="true";
  if(!enabled)$("#clrSel").click();
  setSelectionMode(enabled);
});
function updSel(){
  const rows=[...document.querySelectorAll(".sel")],n=rows.filter(c=>c.checked).length;
  if(selected.size)setSelectionMode(true);
  $o("#approveSmaller").hidden=selected.size!==1||!devRows.some(d=>selected.has(d.id)&&d.backup_enabled!==false);
  $("#selCount").textContent=selected.size+" selected";$("#selBar").hidden=!selected.size;
  ["#all","#allM"].forEach(i=>{const a=$(i);if(a){a.checked=n>0&&n===rows.length;a.indeterminate=n>0&&n<rows.length}})   /* "all" = this page */
}
$o("#devList").addEventListener("change",e=>{
  if(e.target.id==="all"||e.target.id==="allM")document.querySelectorAll(".sel").forEach(c=>{c.checked=e.target.checked;e.target.checked?selected.add(+c.value):selected.delete(+c.value)});
  else if(e.target.classList.contains("sel"))e.target.checked?selected.add(+e.target.value):selected.delete(+e.target.value);
  updSel();
});
/* after a device was added, changed or deleted, or a backup finished: the full list is stale, the table reloads */
async function loadDevices(){
  devs=[];
  try{sessionStorage.removeItem("devListCache");localStorage.removeItem("devListCache")}catch(e){}
  if(PAGE!=="devices")return;
  /* show the last page of this tab at once, then ask the server */
  if(!devLoaded){try{const c=JSON.parse(sessionStorage.getItem("devPageCache")||"null");if(c&&c.user===document.body.dataset.userId&&c.query===devQuery().toString()){devRows=c.d.rows;devMeta=c.d;seedPing(c.d.ping);drawDevices()}}catch(e){}}
  if(await fetchDevPage())drawDevices();
  if(pingActive()&&devRows.some(d=>!pingMap[d.id]))pingVisible();
}
/* Keep names and backup status fresh while the page is open (initial backups finish in the background): only the
   page on screen is asked for, so this stays cheap with any inventory size. */
let deviceAutoRefreshBusy=false;
setInterval(async()=>{
  /* not while a row's Action menu is open: redrawing closes it under the pointer */
  if(PAGE!=="devices"||document.hidden||manualJob||document.querySelector("dialog[open]")||deviceAutoRefreshBusy||menuId!=null)return;
  deviceAutoRefreshBusy=true;
  try{if(await fetchDevPage())drawDevices()}catch(_e){}finally{deviceAutoRefreshBusy=false}
},15000);

/* ---- live ping of the rows on screen ----
   1. The rows on screen are pinged every 5 s (a small, fast request); the chip counts come from the server.
   2. A device that was Online needs two failed checks in a row before it turns Offline (one lost packet is ignored).
   3. Cells are updated in place, so the colour fades instead of the badge being redrawn. */
let pingMap={},pingFails={},pingBusyVis=false,pingQueuedVis=false,pingRetryT=0;   /* pingMap = state shown on screen, id -> {up, ms} */
function pingState(id){
  const p=pingMap[id];
  if(!p)return{cls:"chk",text:"Checking"};
  return p.up?{cls:"UP",text:p.ms!=null?Math.round(p.ms*10)/10+" ms":"Online"}:{cls:"DOWN",text:"Offline"};
}
/* seed cached ping from /api/devices?page=... so known devices render instantly without overwriting live pings */
function seedPing(res){
  if(!res)return;
  for(const id in res){if(!pingMap[id])pingMap[id]=res[id]}
}
/* merge a ping result into what is shown; returns true if any known device flipped up/down */
function applyPing(res){
  let flipped=false;
  for(const id in res){
    const r=res[id],prev=pingMap[id],prevUp=prev?!!prev.up:null;
    if(r.up){
      pingFails[id]=0;pingMap[id]=r;
      if(prevUp===false)flipped=true;
    }else{
      pingFails[id]=(pingFails[id]||0)+1;
      if(!prev||!prev.up||pingFails[id]>=2){
        pingMap[id]=r;
        if(prevUp===true)flipped=true;
      }
    }
  }
  return flipped;
}
function paintPing(){
  document.querySelectorAll("td.ping").forEach(td=>{
    const s=pingState(td.dataset.id);let sp=td.firstElementChild;
    if(!sp){sp=document.createElement("span");td.append(sp)}
    const cls="pill "+s.cls;if(sp.className!==cls)sp.className=cls;if(sp.textContent!==s.text)sp.textContent=s.text;
  });
  const byId=new Map(devRows.map(d=>[String(d.id),d]));
  document.querySelectorAll(".vt[data-vid]").forEach(el=>{const d=byId.get(el.dataset.vid);if(!d)return;const bad=devBad(d);if(el.classList.contains("st-bad")!==bad){el.classList.toggle("st-bad",bad);el.classList.toggle("st-ok",!bad)}});
  paintChips();
}
const pingActive=()=>PAGE==="devices"&&!!$("#pingOn")?.checked&&!document.hidden;
async function pingVisible(){   /* only the rows on screen */
  clearTimeout(pingSoon);
  const ids=[...document.querySelectorAll("td.ping")].map(td=>td.dataset.id);
  if(!ids.length)return;
  if(pingBusyVis){pingQueuedVis=true;return}
  pingBusyVis=true;
  try{
    const res=await api("/api/ping?ids="+ids.join(","));
    clearTimeout(pingRetryT);
    const flipped=applyPing(res);paintPing();
    if(flipped){
      if(typeof loadNotifications==="function")loadNotifications(true);
      if(!deviceAutoRefreshBusy)fetchDevPage().then(ok=>{if(ok)paintChips()}).catch(()=>{});
    }
  }catch(e){
    if(ids.some(id=>!pingMap[id])&&pingActive()){clearTimeout(pingRetryT);pingRetryT=setTimeout(()=>{if(pingActive())pingVisible()},3000)}
  }finally{
    pingBusyVis=false;
    if(pingQueuedVis){pingQueuedVis=false;if(pingActive())pingVisible()}
  }
}
let pingSoon=0;
const pingVisibleSoon=()=>{clearTimeout(pingSoon);pingSoon=setTimeout(()=>{if(pingActive())pingVisible()},250)};   /* after a page change or search */
(function loopVisible(){if(pingActive())pingVisible();setTimeout(loopVisible,5000)})();
document.addEventListener("visibilitychange",()=>{if(pingActive())pingVisible();if(PAGE==="devices"&&!document.hidden&&!manualJob&&!document.querySelector("dialog[open]")&&!deviceAutoRefreshBusy&&menuId==null)renderDevices()});
$o("#pingOn").onchange=e=>{if(e.target.checked)pingVisible()};
let devSearchT=0;
$o("#q").oninput=()=>{clearTimeout(devSearchT);devSearchT=setTimeout(()=>{PAGES.devices=1;renderDevices()},250)};   /* the server searches */

/* ---- delete one device (asks first) ---- */
window.delDev=async id=>{
  const d=devRows.find(x=>x.id===id);
  if(await confirmAction({title:"Delete this device?",message:"Saved backup files stay on disk.",detail:d?(d.name?d.name+"  -  ":"")+d.ip:"",confirm:"Delete device",run:()=>api("/api/devices/"+id,{method:"DELETE"})})){selected.delete(id);updSel();toast("The device was removed from the inventory. Its saved backup files stay on disk.",{title:"Device deleted"});sfx.play("del");loadDevices()}
};

/* ---- Add / Edit device: two pop-ups (#addDlg takes one IP or a comma-separated list, #editDlg).
        Their HTML is built from one template macro; the small helpers below are shared. ---- */
const DEVFORMS={};   /* mode -> device form state */
/* "10.0.0.1, 10.0.0.2 10.0.0.3" -> ["10.0.0.1","10.0.0.2","10.0.0.3"] (commas, semicolons, spaces or new lines) */
const splitIps=v=>[...new Set(String(v||"").split(/[\s,;]+/).map(x=>x.trim()).filter(Boolean))];
/* Add device: live note under the IP field - "3 devices will be added" - and the Name field only for one device */
function ipCountNote(frm){
  const note=frm.querySelector("[data-ipcount]");if(!note)return;
  const n=splitIps(frm.elements.ip.value).length,name=frm.elements.name;
  note.textContent=n>1?`${n} devices will be added with the same type and login. Names are read from each device's configuration.`:"";
  note.hidden=n<2;if(name){name.disabled=n>1;name.placeholder=n>1?"Read from each device":"Read from the device hostname"}
}
let creds=[],snmpProfs=[];        /* saved credential profile metadata + SNMPv2c profiles */
const groupOf=k=>vInfo(k).group;

/* Device type shows vendor names only. A device saved earlier with a sub-platform (NX-OS, ASA, Huawei OLT)
   keeps it as long as the vendor is not changed. */
const chosenType=f=>{const v=f.frm.elements.vendor.value;return f.origType&&groupOf(f.origType)===groupOf(v)?f.origType:v};
async function fillLogin(f,c){
  /* Choosing a saved login does NOT bring its password to the browser: the form sends only the saved
     login's id (credential_id) and the server applies that password itself. An administrator who really
     needs to see it clicks "Show" (revealSavedPassword below); that request is audited. */
  f.credRequest=(f.credRequest||0)+1;
  f.selectedCred=c||null;
  const u=f.frm.elements.username,p=f.frm.elements.password,ci=f.frm.elements.credential_id;
  u.value=c?c.username:"";p.value="";ci.value=c?String(c.credential_id):"";
  p.placeholder=c?"Saved password will be used (hidden)":"Enter password or select a saved username";
  p.dispatchEvent(new Event("input",{bubbles:true}));
  u.dispatchEvent(new Event("input",{bubbles:true}));
}
/* "Show" next to a saved (hidden) password: administrators may reveal it on purpose; others are told why not */
async function revealSavedPassword(f,e){
  const p=f.frm.elements.password,ci=f.frm.elements.credential_id;
  if(p.value||!ci.value)return;                     /* typed password, or no saved login: just show / hide */
  e.stopPropagation();
  if(!document.body.classList.contains("r-admin")){
    toast("Saved device passwords stay hidden. Only an administrator can reveal them; the saved password is still used when you save.",{type:"info",title:"Password hidden"});
    return;
  }
  const requestId=f.credRequest,btn=e.target;
  try{
    const r=await api("/api/credentials/password",J("POST",{credential_id:Number(ci.value)}));
    if(f.credRequest!==requestId)return;
    p.value=r.password||"";p.placeholder="Enter password or select a saved username";
    p.type="text";btn.textContent="Hide";
    p.dispatchEvent(new Event("input",{bubbles:true}));
  }catch(err){toast(err.message,{type:"error",title:"Could not reveal the password"})}
}

async function loadCreds(){
  if(!document.body.classList.contains("r-admin")){creds=[]}
  else{try{creds=await api("/api/credentials")}catch(e){creds=[]}}
  if(document.body.classList.contains("r-viewer")){snmpProfs=[]}
  else{try{snmpProfs=await api("/api/snmp/profiles")}catch(e){snmpProfs=[]}}
}

/* wire each pop-up once: close buttons, username autofill, submit */
["add","edit"].forEach(mode=>{   /* Add device takes one IP or several (the old "Import IP list" pop-up is merged into it) */
  const dlg=$("#"+mode+"Dlg"),frm=dlg.querySelector("form"),f=DEVFORMS[mode]={mode,dlg,frm,origType:null,editId:null,autoPw:"",groupIds:[]};
  dlg.querySelectorAll("[data-close]").forEach(b=>b.onclick=()=>dlg.close());
  frm.elements.username.addEventListener("input",()=>{
    const selected=f.selectedCred;
    if(selected&&selected.username!==frm.elements.username.value.trim()){
      f.selectedCred=null;f.credRequest=(f.credRequest||0)+1;frm.elements.credential_id.value="";
      frm.elements.password.value="";frm.elements.password.placeholder="Enter password or select a saved username";
    }
  });
  frm.elements.password.addEventListener("input",()=>{
    if(frm.elements.password.value){
      f.selectedCred=null;f.credRequest=(f.credRequest||0)+1;frm.elements.credential_id.value="";
    }
  });
  frm.onsubmit=async e=>{
    e.preventDefault();
    const save=frm.querySelector('button[type="submit"]');
    if(save.disabled)return;
    save.disabled=true;
    try{await submitDevice(f)}finally{save.disabled=false}
  };
  frm.addEventListener("click",e=>{if(e.target.classList.contains("eye")&&e.target.closest(".pwwrap")?.querySelector("[name=password]"))revealSavedPassword(f,e)});
  if(mode==="add"){
    /* a pasted list (one IP per line, e.g. from Excel) would lose its line breaks in a one-line field: turn them into commas */
    frm.elements.ip.addEventListener("paste",e=>{
      const t=(e.clipboardData||window.clipboardData)?.getData("text")||"";if(!/[\r\n\t]/.test(t))return;
      e.preventDefault();const el=e.target,list=splitIps(t).join(", ");
      el.setRangeText((el.value.slice(0,el.selectionStart).trim()&&!/[,\s]$/.test(el.value.slice(0,el.selectionStart))?", ":"")+list,el.selectionStart,el.selectionEnd,"end");
      ipCountNote(frm);
    });
    frm.elements.ip.addEventListener("input",()=>ipCountNote(frm));frm.addEventListener("reset",()=>setTimeout(()=>ipCountNote(frm)))}
});

/* Username dropdown: show saved profiles without exposing any password. Selecting a profile
   sends only its opaque ID; the server copies the encrypted password directly from the database. */
function setupLoginList(f){
  const input=f.frm.elements.username,list=f.frm.querySelector(".combo-list");
  const show=filter=>{
    const q=(filter||"").trim().toLowerCase();
    const numbered=creds.map((c,i)=>({...c,_index:i}));
    const totals={};numbered.forEach(c=>totals[c.username]=(totals[c.username]||0)+1);
    const seen={};numbered.forEach(c=>{seen[c.username]=(seen[c.username]||0)+1;c._profileNo=seen[c.username]});
    const rows=numbered.filter(c=>!q||c.username.toLowerCase().includes(q));
    list.innerHTML=rows.map(c=>{
      const profile=totals[c.username]>1?`Password profile ${c._profileNo} · `:"";
      return `<li data-ci="${c._index}" title="${esc(c.username)} credential profile ${c._profileNo}"><span class="cred-user">${esc(c.username)}</span><small>${profile}${c.count} device${c.count===1?"":"s"}</small></li>`;
    }).join("");
    list.hidden=!rows.length;
  };
  const hide=()=>{list.hidden=true};
  input.addEventListener("focus",()=>show(""));
  input.addEventListener("click",()=>show(""));
  input.addEventListener("input",()=>show(input.value));
  input.addEventListener("blur",()=>setTimeout(hide,120));
  input.addEventListener("keydown",e=>{if(e.key==="Escape"&&!list.hidden){e.preventDefault();e.stopPropagation();hide()}});
  list.addEventListener("mousedown",async e=>{   /* mousedown (not click) so it happens before the field loses focus */
    const li=e.target.closest("li");if(!li)return;e.preventDefault();
    const c=creds[Number(li.dataset.ci)];
    if(c){await fillLogin(f,c);input.focus({preventScroll:true});}
    hide();
  });
}
Object.values(DEVFORMS).forEach(setupLoginList);

/* open a pop-up: d = the device to edit (edit mode only), prefill = optional {name, ip, vendorHint} when invoked from /racks */
async function openDeviceForm(mode,d,prefill=null){
  const f=DEVFORMS[mode],e=f.frm.elements;
  f.frm.reset();f.origType=d?d.device_type:null;f.editId=d?d.id:null;f.autoPw="";f.groupIds=[];f.selectedCred=null;
  e.password.type="password";e.password.value="";e.credential_id.value="";e.password.placeholder="Enter password or select a saved username";f.frm.querySelector(".eye").textContent="Show";
  e.secret.placeholder=d&&d.has_secret?"Saved. Leave empty to keep it.":"";
  const devSnmpReq=(d&&e.snmp_profile_id)?api("/api/snmp/devices/"+d.id).catch(()=>null):Promise.resolve(null);
  const [,devSnmp]=await Promise.all([loadCreds(),devSnmpReq]);
  if(e.snmp_profile_id){
    const def=snmpProfs.find(p=>p.is_default);
    const pVer=p=>p&&p.version==="v3"?"SNMPv3":"SNMPv2c";
    e.snmp_profile_id.innerHTML=`<option value="">${def?`Use default (${esc(def.name)} · ${pVer(def)})`:"Use default SNMP profile"}</option>`+
      snmpProfs.map(p=>`<option value="${p.id}">${esc(p.name)} (${pVer(p)} · UDP ${p.port})</option>`).join("");
    const profile=e.snmp_profile_id;
    const missing=d&&(!devSnmp||!Object.hasOwn(devSnmp,"profile_id")||
      (devSnmp.profile_id!=null&&!snmpProfs.some(p=>p.id===devSnmp.profile_id)));
    // Disabled controls are omitted from FormData, preserving the stored profile on a failed read.
    profile.disabled=!!missing;
    if(missing)profile.innerHTML='<option value="">Profile unavailable (keep current)</option>';
    else profile.value=devSnmp?.profile_id==null?"":String(devSnmp.profile_id);
  }
  if(d){
    e.backup_enabled.checked=d.backup_enabled!==false;
    for(const k of["ip","name","port","username","command"])if(e[k])e[k].value=d[k]??"";
    const first=[...e.vendor.options].find(o=>groupOf(o.value)===groupOf(d.device_type));
    if(first)e.vendor.value=first.value;
    const g=creds.find(c=>c.ids.includes(d.id));   /* the saved login this device uses */
    if(g){await fillLogin(f,g);f.groupIds=g.ids.filter(i=>i!==d.id)}
    const row=f.frm.querySelector("[data-group]");   /* "apply to the other devices" option, only if others share this login */
    row.hidden=!f.groupIds.length;row.querySelector("input").checked=false;
    row.querySelector("span").textContent=`Also apply this username and password to the other ${f.groupIds.length} device${f.groupIds.length===1?"":"s"} that use the same login`;
  }else if(mode==="add"&&prefill){
    if(prefill.name&&e.name)e.name.value=prefill.name;
    if(prefill.ip&&e.ip)e.ip.value=prefill.ip;
    if(prefill.vendorHint&&e.vendor){
      const h=String(prefill.vendorHint).toLowerCase();
      const wanted=h==="firewall"?"forti":h==="olt"?"olt":h==="router"?"mikrotik":"";
      const match=wanted&&[...e.vendor.options].find(o=>o.value.toLowerCase().includes(wanted)||o.text.toLowerCase().includes(wanted));
      if(match)e.vendor.value=match.value;
    }
  }
  f.dlg.showModal();
  if(mode==="add"&&prefill&&e.ip)e.ip.focus();
}

/* Save: send the form to the server, then close the pop-up and refresh the table */
async function submitDevice(f){
  const b=Object.fromEntries(new FormData(f.frm));b.device_type=chosenType(f);b.backup_enabled=f.frm.elements.backup_enabled.checked;delete b.vendor;
  try{
    let msg="",opt={},sound="";
    if(f.mode==="edit"){
      const all=f.frm.querySelector("[data-group] input").checked&&f.groupIds.length;
      if(all&&(!b.username||(!b.password&&!b.credential_id))){const el=b.username?f.frm.elements.password:f.frm.elements.username;setFieldError(el,"To apply the login to the other devices, choose a saved username or type a username and password.");return el.focus()}
      b.hardware_replaced=f.frm.elements.hardware_replaced.checked;
      const saved=await api("/api/devices/"+f.editId,J("PUT",b));
      if(all){await api("/api/credentials/apply",J("POST",{ids:f.groupIds,username:b.username,password:b.password,credential_id:b.password?"":b.credential_id}));msg=`The device and ${f.groupIds.length} other device${f.groupIds.length===1?"":"s"} with the same login were updated.`;opt={title:"Devices updated"}}
      else{msg="The device details were saved.";opt={title:"Device updated"}}
      if(saved.backup==="started"){
        msg+=" Backup started.";
        if(saved.job)trackJob(saved.job);
      }else if(saved.backup==="queued")msg+=" Backup queued behind the running job.";
      else if(saved.backup==="paused")msg+=" Configuration backups paused; SNMP is unchanged.";
      else{msg+=" Backup could not start. Check Backup Jobs.";opt.type="warning"}
      sound=opt.type==="warning"?"warn":"ok";
    }
    else if(splitIps(b.ip).length>1){
      /* several addresses in the one IP field: add them all with the same type and login */
      const ips=splitIps(b.ip);delete b.name;
      const r=await api("/api/devices/import",J("POST",{...b,lines:ips.join("\n")}));
      const why=(r.skipped_detail||[]).slice(0,4).map(s=>`${s.ip} (${s.reason})`).join("; ");
      const paused=r.initial_backup==="paused",dispatched=paused||["queued","started"].includes(r.initial_backup);
      sound=r.added&&dispatched?"add":"warn";
      msg=`${r.added} of ${ips.length} devices added`+(r.added?dispatched?(paused?". Configuration backups paused.":`. First backups ${r.initial_backup}.`):". First backups could not start. Check Backup Jobs.":".")+(r.skipped?` Skipped ${r.skipped}: ${why}${r.skipped>4?" and more":""}.`:"");
      opt={type:!r.added||!dispatched?"warning":r.skipped?"warning":"success",title:r.added?`${r.added} device${r.added===1?"":"s"} added`:"No devices added"};
      if(!r.added){sfx.play(sound);toast(msg,opt);return}
      f.dlg.close();sfx.play(sound);toast(msg,opt);loadDevices();
      document.dispatchEvent(new CustomEvent("vault:device-added",{detail:{imported:true,added:r.added}}));
      return;
    }
    else{
      const res=await api("/api/devices",J("POST",b));
      const paused=res.initial_backup==="paused",dispatched=paused||["queued","started"].includes(res.initial_backup);
      sound=dispatched?"add":"warn";
      msg=dispatched?(paused?"The device was added. Configuration backups paused.":`The device was added. First backup ${res.initial_backup}.`):"The device was added. Its first backup could not start. Check Backup Jobs.";
      opt={title:"Device added",type:dispatched?"success":"warning"};
      f.dlg.close();sfx.play(sound);toast(msg,opt);loadDevices();
      document.dispatchEvent(new CustomEvent("vault:device-added",{detail:{id:res.id,device:res.device||null}}));
      return;
    }
    f.dlg.close();sfx.play(sound);toast(msg,opt);loadDevices();
  }catch(err){formError(f.frm,err,{device_type:"vendor"})}
}
/* ---- Action menu of a device row: one shared menu (#rowMenu) placed under the clicked button.
        It lives outside the table so the scrolling table never cuts it off. ---- */
const rowMenu=document.createElement("div");
rowMenu.id="rowMenu";rowMenu.hidden=true;rowMenu.setAttribute("role","menu");
rowMenu.innerHTML='<button type="button" role="menuitem" data-do="pin">Pin to dashboard</button><button type="button" role="menuitem" class="op" data-do="maintenance">Maintenance</button><button type="button" role="menuitem" class="op" data-do="edit">Edit</button><button type="button" role="menuitem" class="op" data-do="backup-toggle">Pause backups</button><button type="button" role="menuitem" class="d adm" data-do="del">Delete</button>';
document.body.append(rowMenu);
const visibleMenuItems=m=>[...m.querySelectorAll('[role="menuitem"]')].filter(el=>el.offsetParent!==null&&!el.disabled);
let menuId=null,menuAt=0,menuBtn=null;
const pendingBackupToggle=new Set();
async function toggleInventoryBackups(device){
  const id=device.id,enabled=device.backup_enabled===false;
  if(pendingBackupToggle.has(id))return;
  pendingBackupToggle.add(id);
  try{
    const saved=await api("/api/devices/"+id+"/backup-enabled",J("POST",{enabled}));
    if(saved.job&&saved.backup==="started")trackJob(saved.job);
    toast(enabled?(saved.backup==="failed"?"Backups enabled; could not start the first collection.":"Configuration backups resumed."):"Configuration backups paused. SNMP is unchanged; an already-running SSH collection may finish.",{type:saved.backup==="failed"?"warning":"success"});
    await loadDevices();
  }catch(e){toast(e.message,{type:"error"})}
  finally{pendingBackupToggle.delete(id)}
}

const closeMenu=(restoreFocus=false)=>{
  rowMenu.hidden=true;
  if(menuBtn){
    menuBtn.setAttribute("aria-expanded","false");
    if(restoreFocus)menuBtn.focus();
  }
  menuId=null;menuBtn=null;
};
function openMenu(btn){
  const id=+btn.dataset.id;
  if(menuId===id)return closeMenu(true);           /* clicking the same button again closes it */
  closeMenu(false);
  const device=devRows.find(d=>d.id===id);
  rowMenu.querySelector('[data-do="pin"]').textContent=device?.favourite?"Unpin from dashboard":"Pin to dashboard";
  const toggle=rowMenu.querySelector('[data-do="backup-toggle"]');
  toggle.textContent=device?.backup_enabled===false?"Resume backups":"Pause backups";
  toggle.disabled=!device||pendingBackupToggle.has(id);
  menuId=id;menuAt=Date.now();menuBtn=btn;btn.setAttribute("aria-expanded","true");rowMenu.hidden=false;
  const r=btn.getBoundingClientRect(),w=rowMenu.offsetWidth,hgt=rowMenu.offsetHeight;
  const below=r.bottom+4+hgt<=innerHeight;          /* open upwards when there is no room underneath */
  rowMenu.style.left=Math.max(8,Math.min(r.right-w,innerWidth-w-8))+"px";
  rowMenu.style.top=(below?r.bottom+4:r.top-hgt-4)+"px";
  visibleMenuItems(rowMenu)[0]?.focus({preventScroll:true});
}
/* the whole checkbox cell toggles the box (bigger touch target on phones) */
$o("#devList").addEventListener("click",e=>{const td=e.target.closest("td.c");if(td&&e.target.tagName!=="INPUT")td.querySelector("input")?.click()});
$o("#devList").addEventListener("click",e=>{const b=e.target.closest(".menu-btn");if(b){e.stopPropagation();openMenu(b)}});
rowMenu.addEventListener("click",e=>{
  const a=e.target.closest("[data-do]");if(!a)return;
  const id=menuId;closeMenu(false);
  const device=devRows.find(d=>d.id===id);
  if(!device)return;
  switch(a.dataset.do){
    case "pin": deviceTools.pin(id,!device.favourite);break;
    case "maintenance": deviceTools.maintenance(device);break;
    case "edit": editDev(id);break;
    case "backup-toggle": toggleInventoryBackups(device);break;
    case "del": delDev(id);break;
  }
});
rowMenu.addEventListener("keydown",e=>{
  const items=visibleMenuItems(rowMenu);if(!items.length)return;
  const i=items.indexOf(document.activeElement);
  if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();items[(Math.max(0,i)+(e.key==="ArrowDown"?1:items.length-1))%items.length]?.focus()}
  else if(e.key==="Home"){e.preventDefault();items[0]?.focus()}
  else if(e.key==="End"){e.preventDefault();items[items.length-1]?.focus()}
  else if(e.key==="Tab")closeMenu(false);
});
document.addEventListener("click",e=>{if(!e.target.closest("#rowMenu"))closeMenu(false)});
document.addEventListener("keydown",e=>{if(e.key==="Escape"&&menuId!=null)closeMenu(true)});
addEventListener("resize",()=>closeMenu(false));
addEventListener("scroll",()=>{if(Date.now()-menuAt>250)closeMenu(false)},true);   /* a scroll right after opening (button scrolled into view) is ignored */

/* ---- "More" menu in the page header: Export CSV and Delete all (and, on phones, Add device / Retry failed devices). ---- */
const moreBtn=$o("#moreBtn"),moreMenu=$o("#moreMenu");
const setMore=(open,focusFirst=false)=>{moreMenu.hidden=!open;moreBtn.setAttribute("aria-expanded",String(open));if(open&&focusFirst)visibleMenuItems(moreMenu)[0]?.focus({preventScroll:true})};
moreBtn.addEventListener("click",e=>{e.stopPropagation();setMore(moreMenu.hidden,true)});
moreBtn.addEventListener("keydown",e=>{if(e.key==="ArrowDown"){e.preventDefault();setMore(true,true)}});
moreMenu.addEventListener("click",e=>{const it=e.target.closest("[role=menuitem]");if(!it)return;setMore(false);if(it.dataset.proxy)$o("#"+it.dataset.proxy).click()});
moreMenu.addEventListener("keydown",e=>{
  const items=visibleMenuItems(moreMenu);if(!items.length)return;
  const i=items.indexOf(document.activeElement);
  if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();items[(Math.max(0,i)+(e.key==="ArrowDown"?1:items.length-1))%items.length]?.focus()}
  else if(e.key==="Home"){e.preventDefault();items[0]?.focus()}
  else if(e.key==="End"){e.preventDefault();items[items.length-1]?.focus()}
  else if(e.key==="Tab")setMore(false);
});
document.addEventListener("click",e=>{if(!e.target.closest(".more"))setMore(false)});
document.addEventListener("keydown",e=>{if(e.key==="Escape"&&!moreMenu.hidden){setMore(false);moreBtn.focus()}});

$("#addBtn")?.addEventListener("click",()=>openDeviceForm("add"));
if(PAGE==="devices"&&location.hash==="#add"){history.replaceState(null,"",location.pathname+location.search);$("#addBtn")?.click()}
window.editDev=id=>openDeviceForm("edit",devRows.find(d=>d.id===id));
window.openDeviceForm=openDeviceForm;
