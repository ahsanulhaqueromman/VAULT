/* VAULT - pages/radius.js
   RADIUS / AAA pages: AAA Users (/radius/users), NAS (/radius/nas) and Authentication Audit (/radius/audit).
   Loaded by presentation/templates/base.html on every screen; all scripts share one global scope (see core/helpers.js). */

/* ============================================================================
   RADIUS Admin (side menu -> RADIUS Admin): users, devices (NAS) and audit.
   Pages: presentation/templates/radius/index.html. Data: /api/radius/* (presentation/radius/views.py), administrators only.
   Buttons inside the tables use data-rad-* attributes because inline onclick is blocked by the Content-Security-Policy.
   ============================================================================ */
let radUserPage,radNasPage,radFilterTimer;
let radUsers=[],radLevels=[],radNas=[],radVendors=[],radRoles=[],radLogins=[];
let radDevices=[];          /* RADIUS devices a user can be limited to: [{name, ip, single, role}] */
/* "Device type" suggestions (Core router, ... + any custom label already in use) shared by every such
   field: typing still accepts anything, the list is only a convenience (see <datalist id="radRoleList">). */
function paintRadRoleList(){$("#radRoleList").innerHTML=radRoles.map(r=>`<option value="${esc(r)}">`).join("")}
const radShown=new Set();   /* ids of the devices whose shared secret is currently visible */
const radSecrets=new Map(); /* shared secrets fetched on request (never part of the device list): id -> secret */
let radDown="";             /* last "RADIUS database not reachable" message; pop-ups are not opened while it is set */
async function radSecret(id){
  if(!radSecrets.has(id)){
    const seq=radDirectorySeq;
    const result=await api(`/api/radius/nas/${id}/secret`,{method:"POST"});
    if(seq!==radDirectorySeq||radDown)throw new Error("The device list changed. Please try again.");
    radSecrets.set(id,result.secret);
  }
  return radSecrets.get(id);
}
const RAD_LEVEL_NOTE={"super-admin":"Full control","read-write":"Limited changes","read-only":"View only"};
const RAD_LEVEL_ICON={"super-admin":"ki-shield","read-write":"ki-edit","read-only":"ki-eye"};
const radFail=(sel,what,e)=>{radDown=e&&e.message||"The RADIUS pages could not load.";$(sel).innerHTML=errorState(`Could not load ${what}`,e)};
const radKpis=(sel,items)=>{$(sel).innerHTML=items.map(x=>`<div class="kpi${x[4]?" "+esc(x[4]):""}"><span>${esc(x[0])}</span><strong class="${esc(x[3]||"")}">${typeof x[1]==="number"?fmtNum(x[1]):esc(x[1])}</strong><small>${esc(x[2])}</small></div>`).join("")};
/* access levels are stored in lower case (the FreeRADIUS group name); shown as "Super-admin", "Read-only" */
const lvLabel=l=>l==="-"||!l?"No level":l.charAt(0).toUpperCase()+l.slice(1);
const lvOptions=()=>radLevels.map(l=>`<option value="${esc(l)}">${esc(lvLabel(l))}</option>`).join("");
const lvPill=l=>`<span class="pill lv lv-${esc(l)}">${esc(lvLabel(l))}</span>`;
const radOptions=(items)=>items.map(o=>`<option value="${esc(o.key??o)}">${esc(o.label??o)}</option>`).join("");

/* Users and NAS are separate pages. Only the newest response may enable a directory. */
let radDirectorySeq=0,radReady=false;
const radLastChecked={};
function filterDirectory(load){
  clearTimeout(radFilterTimer);
  radDirectorySeq++;
  radFilterTimer=setTimeout(load,300);
}
function beginRadLoad(prefix,add){
  clearTimeout(radFilterTimer);
  radReady=false;
  $(add).disabled=true;
  $(prefix+"Count").textContent="";
  $(prefix+"List").innerHTML=`<div class="loading-block" role="status"><span class="spin"></span>Loading…</div>`;
  return ++radDirectorySeq;
}
function paintRadDiagnostics(status){
  const messages=[];
  for(const [key,label] of [["limit_violations","Device limits"],["disabled_accepted","Deactivation"]]){
    const state=status?.[key];
    if(state==="checked"){radLastChecked[key]=new Date().toLocaleString();continue}
    if(state==="not_applicable")continue;
    messages.push(state==="unsupported"?label+" cannot be checked without device addresses in the RADIUS login log."
      :label+" could not be fully checked. Refresh to try again.");
    if(radLastChecked[key])messages.push("Last successful check at "+radLastChecked[key]+".");
  }
  const box=$("#radDiagnostics");
  box.textContent=messages.join(" ");
  box.hidden=!messages.length;
}

/* ---- RADIUS users ---- */
async function loadRadUsers(){
  const seq=beginRadLoad("#radUser","#radAddUser");
  $("#radUserKpis").replaceChildren();
  $("#radDiagnostics").hidden=true;
  $("#radLimitWarn")?.replaceChildren();
  $("#radDisabledWarn")?.replaceChildren();
  try{
    const d=await api("/api/radius/users?"+pageParams("radUsers",{q:$("#radQ").value.trim(),level:$("#radLevel").value}));
    if(seq!==radDirectorySeq)return;
    radDown="";radUserPage=d.pagination;radUsers=d.users;radLevels=d.levels;radDevices=d.devices||[];radRoles=d.roles||radRoles;radViolations=d.limit_violations||[];radDisabledOk=d.disabled_accepted||[];
    const f=$("#radLevel"),keep=f.value;
    f.innerHTML=`<option value="ALL">All access levels</option>`+lvOptions();
    f.value=radLevels.includes(keep)?keep:"ALL";
    $("#rufrm").elements.level.innerHTML=lvOptions();
    paintRadRoleList();
    paintRadDiagnostics(d.diagnostics);
    radReady=true;
    renderRadUsers();
    $("#radAddUser").disabled=false;
  }catch(e){
    if(seq!==radDirectorySeq)return;
    radReady=false;
    radUsers=[];radDevices=[];radViolations=[];radDisabledOk=[];
    radFail("#radUserList","RADIUS users",e);
  }
}
/* logins FreeRADIUS accepted on devices outside a user's allowed list (last 24 h) -> the limit is not enforced */
let radViolations=[],radDisabledOk=[];
/* deactivated users that FreeRADIUS still accepted after they were deactivated -> the deactivation is not applied */
function paintRadDisabledOk(){
  let box=$("#radDisabledWarn");
  if(!box){box=document.createElement("div");box.id="radDisabledWarn";$("#radUserList").before(box)}
  box.innerHTML=radDisabledOk.length?`<div class="rad-note"><b>Deactivation is not being enforced.</b> FreeRADIUS still accepted logins from these users after they were deactivated:
    <ul>${radDisabledOk.map(v=>`<li><b>${esc(v.username)}</b> - ${v.count} login${v.count===1?"":"s"}, last at ${esc(v.last)}</li>`).join("")}</ul>
    Ask the server administrator to verify the FreeRADIUS deactivation policy and restart the service after correcting it.</div>`:"";
}
function paintRadViolations(){
  let box=$("#radLimitWarn");
  if(!box){box=document.createElement("div");box.id="radLimitWarn";$("#radUserList").before(box)}
  box.innerHTML=(radViolations.length?`<div class="rad-note"><b>Device limits are not being enforced.</b> In the last 24 hours FreeRADIUS accepted these logins on devices the user is not allowed to use:
    <ul>${radViolations.map(v=>`<li><b>${esc(v.username)}</b> on ${esc(v.device||"unknown device")} <span class="m">(${esc(v.ip)})</span> - ${v.count} login${v.count===1?"":"s"}, last at ${esc(v.last)}</li>`).join("")}</ul>
    (An entry disappears as soon as FreeRADIUS refuses that user on that device, and after 24 hours at the latest.)<br>
    Verify that the device's source address matches its NAS entry. Ask the server administrator to check the FreeRADIUS device access policy.</div>`:"");
}
/* Status column: Active (green, glowing dot) or Deactivated (red, block icon) */
const RAD_BAN='<svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true"><circle cx="8" cy="8" r="6.2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M3.7 12.3l8.6-8.6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>';
const radStatus=off=>off?`<span class="pill rad-st off" title="FreeRADIUS refuses every login of this user">${RAD_BAN}Deactivated</span>`
  :`<span class="pill rad-st on" title="Can log in to the devices it is allowed on">Active</span>`;
function renderRadUsers(){
  if(!radReady)return;
  paintRadViolations();paintRadDisabledOk();
  const q=$("#radQ").value.trim().toLowerCase(),lv=$("#radLevel").value;
  const list=radUserPage?radUsers:radUsers.filter(u=>(lv==="ALL"||u.level===lv)&&(!q||u.username.toLowerCase().includes(q)));
  const total=radUserPage?.unfiltered??radUsers.length;
  const off=radUserPage?.inactive??radUsers.filter(u=>u.active===false).length;
  radKpis("#radUserKpis",[["RADIUS users",total,off?`${off} deactivated`:"All access levels","","ki-users"],...radLevels.map(l=>[lvLabel(l),radUserPage?.levels[l]??radUsers.filter(u=>u.level===l).length,RAD_LEVEL_NOTE[l]||"Access level","",RAD_LEVEL_ICON[l]||"ki-shield"])]);
  $("#radUserCount").textContent=`${radUserPage?.total??list.length} of ${total} users`;
  const rows=list,bar=serverBar("radUsers",radUserPage);
  $("#radUserList").innerHTML=list.length?`<div class="tbl"><table><thead><tr><th>Username</th><th class="ctr">Access level</th><th class="ctr">Can log in on</th><th class="ctr">Status</th><th class="acts">Action</th></tr></thead><tbody>`+
    rows.map(u=>{const off=u.active===false;return `<tr${off?' class="rad-off"':""}><td><span class="dn">${esc(u.username)}</span></td><td class="ctr">${lvPill(u.level)}</td><td class="ctr">${radScope(u)}</td><td class="ctr">${radStatus(off)}</td>
     <td class="acts">${actMenu(u.username,`<button class="link" type="button" data-rad-edit="${esc(u.username)}">Edit</button><button class="link${off?"":" w"}" type="button" data-rad-active="${esc(u.username)}" data-on="${off?1:0}">${off?"Activate":"Deactivate"}</button><button class="link d" type="button" data-rad-del="${esc(u.username)}">Delete</button>`)}</td></tr>`}).join("")+`</tbody></table></div>`+bar
    :`<div class="empty"><b>${total?"No matching users":"No RADIUS users yet"}</b>${total?"Try changing the search or the access level.":"Use Add user to create the first device login."}${total?"":emptyAct("Add user","#radAddUser")}</div>`;
}
/* Access is granted by device TYPE (follows the type: a device of that type added later is included at once)
   and/or by individual device. Only an explicit wildcard grants all devices. Types compare without case, like the server. */
const radDevName=ip=>(radDevices.find(d=>d.ip===ip)||{}).name||ip;
const radTypeKey=t=>String(t||"Other").trim().toLowerCase();
const radDevsOfType=t=>radDevices.filter(d=>d.single&&radTypeKey(d.role)===radTypeKey(t));
const radPlural=(n,w)=>`${n} ${w}${n===1?"":"s"}`;
/* "Can log in on" column: the types (with how many devices they cover now), then single devices */
function radScope(u){
  const types=u.types||[],ips=u.devices||[];
  if(!types.length&&!ips.length)return `<span class="none">${u.access_mode==="all"?"All devices":"No devices"}</span>`;
  const tags=types.map(t=>`<span class="tag ty" title="Every ${esc(t)}, including ones added later">${esc(t)} &middot; ${radDevsOfType(t).length}</span>`)
    .concat(ips.map(ip=>`<span class="tag" title="${esc(ip)}">${esc(radDevName(ip))}</span>`));
  const now=u.effective||[];
  const none=types.length&&!now.length?' <span class="none" title="No device of these groups is registered yet">no device yet</span>':"";
  return tags.slice(0,4).join(" ")+(tags.length>4?` <span class="none">+${tags.length-4} more</span>`:"")+none;
}
/* the "Where this user can log in" drop-down: search, "All devices", device types, individual devices.
   A device covered by a ticked type shows ticked + "via <type>" and cannot be unticked on its own.
   Network entries (10.0.0.0/24) cannot be picked one by one. */
let radAccessChanged=false;
function radPickList(access){
  radAccessChanged=false;
  $("#ruPickBody").querySelector("[data-all]").checked=access.access_mode==="all";
  const types=[...radRoles];
  (access.types||[]).forEach(t=>{if(!types.some(x=>radTypeKey(x)===radTypeKey(t)))types.push(t)});
  const wantT=new Set((access.types||[]).map(radTypeKey)),wantD=new Set(access.devices||[]);
  $("#ruPickQ").value="";
  $("#ruTypeList").innerHTML=types.map(t=>{const n=radDevsOfType(t).length;
    return `<label class="ck" data-q="${esc(t.toLowerCase())}"><input type="checkbox" data-type="${esc(t)}"${wantT.has(radTypeKey(t))?" checked":""}> <span>${esc(t)}</span><small>${n?radPlural(n,"device"):"none yet"}</small></label>`}).join("");
  $("#ruDevList").innerHTML=radDevices.length?radDevices.map(d=>`<label class="ck${d.single?"":" off"}" data-q="${esc(`${d.name} ${d.ip} ${d.role||""}`.toLowerCase())}"><input type="checkbox" value="${esc(d.ip)}" data-role="${esc(d.role||"Other")}" data-explicit="${wantD.has(d.ip)?1:0}"${d.single?"":" disabled"}> <span>${esc(d.name)}</span><small>${esc(d.ip)}${d.single?"":" (network entry)"}</small></label>`).join("")
    :'<p class="pk-none">No NAS devices yet. Add them in NAS first.</p>';
  $("#ruPick").open=false;radPickFilter();radPickPaint();
}
const radPickedTypes=()=>[...$("#ruTypeList").querySelectorAll("input[data-type]:checked")].map(i=>i.dataset.type);
/* Keep individually selected grants even if they currently overlap a group. */
const radPicked=()=>[...$("#ruDevList").querySelectorAll("input[value]")].filter(i=>i.dataset.explicit==="1").map(i=>i.value);
function radPickPaint(){
  const types=radPickedTypes(),keys=new Set(types.map(radTypeKey));
  const live=new Set();
  $("#ruDevList").querySelectorAll("input[value]").forEach(i=>{
    const lb=i.closest("label");if(lb.classList.contains("off"))return;   /* network entry: never pickable */
    const cov=keys.has(radTypeKey(i.dataset.role));
    let via=lb.querySelector(".via");
    if(cov){
      i.dataset.via="1";i.checked=true;i.disabled=true;lb.classList.add("cov");
      if(!via){via=document.createElement("span");via.className="via";lb.querySelector("span").after(via)}
      via.textContent="via "+i.dataset.role;
    }else{
      delete i.dataset.via;if(via)via.remove();
      lb.classList.remove("cov");i.disabled=false;i.checked=i.dataset.explicit==="1";
    }
    if(i.checked)live.add(i.value);
  });
  const ips=radPicked(),all=$("#ruPickBody").querySelector("[data-all]").checked;
  const parts=[...types,...(ips.length<=2?ips.map(radDevName):[radPlural(ips.length,"device")])];
  $("#ruPickTx").textContent=all?"All devices":parts.join(", ")||"No devices";
  const note=$("#ruAccessNote");
  note.classList.toggle("warn",!all&&!live.size);
  note.textContent=all?"No limit: this user can log in on every NAS device, including ones added later."
    :!parts.length?"No device access. Select devices, a group or All devices to allow login."
    :!live.size?"No device of the chosen group is registered yet, so this user cannot log in anywhere until one is added."
    :`Can log in on ${radPlural(live.size,"device")} now`+(types.length?`; new ${types.join(" / ")} devices are included automatically.`:".");
}
/* search filters both lists; a section with no match is hidden */
function radPickFilter(){
  const q=$("#ruPickQ").value.trim().toLowerCase();let shown=0;
  [["#ruTypeSec","#ruTypeList"],["#ruDevSec","#ruDevList"]].forEach(([sec,list])=>{
    let n=0;$(list).querySelectorAll("label[data-q]").forEach(lb=>{const ok=!q||lb.dataset.q.includes(q);lb.hidden=!ok;if(ok)n++});
    $(sec).hidden=!!q&&!n;shown+=n;
  });
  $("#ruPickBody").querySelector("[data-all]").closest("label").hidden=!!q;
  $("#ruPickNone").hidden=!q||!!shown;
}
$("#ruPickQ").addEventListener("input",radPickFilter);
$("#ruPickQ").addEventListener("keydown",e=>{if(e.key==="Enter")e.preventDefault()});   /* Enter must not submit the user form */
$("#ruPickBody").addEventListener("change",e=>{
  const t=e.target;if(t.id==="ruPickQ")return;
  if(t.matches("[data-all]")){
    if(t.checked){$("#ruTypeList").querySelectorAll("input:checked").forEach(i=>i.checked=false);$("#ruDevList").querySelectorAll("input[value]").forEach(i=>i.dataset.explicit="0")}
  }else{
    $("#ruPickBody").querySelector("[data-all]").checked=false;
    if(t.matches("input[value]"))t.dataset.explicit=t.checked?"1":"0";
  }
  radAccessChanged=true;
  radPickPaint();
});
document.addEventListener("click",e=>{const p=$("#ruPick");if(p.open&&!p.contains(e.target))p.open=false});   /* click outside closes the drop-down */
const rudlg=$("#rudlg"),rufrm=$("#rufrm");let radEdit=null;
function openRadUser(u){
  radEdit=u?u.username:null;rufrm.reset();const f=rufrm.elements;
  $("#ruTitle").textContent=u?"Edit RADIUS user":"Add RADIUS user";
  f.username.value=u?u.username:"";f.username.readOnly=!!u;
  const want=u?u.level:"read-only";if(radLevels.includes(want))f.level.value=want;
  f.password.required=!u;f.password.type="password";f.password.placeholder=u?"Leave empty to keep the current password":"At least 8 characters";
  rudlg.querySelector(".eye").textContent="Show";
  radPickList({access_mode:u?.access_mode,types:u&&u.types||[],devices:(u&&u.devices||[]).filter(ip=>radDevices.some(d=>d.ip===ip&&d.single))});
  rudlg.showModal();
}
$o("#radAddUser").onclick=()=>radDown?toast(radDown):openRadUser();
$o("#radUserRefresh").onclick=loadRadUsers;
$o("#radQ").oninput=$o("#radLevel").onchange=()=>{PAGES.radUsers=1;if(!radReady||radUserPage)filterDirectory(loadRadUsers);else renderRadUsers()};
rufrm.onsubmit=async e=>{
  e.preventDefault();const f=rufrm.elements;
  const b={username:f.username.value.trim(),level:f.level.value,password:f.password.value};
  if(!radEdit||radAccessChanged){
    b.devices=radPicked();b.types=radPickedTypes();
    b.access_mode=$("#ruPickBody").querySelector("[data-all]").checked?"all":(b.devices.length||b.types.length?"restricted":"none");
  }
  try{
    await api(radEdit?"/api/radius/users/"+encodeURIComponent(radEdit):"/api/radius/users",J(radEdit?"PUT":"POST",b));
    sfx.play(radEdit?"ok":"add");rudlg.close();toast(b.access_mode==="none"?"This user has no device access.":"The changes apply to the next device login.",{title:radEdit?"RADIUS user updated":"RADIUS user added"});loadRadUsers();
  }catch(err){formError(rufrm,err)}
};

/* ---- RADIUS devices (NAS) ---- */
async function loadRadNas(){
  const seq=beginRadLoad("#radNas","#radAddNas");
  $("#radReloadWarn")?.replaceChildren();
  try{
    const d=await api("/api/radius/nas?"+pageParams("radNas",{q:$("#radNasQ").value.trim(),check:new URL(location.href).searchParams.get("add")||""}));
    if(seq!==radDirectorySeq)return;
    radDown="";radNasPage=d.pagination;radNas=d.devices;radVendors=d.vendors;radRoles=d.roles||radRoles;
    /* new / removed switches only take effect after FreeRADIUS restarts: warn if the app is not allowed to restart it */
    let warn=$("#radReloadWarn");if(!warn){warn=document.createElement("div");warn.id="radReloadWarn";$("#radNasList").before(warn)}
    warn.innerHTML=d.reload_ok===false?`<div class="rad-note"><b>New NAS devices will not work until FreeRADIUS is restarted by hand.</b>
      Ask the server administrator to enable automatic updates. Until then, restart FreeRADIUS after adding or removing a NAS device.</div>`:"";
    $("#rnfrm").elements.vendor.innerHTML=radOptions(radVendors);
    paintRadRoleList();
    radReady=true;
    renderRadNas();
    $("#radAddNas").disabled=false;
    rnFromLink(d.already_registered);
  }catch(e){
    if(seq!==radDirectorySeq)return;
    radReady=false;
    radNas=[];radShown.clear();radSecrets.clear();
    radFail("#radNasList","NAS devices",e);
  }
}
function renderRadNas(){
  if(!radReady)return;
  const vendor=k=>(radVendors.find(v=>v.key===k)||{}).label||k||"-";
  const q=$("#radNasQ").value.trim().toLowerCase();
  const total=radNasPage?.unfiltered??radNas.length;
  const list=radNasPage?radNas:radNas.filter(d=>!q||`${d.name} ${d.nasname} ${vendor(d.vendor)} ${d.role||""}`.toLowerCase().includes(q));
  $("#radNasCount").textContent=`${radNasPage?.total??list.length} of ${total} devices`;
  const rows=list,bar=serverBar("radNas",radNasPage);
  $("#radNasList").innerHTML=list.length?`<div class="tbl"><table><thead><tr><th>Name</th><th class="ctr">Vendor</th><th class="ctr">Device Group</th><th class="ctr">Shared secret</th><th class="acts">Action</th></tr></thead><tbody>`+
    rows.map(d=>{const on=radShown.has(d.id);return `<tr><td><span class="dn">${esc(d.name)}</span>${d.name===d.nasname?"":`<span class="sub m">${esc(d.nasname)}</span>`}</td><td class="ctr"><select class="rad-type" data-rad-vendor="${d.id}" aria-label="Vendor of ${esc(d.name)}">${radVendors.map(v=>`<option value="${esc(v.key)}"${v.key===d.vendor?" selected":""}>${esc(v.label)}</option>`).join("")}${radVendors.some(v=>v.key===d.vendor)?"":`<option selected>${esc(vendor(d.vendor))}</option>`}</select></td>
     <td class="ctr"><input class="rad-role-edit" data-rad-role="${d.id}" list="radRoleList" autocomplete="off" maxlength="50" aria-label="Device Group of ${esc(d.name)}" value="${esc(d.role||"Other")}"></td>
     <td class="rad-sec ctr">${on?`<code>${esc(radSecrets.get(d.id)||"")}</code>`:`<span class="dots" aria-label="Hidden">&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;</span>`}<button class="link" type="button" data-rad-show="${d.id}">${on?"Hide":"Show"}</button><button class="link" type="button" data-rad-copy="${d.id}">Copy</button></td>
     <td class="acts">${actMenu(d.name,`<button class="link" type="button" data-rad-copy="${d.id}">Copy shared secret</button><button class="link d" type="button" data-rad-nasdel="${d.id}">Remove</button>`)}</td></tr>`}).join("")+`</tbody></table></div>`+bar
    :`<div class="empty"><b>${total?"No matching devices":"No NAS devices yet"}</b>${total?"Try changing the search.":"Use Add NAS to register the first switch, router, OLT or firewall."}${total?"":emptyAct("Add NAS","#radAddNas")}</div>`;
}
/* vendor / device type are changed in place; vendor applies from the next login (FreeRADIUS reads nas.type on
   every request, e.g. Huawei levels 0-3); device type is a VAULT-only grouping, nothing to reload either way */
document.addEventListener("change",async e=>{
  const sel=e.target.closest("[data-rad-vendor],[data-rad-role]");if(!sel)return;
  const isRole=sel.dataset.radRole!==undefined;
  const d=radNas.find(x=>x.id===Number(isRole?sel.dataset.radRole:sel.dataset.radVendor));if(!d)return;
  const prev=isRole?d.role:d.vendor;
  const value=isRole?sel.value.trim()||"Other":sel.value;
  if(isRole&&value===prev)return;
  try{
    await api("/api/radius/nas/"+d.id,J("PATCH",isRole?{role:value}:{vendor:value}));
    const label=isRole?value:sel.options[sel.selectedIndex].text;
    if(isRole){d.role=value;sel.value=value;if(!radRoles.includes(value)){radRoles.push(value);paintRadRoleList()}}else d.vendor=value;
    toast(`${d.name} is now "${label}".`+(isRole?"":" Applies from the next login, no restart needed."),{title:isRole?"Device Group changed":"Vendor changed"});
  }catch(err){sel.value=prev;toast(err.message,{type:"error"})}
});
const RAD_RESTART_FAILED="but the FreeRADIUS restart failed. Run: systemctl restart freeradius";
const rndlg=$("#rndlg"),rnfrm=$("#rnfrm");
$o("#radAddNas").onclick=()=>{if(radDown)return toast(radDown);rnfrm.reset();rnCount();rndlg.showModal()};
/* one device or several: comma-separated IPs and names, in the same order (the server checks them again) */
const rnList=v=>String(v||"").split(/[,;\n]+/).map(x=>x.trim()).filter(Boolean);
const RN_HELP="Separate several with commas. Empty Name uses the IPs.";
function rnCount(){
  const f=rnfrm.elements,ips=rnList(f.nasname.value),names=rnList(f.name.value),box=$("#rnCount"),btn=$("#rnSubmit");
  const dup=ips.length-new Set(ips).size;
  let text=RN_HELP,bad=false;
  if(ips.length>1||names.length>1){
    bad=names.length>0&&names.length!==ips.length;
    text=`${ips.length} IP address${ips.length===1?"":"es"} · ${names.length?names.length+" name"+(names.length===1?"":"s"):"names = the IPs"}`+
         (bad?` – give one name per IP, in the same order.`:"")+(dup?` · ${dup} listed twice (added once).`:"");
  }
  box.textContent=text;box.classList.toggle("bad",bad);
  btn.textContent=ips.length>1?`Add ${ips.length} devices`:"Add device";
}
["nasname","name"].forEach(n=>rnfrm.elements[n].addEventListener("input",rnCount));
/* "Add ... to NAS" on the Session Log (?add=IP): open Add NAS with that address filled in, once */
function rnFromLink(registered){
  const u=new URL(location.href),ip=(u.searchParams.get("add")||"").trim();if(!ip)return;
  u.searchParams.delete("add");history.replaceState(history.state,"",u.pathname+u.search+u.hash);
  if(!/^[0-9a-fA-F.:/]{2,49}$/.test(ip))return;
  if(registered||radNas.some(d=>d.nasname===ip))return toast(`${ip} is already in NAS.`,{type:"info"});
  rnfrm.reset();rnfrm.elements.nasname.value=ip;rnCount();rndlg.showModal();rnfrm.elements.name.focus();
}
$o("#radNasRefresh").onclick=loadRadNas;
$o("#radNasQ").oninput=()=>{PAGES.radNas=1;if(!radReady||radNasPage)filterDirectory(loadRadNas);else renderRadNas()};
rnfrm.onsubmit=async e=>{
  e.preventDefault();const f=rnfrm.elements;
  const b={name:f.name.value.trim(),nasname:f.nasname.value.trim(),vendor:f.vendor.value,role:f.role.value,secret:f.secret.value.trim()};
  const ips=rnList(b.nasname),names=rnList(b.name);
  if(names.length&&names.length!==ips.length){setFieldError(f.name,`You entered ${ips.length} IP address${ips.length===1?"":"es"} and ${names.length} name${names.length===1?"":"s"}. Give one name per IP, in the same order, or leave Name empty.`);return f.name.focus()}
  try{
    const r=await api("/api/radius/nas",J("POST",b));
    const added=r.added||[{id:r.id}],n=added.length;
    added.forEach(d=>{radSecrets.set(d.id,r.secret);radShown.add(d.id)});   /* show the shared secret so it can be copied to the devices */
    sfx.play(r.reloaded?"add":"warn");rndlg.close();
    const what=n===1?"The device":`All ${n} devices`;
    toast(!r.reloaded?`${n===1?"Device":n+" devices"} added, `+RAD_RESTART_FAILED:
          (r.restarted?"FreeRADIUS restarted; ":"")+`${what} can log users in right away. Configure the shared secret shown in the list on ${n===1?"the device":"each device"}.`,
          {type:r.reloaded?"success":"warning",title:r.reloaded?(n===1?"Device added":`${n} devices added`):"Added – action needed"});
    if(r.skipped&&r.skipped.length)toast(r.skipped.slice(0,6).map(x=>`${x.nasname}: ${x.reason}`).join("; ")+(r.skipped.length>6?` and ${r.skipped.length-6} more`:"")+".",
          {type:"warning",title:`${r.skipped.length} skipped`});
    loadRadNas();
  }catch(err){formError(rnfrm,err)}
};
async function radCopy(text){
  try{await navigator.clipboard.writeText(text);toast("Paste it into the RADIUS settings of the device.",{type:"info",title:"Shared secret copied"})}
  catch(e){toast("Copy is not available here. Use Show and copy it by hand.")}
}
document.addEventListener("click",async e=>{
  const t=e.target.closest("[data-rad-edit],[data-rad-del],[data-rad-active],[data-rad-show],[data-rad-copy],[data-rad-nasdel]");if(!t)return;
  const ds=t.dataset;
  if(ds.radEdit!==undefined){const u=radUsers.find(x=>x.username===ds.radEdit);if(u)openRadUser(u);return}
  if(ds.radActive!==undefined){
    const name=ds.radActive,on=ds.on==="1",send=()=>api("/api/radius/users/"+encodeURIComponent(name)+"/active",{method:"POST",body:JSON.stringify({active:on})});
    if(on){
      try{await send()}catch(err){return toast(err.message,{type:"error"})}
      sfx.play("add");toast("They can log in to their devices again with the same password, access level and devices.",{title:"RADIUS user activated"});loadRadUsers();return;
    }
    if(await confirmAction({title:"Deactivate this RADIUS user?",message:"FreeRADIUS will reject this user's next login on every device. The password, access level and devices are kept, so Activate restores the same access. A session that is already open stays until the user logs out.",detail:name,confirm:"Deactivate user",danger:false,warn:true,run:send})){sfx.play("del");toast("They can no longer log in to any network device.",{title:"RADIUS user deactivated"});loadRadUsers()}
    return;
  }
  if(ds.radDel!==undefined){
    const name=ds.radDel;
    if(await confirmAction({title:"Delete this RADIUS user?",message:"They will no longer be able to log in to the network devices.",detail:name,confirm:"Delete user",run:()=>api("/api/radius/users/"+encodeURIComponent(name),{method:"DELETE"})})){toast("The user was removed and can no longer log in to the network devices.",{title:"RADIUS user deleted"});sfx.play("del");loadRadUsers()}
    return;
  }
  const d=radNas.find(x=>x.id===Number(ds.radShow??ds.radCopy??ds.radNasdel));if(!d)return;
  if(ds.radShow!==undefined){
    if(radShown.has(d.id)){radShown.delete(d.id);radSecrets.delete(d.id)}
    else{try{await radSecret(d.id)}catch(err){return toast(err.message,{type:"error"})}radShown.add(d.id)}
    renderRadNas();return;
  }
  if(ds.radCopy!==undefined){try{radCopy(await radSecret(d.id))}catch(err){toast(err.message,{type:"error"})}return}
  let res=null;
  if(await confirmAction({title:"Remove this NAS device?",message:"FreeRADIUS will stop answering this device, so RADIUS logins on it will fail. Its local accounts still work. FreeRADIUS will restart.",detail:`${d.name} (${d.nasname})`,confirm:"Remove NAS device",run:async()=>{res=await api("/api/radius/nas/"+d.id,{method:"DELETE"})}})){
    radShown.delete(d.id);radSecrets.delete(d.id);sfx.play("del");toast(res&&res.reloaded===false?"NAS device removed, "+RAD_RESTART_FAILED:"NAS device removed. FreeRADIUS restarted.");loadRadNas();
  }
});

/* ---- Device Setup (/radius/setup): copy-ready RADIUS configuration per vendor ----
   Filled with this server's address and, on request, the chosen device's shared secret (the secret is fetched
   only when "Insert" is pressed, through the same audited endpoint as Show / Copy in NAS). */
const SU={dev:null,tab:"cisco",codes:[]};
const SU_SECRET="<SHARED-SECRET>";
const COPY_IC='<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/></svg>';
const COPY_DONE_IC='<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';
/* step = [title, explanation, code] ; code "" = text only */
const SU_VENDORS=[
  {key:"cisco",label:"Cisco",match:["cisco"],steps:v=>[
    ["RADIUS server and login order","Run in configuration mode. local = the switch's own accounts, used only when the RADIUS server cannot be reached.",
`aaa new-model
radius server VAULT
 address ipv4 ${v.server} auth-port 1812 acct-port 1813
 key ${v.secret}
aaa group server radius VAULT-GRP
 server name VAULT
aaa authentication login default group VAULT-GRP local
aaa authorization exec default group VAULT-GRP local
aaa accounting exec default start-stop group VAULT-GRP
line vty 0 15
 login authentication default
 authorization exec default`],
    ["Send RADIUS from the registered address",`Only when the switch has several addresses: requests must come from ${v.ip}, the address in NAS. Put the interface that holds it in place of Vlan1.`,
`ip radius source-interface Vlan1`],
    ["Let Read-only and Read-write see the full configuration","By default show running-config only gives the full output at privilege 15 - levels 1 and 7 see an abridged, less useful copy, even though they can read other show commands fine. view full removes that limit for exactly these two levels; configuration mode itself still needs privilege 15 (Super-admin) or 7 (Read-write - who can also change it), never 1 (Read-only, view only).",
`privilege exec level 1 show running-config view full
privilege exec level 7 show running-config view full`],
    ["Test",`Replace user / password with a VAULT RADIUS user. Super-admin gets privilege 15, Read-write 7, Read-only 1.`,
`test aaa group VAULT-GRP user password legacy
show aaa servers`]]},
  {key:"huawei",label:"Huawei",match:["huawei","huawei-3"],steps:v=>[
    ["RADIUS template","Run in system-view.",
`radius-server template VAULT
 radius-server shared-key cipher ${v.secret}
 radius-server authentication ${v.server} 1812
 radius-server accounting ${v.server} 1813
 quit`],
    ["Use it for admin logins","radius local = the switch's own accounts, used only when the RADIUS server does not answer. Newer models have vty 0 14 instead of 0 4.",
`aaa
 authentication-scheme VAULT
  authentication-mode radius local
  quit
 accounting-scheme VAULT
  accounting-mode radius
  quit
 domain default_admin
  authentication-scheme VAULT
  accounting-scheme VAULT
  radius-server VAULT
  quit
 quit
user-interface vty 0 4
 authentication-mode aaa
 quit`],
    ["Test",`Super-admin gets level 15, Read-write 2, Read-only 1. A switch that only has levels 0-3: set its vendor to "Huawei (levels 0-3 only)" in NAS.`,
`test-aaa user password radius-template VAULT`]]},
  {key:"huawei_ne",label:"Huawei NetEngine",match:[],check:true,steps:v=>[
    ["RADIUS server group","NetEngine 8000 / NE40E and other VRP 8 routers. Run in system-view. user-name original sends the name without a @domain. Put the interface that holds "+v.ip+" (the address in NAS) in place of LoopBack 0. Some versions use radius-server shared-key-cipher instead of shared-key.",
`radius-server group vault
 radius-server user-name original
 radius-server shared-key ${v.secret}
 radius-server source interface LoopBack 0
 radius-server authentication ${v.server} 1812
 radius-server accounting ${v.server} 1813
 radius-server retransmit 2 timeout 3
 quit`],
    ["Use it for admin logins","radius local = the router's own accounts, used only when the RADIUS server does not answer. VRP 8 keeps changes as a candidate configuration: nothing takes effect until commit.",
`aaa
 authentication-scheme auth-vault
  authentication-mode radius local
  quit
 accounting-scheme acct-vault
  accounting-mode radius
  quit
 domain default_admin
  authentication-scheme auth-vault
  accounting-scheme acct-vault
  radius-server group vault
  quit
 quit
user-interface vty 0 4
 authentication-mode aaa
 quit
commit`],
    ["Test","Keep your current session open and log in from a second one with a VAULT RADIUS user. Super-admin gets level 15, Read-write 2, Read-only 1. Then check the result on Authentication Audit.",
`display radius-server configuration group vault
display users`]]},
  {key:"mikrotik",label:"MikroTik",match:["mikrotik"],steps:v=>[
    ["RADIUS server and login","VAULT sends the group full, write or read; these groups exist on every RouterOS.",
`/radius add address=${v.server} secret="${v.secret}" service=login timeout=3s
/user aaa set use-radius=yes default-group=read`],
    ["Good to know","RouterOS logs in with MS-CHAPv2, answered by the NT hash VAULT stores with every password. RouterOS checks its local users first: a local user with the same name as a VAULT user hides the RADIUS one. Behind NAT, register the NAT address in NAS. RouterOS 7.15+ requires Message-Authenticator in RADIUS answers (BlastRADIUS / CVE-2024-3596) - do not disable require-message-auth on the router. If logins fail with no server error, upgrade FreeRADIUS to 3.2.5+ on the VAULT server and enable BlastRADIUS protection:",
`# On the VAULT server (not RouterOS):
sudo apt update && sudo apt install --only-upgrade freeradius
sudo bash /opt/vault/deploy/radius/enable_blastradius.sh`],
    ["Test","Log in with a VAULT RADIUS user (SSH, Winbox or web), then:",`/user active print`]]},
  {key:"fortigate",label:"FortiGate",match:["fortinet"],steps:v=>[
    ["RADIUS server",`source-ip = the address in NAS (${v.ip}).`,
`config user radius
    edit "VAULT"
        set server "${v.server}"
        set secret "${v.secret}"
        set auth-type pap
        set source-ip "${v.ip}"
    next
end`],
    ["Read-only profile","FortiGate has no read-only administrator profile by default.",
`config system accprofile
    edit "vault_ro"
        set secfabgrp read
        set ftviewgrp read
        set authgrp read
        set sysgrp read
        set netgrp read
        set loggrp read
        set fwgrp read
        set vpngrp read
        set utmgrp read
        set wifi read
    next
end`],
    ["Groups and administrators","VAULT sends the group name super_admin, rw_admin or ro_admin; each group lets those users in with the matching profile.",SU_FORTI_GROUPS("prof_admin")],
    ["Test","Keep your local admin session open while testing.",`diagnose test authserver radius VAULT pap user password`]]},
  {key:"fortiswitch",label:"FortiSwitch",match:[],steps:v=>[
    ["RADIUS server","",
`config user radius
    edit "VAULT"
        set server "${v.server}"
        set secret "${v.secret}"
        set auth-type pap
    next
end`],
    ["Profiles","FortiSwitch profile fields differ from FortiGate. vault_rw may change ports, VLANs and routing, not accounts or system settings.",
`config system accprofile
    edit "vault_ro"
        set admingrp read
        set exec-alias-grp read
        set loggrp read
        set netgrp read
        set routegrp read
        set sysgrp read
    next
    edit "vault_rw"
        set admingrp read
        set exec-alias-grp read
        set loggrp read
        set netgrp read-write
        set routegrp read-write
        set sysgrp read
    next
end`],
    ["Groups and administrators","A local account with the same name (for example admin) is always checked locally, never through RADIUS.",SU_FORTI_GROUPS("vault_rw")],
    ["Test","Keep your local admin session open while testing.",`diagnose test authserver radius VAULT pap user password`]]},
  {key:"juniper",label:"Juniper",match:["juniper"],steps:v=>[
    ["RADIUS server and login order","Configuration mode.",
`set system radius-server ${v.server} secret "${v.secret}"
set system radius-server ${v.server} source-address ${v.ip}
set system authentication-order [ radius password ]
set system accounting events [ login interactive-commands ]
set system accounting destination radius`],
    ["Template accounts","VAULT sends the account name super-user, operator or read-only; Junos logs the user in with the rights of that local template account (no password needed on it). The built-in read-only class only allows view (operational status), not view-configuration, and the built-in operator class has neither view-configuration nor configure - so a read-only user could not see the configuration at all, and a read-write user could not see or change it either. These two custom classes add exactly what each needs: read-only gets view-configuration only (full configuration, never configuration mode); read-write also gets configure (can see and change configuration, same as Cisco privilege 7 / Huawei level 2).",
`set system login class vault-read-only permissions [ view view-configuration ]
set system login class vault-read-write permissions [ view view-configuration configure ]
set system login user super-user class super-user
set system login user operator class vault-read-write
set system login user read-only class vault-read-only
commit`],
    ["Test","Log in with a VAULT RADIUS user, then:",`show system users`]]},
  {key:"bdcom",label:"BDCOM",match:["bdcom"],check:true,steps:v=>[
    ["RADIUS server and login order","Cisco-style CLI, configuration mode.",
`radius-server host ${v.server} auth-port 1812 acct-port 1813
radius-server key ${v.secret}
aaa authentication login default radius local
aaa authorization exec default radius local
aaa accounting exec default start-stop radius
line vty 0 4
 login authentication default`],
    ["Test","Log in with a VAULT RADIUS user and check the level you get. VAULT sends the Cisco privilege (15, 7 or 1); if your model ignores it, users land on its default level.",`show privilege`]]},
  {key:"vsol",label:"V-SOL",match:["vsol"],check:true,steps:v=>[
    ["Values to enter",`V-SOL OLTs set RADIUS in the web interface (System / AAA or Management / RADIUS) or the CLI, with names that differ per model. Enter these values:`,
`RADIUS server:      ${v.server}
Authentication port: 1812
Accounting port:     1813
Shared secret:       ${v.secret}
Login order:         RADIUS first, then local accounts`],
    ["Test","Log in with a VAULT RADIUS user, then check the result on Authentication Audit. Keep a local admin account in case the server cannot be reached.",""]]},
];
/* Last step of every vendor: send who-did-what to VAULT's syslog receiver (Command History). */
const SU_LOG_TITLE="Command logging (Session Log)";
const SU_LOG_FROM=v=>`VAULT accepts logs only from addresses in NAS, so send them from ${v.ip}.`;
/* MikroTik logging rules are additive, including overlapping topic lists. Do not
 * assume that the built-in remote action is unused, or rewrite anyone's rules.
 * Only offer automatic setup for a verified fresh logging configuration. */
const SU_MT_INSPECT=["Command logging: check existing Syslog first",
  "Run these read-only commands in the MikroTik terminal. If an active remote action already sends to this VAULT server on UDP 514, reuse its rules: info covers system,info and error covers system,error. Do not add a second action for the same destination. If coverage is incomplete, overlapping, disabled, invalid, filtered by regex or topic exclusions, or uses a custom prefix/format, review it manually. Keep other destinations and existing rules intact.",
  `/system logging action print detail
/system logging print detail`];
function suMikrotikLog(v){
  const validIPv4=/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(v.server)
    && v.server.split(".").every(part=>Number(part)<=255)
    && !/^(?:0|127)\./.test(v.server) && Number(v.server.split(".")[0])<224;
  const text=`Sends logins and changes (with the command on RouterOS 7); RouterOS does not log print / show commands. ${SU_LOG_FROM(v)} Use this block only for a fresh logging setup. It stops before making changes if a configured remote action, an existing logging rule using the default remote action, or the name vault is found. It also stops when reapplied. If it stops, use the inspection step and reuse an applicable existing route, or review the rules manually. No existing logging actions or rules are removed, enabled, disabled or changed.`;
  if(!validIPv4)return [SU_LOG_TITLE,text+" Enter the actual IPv4 address of the VAULT server above to generate the fresh-only block. For IPv6, hostnames or customized logging, review and configure the endpoint manually.",""];
  return [SU_LOG_TITLE,text,
`{
  :if ([:len [/system logging action find where name="vault"]] > 0) do={
    :error "VAULT logging action already exists; review existing rules"
  }
  :foreach vaultAction in=[/system logging action find where target=remote] do={
    :if ([/system logging action get $vaultAction name] != "remote") do={
      :error "Remote logging action exists; review existing routes"
    }
    :local vaultRemote [:tostr [/system logging action get $vaultAction remote]]
    :if (($vaultRemote != "0.0.0.0") && ($vaultRemote != "0.0.0.0:514")) do={
      :error "Remote logging destination exists; review existing routes"
    }
    :if ([:len [/system logging find where action="remote"]] > 0) do={
      :error "Remote logging rules exist; review existing routes"
    }
  }
  /system logging action add name=vault target=remote remote=${v.server} remote-port=514
  /system logging add topics=system,info action=vault
  /system logging add topics=system,error action=vault
  :put "VAULT logging created; check Session Log"
}`];
}
const SU_LOG={
  cisco:v=>[SU_LOG_TITLE,`Logs every configuration command with the user's name, every login, and every logout (ip ssh logging events: sent as soon as the user quits or the window is closed). ${SU_LOG_FROM(v)} Put the interface that holds it in place of Vlan1. Cisco itself logs configuration commands only: the event manager applet at the end adds show, ping, configure terminal and other view commands, and write memory / copy running-config startup-config: Backup on configuration change backs the switch up 2 minutes after that save (needs EEM 3.0 or newer: IOS 15 / IOS-XE). The applet catches view and save commands only, so a password typed in a configuration command never leaves the device in clear text (hidekeys hides it in the archive log). The part after a pipe (| include ...) is not logged: Cisco removes it before the applet sees the command. The logs go over TCP: nobody can fake this switch's address the way UDP allows.`,
`archive
 log config
  logging enable
  notify syslog contenttype plaintext
  hidekeys
  exit
 exit
login on-success log
login on-failure log
ip ssh logging events
logging source-interface Vlan1
logging trap notifications
logging host ${v.server} transport tcp port 514
event manager applet VAULT-CLI-LOG
 event cli pattern "^(show|ping|traceroute|configure|telnet|ssh|clear|debug|undebug|terminal|write|copy .*running-config .*startup-config)" sync no skip no
 action 1.0 syslog priority notifications msg "user=$_cli_username cmd=$_cli_msg"
 exit`],
  huawei:v=>[SU_LOG_TITLE,`Every command a user runs (SHELL/5/CMDRECORD) already goes to the log host; the SSH line adds logins and logouts. ${SU_LOG_FROM(v)} Only when the switch has several addresses, add: info-center loghost source <interface that holds it>.`,
`info-center enable
info-center loghost ${v.server}
info-center source SSH channel loghost log level informational`],
  huawei_ne:v=>[SU_LOG_TITLE,`Every command a user runs (SHELL/5/CMDRECORD) already goes to the log host; the SSH line adds logins and logouts. ${SU_LOG_FROM(v)} Only when the router has several addresses, add: info-center loghost source <interface that holds it>, for example LoopBack0.`,
`info-center enable
info-center loghost ${v.server}
info-center source SSH channel loghost log level informational
commit`],
  mikrotik:suMikrotikLog,
  fortigate:v=>[SU_LOG_TITLE,`Sends administrator logins and every configuration change with the user's name. ${SU_LOG_FROM(v)}`,
`config log syslogd setting
    set status enable
    set server "${v.server}"
    set port 514
    set source-ip "${v.ip}"
end
config log syslogd filter
    set severity information
end`],
  fortiswitch:v=>[SU_LOG_TITLE,`Sends administrator logins and configuration changes. ${SU_LOG_FROM(v)}`,
`config log syslogd setting
    set status enable
    set server "${v.server}"
    set port 514
end`],
  juniper:v=>[SU_LOG_TITLE,`Sends every command (show commands too), commits and logins. ${SU_LOG_FROM(v)}`,
`set system syslog host ${v.server} interactive-commands any
set system syslog host ${v.server} authorization info
set system syslog host ${v.server} change-log info
set system syslog host ${v.server} source-address ${v.ip}
commit`],
  bdcom:v=>[SU_LOG_TITLE,`Sends the switch's logs to VAULT. Whether each command is logged depends on the firmware: Session Log > Devices sending logs shows the last message from the switch, so you can see what it sends. ${SU_LOG_FROM(v)}`,
`logging on
logging ${v.server}`],
  vsol:v=>[SU_LOG_TITLE,`Set in the web interface (System / Syslog, the name differs per model). Whether logins and commands are included depends on the firmware: Session Log > Devices sending logs shows what the OLT sends. ${SU_LOG_FROM(v)}`,
`Syslog server: ${v.server}
Port:          514 (UDP)
Level:         informational`],
};
/* After command logging: hardware alarms (System Settings > Hardware alarms). Power supply, fan and temperature
   faults are logged by the device on its own; a CPU alarm needs a threshold set on the device. */
const SU_HW_TITLE="Hardware alarms (CPU threshold)";
const SU_HW={
  cisco:()=>[SU_HW_TITLE,"Power supply, fan and temperature faults already reach VAULT with the logging above. This adds a CPU alarm: a message when CPU use stays over 80% for a minute, and another when it falls under 60%. VAULT shows them in the bell and under Needs attention. Some \"fine again\" messages (for example a power supply OK again) are level 6: with logging trap notifications they are not sent, so the alarm stays until you dismiss it on the Dashboard, or use logging trap informational to send them.",
`process cpu threshold type total rising 80 interval 60 falling 60 interval 60`],
  huawei:()=>[SU_HW_TITLE,"Power supply, fan and temperature alarms already reach VAULT with the logging above. This sets the CPU alarm at 80% and its recovery at 70%. The command differs between models: if it is refused, check the CPU alarm threshold command in your model's guide (display cpu-usage configuration shows the current values).",
`set cpu-usage threshold 80 restore 70`],
  huawei_ne:()=>[SU_HW_TITLE,"Power supply, fan, temperature and CPU overload alarms are on by default on VRP 8 and reach VAULT with the logging above (hwCPUUtilizationRisingAlarm). Nothing more to set; to check the CPU alarm threshold:",
`display cpu-usage configuration`],
  juniper:v=>[SU_HW_TITLE,"Chassis messages (chassisd: power supply, fan, temperature) reach VAULT with this line. Junos has no CPU threshold message of its own, so VAULT shows no CPU alarm for Juniper.",
`set system syslog host ${v.server} daemon error
commit`],
};
const SU_SNMP_TITLE="Read-only SNMPv2c (Inventory, Uptime & Ports)";
const SU_SNMP={
  cisco:v=>[SU_SNMP_TITLE,"Allows VAULT to read system inventory, uptime, physical ports and optical power over UDP 161, restricted by ACL to VAULT only. Replace <SNMP-COMMUNITY> with your SNMPv2c profile community.",
`ip access-list standard VAULT-SNMP-ACL
 permit ${v.server}
snmp-server community <SNMP-COMMUNITY> RO VAULT-SNMP-ACL`],
  huawei:v=>[SU_SNMP_TITLE,"Read-only SNMPv2c restricted to VAULT's IP.",
`acl number 2050
 rule 5 permit source ${v.server} 0
 quit
snmp-agent
snmp-agent sys-info version v2c
snmp-agent community read cipher <SNMP-COMMUNITY> acl 2050`],
  huawei_ne:v=>[SU_SNMP_TITLE,"Read-only SNMPv2c on VRP 8 restricted to VAULT's IP.",
`acl number 2050
 rule 5 permit source ${v.server} 0
 quit
snmp-agent
snmp-agent sys-info version v2c
snmp-agent community read cipher <SNMP-COMMUNITY> acl 2050
commit`],
  juniper:v=>[SU_SNMP_TITLE,"Read-only SNMPv2c restricted to VAULT's address.",
`set snmp community <SNMP-COMMUNITY> authorization read-only
set snmp community <SNMP-COMMUNITY> clients ${v.server}/32
commit`],
  mikrotik:v=>[SU_SNMP_TITLE,"Read-only SNMPv2c community restricted to VAULT's IP.",
`/snmp community add name=<SNMP-COMMUNITY> addresses=${v.server}/32 read-access=yes write-access=no
/snmp set enabled=yes`],
  fortigate:v=>[SU_SNMP_TITLE,"Read-only SNMPv2c community restricted to VAULT's address.",
`config system snmp sysinfo
    set status enable
end
config system snmp community
    edit 1
        set name "<SNMP-COMMUNITY>"
        config hosts
            edit 1
                set ip ${v.server} 255.255.255.255
            next
        end
        set query-v1-status disable
        set query-v2c-status enable
        set trap-v1-status disable
        set trap-v2c-status disable
    next
end`],
  fortiswitch:v=>[SU_SNMP_TITLE,"Read-only SNMPv2c community restricted to VAULT's address.",
`config system snmp sysinfo
    set status enable
end
config system snmp community
    edit 1
        set name "<SNMP-COMMUNITY>"
        config hosts
            edit 1
                set ip ${v.server} 255.255.255.255
            next
        end
        set query-v2c-status enable
    next
end`],
  bdcom:v=>[SU_SNMP_TITLE,"Read-only SNMPv2c on BDCOM switches and OLTs.",
`snmp-server community <SNMP-COMMUNITY> ro`],
  vsol:v=>[SU_SNMP_TITLE,"Enable SNMPv2c read-only in the OLT web interface (System / SNMP).",
`SNMP version:  v2c
RO community:  <SNMP-COMMUNITY>
Allowed host:  ${v.server}`],
};
function SU_FORTI_GROUPS(rw){
  const grp=(name,match)=>`    edit "${name}"
        set member "VAULT"
        config match
            edit 1
                set server-name "VAULT"
                set group-name "${match}"
            next
        end
    next`;
  const adm=(name,prof)=>`    edit "${name}"
        set remote-auth enable
        set wildcard enable
        set remote-group "${name}"
        set accprofile "${prof}"
    next`;
  return `config user group
${grp("vault-super","super_admin")}
${grp("vault-rw","rw_admin")}
${grp("vault-ro","ro_admin")}
end
config system admin
${adm("vault-super","super_admin")}
${adm("vault-rw",rw)}
${adm("vault-ro","vault_ro")}
end`;
}
async function loadRadSetup(){
  const tabs=$("#suTabs"),body=$("#suBody");
  tabs.hidden=true;tabs.replaceChildren();body.removeAttribute("role");body.removeAttribute("aria-labelledby");body.removeAttribute("tabindex");
  try{
    const d=await api("/api/radius/nas");radDown="";radNas=d.devices;radVendors=d.vendors;radRoles=d.roles||radRoles;
    const sel=$("#suDev"),keep=sel.value;
    sel.innerHTML=`<option value="">Choose a device from NAS…</option>`+radNas.map(n=>`<option value="${n.id}">${esc(n.name)} (${esc(n.nasname)})</option>`).join("");
    sel.value=radNas.some(n=>String(n.id)===keep)?keep:"";
    if(!$("#suServer").value)$("#suServer").value=location.hostname;
    tabs.innerHTML=SU_VENDORS.map(x=>`<button type="button" class="chip" id="suTab-${x.key}" role="tab" aria-controls="suBody" aria-selected="false" tabindex="-1" data-su-tab="${x.key}">${esc(x.label)}</button>`).join("");
    tabs.hidden=false;body.setAttribute("role","tabpanel");body.tabIndex=0;
    suPickDevice();
  }catch(e){
    tabs.hidden=true;tabs.replaceChildren();
    radNas=[];SU.dev=null;$("#suDev").innerHTML='<option value="">Choose a device from NAS&hellip;</option>';
    $("#suSecret").value="";$("#suSecretBtn").disabled=true;$("#suNote").textContent="";
    body.removeAttribute("role");body.removeAttribute("aria-labelledby");body.removeAttribute("tabindex");
    radFail("#suBody","the device list",e)
  }
}
function suPickDevice(){
  SU.dev=radNas.find(n=>String(n.id)===$("#suDev").value)||null;
  $("#suSecret").value="";$("#suSecretBtn").disabled=!SU.dev;
  if(SU.dev){
    const role=(SU.dev.role||"").toLowerCase(),v=SU.dev.vendor;
    const hit=v==="fortinet"&&role.includes("switch")?"fortiswitch":(SU_VENDORS.find(x=>x.match.includes(v))||{}).key;
    if(hit)SU.tab=hit;
  }
  suRender();
}
function suRender(){
  const tabs=$("#suTabs");
  if(tabs.hidden)return;
  const server=$("#suServer").value.trim()||"<RADIUS-SERVER>",secret=$("#suSecret").value.trim()||SU_SECRET;
  const ip=SU.dev?SU.dev.nasname:"<DEVICE-IP>",vendor=SU_VENDORS.find(x=>x.key===SU.tab)||SU_VENDORS[0];
  tabs.querySelectorAll("[data-su-tab]").forEach(b=>{
    const on=b.dataset.suTab===vendor.key;
    b.classList.toggle("on",on);b.setAttribute("aria-selected",String(on));b.tabIndex=on?0:-1;
  });
  $("#suBody").setAttribute("aria-labelledby","suTab-"+vendor.key);
  $("#suNote").textContent=!SU.dev?"Choose the device first: it must be in NAS with the address its requests come from (behind NAT: the NAT address).":
    secret===SU_SECRET?`Press Insert to put ${SU.dev.name}'s shared secret into the commands, or leave ${SU_SECRET} and paste it yourself.`:"";
  SU.codes=[];
  const lang=vendor.key==="vsol"?"Values":`${vendor.label} CLI`;
  const log=SU_LOG[vendor.key],hw=SU_HW[vendor.key],snmp=SU_SNMP[vendor.key];
  const steps=[...vendor.steps({server,secret,ip}),...(vendor.key==="mikrotik"?[SU_MT_INSPECT]:[]),...(log?[log({server,ip})]:[]),...(hw?[hw({server,ip})]:[]),...(snmp?[snmp({server,ip})]:[])].map(([title,text,code])=>{
    const i=code?SU.codes.push(code)-1:-1;
    return `<li class="su-step"><div class="su-h"><h4>${esc(title)}</h4></div>
      ${text?`<p>${esc(text)}</p>`:""}
      ${code?`<div class="su-code"><div class="su-code-top"><span class="su-lang">${esc(lang)}</span><button class="su-cp" type="button" data-su-copy="${i}">${COPY_IC}Copy</button></div><pre>${esc(code)}</pre></div>`:""}</li>`}).join("");
  $("#suBody").innerHTML=`<div class="card su-steps-card">
    ${vendor.check?`<div class="rad-note"><b>Check these commands against your firmware.</b> ${esc(vendor.label)} command names differ between models and software versions; the values (server, ports, secret, login order) are what matters.</div>`:""}
    <ol class="su-steps">${steps}</ol>
    <p class="su-foot"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg><span>Keep a local admin account on the device for when the server cannot be reached, never give a VAULT user the same name as a local account, and check each first login on Authentication Audit.</span></p></div>`;
}
$o("#suDev").addEventListener("change",suPickDevice);
$o("#suServer").addEventListener("input",suRender);
$o("#suSecret").addEventListener("input",suRender);
$o("#suTabs").addEventListener("click",e=>{const b=e.target.closest("[data-su-tab]");if(b){SU.tab=b.dataset.suTab;suRender()}});
$o("#suTabs").addEventListener("keydown",e=>{
  const buttons=[...e.currentTarget.querySelectorAll("[data-su-tab]")],i=buttons.indexOf(e.target);
  if(i<0)return;
  const next=e.key==="ArrowRight"?(i+1)%buttons.length:e.key==="ArrowLeft"?(i+buttons.length-1)%buttons.length:
    e.key==="Home"?0:e.key==="End"?buttons.length-1:null;
  if(next===null)return;
  e.preventDefault();SU.tab=buttons[next].dataset.suTab;suRender();buttons[next].focus();
});
$o("#suSecretBtn").addEventListener("click",async()=>{
  if(!SU.dev)return;
  try{$("#suSecret").value=await radSecret(SU.dev.id);suRender()}catch(err){toast(err.message,{type:"error"})}
});
$o("#suBody").addEventListener("click",async e=>{
  const b=e.target.closest("[data-su-copy]");if(!b)return;
  const text=SU.codes[Number(b.dataset.suCopy)]||"";
  let ok=false;
  try{await navigator.clipboard.writeText(text);ok=true}
  catch(err){const t=document.createElement("textarea");t.value=text;t.style.cssText="position:fixed;opacity:0";document.body.append(t);t.select();try{ok=document.execCommand("copy")}catch(x){}t.remove()}
  if(ok){b.classList.add("done");b.innerHTML=COPY_DONE_IC+"Copied";setTimeout(()=>{if(b.isConnected){b.classList.remove("done");b.innerHTML=COPY_IC+"Copy"}},1600)}
  else toast("Copy is not available here. Select the text and press Ctrl+C.",{type:"warning",title:"Copy failed"});
});

/* ---- Authentication Audit: the period summary and every device login (changes on the RADIUS pages
   are in Activity Logs > Administrative audit trail) ---- */
let radLoggingOn=true,radSummary=null,radAuditSeq=0,radAuditAnchor=null,radAuditMeta={total:0,page:1,pages:1,size:10};
async function loadRadAudit(){
  const seq=++radAuditSeq,q=($("#radLoginQ")?.value||"").trim(),res=$("#radLoginRes")?.value||"ALL";
  $("#radLoginList").setAttribute("aria-busy","true");
  $("#radLoginCount").textContent="Loading logins…";
  try{const d=await api("/api/radius/audit?"+new URLSearchParams({...periodQuery("#radAuditHours"),
    page:PAGES.radLogins,size:SIZES.radLogins,...(radAuditAnchor!==null?{anchor:radAuditAnchor}:{}),
    ...(q?{q}:{}),...(res!=="ALL"?{result:res}:{})}));
    if(seq!==radAuditSeq)return;
    radLogins=d.logins;radLoggingOn=d.device_logging!==false;
    radAuditMeta=d.pagination;radAuditAnchor=radAuditMeta.anchor;PAGES.radLogins=radAuditMeta.page;
    radSummary=d.summary?{...d.summary,label:(d.period&&d.period.label)||""}:null;
    renderRadSummary();renderRadLogins()}
  catch(e){if(seq!==radAuditSeq)return;radFail("#radLoginList","the RADIUS audit log",e);$("#radLoginCount").textContent="Could not load logins";{const el=$("#radAuditKpis");if(el)el.innerHTML=""}}
  finally{if(seq===radAuditSeq)$("#radLoginList").removeAttribute("aria-busy")}
}
/* ---- summary of the chosen period ---- */
function renderRadSummary(){
  const s=radSummary;if(!s||!$("#radAuditKpis"))return;
  const per=s.label||"",rate=s.total?Math.round(s.accepted*100/s.total):0;
  radKpis("#radAuditKpis",[
    ["Login attempts",s.total,`Accepted ${per}, failed in the last 24 hours`,"","ki-login"],
    ["Successful",s.accepted,s.total?`Accepted logins ${per}`:"No attempts","g","ki-check"],
    ["Failed",s.rejected,s.rejected?"Last 24 hours: wrong password, not allowed or unknown user":"No failed logins in the last 24 hours",s.rejected?"bad":"","ki-warn"],
    ["Users",s.users,"Different usernames that tried","","ki-users"],
    ["Devices",s.device_logging?s.devices:"-",s.device_logging?"Different devices logged in to":"Device not recorded yet","","ki-server"]]);
}
function resetRadAudit(){
  clearTimeout(radLoginT);PAGES.radLogins=1;radAuditAnchor=null;return loadRadAudit();
}
periodPicker("#radAuditHours",resetRadAudit);
/* search runs on the server (user, device IP, or a device name from NAS / Device Inventory) */
let radLoginT=0;
$("#radLoginQ")?.addEventListener("input",()=>{clearTimeout(radLoginT);radAuditSeq++;radAuditAnchor=null;PAGES.radLogins=1;radLoginT=setTimeout(resetRadAudit,350)});
$("#radLoginRes")?.addEventListener("change",resetRadAudit);
const radAccepted=r=>/accept/i.test(r.reply||"");
function renderRadLogins(){
  $("#radLoginNote").innerHTML=radLoggingOn?"":`<div class="rad-note"><b>The device is not recorded yet.</b> FreeRADIUS's standard login table stores only the user, result and time.
    Ask the server administrator to enable device logging for future sign-ins. Older entries will keep an empty Device column.</div>`;
  const res=$("#radLoginRes")?.value||"ALL";
  const list=radLogins;
  const q=($("#radLoginQ")?.value||"").trim();
  $("#radLoginCount").textContent=radAuditMeta.total?`${fmtNum(radAuditMeta.total)} attempt${radAuditMeta.total===1?"":"s"}`:"";
  if(!list.length){$("#radLoginList").innerHTML=`<div class="empty"><b>${q||res!=="ALL"?"No matching logins":"No device logins recorded yet"}</b>${q||res!=="ALL"?"Try another user, device name or IP.":"Logins appear here when users sign in to the network devices."}</div>`;return}
  const rows=list,bar=pagerBar("radLogins",radAuditMeta);
  morph($("#radLoginList"),`<div class="tbl"><table><thead><tr><th>Time</th><th>User</th><th>Device</th><th class="ctr">From</th><th class="ctr">Result</th></tr></thead><tbody>`+
    rows.map(r=>`<tr data-key="${esc(r.id)}"><td class="when">${fmtWhen(r.ts)}</td><td><strong>${esc(r.username||"-")}</strong></td>
      <td>${r.nas_ip||r.device?`<span class="dn">${esc(r.device||r.nas_ip)}</span>${[r.device&&r.device!==r.nas_ip?r.nas_ip:"",r.station].filter(Boolean).length?`<span class="sub m">${esc([r.device&&r.device!==r.nas_ip?r.nas_ip:"",r.station].filter(Boolean).join(" · "))}</span>`:""}`:'<span class="none">Not recorded</span>'}</td>
      <td class="ctr">${r.from_ip?`<span class="m">${esc(r.from_ip)}</span>`:'<span class="none">-</span>'}</td>
      <td class="ctr"><span class="pill ${radAccepted(r)?"UP":"DOWN"}">${radAccepted(r)?"Accepted":"Rejected"}</span></td></tr>`).join("")+`</tbody></table></div>`+bar);
}
$o("#radAuditRefresh").onclick=resetRadAudit;
