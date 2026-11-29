/* VAULT - pages/health.js
   Device Health page (/health): CPU load and power-supply state of every device, newest reading each.
   Data: GET /api/operations/health; "Check all devices now" = POST /api/operations/health (operators).
   Refreshes every 5 s while a check runs. Loaded by presentation/templates/base.html on every screen. */

let hlData=null,hlTimer=0;
PAGES.health=1;SIZES.health=SIZES.health||10;REDRAW.health=()=>renderHealth();
const HL_LABEL={ok:"Healthy",warning:"High CPU",critical:"Critical",unknown:"Not recognised",unreachable:"Unreachable",unchecked:"Not checked"};
const PSU_LABEL={ok:"OK",failed:"Failed",absent:"Empty slot"};
const typeLabel=t=>(VENDORS[t]||{}).label||t;      /* VENDORS: pages/devices.js (vendor_meta from the server) */

async function loadHealth(){
  clearTimeout(hlTimer);
  try{hlData=await api("/api/operations/health");renderHealth()}
  catch(e){$("#hlKpis").innerHTML="";$("#hlList").innerHTML=errorState("Could not load device health",e)}
  if(hlData&&hlData.polling)hlTimer=setTimeout(()=>{if(!document.hidden)loadHealth()},5000);
}
$o("#hlRefresh").onclick=loadHealth;
$o("#hlQ").oninput=()=>{PAGES.health=1;renderHealth()};
$o("#hlOnly").onchange=()=>{PAGES.health=1;renderHealth()};
$o("#hlPoll").onclick=async()=>{
  try{await api("/api/operations/health",J("POST",{}));toast("Health check started: every device is read over SSH in the background.",{type:"success"});loadHealth()}
  catch(e){toast(e.message,{type:"error"})}
};

function cpuBar(cpu){
  if(cpu==null)return '<span class="d">-</span>';
  const t=hlData.thresholds,cls=cpu>=t.critical?"crit":cpu>=t.warning?"warn":"";
  return `<div class="cpu ${cls}" title="CPU ${cpu}% (warning at ${t.warning}%, critical at ${t.critical}%)"><span class="track"><i style="width:${Math.max(2,cpu)}%"></i></span><b>${cpu}%</b></div>`;
}
const psuList=ps=>ps.length?`<div class="psus">${ps.map(p=>`<span class="pill sm st-${p.state==="failed"?"failed":p.state==="absent"?"absent":"ok"}">${esc(p.name)}: ${PSU_LABEL[p.state]||esc(p.state)}</span>`).join("")}</div>`:'<span class="d">-</span>';

function renderHealth(){
  if(!hlData)return;
  const t=hlData.totals,all=hlData.devices.length;
  morph($("#hlKpis"),
    `<div class="kpi"><small>Healthy</small><strong class="g">${fmtNum(t.ok)}</strong><span class="d">of ${fmtNum(all)} devices</span></div>
     <div class="kpi"><small>Critical</small><strong class="${t.critical?"r":""}">${fmtNum(t.critical)}</strong><span class="d">Failed power supply or CPU ≥ ${hlData.thresholds.critical}%</span></div>
     <div class="kpi"><small>High CPU</small><strong class="${t.warning?"w":""}">${fmtNum(t.warning)}</strong><span class="d">CPU ≥ ${hlData.thresholds.warning}%</span></div>
     <div class="kpi"><small>Unreachable</small><strong class="${t.unreachable?"r":""}">${fmtNum(t.unreachable)}</strong><span class="d">SSH login or command failed</span></div>
     <div class="kpi"><small>Not checked yet</small><strong>${fmtNum(t.unchecked+t.unknown)}</strong><span class="d">${hlData.polling?"A check is running now…":"Includes unsupported device types"}</span></div>`);
  const q=$("#hlQ").value.trim().toLowerCase(),only=$("#hlOnly").checked;
  const rows=hlData.devices.filter(d=>(!q||`${d.name} ${d.ip} ${d.type}`.toLowerCase().includes(q))
    &&(!only||["critical","warning","unreachable"].includes(d.status)));
  $("#hlNote").textContent=hlData.polling?"Checking devices…":"";
  if(!rows.length){$("#hlList").innerHTML=`<div class="empty">${all?"No device matches the filter.":"No devices in the inventory yet."}</div>`;return}
  const {rows:page,bar}=paginate("health",rows);
  morph($("#hlList"),`<div class="tbl"><table><thead><tr><th>Device</th><th>Status</th><th>CPU (1 min)</th><th>Power supplies</th><th>Checked</th><th class="op"></th></tr></thead><tbody>${page.map(d=>`<tr data-key="${d.id}">
      <td><a class="link" href="/devices/${d.id}"><strong>${esc(d.name||d.ip)}</strong></a><div class="sub m">${esc(d.ip)} · ${esc(typeLabel(d.type))}</div></td>
      <td><span class="pill st-${esc(d.status)}">${HL_LABEL[d.status]||esc(d.status)}</span>${d.error?`<div class="why-t">${esc(d.error)}</div>`:""}${d.supported?"":`<div class="why-t">No health commands for this device type</div>`}</td>
      <td>${cpuBar(d.cpu)}</td><td>${psuList(d.psus||[])}</td>
      <td class="m">${d.checked_at?esc(fmtBdDateTime(d.checked_at)):"-"}</td>
      <td class="op">${d.supported?`<button class="b" type="button" data-hl-one="${d.id}">Check now</button>`:""}</td></tr>`).join("")}</tbody></table></div>${bar}`);
}
document.addEventListener("click",async e=>{
  const b=e.target.closest("[data-hl-one]");if(!b)return;
  b.disabled=true;b.textContent="Checking…";
  try{await api("/api/operations/health",J("POST",{ids:[+b.dataset.hlOne]}));setTimeout(loadHealth,1500)}
  catch(err){toast(err.message,{type:"error"});b.disabled=false;b.textContent="Check now"}
});
