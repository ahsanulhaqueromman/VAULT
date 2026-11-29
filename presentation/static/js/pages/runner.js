/* VAULT - pages/runner.js
   Command Runner page (/commands): run read-only show / display commands on many devices at once.
   Data: GET /api/devices (pick list), POST /api/operations/runs (start), GET /api/operations/runs[/<id>].
   The server refuses any command that is not read-only before it connects. Loaded on every screen. */

let rnDevices=[],rnSel=new Set(),rnTimer=0,rnJob=null;
const RN_PRESETS=[
  ["Version","show version"],["Interfaces (Cisco)","show ip interface brief"],["Interfaces (Huawei)","display interface brief"],
  ["Neighbors (CDP/LLDP)","show lldp neighbors"],["Huawei LLDP","display lldp neighbor brief"],["Routes summary","show ip route summary"],
  ["BGP summary","show ip bgp summary"],["Uptime / clock","show clock"],["Junos interfaces","show interfaces terse"]];

async function loadRunner(){
  try{rnDevices=await api("/api/devices");renderRnDevices()}
  catch(e){$("#rnDevices").innerHTML=errorState("Could not load the devices",e)}
  loadRnHistory();
}
$o("#rnRefresh").onclick=loadRunner;
$o("#rnQ").oninput=renderRnDevices;
$o("#rnPresets").innerHTML=RN_PRESETS.map(([l,c])=>`<button class="b" type="button" data-rn-preset="${esc(c)}">${esc(l)}</button>`).join("");

function rnShown(){
  const q=$("#rnQ").value.trim().toLowerCase();
  return rnDevices.filter(d=>!q||`${d.name} ${d.ip} ${d.device_type}`.toLowerCase().includes(q));
}
function renderRnDevices(){
  const shown=rnShown(),cap=400;
  $("#rnDevices").innerHTML=shown.length?shown.slice(0,cap).map(d=>`<label><input type="checkbox" data-rn-dev="${d.id}"${rnSel.has(d.id)?" checked":""}><span>${esc(d.name||d.ip)}</span><small>${esc(d.ip)}</small></label>`).join("")
    +(shown.length>cap?`<p class="d" style="padding:8px 12px">${shown.length-cap} more: narrow the filter.</p>`:""):'<div class="empty">No device matches.</div>';
  $("#rnSelCount").textContent=`${rnSel.size} selected`;
}
$o("#rnAll").onclick=()=>{rnShown().slice(0,400).forEach(d=>rnSel.add(d.id));renderRnDevices()};
$o("#rnNone").onclick=()=>{rnSel.clear();renderRnDevices()};
document.addEventListener("change",e=>{
  const c=e.target.closest("[data-rn-dev]");if(!c)return;
  const id=+c.dataset.rnDev;c.checked?rnSel.add(id):rnSel.delete(id);$("#rnSelCount").textContent=`${rnSel.size} selected`;
});

$o("#rnRun").onclick=async()=>{
  const cmds=$("#rnCmds").value,btn=$("#rnRun");
  if(!rnSel.size){toast("Select at least one device.",{type:"error"});return}
  btn.disabled=true;
  try{const r=await api("/api/operations/runs",J("POST",{ids:[...rnSel],commands:cmds}));pollRun(r.id);toast("Run started.",{type:"success"})}
  catch(e){toast(e.message,{type:"error"})}
  finally{btn.disabled=false}
};

async function pollRun(id){
  clearTimeout(rnTimer);
  try{rnJob=await api(`/api/operations/runs/${encodeURIComponent(id)}`);renderRun()}
  catch(e){$("#rnResult").innerHTML=errorState("Could not load the run",e);return}
  if(!rnJob.finished)rnTimer=setTimeout(()=>pollRun(id),2000);else loadRnHistory();
}

function renderRun(){
  const j=rnJob,failed=j.results.filter(r=>!r.ok).length;
  const head=`<div class="title"><div><h2 class="h2">Run ${esc(j.id)} <span class="d">${esc(fmtBdDateTime(j.created))} · by ${esc(j.started_by)}</span></h2>
    <p class="d">${j.finished?"Finished":"Running"}: ${j.done} of ${j.total} devices${failed?`, ${failed} with errors`:""}. Commands: ${j.commands.map(c=>`<code class="cmd">${esc(c)}</code>`).join(" ")}</p></div>
    <div class="tacts"><button class="b" type="button" data-rn-export>Download as text</button></div></div>`;
  const body=j.results.map(r=>`<div class="card"><div><strong>${esc(r.name||r.ip)}</strong> <span class="d m">${esc(r.ip)}</span> <span class="pill sm st-${r.ok?"ok":"failed"}">${r.ok?"OK":"Error"}</span></div>
    ${r.error?`<p class="why-t">${esc(r.error)}</p>`:""}
    ${r.outputs.map(o=>`<details class="rn-out"${j.results.length<=3?" open":""}><summary>${esc(o.command)}${o.error?` <span class="pill sm st-failed">${esc(o.error)}</span>`:""}</summary><pre>${esc(o.output??"(no output)")}</pre></details>`).join("")}</div>`).join("");
  morph($("#rnResult"),head+(body||'<div class="loading-block"><span class="spin"></span>Waiting for the first device…</div>'));
}
document.addEventListener("click",e=>{
  let b;
  if((b=e.target.closest("[data-rn-preset]"))){const t=$("#rnCmds");t.value=(t.value.trim()?t.value.trim()+"\n":"")+b.dataset.rnPreset;return}
  if((b=e.target.closest("[data-rn-open]"))){pollRun(b.dataset.rnOpen);$("#rnResult").scrollIntoView({behavior:"smooth"});return}
  if(e.target.closest("[data-rn-export]")&&rnJob){
    const text=rnJob.results.map(r=>`##### ${r.name||r.ip} (${r.ip})\n`+(r.error?`ERROR: ${r.error}\n`:"")
      +r.outputs.map(o=>`--- ${o.command}\n${o.output??""}${o.error?"\nERROR: "+o.error:""}`).join("\n")).join("\n\n");
    const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([text],{type:"text/plain"}));
    a.download=`command-run-${rnJob.id}.txt`;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  }
});

async function loadRnHistory(){
  try{
    const runs=await api("/api/operations/runs");
    $("#rnHistory").innerHTML=runs.length?`<div class="tbl"><table><thead><tr><th>Started</th><th>By</th><th>Commands</th><th>Devices</th><th></th></tr></thead><tbody>${runs.map(r=>`<tr>
      <td class="m">${esc(fmtBdDateTime(r.created))}</td><td>${esc(r.started_by)}</td>
      <td>${r.commands.map(c=>`<code class="cmd">${esc(c)}</code>`).join(" ")}</td>
      <td>${r.done}/${r.total}${r.failed?` <span class="pill sm st-failed">${r.failed} errors</span>`:""}${r.finished?"":' <span class="pill sm st-info">running</span>'}</td>
      <td><button class="b" type="button" data-rn-open="${esc(r.id)}">Open</button></td></tr>`).join("")}</tbody></table></div>`:'<div class="empty">No runs yet.</div>';
  }catch(e){$("#rnHistory").innerHTML=errorState("Could not load recent runs",e)}
}
