/* VAULT - pages/compliance.js
   Compliance page (/compliance): runs /api/compliance (every enabled rule on the newest saved configuration of
   every device) and shows the score, each rule with the devices that break it, and the devices with the most
   problems. Administrators add, change, turn off and delete rules (/api/compliance/rules) and add examples.
   Loaded by presentation/templates/base.html on every screen; all scripts share one global scope (see core/helpers.js). */

let cpData=null;
const cpIsAdmin=()=>document.body.classList.contains("r-admin");
const cpKind=k=>k==="must"?"Must have":"Must not have";
async function loadCompliance(){
  const run=$("#cpRun");run.disabled=true;
  if(!cpData)$("#cpRules").innerHTML='<div class="loading-block" role="status"><span class="spin"></span>Checking configurations…</div>';
  try{cpData=await api("/api/compliance");cpRender()}
  catch(err){$("#cpRules").innerHTML=errorState("Could not run the compliance check",err)}
  finally{run.disabled=false}
}
function cpRuleHTML(r){
  const off=!r.enabled,bad=r.failed>0;
  const state=off?'<span class="tag">Off</span>'
    :!r.applies?'<span class="tag">No device</span>'
    :bad?`<span class="pill FAILED">${r.failed} failing</span>`:'<span class="pill SUCCESS">All pass</span>';
  const facts=`<span class="cp-rule"><b>${esc(cpKind(r.kind))}</b> <code>${esc(r.text)}</code>${r.applies_if?` <span class="t">only with</span> <code>${esc(r.applies_if)}</code>`:""}</span>`;
  const count=off?"":`<span class="t">${r.applies} device${r.applies===1?"":"s"} checked, ${r.passed} pass</span>`;
  const acts=cpIsAdmin()?`<span class="cp-acts"><button class="link" type="button" data-cp="edit" data-id="${r.id}">Edit</button><button class="link" type="button" data-cp="toggle" data-id="${r.id}">${off?"Turn on":"Turn off"}</button><button class="link d" type="button" data-cp="del" data-id="${r.id}">Delete</button></span>`:"";
  const list=bad&&!off?`<details class="cp-fail"><summary>Show the ${r.failed} device${r.failed===1?"":"s"}${r.failed>r.failing.length?` (first ${r.failing.length})`:""}</summary>`+
    r.failing.map(f=>`<div class="cfg-dev"><div class="cfg-dh"><button class="link" type="button" data-cp="view" data-d="${esc(f.device)}" data-f="${esc(f.file)}">${esc(f.device)}</button><span class="t">${r.kind==="must"?"line is missing":`${f.lines.length} line${f.lines.length===1?"":"s"} found`} &middot; backup ${esc(fmtBdDateTime(f.time))}</span></div>`+
      (f.lines.length?`<pre class="cfg-lines">${f.lines.map(l=>`<span class="ln">${l.n}</span>${esc(l.text)||" "}`).join("\n")}</pre>`:"")+`</div>`).join("")+`</details>`:"";
  return `<div class="group cp-item${off?" is-off":bad?" is-bad":""}"><h3>${state}<span class="cp-name">${esc(r.name)}</span>${acts}</h3><div class="cp-body">${facts}${count}${list}</div></div>`;
}
function cpRender(){
  const d=cpData;
  $("#cpWhen").textContent=d.rules.length?`Checked ${fmtBdDateTime(d.checked_at)}: the newest saved configuration of every device.`+(d.partial?" The check stopped early to keep the server responsive, so some devices were not checked.":""):"";
  $("#cpKpis").innerHTML=d.rules.length?
    `<div class="kpi"><small>Score</small><strong>${d.score===null?"-":d.score+"%"}</strong></div>`+
    `<div class="kpi"><small>Devices checked</small><strong>${d.devices.toLocaleString()}</strong></div>`+
    `<div class="kpi"><small>Compliant</small><strong>${d.compliant.toLocaleString()}</strong></div>`+
    `<div class="kpi"><small>Not compliant</small><strong${d.failing_devices?' class="bad"':""}>${d.failing_devices.toLocaleString()}</strong></div>`:"";
  if(!d.rules.length){
    $("#cpRules").innerHTML=`<div class="empty"><b>No rules yet</b>${cpIsAdmin()?"Add a rule, or start from the examples (Telnet off, HTTP server off, syslog and NTP set, no public SNMP community).":"An administrator adds the rules that saved configurations must follow."}${cpIsAdmin()?'<div class="empty-act"><button class="b p" type="button" data-cp="examples">Example rules</button></div>':""}</div>`;
    $("#cpWorst").innerHTML="";return;
  }
  const order=[...d.rules].sort((a,b)=>(!a.enabled)-(!b.enabled)||b.failed-a.failed||a.name.localeCompare(b.name));
  $("#cpRules").innerHTML=order.map(cpRuleHTML).join("");
  $("#cpWorst").innerHTML=d.worst.length?`<div class="card cp-worst"><h2 class="cp-h">Devices with the most problems</h2><div class="tbl"><table><thead><tr><th>Device</th><th>Rules broken</th><th>Which</th></tr></thead><tbody>`+
    d.worst.map(w=>`<tr><td><button class="link" type="button" data-cp="view" data-d="${esc(w.device)}" data-f="${esc(w.file)}">${esc(w.device)}</button></td><td>${w.failed}</td><td>${w.rules.map(esc).join(", ")}</td></tr>`).join("")+
    `</tbody></table></div>${d.failing_devices>d.worst.length?`<p class="t">and ${d.failing_devices-d.worst.length} more</p>`:""}</div>`:"";
}
/* ---- add / edit a rule (administrators) ---- */
const crdlg=$o("#crdlg"),crfrm=$o("#crfrm");let crEdit=null;
function cpOpenRule(r){
  crEdit=r?r.id:null;crfrm.reset();clearFormErrors(crfrm);const f=crfrm.elements;
  $("#crTitle").textContent=r?"Edit rule":"Add rule";
  f.name.value=r?r.name:"";f.kind.value=r?r.kind:"must";f.text.value=r?r.text:"";f.applies_if.value=r?r.applies_if:"";f.enabled.checked=r?r.enabled:true;
  crdlg.showModal();f.name.focus();
}
crfrm.onsubmit=async e=>{
  e.preventDefault();const f=crfrm.elements;
  const b={name:f.name.value.trim(),kind:f.kind.value,text:f.text.value.trim(),applies_if:f.applies_if.value.trim(),enabled:f.enabled.checked};
  try{
    await api(crEdit?"/api/compliance/rules/"+crEdit:"/api/compliance/rules",J(crEdit?"PUT":"POST",b));
    sfx.play(crEdit?"ok":"add");crdlg.close();toast(crEdit?"The rule was saved.":"The rule was added.",{title:crEdit?"Rule updated":"Rule added"});loadCompliance();
  }catch(err){formError(crfrm,err)}
};
async function cpToggle(r){
  await api("/api/compliance/rules/"+r.id,J("PUT",{name:r.name,kind:r.kind,text:r.text,applies_if:r.applies_if,enabled:!r.enabled}));
  toast(r.enabled?"The rule is off and is not checked.":"The rule is on.",{title:r.enabled?"Rule turned off":"Rule turned on"});loadCompliance();
}
async function cpDelete(r){
  if(await confirmAction({title:"Delete this rule?",message:"Devices are no longer checked against it.",detail:r.name,confirm:"Delete rule",run:()=>api("/api/compliance/rules/"+r.id,{method:"DELETE"})})){
    toast("The rule was deleted.",{title:"Rule deleted"});sfx.play("del");loadCompliance()}
}
/* ---- example rules (administrators) ---- */
const cxdlg=$o("#cxdlg");
async function cpExamples(){
  $("#cxList").innerHTML='<div class="loading-block" role="status"><span class="spin"></span>Loading…</div>';
  if(!cxdlg.open)cxdlg.showModal();
  try{
    const list=await api("/api/compliance/examples");
    $("#cxList").innerHTML=list.length?list.map(x=>`<div class="cx-row"><div><b>${esc(x.name)}</b><span class="cp-rule"><b>${esc(cpKind(x.kind))}</b> <code>${esc(x.text)}</code>${x.applies_if?` <span class="t">only with</span> <code>${esc(x.applies_if)}</code>`:""}</span></div><button class="b" type="button" data-cx="${x.index}">Add</button></div>`).join("")
      :'<div class="empty"><b>Every example is added</b>Change or delete them on the page like any other rule.</div>';
  }catch(err){$("#cxList").innerHTML=errorState("Could not load the examples",err)}
}
$o("#cxList").addEventListener("click",async e=>{
  const b=e.target.closest("[data-cx]");if(!b)return;b.disabled=true;
  try{await api("/api/compliance/examples/"+b.dataset.cx,{method:"POST"});b.closest(".cx-row").remove();sfx.play("add");
    if(!$("#cxList").querySelector(".cx-row"))cpExamples();loadCompliance()}
  catch(err){b.disabled=false;toast(err.message,{type:"error"})}
});
$o("#cpRun").onclick=loadCompliance;
$o("#cpAdd").onclick=()=>cpOpenRule();
$o("#cpExamples").onclick=cpExamples;
$o("#compliance").addEventListener("click",e=>{
  const b=e.target.closest("[data-cp]");if(!b)return;
  const a=b.dataset.cp,r=cpData&&cpData.rules.find(x=>x.id===Number(b.dataset.id));
  if(a==="view")return viewFile(b.dataset.d,b.dataset.f);
  if(a==="examples")return cpExamples();
  if(!r)return;
  Promise.resolve(({edit:()=>cpOpenRule(r),toggle:()=>cpToggle(r),del:()=>cpDelete(r)})[a]()).catch(err=>toast(err.message,{type:"error"}));
});
