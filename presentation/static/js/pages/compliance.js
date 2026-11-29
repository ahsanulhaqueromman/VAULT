/* VAULT - pages/compliance.js
   Compliance & Drift page (/compliance): rule results of every device's newest configuration, drift from its
   approved (golden) baseline, and the rule list (edited by administrators).
   Data: /api/compliance, /api/compliance/rules, /api/compliance/baseline/<id>. Loaded on every screen. */

let cpData=null,cpRules=[],cpTimer=0,cpEditing=null;
PAGES.compliance=1;SIZES.compliance=SIZES.compliance||10;REDRAW.compliance=()=>renderCompliance();
const CP_LABEL={ok:"Compliant",critical:"Critical",warning:"Warning",info:"Info",unchecked:"Not checked"};
const IS_ADMIN=()=>document.body.classList.contains("r-admin");

async function loadCompliance(){
  clearTimeout(cpTimer);
  try{[cpData,cpRules]=await Promise.all([api("/api/compliance"),api("/api/compliance/rules")]);renderCompliance();renderRules()}
  catch(e){$("#cpKpis").innerHTML="";$("#cpList").innerHTML=errorState("Could not load compliance results",e)}
  if(cpData&&cpData.checking)cpTimer=setTimeout(()=>{if(!document.hidden)loadCompliance()},4000);
}
$o("#cpRefresh").onclick=loadCompliance;
$o("#cpQ").oninput=()=>{PAGES.compliance=1;renderCompliance()};
$o("#cpOnly").onchange=()=>{PAGES.compliance=1;renderCompliance()};
$o("#cpCheck").onclick=async()=>{
  try{await api("/api/compliance/check",J("POST",{}));toast("Checking every saved configuration in the background.",{type:"success"});loadCompliance()}
  catch(e){toast(e.message,{type:"error"})}
};

function renderCompliance(){
  if(!cpData)return;
  const t=cpData.totals,all=cpData.devices.length;
  morph($("#cpKpis"),
    `<div class="kpi"><small>Compliant</small><strong class="g">${fmtNum(t.ok)}</strong><span class="d">of ${fmtNum(all)} devices</span></div>
     <div class="kpi"><small>Critical</small><strong class="${t.critical?"r":""}">${fmtNum(t.critical)}</strong><span class="d">Fail a critical rule</span></div>
     <div class="kpi"><small>Warnings</small><strong class="${t.warning?"w":""}">${fmtNum(t.warning+t.info)}</strong><span class="d">Fail a warning or info rule</span></div>
     <div class="kpi"><small>Drifted</small><strong class="${t.drifted?"w":""}">${fmtNum(t.drifted)}</strong><span class="d">Changed since the approved version</span></div>
     <div class="kpi"><small>Active rules</small><strong>${fmtNum(cpData.rules)}</strong><span class="d">${cpData.checking?"A full check is running…":t.unchecked?`${fmtNum(t.unchecked)} devices not checked yet`:"Checked after every backup"}</span></div>`);
  const q=$("#cpQ").value.trim().toLowerCase(),only=$("#cpOnly").checked;
  const rows=cpData.devices.filter(d=>(!q||`${d.name} ${d.ip} ${d.failed.map(f=>f.rule).join(" ")}`.toLowerCase().includes(q))
    &&(!only||["critical","warning","info"].includes(d.status)||(d.drift&&(d.drift.added||d.drift.removed))));
  $("#cpNote").textContent=cpData.checking?"Checking…":"";
  if(!cpData.rules&&!all){$("#cpList").innerHTML='<div class="empty">No devices yet.</div>';return}
  if(!rows.length){$("#cpList").innerHTML=`<div class="empty">${cpData.rules?"No device matches the filter.":"No rules yet. An administrator can add the recommended rules below."}</div>`;return}
  const {rows:page,bar}=paginate("compliance",rows);
  morph($("#cpList"),`<div class="tbl"><table><thead><tr><th>Device</th><th>Status</th><th>Failed rules</th><th>Baseline / drift</th><th>Checked</th></tr></thead><tbody>${page.map(d=>{
    const drift=d.drift,drifted=drift&&(drift.added||drift.removed);
    return `<tr data-key="${d.id}">
      <td><a class="link" href="/devices/${d.id}"><strong>${esc(d.name||d.ip)}</strong></a><div class="sub m">${esc(d.ip)}</div></td>
      <td><span class="pill st-${esc(d.status==="unchecked"?"unchecked":d.status)}">${CP_LABEL[d.status]||esc(d.status)}</span>${d.status!=="unchecked"?`<div class="sub">${d.passed} passed</div>`:""}</td>
      <td>${d.failed.length?`<ul class="fails">${d.failed.map(f=>`<li><span class="pill sm st-${esc(f.severity)}">${esc(f.severity)}</span>${esc(f.rule)}${f.evidence?` <code>${esc(f.evidence)}</code>`:""}</li>`).join("")}</ul>`:'<span class="d">-</span>'}</td>
      <td>${drift?`<button class="b" type="button" data-drift="${d.id}" data-name="${esc(d.name||d.ip)}"><span class="pill sm st-${drifted?"drift":"ok"}">${drifted?`+${drift.added} / -${drift.removed} lines`:"No drift"}</span></button>`
        :d.file?`<button class="b adm" type="button" data-approve="${d.id}" data-name="${esc(d.name||d.ip)}">Approve newest as baseline</button><span class="d op">No baseline</span>`:'<span class="d">No saved configuration</span>'}</td>
      <td class="m">${d.checked_at?esc(fmtBdDateTime(d.checked_at)):"-"}</td></tr>`}).join("")}</tbody></table></div>${bar}`);
}

function renderRules(){
  const box=$("#cpRules");if(!box)return;
  if(!cpRules.length){box.innerHTML=`<div class="empty">No rules yet.${IS_ADMIN()?" Click <b>Add recommended rules</b> for a good starting set (SSH only, no default SNMP communities, NTP, syslog...).":""}</div>`;return}
  morph(box,`<div class="tbl"><table><thead><tr><th>Rule</th><th>Check</th><th>Severity</th><th>Device types</th><th class="adm"></th></tr></thead><tbody>${cpRules.map(r=>`<tr data-key="r${r.id}">
    <td><strong>${esc(r.name)}</strong>${r.enabled?"":' <span class="pill sm st-unchecked">Off</span>'}${r.description?`<div class="sub">${esc(r.description)}</div>`:""}</td>
    <td><span class="d">${r.kind==="present"?"Must contain":"Must not contain"}</span><div><code class="cmd">${esc(r.pattern)}</code></div></td>
    <td><span class="pill sm st-${esc(r.severity)}">${esc(r.severity)}</span></td>
    <td class="m">${r.device_types.length?esc(r.device_types.join(", ")):"All devices"}</td>
    <td class="adm"><button class="b" type="button" data-rule-edit="${r.id}">Edit</button> <button class="b d" type="button" data-rule-del="${r.id}">Delete</button></td></tr>`).join("")}</tbody></table></div>`);
}

/* ---- rule editor (administrators) ---- */
const ruleDlg=$o("#ruleDlg");
function openRule(rule){
  cpEditing=rule||null;
  $("#ruleT").textContent=rule?"Edit rule":"Add rule";
  $("#ruleName").value=rule?rule.name:"";$("#rulePattern").value=rule?rule.pattern:"";
  $("#ruleKind").value=rule?rule.kind:"present";$("#ruleSev").value=rule?rule.severity:"warning";
  $("#ruleTypes").value=rule?rule.device_types.join(", "):"";$("#ruleDesc").value=rule?rule.description:"";
  $("#ruleOn").checked=rule?rule.enabled:true;$("#ruleErr").hidden=true;
  ruleDlg.showModal();$("#ruleName").focus();
}
$o("#cpAddRule").onclick=()=>openRule(null);
$o("#ruleCancel").onclick=()=>ruleDlg.close();
$o("#ruleForm").onsubmit=async e=>{
  e.preventDefault();
  const body={name:$("#ruleName").value.trim(),pattern:$("#rulePattern").value,kind:$("#ruleKind").value,
    severity:$("#ruleSev").value,device_types:$("#ruleTypes").value,description:$("#ruleDesc").value,enabled:$("#ruleOn").checked};
  const btn=$("#ruleSave");btn.disabled=true;
  try{
    await api(cpEditing?`/api/compliance/rules/${cpEditing.id}`:"/api/compliance/rules",J(cpEditing?"PUT":"POST",body));
    ruleDlg.close();toast(`Rule saved. Click "Check all devices now" to apply it to the saved configurations.`,{type:"success"});loadCompliance();
  }catch(err){$("#ruleErr").textContent=err.message;$("#ruleErr").hidden=false}
  finally{btn.disabled=false}
};
$o("#cpRecommended").onclick=async()=>{
  try{const r=await api("/api/compliance/rules",J("POST",{recommended:true}));
    toast(r.added?`${r.added} recommended rule${r.added===1?"":"s"} added.`:"All recommended rules already exist.",{type:"success"});loadCompliance()}
  catch(e){toast(e.message,{type:"error"})}
};

/* ---- drift viewer and baselines ---- */
const driftDlg=$o("#driftDlg");
$o("#driftClose").onclick=()=>driftDlg.close();
async function showDrift(id,name){
  $("#driftT").textContent=`Drift: ${name}`;$("#driftBody").innerHTML='<div class="loading-block"><span class="spin"></span>Comparing…</div>';driftDlg.showModal();
  try{
    const d=await api(`/api/compliance/baseline/${id}`);
    const lines=(arr,cls,sign)=>arr.length?`<div class="drift-l">${arr.map(l=>`<div class="${cls}">${sign} ${esc(l)}</div>`).join("")}</div>`:'<p class="d">None.</p>';
    $("#driftBody").innerHTML=`<p class="d">Approved version <code>${esc(d.baseline)}</code> by ${esc(d.approved_by)} on ${esc(fmtBdDateTime(d.approved_at))}${d.note?` (${esc(d.note)})`:""}. Newest version <code>${esc(d.current)}</code>. Timestamps and other volatile lines are ignored; lines that only moved are not counted.</p>
      <h3>Added since approval (${d.added.length})</h3>${lines(d.added,"add","+")}
      <h3>Removed since approval (${d.removed.length})</h3>${lines(d.removed,"rem","-")}
      <div class="tacts adm"><button class="b p" type="button" data-approve="${id}" data-name="${esc(name)}">Approve newest as baseline</button><button class="b d" type="button" data-unapprove="${id}" data-name="${esc(name)}">Remove baseline</button></div>`;
  }catch(e){$("#driftBody").innerHTML=errorState("Could not compare the configurations",e)}
}
document.addEventListener("click",async e=>{
  let b;
  if((b=e.target.closest("[data-drift]")))return showDrift(+b.dataset.drift,b.dataset.name);
  if((b=e.target.closest("[data-rule-edit]")))return openRule(cpRules.find(r=>r.id===+b.dataset.ruleEdit));
  if((b=e.target.closest("[data-rule-del]"))){
    const rule=cpRules.find(r=>r.id===+b.dataset.ruleDel);if(!rule)return;
    if(await askDelete({title:"Delete rule?",message:`"${rule.name}" will no longer be checked.`,
      run:()=>api(`/api/compliance/rules/${rule.id}`,{method:"DELETE"})}))loadCompliance();
    return;
  }
  if((b=e.target.closest("[data-approve]"))){
    const id=+b.dataset.approve;
    if(await confirmAction({title:"Approve as baseline?",message:`The newest saved configuration of ${b.dataset.name} becomes its approved (golden) version. Later changes are reported as drift.`,
      confirm:"Approve",danger:false,run:()=>api(`/api/compliance/baseline/${id}`,J("POST",{}))})){driftDlg.open&&driftDlg.close();loadCompliance()}
    return;
  }
  if((b=e.target.closest("[data-unapprove]"))){
    const id=+b.dataset.unapprove;
    if(await confirmAction({title:"Remove baseline?",message:`${b.dataset.name} will no longer be checked for drift.`,confirm:"Remove",danger:false,
      run:()=>api(`/api/compliance/baseline/${id}`,{method:"DELETE"})})){driftDlg.close();loadCompliance()}
  }
});
