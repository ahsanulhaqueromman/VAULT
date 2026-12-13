/* VAULT - pages/compliance.js
   Config Compliance (/compliance, operators and administrators): scans each device's newest saved
   configuration against read-only security policies (Telnet disabled, no weak SNMP, AAA/RADIUS, syslog, NTP, SSH).
   Data: GET /api/compliance (presentation/backups/views.py). */
let compData=null,compSev="all";

async function loadCompliance(){
  const box=$("#compList");if(!box)return;
  if(!compData)box.innerHTML='<div class="loading-block" role="status"><span class="spin"></span>Scanning latest configurations…</div>';
  try{
    compData=await api("/api/compliance");
    renderCompliance();
  }catch(err){
    box.innerHTML=errorState("Could not run configuration compliance audit",err);
  }
}

function renderCompliance(){
  if(!compData)return;
  const d=compData,score=d.score_pct==null?"-":d.score_pct+"%";
  $("#compKpis").innerHTML=
    `<div class="kpi ki-check"><small>Compliance score</small><strong class="${d.score_pct!=null&&d.score_pct>=85?"g":d.critical?"r":"w"}">${esc(score)}</strong><span class="d">${fmtNum(d.passed)} of ${fmtNum(d.total_checks)} checks passed</span></div>`+
    `<div class="kpi ki-server"><small>Devices audited</small><strong>${fmtNum(d.devices_checked)}</strong><span class="d">${d.devices_without_backup?`${fmtNum(d.devices_without_backup)} awaiting first backup`:"Every device has a backup"}</span></div>`+
    `<div class="kpi ki-warn${d.critical?" k-bad":""}"><small>Critical findings</small><strong class="${d.critical?"r":"g"}">${fmtNum(d.critical)}</strong><span class="d">Telnet or default SNMP</span></div>`+
    `<div class="kpi ki-shield"><small>Warnings</small><strong class="${d.warning?"w":"g"}">${fmtNum(d.warning)}</strong><span class="d">AAA, syslog, NTP or SSH v2</span></div>`;

  const counts={all:d.findings.length,critical:d.critical,warning:d.warning,pass:d.passed};
  const chips=[["all","All"],["critical","Critical"],["warning","Warning"],["pass","Passed"]];
  $("#compChips").innerHTML=chips.map(([k,lbl])=>`<button type="button" class="chip${compSev===k?" on":""}" data-comp-sev="${k}">${lbl}<small>${fmtNum(counts[k]||0)}</small></button>`).join("");

  const q=($("#compQ")?.value||"").trim().toLowerCase();
  const shown=d.findings.filter(f=>(compSev==="all"||f.severity===compSev)&&(!q||`${f.device_name} ${f.device_ip} ${f.title} ${f.summary}`.toLowerCase().includes(q)));
  $("#compCount").textContent=d.findings.length?`Showing ${fmtNum(shown.length)} of ${fmtNum(d.findings.length)} checks`:"";

  if(!d.devices_checked){
    $("#compList").innerHTML=`<div class="empty"><b>No saved configurations to audit yet</b>${d.devices_without_backup?`${fmtNum(d.devices_without_backup)} configured device${d.devices_without_backup===1?" has":"s have"} not been backed up yet.`:"Add devices and run a backup first."}${emptyAct("Open Device Inventory","#compBackToDevices")}</div>`;
    return;
  }
  if(!shown.length){
    $("#compList").innerHTML=`<div class="empty"><b>No matching findings</b>Try another search term or severity filter.</div>`;
    return;
  }
  const pillOf=s=>s==="critical"?'<span class="comp-sev bad">Critical</span>':s==="warning"?'<span class="comp-sev warn">Warning</span>':'<span class="comp-sev ok">Passed</span>';
  $("#compList").innerHTML=`<div class="comp-list">${shown.map(f=>`<details class="comp-item">
    <summary>${pillOf(f.severity)}<span class="comp-main"><b>${esc(f.title)}</b><small>${esc(f.device_name)}${f.device_ip&&f.device_ip!==f.device_name?" · "+esc(f.device_ip):""} · ${esc(f.summary)}</small></span><span class="comp-go">Details</span></summary>
    <div class="comp-body">
      ${f.snippet?`<pre class="comp-snippet">${esc(f.snippet)}</pre>`:""}
      <div class="comp-foot"><span><b>Recommendation:</b> ${esc(f.recommendation)}</span>
        ${f.device_id?`<a class="link" href="/devices/${Number(f.device_id)}">Open device backups</a>`:""}</div>
    </div>
  </details>`).join("")}</div>`;
}

$o("#compRefresh").onclick=()=>{compData=null;loadCompliance()};
$o("#compQ").oninput=renderCompliance;
$o("#compChips").addEventListener("click",e=>{const b=e.target.closest("[data-comp-sev]");if(!b)return;compSev=b.dataset.compSev;renderCompliance()});
